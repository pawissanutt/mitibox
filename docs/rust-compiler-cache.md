# Opt-In Host-Mediated Rust Compiler Result Reuse (`rust_compiler_cache_v1`)

MitiBox supports an **opt-in** compiler result cache (`mediated_rustc_v1`) on top of the offline
Rust profile (`rust_shell`, `rust_offline_deps_v1`). It restores compatible previously compiled
outputs into each environment's **fresh private `CARGO_TARGET_DIR`** without mounting any shared
writable cache directory, exposing shared mutable inodes, or requiring Kithyard, its scripts, or
an owner's live cache.

By default, compiler caching is **off** (`RustCompilerCacheMode::Off`). `node_shell` and default
`rust_shell` environments run plain Cargo unchanged.

---

## 1. Evaluation of Direct `mbx` vs Host-Mediated Design

Reference inputs reviewed (references only; MitiBox has zero runtime dependency on Kithyard or
`mbx`): T-2236:3 (private `mbx 1.29.2` host build measurement: ~49–51% wall reduction across two
native-heavy build phases on fresh private targets), T-921 (managed-target native lease protocol),
and Kithyard's `docs/guide/build-cache.md`.

| Constraint | Direct host `mbx` | Host-mediated `mediated_rustc_v1` (selected) |
| :--- | :--- | :--- |
| Shared writable store inside guest | Requires directly writable `MBX_CACHE_DIR` | **Never mounted.** Host keeps `<state_dir>/rust-cache/` outside containers; guests see only a `ro=true` per-env Unix socket dir (`/mitibox/rust/cache`). |
| Shared mutable inodes / `mitibox-quotafs` | Restores via hard links; fails with `EXDEV` across per-env FUSE3 mounts and shares inodes on one mount | **Private copies.** Wrapper verifies SHA-256 locally and writes fresh private temp files (`create_new`, renamed atomically) inside `/data/cargo-target`, charged accurately to `writable_disk_mib`. |
| Producer vs consumer trust | Any build pointing at the shared store can write results | **Host-enforced roles.** Task sockets bind to `MediatorRole::Consumer` (`StoreAction` unconditionally denied). Only separate host `seed-cache` runs bind to `MediatorRole::TrustedProducer`. |
| Artifact authentication & namespace isolation | Relies on directory separation and external config checks | **Per-namespace HMAC-SHA256.** Host-only `0400` 32-byte `auth.key` signs manifests and actions bound to `(schema_version, trust_boundary, project_id, image_digest, toolchain)`. |
| External binaries & private lease protocol | Requires unbundled `mbx 1.29.2` binary and version-specific `.lock`/BLAKE3 protocol | **Zero external dependencies.** Pure-`std` `/usr/local/bin/mitibox-rustc-wrap` compiled inside `profiles/rust-shell/Containerfile` (matching container glibc). |

### Measured Tradeoff
- **Copy vs hard link:** Private copying pays local byte copy + SHA-256 verification cost (measured
  ~149 ms to restore 4.62 MiB across 3 hits in our small 1-vCPU Podman fixture; ~115 ms on the
  host fixture), trading modest restore I/O for strict inode isolation and exact `mitibox-quotafs`
  accounting.
- **No action-store hard-link dedup inside guest targets:** Each environment owns private bytes in
  `/data/cargo-target`, while the host cache namespace deduplicates blobs by SHA-256.
- **No C/build-script execution cache yet:** Only `rustc` invocations are wrapped; `build.rs`
  still executes normally, though deterministic `ar` archive hashing lets downstream `rustc`
  crates hit when `build.rs` produces identical object contents with different archive `mtime`
  headers.

---

## 2. Narrow Backend Interface & Opt-In Activation

`crates/mitibox-runtime/src/rust_cache.rs` defines the narrow `CompilerCacheBackend` trait
(`backend_name`, `schema_version`, `lookup_manifest`, `fetch_action`, `store_action`,
`namespace_stats`). `MediatedRustcCacheBackend` is the single opt-in implementation.

1. Rebuild the offline Rust profile image (compiles `/usr/local/bin/mitibox-rustc-wrap` inside the
   image with `RUSTC_WRAPPER` left **unset** by default):
   ```bash
   RUST_PINNED="$(./profiles/rust-shell/build-local-profile.sh | awk '/^  pinned:/ {print $2}')"
   ```
2. Prepare the immutable dependency bundle (T-2755):
   ```bash
   mitibox rust prepare \
     --source /path/to/locked-project \
     --project demo-app \
     --trust-boundary local-trusted \
     --image "$RUST_PINNED" \
     --state-dir "$HOME/.local/share/mitibox" \
     --local-registry /path/to/local-registry
   ```
3. Seed the project's compiler cache namespace via a separate, clean, capped, offline rootless
   Podman producer build (`MediatorRole::TrustedProducer`):
   ```bash
   mitibox rust seed-cache \
     --source /path/to/locked-project \
     --project demo-app \
     --trust-boundary local-trusted \
     --rust-bundle rdep_... \
     --image "$RUST_PINNED" \
     --state-dir "$HOME/.local/share/mitibox"
   ```
4. Opt in on `mitiboxd` with `--rust-compiler-cache` (requires `--rust-image`):
   ```bash
   mitiboxd \
     --image "$NODE_PINNED" \
     --rust-image "$RUST_PINNED" \
     --rust-trust-boundary local-trusted \
     --rust-allow-project demo-app \
     --rust-compiler-cache \
     --state-dir "$HOME/.local/share/mitibox"
   ```
5. Opt in per environment with `--rust-compiler-cache` on `mitibox env create`:
   ```bash
   mitibox env create \
     --from-dir /path/to/locked-project \
     --name rust-a \
     --profile rust-shell \
     --project demo-app \
     --trust-boundary local-trusted \
     --rust-bundle rdep_... \
     --rust-compiler-cache
   ```
6. Inspect namespace storage (logical vs allocated filesystem blocks):
   ```bash
   mitibox rust cache-stats \
     --project demo-app \
     --trust-boundary local-trusted \
     --image "$RUST_PINNED" \
     --state-dir "$HOME/.local/share/mitibox"
   ```

When `--rust-compiler-cache` is omitted on `mitiboxd`, `rust_compiler_cache_v1` is listed in
`capabilities.unsupported` and any environment requesting `compiler_cache = "read_only"` fails
with `unsupported_capability`.

---

## 3. Plain Cargo, Wrappers & Unsupported Commands

| Invocation | Behavior |
| :--- | :--- |
| Environment created without `--rust-compiler-cache` | `RUSTC_WRAPPER` and `MITIBOX_RUST_CACHE_SOCK` are unset; `/mitibox/rust/cache` is not mounted. Plain Cargo runs directly with zero mediator overhead. |
| `mitibox-rustc-wrap` without `MITIBOX_RUST_CACHE_SOCK` | Immediately `exec`s the compiler directly. |
| Plain `cargo` in an opted-in environment | Cargo passes `rustc` calls through `RUSTC_WRAPPER=/usr/local/bin/mitibox-rustc-wrap`, which talks strictly to `/mitibox/rust/cache/cache.sock` (`ro=true` bind mount). |
| Non-`rustc` compiler or `RUSTC_WORKSPACE_WRAPPER` set | Bypassed (`unsupported_compiler`) and `exec`d directly. |
| Probes (`-vV`, `-V`, `--version`, `-h`, `--help`, `--print`, `--explain`, no source) | Bypassed (`compiler_probe`). |
| `rustc -` (stdin), `-Z` unstable, `@response`, `CARGO_INCREMENTAL=1` / `-C incremental` | Bypassed (`stdin_input`, `unstable_flag`, `response_file`, `incremental_enabled`). |
| Missing `--emit=dep-info`, emit outside `{dep-info, metadata, link}`, missing `--json=artifacts`, `-o`, missing `--out-dir` | Bypassed (`unsupported_emit`, `missing_artifact_json`, `unknown_output_location`). |
| Linker-script/save-temps/PGO/coverage flags or non-standard `-C linker=` | Bypassed (`untracked_linker_input`). |
| Symlinks, special files, or >4096 files / >512 MiB in `OUT_DIR` or `-L native=` | Bypassed (`unsafe_input_bounds`). |
| `MITIBOX_RUST_CACHE_BYPASS=1` | Bypassed (`cache_disabled_by_env`). |
| Mediator unavailable or socket error | Bypassed (`mediator_unavailable`) and falls back to running real `rustc`. |
| Any compiler failure (non-zero exit) | Never cached, never turned into success; exact exit code, stdout, and stderr are preserved. |

---

## 4. Isolation, Keying, Authentication & Verification

- **Namespace isolation:** `<state_dir>/rust-cache/namespaces/<ns_id>/` where `ns_id` is SHA-256
  over `(schema_version, trust_boundary, project_id, image_digest, toolchain)`.
- **Host-only key & permissions:** `<state_dir>/rust-cache/` (`0700`), `auth.key` (`0400`,
  32 bytes from `/dev/urandom`), namespace records and blobs (`0400`). Reads use `O_NOFOLLOW`,
  regular-file checks, and owner UID checks.
- **Compatibility keying (`primary_key` + `action_key`):**
  - `primary_key` hashes `rustc -vV`, `rustc` binary SHA-256, `cc --version` (when linking or
    referencing native libs), ordered normalized CLI flags (`--out-dir`, `--target` + spec JSON,
    `--extern` exact file SHA-256, `-L native=` deterministic tree hash, linking units'
    `-L dependency=`/`all=` library SHA-256s, normalized root source + SHA-256), deterministic
    `OUT_DIR` tree hash (including deterministic `ar` archive content hashing ignoring
    `mtime`/`uid`/`gid`), and semantic environment variables (excluding volatile wrapper/path vars;
    retaining `CARGO_MANIFEST_DIR` when proc-macro `.so`/`.dylib` `--extern`s are present).
  - `action_key` adds sorted dep-info file dependencies (`CwdRelative`, `OutDirRelative`,
    `BuildOutDirRelative`, `Absolute`) and `# env-dep:` variables.
- **Restore verification before use:** Host mediator checks schema version, namespace fields,
  constant-time HMAC-SHA256 tag, safe single-component filenames, and blob SHA-256. The guest
  wrapper re-verifies every artifact's SHA-256 and safe `--out-dir`-local path before writing fresh
  private temp files and atomically renaming them into `--out-dir`. Corrupt, stale, tampered, or
  foreign entries increment `rejected_restores` and fall back to compiling with real `rustc`.
- **Private task results:** Consumer sockets reject `StoreAction` with `unauthorized_producer`
  even if a guest process sets `MITIBOX_RUST_CACHE_ROLE=producer`.

---

## 5. Reporting & Verification Results

`EnvironmentDetail.rust.compiler_cache` (and `mitibox env inspect`) reports compiler reuse
separately from `dependency_reuse`:
`enabled`, `backend`, `hits`, `misses`, `bypasses`, `rejected_restores`, `restore_bytes`,
`restore_duration_us`, `bypass_reasons`, `compiled_fresh`, and `target_fresh`.
Live metrics are overlaid during `inspect_environment` and persisted on `stop_environment`.

Observed small-fixture measurements from this branch (not a full Kithyard gate benchmark — see
T-2759 for workload-scale benchmarking):

- **Host real-Cargo suite** (`rust_compiler_cache_host`, 4/4 passed):
  - Fresh distinct-root restore (with `build.rs` + `env!("OUT_DIR")` + native C `ar`):
    `restore_hits=1`, `restore_misses=2` (`build_script_build` hit across roots; `dep_calc`
    correctly missed on `# env-dep:OUT_DIR`), `restore_bytes=4,603,631`,
    `restore_us=114,677`, `restore_ms=387`, `off_ms=253`, namespace
    `logical=13,731,745 B` / `allocated=13,766,656 B`.
  - Fresh empty target at constant `CARGO_TARGET_DIR` (2s later with new `ar` mtimes):
    `hits >= 3`, `misses == 0` (full hit including `dep_calc` and `app`).
  - Verified concurrent Edit A & Edit B isolation, Binary A unchanged before/after Binary B,
    private task results (Edit A not cached), rogue `producer` write denied, invalidation on
    profile/feature/`RUSTFLAGS`/env/`include_str!`/`build.rs`/native-C changes, compiler failure
    preservation, safe bypasses, and rejection/safe recompilation of foreign, corrupt, and stale
    entries.
- **Live rootless Podman suite** (`rust_compiler_cache_podman`, 1/1 passed):
  - Trusted seed (`seed_rust_compiler_cache_in_podman`): `duration_ms=787`, `actions=4`,
    `blobs=6`, `logical_bytes=9,178,177`, `allocated_bytes=9,211,904`, `misses=4`, `bypasses=3`.
  - Concurrent 1-vCPU containers on fresh private `/data/cargo-target`:
    - `env_a` (Edit A, cache-on, rogue `MITIBOX_RUST_CACHE_ROLE=producer`): `1276 ms`
      (`hits=3`, `misses=1`, `restore_bytes=4,621,864`, `restore_us=149,076`).
    - `env_b` (Edit B, cache-on): `1224 ms` (`hits=3`, `misses=1`).
    - `env_off` (Edit A, cache-off control): `2566 ms` (`enabled=false`, `hits=0`).
  - Verified `/mitibox/rust/cache` mounted `ro=true`, host `rust-cache/` absent from container
    mounts, zero shared inodes with sibling env or cache blobs, Binary A SHA-256 unchanged before
    and after Binary B, cache-off parity, Edit A private (Env C missed), and fresh Env D rejected
    corrupt blobs (`rejected_restores > 0`, `hits == 0`) and safely recompiled.

---

## 6. Focused Test Commands

```bash
# Non-ignored workspace suite (protocol, unit, host real-Cargo cache, daemon/CLI, fake runtime)
cargo test --workspace
cargo test -p mitibox-runtime --test rust_compiler_cache_host -- --nocapture
cargo test -p mitibox-daemon --test rust_compiler_cache

# Rebuild offline Rust profile image (includes /usr/local/bin/mitibox-rustc-wrap)
./profiles/rust-shell/build-local-profile.sh

# Live rootless Podman compiler cache E2E suite
cargo test -p mitibox-runtime --test rust_compiler_cache_podman -- --ignored --test-threads=1 --nocapture

# Regression check on T-2755 offline Rust Podman suite
cargo test -p mitibox-runtime --test rust_podman_integration -- --ignored --test-threads=1 --nocapture
```
