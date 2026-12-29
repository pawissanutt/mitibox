# Warm Cargo and Forge targets

MitiBox supports **opt-in** versioned, immutable target seeds (`rust_warm_seed_v1`)
on top of the offline Rust profile (`rust_offline_deps_v1`). A small edit on top of a pinned base
build reuses Cargo fingerprints and compiled artifacts in a **private** copy-on-write environment
without sharing writable targets between candidates or weakening Cargo correctness checks.

Default `node_shell` and `rust_shell` (without `warm_seed`) behavior is unchanged.

## Prepare one target and use it for independent edits

Start with a clean, locked base and its [offline dependency bundle](rust-offline-deps.md). Use the same private `STATE`, digest-pinned `RUST_PINNED` image and project as the daemon. For Forge, [prepare the pinned tools](rust-forge.md) first. Allow `demo-app` with `mitiboxd --rust-allow-project demo-app --rust-trust-boundary local-trusted --trusted-dev-project demo-app`. Only authorize trusted sources. Plain Cargo also works without the trusted development profile.

Set `BACKEND=forge` or `BACKEND=cargo`. This one host command builds or finds a compatible target. The producer uses the selected compiler, not the mediated compiler cache.

```sh
mitibox rust seed build --source "$BASE" --project demo-app \
  --state-dir "$STATE" --image "$RUST_PINNED" --dep-bundle "$BUNDLE" \
  --rust-backend "$BACKEND" --incremental on --json
```

Copy `manifest.seed_id` to `SEED` and `manifest.base_snapshot_digest` to `BASE_DIGEST`. Use a clean export for `EDIT` without `.git`, `target` or local Cargo configuration. Run this once per candidate:

```sh
mitibox env create --profile rust-shell --from-dir "$EDIT" \
  --project demo-app --trusted-dev-project demo-app --rust-bundle "$BUNDLE" \
  --rust-backend "$BACKEND" --rust-target x86_64-unknown-linux-gnu \
  --rust-warm-seed "$SEED" --rust-base-digest "$BASE_DIGEST" \
  --rust-incremental on --rust-warm-seed-mode require
mitibox env start "$ENV_ID"
mitibox env inspect "$ENV_ID" --json
```

Use the returned environment ID for `ENV_ID`. In the guest, run `cargo build --offline --locked`. If you selected a custom profile, features, target or Cargo arguments, supply the same settings at creation and on the guest command. MitiBox sets `RUSTFLAGS` and the incremental override in the guest. Set both incremental options to `off` to disable incremental compilation, or omit both to use the Cargo profile. The mediated Cargo cache sets `CARGO_INCREMENTAL=0` and rejects explicit `on`. Neither Forge path supports a second compiler wrapper or build environment overrides.

`rust.backend` identifies the compiler. `rust.warm_seed` gives the ID, outcome, CoW mechanism, diff counts, incremental override, `restore_us` and `clone_initial_allocated_bytes`. Restore covers seed validation and materialization, not image probes or the guest build. The initial delta counts allocated file blocks, not unique physical extents on reflink filesystems. `cloned` is a storage hit, not a compiler hit. `require` refuses an unavailable seed. `fallback-to-private` reports `fallback_reason` and starts with an empty target on an ordinary miss. A wrong backend, denied trust or corruption always fails. `--forge-store` still produces a [unit store](rust-forge.md#prewarm-and-reuse-compiled-units), not a warm target.

On a trusted first start, the daemon reopens the seed, dependencies and Forge tools and checks their full contents and metadata. It skips repeated SHA-256 work only for files whose bytes match the verified copy from creation exactly. A change or cache miss takes the normal hashing path. The daemon checks the private lockfile, profile marker, image, toolchain and grants on every start. The one-use in-memory index holds at most 128 MiB of file data and paths and 32,768 entries for one environment. Restart and resume perform normal verification.

---

## 1. Proven Copy-on-Write Storage Mechanism (Rootless Podman + Quota Policy)

| Mechanism | Backing FS tested | Result | Notes |
| :--- | :--- | :--- | :--- |
| `ioctl(FICLONE)` reflink (`cp --reflink=always`) | `ext4` (Linux 6.18 WSL2) | **Unsupported** (`EOPNOTSUPP`, errno 95) | Probed dynamically at preflight; used automatically only on filesystems where `FICLONE` succeeds and produces distinct inodes (e.g., `btrfs`, `xfs` with `reflink=1`). Never falls back to writable hard links. |
| **Unprivileged kernel `overlayfs` (`userxattr`) inside `podman unshare` + overlay-aware `mitibox-quotafs`** | `ext4` + rootless Podman `overlay` driver | **Supported & selected** | Preserves exact nanosecond `mtime` on unchanged `lowerdir` files, isolates copy-up mutations and whiteouts in private `upperdir`s, supports `flock()`, `linkat()`, `rename()`, and `O_PATH` -> `/proc/self/fd/<fd>` copy-up syscalls inside `--userns=keep-id:uid=1000,gid=1000 --cap-drop=ALL`. |
| Writable hard links | Any | **Forbidden** | Hard links share mutable inodes and allow one candidate to corrupt another or the seed. Explicitly rejected. |

MitiBox probes both mechanisms during `PodmanRuntime::preflight` (`reflink` preferred, else
`kernel_overlay`, else `None`). On unsupported filesystems — or when a caller explicitly requires
an unsupported mechanism (e.g. `--rust-require-cow reflink` on `ext4`) — MitiBox reports the exact
backing filesystem and probe reason and either:
- refuses environment creation (`--rust-warm-seed-mode require`), or
- falls back to a safe fresh empty private target (`--rust-warm-seed-mode fallback-to-private`, the
  default), never silently sharing a writable target.

### Quota Enforcement with Kernel Overlayfs

For `KernelOverlay` clones, `mitibox-quotafs` runs inside `podman unshare` and composes two kernel
overlayfs mounts (`backing/project` and `backing/data/cargo-target`) **before** mounting FUSE at
`<env_dir>/mnt`, and unmounts `mnt` then overlays in reverse order on shutdown:
- `QuotaTracker` and `QuotaFsServer` key inodes by composite `(st_dev, st_ino)` because `merged`
  has a distinct `st_dev` and preserves `lowerdir` inode numbers across copy-up.
- On mount, `scan_backing_with_overlays` skips overlay mountpoints and scans each overlay's
  private `upperdir` (charging whiteouts `4096` bytes and registering non-whiteout entries under
  their `(merged_dev, merged_ino)` key).
- Read-only lower seed bytes do **not** consume the clone's writable delta budget, while every
  copy-up write/truncate/setattr/link/rename and whiteout unlink/rmdir checks and reserves
  `ResourceProfile.writable_disk_mib` **before** the syscall (returning `ENOSPC` when exceeded).

---

## 2. Trusted Seed Creation, Sanitization & Atomic Publication

Warm seeds are built **strictly outside the guest** via an explicit operator command
(`mitibox rust seed build`, setting `trusted_producer = true`). Guest tasks cannot promote their
own outputs into the seed store.

1. **External trust & policy enforcement**: Requires `trusted_producer == true` and host-policy
   authorization for `(project_id, trust_boundary)`.
2. **Clean, controlled single-use container**: Extracts the sanitized base snapshot (excluding
   `.git/`, `.cargo/`, `target/`, `.env*`, `.netrc`, `credentials*`), verifies `Cargo.lock` and the
   immutable dependency bundle (`rdep_...`), and executes `cargo <args> --offline --locked --message-format=json`
   inside a disposable `--network=none --read-only --cap-drop=ALL` rootless Podman container with
   resource caps and clean environment (plus only validated `build_settings.rustflags`/`build_env`).
   Failed builds publish nothing.
3. **Post-build audit & immutability**:
   - Discards `backing/home` completely (no secret-bearing homes).
   - Rejects unrelated state in `backing/data`. A Forge producer can also write `forge/`, but a
     target seed keeps only `cargo-target` from that directory, not the Forge home or unit store.
   - Removes `.cargo-lock` if present and breaks legitimate Cargo-internal hardlinks
     (`target/debug/deps/<bin>-<hash>` <-> `target/debug/<bin>`) into independent copies while
     preserving exact nanosecond `mtime`s and rejecting any hardlink escaping `target_dir`.
   - Verifies `backing/project` matches the pinned base snapshot (clean build did not edit source).
   - Locks outer seed directories (`0500`) and `seed.manifest.json` (`0400`) while keeping
     user-accessible modes inside `payload/project/` and `payload/data/cargo-target/` so overlayfs
     copy-up works for container UID `1000`.
   - Publishes atomically via same-directory `rename()` + parent `fsync()` under
     `<state_dir>/rust-warm-seeds/seeds/<rseed_...>/`.

---

## 3. Exact Snapshot Diff & Compatibility Validation

When cloning a compatible seed, MitiBox applies the requested snapshot diff onto the clone's
private workspace (`mitibox-quotafs --stage-overlay-diff` for `KernelOverlay`, direct directory diff
for `Reflink`):
- **Unchanged entries** are never touched (exact nanosecond `mtime` preserved, zero copy-up).
- **Deleted files/directories** are removed (whiteouts on overlayfs, unlink/rmdir on reflink).
- **Modified/added entries** have `mtime` guaranteed strictly newer than
  `max(old_entry_mtime, seed_max_mtime)` so Cargo never reuses stale fingerprints.

Compatibility matrix evaluated by `verify_rust_warm_seed_for_clone`:

| Check | Failure reason | `FallbackToPrivate` | `Require` |
| :--- | :--- | :--- | :--- |
| Host policy / seed `project_id` or `trust_boundary` mismatch | `project_or_trust_boundary_denied` | **Hard refuse** | **Hard refuse** |
| Manifest lacks `trusted_origin`, `clean_environment`, or `build_succeeded` | `untrusted_warm_seed` | **Hard refuse** | **Hard refuse** |
| Tampered file, wrong mode, secret/special file, hash mismatch | `corrupt_warm_seed` | **Hard refuse** | **Hard refuse** |
| Missing seed directory | `seed_not_found` | Safe empty private target | Refuse |
| Schema version mismatch | `seed_version_mismatch` | Safe empty private target | Refuse |
| Dependency bundle ID mismatch | `dep_bundle_mismatch` | Safe empty private target | Refuse |
| `expected_base_snapshot_digest` or `expected_base_revision` mismatch | `base_mismatch` | Safe empty private target | Refuse |
| `Cargo.lock` changed | `lockfile_mismatch` | Safe empty private target | Refuse |
| Image digest, toolchain, rustc commit/release, cargo version, or target mismatch | `toolchain_or_image_mismatch` | Safe empty private target | Refuse |
| Cargo target requested as Forge or vice versa | `seed_backend_mismatch` | **Hard refuse** | **Hard refuse** |
| Incompatible Forge pins | `forge_backend_mismatch` | Safe empty private target | Refuse |
| Build settings mismatch (`incremental`, `cargo_profile`, `target`, `features`, `rustflags`, `cargo_args`, `build_env`) | `build_settings_mismatch` | Safe empty private target | Refuse |
| Changed `Cargo.toml`, `.cargo/config*` or `rust-toolchain*` (including workspace members on new seeds) | `toolchain_or_build_config_changed` | Safe empty private target | Refuse |
| CoW unsupported on backing FS or requested mechanism unavailable | `cow_storage_unsupported` | Safe empty private target | Refuse |

---

## 4. Measured Results (`fixtures/rust-warm-seed/` on `ext4` + Kernel Overlayfs)

Measured via `cargo test -p mitibox-runtime --test rust_warm_seed_podman_integration -- --ignored --test-threads=1 --nocapture`
using `localhost/mitibox-rust-shell:v1` (`ext4`, `FICLONE` `EOPNOTSUPP`, `KernelOverlay` selected,
`cpu=1000m`, `mem=512MiB`, `pids=64`, `writable_disk=512MiB`):

- **Seed** (`rseed_9befd7f12785fd32114cebf5034bcacb`): `compiled_fresh=5`, logical `14,274,432` B,
  allocated `14,589,952` B (internal Cargo hardlink broken into independent copies).

| Case | Build wall time | `compiled_fresh` | `target_fresh` | Initial delta alloc | Post-build private delta alloc (logical) | Binary parity vs clean reference |
| :--- | ---: | ---: | ---: | ---: | ---: | :--- |
| Cold private base (empty target) | `2,727 ms` | `5` | `0` | — | `10,137,600 B` (`9,821,737 B`) | Baseline |
| Warm clone, unchanged | `535 ms` | `0` | `5` | `0 B` | `4,575,232 B` (`4,565,731 B`) | Exact match |
| Warm clone, small `src/main.rs` edit | `1,128 ms` | `1` | `4` | `4,096 B` | `4,800,512 B` (`4,746,353 B`) | Exact match |

Additional verified behaviors:
- Broken file deletion (`src/extra.rs` removed alone) fails just like a clean build; clean deletion
  (`src/extra.rs` removed + `src/main.rs` updated) removes `/workspace/src/extra.rs`, recompiles
  `1` crate, and matches the clean binary.
- Build-script file edit (`assets/stamp.txt` -> `stamp-v2`) and deletion (`MISSING_STAMP`) both
  re-run `build.rs` and match clean reference binaries.
- Build-script env mismatch (`WARM_BUILD_TAG`) refuses with `build_settings_mismatch` in `Require`
  mode and falls back safely to an empty private target in `FallbackToPrivate` mode.
- Adding `rust-toolchain.toml` or requesting a different toolchain refuses with
  `toolchain_or_build_config_changed` / `toolchain_or_image_mismatch` in `Require` mode and falls
  back cleanly in `FallbackToPrivate` mode.
- Two concurrent clones cannot mutate the seed or each other; clone edits survive `env stop` +
  `env resume`; 64 MiB clone delta quota enforces `ENOSPC`; requesting `reflink` on `ext4` reports
  `cow_storage_unsupported` with `ext4`.

---

## 5. CLI Usage & Focused Test Commands

```bash
# Build, list, inspect, and verify a trusted warm seed (host-side, no daemon socket required)
mitibox rust seed build \
  --source ./path/to/pinned-base \
  --project demo-app \
  --trust-boundary local-trusted \
  --dep-bundle rdep_... \
  --image "$RUST_PINNED" \
  --base-rev v1.0.0 \
  --state-dir "$HOME/.local/share/mitibox"

mitibox rust seed list --state-dir "$HOME/.local/share/mitibox"
mitibox rust seed inspect --seed rseed_... --state-dir "$HOME/.local/share/mitibox"
mitibox rust seed verify \
  --seed rseed_... --project demo-app --trust-boundary local-trusted \
  --image "$RUST_PINNED" --dep-bundle rdep_... --source ./path/to/pinned-base \
  --state-dir "$HOME/.local/share/mitibox"

# Clone warm seed into a fresh private environment (safe fallback by default, or --rust-warm-seed-mode require)
mitibox env create \
  --from-dir ./path/to/edited-project \
  --name warm-a \
  --profile rust-shell \
  --project demo-app \
  --trust-boundary local-trusted \
  --rust-bundle rdep_... \
  --rust-warm-seed rseed_... \
  --rust-warm-seed-mode fallback-to-private

# Focused tests. Live checks require both local profile images and matching host Rust.
cargo test -p mitibox-daemon --test rust_warm_seeds
cargo test -p mitibox-runtime --test rust_warm_seed_podman_integration -- --ignored --skip forge_target --test-threads=1 --nocapture
MITIBOX_TEST_FORGE_BIN="$FORGE_BIN" MITIBOX_TEST_FORGE_PLUGIN="$FORGE_BACKEND" \
  cargo test -p mitibox-runtime --test rust_warm_seed_podman_integration forge_target -- --ignored --test-threads=1 --nocapture
```
