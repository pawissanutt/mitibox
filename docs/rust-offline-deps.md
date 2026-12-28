# Reusable Rust Toolchains & Immutable Cargo Dependencies

MitiBox supports an **opt-in** offline Rust profile (`rust_shell`, capability `rust_offline_deps_v1`)
alongside the default `node_shell` web profile. It prepares pinned toolchains and immutable
vendored Cargo dependencies once on a trusted host path and mounts them read-only into fresh,
offline (`--network=none`) rootless Podman environments with private writable Cargo state.

Plain Cargo remains the default. To use the pinned Prism Forge backend for one environment, see [Rust build backends](rust-forge.md). Both use the same dependency bundles.

`node_shell` and existing v1.0 clients are unchanged. When `--rust-image` is not configured on
`mitiboxd`, `rust_offline_deps_v1` is explicitly reported in `capabilities.unsupported`.

---

## 1. Design Decision: Immutable Vendored Sources vs Read-Only `$CARGO_HOME` Overlays

| Approach | Guest unpacking / locks? | Guest `git` needed? | Rootless filesystem & `mitibox-quotafs` fit | Selection |
| :--- | :--- | :--- | :--- | :--- |
| Read-only `$CARGO_HOME` + overlay upperdir | Unpacks crates into upperdir or hits `.package-cache` lock contention | Needed for Git checkouts unless bare DBs are pre-populated | Overlay upperdir adds FUSE/overlay stacking complexity and can bypass `mitibox-quotafs` disk budgets | Not selected |
| **Immutable read-only vendored sources + immutable `/.cargo/config.toml` + private writable `CARGO_HOME` & `CARGO_TARGET_DIR`** | **Zero unpacking and zero lock contention** | **None (`.git/` and hooks stripped during prep)** | **Works identically on ext4, xfs, btrfs, and tmpfs with zero stacking; all writable Cargo state stays private and charged to `writable_disk_mib`** | **Selected** |

---

## 2. Consistent Internal Container Paths

Every `rust_shell` environment exposes identical internal paths regardless of host layout or
environment ID:

| Container path | Access | Backing / owner | Purpose |
| :--- | :--- | :--- | :--- |
| `/workspace` | `rw` (quota-capped) | Private per-env `backing/project` | Extracted project snapshot |
| `/home/mitibox/.cargo` | `rw` (quota-capped) | Private per-env `backing/home/.cargo` | Private writable `CARGO_HOME` |
| `/data/cargo-target` | `rw` (quota-capped) | Private per-env `backing/data/cargo-target` | Fresh private `CARGO_TARGET_DIR` |
| `/mitibox/rust/deps` | `ro` (`0500`/`0400`, `ro=true` bind) | Immutable verified bundle `readonly/` | Vendored crates (`vendor/`), `config.toml`, sanitized `manifest.json` |
| `/.cargo/config.toml` | `ro` (`0500`/`0400`, `ro=true` bind) | Immutable verified bundle `readonly/dot-cargo/` | Generated offline Cargo source-replacement config (`[net] offline = true`) |
| `/usr/local/rustup` | `ro` (read-only rootfs) | Pinned `localhost/mitibox-rust-shell@sha256:...` | Pinned Rust toolchain and installed targets |

All writable directories (`/workspace`, `/home/mitibox`, `/data`) share the single combined
`ResourceProfile.writable_disk_mib` budget enforced by `mitibox-quotafs`. CPU, memory, PIDs,
`--network=none`, `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--read-only` rootfs,
and the 6 ownership labels remain enforced identically to `node_shell`.

---

## 3. Reproducible Offline Rust Profile

Build the pinned Rust profile image offline from a locally staged digest-pinned Rust base image
(`--pull=never --network=none --no-cache --format=oci --timestamp=0`):

```bash
./profiles/rust-shell/build-local-profile.sh
```

The builder strips `/usr/local/cargo/credentials*`, `/usr/local/cargo/config*`, and `/root/.cargo`,
removes group/world write bits on `/usr/local/cargo` and `/usr/local/rustup`, creates the
unprivileged `mitibox` (`1000:1000`) account, sets offline Cargo environment variables, smoke-tests
the image under `--read-only --network=none`, and prints the exact pinned `@sha256:` reference plus
`toolchain`, `rustc_release`, `rustc_commit`, `cargo_version`, and `targets`.

---

## 4. Trusted Host-Side Dependency Preparation

Preparation runs strictly outside the guest via `mitibox rust prepare` (no daemon socket required):

```bash
RUST_PINNED="$(./profiles/rust-shell/build-local-profile.sh | awk '/^  pinned:/ {print $2}')"

# Using a local Cargo registry mirror (100% offline; --allow-network is off by default):
mitibox rust prepare \
  --source /path/to/locked-project \
  --project demo-app \
  --trust-boundary local-trusted \
  --image "$RUST_PINNED" \
  --state-dir "$HOME/.local/share/mitibox" \
  --local-registry /path/to/local-registry

# Explicitly opting in to network fetch during trusted host preparation:
mitibox rust prepare \
  --source /path/to/locked-project \
  --project demo-app \
  --trust-boundary local-trusted \
  --image "$RUST_PINNED" \
  --state-dir "$HOME/.local/share/mitibox" \
  --allow-network
```

### Security & Reproducibility Guarantees

- **No silent networking**: When `--allow-network` is omitted, registry crates require
  `--local-registry` and Git dependencies must use `file://` (`GIT_ALLOW_PROTOCOL=file`).
- **No host credentials, mutable config, or Git hooks**: Runs direct sysroot `cargo` (resolved via
  `rustc --print sysroot`, bypassing host shims) with `env_clear()`, isolated temp `HOME` and
  `CARGO_HOME`, `GIT_CONFIG_NOSYSTEM=1`, `GIT_CONFIG_GLOBAL=/dev/null`, `GIT_ATTR_NOSYSTEM=1`,
  `GIT_TERMINAL_PROMPT=0`, `GIT_ASKPASS=/bin/false`, `GIT_SSH_COMMAND=/bin/false`, empty
  `GIT_TEMPLATE_DIR`, `core.hooksPath=/dev/null`, and `core.fsmonitor=false`.
- **Sanitized project staging**: Copies `source` while excluding `.git/`, `.cargo/`, `target/`,
  `.env*`, `.netrc`, and `credentials*`, and rejecting escaping symlinks and special files.
- **Verified provenance**: Parses `Cargo.lock` and requires a 64-hex SHA-256 `checksum` for every
  registry crate and an exact 40-hex `#<commit>` revision for every Git crate. Audits every
  vendored file 1:1 against `.cargo-checksum.json`, rejects symlinks/hardlinks/special files/
  `.git`/credentials, records `image_digest`, `toolchain`, `rustc_commit_hash`, `cargo_version`,
  `target`, `lockfile_sha256`, `config_sha256`, and `tree_sha256`, locks permissions (`0500` dirs /
  `0400` files), and publishes atomically under `<state_dir>/rust-deps/bundles/<rdep_...>`.

---

## 5. Project & Trust Boundary Scoping and Offline Verification

Opt into the Rust profile when starting `mitiboxd`:

```bash
NODE_PINNED="$(./profiles/node-shell/build-local-profile.sh | awk '/pinned:/ {print $2}')"
RUST_PINNED="$(./profiles/rust-shell/build-local-profile.sh | awk '/^  pinned:/ {print $2}')"

./target/debug/mitiboxd \
  --image "$NODE_PINNED" \
  --rust-image "$RUST_PINNED" \
  --rust-trust-boundary local-trusted \
  --rust-allow-project demo-app \
  --state-dir "$HOME/.local/share/mitibox" \
  --socket "$XDG_RUNTIME_DIR/mitibox/mitiboxd.sock"
```

Create and inspect a Rust environment:

```bash
mitibox rust list --state-dir "$HOME/.local/share/mitibox"
mitibox rust verify \
  --bundle rdep_... \
  --project demo-app \
  --trust-boundary local-trusted \
  --image "$RUST_PINNED" \
  --source /path/to/locked-project \
  --state-dir "$HOME/.local/share/mitibox"

mitibox env create \
  --snapshot snap_... \
  --name rust-a \
  --profile rust-shell \
  --project demo-app \
  --trust-boundary local-trusted \
  --rust-bundle rdep_... \
  --cpu-millicores 1000 \
  --memory-mib 512 \
  --pids-max 64 \
  --writable-disk-mib 256
```

MitiBox re-verifies host policy (`trust_boundary` + `allowed_projects`), bundle ownership, image
digest, toolchain/target, exact `Cargo.lock` digest, read-only modes, `config_sha256`, and full
`tree_sha256` both when provisioning storage **and** before starting every container.

### Actionable Offline Failure Reasons (`ApiError.details["reason"]`)

- `missing_offline_rust_inputs` (`NotFound`): missing `dep_bundle_id`, missing bundle directory, or
  missing `Cargo.lock`; includes exact `mitibox rust prepare ...` action with
  `network_mode = "offline"`.
- `project_or_trust_boundary_denied` (`Conflict`): host policy or bundle ownership denies the
  requested `project_id` or `trust_boundary` (without leaking the owning project's name).
- `lockfile_mismatch` (`Conflict`): `Cargo.lock` changed relative to the bundle; includes
  `lockfile_diff` (`added=[...] removed=[...] changed=[...]`) and actionable `mitibox rust prepare`
  instructions.
- `toolchain_or_image_mismatch` (`Conflict`): image digest, toolchain, commit hash, or target
  differs from the bundle manifest.
- `corrupt_dependency_bundle` (`Conflict`): tampered file, writable mode, unexpected symlink,
  hardlink, missing/mismatched `config.toml`, or invalid manifest.

---

## 6. Separate Reporting: Dependency Reuse vs Compiler Hits

MitiBox reports dependency reuse strictly separately from compiler cache hits in
`EnvironmentDetail.rust` (and `mitibox env inspect`):

- `dependency_reuse`: `bundle_id`, `project_id`, `trust_boundary`, `lockfile_sha256`, `toolchain`,
  `target`, `total_vendored_crates`, `registry_crates`, `git_crates`, `reused_crates`,
  `fetched_crates` (`0`), `unpacked_in_guest` (`0`), `immutable_store_bytes`,
  `immutable_mount_verified`.
- `compiler_cache`: `enabled` (`false` in T-2755), `hits` (`0`), `misses`, `bypasses`,
  `compiled_fresh`, `target_fresh` (parsed from `cargo build --offline --locked --message-format=json`
  via `parse_cargo_json_build_report`).

Dependency reuse eliminates network fetches and archive unpacking in fresh environments without
claiming compiler cache hits (opt-in host-mediated compiler result reuse is documented in
[`docs/rust-compiler-cache.md`](rust-compiler-cache.md); trusted warm Cargo build seeds cloned via
copy-on-write are documented in [`docs/rust-warm-seeds.md`](rust-warm-seeds.md)).

---

## 7. Focused Test Commands

```bash
# Protocol, runtime unit tests, daemon/CLI offline Rust tests (Podman not required)
cargo test --workspace
cargo test -p mitibox-daemon --test rust_offline_deps

# Live rootless Podman Rust integration tests (two fresh envs, git+registry offline build,
# mutation attempts, lockfile change, unrelated project denial, corruption rejection, budgets)
./profiles/rust-shell/build-local-profile.sh
cargo test -p mitibox-runtime --test rust_podman_integration -- --ignored --test-threads=1 --nocapture

# Regression check on existing Node Podman integration suite
cargo test -p mitibox-runtime --test podman_integration -- --ignored --test-threads=1 --nocapture
```
