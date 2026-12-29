# Rust build backends

`rust-shell` uses plain Cargo unless you select Prism Forge when creating the environment. The choice applies to that environment's `cargo` command. It does not depend on the host's `PATH`, change host Cargo, or enable Forge in any other project.

## Prepare the two files offline

Use the [Forge 0.2.4 Linux x86-64 release](https://github.com/0xtlt/forge/releases/tag/v0.2.4) and its **1.100.1** plugin, not the default plugin for Rust 1.101.0. Stage the files and the [Rust profile image](rust-offline-deps.md) locally first. Use local rootless Podman. The commands reject remote mode and require no online installer, `forge setup`, or daemon connection. The supported image has `1.100.1-x86_64-unknown-linux-gnu`, rustc commit `20ddd01716a87c0fcf06ae4752d85a4abc15bcdf`, and Cargo `1.100.1 (3acc79c0c 2026-11-05)`.

| File | Required SHA-256 |
| --- | --- |
| `forge` | `f982c54762543413cf9784b7291b111abfc2ea1e39a75e544b3251046317f450` |
| `backend/1.100.1/librustc_codegen_forge.so` | `0369abee353587acef0e7d22c306e2222a62a1e6b29951b8af8bcca628cde549` |

Use the daemon's absolute private state directory (mode `0700`, no symlinks) and the same digest-pinned image as `mitiboxd --rust-image`:

```sh
mitibox rust forge prepare --state-dir "$STATE" --image "$RUST_PINNED" \
  --binary "$FORGE_BIN" --backend "$FORGE_BACKEND"
mitibox rust forge verify --state-dir "$STATE" --image "$RUST_PINNED" --json
```

Preparation checks the files before executing anything from them. It publishes the two copies and a guest-only `cargo` launcher under `$STATE/rust-forge`. It does not replace an existing installation. Both commands check the image and run a small offline build in a disposable, capped Podman container. If the image check fails, the pinned files can remain staged; fix the image and repeat `verify`. A partial or modified installation fails verification. Stop affected environments and move the damaged directory aside before preparing again.

## Select or disable Forge

Use the same project authorization, immutable dependency bundle and locked snapshot as for [plain Cargo](rust-offline-deps.md). For example:

```sh
mitibox env create --profile rust-shell --snapshot "$SNAPSHOT" \
  --project demo-app --trust-boundary local-trusted --rust-bundle "$BUNDLE" \
  --rust-backend forge
mitibox env inspect "$ENV_ID" --json
```

| `--rust-backend` | API `rust.backend` | When Forge is absent or the toolchain is incompatible |
| --- | --- | --- |
| `cargo` (default) | `cargo` | Uses Cargo and LLVM. Never checks Forge. |
| `forge` | `forge` | Refuses creation. |
| `forge-or-cargo` | `forge_or_cargo` | Selects Cargo and records the LLVM fallback and reason. |

The decision is fixed at creation. To disable Forge, create a new environment with `--rust-backend cargo`. A retained target never switches compilers on resume. MitiBox verifies the files and tests the image before selecting Forge, then rechecks the pins at startup. Damaged installs, probe errors and project build failures do not trigger a retry with Cargo. Both Forge choices reject `--rust-compiler-cache` and existing Cargo-only warm seeds.

With Forge active, run `cargo build --offline --locked` normally. Only the sealed tool directory is mounted at `/mitibox/rust/forge`, read-only. Forge invokes the image's direct Cargo and rustc, with `FORGE_OFFLINE=1` and `FORGE_NO_LLVM_FALLBACK=1`. `/data/forge` (including its store) and `/data/cargo-target` are private and charged to the environment's disk budget. No user Forge home is mounted.

`rust.backend` in the environment detail reports the requested and active backend, toolchain, target, Forge compatibility, hashes and fallback. `llvm_fallback` describes **environment selection**, not a trace of every compiler invocation. Forge is itself a rustc wrapper. Its strict setting rejects fallback for target code; upstream still uses LLVM for build scripts and the prebuilt standard library. An interactive shell can explicitly run other tools. See the upstream [CLI](https://github.com/0xtlt/forge/blob/v0.2.4/docs/cli.md) and [architecture](https://github.com/0xtlt/forge/blob/v0.2.4/docs/architecture.md).

## Choose what to prewarm

For a small edit to a pinned base, [clone a warm target](rust-warm-seeds.md) with `mitibox rust seed build --rust-backend forge`. It includes the workspace, fingerprints and target, including incremental artifacts when enabled. Each candidate gets private copy-on-write edits. Its Forge home starts empty. Keep the seed until the last candidate is deleted.

For a fresh empty target with a private copy of compiled units, use `--forge-store` instead. Neither option imports a host Forge home.

## Prewarm and reuse compiled units

Use this only for snapshots you trust. The owner must approve the same project for [offline Rust](rust-offline-deps.md) and trusted development: start `mitiboxd` with `--rust-allow-project demo-app --rust-trust-boundary local-trusted --trusted-dev-project demo-app` alongside the image and state settings. For a daemon that `mitibox daemon` manages, use `mitibox daemon rust --allow demo-app --forge` instead. Project names are owner-assigned labels, not proof of source origin.

After preparing Forge and the dependency bundle, prewarm from a clean, locked checkout. `--forge-store` runs a single-use, quota-limited offline build, not a task's shell. Copy `manifest.seed_id` from its JSON into `SEED`. Use the same daemon state directory throughout.

```sh
mitibox rust seed build --forge-store --state-dir "$STATE" --image "$RUST_PINNED" \
  --source "$BASE" --project demo-app --trust-boundary local-trusted \
  --dep-bundle "$BUNDLE" --json

# Repeat with another edited snapshot to get an independent environment.
mitibox env create --profile rust-shell --snapshot "$SNAPSHOT" \
  --project demo-app --trusted-dev-project demo-app --trust-boundary local-trusted \
  --rust-bundle "$BUNDLE" --rust-backend forge --rust-warm-seed "$SEED" \
  --rust-warm-seed-mode require
mitibox env inspect "$ENV_ID" --json
```

Before publication a separate offline container runs the pinned `forge store verify --dry-run` against the sealed, read-only store. Only the Forge v2 units, blobs and key records are copied. The seed has no target, source tree, incremental packs, build logs or owner store. Each environment starts with its own empty target and a full writable copy under `/data/forge/store`. The daemon copies bytes into new files before mounting the private filesystem. Even if a task selects hardlinks instead of the default copy mode, those links can connect only its own files. Task writes never update the seed. Prewarm again from a trusted revision to add new results.

A source edit can reuse unchanged units. MitiBox checks the project, trust boundary, bundle, lockfile, Cargo manifests, toolchain configuration, image, target, Forge and plugin pins and canonical build settings. If using non-default flags, features, profile or Cargo arguments, pass the corresponding `--rust-target` and `--rust-*` settings at creation and use the matching build command in the guest. `RUSTFLAGS` is applied at startup. Build environment overrides, `forge-or-cargo`, CoW requirements and the mediated compiler cache cannot be combined with a Forge store seed.

`require` refuses a missing, disabled, incompatible or oversized seed. The default `fallback-to-private` starts cold in those cases and reports why in `rust.warm_seed.fallback_reason`. Bad integrity, wrong seed type and denied trust fail closed. Omit `--rust-warm-seed` to opt out, or disable all seed types with `mitiboxd --rust-disable-store warm-seeds`. Resume keeps the existing private files without copying again. Revoking either project grant blocks restart. If the daemon finds such a run still active during recovery, it blocks access but allows a verified stop.

### Measure reuse and reclaim space

- `rust.warm_seed.outcome=cloned` means the copy succeeded, **not** a compiler hit. Read the build's `forge:` line in the guest: `1 unit from the store …, 1 compiled` means one hit and one fresh compilation. Use `cargo build --offline --locked --explain-misses` for details and `cargo store status` for private store statistics. Target-fresh work need not invoke Forge at all. `build_report.hits` and `misses` in the prewarm JSON describe only that producer build; `reused_existing` means no new build was needed. MitiBox's mediated compiler counters remain separate.
- `seed_allocated_bytes` and `clone_initial_allocated_bytes` in `rust.warm_seed` describe the sealed payload and the new private files. The shared [cache budgets](rust-cache-storage.md) charge the seed once, including its manifest. Each private copy consumes its own writable disk budget; leave space for the target too.
- Cache status shows allocated, logical, pinned and reclaimable bytes. The active copy holds a lease. Once copied, the seed can be reclaimed even while the environment runs. Cleanup never removes a private copy, and restart does not need the original seed. Preview targeted removal, then repeat without `--dry-run` to reclaim it. For corruption, use `--mode corrupt-and-incomplete` instead, then prewarm again. Never edit or remove store files by hand.

```sh
mitibox rust seed inspect --state-dir "$STATE" --seed "$SEED" --json
mitibox cache status --store warm-seeds --project demo-app --json
mitibox cache cleanup --store warm-seeds --project demo-app --mode targeted --entry "$SEED" --dry-run
```

## Offline edit check

Use a disposable Rust profile container. `TEST_EXT4` must be an empty, writable scratch directory on ext4. `TEST_CARGO_HOME` must be a private scratch Cargo home with the workspace's locked registry inputs staged offline, not a user home. The tmpfs mounts hide the image's normal `/mitibox` and `/data` directories for the test only.

```sh
podman run --rm --pull=never --network=none --cpus=2 --memory=4g --pids-limit=256 \
  --userns=keep-id:uid=1000,gid=1000 --user=1000:1000 --cap-drop=all \
  --security-opt=no-new-privileges --tmpfs /mitibox:rw,exec,mode=1777,size=128m \
  --tmpfs /data:rw,exec,mode=1777,size=256m \
  -v "$FORGE_BIN:/inputs/forge:ro" -v "$FORGE_BACKEND:/inputs/backend:ro" \
  -v "$TEST_EXT4:/out:rw" -v "$TEST_CARGO_HOME:/cache:rw" -v "$PWD:/work:ro" -w /work \
  -e CARGO_HOME=/cache -e CARGO_TARGET_DIR=/tmp/tests "$RUST_PINNED" \
  cargo test --offline --locked -j2 -p mitibox-runtime --lib rust_forge \
  -- --include-ignored --test-threads=1 --nocapture
```

This checks staging, the guest launcher, flag invalidation, output comparison with fresh Cargo targets and rejection after plugin removal. On ext4 it also builds two divergent programs from a sealed unit seed, compares copy and hardlink inodes and forces writes to verify the first binary and seed stay unchanged. It does not measure startup time or test the daemon's quota mounts.

For the daemon and quota-backed path, use a dedicated Linux runner with both local profile images, `mitibox-quotafs`, and a matching host Rust toolchain. On that runner only, set `MITIBOX_TEST_FORGE_BIN` and `MITIBOX_TEST_FORGE_PLUGIN` to the two release files and run `cargo test -p mitibox-runtime --test rust_podman_integration two_fresh_rust_envs -- --ignored --test-threads=1`. The test uses Forge for environment A and Cargo for B, builds with vendored registry and Git dependencies, edits each project and resumes A. Without the opt-in inputs it tests two Cargo environments.
