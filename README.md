# MitiBox

MitiBox is a standalone local Linux development environment service, Rust client library, and CLI usable directly from a Linux terminal without installing Kithyard. Its core proof is running two independent copies of the same offline web app on port `3000`, editing them in separate terminals, serving simultaneous HTTP and WebSocket traffic without host port publishing, and stopping or deleting one without affecting the other or the original source tree.

---

## Install

From a verified, unpacked Linux bundle, run `./bin/mitibox daemon setup --bundle .` to preview installation and startup. Review the paths and image, then repeat the command with the printed `--approve` value. No source checkout, Rust tools or Kithyard are needed. See [`docs/install.md`](docs/install.md) for prerequisites, service controls, updates and recovery.

---

## Workspace Layout

- [`docs/install.md`](docs/install.md): Standalone bundle installation, existing-installation detection, rollback, and how to build a bundle.
- [`docs/doctor.md`](docs/doctor.md): The versioned `mitibox doctor --json` setup check: statuses, codes and steps.
- [`docs/api-v1.md`](docs/api-v1.md): Full versioned local API specification (`v1.5`, compatible with `v1.0` through `v1.4`), wire framing, capabilities, error codes, and downstream contract pinning without relative path dependencies.
- [`docs/runtime-podman.md`](docs/runtime-podman.md): Rootless Podman prerequisites, image preparation, Linux storage quota architecture, resource limits, data lifetime, and recovery semantics.
- [`docs/rust-offline-deps.md`](docs/rust-offline-deps.md): Opt-in offline Rust profile, immutable vendored Cargo dependency preparation, policy scoping, and separate reuse reporting.
- [`docs/rust-forge.md`](docs/rust-forge.md): Prepare pinned Prism Forge tools offline and prewarm compiled units for independent trusted environments. Plain Cargo remains the default.
- [`docs/rust-compiler-cache.md`](docs/rust-compiler-cache.md): Opt-in host-mediated read-only Rust compiler result cache (`mediated_rustc_v1`), `mbx` evaluation, trust/HMAC boundary, and test results.
- [`docs/rust-warm-seeds.md`](docs/rust-warm-seeds.md): Opt-in trusted Cargo and Forge target seeds, rootless CoW proof (`FICLONE` vs kernel `overlayfs` + overlay-aware `mitibox-quotafs`), validation matrix, and measured disk/compile results.
- [`docs/rust-cache-storage.md`](docs/rust-cache-storage.md): Opt-in bounded Rust cache governance across dependency, compiler, and warm-seed stores (shared-block accounting, global/per-project budgets, reservations, active pin protection, disabling, and recovery).
- [`docs/rust-benchmark.md`](docs/rust-benchmark.md): Reproducible opt-in Rust build benchmark harness and guide comparing cold, dependency-only, compiler-cache, copy-on-write warm-seed, combined, and warm-private builds on a pinned disposable Kithyard source export.
- [`profiles/node-shell/`](profiles/node-shell/): Reproducible shell + Node web OCI profile (`Containerfile` template and offline `build-local-profile.sh`).
- [`profiles/rust-shell/`](profiles/rust-shell/): Opt-in reproducible offline Rust OCI profile (`Containerfile` and digest-pinned `build-local-profile.sh`).
- [`examples/offline-node-web/`](examples/offline-node-web/): Self-contained offline Node.js HTTP + WebSocket + TCP half-close example project and offline dependency prep instructions.
- [`examples/offline-rust-app/`](examples/offline-rust-app/): Minimal offline Rust app template and dependency preparation guide.
- [`fixtures/protocol/v1/`](fixtures/protocol/v1/): Versioned golden JSON contract fixtures (`manifest.json`, `client_compatibility.json`, `version_mismatch.json`, `malformed_inputs.json`, `duplicate_requests.json`, `shell_pty_sessions.json`, `service_streams.json`, `snapshot_management.json`).
- [`fixtures/doctor/v1/`](fixtures/doctor/v1/): One golden `mitibox doctor --json` report per setup problem.
- [`fixtures/daemon/v1/`](fixtures/daemon/v1/): Launcher examples of `mitibox daemon --json` status, approval and rollback reports.
- [`fixtures/rust-warm-seed/`](fixtures/rust-warm-seed/): Self-contained multi-crate Rust regression fixture (local path crate, build script file/env tracking, removable module) for warm seed CoW tests.
- [`scripts/package-bundle.sh`](scripts/package-bundle.sh): Reproducible standalone bundle with static binaries, pinned profile images, checksums and `install.sh` (nothing is published).
- [`scripts/package-client.sh`](scripts/package-client.sh): Reproducible local packaging script producing versioned `.crate` archives, an offline Cargo directory-source bundle, `fixtures/protocol/v1/`, and `SHA256SUMS` (no external publishing, zero relative path dependencies).

---

## Prerequisites & Image Preparation

### Host Prerequisites (Rootless Podman Mode)
Run `mitibox doctor` to check all of these and get the next step for anything missing. It works before the daemon has started.

`mitiboxd` verifies every runtime prerequisite during preflight and fails explicitly with `runtime_unavailable` if any control is missing (never falling back to the host):

1. **Linux kernel >= 4.18** with unprivileged user-namespace FUSE support and read/write `/dev/fuse`.
2. **Local rootless Podman** (`host.security.rootless == true`, `host.serviceIsRemote == false`) with `crun`.
3. **Subordinate UID/GID ranges** configured in `/etc/subuid` and `/etc/subgid` (`size > 1`).
4. **cgroup v2** with delegated `cpu`, `memory`, and `pids` controllers.
5. **Private `0700` directories** for daemon state (`--state-dir`, default `$XDG_DATA_HOME/mitibox` or `$HOME/.local/share/mitibox`) and Unix socket (`--socket`, default `$XDG_RUNTIME_DIR/mitibox/mitiboxd.sock`).
6. **Workspace binaries built together** (`cargo build --workspace` builds `mitiboxd`, `mitibox`, and `mitibox-quotafs`; Rust >= `1.80`).

### Preparing the Pinned OCI Profile Image
MitiBox enforces `--pull=never` and requires an exact `<repo>@sha256:<64-hex>` image digest (bare tags such as `:latest` are rejected).

Build the offline reproducible shell + Node profile locally (zero network pulls):

```bash
PINNED="$(./profiles/node-shell/build-local-profile.sh | awk '/pinned:/ {print $2}')"
echo "$PINNED"
```

For upstream digest-pinned builds, see [`profiles/node-shell/Containerfile`](profiles/node-shell/Containerfile). For offline project dependency preparation, see [`examples/offline-node-web/README.md`](examples/offline-node-web/README.md).

---

## Running Locally & Standalone CLI Workflow

### 1. Start the Daemon (Rootless Podman)

```bash
cargo build --workspace
PINNED="$(./profiles/node-shell/build-local-profile.sh | awk '/pinned:/ {print $2}')"
./target/debug/mitiboxd \
  --image "$PINNED" \
  --state-dir "$HOME/.local/share/mitibox" \
  --socket "$XDG_RUNTIME_DIR/mitibox/mitiboxd.sock"
```

### 2. Use the Standalone CLI (`mitibox`)

Inspect daemon health and capabilities:

```bash
mitibox status
mitibox capabilities
```

Create two independent copies of one local offline project (packed client-side into an immutable `mitibox.snapshot.v1` archive; **the source directory is never bind-mounted**):

```bash
# Option A: pack & import directly on `env create --from-dir`
mitibox env create \
  --from-dir ./examples/offline-node-web \
  --name copy-a \
  --service web:3000 \
  --cpu-millicores 500 --memory-mib 128 --pids-max 64 --writable-disk-mib 64

# Option B: import once and reuse the snapshot ID for additional copies
SNAP_ID="$(mitibox snapshot import ./examples/offline-node-web --from-dir --json | jq -r .snapshot.snapshot_id)"
mitibox env create --snapshot "$SNAP_ID" --name copy-b --service web:3000
```

Manage environment lifecycle:

```bash
mitibox env list
mitibox env inspect <env_id>
mitibox env start <env_id>
mitibox env stop <env_id> --generation 1
mitibox env resume <env_id>                           # starts a new run generation, retains files
mitibox env delete <env_id> --confirm <env_id>        # requires stopped state + exact confirmation
```

Manage interactive container PTY shells (never falls back to a host shell):

```bash
mitibox shell open <env_id>                           # interactive PTY (press Ctrl-] to detach)
mitibox shell open <env_id> --detach                  # create detached shell and print shell_id
mitibox shell attach <env_id> <shell_id> --replay-bytes 8192
mitibox shell attach <env_id> <shell_id> --read-only  # observe without writer conflict
mitibox shell resize <env_id> <shell_id> --cols 120 --rows 40
mitibox shell signal <env_id> <shell_id> interrupt    # interrupt | terminate | hangup
mitibox shell detach <env_id> <shell_id>
mitibox shell close <env_id> <shell_id>
```

Inspect and access private internal loopback services (**zero host TCP listeners or published ports**):

```bash
mitibox service list <env_id>
mitibox service inspect <env_id> --name web
mitibox service http <env_id> --name web --path /
mitibox service http <env_id> --name web --method POST --path /echo --body 'hello'
mitibox service ws <env_id> --name web --path /ws --send 'hello-ws'
printf 'payload' | mitibox service connect <env_id> --port 3001
```

Before warming a Rust project, [check disk space and project limits](docs/rust-cache-storage.md#plan-a-rust-build) with `mitibox rust preflight`. It suggests settings without changing budgets or deleting data.

Inspect and reclaim opt-in Rust cache storage safely (respects active pins and never deletes private source or retained environment data):

```bash
mitibox cache status
mitibox cache cleanup --mode inactive-over-budget --dry-run
mitibox cache cleanup --mode corrupt-and-incomplete
mitibox cache status --offline --state-dir "$HOME/.local/share/mitibox"
```

List stored snapshots and delete the ones you no longer need. Cleanup only considers the IDs you name, and MitiBox never deletes snapshots on its own:

```bash
mitibox snapshot list
mitibox snapshot cleanup --snapshot "$SNAP_ID" --dry-run
mitibox snapshot cleanup --snapshot "$SNAP_ID" --confirm "$CONFIRMATION"
```

1. Run `snapshot list`. Each entry shows its digest, allocated bytes, any known projects, environments and Rust seeds, and whether it is eligible for cleanup or why it is protected.
2. Run `snapshot cleanup` with `--dry-run` and 1 to 128 different `--snapshot` IDs. It lists the eligible and protected snapshots, and prints a confirmation value if any are eligible. Nothing is deleted.
3. Set `CONFIRMATION` to the value you reviewed. Run the command again with the same IDs, replacing `--dry-run` with `--confirm` and that value. If the set of eligible snapshots has changed, the command fails with `conflict`; run a new dry run.

A snapshot is protected while an environment uses it, while it is being imported or used to create an environment, while a Rust seed depends on it, or while its ownership is uncertain. To be able to retry a confirmed cleanup, for example after a lost connection, pass `--op-id` on the first run and reuse it. A completed cleanup replays its original result without deleting anything more. The byte count measures allocation removed from the snapshot store; filesystem snapshots or external clones can still hold shared blocks. If interrupted mid-deletion, list the remaining IDs and confirm a new preview.

Every control-plane, inspect, HTTP, and WebSocket subcommand accepts `--json` for scripting and `--socket <path>` / `MITIBOX_SOCKET` to target a specific daemon socket. Run `mitibox --help`, `mitibox env --help`, `mitibox shell --help`, `mitibox service --help`, `mitibox cache --help`, or `mitibox snapshot --help` for full usage.

### Trusted development (optional)

The default remains standard startup. To allow faster startup for a project, add `--trusted-dev-project demo` to the **daemon** command above. Repeat the flag for each allowed project. Then request it when creating a new copy:

```bash
mitibox capabilities
mitibox env create --from-dir ./examples/offline-node-web --trusted-dev-project demo
mitibox env start <env_id>
mitibox shell open <env_id> --detach
mitibox env inspect <env_id> --json
```

Use the same ID for `--project` on a Rust copy. The Rust image, dependency policy, trust boundary and cache budgets still apply. Project IDs are names chosen by the local owner, not proof of a snapshot's origin. Only allow IDs for workloads you trust. A project file cannot enable this mode.

Omit the create flag for a standard copy. To revoke permission, restart `mitiboxd` without that project's flag. New trusted requests for it fail. Running copies are not changed; a previously trusted copy resumes with standard startup and reports `project_not_authorized`. No environment is converted or deleted.

Trusted startup reuses a digest-checked snapshot index and a single Podman inspection. It does **not** bypass the hard disk quota, share writable directories or skip Rust input checks on resume. See [development diagnostics](docs/api-v1.md#34-trusted-development) for timing boundaries and enforcement details.

### Running Against the Fake Runtime (No Podman Required)

```bash
mkdir -m 0700 -p /tmp/mitibox-dev
cargo run -p mitibox-daemon --bin mitiboxd -- --fake-runtime --socket /tmp/mitibox-dev/mitiboxd.sock
cargo run -p mitibox-cli --bin mitibox -- --socket /tmp/mitibox-dev/mitiboxd.sock status
```

---

## Resource Limits, Data Lifetime & Recovery

- **Per-environment resource limits** (`mitibox env create` flags, enforced by cgroup v2 and `mitibox-quotafs`):
  - `--cpu-millicores` (`100..=16000`, default `1000`)
  - `--memory-mib` (`64..=32768`, default `512`, swap disabled: `--memory-swap == --memory`)
  - `--pids-max` (`16..=4096`, default `256`)
  - `--writable-disk-mib` (`64..=65536`, default `2048`, exact combined cap across `--read-only` rootfs + bounded `/tmp`, `/run`, `/dev/shm` tmpfs + FUSE3-enforced persistent `/workspace`, `/home/mitibox`, `/data`)
  - `--max-shells` (`1..=16`, default `4`), `--max-service-streams` (`1..=64`, default `16`)
- **Host-wide capacity limits** (`mitiboxd` flags: `--max-running-envs`, `--max-total-cpu-millicores`, `--max-total-memory-mib`, `--max-total-pids`, `--max-total-writable-disk-mib`): reserved atomically before start and released only after verified container exit.
- **Data lifetime**:
  - Snapshots (`snap_*`) are immutable archives copied into private environment storage at creation time; original host source directories are never mounted or modified.
  - Persistent directories (`/workspace`, `/home/mitibox`, `/data`) survive `env stop`, `env resume`, and `mitiboxd` restarts; ephemeral mounts (`/tmp`, `/run`, `/dev/shm`) reset on every new run generation.
  - Only `mitibox env delete <env_id> --confirm <env_id>` on a `stopped` environment permanently removes its private storage (and never touches siblings or unrelated containers).
- **Recovery & stale-attachment safety**:
  - Client socket disconnects never stop running environments or container PTYs.
  - `mitiboxd` persists lifecycle state atomically to `<state_dir>/daemon/state.json`. On graceful shutdown or crash restart, running containers and persistent `mitibox-quotafs` mounts stay alive and are reconciled and adopted on startup (daemon-held interactive PTY bridges close on daemon shutdown; detached session processes inside the container stay up).
  - Stopping or resuming advances `run_generation` and immediately invalidates all prior shell and service attachments. Stale-generation requests are explicitly rejected with `stale_generation`, and lost/exited shells are reported explicitly (`shell_lost`) rather than silently replaced.
  - Ambiguous ownership or tampered storage moves an environment to `uncertain { reason }`, blocks destructive operations, preserves unrelated containers untouched, and surfaces concrete recovery guidance in `mitibox env inspect <env_id>`.

See [docs/runtime-podman.md](docs/runtime-podman.md) for the full runtime and recovery specification.

---

## Trusted-Development Boundary

MitiBox is designed for **trusted local development workloads**:
- Containers share the host Linux kernel; MitiBox is **not** a hostile-code VM or multi-tenant sandbox.
- Missing isolation or quota controls prevent startup (`runtime_unavailable`) instead of falling back to host shell execution or host loopback networking.
- Source trees, `$HOME`, host caches, Git checkouts, `podman.sock`, and SSH agent sockets are never mounted into containers.
- `mitiboxd` and `mitibox` open **zero** inbound TCP listeners, publish **zero** host ports, and create **zero** public links.
- MitiBox is standalone and independent of Kithyard: it has no Kithyard crate dependencies and does not implement remote access, agent scheduling, desktop streaming, or additional runtime backends.

---

## Downstream Client Packaging (No Relative Path Dependencies)

Downstream Rust or non-Rust consumers must not depend on a sibling checkout path such as `path = "../mitibox/crates/mitibox-client"`. Build a reproducible local bundle (never published externally) with:

```bash
./scripts/package-client.sh
```

This creates `dist/mitibox-client-v0.1.0/` containing:
- `crates/mitibox-protocol-0.1.0.crate` and `crates/mitibox-client-0.1.0.crate` (verified to contain zero `path` dependencies)
- `directory-source/` (unpacked Cargo directory-source entries with `.cargo-checksum.json` for offline pinning via `mitibox-client = "=0.1.0"`)
- `fixtures/protocol/v1/` (versioned wire contract fixtures and `manifest.json`)
- `SHA256SUMS`

See [docs/api-v1.md](docs/api-v1.md#8-pinning-the-contract-from-a-downstream-client-without-a-sibling-checkout) for Cargo directory-source, pinned Git tag/rev, and fixture consumption recipes.

---

## Focused Test Commands (Fake Runtime vs Live Rootless Podman)

Fake-runtime tests and live rootless Podman tests are strictly separated. Missing Podman/cgroup/FUSE prerequisites are a reported gap when running the `--ignored` suites, never a silent pass. No shared-host load generation is included.

### 1. Fake-Runtime & Unit Suites (Podman Not Required)

```bash
# Full non-ignored workspace suite (FakeRuntime, protocol, snapshot, daemon recovery, PTY, services, CLI)
cargo test --workspace

# Focused commands by concern:
cargo test -p mitibox-protocol                                  # Wire framing, opaque IDs, version negotiation
cargo test -p mitibox-runtime                                   # Snapshot bounds, quota tracker, netns/PTY unit tests
cargo test -p mitibox-daemon --lib                              # Private Unix socket perms, SO_PEERCRED, state store
cargo test -p mitibox-daemon --test protocol_fixtures           # Golden v1 fixtures & contract manifest
cargo test -p mitibox-daemon --test lifecycle_recovery          # Durable transitions, capacity, crash reconciliation
cargo test -p mitibox-daemon --test service_streams             # Private service streams, HTTP/WS, half-close, bounds
cargo test -p mitibox-daemon --test shell_pty                   # Resumable PTYs, single-writer, replay, backpressure
cargo test -p mitibox-daemon --test rust_offline_deps           # Opt-in offline Rust policy, lockfile, and reuse reports
cargo test -p mitibox-daemon --test rust_compiler_cache         # Opt-in mediated compiler cache capability and reporting
cargo test -p mitibox-runtime --test rust_compiler_cache_host   # Real-Cargo host compiler cache reuse, isolation & rejection
cargo test -p mitibox-daemon --test rust_warm_seeds             # Opt-in warm Cargo seed trust, policy, fallback, and refusal rules
cargo test -p mitibox-runtime --test rust_cache_storage         # Bounded Rust cache budgets, pins, concurrency, crash recovery, versions
cargo test -p mitibox-daemon --test rust_cache_governance       # Local API cache status/cleanup, restart reconciliation, disabled stores
cargo test -p mitibox-cli --test cli_smoke                      # Standalone CLI help, lifecycle, snapshots, shell, service, cache, errors
cargo test -p mitibox-cli doctor                                # Setup check verdicts and golden reports
cargo test -p mitibox-cli --test doctor_install                 # Bundle install, repair, rollback and doctor in a disposable home
cargo clippy --workspace --all-targets -- -D warnings           # Strict lint check
```

### 2. Live Rootless Podman Suites (Requires Host Prerequisites & Pinned Profile Image)

```bash
# Build workspace binaries and offline pinned profile image first:
./profiles/node-shell/build-local-profile.sh
cargo build --workspace

# First use of a packaged bundle in a disposable home with disposable Podman storage:
./scripts/package-bundle.sh
./scripts/verify-bundle.sh dist/mitibox-0.1.0-x86_64-linux.tar.gz

# Disposable standalone CLI end-to-end journey (two port-3000 copies, HTTP/WS, shells, restart, stale refusal, cleanup):
cargo test -p mitibox-cli --test podman_e2e_journey -- --ignored --test-threads=1 --nocapture

# Runtime rootless Podman integration suite (isolation, cgroup v2 + FUSE3 quota, crash recovery, PTYs, netns streams):
cargo test -p mitibox-runtime --test podman_integration -- --ignored --test-threads=1 --nocapture

# Opt-in offline Rust rootless Podman suite (two fresh envs, git+registry offline build, mutation/lockfile/policy/budgets):
./profiles/rust-shell/build-local-profile.sh
cargo test -p mitibox-runtime --test rust_podman_integration -- --ignored --test-threads=1 --nocapture

# Opt-in mediated Rust compiler cache rootless Podman E2E suite:
cargo test -p mitibox-runtime --test rust_compiler_cache_podman -- --ignored --test-threads=1 --nocapture

# Opt-in trusted warm Cargo seed CoW suite (unchanged, edit, deletion, build script, toolchain, isolation, quota, unsupported CoW):
cargo test -p mitibox-runtime --test rust_warm_seed_podman_integration -- --ignored --test-threads=1 --nocapture
```
