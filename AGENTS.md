# AGENTS.md

Technical reference, invariants, architecture map, and verification commands for coding agents and contributors working in the MitiBox repository.

---

## 1. Architecture & Workspace Overview

MitiBox is a standalone local Linux development environment service, Rust client library, and CLI (`edition = "2021"`, MSRV `rust-version = "1.80"`).

### Workspace Crates & Binaries

| Crate | Role |
| --- | --- |
| `crates/mitibox-protocol` | Versioned wire protocol (`v1.5`, backward-compatible with `v1.0`–`v1.4`), framing, opaque IDs (`snap_*`, `env_*`, etc.), capabilities, error codes. |
| `crates/mitibox-runtime` | Rootless Podman runtime integration, `FakeRuntime`, snapshot packing (`mitibox.snapshot.v1`), `mitibox-quotafs` FUSE3 quota filesystem, netns service streaming, PTY management, Rust offline/compiler-cache/warm-seed/cache-storage engines. |
| `crates/mitibox-daemon` | `mitiboxd` daemon: private Unix socket listener (`SO_PEERCRED`), atomic state persistence, capacity reservations, lifecycle & crash recovery, snapshot/cache governance. |
| `crates/mitibox-client` | Standalone Rust client library (must stay publishable/packagable without sibling `path` dependencies). |
| `crates/mitibox-cli` | `mitibox` CLI: environment/shell/service/snapshot/cache/rust commands, `mitibox doctor`, and per-user `mitibox daemon` lifecycle manager (`mitibox.daemon.v1`). |

Building `cargo build --workspace` produces all three coordinated binaries together: `mitiboxd`, `mitibox`, and `mitibox-quotafs`.

---

## 2. Hard Invariants & Boundaries

Respect these invariants in all changes—never weaken or bypass them:

1. **Standalone boundary**:
   - Zero Kithyard crate dependencies.
   - Do not add remote access, agent scheduling, desktop streaming, or additional runtime backends.
2. **Fail-closed runtime preflight**:
   - `mitiboxd` verifies all host prerequisites at preflight and fails explicitly with `runtime_unavailable` if any control is missing.
   - Never silently fall back to host shell execution, host loopback networking, or unquoted storage.
   - Host requirements: Linux kernel `>= 4.18` with unprivileged userns FUSE + R/W `/dev/fuse`, local rootless Podman (`host.security.rootless == true`, `host.serviceIsRemote == false`) with `crun`, `/etc/subuid` & `/etc/subgid` (`size > 1`), cgroup v2 with delegated `cpu`/`memory`/`pids`, and private `0700` state & socket directories.
3. **Strict image digest pinning & zero network pulls**:
   - Always enforce `--pull=never`.
   - Require exact `<repo>@sha256:<64-hex>` image digests; reject bare tags such as `:latest`.
4. **Isolation & zero host exposure**:
   - Trusted-development boundary: containers share the host Linux kernel (not a hostile-code VM), but host source trees, `$HOME`, host caches, Git checkouts, `podman.sock`, and SSH agent sockets are **never** bind-mounted into containers.
   - `mitiboxd` and `mitibox` open **zero** inbound TCP listeners, publish **zero** host ports, and create **zero** public links.
   - Daemon state (`--state-dir`, default `$XDG_DATA_HOME/mitibox` or `~/.local/share/mitibox`) and Unix socket (`--socket`, default `$XDG_RUNTIME_DIR/mitibox/mitiboxd.sock`) require `0700` directories and `SO_PEERCRED` peer checks.
5. **Resource limits & capacity accounting**:
   - Per-environment limits (enforced via cgroup v2 and `mitibox-quotafs`):
     - `--cpu-millicores`: `100..=16000` (default `1000`)
     - `--memory-mib`: `64..=32768` (default `512`, swap disabled: `--memory-swap == --memory`)
     - `--pids-max`: `16..=4096` (default `256`)
     - `--writable-disk-mib`: `64..=65536` (default `2048`) — exact combined cap across `--read-only` rootfs + bounded `/tmp`, `/run`, `/dev/shm` tmpfs + FUSE3-enforced persistent `/workspace`, `/home/mitibox`, `/data`
     - `--max-shells`: `1..=16` (default `4`); `--max-service-streams`: `1..=64` (default `16`)
   - Host-wide daemon limits (`--max-running-envs`, `--max-total-cpu-millicores`, `--max-total-memory-mib`, `--max-total-pids`, `--max-total-writable-disk-mib`) are reserved atomically before start and released **only after verified container exit**.
6. **Data lifetime, generations & recovery**:
   - Snapshots (`snap_*`, `mitibox.snapshot.v1`) are immutable archives copied into private environment storage at creation time.
   - Persistent dirs (`/workspace`, `/home/mitibox`, `/data`) survive `env stop`, `env resume`, and `mitiboxd` restarts; ephemeral mounts (`/tmp`, `/run`, `/dev/shm`) reset on every new `run_generation`.
   - Only `env delete <env_id> --confirm <env_id>` on a `stopped` environment deletes its private storage (never touches siblings or unrelated containers).
   - Client disconnects never stop running environments or container PTYs.
   - `mitiboxd` persists lifecycle state atomically to `<state_dir>/daemon/state.json`. On restart, running containers and persistent `mitibox-quotafs` mounts stay alive and are reconciled/adopted (daemon-held PTY bridges close on shutdown; detached in-container session processes stay up).
   - Stopping or resuming advances `run_generation` and invalidates prior shell/service attachments: stale-generation requests return `stale_generation`; exited/lost shells report `shell_lost` explicitly instead of silently replacing them.
   - Ambiguous ownership or tampered storage transitions an environment to `uncertain { reason }`, blocks destructive operations, preserves unrelated containers, and surfaces recovery guidance via `env inspect`.
7. **Snapshot cleanup & protection**:
   - MitiBox never deletes snapshots automatically. Cleanup only considers explicitly named IDs (`1..=128` unique IDs), requires `--dry-run` preview + matching `--confirm` token, and fails with `conflict` if the eligible set changes between preview and confirm.
   - Protected while referenced by any environment, active import/create, Rust warm seed, or uncertain ownership.
   - Idempotent retry via `--op-id` replays the original receipt without deleting additional data.
8. **Trusted-development fast startup (`--trusted-dev-project`)**:
   - Opt-in only via daemon CLI flag `--trusted-dev-project <id>` (never controllable by project files).
   - Reuses a digest-checked snapshot index and single Podman inspection, but **never** bypasses hard disk quotas, shares writable directories, or skips Rust input checks on resume.
   - Revoking the daemon flag prevents new trusted requests and causes previously trusted environments to resume with standard startup reporting `project_not_authorized` (never converts or deletes environments).
9. **Wire & launcher contracts**:
   - Protocol `v1.5` must remain compatible with `v1.0`–`v1.4` and covered by golden fixtures in `fixtures/protocol/v1/`.
   - `mitibox daemon --json` implements `mitibox.daemon.v1` (golden fixtures in `fixtures/daemon/v1/`): preview returns an opaque `approval` hash; never auto-approve changed plans; `install.sh` and managed `daemon` updates must not be mixed.
   - `mitibox doctor --json` golden reports live in `fixtures/doctor/v1/`.

---

## 3. Repository Map & Authoritative Specs

### Design & Specification Docs (`docs/`)
- [`docs/api-v1.md`](docs/api-v1.md) — Local API spec (`v1.5`), wire framing, capabilities, error codes, trusted-dev diagnostics (`#34-trusted-development`), and downstream client pinning without relative path dependencies.
- [`docs/runtime-podman.md`](docs/runtime-podman.md) — Rootless Podman prerequisites, image preparation, Linux storage quota architecture, resource limits, data lifetime, and crash recovery semantics.
- [`docs/install.md`](docs/install.md) — Standalone bundle installation, `mitibox.daemon.v1` launcher contract, existing-installation detection, rollback, and bundle building.
- [`docs/doctor.md`](docs/doctor.md) — Versioned `mitibox doctor --json` setup check: statuses, codes, and remediation steps.
- [`docs/rust-offline-deps.md`](docs/rust-offline-deps.md) — Opt-in offline Rust profile, immutable vendored Cargo dependency prep, policy scoping, and reuse reporting.
- [`docs/rust-forge.md`](docs/rust-forge.md) — Pinned Prism Forge offline tool prep and compiled unit prewarming (plain Cargo remains default).
- [`docs/rust-compiler-cache.md`](docs/rust-compiler-cache.md) — Opt-in host-mediated read-only Rust compiler result cache (`mediated_rustc_v1`), `mbx` evaluation, trust/HMAC boundary, and test results.
- [`docs/rust-warm-seeds.md`](docs/rust-warm-seeds.md) — Opt-in trusted Cargo and Forge target seeds, rootless CoW proof (`FICLONE` vs kernel `overlayfs` + overlay-aware `mitibox-quotafs`), validation matrix, and measured results.
- [`docs/rust-cache-storage.md`](docs/rust-cache-storage.md) — Opt-in bounded Rust cache governance across dependency, compiler, and warm-seed stores (shared-block accounting, global/per-project budgets, reservations, active pin protection, `mitibox rust preflight`, disabling, and recovery).
- [`docs/rust-benchmark.md`](docs/rust-benchmark.md) & [`docs/rust-runtime-runner.md`](docs/rust-runtime-runner.md) — Build-only Cargo/Forge comparison on a pinned Kithyard export and native VM runner procedure.

### Profiles, Examples, Fixtures & Scripts
- `profiles/node-shell/` — Offline reproducible shell + Node OCI profile (`Containerfile`, `build-local-profile.sh`).
- `profiles/rust-shell/` — Opt-in offline reproducible Rust OCI profile (`Containerfile`, digest-pinned `build-local-profile.sh`).
- `examples/offline-node-web/` — Self-contained offline Node.js HTTP + WebSocket + TCP half-close example & dependency prep guide.
- `examples/offline-rust-app/` — Minimal offline Rust app template & dependency prep guide.
- `fixtures/protocol/v1/` — Golden wire JSON contract fixtures (`manifest.json`, `client_compatibility.json`, `version_mismatch.json`, `malformed_inputs.json`, `duplicate_requests.json`, `shell_pty_sessions.json`, `service_streams.json`, `snapshot_management.json`).
- `fixtures/doctor/v1/` — Golden `mitibox doctor --json` reports per setup problem.
- `fixtures/daemon/v1/` — Golden `mitibox daemon --json` status, approval, and rollback reports.
- `fixtures/rust-warm-seed/` — Multi-crate Rust regression fixture (local path crate, build script file/env tracking, removable module) for warm-seed CoW tests.
- `scripts/package-bundle.sh` & `scripts/verify-bundle.sh` — Reproducible standalone Linux bundle builder & verifier (static binaries, pinned profile images, checksums, `install.sh`; nothing published externally).
- `scripts/package-client.sh` — Reproducible local downstream client package builder producing `dist/mitibox-client-v0.1.0/` (`.crate` archives with zero `path` deps, offline Cargo `directory-source/`, `fixtures/protocol/v1/`, `SHA256SUMS`).
- `scripts/test-*.py` — Python tests for the daemon manager, systemd user service, and Rust benchmark/runtime harness scripts.

---

## 4. Local Development & Packaging Workflows

### Run Against `FakeRuntime` (No Podman Required)

```bash
mkdir -m 0700 -p /tmp/mitibox-dev
cargo run -p mitibox-daemon --bin mitiboxd -- --fake-runtime --socket /tmp/mitibox-dev/mitiboxd.sock
cargo run -p mitibox-cli --bin mitibox -- --socket /tmp/mitibox-dev/mitiboxd.sock status
```

### Build Offline Pinned Profile Images (Zero Network Pulls)

```bash
PINNED_NODE="$(./profiles/node-shell/build-local-profile.sh | awk '/pinned:/ {print $2}')"
PINNED_RUST="$(./profiles/rust-shell/build-local-profile.sh | awk '/pinned:/ {print $2}')"
```

### Package Downstream Client (No Relative Path Dependencies)

Downstream Rust or non-Rust consumers must not depend on `path = "../mitibox/crates/mitibox-client"`. Build the local offline bundle with:

```bash
./scripts/package-client.sh
```

Output (`dist/mitibox-client-v0.1.0/`):
- `crates/mitibox-protocol-0.1.0.crate` and `crates/mitibox-client-0.1.0.crate` (verified zero `path` deps)
- `directory-source/` (unpacked Cargo directory-source entries + `.cargo-checksum.json` for `mitibox-client = "=0.1.0"`)
- `fixtures/protocol/v1/` and `SHA256SUMS`

### Package & Verify Standalone Release Bundle

```bash
./scripts/package-bundle.sh
./scripts/verify-bundle.sh dist/mitibox-0.1.0-x86_64-linux.tar.gz
```

---

## 5. Testing & Verification

Fake-runtime/unit tests and live rootless Podman tests (`--ignored`) are **strictly separated**:
- Missing Podman/cgroup/FUSE prerequisites when running `--ignored` suites are a reported gap, never a silent pass.
- Run `--ignored` Podman suites with `--test-threads=1`.
- Never add shared-host load generation to tests.

### 1. Unit, Fake-Runtime & Lint Suites (No Podman Required)

```bash
# Full non-ignored workspace suite
cargo test --workspace

# Strict clippy check
cargo clippy --workspace --all-targets -- -D warnings

# Focused test targets by subsystem:
cargo test -p mitibox-protocol                                  # Wire framing, opaque IDs, version negotiation
cargo test -p mitibox-runtime                                   # Snapshot bounds, quota tracker, netns/PTY unit tests
cargo test -p mitibox-runtime --test rust_compiler_cache_host   # Real-Cargo host compiler cache reuse, isolation & rejection
cargo test -p mitibox-runtime --test rust_cache_storage         # Bounded Rust cache budgets, pins, concurrency, crash recovery, versions
cargo test -p mitibox-daemon --lib                              # Private Unix socket perms, SO_PEERCRED, state store
cargo test -p mitibox-daemon --test protocol_fixtures           # Golden v1 fixtures & contract manifest
cargo test -p mitibox-daemon --test lifecycle_recovery          # Durable transitions, capacity, crash reconciliation
cargo test -p mitibox-daemon --test service_streams             # Private service streams, HTTP/WS, half-close, bounds
cargo test -p mitibox-daemon --test shell_pty                   # Resumable PTYs, single-writer, replay, backpressure
cargo test -p mitibox-daemon --test snapshot_retention          # Snapshot listing, protection rules, dry-run/confirm, op-id replay
cargo test -p mitibox-daemon --test rust_offline_deps           # Opt-in offline Rust policy, lockfile, and reuse reports
cargo test -p mitibox-daemon --test rust_compiler_cache         # Opt-in mediated compiler cache capability and reporting
cargo test -p mitibox-daemon --test rust_warm_seeds             # Opt-in warm Cargo seed trust, policy, fallback, and refusal rules
cargo test -p mitibox-daemon --test rust_cache_governance       # Local API cache status/cleanup, restart reconciliation, disabled stores
cargo test -p mitibox-cli --test cli_smoke                      # Standalone CLI help, lifecycle, snapshots, shell, service, cache, errors
cargo test -p mitibox-cli doctor                                # Setup check verdicts and golden reports
cargo test -p mitibox-cli --test doctor_install                 # Bundle install, repair, rollback and doctor in a disposable home
cargo test -p mitibox-cli --test forge                          # Prism Forge CLI & seed build validation
```

### 2. Live Rootless Podman Suites (Requires Host Prerequisites & Pinned Profile Images)

```bash
# Build workspace binaries and offline pinned node profile image first:
./profiles/node-shell/build-local-profile.sh
cargo build --workspace

# Standalone CLI E2E journey (two port-3000 copies, HTTP/WS, shells, restart, stale refusal, cleanup):
cargo test -p mitibox-cli --test podman_e2e_journey -- --ignored --test-threads=1 --nocapture

# Runtime rootless Podman integration (isolation, cgroup v2 + FUSE3 quota, crash recovery, PTYs, netns streams):
cargo test -p mitibox-runtime --test podman_integration -- --ignored --test-threads=1 --nocapture

# Opt-in offline Rust rootless Podman suite (build rust-shell image first):
./profiles/rust-shell/build-local-profile.sh
cargo test -p mitibox-runtime --test rust_podman_integration -- --ignored --test-threads=1 --nocapture

# Opt-in mediated Rust compiler cache rootless Podman E2E suite:
cargo test -p mitibox-runtime --test rust_compiler_cache_podman -- --ignored --test-threads=1 --nocapture

# Opt-in trusted warm Cargo seed CoW suite (unchanged, edit, deletion, build script, toolchain, isolation, quota, unsupported CoW):
cargo test -p mitibox-runtime --test rust_warm_seed_podman_integration -- --ignored --test-threads=1 --nocapture
```
