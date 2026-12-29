# MitiBox

**Isolated, quota-enforced local Linux workspaces built for parallel agentic coding.**

Running one coding agent directly on your laptop is messy. Running two or more in parallel on the same repository breaks fast: dev servers collide on port `3000`, agents overwrite each other's files or touch your `.git` / `$HOME` / SSH state, runaway builds fill your disk, and compiled languages like Rust either rebuild from scratch or poison a shared `target/` directory.

MitiBox is a standalone local Linux workspace runtime (`mitiboxd`), Rust client library, and CLI (`mitibox`) designed specifically for **parallel local coding agents**. Spin up multiple isolated workspaces from one immutable snapshot of your repo—each with its own resumable PTY, private loopback services (zero host ports), hard CPU/RAM/PID/disk quotas on any Linux filesystem, crash-safe recovery, and opt-in offline Rust acceleration (Cargo & Prism Forge).

![MitiBox demo: parallel coding agents with live architecture diagram](docs/assets/mitibox-demo.gif)

---

## Why MitiBox for Agentic Coding

- **Run parallel agents on the same app without port conflicts**: `agent-a` and `agent-b` can both start servers on `127.0.0.1:3000` simultaneously. Your harness or browser tests talk HTTP, WebSocket, and raw TCP (including half-close) to each agent privately with **zero host TCP ports published**.
- **Never expose your real repo, `$HOME`, or credentials**: Your project is packed client-side into an immutable snapshot (`mitibox.snapshot.v1`) and copied into private per-agent storage. Host source trees, `.git`, `$HOME`, host caches, `podman.sock`, and SSH agent sockets are **never** bind-mounted. Discard failed attempts cleanly without touching your working copy or sibling agents.
- **Stop runaway agents from taking down your machine**: Hard cgroup v2 CPU, memory (swap disabled), and PID caps plus an exact combined writable-disk cap (`mitibox-quotafs` FUSE3 + bounded `tmpfs` + `--read-only` rootfs) enforced even on rootless `ext4`—returning `ENOSPC` before an agent fills your drive.
- **Built for agent harnesses, not fragile shell scripts**:
  - **Resumable container PTYs**: Client disconnects and `mitiboxd` restarts never kill running workspaces or detached agent shells; re-attach with replay buffer or read-only observation.
  - **Generation fencing (`run_generation`)**: Stopping or resuming invalidates old handles (`stale_generation`, `shell_lost`), so a retrying agent harness can never silently run commands against the wrong workspace generation.
  - **Atomic host capacity reservations**: Host-wide caps (`--max-running-envs`, total CPU/RAM/PIDs/disk) are reserved atomically before start and released only after verified container exit.
- **Fast parallel Rust agent loops without shared mutable targets**:
  - **Immutable vendored dependencies (`rust_offline_deps_v1`)**: Read-only crates with zero unpacking and zero lock contention.
  - **Host-mediated read-only compiler cache (`mediated_rustc_v1`)**: HMAC- and SHA-256-verified `rustc` restores over a read-only Unix socket; consumer agents can never poison the cache.
  - **Copy-on-write warm target seeds (`rust_warm_seed_v1`)**: Clone pre-warmed Cargo or Prism Forge targets into private CoW workspaces (`FICLONE` or rootless kernel `overlayfs` + overlay-aware `mitibox-quotafs`) so every candidate patch starts warm while staying completely isolated.
  - **Bounded cache storage (`rust_cache_management_v1`)**: Global/per-project disk budgets, `mitibox rust preflight` capacity checks, and active pin protection.

---

## How MitiBox Differs from Other Agent Sandboxes

Most agent sandboxes fall into three buckets: **cloud microVMs**, **host process wrappers / worktrees**, or **raw Docker / Devcontainers**. MitiBox targets **local, offline, rootless parallel agentic coding** with real `ext4` disk quotas, zero host port publishing, and isolation-preserving build reuse.

| Capability | Cloud MicroVM Sandboxes (e.g. E2B, Modal) | Host Wrappers / Worktrees (`bwrap`, Seatbelt) | Raw Docker / Devcontainers | **MitiBox** |
| :--- | :--- | :--- | :--- | :--- |
| **100% local, offline & rootless** | No (remote API, latency, cloud billing) | Yes | Often pulls images / requires root daemon | **Yes** (`--pull=never`, `--network=none`, rootless Podman) |
| **Host repo & `$HOME` exposure** | Uploaded remotely | Usually bind-mounted directly | Usually bind-mounted directly | **Zero host mounts** (immutable `mitibox.snapshot.v1` copies) |
| **Parallel agents on same port (`:3000`)** | Public / proxied HTTPS URLs | Collides on host loopback | Manual host port remapping (`3001:3000`) | **Native & private** (`setns` + `SCM_RIGHTS`, **0 host ports**) |
| **Hard persistent disk quota on `ext4`** | VM disk image cap | Typically none | Fails on rootless `ext4` (`--storage-opt size` is XFS-only) | **Exact combined cap** (`mitibox-quotafs` FUSE3 + `tmpfs` + `--read-only` rootfs) |
| **Parallel Rust agents without shared `target/`** | Cold rebuild or VM snapshots | Shared `target/` or huge copies | Shared writable volume (poisoning risk, no per-agent cap) | **Private CoW seeds** (`overlayfs`/`FICLONE`) + **read-only HMAC compiler cache** |
| **Harness crash & stale-command safety** | Managed remotely | Lost on process exit | Ad-hoc scripts | **Atomic `state.json` adoption**, `run_generation` fencing, `uncertain` quarantine |
| **Security boundary** | Hardware VM (untrusted hostile code) | Shared kernel, host FS risks | Shared kernel | **Shared kernel — trusted local agentic coding** (fail-closed, never falls back to host) |

- **Use a cloud microVM sandbox** when executing untrusted, hostile third-party code from the internet that requires a separate guest kernel.
- **Use MitiBox** when running local coding agents, parallel patch evaluations, or heavy local Node/Rust workflows on your own Linux machine and you want **zero cloud dependency, zero host port or filesystem leakage, real `ext4` disk quotas, resumable PTYs/services, and fast isolated rebuilds**.

---

## How It Works

### 1. Zero-Port Private Service Streaming (`service_stream_v1`)

Every agent container runs with `--network=none`—no host port publishing, no host loopback sharing, and zero inbound TCP listeners in `mitiboxd` or `mitibox`.

When your CLI or agent harness connects to an agent's internal service (HTTP, WebSocket, or raw TCP):
1. `mitiboxd` verifies `HostConfig.NetworkMode == "none"`, checks the container init PID's `/proc/<pid>/stat` start time and `/proc/<pid>/ns/net` identity, and confirms it differs from the host namespace.
2. A short-lived `fork()` child executing strictly async-signal-safe `libc` syscalls enters the container's user and network namespaces (`setns(CLONE_NEWNET)`), dials hardcoded `127.0.0.1:<internal_port>`, passes the connected kernel TCP socket back over `SCM_RIGHTS`, and exits immediately.
3. Zero container PIDs are consumed and zero proxy daemons linger inside the guest. Native HTTP, WebSocket, TCP half-close (`shutdown(SHUT_WR)`), credit-based backpressure, and generation-change teardown flow over the private `0700` Unix socket (`SO_PEERCRED`-verified). See [docs/runtime-podman.md](docs/runtime-podman.md).

### 2. Complete Rootless Disk Quotas on Any Filesystem (`mitibox-quotafs`)

Standard rootless Podman cannot enforce a single combined disk budget across ephemeral and persistent paths:

| Mechanism | Rootless on `ext4`? | Covers persistent `/workspace`, `/home`, `/data`? | Result |
| :--- | :---: | :---: | :--- |
| Podman `--storage-opt size=...` | No (XFS only) | No (overlay upperdir only) | Rejected |
| XFS `pquota` / ext4 `prjquota` | No (requires root mount opts) | Admin-only | Rejected |
| `tmpfs --size=...` | Yes | No (ephemeral, consumes RAM) | Ephemeral only |
| **`--read-only` rootfs + bounded `tmpfs` + `mitibox-quotafs` FUSE3 inside `podman unshare`** | **Yes (`ext4`, `xfs`, `btrfs`, `tmpfs`)** | **Yes (single combined budget)** | **Used by MitiBox** |

Invariant: `persistent_mib + tmp_mib + run_mib + shm_mib == writable_disk_mib`. `/` is `--read-only --read-only-tmpfs=false`; `/run`, `/dev/shm`, and `/tmp` are bounded `tmpfs` mounts that reset on every run generation; `/workspace`, `/home/mitibox`, and `/data` share one FUSE3 `mitibox-quotafs` mount running inside `podman unshare` (working even under private `/` mount propagation like WSL2), enforcing `ENOSPC` before writes and persisting across `mitiboxd` restarts (`--persist`). See [docs/runtime-podman.md](docs/runtime-podman.md).

### 3. Ownership Verification, Recovery & Isolation-Preserving Rust Acceleration

- **6-label ownership & tamper quarantine**: Every container carries 6 private labels (`mitibox.managed`, `instance_id`, `env_id`, `generation`, `ownership_token`, `owner_uid`), matched against an out-of-band `0600` `.mitibox-owner.json` outside container-visible `backing/` and opened with `O_NOFOLLOW`. Ambiguous ownership or tampered storage moves the workspace to `uncertain { reason }`, blocking destructive operations while leaving sibling agents untouched.
- **Host-mediated Rust compiler cache (`mediated_rustc_v1`)**: The host keeps `<state_dir>/rust-cache/` outside all containers. Agent containers mount only a read-only Unix socket directory (`/mitibox/rust/cache`, `ro=true`) where `/usr/local/bin/mitibox-rustc-wrap` talks to a host mediator locked to `MediatorRole::Consumer` (writes unconditionally rejected). Artifacts are authenticated by per-namespace **HMAC-SHA256** (`0400` host-only key), re-verified by SHA-256 in the guest, and written as private files charged to `writable_disk_mib`. See [docs/rust-compiler-cache.md](docs/rust-compiler-cache.md).
- **Copy-on-write warm Rust seeds (`rust_warm_seed_v1`)**: Built strictly outside the guest by a trusted single-use offline container (`mitibox rust seed build`), audited (home discarded, internal Cargo hardlinks broken into independent copies, outer dir locked `0500`), and published atomically. At clone time, MitiBox dynamically selects `ioctl(FICLONE)` reflink (`btrfs`/`xfs`) or unprivileged kernel `overlayfs` (`userxattr`) inside `podman unshare` under overlay-aware `mitibox-quotafs` on `ext4`—forbidding writable hardlinks. Lower seed bytes do not consume an agent's writable delta cap, while every copy-up and whiteout is quota-checked. See [docs/rust-warm-seeds.md](docs/rust-warm-seeds.md).

---

## Verified Evidence & Measured Results

All numbers below come directly from live rootless Podman integration suites in this repository (missing host prerequisites fail closed rather than silently passing).

### Parallel Agent Patches with Warm CoW Cargo Seeds (`ext4` + Kernel `overlayfs`)

Measured via `rust_warm_seed_podman_integration` on `fixtures/rust-warm-seed/` (multi-crate fixture with local path crate, `build.rs` file/env tracking, and removable module; `ext4` where `FICLONE` returns `EOPNOTSUPP`, `KernelOverlay` selected; `1 vCPU`, `512 MiB` RAM, `64` PIDs, `512 MiB` writable disk):

| Scenario | Build Wall Time | Speedup vs Cold | Crates Compiled Fresh | Target-Fresh Crates | Initial Clone Delta | Post-Build Private Delta | Binary Parity vs Clean Build |
| :--- | ---: | ---: | ---: | ---: | ---: | ---: | :--- |
| Cold private base (empty target) | `2,727 ms` | `1.0×` | `5` | `0` | — | `9.67 MiB` (`10,137,600 B`) | Baseline |
| Warm CoW clone, unchanged | **`535 ms`** | **`5.1×`** | `0` | `5` | **`0 B`** | `4.36 MiB` (`4,575,232 B`) | Exact match |
| Warm CoW clone, `src/main.rs` edit | **`1,128 ms`** | **`2.4×`** | `1` | `4` | **`4,096 B`** | `4.58 MiB` (`4,800,512 B`) | Exact match |

**Verified correctness & isolation in the same suite:**
- Broken and clean file deletions match clean builds; `build.rs` file edits/deletions re-run `build.rs` and match clean binaries.
- Env (`WARM_BUILD_TAG`) or toolchain mismatches refuse under `--rust-warm-seed-mode require` and safely fall back to an empty private target under `fallback-to-private`.
- Two concurrent agent clones cannot mutate the seed or each other; edits survive `env stop` + `env resume`; a `64 MiB` clone delta cap triggers `ENOSPC`; requesting `reflink` on `ext4` reports `cow_storage_unsupported`. Full report: [docs/rust-warm-seeds.md](docs/rust-warm-seeds.md).

### Concurrent Agents with Host-Mediated Rust Compiler Cache (Rootless Podman)

Measured via `rust_compiler_cache_podman` with concurrent `1 vCPU` containers building independent agent patches (`Edit A` and `Edit B`) into fresh empty private `/data/cargo-target` directories:

| Environment | Wall Time | Speedup vs Off | Cache Hits / Misses | Verified Private Restore |
| :--- | ---: | ---: | :---: | :--- |
| `env_off` (`Edit A`, cache off control) | `2,566 ms` | `1.0×` | `0 / —` | — |
| `env_a` (`Edit A`, cache on + rogue `producer` env) | **`1,276 ms`** | **`2.0×`** | `3 / 1` | `4.41 MiB` (`4,621,864 B`) in `149 ms` |
| `env_b` (`Edit B`, cache on, concurrent) | **`1,224 ms`** | **`2.1×`** | `3 / 1` | Private copies |

**Verified security & isolation in the same suite:**
- `/mitibox/rust/cache` mounted `ro=true`; host `rust-cache/` absent from container mounts; zero shared inodes across sibling agents or cache blobs.
- Rogue `MITIBOX_RUST_CACHE_ROLE=producer` inside `env_a` rejected (`unauthorized_producer`); `Edit A` outputs stayed private (`env_c` missed); Binary A SHA-256 unchanged before and after `env_b` built; corrupt blobs in `env_d` incremented `rejected_restores` and safely recompiled. Full report: [docs/rust-compiler-cache.md](docs/rust-compiler-cache.md).

### End-to-End Runtime, Protocol & Lifecycle Proofs

- **Live E2E journey (`podman_e2e_journey`)**: Runs two independent copies of [`examples/offline-node-web`](examples/offline-node-web/) both listening on `:3000`, verifies isolated edits, simultaneous HTTP + WebSocket streaming with zero host ports, interactive PTY detach/attach/replay/signal, `mitiboxd` restart with live container adoption, `stale_generation` refusal, and confirmed single-workspace deletion.
- **Live Podman runtime suite (`podman_integration`)**: Verifies `--network=none`, `--read-only` rootfs, cgroup v2 CPU/memory/no-swap/PID limits, FUSE3 `ENOSPC` enforcement, `SCM_RIGHTS` netns streaming + TCP half-close, PTY session signal isolation, and crash recovery.
- **Golden wire & CLI contracts**: Versioned `v1.5` protocol (backward-compatible with `v1.0`–`v1.4`) verified against golden fixtures in [`fixtures/protocol/v1/`](fixtures/protocol/v1/), [`fixtures/doctor/v1/`](fixtures/doctor/v1/), and [`fixtures/daemon/v1/`](fixtures/daemon/v1/).

*(Note: Small-fixture Rust timings above prove mechanism behavior and isolation under 1-vCPU rootless Podman—not whole-repo CI gate speedups. See [docs/rust-benchmark.md](docs/rust-benchmark.md) and [docs/rust-runtime-runner.md](docs/rust-runtime-runner.md) for the reproducible Kithyard workload benchmark procedure.)*

---

## See It in Action

### Install from a standalone bundle (no Rust toolchain, source checkout, or Kithyard)

```bash
sha256sum --check mitibox-0.1.0-x86_64-linux.tar.gz.sha256
tar -xzf mitibox-0.1.0-x86_64-linux.tar.gz && cd mitibox-0.1.0-x86_64-linux
./bin/mitibox doctor
./bin/mitibox daemon setup --bundle .   # previews paths & image digest; re-run with --approve <hash>
```

### Run two parallel coding-agent workspaces from one local repo

```bash
# 1. Pack your repo once into an immutable snapshot (never bind-mounted)
SNAP_ID="$(mitibox snapshot import ./examples/offline-node-web --from-dir --json | jq -r .snapshot.snapshot_id)"

# 2. Spawn two isolated agent workspaces both serving :3000 with hard resource caps
mitibox env create --snapshot "$SNAP_ID" --name agent-a --service web:3000 \
  --cpu-millicores 500 --memory-mib 128 --pids-max 64 --writable-disk-mib 64
mitibox env create --snapshot "$SNAP_ID" --name agent-b --service web:3000 \
  --cpu-millicores 500 --memory-mib 128 --pids-max 64 --writable-disk-mib 64

mitibox env start <env_a>
mitibox env start <env_b>

# 3. Verify both agents' :3000 apps privately (0 host ports opened)
mitibox service http <env_a> --name web --path /
mitibox service ws   <env_b> --name web --path /ws --send 'test'

# 4. Attach to an agent's resumable PTY (Ctrl-] detaches without stopping the shell)
mitibox shell open <env_a>

# 5. Discard a failed attempt; keep the winning workspace live & host repo untouched
mitibox env stop   <env_b> --generation 1
mitibox env delete <env_b> --confirm <env_b>
```

---

## Host Requirements & Trust Boundary

**Minimum Linux host** (verified automatically by `mitibox doctor`; missing controls fail closed with `runtime_unavailable`):
- Linux kernel `>= 4.18` with unprivileged userns FUSE and R/W `/dev/fuse`
- Local rootless Podman with `crun`, `/etc/subuid` & `/etc/subgid` (`size > 1`), and cgroup v2 (`cpu`, `memory`, `pids` delegated)
- Digest-pinned local OCI images (`<repo>@sha256:<64-hex>`; bare tags like `:latest` are rejected)

**Trust boundary**: MitiBox is engineered for **trusted local agentic coding and development workloads**. Rootless containers share the host Linux kernel—MitiBox is **not** a hostile-code VM or multi-tenant sandbox. Within that boundary, it enforces strict fail-closed isolation: zero host mounts, zero host TCP ports, zero silent fallbacks to host shells or networking, and hard resource/storage caps.

---

## Documentation

| Area | Specification |
| --- | --- |
| **Runtime, Quotas & Recovery** | [docs/runtime-podman.md](docs/runtime-podman.md) |
| **Local Wire Protocol (`v1.5`) & Trusted Fast Startup** | [docs/api-v1.md](docs/api-v1.md) |
| **Bundle Install, Updates, Rollback & `mitibox.daemon.v1`** | [docs/install.md](docs/install.md) |
| **Host Prerequisite Diagnostics (`mitibox doctor`)** | [docs/doctor.md](docs/doctor.md) |
| **Offline Rust Profile & Vendored Deps** | [docs/rust-offline-deps.md](docs/rust-offline-deps.md) |
| **Host-Mediated Rust Compiler Cache (`mediated_rustc_v1`)** | [docs/rust-compiler-cache.md](docs/rust-compiler-cache.md) |
| **Copy-on-Write Warm Cargo & Forge Seeds (`rust_warm_seed_v1`)** | [docs/rust-warm-seeds.md](docs/rust-warm-seeds.md) |
| **Prism Forge Backend & Unit Prewarming** | [docs/rust-forge.md](docs/rust-forge.md) |
| **Bounded Rust Cache Storage & `mitibox rust preflight`** | [docs/rust-cache-storage.md](docs/rust-cache-storage.md) |
| **Kithyard Rust Build Benchmarks & Native Runner** | [docs/rust-benchmark.md](docs/rust-benchmark.md), [docs/rust-runtime-runner.md](docs/rust-runtime-runner.md) |
| **Engineering Reference, Invariants & Test Suites** | [AGENTS.md](AGENTS.md) |
