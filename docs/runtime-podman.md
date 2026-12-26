# Rootless Podman Runtime & Complete Writable Storage Budget

`mitibox-runtime::PodmanRuntime` implements `RuntimeAdapter` over local rootless Linux Podman with
strict isolation, cgroup v2 resource limits, safe one-time snapshot extraction, and complete
writable disk quota enforcement (including persistent project, home, and data directories).

MitiBox **never** falls back to executing workloads on the host and **never** silently pulls
container images (`--pull=never`).

---

## 1. Solving the Complete Writable Disk Budget Question

Standard rootless Podman configurations cannot enforce a complete per-environment writable disk
budget across both ephemeral container paths and persistent storage:

| Linux storage option | Rootless? | Covers persistent `project`/`home`/`data`? | Why MitiBox does / does not rely on it |
| :--- | :--- | :--- | :--- |
| Podman `--storage-opt size=...` | No on ext4 | No (overlay upperdir only) | Fails on ext4 (`only supported for backingFS XFS`) and does not cap bind mounts or volumes. |
| XFS `pquota` / ext4 `prjquota` | Requires root setup | Requires admin mount options + project IDs | Host filesystem typically lacks `pquota`/`prjquota` and unprivileged users cannot set mount options or reserve project quotas. |
| `tmpfs --size=...` | Yes | No (ephemeral only) | Loses persistent project/home/data across stops and consumes RAM/swap. |
| `fuse2fs` / loopback ext4 image | Usually absent | Yes, with preallocation overhead | Requires `fuse2fs` binary and fixed-size image management; also affected by private `/` mount propagation on WSL2. |
| **`--read-only` rootfs + bounded `tmpfs` + `mitibox-quotafs` FUSE3 inside `podman unshare`** | **Yes** | **Yes (single combined budget)** | **Selected.** Works on any backing filesystem (ext4, xfs, btrfs, tmpfs), requires no root, no `/etc/fuse.conf` edits, no `fuse2fs`, and persists files normally across restarts while re-accounting usage on mount. |

### Exact Budget Split

For every environment `ResourceProfile.writable_disk_mib`:
- Container rootfs `/` is mounted `--read-only --read-only-tmpfs=false` (**0 writable bytes**).
- `/run`: `tmpfs`, `run_mib = 2` MiB (`rw,nosuid,nodev,noexec,mode=0755`).
- `/dev/shm`: `shm_mib = clamp(total / 16, 2, 64)` MiB.
- `/tmp`: `tmpfs`, `tmp_mib = clamp(total / 8, 4, 256)` MiB (`rw,nosuid,nodev,mode=1777`).
- Persistent private backing directory (`backing/project` -> `/workspace`, `backing/home` -> `/home/mitibox`, `backing/data` -> `/data`):
  - `persistent_mib = total - run_mib - shm_mib - tmp_mib`.
  - Mounted once at `<state_dir>/envs/<env_id>/mnt` by `mitibox-quotafs` running **inside `podman unshare`**, so all three writable directories share one exact `persistent_mib` cap (`ENOSPC`).
  - Charges a fixed `4096`-byte metadata overhead per directory entry (file, directory, or symlink) plus exact regular file byte size (deduplicating hardlinks, never following symlinks, and holding unlinked-but-open file bytes until final close).
  - Running inside `podman unshare` ensures the FUSE mount is visible to `crun` even when host `/` has `private` mount propagation (such as WSL2).

Invariant: `persistent_mib + tmp_mib + run_mib + shm_mib == writable_disk_mib`.

---

## 2. Minimum Supported Linux Setup

`PodmanRuntime::preflight` verifies every requirement before accepting work and fails with
`ErrorCode::RuntimeUnavailable` otherwise:

1. **Linux kernel >= 4.18** with unprivileged user-namespace FUSE support and read/write `/dev/fuse`.
2. **Local rootless Podman** (`host.security.rootless == true`, `host.serviceIsRemote == false`) with `crun`.
3. **Subordinate UID/GID ranges** configured in `/etc/subuid` and `/etc/subgid` (`size > 1`).
4. **cgroup v2** with delegated `cpu`, `memory`, and `pids` controllers (`host.cgroupControllers`).
5. **Private `0700` state directory** owned by the daemon's effective UID (`--state-dir` / `MITIBOX_STATE_DIR`, default `$XDG_DATA_HOME/mitibox` or `$HOME/.local/share/mitibox`).
6. **`mitibox-quotafs` helper binary** built alongside `mitiboxd` (or passed via `--quotafs-bin` / `MITIBOX_QUOTAFS_BIN`).
7. **Locally staged digest-pinned approved OCI image** (`<repo>@sha256:<64 lowercase hex>`). Bare tags like `:latest` are rejected, and missing images fail preflight without pulling.

---

## 3. Container Isolation Profile & Ownership Verification

Every started environment enforces:
- `--pull=never`
- `--network=none` (offline by default; zero host port publishing)
- `--pid=private`, `--ipc=private`, `--uts=private`, `--hostname=mitibox`, `--init`
- `--userns=keep-id:uid=1000,gid=1000`, `--user=1000:1000`, `--passwd-entry=mitibox:x:1000:1000:MitiBox:/home/mitibox:/bin/sh`
- `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`
- `--read-only`, `--read-only-tmpfs=false`
- `--cpu-period=100000`, `--cpu-quota=<cpu_millicores * 100>`
- `--memory=<memory_mib>m`, `--memory-swap=<memory_mib>m`
- `--pids-limit=<pids_max>`
- Explicit clean environment (`HOME=/home/mitibox`, `MITIBOX_PROJECT_DIR=/workspace`, `MITIBOX_DATA_DIR=/data`, `NPM_CONFIG_OFFLINE=true`, `NPM_CONFIG_CACHE=/home/mitibox/.npm`, `XDG_*` under `/home/mitibox`). Host credentials, `$HOME`, Git checkouts, `podman.sock`, SSH agent sockets, and shared writable caches are never mounted or passed in.

### Interactive Container PTYs (`shell_attach_v1`)

`PodmanRuntime` spawns independent interactive PTYs inside the verified running container at `/workspace` (`--user 1000:1000`) via `podman exec -it --detach-keys= --preserve-fds=1` bridged to a host `posix_openpt` / `ptsname_r` master-slave pair configured in raw mode. The container shell reports its PID over FD 3 (closed before `exec /bin/sh`) so `SignalShell` (`Interrupt`, `Terminate`, `Hangup`) and `CloseShell` target only that shell's session/foreground process group via pure POSIX `/proc/<pid>/stat` parsing without affecting PID 1 or sibling shells.

MitiBox never falls back to a host shell, never persists terminal contents to disk, and keeps daemon-side rendering absent.

### Ownership, Data Lifetime & Restart Recovery

- Every container carries 6 private ownership labels: `mitibox.managed=true`, `mitibox.instance_id`, `mitibox.env_id`, `mitibox.generation`, `mitibox.ownership_token`, and `mitibox.owner_uid`. Adoption, stop, and cleanup require exact agreement across every label, container name, and container ID.
- Private environment storage carries `.mitibox-owner.json` (`0600`) inside `<state_dir>/envs/<env_id>/` (outside `backing/`, so container processes cannot read or forge it). Inspection and deletion use `symlink_metadata` and `O_NOFOLLOW` so symlinks swapped into `envs/` are never followed or deleted.
- **Data lifetime**:
  - Original host project directories are packed client-side into immutable snapshots and are **never** bind-mounted into containers.
  - Persistent directories (`/workspace`, `/home/mitibox`, `/data`) live under `<state_dir>/envs/<env_id>/backing/` behind `mitibox-quotafs` and survive `env stop`, `env resume`, and `mitiboxd` restarts.
  - Ephemeral mounts (`/tmp`, `/run`, `/dev/shm`) are fresh bounded `tmpfs` instances on every new run generation.
  - Only `mitibox env delete <env_id> --confirm <env_id>` on a verified `stopped` environment removes its private storage.
- **Daemon restart & recovery**:
  - `PodmanRuntime` reloads persisted snapshot metadata from `<state_dir>/snapshots/` on startup and intentionally does **not** kill running containers when `mitiboxd` exits.
  - `mitibox-quotafs` runs with `--persist --pid-file <env_dir>/quotafs.meta.json` inside `setsid` and ignores `SIGPIPE` and stdin EOF so quota-enforced mounts stay healthy across daemon shutdown, crash, and restart. Post-restart shutdown verifies PID `starttime` ticks (`/proc/<pid>/stat`) and `/proc/<pid>/cmdline` before signaling.
  - Graceful `mitiboxd` shutdown closes daemon-held interactive PTY bridges (`podman exec -it`) cleanly while leaving running containers (and any session-detached container processes) alive to be adopted on the next daemon startup.
  - Client disconnect never stops running environments or container PTYs; stopping or resuming advances `run_generation` and refuses stale generation attachments (`stale_generation`).
  - Ambiguous container ownership or tampered storage moves the environment to `uncertain { reason }`, blocks destructive operations, leaves unrelated containers untouched, and prints actionable recovery instructions in `mitibox env inspect <env_id>`.

### Trusted-Development Boundary

MitiBox targets **trusted local development** on Linux. Rootless containers share the host kernel and are **not** a hostile-code VM. Missing kernel, Podman, cgroup v2, FUSE, or pinned-image prerequisites fail preflight explicitly (`runtime_unavailable`) rather than falling back to host shells or host loopback networking.

Opaque API IDs (`env_*`, `snap_*`, `svc_*`) never expose Podman container IDs, image digests, ownership tokens, or host storage paths over the Unix socket protocol.

---

## 3.1 Namespace-Local Private Service Connector (`service_stream_v1`)

MitiBox exposes internal web services inside `--network=none` rootless Podman containers without
publishing host ports, joining the host network, or running any inbound TCP listener:

- **Namespace entry + `SCM_RIGHTS` FD passing** (`crates/mitibox-runtime/src/netns.rs`):
  - Before dialing, the runtime validates `HostConfig.NetworkMode == "none"`, captures the
    container init PID's `/proc/<pid>/stat` starttime ticks and `/proc/<pid>/ns/net` `(dev, ino)`,
    and confirms the target namespace differs from `/proc/self/ns/net`.
  - A short-lived `fork()` child running strictly async-signal-safe raw `libc` syscalls enters the
    owning user namespace (`ioctl(net_fd, NS_GET_USERNS)` with `/proc/<pid>/ns/user` fallback) and
    the container network namespace (`setns(CLONE_NEWNET)`), re-verifies `/proc/self/ns/net`, dials
    hardcoded IPv4 `127.0.0.1:<internal_port>`, passes the connected kernel TCP socket back over
    `SCM_RIGHTS`, and exits immediately. No container PIDs are consumed and no proxy daemon lingers.
  - `ECONNREFUSED` inside the container maps distinctly to `ErrorCode::ServiceNotListening`; stopped
    environments, namespace mismatches, connector faults, and timeouts map to
    `ErrorCode::ServiceUnavailable`.
  - Passive service inspection (`list_services` / `inspect_service`) verifies starttime and netns
    identity before and after reading `/proc/<pid>/net/tcp` and `/proc/<pid>/net/tcp6` (`TCP_LISTEN`
    on loopback/wildcard).
  - Active streams preserve native HTTP, WebSocket, TCP half-close (`shutdown(SHUT_WR)`),
    credit-based backpressure, cancellation, and immediate teardown on stop, delete, or generation
    change.

---

## 4. Reproducible Shell + Node Web Profile & Offline Dependencies

- **Offline local builder** (uses only local host Node/shell/coreutils with `--pull=never --network=none --no-cache --format=oci --timestamp=0`):
  ```bash
  ./profiles/node-shell/build-local-profile.sh
  ```
  Prints the exact pinned reference (`localhost/mitibox-node-shell@sha256:<digest>`) to pass to `mitiboxd --image`.
- **Pinned upstream template**: [profiles/node-shell/Containerfile](../profiles/node-shell/Containerfile) documents building from a digest-pinned upstream `node` slim image.
- **Offline web example & dependency prep guide**: [examples/offline-node-web/README.md](../examples/offline-node-web/README.md).
- **Opt-in offline Rust profile & immutable Cargo dependencies**: [docs/rust-offline-deps.md](rust-offline-deps.md) and [profiles/rust-shell/](../profiles/rust-shell/) (enable via `mitiboxd --rust-image <repo>@sha256:<digest>`).

---

## 5. Running & Verifying

Start `mitiboxd` backed by rootless Podman:

```bash
PINNED="$(./profiles/node-shell/build-local-profile.sh | awk '/pinned:/ {print $2}')"
cargo build --workspace
./target/debug/mitiboxd \
  --image "$PINNED" \
  --state-dir "$HOME/.local/share/mitibox" \
  --socket "$XDG_RUNTIME_DIR/mitibox/mitiboxd.sock"
```

Run fake-runtime and unit tests (Podman not required):

```bash
cargo test --workspace
```

Run the live rootless Podman suites (requires host prerequisites and the staged profile image built above; missing prerequisites are a reported gap, not a pass):

```bash
# Disposable standalone CLI end-to-end journey (two port-3000 copies, HTTP/WS, shells, restart, stale refusal, cleanup)
cargo test -p mitibox-cli --test podman_e2e_journey -- --ignored --test-threads=1 --nocapture

# Runtime rootless Podman integration suite (isolation, cgroup v2 + FUSE3 quota, crash recovery, PTYs, netns streams)
cargo test -p mitibox-runtime --test podman_integration -- --ignored --test-threads=1 --nocapture
```
