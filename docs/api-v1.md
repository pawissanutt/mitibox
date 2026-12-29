# MitiBox Local API Specification (v1.5)

Status: **v1.5 Draft Contract** (implemented by `mitibox-protocol`, `mitibox-runtime`, `mitibox-daemon`, `mitibox-client`, and `mitibox-cli`).

This document defines the versioned local Unix-socket API, wire framing, opaque identifiers, snapshot import and cleanup, the runtime adapter boundary, and downstream client pinning rules for MitiBox.

MitiBox is standalone and has **no dependency on Kithyard**, its board, a Git checkout, or an agent.

---

## 1. Transport & Local Security Boundary

### 1.1 Private Unix Domain Socket Only
- `mitiboxd` listens **exclusively** on a local Unix domain stream socket (`AF_UNIX`, `SOCK_STREAM`).
- `mitiboxd` **never** opens a TCP listener or binds to any IP address.
- Default socket path: `$XDG_RUNTIME_DIR/mitibox/mitiboxd.sock`. If `XDG_RUNTIME_DIR` is unset, `--socket <path>` (or `MITIBOX_SOCKET`) must be supplied explicitly inside a private directory; the daemon never silently falls back to shared `/tmp`.

### 1.2 Directory & Socket Permissions
- The parent directory must be owned by the daemon's effective UID (`geteuid()`) and have mode `0700` (no group or world access: `mode & 0o077 == 0`). The daemon refuses to bind inside more permissive directories.
- The bound socket file is set to mode `0600` (owner read/write only).

### 1.3 Same-User Peer Credential Checks
- Immediately upon accepting a Unix connection (before reading a single byte), `mitiboxd` inspects kernel-authenticated credentials via `SO_PEERCRED` and verifies `peer_uid == geteuid()`. Mismatched peers are dropped immediately.
- `MitiBoxClient` performs the reciprocal `SO_PEERCRED` check on connect to ensure it is speaking to a daemon owned by the same user.

### 1.4 Safe Stale-Socket Handling
- Before touching an existing path at `--socket`, `mitiboxd`:
  1. Acquires an exclusive non-blocking `flock(LOCK_EX | LOCK_NB)` on `<socket_path>.lock` (`0600`). If the lock is held, startup fails with `SocketInUse`.
  2. Inspects `<socket_path>` with `lstat` (`symlink_metadata`, never following symlinks). Symlinks, regular files, directories, or sockets owned by another UID are rejected without modification.
  3. Probes an existing socket with `connect()`. If `connect()` succeeds, another listener is active and startup fails with `SocketInUse`. Only when `connect()` returns `ECONNREFUSED` (confirmed stale socket) does the daemon unlink it and bind.
  4. Records `(dev, ino)` of the bound socket and unlinks it on graceful shutdown only if the path still resolves to that exact `(dev, ino)`.

---

## 2. Framed Wire Transport

Every message on the Unix socket uses a fixed 9-byte big-endian binary header followed by `payload_len` bytes:

```text
 0                   1                   2                   3
 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1 2 3 4 5 6 7 8 9 0 1
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|                        payload_len (u32 BE)                   |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
| frame_type(u8)|                stream_id (u32 BE)             |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
|   ... stream_id (continued)   |   payload (payload_len bytes) |
+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+-+
```

### 2.1 Frame Types
| Byte | Name | `stream_id` | Payload | Purpose |
| :--- | :--- | :--- | :--- | :--- |
| `0x01` | `ControlJson` | MUST be `0` | Non-empty UTF-8 JSON (`RequestEnvelope` / `ResponseEnvelope`) | Control-plane RPC requests and responses |
| `0x02` | `StreamData` | MUST be `>= 1` | Raw binary bytes | Shell PTY I/O, internal service traffic, or snapshot archive chunks |
| `0x03` | `StreamHalfClose` | MUST be `>= 1` | MUST be `0` bytes | Clean write-side EOF on a stream (preserves half-close semantics) |
| `0x04` | `StreamReset` | MUST be `>= 1` | Optional UTF-8 JSON `ApiError` | Explicit stream cancellation / abort |
| `0x05` | `StreamWindowUpdate` | MUST be `>= 1` | MUST be 4 bytes (`u32 BE > 0`) | Credit-based flow control window replenishment |

### 2.2 Bounds & Backpressure
- **Maximum frame payload**: `MAX_FRAME_PAYLOAD_BYTES = 262,144` bytes (256 KiB), verified from the 9-byte header **before** allocating payload buffers. Exceeding it yields `frame_too_large` and terminates the connection.
- **Credit-based flow control**: Every opened stream advertises `initial_window_bytes` (default 256 KiB). Senders must never send more `StreamData` bytes than remaining window credit. Receivers issue `StreamWindowUpdate` frames as data is consumed. Exceeding window credit is a protocol violation (`malformed_frame`).
- **Connection & stream caps**: Default limits are advertised in `ServerHello.limits` (`max_streams_per_connection = 32`, `max_frame_payload_bytes = 262144`).

---

## 3. Versioning & Capability Negotiation

### 3.1 Handshake-First Rule
The very first frame sent by a client after connecting MUST be `ControlJson` carrying `Request::Hello`. Any other method or frame type before handshake fails with `invalid_request` / `malformed_frame` and closes the connection. Handshakes must complete within the daemon's handshake timeout (default 5s).

### 3.2 Version Negotiation (`major.minor`)
- Current protocol version: **`1.5`** (`PROTOCOL_MAJOR = 1`, `PROTOCOL_MINOR = 5`, `MIN_SUPPORTED_MINOR = 0`).
- `major` MUST match exactly. A client sending `0.x` or `2.x` receives `ErrorCode::ProtocolVersionMismatch` with `client_version`, `server_version`, and `server_min_version` in `error.details`, and the connection closes.
- Within matching `major`, `negotiated_minor = min(client.minor, server.minor)` provided `client.minor >= server_min_minor`.

### 3.3 Explicit Capabilities
Capabilities are enumerated in `Capability`:
- `lifecycle_v1` — create, list, inspect, start, stop, and delete environments
- `snapshot_import_v1` — bounded `mitibox.snapshot.v1` archive streaming import
- `shell_attach_v1` — interactive PTY open, attach, resize, signal, detach, and close
- `service_stream_v1` — internal loopback byte streams by `(env_id, generation, internal_port)`
- `stream_cancellation_v1` — explicit cancellation of in-flight operations and streams
- `rust_offline_deps_v1` — opt-in offline Rust profile with pinned toolchain and immutable vendored Cargo dependencies
- `rust_compiler_cache_v1` — opt-in host-mediated read-only Rust compiler result cache for fresh private targets
- `rust_warm_seed_v1` — opt-in trusted Cargo and Forge targets cloned via copy-on-write (additive optional `warm_seed` fields on `RustEnvironmentConfig` and `RustEnvironmentStatus`; omitted when unset)
- `rust_cache_management_v1` — opt-in unified Rust cache governance exposing allocated vs logical storage status, limits, reuse/fallback metrics, active pins, and safe bounded cleanup across `dependencies`, `compiler_cache`, and `warm_seeds`
- `trusted_development_v1` — explicit per-project trusted startup on rootless Podman (protocol 1.1)
- `rust_build_backend_v1` — Rust backend selection (protocol 1.2). This means the runtime understands the option, not that Forge is installed.
- `snapshot_management_v1` — snapshot inventory and confirmed cleanup (protocol 1.4). Clients negotiating 1.0–1.3 receive this capability in neither list and cannot call its methods.

`ServerHello` and `DaemonStatus` always return both `capabilities.supported` and `capabilities.unsupported` (each with a human-readable `reason`).
- If a client lists an unsupported capability in `HelloRequest.required_capabilities`, the handshake fails with `ErrorCode::UnsupportedCapability`.
- If a client calls an RPC requiring an unsupported capability, the daemon returns `ErrorCode::UnsupportedCapability`.

---

### Rust backend selection (1.2)

For `rust_shell`, both creation methods accept `rust.backend`: `cargo` (default, omitted on serialization), `forge` (required), or `forge_or_cargo` (permit LLVM fallback at creation). Neither Forge option accepts a mediated compiler cache or a Cargo warm seed. The host chooses the files; the request cannot supply host paths.

With `create_development_environment`, an approved project can pair `backend: "forge"` with a [warm target](rust-warm-seeds.md) or a [Forge unit seed](rust-forge.md#prewarm-and-reuse-compiled-units). A cloned target reports `cow_mechanism` and workspace diff counts. A copied unit store reports no mechanism and zero diff counts. Neither counts compiler hits. Forge seeds require both project grants at creation and restart. They reject `forge_or_cargo` and build environment overrides. Unit stores do not support CoW requirements.

Protocol 1.3 adds `rust.warm_seed.build_settings.incremental`: `true` or `false` explicitly sets `CARGO_INCREMENTAL` for a target, while omission uses the profile. Enabling incremental compilation conflicts with the mediated compiler cache. In environment details, `rust.warm_seed.restore_us` measures validation and materialization, including fallback. `incremental` records the override when one applies. Older clients cannot request the override and receive neither new field, including on replay.

`EnvironmentDetail.rust.backend` records `requested`, `active`, image toolchain and target, version and digest pins for active Forge, `compatible`, `llvm_fallback` and `fallback_reason`. Plain Cargo does not check Forge. The report may be absent for older environments. Clients negotiating 1.0 or 1.1 receive neither the capability nor the report, including on replay, and cannot request Forge. See [provisioning and fallback rules](rust-forge.md).

### 3.4 Trusted development

`create_development_environment` takes `{ "project_id": "demo", "create": <CreateEnvironmentRequest> }` and returns the normal `create_environment` response. The operation ID comes from `create`; the fingerprint covers both fields and the method. Ordinary `create_environment` always selects `standard`. Clients negotiating 1.0 see neither the new capability nor the `development` field, including on replay. They cannot request trusted creation.

The capability is supported only when the owner starts rootless Podman mode with at least one `--trusted-dev-project`. It does not authorize every project. The daemon checks the exact project ID and requires it to match the Rust config if present. Disabled support returns `unsupported_capability`; an unauthorized or mismatched project returns `conflict` with `reason=project_not_authorized`. Revocation does not invalidate a completed operation's journal entry: an exact retry returns the original response without creating anything. On resume, revoked permission selects standard startup and records this reason. This fallback never relaxes a requested resource limit or required Rust setting.

New environment details include `development` in 1.1. Older records may lack it. `requested` and `effective` are `standard` or `trusted`. `project_id` names the trusted request, and `fallback_reason` is null unless startup fell back. `resources` is the request. `development.enforcement` records the running generation's limits checked at startup or adoption, not live usage. It is null while stopped, on the fake runtime, or when no verified measurement is available. Trusted requests fail startup if verification fails. CPU, memory, swap and PID controls are read from cgroup v2. The daemon checks the live quota helper's process identity, paths and budget (`persistent_quota_bytes`), matches its mount device to the three writable FUSE paths and checks the tmpfs ceilings (`tmpfs_mib` combined). If enforcement cannot be verified for an owned trusted run during recovery, it becomes `uncertain`: shell and service access are blocked, but `stop` can still verify ownership and release it. No alternative disk accounting is offered.

`development.timings` reports elapsed microseconds. The text CLI displays milliseconds. Null means the phase has not been observed. Totals include their subphases, not client packaging, upload or final response persistence:

- `create_us` includes storage provisioning; `snapshot_validation_us` covers the stored archive digest and index check. `snapshot_index_reused` marks reuse of parsed entries. The daemon retains at most one bounded index in memory. A hit requires the same limits and a fresh digest of the exact bytes being extracted. Restart discards the index.
- `start_us` includes `start_validation_us` (storage, profile and Rust input checks), `quota_mount_us` (through helper readiness), Podman creation, launch and verification. `container_inspections` counts the post-launch inspection calls. Trusted startup uses the same verified inspection for run ownership and namespace lookup; it still checks the live process identity and private network namespace.
- `first_shell_us` is the first successful new PTY spawn for the generation, not time waiting for user input, shell prompt readiness or a build. Reattaching does not replace it. Resume resets the start and first-shell fields.

---

## 4. Core Types, Opaque Identifiers & Typed Failures

### 4.1 Opaque Identifiers (No Podman Authority)
Podman container IDs, OCI bundle paths, image references, and host storage paths are **never** accepted as client authority or returned in any API payload.

| Type | Format | Semantics |
| :--- | :--- | :--- |
| `EnvironmentId` | `env_<16..=64 lowercase hex>` | Daemon-issued opaque environment identity |
| `RunGeneration` | `u64` (`0` = never started, `>= 1` = run) | Monotonically incremented on every successful `StartEnvironment` |
| `SnapshotId` | `snap_<16..=64 lowercase hex>` | Daemon-issued, content-addressed snapshot identity |
| `SnapshotDigest` | `sha256:<64 lowercase hex>` | SHA-256 of the raw snapshot archive; also the format of an opaque cleanup confirmation token |
| `OperationId` | `1..=128` ASCII `[A-Za-z0-9._:-]` (not `.` or `..`) | Client-supplied idempotency key for mutating operations |
| `ShellId` | `sh_<16..=64 lowercase hex>` | Opaque interactive shell session identifier |
| `ServiceStreamId` | `svc_<16..=64 lowercase hex>` | Opaque internal loopback service stream identifier |
| `RustDepBundleId` | `rdep_<16..=64 lowercase hex>` | Content-addressed immutable Rust dependency bundle identifier |
| `RustWarmSeedId` | `rseed_<16..=64 lowercase hex>` | Versioned immutable trusted warm Cargo build seed identifier |

### 4.2 Resource Profile
`ResourceProfile` specifies bounded per-environment budgets and uses `#[serde(deny_unknown_fields)]` so no host bind mounts or runtime passthrough options can sneak in:
- `cpu_millicores`: `100..=16_000` (default `1000`)
- `memory_mib`: `64..=32_768` (default `512`)
- `pids_max`: `16..=4_096` (default `256`)
- `writable_disk_mib`: `64..=65_536` (default `2048`)
- `max_shells`: `1..=16` (default `4`)
- `max_service_streams`: `1..=64` (default `16`)
- `network`: `NetworkMode::Offline` (only mode in v1; private network namespace, no host port publishing)

### 4.3 Typed Failures (`ApiError`)
Every error response carries `{ code, message, retryable, operation_id?, details? }`. Defined `ErrorCode` variants:
`protocol_version_mismatch`, `unsupported_capability`, `invalid_request`, `frame_too_large`, `malformed_frame`, `unauthorized_peer`, `not_found`, `conflict`, `stale_generation`, `duplicate_operation_conflict`, `invalid_state_transition`, `resource_limit_exceeded`, `snapshot_invalid`, `shell_unavailable`, `shell_lost`, `writer_conflict`, `service_unavailable`, `service_not_listening`, `cancelled`, `timeout`, `runtime_unavailable`, `internal`.

---

## 5. Operation Semantics

### 5.1 Lifecycle & Idempotency
- **States**: `creating`, `stopped`, `starting`, `running`, `stopping`, `deleting`, `uncertain { reason }`, `failed { reason }`.
- **Durable transitions & state store**:
  - When configured with `--state-dir` (always enabled in Podman mode), `mitiboxd` persists environment records, ownership metadata, pending transition intents, and completed operation journal entries atomically inside `<state_dir>/daemon/state.json` (`0600` inside a `0700` dir locked by `daemon.lock`).
  - Mutating intent (`creating`, `starting`, `stopping`, `deleting`) is written to disk **before** invoking the runtime backend.
- **Bounded host capacity reservation**:
  - `mitiboxd` enforces host-level ceilings across `max_running_environments`, `max_total_cpu_millicores`, `max_total_memory_mib`, `max_total_pids`, and `max_total_writable_disk_mib` (configurable via CLI flags on `mitiboxd`).
  - Capacity is reserved atomically **before** starting a container and released **only** after verified container exit (or verified cleanup of a failed start). Environments in `starting`, `running`, `stopping`, or unverified `uncertain` states continue holding their reservation.
- **Transitions**:
  - `CreateEnvironment` -> `stopped` at `run_generation = 0`.
  - `StartEnvironment` (and client `resume_environment` / CLI `env resume`, `stopped` -> `running`) increments `run_generation` (`+1`). Starting a previously stopped environment creates a new run generation and does not promise to resurrect prior processes.
  - `StopEnvironment` (`running` -> `stopped`) validates optional `expected_generation` (returning `stale_generation` on mismatch), immediately invalidates all active access leases for that generation, ends the process tree and waits for verified exit, releases host capacity, and retains persistent environment files.
  - `DeleteEnvironment` requires the environment to be `stopped`, requires `confirm_env_id == env_id`, validates optional `expected_generation`, performs a live pre-delete runtime check confirming zero containers claim the environment and private storage ownership matches exactly, and removes only owned private storage. Attempting to delete a `running` or `uncertain` environment returns `conflict`.
- **Client disconnect & daemon restart**:
  - Closing a client Unix socket never stops a running environment or cancels an already-dispatched mutating operation.
  - Running environments survive daemon shutdown and restart; on startup, `mitiboxd` reconciles durable records against live containers and storage before accepting connections, adopting verified running containers at their existing generation and preserving unrelated containers untouched.
- **Ambiguous ownership & `uncertain` recovery**:
  - A running container or matching name alone is never sufficient proof of ownership.
  - When startup reconciliation or live pre-delete verification encounters mismatched ownership labels, duplicate containers, unexpected containers on a stopped/deleting environment, missing running containers, or tampered/symlinked storage, the environment transitions to `uncertain { reason }`.
  - Destructive operations (`start`, `delete`, and unverified `stop` on ambiguous ownership) are blocked with `ErrorCode::Conflict` and structured `details` (`env_state`, `ownership_status: "ambiguous"`, `recovery`). Unrelated and foreign containers are never killed or removed, and internal host paths, raw container IDs, and ownership tokens are never leaked over the wire.
  - When external ambiguity is resolved cleanly (zero conflicting containers and verified-owned storage), restarting `mitiboxd` automatically reconciles the environment back to `stopped` and releases held capacity. (`missing_running_container` remains `uncertain` until confirmed via `stop`.)
- **Duplicate `OperationId` handling**:
  - Mutating requests (`ImportSnapshot`, `CreateEnvironment`, `CreateDevelopmentEnvironment`, `StartEnvironment`, `StopEnvironment`, `DeleteEnvironment`, `RustCacheCleanup`, and `SnapshotCleanup` apply) carry an `OperationId`.
  - The daemon computes a canonical SHA-256 fingerprint of the request and checks its bounded durable operation journal and in-flight map:
    - Same `OperationId` + identical fingerprint (completed) -> returns the cached response with `replayed: true` without executing the runtime mutation again (including across daemon restarts).
    - Same `OperationId` + identical fingerprint (currently in flight) -> awaits the single active execution and returns its response with `replayed: true`.
    - Same `OperationId` + different fingerprint (completed or in flight) -> returns `duplicate_operation_conflict`.

### 5.2 Interactive Shell Attach Semantics (`shell_attach_v1`)
- Every shell RPC (`OpenShell`, `ResizeShell`, `SignalShell`, `DetachShell`, `CloseShell`) binds strictly to `(env_id, expected_generation)` (and `shell_id` once opened). Stale generations or stopped environments are rejected with `stale_generation` / `shell_unavailable`.
- **Verified container boundary**: `PodmanRuntime` spawns independent PTYs strictly inside the ownership-verified running container at `/workspace` as unprivileged user `1000:1000` (with `--detach-keys=` so control bytes pass through unmodified). MitiBox never falls back to a host shell.
- **Single writer**: At most one `ShellMode::ReadWrite` client may attach to a given `shell_id`; a second writer receives `writer_conflict`. `ShellMode::ReadOnly` observers may attach up to daemon limits (`max_attachments_per_shell`), and any `StreamData`, resize, signal, or close attempt from a read-only observer is rejected with `writer_conflict`.
- **Detach vs Close & bounded replay**: Disconnecting or calling `DetachShell` leaves the PTY process running inside the container and releases writer ownership. Reconnecting with `shell_id` resumes the session with bounded in-memory replay (`replay_bytes` capped by daemon `max_replay_buffer_bytes`), trimming split leading UTF-8 continuation bytes and setting `replay_truncated = true` when older output was evicted. Terminal contents are kept strictly out of durable state files and logs. Uncertain input is never buffered for replay after detach, disconnect, or reset.
- **Bounds & invalidation**: Per-environment shell count is capped by `ResourceProfile.max_shells`, and daemon-wide count by `max_total_shells`. Slow readers that exhaust window credits or exceed the daemon stall timeout are disconnected via `StreamReset` carrying `ShellCloseReason::SlowReaderDropped` in `ApiError.details["shell_close_reason"]` rather than stalling the container PTY or fast observers. `StopEnvironment` or a generation advance invalidates all open shell streams (`StreamReset` with `ShellCloseReason::EnvironmentStopped` / `GenerationChanged`). A lost or exited PTY is tombstoned and reported explicitly (`ShellCloseReason::ShellLost` / `Exited` / `Signaled`, and `ErrorCode::ShellLost` on subsequent attach/control) rather than silently replaced.
- **Cancellation**: Either side may send `StreamReset` on the shell's `stream_id` to terminate the attachment cleanly without closing the underlying container PTY.

### 5.3 Internal Service Stream Semantics (`service_stream_v1`)
- `OpenServiceStream` accepts **only** `{ env_id, expected_generation, internal_port }` where `internal_port` is `1..=65535`. Arbitrary hostnames, IP addresses, and URLs are rejected by the schema (`deny_unknown_fields`). `CreateEnvironmentRequest.declared_services` enforces unique service names and unique ports up to `max_declared_services_per_env`.
- Connects **exclusively** to `127.0.0.1:<internal_port>` inside the target environment's private offline network namespace via the daemon's namespace-local `setns` + `SCM_RIGHTS` connector. Never falls back to host loopback, never publishes host ports, and opens zero inbound TCP listeners.
- **Protocol preservation**: Raw bidirectional byte stream multiplexed over `StreamData` + `StreamHalfClose`, preserving HTTP/1.1, HTTP/2, WebSocket framing, and true TCP half-close.
- **Distinct failure codes**:
  - `service_unavailable`: environment is stopped/unavailable or namespace connector failed.
  - `service_not_listening`: namespace connector reached container loopback, and `127.0.0.1:<internal_port>` actively refused the connection.
- **Bounds & invalidation**: Active streams are capped by `ResourceProfile.max_service_streams`, connection `max_streams_per_connection`, and daemon `max_total_service_streams`, governed by `StreamWindowUpdate` credits. `StopEnvironment`, `DeleteEnvironment`, or generation change immediately resets active streams (`StreamReset`) and tears down the underlying container sockets. Either peer may cancel at any time via `StreamReset`.

### 5.4 Cancellation
- In-flight binary streams (including `ImportSnapshot` uploads, shells, and service streams) are cancelled immediately by sending `StreamReset` on that `stream_id`. For `ImportSnapshot`, a cancelled upload discards all buffered bytes without storing a snapshot and returns `ErrorCode::Cancelled`.
- Control-plane cancellation is requested via `CancelOperation { operation_id }`.

### 5.5 Rust Cache Governance (`rust_cache_management_v1`)
- **`RustStoragePreflight` (`RustStoragePreflightRequest` -> `RustStoragePreflightReport`)**, protocol 1.5 or newer: `rust_storage_preflight` estimates one project's staged build and concurrent starts without claiming capacity. Both peers reject the method on older negotiated versions. Supply the actual environment and seed-builder quotas in MiB. The [storage guide](rust-cache-storage.md#plan-a-rust-build) defines the byte estimates, verdicts and optional project preset. The call needs no operation ID.
- **`RustCacheStatus` (`RustCacheStatusRequest` -> `RustCacheStatusReport`)**:
  - Optional filters and pagination: `store` (`dependencies` | `compiler_cache` | `warm_seeds`), `project_id`, `max_entries_per_store`, `offset`.
  - Returns `governance_schema_version`, `backing_filesystem`, `shared_block_accounting_model`, configured `limits` (`RustCacheBudgetConfig`), aggregate and per-store `logical_bytes` vs `allocated_bytes`, `reserved_bytes`, `reclaimable_allocated_bytes`, `pinned_allocated_bytes`, per-store `schema_version`, `trust_rule`, `invalidation_rules`, opaque entry summaries (health, pin state, pin reasons, never leaking host paths), per-project usage, `reuse_summary` (dep bundle reuse, compiler hits/misses/bypasses, warm seed clones/fallbacks, `budget_refusals`, `budget_bypasses`, `fallback_reasons`, `bypass_reasons`), `supported_cleanup_modes`, and `active_reservations`. Detail lists are automatically bounded to fit inside `MAX_FRAME_PAYLOAD_BYTES` (256 KiB), setting `details_truncated`, `entries_truncated`, and `omitted_*_count` when trimmed while preserving exact aggregate totals.
- **`RustCacheCleanup` (`RustCacheCleanupRequest` -> `RustCacheCleanupResponse`)**:
  - Requires an `OperationId` (idempotent replay with `replayed: true` and `duplicate_operation_conflict` on parameter mismatch).
  - Supports `mode` (`inactive_over_budget`, `corrupt_and_incomplete`, `version_mismatch`, `targeted`, `all_inactive`), optional `store`, `project_id`, opaque `entry_id` (`rdep_...`, `rseed_...`, `<ns_id>`, or `<ns_id>:<action_key>`), optional `target_free_bytes`, and `dry_run`.
  - Never removes actively pinned entries, private source, or retained environment data. When budget pressure remains or a targeted entry is pinned, returns `within_budget: false` (when over budget), `skipped_pinned_entries`, `reclaimed_entry_count`, `skipped_pinned_count`, `details_truncated` (bounded to fit `MAX_FRAME_PAYLOAD_BYTES`), and an explicit `refusal_reason`. See [`docs/rust-cache-storage.md`](rust-cache-storage.md) for the full governance, shared-block accounting, and recovery specification.

### 5.6 Snapshot Inventory and Cleanup (`snapshot_management_v1`)

`list_snapshots` takes `params: {}` for the first page. When `next_after` is present, pass it as `params.after` to get the next page in snapshot ID order. Pages contain at most 128 items. The Rust client and CLI collect all pages. Each page reflects the current store, not a reservation. The response carries a `SnapshotInventory` with `schema_version: 1` and `snapshots`, an array of `SnapshotItem` values. Each item has `snapshot_id`, `digest` (null if unknown), `allocated_bytes`, known `project_ids`, referencing `environments` (compact `EnvironmentSummary` values), `seed_ids`, and `protected_reasons`.

Project associations come from Rust or trusted development environments and dependent seeds. A snapshot ID identifies content, not project ownership. Protection reasons are `environment`, `in_flight_import`, `in_flight_create`, `dependent_seed`, and `uncertain_ownership`. Invalid archive/metadata pairs are protected even when no references are known.

`snapshot_cleanup` takes `operation_id`, `snapshot_ids` (1–128 distinct IDs), `dry_run`, and optional `confirm`. There is no implicit scope: the daemon considers only the supplied IDs. Unknown IDs yield `not_found`. An invalid request, such as a dry run with a confirmation or an apply without one, yields `invalid_request`.

1. Preview with `dry_run: true` and no `confirm`. The response identifies eligible `candidates` by ID and returns the `protected` items with their reasons. It includes an opaque `confirmation` in `sha256:<64 lowercase hex>` form only if at least one requested snapshot is eligible. A dry run does not delete or journal anything.
2. Apply with `dry_run: false`, the same set of IDs, and `confirm` set to the preview's token. The stateless token binds the daemon, the sorted requested and eligible ID sets, and their snapshot incarnations. A token does not authorize a different set, changed eligibility, or a replacement snapshot with the same content ID; a mismatch returns `conflict`. Run a fresh preview before trying again.

The `snapshot_cleanup` response includes `schema_version: 1`, `dry_run`, `candidates`, `protected`, `confirmation` (null without a token), `deleted`, `freed_bytes`, and `replayed`. On apply, `freed_bytes` counts `st_blocks * 512` for singly linked files actually removed, not the logical archive size or blocks still referenced by hard links. This is the allocation removed from the managed snapshot store. It is not a change in filesystem free space: external reflink copies, filesystem snapshots and open descriptors can retain blocks. The in-memory fake runtime reports zero.

Apply is journaled by `operation_id`. An exact retry of a completed apply returns the original `deleted` and `freed_bytes` with `replayed: true`. Do not add replayed bytes to a cleanup total again. If deletion is interrupted and snapshots remain, preview the remaining IDs and apply with a new operation ID. Importing again after cleanup can require a new upload even with the original import operation ID.

Warm-seed builds hold a shared lock from base capture through publication. Inventory and cleanup can return `conflict` while a build holds that lock. Cleanup receipts live in a separate optional field of the schema-1 state file, so a 1.3 daemon can read the file after rollback. Older daemons discard those receipts when saving; preview again after a downgrade.

The Rust client exposes `MitiBoxClient::list_snapshots` and `MitiBoxClient::snapshot_cleanup`. At the CLI, use `mitibox snapshot list`, then `mitibox snapshot cleanup --snapshot ID --dry-run`. Repeat `--snapshot` to select multiple IDs. To apply, repeat the same selection with `--confirm sha256:…` instead of `--dry-run`.

---

## 6. Bounded Snapshot Import Format (`mitibox.snapshot.v1`)

MitiBox never accepts implicit host bind mounts. To create an environment, a client streams an immutable snapshot archive over `ImportSnapshot` (`SnapshotFormat::UstarV1`).

### 6.1 Archive Format & Limits
- **Encoding**: Uncompressed POSIX `ustar` tar archive (512-byte blocks, two zero-block terminator). Uncompressed framing eliminates decompression-bomb expansion ambiguity.
- **Integrity**: Client declares `declared_bytes` and `declared_digest` (`sha256:<64 hex>`). The daemon streams chunks under flow control, rejects streams exceeding `declared_bytes` or `limits.snapshot.max_archive_bytes`, and verifies exact SHA-256 match.
- **Default bounds** (`SnapshotLimits`):
  - `max_archive_bytes`: 256 MiB
  - `max_entry_count`: 50,000
  - `max_entry_bytes`: 64 MiB
  - `max_path_bytes`: 512
  - `max_path_depth`: 32
- **Allowed entry types**:
  - Regular files (`'0'` / `'\0'`)
  - Directories (`'5'`, size MUST be 0)
  - Relative in-tree symlinks (`'2'`, size MUST be 0) whose normalized target relative to the link's parent directory remains strictly inside the snapshot root (when `allow_relative_symlinks = true`)
- **Explicitly rejected (`snapshot_invalid`)**:
  - Path traversal (`..`), non-canonical `.`, leading `/` (absolute paths), backslashes, NUL bytes, duplicate paths, or file/directory ancestor collisions
  - Escaping relative symlinks or absolute symlinks
  - Hardlinks (`'1'`), character/block devices (`'3'`, `'4'`), FIFOs (`'6'`), PAX/GNU extension headers
  - Special permission bits (`setuid`, `setgid`, `sticky`: `mode & 0o7000 != 0`)
  - Bad header checksums, missing `ustar` magic, non-512-aligned length, or trailing non-zero data

---

## 7. Runtime Adapter Boundary

`mitibox-runtime::RuntimeAdapter` isolates the daemon from container engine specifics:
- Implementations (`FakeRuntime` today; rootless `PodmanRuntime` in subsequent milestones) accept only validated protocol/runtime structs (`RuntimeImportSnapshot`, `RuntimeCreateEnv`, `RuntimeOpenShell`, `RuntimeOpenServiceStream`).
- All runtime-internal identifiers (container IDs, storage paths, namespaces) remain private inside the adapter and never cross into `mitibox-protocol`.
- Missing runtime prerequisites or unsupported features must return explicit `RuntimeUnavailable` or `UnsupportedCapability` errors — never fall back to running commands on the host.

---

## 8. Pinning the Contract from a Downstream Client (Without a Sibling Checkout)

Downstream Rust consumers (for example, a standalone tool or a Kithyard client adapter) must **not** depend on a sibling relative path such as `path = "../mitibox/crates/mitibox-client"`. MitiBox is not published to crates.io in this release; instead, pin the contract locally via one of these reproducible mechanisms:

1. **Local versioned crate bundle & Cargo directory source (recommended for offline / standalone builds)**:
   Generate the local bundle (never published externally):
   ```bash
   ./scripts/package-client.sh /path/to/mitibox-client-v0.1.0
   ```
   The script verifies that the packaged `mitibox-protocol-0.1.0.crate` and `mitibox-client-0.1.0.crate` manifests contain **zero** `path` dependencies, unpacks Cargo directory-source entries with `.cargo-checksum.json`, copies `fixtures/protocol/v1/`, and writes `SHA256SUMS`.

   In a downstream Rust project, pin exact semver versions in `Cargo.toml` (with zero relative path dependency):
   ```toml
   [dependencies]
   mitibox-client = "=0.1.0"
   mitibox-protocol = "=0.1.0"
   ```
   and configure `.cargo/config.toml` to resolve from your local vendored directory source (combining `directory-source/` with your vendored third-party crates):
   ```toml
   [source.crates-io]
   replace-with = "local-vendor"

   [source.local-vendor]
   directory = "/path/to/vendor-dir"
   ```

2. **Pinned Git tag + commit revision (for Git-backed source builds)**:
   ```toml
   [dependencies]
   mitibox-client = { git = "https://example.invalid/mitibox.git", tag = "api-v1.0.0", rev = "<exact-40-char-commit-sha>" }
   mitibox-protocol = { git = "https://example.invalid/mitibox.git", tag = "api-v1.0.0", rev = "<exact-40-char-commit-sha>" }
   ```
   Commit `Cargo.lock` so the exact crate source and protocol constants (`PROTOCOL_VERSION = 1.5`) are locked reproducibly.

3. **Language-agnostic contract pinning via golden fixtures**:
   - Non-Rust clients can vendor the versioned wire fixtures in `fixtures/protocol/v1/`, listed in `manifest.json`. Use them to verify framing, capability checks, error codes, and JSON serialization against protocol 1.5. `snapshot_management.json` covers inventory, cleanup preview, apply, and replay.
