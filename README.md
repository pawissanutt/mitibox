# MitiBox

MitiBox is a standalone local development service for Linux. Its target test is to run two copies of the same web app on port 3000, edit them in separate terminals, and stop one without affecting the other.

## Workspace Layout

- [`crates/mitibox-protocol`](crates/mitibox-protocol): Versioned wire protocol (`v1.0`), 9-byte binary framing, opaque identifiers, resource profiles, capabilities, and typed errors (zero runtime or Kithyard dependencies).
- [`crates/mitibox-runtime`](crates/mitibox-runtime): `RuntimeAdapter` trait boundary, bounded `mitibox.snapshot.v1` (`ustar`) archive validator/packer/safe extractor, pure-Rust `mitibox-quotafs` FUSE3 quota daemon, rootless Linux `PodmanRuntime`, and deterministic in-memory `FakeRuntime`.
- [`crates/mitibox-daemon`](crates/mitibox-daemon): Local Unix-socket daemon library and `mitiboxd` binary with `0700`/`0600` permissions, `SO_PEERCRED` same-user checks, lockfile-guarded stale-socket recovery, atomic durable lifecycle state (`<state_dir>/daemon/state.json`), bounded host capacity reservation, ownership verification, active access invalidation, startup crash reconciliation, full-duplex multiplexed resumable PTY sessions (`shell_attach_v1`), and zero TCP listeners.
- [`crates/mitibox-client`](crates/mitibox-client): Typed async Rust client (`MitiBoxClient` + `ShellSession`) for local Unix-socket negotiation, lifecycle operations (including `resume_environment`), and resumable interactive shell streams with flow control.
- [`crates/mitibox-cli`](crates/mitibox-cli): Minimal standalone `mitibox` CLI built over `mitibox-client` (with optional resource budget flags on `env create`, `env resume`, and recovery display on `env inspect`).
- [`docs/api-v1.md`](docs/api-v1.md): Full versioned API specification, stream semantics, snapshot format, and downstream client contract pinning guide.
- [`docs/runtime-podman.md`](docs/runtime-podman.md): Rootless Podman runtime, Linux storage quota architecture, minimum supported setup, and live verification guide.
- [`profiles/node-shell/`](profiles/node-shell/): Reproducible shell + Node web OCI profile (`Containerfile` template and offline `build-local-profile.sh`).
- [`examples/offline-node-web/`](examples/offline-node-web/): Self-contained offline Node.js web app example and offline dependency prep instructions.
- [`fixtures/protocol/v1/`](fixtures/protocol/v1/): Golden JSON fixtures for client compatibility, version mismatch, malformed inputs, and duplicate requests.

## Build & Focused Test Commands

Build the entire workspace:

```bash
cargo build --workspace
```

Run all workspace unit, fixture, and CLI integration tests (uses `FakeRuntime`; Podman is not required):

```bash
cargo test --workspace
```

Focused test commands by concern:

```bash
# Protocol framing, opaque IDs, and version negotiation
cargo test -p mitibox-protocol

# Bounded snapshot validation (traversal/symlink/special-file rejection) and FakeRuntime lifecycle
cargo test -p mitibox-runtime

# Private Unix socket permissions, stale-socket recovery, and SO_PEERCRED checks
cargo test -p mitibox-daemon --lib

# Golden protocol fixtures (compatibility, version mismatch, malformed inputs, duplicates, cancellation)
cargo test -p mitibox-daemon --test protocol_fixtures

# Durable lifecycle transitions, capacity reservation, access invalidation, lost replies, and crash reconciliation
cargo test -p mitibox-daemon --test lifecycle_recovery

# Multiplexed private service streams, HTTP/WebSocket, half-close, bounds, and one-sided stop invalidation
cargo test -p mitibox-daemon --test service_streams

# Resumable interactive PTY sessions, single-writer contention, replay, backpressure, and cleanup
cargo test -p mitibox-daemon --test shell_pty

# End-to-end minimal CLI smoke test against mitibox-daemon + FakeRuntime
cargo test -p mitibox-cli --test cli_smoke

# Build the offline reproducible Node + shell profile and run live rootless Podman integration tests
./profiles/node-shell/build-local-profile.sh
cargo test -p mitibox-runtime --test podman_integration -- --ignored --test-threads=1 --nocapture
```

## Running Locally (Rootless Podman)

Build the workspace and offline profile image, then pass the exact pinned `@sha256:` reference:

```bash
PINNED="$(./profiles/node-shell/build-local-profile.sh | awk '/pinned:/ {print $2}')"
cargo build --workspace
./target/debug/mitiboxd \
  --image "$PINNED" \
  --state-dir "$HOME/.local/share/mitibox" \
  --socket "$XDG_RUNTIME_DIR/mitibox/mitiboxd.sock"
```

See [docs/runtime-podman.md](docs/runtime-podman.md) for preflight requirements and the Linux
writable storage budget design.

## Running Locally (Fake Runtime)

Start the daemon on a private Unix socket:

```bash
mkdir -m 0700 -p /tmp/mitibox-dev
cargo run -p mitibox-daemon --bin mitiboxd -- --fake-runtime --socket /tmp/mitibox-dev/mitiboxd.sock
```

Query status and capabilities from another terminal:

```bash
cargo run -p mitibox-cli --bin mitibox -- --socket /tmp/mitibox-dev/mitiboxd.sock status
cargo run -p mitibox-cli --bin mitibox -- --socket /tmp/mitibox-dev/mitiboxd.sock capabilities
```

## Boundaries

MitiBox targets trusted development workloads. Containers share the host kernel. Missing isolation controls must prevent startup rather than cause commands to run on the host.

MitiBox works independently of Kithyard. Kithyard or any other local consumer can pin `mitibox-client` or `mitibox-protocol` (see [docs/api-v1.md](docs/api-v1.md#8-pinning-the-contract-from-a-downstream-client-without-a-sibling-checkout)) without a sibling checkout. MitiBox does not manage agents, tasks, trading accounts, or remote device credentials.
