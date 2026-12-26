# Offline Rust App Example

Minimal locked Rust binary example demonstrating reusable offline Rust toolchains and immutable
vendored Cargo dependencies (both a registry crate and a pinned Git dependency).

See [docs/rust-offline-deps.md](../../docs/rust-offline-deps.md) for the full architecture and
trusted preparation workflow.

## Preparing and Running Offline

1. Build the pinned offline Rust profile image:

   ```bash
   RUST_PINNED="$(./profiles/rust-shell/build-local-profile.sh | awk '/^  pinned:/ {print $2}')"
   ```

2. Prepare the immutable dependency bundle once on the trusted host path for a locked project
   containing `Cargo.toml` and `Cargo.lock` (every registry crate must carry a SHA-256 `checksum`
   and every Git crate must pin an exact 40-hex commit `#<rev>`):

   ```bash
   # Against a local Cargo registry mirror (offline; default):
   mitibox rust prepare \
     --source /path/to/your-locked-rust-app \
     --project demo-app \
     --trust-boundary local-trusted \
     --image "$RUST_PINNED" \
     --state-dir "$HOME/.local/share/mitibox" \
     --local-registry /path/to/local-registry
   ```

   For an end-to-end automated fixture that constructs a disposable local registry crate and a
   pinned local Git dependency (with a planted `.git/hooks/post-checkout` sentinel), deletes both
   upstream sources after preparation, and builds in two fresh offline rootless Podman
   environments, run:

   ```bash
   cargo test -p mitibox-runtime --test rust_podman_integration -- --ignored --test-threads=1 --nocapture
   ```
