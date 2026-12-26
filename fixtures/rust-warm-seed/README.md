# Rust Warm Seed Regression Fixture

Self-contained multi-crate Rust fixture exercised by
`crates/mitibox-runtime/tests/rust_warm_seed_podman_integration.rs` (intentionally not a member of
the root MitiBox Cargo workspace).

It includes:
- A local path library crate (`crates/core_math`) so leaf edits to `src/main.rs` reuse both
  external and local dependency artifacts via Cargo fingerprints.
- A build script (`build.rs`) tracking both `assets/stamp.txt` (`rerun-if-changed`) and
  `WARM_BUILD_TAG` (`rerun-if-env-changed`).
- A removable module (`src/extra.rs`) to verify file deletion propagates cleanly without stale
  fingerprints.
- Placeholder dependency specs filled in by the test harness inside a disposable temporary directory
  pointing at a local registry mirror and a local `file://` Git repository (with no hardcoded host
  paths checked into this repository).
