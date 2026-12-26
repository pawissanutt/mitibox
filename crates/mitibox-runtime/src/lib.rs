//! Runtime adapter boundary and fake runtime for MitiBox.
//!
//! All container-backend details (such as Podman container IDs, image references, or
//! host storage directories) stay strictly private behind `RuntimeAdapter`.

pub mod adapter;
pub mod fake;
pub mod snapshot;

pub use adapter::{
    RuntimeAdapter, RuntimeCreateEnv, RuntimeImportSnapshot, RuntimeInfo, RuntimeOpenServiceStream,
    RuntimeOpenShell, RuntimeServiceStreamHandle, RuntimeShellHandle,
};
pub use fake::{FakeRuntime, FakeRuntimeConfig};
pub use snapshot::{
    compute_snapshot_digest, pack_directory_snapshot, validate_ustar_snapshot, SnapshotEntryKind,
    UstarBuilder, ValidatedEntry, ValidatedSnapshot,
};
