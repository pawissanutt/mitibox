//! Runtime adapter boundary and fake runtime for MitiBox.
//!
//! All container-backend details (such as Podman container IDs, image references, or
//! host storage directories) stay strictly private behind `RuntimeAdapter`.

pub mod adapter;
pub mod fake;
pub mod netns;
pub mod ownership;
pub mod podman;
pub mod pty;
pub mod quotafs;
pub mod snapshot;

pub use adapter::{
    RuntimeAdapter, RuntimeCreateEnv, RuntimeImportSnapshot, RuntimeInfo, RuntimeOpenServiceStream,
    RuntimeOpenShell, RuntimeServiceStreamHandle, RuntimeServiceTransport, RuntimeShellHandle,
    StartContainerError,
};
pub use fake::{FakeRuntime, FakeRuntimeConfig, FakeServiceHandler, FakeStartFault, FakeStopFault};
pub use netns::{ContainerNetnsTarget, NamespaceId};
pub use ownership::{
    container_relates_to_env, generate_random_hex_16, ContainerRunState, ObservedContainer,
    OwnershipToken, RunOwnership, RuntimeInstanceId, StorageInspection, StorageOwnership,
    StorageToken,
};
pub use podman::{
    build_podman_create_args, parse_podman_inspect_json, parse_podman_ps_json, ExecOutput,
    PinnedImageRef, PodmanRuntime, PodmanRuntimeConfig, PreflightReport, StartFaultStage,
    WritableBudgetSplit,
};
pub use pty::{build_podman_exec_pty_args, PodmanPty, RuntimePty, RuntimePtyExit, RuntimeSpawnPty};
pub use snapshot::{
    compute_snapshot_digest, extract_validated_ustar_snapshot, pack_directory_snapshot,
    validate_ustar_snapshot, SnapshotEntryKind, UstarBuilder, ValidatedEntry, ValidatedSnapshot,
};
