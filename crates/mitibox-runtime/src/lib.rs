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
pub mod rust_cache;
pub mod rust_cache_wire;
pub mod rust_deps;
pub mod snapshot;

pub use adapter::{
    ProvisionedStorage, RuntimeAdapter, RuntimeCreateEnv, RuntimeImportSnapshot, RuntimeInfo,
    RuntimeOpenServiceStream, RuntimeOpenShell, RuntimeServiceStreamHandle,
    RuntimeServiceTransport, RuntimeShellHandle, StartContainerError,
};
pub use fake::{
    FakeRuntime, FakeRuntimeConfig, FakeRustConfig, FakeServiceHandler, FakeStartFault,
    FakeStopFault,
};
pub use netns::{ContainerNetnsTarget, NamespaceId};
pub use ownership::{
    container_relates_to_env, generate_random_hex_16, ContainerRunState, ObservedContainer,
    OwnershipToken, RunOwnership, RuntimeInstanceId, StorageInspection, StorageOwnership,
    StorageToken,
};
pub use podman::{
    build_podman_create_args, build_podman_create_args_with_rust, parse_podman_inspect_json,
    parse_podman_ps_json, ExecOutput, PinnedImageRef, PodmanRuntime, PodmanRuntimeConfig,
    PreflightReport, RustContainerMounts, RustProfileConfig, StartFaultStage,
    VerifiedRustProfile, WritableBudgetSplit,
};
pub use pty::{build_podman_exec_pty_args, PodmanPty, RuntimePty, RuntimePtyExit, RuntimeSpawnPty};
pub use rust_cache::{
    constant_time_eq, hmac_sha256, probe_rust_image_compiler_wrapper,
    seed_rust_compiler_cache_in_podman, CacheNamespaceScope, CacheNamespaceStats,
    CacheRejectReason, CachedActionHit, CompilerCacheBackend, FetchResult,
    MediatedRustcCacheBackend, MediatorRole, RustCacheMediator, SeedRustCacheReport,
    SeedRustCacheRequest, StoreActionInput, TrustedProducerContext, CONTAINER_RUSTC_WRAPPER_PATH,
    CONTAINER_RUST_CACHE_DIR, CONTAINER_RUST_CACHE_SOCK,
};
pub use rust_cache_wire::{RUST_CACHE_BACKEND_NAME, RUST_CACHE_SCHEMA_VERSION};
pub use rust_deps::{
    diff_lockfile_against_manifest, generate_offline_cargo_config, initial_rust_environment_status,
    initial_rust_environment_status_with_cache, inspect_rust_dep_bundle, list_rust_dep_bundles,
    parse_cargo_json_build_report, parse_cargo_lock, prepare_rust_dependency_bundle,
    probe_rust_image_toolchain, remove_readonly_tree, rust_internal_paths,
    rust_internal_paths_with_cache, verify_rust_dep_bundle, LockfileDiff,
    LockedPackage, PrepareRustDepsRequest, PreparedRustBundle, RustDepBundleManifest,
    RustDependencyPolicy, RustToolchainRecord, SanitizedBundleManifest, VerifiedCrateSource,
    VerifiedImageToolchain, VerifiedRustBundleMount, VerifiedSourceKind,
    CONTAINER_RUSTUP_HOME, CONTAINER_RUST_CARGO_CONFIG_DIR, CONTAINER_RUST_CARGO_CONFIG_FILE,
    CONTAINER_RUST_CARGO_HOME, CONTAINER_RUST_DEPS_DIR, CONTAINER_RUST_TARGET_DIR,
    CONTAINER_RUST_VENDOR_DIR, CONTAINER_RUST_WORKSPACE_DIR, RUST_DEP_BUNDLE_SCHEMA_VERSION,
};
pub use snapshot::{
    compute_snapshot_digest, extract_validated_ustar_snapshot, pack_directory_snapshot,
    validate_ustar_snapshot, SnapshotEntryKind, UstarBuilder, ValidatedEntry, ValidatedSnapshot,
};
