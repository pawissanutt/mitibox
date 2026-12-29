use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

use mitibox_protocol::{
    ApiError, Capability, CapabilitySet, DaemonLimits, DeclaredService, EnvironmentDetail,
    EnvironmentId, EnvironmentProfile, EnvironmentSummary, ResourceProfile, RunGeneration,
    RuntimeHealth, RustCacheCleanupRequest, RustCacheCleanupResponse, RustCacheReuseSummary,
    RustCacheStatusReport, RustCacheStatusRequest, RustCompilerReuseReport, RustEnvironmentConfig,
    RustEnvironmentStatus, RustStoragePreflightReport, RustStoragePreflightRequest, ServiceInfo,
    ServiceStatus, ServiceStreamId, ShellId, ShellMode, ShellSignal, SnapshotDigest, SnapshotFormat,
    SnapshotId, SnapshotMetadata,
};

use crate::ownership::{ObservedContainer, RunOwnership, StorageInspection, StorageOwnership};
use crate::pty::{RuntimePty, RuntimeSpawnPty};
use crate::rust_cache_store::{CacheReconciliationReport, EnvironmentCachePin};

/// Failure outcome from `RuntimeAdapter::start_owned_container`.
#[derive(Debug, Clone)]
pub enum StartContainerError {
    /// Start failed, and the runtime verified that no container or mount remains allocated.
    /// The daemon may safely roll back to `Stopped` and release reserved host capacity.
    FailedCleanedUp(ApiError),
    /// Start failed and cleanup or container exit could not be verified.
    /// The daemon MUST mark the environment `Uncertain` and keep host capacity reserved.
    Uncertain { reason: String, error: ApiError },
}

/// Static and dynamic metadata exposed by a runtime adapter to the daemon.
///
/// Note: Intentionally omits container engine handles, image digests, or host socket paths.
#[derive(Debug, Clone)]
pub struct RuntimeInfo {
    pub health: RuntimeHealth,
    pub capabilities: CapabilitySet,
    pub limits: DaemonLimits,
    pub snapshot_count: u32,
}

/// Request passed across the runtime boundary to import a validated snapshot archive.
///
/// The daemon streams and bounds raw bytes before handing them to the runtime adapter;
/// host filesystem bind paths are never part of this contract.
#[derive(Debug, Clone)]
pub struct RuntimeImportSnapshot {
    pub format: SnapshotFormat,
    pub declared_digest: SnapshotDigest,
    pub archive_bytes: Vec<u8>,
}

/// Request passed across the runtime boundary to create a new environment from a snapshot.
#[derive(Debug, Clone)]
pub struct RuntimeCreateEnv {
    pub snapshot_id: SnapshotId,
    pub name: Option<String>,
    pub resources: ResourceProfile,
    pub declared_services: Vec<DeclaredService>,
    pub profile: EnvironmentProfile,
    pub rust: Option<RustEnvironmentConfig>,
}

/// Verified storage provisioning result returned to the daemon.
#[derive(Debug, Clone)]
pub struct ProvisionedStorage {
    pub snapshot: SnapshotMetadata,
    pub rust_status: Option<RustEnvironmentStatus>,
}

/// Request passed across the runtime boundary to open or resume a PTY shell.
#[derive(Debug, Clone)]
pub struct RuntimeOpenShell {
    pub env_id: EnvironmentId,
    pub expected_generation: RunGeneration,
    pub shell_id: Option<ShellId>,
    pub mode: ShellMode,
    pub cols: u16,
    pub rows: u16,
    pub replay_bytes: u32,
}

/// Runtime-returned descriptor for an attached shell session.
#[derive(Debug, Clone)]
pub struct RuntimeShellHandle {
    pub shell_id: ShellId,
    pub run_generation: RunGeneration,
    pub replay_truncated: bool,
}

/// Request passed across the runtime boundary to open a loopback byte stream inside an environment.
#[derive(Debug, Clone)]
pub struct RuntimeOpenServiceStream {
    pub env_id: EnvironmentId,
    pub expected_generation: RunGeneration,
    pub internal_port: u16,
}

/// Connected private byte-stream transport backing an open internal service stream.
#[derive(Debug)]
pub enum RuntimeServiceTransport {
    /// Connected native TCP socket inside a container's private network namespace.
    Tcp(std::net::TcpStream),
    /// Connected Unix socket pair endpoint used by the deterministic in-memory `FakeRuntime`.
    Unix(std::os::unix::net::UnixStream),
}

/// Runtime-returned descriptor for an open internal loopback service stream.
#[derive(Debug)]
pub struct RuntimeServiceStreamHandle {
    pub service_stream_id: ServiceStreamId,
    pub run_generation: RunGeneration,
    pub internal_port: u16,
    pub transport: RuntimeServiceTransport,
}

/// Abstract runtime boundary implemented by production (rootless Podman) and test (`FakeRuntime`)
/// backends.
///
/// Security and isolation invariants:
/// - Must never expose Podman container IDs, OCI paths, or host handles in returned protocol types.
/// - Must never perform implicit host bind mounts.
/// - Must return `ErrorCode::UnsupportedCapability` for any capability not advertised in
///   `info().capabilities.supported`.
pub trait RuntimeAdapter: Send + Sync {
    fn info(&self) -> RuntimeInfo;

    /// Optional private persistent state directory backing this runtime adapter.
    fn state_dir(&self) -> Option<&Path> {
        None
    }

    fn import_snapshot(&self, req: RuntimeImportSnapshot) -> Result<SnapshotMetadata, ApiError>;

    /// Return metadata for all snapshots persisted by this runtime backend.
    fn list_snapshots(&self) -> Result<Vec<SnapshotMetadata>, ApiError>;

    /// The daemon prevents new references from registration through deletion.
    fn manage_snapshots(
        &self,
        _pins: crate::retention::SnapshotPins,
        _query: crate::retention::SnapshotQuery,
    ) -> Result<mitibox_protocol::Response, ApiError> {
        Err(ApiError::unsupported_capability(
            mitibox_protocol::Capability::SnapshotManagementV1,
            "snapshot management is unavailable",
        ))
    }

    fn create_environment(&self, req: RuntimeCreateEnv) -> Result<EnvironmentDetail, ApiError>;

    /// Provision private environment storage bound to `ownership` and extract the snapshot once.
    fn provision_environment_storage(
        &self,
        ownership: &StorageOwnership,
        req: &RuntimeCreateEnv,
    ) -> Result<ProvisionedStorage, ApiError>;

    /// Owner policy is runtime configuration, never part of a snapshot or client request.
    fn trusted_development_allowed(&self, _project: &mitibox_protocol::ProjectId) -> bool {
        false
    }

    /// A recovered Forge store environment still requires both current host grants.
    fn forge_store_allowed(&self, _config: &RustEnvironmentConfig) -> bool {
        false
    }

    fn provision_profiled_storage(
        &self,
        ownership: &StorageOwnership,
        req: &RuntimeCreateEnv,
        _report: Option<&mut mitibox_protocol::DevelopmentReport>,
    ) -> Result<ProvisionedStorage, ApiError> {
        self.provision_environment_storage(ownership, req)
    }

    /// Inspect environment storage ownership without following symlinks.
    fn inspect_environment_storage(
        &self,
        ownership: &StorageOwnership,
    ) -> Result<StorageInspection, ApiError>;

    /// Recover the original selection after storage was published but create was not journaled.
    /// Called only after verifying storage ownership. Never resolve fallback a second time.
    fn recover_rust_status(
        &self,
        _ownership: &StorageOwnership,
        _config: &RustEnvironmentConfig,
    ) -> Result<RustEnvironmentStatus, ApiError> {
        Err(ApiError::new(
            mitibox_protocol::ErrorCode::Conflict,
            "Rust profile marker unavailable during recovery",
        ))
    }

    /// Clean up uncommitted staging storage for `env_id` after verifying it is not a symlink.
    fn cleanup_staging_storage(&self, env_id: &EnvironmentId) -> Result<(), ApiError>;

    /// Re-verify exact storage ownership and remove only owned private storage for `env_id`.
    fn remove_environment_storage(&self, ownership: &StorageOwnership) -> Result<(), ApiError>;

    /// Start a container carrying full `ownership` labels and return its runtime container ID.
    fn start_owned_container(
        &self,
        ownership: &RunOwnership,
        resources: &ResourceProfile,
    ) -> Result<String, StartContainerError>;

    fn start_profiled_container(
        &self,
        ownership: &RunOwnership,
        resources: &ResourceProfile,
        _rust: Option<&RustEnvironmentConfig>,
        _report: Option<&mut mitibox_protocol::DevelopmentReport>,
    ) -> Result<String, StartContainerError> {
        self.start_owned_container(ownership, resources)
    }

    /// Register an already-running container as active after verifying exact `ownership`.
    fn adopt_running_container(&self, ownership: &RunOwnership) -> Result<(), ApiError>;

    /// Recheck observed limits when recovering a run, including an interrupted start.
    fn adopt_profiled_container(
        &self,
        ownership: &RunOwnership,
        _profile: Option<(&ResourceProfile, &mut mitibox_protocol::DevelopmentReport)>,
    ) -> Result<(), ApiError> {
        self.adopt_running_container(ownership)
    }

    /// Stop an exactly verified owned container, wait for verified exit, and clean up its mount.
    fn stop_and_verify_owned_container(&self, ownership: &RunOwnership) -> Result<(), ApiError>;

    /// Remove an already-exited container after verifying exact `ownership`, and clean up its mount.
    fn cleanup_exited_owned_container(&self, ownership: &RunOwnership) -> Result<(), ApiError>;

    /// Clean up any lingering quota mount helper for `env_id`.
    fn cleanup_environment_mount(&self, env_id: &EnvironmentId) -> Result<(), ApiError>;

    /// Observe all containers known to the local runtime backend for reconciliation.
    fn observe_containers(&self) -> Result<Vec<ObservedContainer>, ApiError>;

    fn list_environments(&self) -> Result<Vec<EnvironmentSummary>, ApiError>;

    fn inspect_environment(&self, env_id: &EnvironmentId) -> Result<EnvironmentDetail, ApiError>;

    fn start_environment(&self, env_id: &EnvironmentId) -> Result<EnvironmentDetail, ApiError>;

    fn stop_environment(
        &self,
        env_id: &EnvironmentId,
        expected_generation: Option<RunGeneration>,
    ) -> Result<EnvironmentDetail, ApiError>;

    fn delete_environment(
        &self,
        env_id: &EnvironmentId,
        expected_generation: Option<RunGeneration>,
    ) -> Result<(), ApiError>;

    fn open_shell(&self, req: RuntimeOpenShell) -> Result<RuntimeShellHandle, ApiError>;

    /// Spawn a fresh interactive PTY inside the verified running container bound to `req.ownership`.
    fn spawn_pty(&self, req: RuntimeSpawnPty) -> Result<Arc<dyn RuntimePty>, ApiError>;

    fn resize_shell(
        &self,
        env_id: &EnvironmentId,
        expected_generation: RunGeneration,
        shell_id: &ShellId,
        cols: u16,
        rows: u16,
    ) -> Result<(), ApiError>;

    fn signal_shell(
        &self,
        env_id: &EnvironmentId,
        expected_generation: RunGeneration,
        shell_id: &ShellId,
        signal: ShellSignal,
    ) -> Result<(), ApiError>;

    fn detach_shell(
        &self,
        env_id: &EnvironmentId,
        expected_generation: RunGeneration,
        shell_id: &ShellId,
    ) -> Result<(), ApiError>;

    fn close_shell(
        &self,
        env_id: &EnvironmentId,
        expected_generation: RunGeneration,
        shell_id: &ShellId,
    ) -> Result<(), ApiError>;

    fn list_services(
        &self,
        env_id: &EnvironmentId,
        expected_generation: RunGeneration,
    ) -> Result<Vec<ServiceInfo>, ApiError>;

    /// Passively inspect which numeric loopback ports are actively listening inside the running
    /// environment's private network namespace.
    fn probe_service_ports(
        &self,
        _env_id: &EnvironmentId,
        _expected_generation: RunGeneration,
        _ports: &[u16],
    ) -> Result<BTreeMap<u16, ServiceStatus>, ApiError> {
        let caps = self.info().capabilities;
        let reason = caps
            .unsupported_reason(Capability::ServiceStreamV1)
            .unwrap_or("service stream probing is not supported by active runtime");
        Err(ApiError::unsupported_capability(
            Capability::ServiceStreamV1,
            reason,
        ))
    }

    fn open_service_stream(
        &self,
        req: RuntimeOpenServiceStream,
    ) -> Result<RuntimeServiceStreamHandle, ApiError>;

    /// Return the latest compiler-cache metrics for an environment when compiler caching is
    /// enabled on this runtime adapter.
    fn rust_compiler_cache_report(
        &self,
        _env_id: &EnvironmentId,
    ) -> Option<RustCompilerReuseReport> {
        None
    }

    /// Return bounded Rust cache status across dependency, compiler, and warm seed stores.
    fn rust_cache_status(
        &self,
        _req: &RustCacheStatusRequest,
        _env_pins: &[EnvironmentCachePin],
        _reuse_overlay: Option<RustCacheReuseSummary>,
    ) -> Result<RustCacheStatusReport, ApiError> {
        let caps = self.info().capabilities;
        let reason = caps
            .unsupported_reason(Capability::RustCacheManagementV1)
            .unwrap_or("bounded Rust cache management is not enabled on this runtime");
        Err(ApiError::unsupported_capability(
            Capability::RustCacheManagementV1,
            reason,
        ))
    }

    /// Preview host and cache storage headroom without reserving or reclaiming it.
    fn rust_storage_preflight(
        &self,
        _req: &RustStoragePreflightRequest,
        _env_pins: &[EnvironmentCachePin],
        _host_limit_mib: u64,
        _host_reserved_mib: u64,
    ) -> Result<RustStoragePreflightReport, ApiError> {
        let caps = self.info().capabilities;
        let reason = caps
            .unsupported_reason(Capability::RustCacheManagementV1)
            .unwrap_or("Rust storage preflight is not enabled on this runtime");
        Err(ApiError::unsupported_capability(
            Capability::RustCacheManagementV1,
            reason,
        ))
    }

    /// Execute safe, bounded Rust cache cleanup respecting active pins and budgets.
    fn rust_cache_cleanup(
        &self,
        _req: &RustCacheCleanupRequest,
        _env_pins: &[EnvironmentCachePin],
    ) -> Result<RustCacheCleanupResponse, ApiError> {
        let caps = self.info().capabilities;
        let reason = caps
            .unsupported_reason(Capability::RustCacheManagementV1)
            .unwrap_or("bounded Rust cache management is not enabled on this runtime");
        Err(ApiError::unsupported_capability(
            Capability::RustCacheManagementV1,
            reason,
        ))
    }

    /// Reconcile incomplete writes, stale reservations, and orphan blobs on daemon startup.
    fn reconcile_rust_cache_stores(
        &self,
        _env_pins: &[EnvironmentCachePin],
    ) -> Result<CacheReconciliationReport, ApiError> {
        Ok(CacheReconciliationReport::default())
    }
}
