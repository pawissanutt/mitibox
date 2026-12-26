use mitibox_protocol::{
    ApiError, CapabilitySet, DaemonLimits, DeclaredService, EnvironmentDetail, EnvironmentId,
    EnvironmentSummary, ResourceProfile, RunGeneration, RuntimeHealth, ServiceInfo,
    ServiceStreamId, ShellId, ShellMode, ShellSignal, SnapshotDigest, SnapshotFormat, SnapshotId,
    SnapshotMetadata,
};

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

/// Runtime-returned descriptor for an open internal loopback service stream.
#[derive(Debug, Clone)]
pub struct RuntimeServiceStreamHandle {
    pub service_stream_id: ServiceStreamId,
    pub run_generation: RunGeneration,
    pub internal_port: u16,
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

    fn import_snapshot(&self, req: RuntimeImportSnapshot) -> Result<SnapshotMetadata, ApiError>;

    fn create_environment(&self, req: RuntimeCreateEnv) -> Result<EnvironmentDetail, ApiError>;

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

    fn open_service_stream(
        &self,
        req: RuntimeOpenServiceStream,
    ) -> Result<RuntimeServiceStreamHandle, ApiError>;
}
