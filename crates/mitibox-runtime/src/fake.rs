use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::{Arc, Condvar, Mutex};

use mitibox_protocol::{
    ApiError, Capability, CapabilitySet, DaemonLimits, DeclaredService, EnvironmentDetail,
    EnvironmentId, EnvironmentProfile, EnvironmentState, EnvironmentSummary, ErrorCode,
    ResourceProfile, RunGeneration, RuntimeHealth, RustCacheBudgetConfig, RustCacheCleanupRequest,
    RustCacheCleanupResponse, RustCacheReuseSummary, RustCacheStatusReport, RustCacheStatusRequest,
    RustCompilerReuseReport, RustEnvironmentStatus, RustStoragePreflightReport,
    RustStoragePreflightRequest, RustWarmSeedMode, ServiceInfo, ServiceStatus, ServiceStreamId,
    ShellId, ShellSignal, SnapshotDigest, SnapshotId, SnapshotMetadata, UnsupportedCapability,
};
use sha2::{Digest, Sha256};

use crate::adapter::{
    ProvisionedStorage, RuntimeAdapter, RuntimeCreateEnv, RuntimeImportSnapshot, RuntimeInfo,
    RuntimeOpenServiceStream, RuntimeOpenShell, RuntimeServiceStreamHandle,
    RuntimeServiceTransport, RuntimeShellHandle, StartContainerError,
};
use crate::cow::CowCapabilities;
use crate::ownership::{
    generate_random_hex_16, ContainerRunState, ObservedContainer, RunOwnership, RuntimeInstanceId,
    StorageInspection, StorageOwnership, StorageToken,
};
use crate::pty::{RuntimePty, RuntimePtyExit, RuntimeSpawnPty};
use crate::rust_cache_store::{
    CacheReconciliationReport, EnvironmentCachePin, RustCacheStoreManager,
};
use crate::rust_deps::{
    initial_rust_environment_status, initial_rust_environment_status_with_cache,
    verify_rust_dep_bundle, RustDependencyPolicy, VerifiedImageToolchain,
};
use crate::rust_warm_seed::{
    cloned_warm_seed_report, fallback_warm_seed_report, verify_rust_warm_seed_for_clone,
    WarmSeedValidationOutcome, WorkspaceDiffStats,
};
use crate::snapshot::{validate_ustar_snapshot, SnapshotEntryKind};

/// Handler invoked by `FakeRuntime` when a client connects to a simulated internal service port.
pub type FakeServiceHandler = Arc<dyn Fn(UnixStream) + Send + Sync>;

/// Fault injection modes for `FakeRuntime::start_owned_container`.
#[derive(Debug, Clone)]
pub enum FakeStartFault {
    /// Fail start cleanly without leaving a container allocated.
    FailedCleanedUp(String),
    /// Fail start leaving state unverified (optionally inserting a running container).
    Uncertain { reason: String, leave_running: bool },
}

/// Fault injection modes for `FakeRuntime::stop_and_verify_owned_container`.
#[derive(Debug, Clone)]
pub enum FakeStopFault {
    /// Return error while keeping the container running (simulates unverified exit).
    FailKeepRunning(String),
    /// Return error without removing the container (simulates inspect failure).
    FailUnverified(String),
}

type StartHook = Arc<dyn Fn(&RunOwnership) -> Result<(), StartContainerError> + Send + Sync>;
type StopHook = Arc<dyn Fn(&RunOwnership) -> Result<(), ApiError> + Send + Sync>;

/// Optional opt-in offline Rust verification settings for `FakeRuntime`.
#[derive(Debug, Clone)]
pub struct FakeRustConfig {
    pub state_dir: PathBuf,
    pub image_digest: String,
    pub toolchain: VerifiedImageToolchain,
    pub policy: RustDependencyPolicy,
    pub compiler_cache_enabled: bool,
    pub cow_capabilities: CowCapabilities,
}

impl FakeRustConfig {
    pub fn default_cow_capabilities() -> CowCapabilities {
        CowCapabilities::select_preferred(
            "ext4".to_string(),
            false,
            Some("ioctl(FICLONE) not supported on ext4".to_string()),
            true,
            None,
        )
    }
}

/// Configuration for the in-memory `FakeRuntime`.
#[derive(Debug, Clone)]
pub struct FakeRuntimeConfig {
    pub ready: bool,
    pub summary: String,
    pub limits: DaemonLimits,
    /// Explicit set of capabilities enabled on this fake instance.
    /// Any capability in `Capability::ALL` absent from this set is reported as explicitly
    /// unsupported with a clear reason.
    pub supported_capabilities: BTreeSet<Capability>,
    pub rust: Option<FakeRustConfig>,
    pub cache_budgets: RustCacheBudgetConfig,
}

impl Default for FakeRuntimeConfig {
    fn default() -> Self {
        let mut supported = BTreeSet::new();
        supported.insert(Capability::LifecycleV1);
        supported.insert(Capability::SnapshotImportV1);
        supported.insert(Capability::SnapshotManagementV1);
        supported.insert(Capability::StreamCancellationV1);
        Self {
            ready: true,
            summary: "in-memory fake runtime ready (Podman not required)".to_string(),
            limits: DaemonLimits::default(),
            supported_capabilities: supported,
            rust: None,
            cache_budgets: RustCacheBudgetConfig::default(),
        }
    }
}

impl FakeRuntimeConfig {
    /// Configuration enabling `Capability::ServiceStreamV1` for deterministic non-Podman
    /// service stream integration tests.
    pub fn with_service_streams() -> Self {
        let mut cfg = Self::default();
        cfg.supported_capabilities
            .insert(Capability::ServiceStreamV1);
        cfg
    }

    /// Configuration enabling `Capability::ShellAttachV1` backed by pure in-memory simulated PTYs.
    pub fn with_shell_attach() -> Self {
        let mut cfg = Self::default();
        cfg.supported_capabilities.insert(Capability::ShellAttachV1);
        cfg
    }

    /// Configuration enabling opt-in `Capability::RustOfflineDepsV1` backed by real bundle
    /// verification without Podman.
    pub fn with_rust_offline_deps(rust: FakeRustConfig) -> Self {
        let mut cfg = Self::default();
        cfg.supported_capabilities.insert(Capability::RustOfflineDepsV1);
        cfg.supported_capabilities.insert(Capability::RustBuildBackendV1);
        cfg.supported_capabilities.insert(Capability::RustCacheManagementV1);
        if rust.compiler_cache_enabled {
            cfg.supported_capabilities
                .insert(Capability::RustCompilerCacheV1);
        }
        cfg.rust = Some(rust);
        cfg
    }

    /// Configuration enabling both `RustOfflineDepsV1` and `RustCompilerCacheV1` on `FakeRuntime`.
    pub fn with_rust_compiler_cache(mut rust: FakeRustConfig) -> Self {
        rust.compiler_cache_enabled = true;
        Self::with_rust_offline_deps(rust)
    }

    /// Configuration enabling opt-in `RustOfflineDepsV1` and `RustWarmSeedV1` backed by real
    /// seed verification without Podman.
    pub fn with_rust_warm_seeds(rust: FakeRustConfig) -> Self {
        let mut cfg = Self::default();
        cfg.supported_capabilities.insert(Capability::RustOfflineDepsV1);
        cfg.supported_capabilities.insert(Capability::RustBuildBackendV1);
        cfg.supported_capabilities.insert(Capability::RustCacheManagementV1);
        if rust.compiler_cache_enabled {
            cfg.supported_capabilities
                .insert(Capability::RustCompilerCacheV1);
        }
        if rust.cow_capabilities.selected.is_some() {
            cfg.supported_capabilities
                .insert(Capability::RustWarmSeedV1);
        }
        cfg.rust = Some(rust);
        cfg
    }

    /// Attach explicit Rust cache storage budgets to this fake runtime configuration.
    pub fn with_rust_cache_budgets(mut self, budgets: RustCacheBudgetConfig) -> Self {
        self.cache_budgets = budgets;
        self
    }
}

#[derive(Debug, Clone)]
struct FakeStorage {
    ownership: Option<StorageOwnership>,
    _snapshot_id: Option<SnapshotId>,
    rust_status: Option<RustEnvironmentStatus>,
    files: BTreeMap<String, Vec<u8>>,
    staging_only: bool,
    ambiguous_reason: Option<String>,
}

#[derive(Debug, Clone)]
struct FakeEnvRecord {
    env_id: EnvironmentId,
    /// Private backend-only handle. Tests assert this value NEVER appears on the wire.
    _private_backend_handle: String,
    name: Option<String>,
    profile: EnvironmentProfile,
    snapshot_id: SnapshotId,
    snapshot_digest: SnapshotDigest,
    state: EnvironmentState,
    run_generation: RunGeneration,
    resources: ResourceProfile,
    declared_services: Vec<DeclaredService>,
    rust_status: Option<RustEnvironmentStatus>,
}

impl FakeEnvRecord {
    fn to_summary(&self) -> EnvironmentSummary {
        EnvironmentSummary {
            env_id: self.env_id.clone(),
            name: self.name.clone(),
            profile: self.profile,
            snapshot_id: self.snapshot_id.clone(),
            state: self.state.clone(),
            run_generation: self.run_generation,
        }
    }

    fn to_detail(&self) -> EnvironmentDetail {
        EnvironmentDetail {
            env_id: self.env_id.clone(),
            name: self.name.clone(),
            profile: self.profile,
            snapshot_id: self.snapshot_id.clone(),
            snapshot_digest: self.snapshot_digest.clone(),
            state: self.state.clone(),
            run_generation: self.run_generation,
            resources: self.resources.clone(),
            declared_services: self.declared_services.clone(),
            active_shells: 0,
            active_service_streams: 0,
            rust: self.rust_status.clone().map(Box::new),
            development: None,
        }
    }
}

#[derive(Default)]
struct FakeState {
    next_seq: u64,
    container_seq: u64,
    snapshots: BTreeMap<SnapshotId, SnapshotMetadata>,
    snapshots_by_digest: BTreeMap<SnapshotDigest, SnapshotId>,
    snapshot_lockfiles: BTreeMap<SnapshotId, String>,
    snapshot_archives: BTreeMap<SnapshotId, Vec<u8>>,
    snapshot_incarnations: BTreeMap<SnapshotId, String>,
    environments: BTreeMap<EnvironmentId, FakeEnvRecord>,
    storage: BTreeMap<EnvironmentId, FakeStorage>,
    containers: BTreeMap<String, ObservedContainer>,
    adopted: BTreeSet<EnvironmentId>,
    simulated_servers: BTreeMap<(EnvironmentId, RunGeneration), BTreeSet<String>>,
    active_ptys: Vec<(EnvironmentId, Arc<FakePty>)>,
    compiler_cache_reports: BTreeMap<EnvironmentId, RustCompilerReuseReport>,
    create_fault: Option<String>,
    start_fault: Option<FakeStartFault>,
    stop_fault: Option<FakeStopFault>,
    delete_fault: Option<String>,
    start_hook: Option<StartHook>,
    stop_hook: Option<StopHook>,
    simulated_services: BTreeMap<(EnvironmentId, u16), FakeServiceHandler>,
    service_connector_faults: BTreeMap<EnvironmentId, String>,
}

impl std::fmt::Debug for FakeState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeState")
            .field("next_seq", &self.next_seq)
            .field("container_seq", &self.container_seq)
            .field("snapshots", &self.snapshots.len())
            .field("environments", &self.environments.len())
            .field("storage", &self.storage.len())
            .field("containers", &self.containers.len())
            .field("adopted", &self.adopted.len())
            .finish()
    }
}

/// Deterministic in-memory `RuntimeAdapter` that exercises the full MitiBox protocol, daemon
/// lifecycle persistence, ownership verification, and crash reconciliation without requiring
/// Podman or any container engine.
#[derive(Debug)]
pub struct FakeRuntime {
    config: FakeRuntimeConfig,
    standalone_instance_id: RuntimeInstanceId,
    state: Arc<Mutex<FakeState>>,
    cache_manager: Mutex<Option<Arc<RustCacheStoreManager>>>,
}

impl FakeRuntime {
    pub fn new(config: FakeRuntimeConfig) -> Self {
        Self {
            config,
            standalone_instance_id: RuntimeInstanceId::generate(),
            state: Arc::new(Mutex::new(FakeState::default())),
            cache_manager: Mutex::new(None),
        }
    }

    pub fn default_fake() -> Self {
        Self::new(FakeRuntimeConfig::default())
    }

    pub fn with_service_streams() -> Self {
        Self::new(FakeRuntimeConfig::with_service_streams())
    }

    /// Construct a `FakeRuntime` with pure in-memory simulated PTYs (`Capability::ShellAttachV1`).
    pub fn with_shell_attach() -> Self {
        Self::new(FakeRuntimeConfig::with_shell_attach())
    }

    fn capability_set(&self) -> CapabilitySet {
        let mut unsupported = Vec::new();
        for &cap in Capability::ALL {
            if !self.config.supported_capabilities.contains(&cap) {
                let reason = match cap {
                    Capability::ShellAttachV1 => {
                        "fake runtime does not provide interactive container PTYs"
                    }
                    Capability::ServiceStreamV1 => {
                        "fake runtime does not provide container network namespace loopback streams"
                    }
                    Capability::RustOfflineDepsV1 | Capability::RustBuildBackendV1 => {
                        "offline Rust profile is not enabled in fake runtime config"
                    }
                    Capability::RustCompilerCacheV1 => {
                        "opt-in mediated Rust compiler cache is not enabled in fake runtime config"
                    }
                    Capability::RustWarmSeedV1 => {
                        "warm Cargo seeds are not enabled in fake runtime config"
                    }
                    Capability::RustCacheManagementV1 => {
                        "bounded Rust cache storage management is not enabled in fake runtime config"
                    }
                    Capability::TrustedDevelopmentV1 => "trusted development requires rootless Podman",
                    Capability::LifecycleV1 => "lifecycle disabled in fake runtime config",
                    Capability::SnapshotManagementV1 => "snapshot management disabled in fake runtime config",
                    Capability::SnapshotImportV1 => {
                        "snapshot import disabled in fake runtime config"
                    }
                    Capability::StreamCancellationV1 => {
                        "stream cancellation disabled in fake runtime config"
                    }
                };
                unsupported.push(UnsupportedCapability {
                    capability: cap,
                    reason: reason.to_string(),
                });
            }
        }
        CapabilitySet {
            supported: self.config.supported_capabilities.clone(),
            unsupported,
        }
    }

    fn require_capability(&self, cap: Capability) -> Result<(), ApiError> {
        let caps = self.capability_set();
        if caps.supports(cap) {
            Ok(())
        } else {
            let reason = caps
                .unsupported_reason(cap)
                .unwrap_or("not supported by active runtime");
            Err(ApiError::unsupported_capability(cap, reason))
        }
    }

    fn require_ready(&self) -> Result<(), ApiError> {
        if !self.config.ready {
            return Err(ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("runtime is not ready: {}", self.config.summary),
            ));
        }
        Ok(())
    }

    /// Expose the count of created environments/provisioned storages for white-box tests.
    pub fn total_created_sequence(&self) -> u64 {
        self.state.lock().expect("fake state lock").next_seq
    }

    /// Expose the count of containers started for white-box deduplication/concurrency tests.
    pub fn total_started_containers(&self) -> u64 {
        self.state.lock().expect("fake state lock").container_seq
    }

    #[doc(hidden)]
    pub fn write_simulated_file(
        &self,
        env_id: &EnvironmentId,
        path: impl Into<String>,
        bytes: Vec<u8>,
    ) -> Result<(), ApiError> {
        let mut state = self.state.lock().expect("fake state lock");
        let st = state.storage.get_mut(env_id).ok_or_else(|| {
            ApiError::new(ErrorCode::NotFound, format!("no storage for '{env_id}'"))
        })?;
        st.files.insert(path.into(), bytes);
        Ok(())
    }

    #[doc(hidden)]
    pub fn read_simulated_file(&self, env_id: &EnvironmentId, path: &str) -> Option<Vec<u8>> {
        self.state
            .lock()
            .expect("fake state lock")
            .storage
            .get(env_id)
            .and_then(|s| s.files.get(path).cloned())
    }

    #[doc(hidden)]
    pub fn inject_container(&self, container: ObservedContainer) {
        self.state
            .lock()
            .expect("fake state lock")
            .containers
            .insert(container.container_id.clone(), container);
    }

    #[doc(hidden)]
    pub fn remove_container_raw(&self, container_id: &str) -> Option<ObservedContainer> {
        self.state
            .lock()
            .expect("fake state lock")
            .containers
            .remove(container_id)
    }

    #[doc(hidden)]
    pub fn set_container_state(&self, container_id: &str, new_state: ContainerRunState) {
        if let Some(c) = self
            .state
            .lock()
            .expect("fake state lock")
            .containers
            .get_mut(container_id)
        {
            c.state = new_state;
        }
    }

    #[doc(hidden)]
    pub fn all_containers(&self) -> Vec<ObservedContainer> {
        self.state
            .lock()
            .expect("fake state lock")
            .containers
            .values()
            .cloned()
            .collect()
    }

    #[doc(hidden)]
    pub fn inject_staging_storage(&self, env_id: EnvironmentId) {
        self.state.lock().expect("fake state lock").storage.insert(
            env_id,
            FakeStorage {
                ownership: None,
                _snapshot_id: None,
                rust_status: None,
                files: BTreeMap::new(),
                staging_only: true,
                ambiguous_reason: None,
            },
        );
    }

    #[doc(hidden)]
    pub fn set_storage_ambiguous(&self, env_id: &EnvironmentId, reason: Option<String>) {
        if let Some(st) = self
            .state
            .lock()
            .expect("fake state lock")
            .storage
            .get_mut(env_id)
        {
            st.ambiguous_reason = reason;
        }
    }

    #[doc(hidden)]
    pub fn storage_exists(&self, env_id: &EnvironmentId) -> bool {
        self.state
            .lock()
            .expect("fake state lock")
            .storage
            .contains_key(env_id)
    }

    #[doc(hidden)]
    pub fn is_adopted(&self, env_id: &EnvironmentId) -> bool {
        self.state
            .lock()
            .expect("fake state lock")
            .adopted
            .contains(env_id)
    }

    #[doc(hidden)]
    pub fn set_create_fault(&self, fault: Option<String>) {
        self.state.lock().expect("fake state lock").create_fault = fault;
    }

    #[doc(hidden)]
    pub fn set_start_fault(&self, fault: Option<FakeStartFault>) {
        self.state.lock().expect("fake state lock").start_fault = fault;
    }

    #[doc(hidden)]
    pub fn set_stop_fault(&self, fault: Option<FakeStopFault>) {
        self.state.lock().expect("fake state lock").stop_fault = fault;
    }

    #[doc(hidden)]
    pub fn set_delete_fault(&self, fault: Option<String>) {
        self.state.lock().expect("fake state lock").delete_fault = fault;
    }

    #[doc(hidden)]
    pub fn set_start_hook(&self, hook: Option<StartHook>) {
        self.state.lock().expect("fake state lock").start_hook = hook;
    }

    #[doc(hidden)]
    pub fn set_stop_hook(&self, hook: Option<StopHook>) {
        self.state.lock().expect("fake state lock").stop_hook = hook;
    }

    #[doc(hidden)]
    pub fn bind_simulated_service(
        &self,
        env_id: EnvironmentId,
        port: u16,
        handler: FakeServiceHandler,
    ) {
        self.state
            .lock()
            .expect("fake state lock")
            .simulated_services
            .insert((env_id, port), handler);
    }

    #[doc(hidden)]
    pub fn unbind_simulated_service(&self, env_id: &EnvironmentId, port: u16) {
        self.state
            .lock()
            .expect("fake state lock")
            .simulated_services
            .remove(&(env_id.clone(), port));
    }

    #[doc(hidden)]
    pub fn set_service_connector_fault(&self, env_id: EnvironmentId, fault: Option<String>) {
        let mut state = self.state.lock().expect("fake state lock");
        match fault {
            Some(msg) => {
                state.service_connector_faults.insert(env_id, msg);
            }
            None => {
                state.service_connector_faults.remove(&env_id);
            }
        }
    }

    fn verify_service_target_locked(
        state: &FakeState,
        env_id: &EnvironmentId,
        expected_generation: RunGeneration,
    ) -> Result<(), ApiError> {
        if let Some(fault) = state.service_connector_faults.get(env_id) {
            return Err(ApiError::new(ErrorCode::ServiceUnavailable, fault.clone()));
        }
        let matching: Vec<&ObservedContainer> = state
            .containers
            .values()
            .filter(|c| c.env_id.as_deref() == Some(env_id.as_str()))
            .collect();
        if matching.len() > 1 {
            return Err(ApiError::new(
                ErrorCode::ServiceUnavailable,
                format!("ambiguous containers for environment '{env_id}'"),
            ));
        }
        if let Some(ctr) = matching.first() {
            if ctr.generation != Some(expected_generation) {
                let current = ctr
                    .generation
                    .map(|g| g.to_string())
                    .unwrap_or_else(|| "unknown".to_string());
                return Err(ApiError::new(
                    ErrorCode::StaleGeneration,
                    format!(
                        "stale run generation for '{env_id}': expected {expected_generation}, current {current}"
                    ),
                )
                .with_detail("expected_generation", expected_generation.to_string())
                .with_detail("current_generation", current));
            }
            if ctr.state != ContainerRunState::Running {
                return Err(ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    format!("environment '{env_id}' is not running"),
                ));
            }
            return Ok(());
        }
        if let Some(rec) = state.environments.get(env_id) {
            if rec.run_generation != expected_generation {
                return Err(ApiError::new(
                    ErrorCode::StaleGeneration,
                    format!(
                        "stale run generation for '{env_id}': expected {expected_generation}, current {}",
                        rec.run_generation
                    ),
                )
                .with_detail("expected_generation", expected_generation.to_string())
                .with_detail("current_generation", rec.run_generation.to_string()));
            }
            if rec.state != EnvironmentState::Running {
                return Err(ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    format!("environment '{env_id}' is not running"),
                ));
            }
            return Ok(());
        }
        Err(ApiError::new(
            ErrorCode::ServiceUnavailable,
            format!("environment '{env_id}' is not running"),
        ))
    }

    #[doc(hidden)]
    pub fn force_lose_all_ptys(&self, env_id: &EnvironmentId) {
        let ptys: Vec<Arc<FakePty>> = {
            let state = self.state.lock().expect("fake state lock");
            state
                .active_ptys
                .iter()
                .filter(|(eid, _)| eid == env_id)
                .map(|(_, p)| p.clone())
                .collect()
        };
        for pty in ptys {
            pty.force_lose("simulated PTY loss");
        }
    }

    #[doc(hidden)]
    pub fn active_pty_count(&self) -> usize {
        let mut state = self.state.lock().expect("fake state lock");
        state.active_ptys.retain(|(_, p)| !p.is_closed());
        state.active_ptys.len()
    }

    #[doc(hidden)]
    pub fn simulated_servers(&self, env_id: &EnvironmentId, gen: RunGeneration) -> Vec<String> {
        self.state
            .lock()
            .expect("fake state lock")
            .simulated_servers
            .get(&(env_id.clone(), gen))
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum FakeForeground {
    Prompt,
    Repl,
    WatchResize,
    ServerFg(String),
    Sleep,
}

#[derive(Debug)]
struct FakePtyInner {
    output: VecDeque<u8>,
    eof: bool,
    closed: bool,
    line_buf: Vec<u8>,
    cols: u16,
    rows: u16,
    fg: FakeForeground,
    exit: Option<RuntimePtyExit>,
}

struct FakePty {
    env_id: EnvironmentId,
    generation: RunGeneration,
    runtime_state: Arc<Mutex<FakeState>>,
    inner: Mutex<FakePtyInner>,
    cv: Condvar,
}

impl std::fmt::Debug for FakePty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakePty")
            .field("env_id", &self.env_id)
            .field("generation", &self.generation)
            .finish()
    }
}

impl FakePty {
    fn new(
        env_id: EnvironmentId,
        generation: RunGeneration,
        cols: u16,
        rows: u16,
        runtime_state: Arc<Mutex<FakeState>>,
    ) -> Self {
        let mut output = VecDeque::new();
        output.extend(b"$ ");
        Self {
            env_id,
            generation,
            runtime_state,
            inner: Mutex::new(FakePtyInner {
                output,
                eof: false,
                closed: false,
                line_buf: Vec::new(),
                cols,
                rows,
                fg: FakeForeground::Prompt,
                exit: None,
            }),
            cv: Condvar::new(),
        }
    }

    fn is_closed(&self) -> bool {
        let g = self.inner.lock().expect("fake pty lock");
        g.closed || g.eof
    }

    fn push_bytes(inner: &mut FakePtyInner, bytes: &[u8]) {
        inner.output.extend(bytes);
    }

    fn finish_locked(&self, inner: &mut FakePtyInner, exit: RuntimePtyExit) {
        if inner.exit.is_none() {
            inner.exit = Some(exit);
        }
        inner.eof = true;
        inner.closed = true;
        self.cv.notify_all();
    }

    fn force_lose(&self, reason: &str) {
        let mut inner = self.inner.lock().expect("fake pty lock");
        self.finish_locked(
            &mut inner,
            RuntimePtyExit::Lost {
                reason: reason.to_string(),
            },
        );
    }

    fn register_server(&self, name: &str) {
        let mut st = self.runtime_state.lock().expect("fake state lock");
        st.simulated_servers
            .entry((self.env_id.clone(), self.generation))
            .or_default()
            .insert(name.to_string());
    }

    fn unregister_server(&self, name: &str) {
        let mut st = self.runtime_state.lock().expect("fake state lock");
        if let Some(set) = st
            .simulated_servers
            .get_mut(&(self.env_id.clone(), self.generation))
        {
            set.remove(name);
        }
    }

    fn list_servers(&self) -> Vec<String> {
        let st = self.runtime_state.lock().expect("fake state lock");
        st.simulated_servers
            .get(&(self.env_id.clone(), self.generation))
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    }

    fn interrupt_locked(&self, inner: &mut FakePtyInner) {
        if inner.closed || inner.eof {
            return;
        }
        let fg = std::mem::replace(&mut inner.fg, FakeForeground::Prompt);
        inner.line_buf.clear();
        match fg {
            FakeForeground::Prompt => {
                Self::push_bytes(inner, b"^C\r\n$ ");
            }
            FakeForeground::Repl => {
                Self::push_bytes(inner, b"^C\r\nINTERRUPTED\r\n$ ");
            }
            FakeForeground::WatchResize | FakeForeground::Sleep => {
                Self::push_bytes(inner, b"^C\r\n$ ");
            }
            FakeForeground::ServerFg(name) => {
                self.unregister_server(&name);
                Self::push_bytes(inner, format!("^C\r\nSERVER_STOPPED:{name}\r\n$ ").as_bytes());
            }
        }
        self.cv.notify_all();
    }

    fn execute_prompt_line(&self, inner: &mut FakePtyInner, raw_line: &str) {
        let line = raw_line.trim();
        if line.is_empty() {
            Self::push_bytes(inner, b"$ ");
            return;
        }
        if line == "pwd" {
            Self::push_bytes(inner, b"/workspace\r\n$ ");
            return;
        }
        if let Some(rest) = line.strip_prefix("echo ") {
            Self::push_bytes(inner, rest.as_bytes());
            Self::push_bytes(inner, b"\r\n$ ");
            return;
        }
        if line == "echo" {
            Self::push_bytes(inner, b"\r\n$ ");
            return;
        }
        if line == "env_id" {
            Self::push_bytes(
                inner,
                format!("{}:{}\r\n$ ", self.env_id, self.generation).as_bytes(),
            );
            return;
        }
        if line == "size" {
            Self::push_bytes(inner, format!("{}x{}\r\n$ ", inner.cols, inner.rows).as_bytes());
            return;
        }
        if line == "watch-resize" {
            inner.fg = FakeForeground::WatchResize;
            Self::push_bytes(
                inner,
                format!("WATCHING:{}x{}\r\n", inner.cols, inner.rows).as_bytes(),
            );
            return;
        }
        if line == "repl" {
            inner.fg = FakeForeground::Repl;
            Self::push_bytes(inner, b"REPL_READY\r\n");
            return;
        }
        if line == "sleep" {
            inner.fg = FakeForeground::Sleep;
            Self::push_bytes(inner, b"SLEEPING\r\n");
            return;
        }
        if let Some(name) = line.strip_prefix("server start ") {
            let trimmed = name.trim();
            self.register_server(trimmed);
            Self::push_bytes(inner, format!("SERVER_STARTED:{trimmed}\r\n$ ").as_bytes());
            return;
        }
        if let Some(name) = line.strip_prefix("server fg ") {
            let trimmed = name.trim().to_string();
            self.register_server(&trimmed);
            inner.fg = FakeForeground::ServerFg(trimmed.clone());
            Self::push_bytes(inner, format!("SERVER_STARTED:{trimmed}\r\n").as_bytes());
            return;
        }
        if line == "server list" {
            let list = self.list_servers().join(",");
            Self::push_bytes(inner, format!("SERVERS:{list}\r\n$ ").as_bytes());
            return;
        }
        if let Some(n_str) = line.strip_prefix("flood ") {
            let target: usize = n_str.trim().parse().unwrap_or(0).min(16 * 1024 * 1024);
            let mut emitted = 0usize;
            let mut seq = 1usize;
            while emitted < target {
                let chunk = format!(
                    "LINE-{seq:06}: 0123456789abcdef0123456789abcdef0123456789abcdef\r\n"
                );
                emitted += chunk.len();
                Self::push_bytes(inner, chunk.as_bytes());
                seq += 1;
            }
            Self::push_bytes(inner, b"$ ");
            return;
        }
        if let Some(code_str) = line.strip_prefix("exit ") {
            let code: i32 = code_str.trim().parse().unwrap_or(0);
            self.finish_locked(inner, RuntimePtyExit::Exited { code });
            return;
        }
        if line == "exit" {
            self.finish_locked(inner, RuntimePtyExit::Exited { code: 0 });
            return;
        }
        if let Some(sig_str) = line.strip_prefix("kill ") {
            let signal: i32 = sig_str.trim().parse().unwrap_or(9);
            self.finish_locked(inner, RuntimePtyExit::Signaled { signal });
            return;
        }
        Self::push_bytes(inner, format!("unknown command: {line}\r\n$ ").as_bytes());
    }
}

impl RuntimePty for FakePty {
    fn read_output(&self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let mut inner = self.inner.lock().expect("fake pty lock");
        while inner.output.is_empty() && !inner.eof {
            inner = self.cv.wait(inner).expect("fake pty cv");
        }
        if inner.output.is_empty() {
            return Ok(0);
        }
        let n = buf.len().min(inner.output.len());
        for slot in &mut buf[..n] {
            *slot = inner.output.pop_front().expect("checked length");
        }
        Ok(n)
    }

    fn write_input(&self, data: &[u8]) -> Result<(), ApiError> {
        let mut inner = self.inner.lock().expect("fake pty lock");
        if inner.closed || inner.eof {
            return Err(ApiError::new(
                ErrorCode::ShellLost,
                "simulated interactive shell is closed",
            ));
        }

        for &b in data {
            if inner.closed || inner.eof {
                break;
            }
            match b {
                0x03 => {
                    self.interrupt_locked(&mut inner);
                }
                0x04 => {
                    let fg = std::mem::replace(&mut inner.fg, FakeForeground::Prompt);
                    inner.line_buf.clear();
                    match fg {
                        FakeForeground::Repl => {
                            Self::push_bytes(&mut inner, b"EOF\r\n$ ");
                        }
                        FakeForeground::Prompt => {
                            self.finish_locked(&mut inner, RuntimePtyExit::Exited { code: 0 });
                        }
                        FakeForeground::ServerFg(name) => {
                            self.unregister_server(&name);
                            Self::push_bytes(
                                &mut inner,
                                format!("EOF\r\nSERVER_STOPPED:{name}\r\n$ ").as_bytes(),
                            );
                        }
                        FakeForeground::WatchResize | FakeForeground::Sleep => {
                            Self::push_bytes(&mut inner, b"EOF\r\n$ ");
                        }
                    }
                }
                b'\r' | b'\n' => {
                    let raw = std::mem::take(&mut inner.line_buf);
                    let line = String::from_utf8_lossy(&raw).into_owned();
                    Self::push_bytes(&mut inner, b"\r\n");
                    match inner.fg.clone() {
                        FakeForeground::Prompt => self.execute_prompt_line(&mut inner, &line),
                        FakeForeground::Repl => {
                            Self::push_bytes(&mut inner, format!("> {line}\r\n").as_bytes());
                        }
                        FakeForeground::WatchResize
                        | FakeForeground::ServerFg(_)
                        | FakeForeground::Sleep => {}
                    }
                }
                other => {
                    inner.line_buf.push(other);
                    Self::push_bytes(&mut inner, &[other]);
                }
            }
        }
        self.cv.notify_all();
        Ok(())
    }

    fn resize(&self, cols: u16, rows: u16) -> Result<(), ApiError> {
        let mut inner = self.inner.lock().expect("fake pty lock");
        if inner.closed || inner.eof {
            return Err(ApiError::new(
                ErrorCode::ShellLost,
                "simulated interactive shell is closed",
            ));
        }
        inner.cols = cols;
        inner.rows = rows;
        if inner.fg == FakeForeground::WatchResize {
            Self::push_bytes(&mut inner, format!("RESIZED:{cols}x{rows}\r\n").as_bytes());
            self.cv.notify_all();
        }
        Ok(())
    }

    fn signal(&self, signal: ShellSignal) -> Result<(), ApiError> {
        let mut inner = self.inner.lock().expect("fake pty lock");
        if inner.closed || inner.eof {
            return Err(ApiError::new(
                ErrorCode::ShellLost,
                "simulated interactive shell is closed",
            ));
        }
        match signal {
            ShellSignal::Interrupt => self.interrupt_locked(&mut inner),
            ShellSignal::Terminate => {
                if inner.fg == FakeForeground::Prompt {
                    self.finish_locked(&mut inner, RuntimePtyExit::Signaled { signal: 15 });
                } else {
                    let fg = std::mem::replace(&mut inner.fg, FakeForeground::Prompt);
                    inner.line_buf.clear();
                    if let FakeForeground::ServerFg(name) = fg {
                        self.unregister_server(&name);
                        Self::push_bytes(
                            &mut inner,
                            format!("TERM\r\nSERVER_STOPPED:{name}\r\n$ ").as_bytes(),
                        );
                    } else {
                        Self::push_bytes(&mut inner, b"TERM\r\n$ ");
                    }
                    self.cv.notify_all();
                }
            }
            ShellSignal::Hangup => {
                self.finish_locked(&mut inner, RuntimePtyExit::Signaled { signal: 1 });
            }
        }
        Ok(())
    }

    fn close(&self) -> Result<(), ApiError> {
        let mut inner = self.inner.lock().expect("fake pty lock");
        if let FakeForeground::ServerFg(ref name) = inner.fg.clone() {
            self.unregister_server(name);
        }
        self.finish_locked(&mut inner, RuntimePtyExit::Signaled { signal: 1 });
        Ok(())
    }

    fn wait_exit(&self) -> RuntimePtyExit {
        let mut inner = self.inner.lock().expect("fake pty lock");
        if let Some(ref exit) = inner.exit {
            return exit.clone();
        }
        self.finish_locked(
            &mut inner,
            RuntimePtyExit::Lost {
                reason: "simulated PTY terminated unexpectedly".to_string(),
            },
        );
        inner.exit.clone().unwrap()
    }
}

fn derive_opaque_env_id(seq: u64) -> EnvironmentId {
    let hash = Sha256::digest(format!("mitibox-fake-env-{seq}").as_bytes());
    let hex_str = hex::encode(&hash[..16]);
    EnvironmentId::parse(format!("env_{hex_str}")).expect("derived env id is valid")
}

fn derive_container_id(seq: u64, env_id: &EnvironmentId, gen: RunGeneration) -> String {
    hex::encode(Sha256::digest(
        format!("mitibox-fake-ctr-{seq}-{env_id}-{gen}").as_bytes(),
    ))
}

impl RuntimeAdapter for FakeRuntime {
    fn info(&self) -> RuntimeInfo {
        let state = self.state.lock().expect("fake state lock");
        RuntimeInfo {
            health: RuntimeHealth {
                ready: self.config.ready,
                summary: self.config.summary.clone(),
                is_test_runtime: true,
            },
            capabilities: self.capability_set(),
            limits: self.config.limits.clone(),
            snapshot_count: state.snapshots.len() as u32,
        }
    }

    fn import_snapshot(&self, req: RuntimeImportSnapshot) -> Result<SnapshotMetadata, ApiError> {
        self.require_ready()?;
        self.require_capability(Capability::SnapshotImportV1)?;

        let validated = validate_ustar_snapshot(
            &req.archive_bytes,
            Some(&req.declared_digest),
            &self.config.limits.snapshot,
        )?;

        let mut state = self.state.lock().expect("fake state lock");
        if let Some(existing_id) = state.snapshots_by_digest.get(&validated.digest) {
            return Ok(state.snapshots[existing_id].clone());
        }

        let lockfile_opt = validated.entries.iter().find_map(|entry| {
            if entry.path == "Cargo.lock" {
                if let SnapshotEntryKind::File { size } = entry.kind {
                    let end = entry.data_offset.checked_add(usize::try_from(size).ok()?)?;
                    let raw = req.archive_bytes.get(entry.data_offset..end)?;
                    return std::str::from_utf8(raw).ok().map(ToOwned::to_owned);
                }
            }
            None
        });

        let snapshot_id = crate::retention::snapshot_id(&validated.digest);
        let meta = validated.to_metadata(snapshot_id.clone());
        state
            .snapshots_by_digest
            .insert(validated.digest.clone(), snapshot_id.clone());
        if let Some(lockfile) = lockfile_opt {
            state.snapshot_lockfiles.insert(snapshot_id.clone(), lockfile);
        }
        state
            .snapshot_archives
            .insert(snapshot_id.clone(), req.archive_bytes);
        state.snapshot_incarnations.insert(snapshot_id.clone(), crate::generate_random_hex_16());
        state.snapshots.insert(snapshot_id, meta.clone());
        Ok(meta)
    }

    fn list_snapshots(&self) -> Result<Vec<SnapshotMetadata>, ApiError> {
        let state = self.state.lock().expect("fake state lock");
        Ok(state.snapshots.values().cloned().collect())
    }

    fn manage_snapshots(
        &self,
        mut pins: crate::retention::SnapshotPins,
        query: crate::retention::SnapshotQuery,
    ) -> Result<mitibox_protocol::Response, ApiError> {
        self.require_capability(Capability::SnapshotManagementV1)?;
        let _guard = self.config.rust.as_ref().map(|cfg| {
            crate::retention::check_seeds(&mut pins, &cfg.state_dir)
        }).transpose()?;
        let mut state = self.state.lock().expect("fake state lock");
        let ids = state.snapshots.keys().cloned().collect();
        let mut removed = Vec::new();
        let response = crate::retention::manage(&pins, query, ids, |id| {
            crate::retention::CopyInfo {
                digest: Some(state.snapshots[id].digest.clone()),
                incarnation: state.snapshot_incarnations.get(id).cloned(),
                allocated: 0,
            }
        }, |id, _| { removed.push(id.clone()); Ok(0) })?;
        for id in removed {
            let meta = state.snapshots.remove(&id).expect("confirmed snapshot");
            state.snapshots_by_digest.remove(&meta.digest);
            state.snapshot_archives.remove(&id);
            state.snapshot_lockfiles.remove(&id);
            state.snapshot_incarnations.remove(&id);
        }
        Ok(response)
    }

    fn provision_environment_storage(
        &self,
        ownership: &StorageOwnership,
        req: &RuntimeCreateEnv,
    ) -> Result<ProvisionedStorage, ApiError> {
        self.require_ready()?;
        self.require_capability(Capability::LifecycleV1)?;
        req.resources.validate()?;

        let mut state = self.state.lock().expect("fake state lock");
        if let Some(reason) = state.create_fault.take() {
            return Err(ApiError::new(ErrorCode::RuntimeUnavailable, reason));
        }
        let snapshot = state
            .snapshots
            .get(&req.snapshot_id)
            .cloned()
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    format!("snapshot '{}' was not found", req.snapshot_id),
                )
            })?;
        if state.storage.contains_key(&ownership.env_id) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "environment storage already exists",
            )
            .with_detail("ownership_status", "ambiguous"));
        }

        let rust_status = match req.profile {
            EnvironmentProfile::NodeShell => {
                if req.rust.is_some() {
                    return Err(ApiError::new(
                        ErrorCode::InvalidRequest,
                        "rust configuration is only valid for profile 'rust_shell'",
                    ));
                }
                None
            }
            EnvironmentProfile::RustShell => {
                self.require_capability(Capability::RustOfflineDepsV1)?;
                let rust_fake = self.config.rust.as_ref().ok_or_else(|| {
                    ApiError::unsupported_capability(
                        Capability::RustOfflineDepsV1,
                        "offline Rust profile is not configured on fake runtime",
                    )
                })?;
                let rust_cfg = req.rust.as_ref().ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::InvalidRequest,
                        "rust configuration is required for profile 'rust_shell'",
                    )
                })?;
                rust_cfg.validate()?;
                if rust_cfg.compiler_cache.is_enabled() {
                    self.require_capability(Capability::RustCompilerCacheV1)?;
                }
                let lockfile = state
                    .snapshot_lockfiles
                    .get(&req.snapshot_id)
                    .ok_or_else(|| {
                        ApiError::new(
                            ErrorCode::InvalidRequest,
                            "project snapshot is missing Cargo.lock; offline Rust builds require a locked dependency graph",
                        )
                        .with_detail("reason", "missing_offline_rust_inputs")
                        .with_detail("network_mode", "offline")
                    })?;
                let verified = verify_rust_dep_bundle(
                    &rust_fake.state_dir,
                    &rust_fake.policy,
                    &rust_fake.image_digest,
                    &rust_fake.toolchain,
                    rust_cfg,
                    lockfile,
                )?;
                let mut status = if rust_cfg.compiler_cache.is_enabled() {
                    initial_rust_environment_status_with_cache(verified.reuse_report)
                } else {
                    initial_rust_environment_status(verified.reuse_report)
                };
                let tc = rust_fake.toolchain.to_record(Some(&verified.manifest.toolchain.target))?;
                status.backend = Some(crate::rust_forge::resolve(
                    &rust_fake.state_dir, rust_cfg.backend, &tc,
                )?.0);
                if let Some(ref ws_cfg) = rust_cfg.warm_seed {
                    let archive = state
                        .snapshot_archives
                        .get(&req.snapshot_id)
                        .ok_or_else(|| {
                            ApiError::new(ErrorCode::Internal, "stored fake snapshot archive missing")
                        })?;
                    let validated = validate_ustar_snapshot(
                        archive,
                        Some(&snapshot.digest),
                        &self.config.limits.snapshot,
                    )?;
                    match verify_rust_warm_seed_for_clone(
                        &rust_fake.state_dir,
                        &rust_fake.policy,
                        &rust_fake.image_digest,
                        &rust_fake.toolchain,
                        &rust_fake.cow_capabilities,
                        rust_cfg,
                        &validated,
                        archive,
                        lockfile,
                    )? {
                        WarmSeedValidationOutcome::ForgeStore { .. } => {
                            return Err(ApiError::new(ErrorCode::RuntimeUnavailable,
                                "Forge store copies require the Podman runtime"));
                        }
                        WarmSeedValidationOutcome::Compatible(verified_seed) => {
                            let diff = WorkspaceDiffStats::default();
                            status.warm_seed = Some(cloned_warm_seed_report(
                                &verified_seed,
                                ws_cfg.mode,
                                &diff,
                                0,
                            ));
                        }
                        WarmSeedValidationOutcome::Incompatible { reason, detail } => {
                            if ws_cfg.mode == RustWarmSeedMode::Require {
                                return Err(ApiError::new(ErrorCode::Conflict, detail)
                                    .with_detail("reason", reason)
                                    .with_detail("warm_seed_mode", "require")
                                    .with_detail(
                                        "backing_filesystem",
                                        rust_fake.cow_capabilities.filesystem_type.clone(),
                                    ));
                            }
                            status.warm_seed = Some(fallback_warm_seed_report(
                                &ws_cfg.seed_id,
                                ws_cfg.mode,
                                &rust_fake.cow_capabilities.filesystem_type,
                                reason,
                                detail,
                            ));
                        }
                    }
                }
                Some(status)
            }
        };

        state.next_seq += 1;
        let mut files = BTreeMap::new();
        files.insert(
            ".snapshot".to_string(),
            snapshot.digest.as_str().as_bytes().to_vec(),
        );
        state.storage.insert(
            ownership.env_id.clone(),
            FakeStorage {
                ownership: Some(ownership.clone()),
                _snapshot_id: Some(snapshot.snapshot_id.clone()),
                rust_status: rust_status.clone(),
                files,
                staging_only: false,
                ambiguous_reason: None,
            },
        );
        Ok(ProvisionedStorage {
            snapshot,
            rust_status,
        })
    }

    fn inspect_environment_storage(
        &self,
        ownership: &StorageOwnership,
    ) -> Result<StorageInspection, ApiError> {
        let state = self.state.lock().expect("fake state lock");
        let Some(st) = state.storage.get(&ownership.env_id) else {
            return Ok(StorageInspection::Absent);
        };
        if let Some(ref reason) = st.ambiguous_reason {
            return Ok(StorageInspection::Ambiguous {
                reason: reason.clone(),
            });
        }
        if st.staging_only {
            return Ok(StorageInspection::StagingOnly);
        }
        match &st.ownership {
            Some(existing) if existing == ownership => Ok(StorageInspection::VerifiedOwned),
            Some(_) => Ok(StorageInspection::Ambiguous {
                reason: "storage ownership marker does not match expected record".to_string(),
            }),
            None => Ok(StorageInspection::Ambiguous {
                reason: "storage ownership marker is missing".to_string(),
            }),
        }
    }

    fn recover_rust_status(
        &self,
        ownership: &StorageOwnership,
        _config: &mitibox_protocol::RustEnvironmentConfig,
    ) -> Result<RustEnvironmentStatus, ApiError> {
        let state = self.state.lock().expect("fake state lock");
        state.storage.get(&ownership.env_id)
            .filter(|s| s.ownership.as_ref() == Some(ownership))
            .and_then(|s| s.rust_status.clone())
            .ok_or_else(|| ApiError::new(ErrorCode::Conflict, "missing Rust profile marker"))
    }

    fn cleanup_staging_storage(&self, env_id: &EnvironmentId) -> Result<(), ApiError> {
        let mut state = self.state.lock().expect("fake state lock");
        if let Some(st) = state.storage.get(env_id) {
            if st.staging_only && st.ambiguous_reason.is_none() {
                state.storage.remove(env_id);
            }
        }
        Ok(())
    }

    fn remove_environment_storage(&self, ownership: &StorageOwnership) -> Result<(), ApiError> {
        self.require_ready()?;
        let mut state = self.state.lock().expect("fake state lock");
        if let Some(reason) = state.delete_fault.take() {
            return Err(ApiError::new(ErrorCode::RuntimeUnavailable, reason));
        }
        let Some(st) = state.storage.get(&ownership.env_id) else {
            return Ok(());
        };
        if let Some(ref reason) = st.ambiguous_reason {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!(
                    "refusing to delete environment storage with ambiguous ownership: {reason}"
                ),
            )
            .with_detail("ownership_status", "ambiguous"));
        }
        if st.staging_only {
            state.storage.remove(&ownership.env_id);
            return Ok(());
        }
        if st.ownership.as_ref() != Some(ownership) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "refusing to delete environment storage with mismatched ownership",
            )
            .with_detail("ownership_status", "ambiguous"));
        }
        state.storage.remove(&ownership.env_id);
        state.adopted.remove(&ownership.env_id);
        Ok(())
    }

    fn start_owned_container(
        &self,
        ownership: &RunOwnership,
        _resources: &ResourceProfile,
    ) -> Result<String, StartContainerError> {
        if let Err(e) = self.require_ready() {
            return Err(StartContainerError::FailedCleanedUp(e));
        }
        if let Err(e) = self.require_capability(Capability::LifecycleV1) {
            return Err(StartContainerError::FailedCleanedUp(e));
        }

        let hook = self.state.lock().expect("fake state lock").start_hook.clone();
        if let Some(h) = hook {
            h(ownership)?;
        }

        let mut state = self.state.lock().expect("fake state lock");
        if let Some(st) = state.storage.get(&ownership.env_id) {
            if st.ambiguous_reason.is_some() || st.staging_only {
                return Err(StartContainerError::FailedCleanedUp(
                    ApiError::new(
                        ErrorCode::Conflict,
                        "environment storage ownership is ambiguous",
                    )
                    .with_detail("ownership_status", "ambiguous"),
                ));
            }
        } else {
            return Err(StartContainerError::FailedCleanedUp(ApiError::new(
                ErrorCode::NotFound,
                "environment storage not found",
            )));
        }

        if let Some(fault) = state.start_fault.take() {
            return match fault {
                FakeStartFault::FailedCleanedUp(msg) => Err(StartContainerError::FailedCleanedUp(
                    ApiError::new(ErrorCode::RuntimeUnavailable, msg),
                )),
                FakeStartFault::Uncertain {
                    reason,
                    leave_running,
                } => {
                    if leave_running {
                        state.container_seq += 1;
                        let cid = derive_container_id(
                            state.container_seq,
                            &ownership.env_id,
                            ownership.generation,
                        );
                        state.containers.insert(
                            cid.clone(),
                            ObservedContainer {
                                container_id: cid,
                                container_name: ownership.container_name.clone(),
                                state: ContainerRunState::Running,
                                managed_label: true,
                                instance_id: Some(ownership.instance_id.as_str().to_string()),
                                env_id: Some(ownership.env_id.as_str().to_string()),
                                generation: Some(ownership.generation),
                                ownership_token: Some(
                                    ownership.ownership_token.as_str().to_string(),
                                ),
                                owner_uid: Some(ownership.owner_uid),
                            },
                        );
                    }
                    Err(StartContainerError::Uncertain {
                        reason: reason.clone(),
                        error: ApiError::new(ErrorCode::RuntimeUnavailable, reason),
                    })
                }
            };
        }

        state.container_seq += 1;
        let cid = derive_container_id(state.container_seq, &ownership.env_id, ownership.generation);
        state.containers.insert(
            cid.clone(),
            ObservedContainer {
                container_id: cid.clone(),
                container_name: ownership.container_name.clone(),
                state: ContainerRunState::Running,
                managed_label: true,
                instance_id: Some(ownership.instance_id.as_str().to_string()),
                env_id: Some(ownership.env_id.as_str().to_string()),
                generation: Some(ownership.generation),
                ownership_token: Some(ownership.ownership_token.as_str().to_string()),
                owner_uid: Some(ownership.owner_uid),
            },
        );
        Ok(cid)
    }

    fn adopt_running_container(&self, ownership: &RunOwnership) -> Result<(), ApiError> {
        let mut state = self.state.lock().expect("fake state lock");
        let found = state
            .containers
            .values()
            .find(|c| {
                ownership
                    .container_id
                    .as_deref()
                    .is_some_and(|cid| c.container_id == cid)
                    || c.container_name == ownership.container_name
            })
            .cloned()
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    "running container not found for adoption",
                )
            })?;
        if !ownership.matches(&found) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "refusing to adopt container with mismatched ownership",
            )
            .with_detail("ownership_status", "ambiguous"));
        }
        if found.state != ContainerRunState::Running {
            return Err(ApiError::new(
                ErrorCode::InvalidStateTransition,
                "container is not running",
            ));
        }
        state.adopted.insert(ownership.env_id.clone());
        Ok(())
    }

    fn stop_and_verify_owned_container(&self, ownership: &RunOwnership) -> Result<(), ApiError> {
        self.require_ready()?;
        let hook = self.state.lock().expect("fake state lock").stop_hook.clone();
        if let Some(h) = hook {
            h(ownership)?;
        }

        let mut state = self.state.lock().expect("fake state lock");
        let found_id = state
            .containers
            .values()
            .find(|c| {
                ownership
                    .container_id
                    .as_deref()
                    .is_some_and(|cid| c.container_id == cid)
                    || c.container_name == ownership.container_name
            })
            .map(|c| c.container_id.clone())
            .ok_or_else(|| {
                ApiError::new(ErrorCode::NotFound, "owned container not found during stop")
            })?;
        let obs = state.containers[&found_id].clone();
        if !ownership.matches(&obs) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "refusing to stop container with mismatched ownership",
            )
            .with_detail("ownership_status", "ambiguous"));
        }
        if let Some(fault) = state.stop_fault.take() {
            return match fault {
                FakeStopFault::FailKeepRunning(msg) => {
                    Err(ApiError::new(ErrorCode::RuntimeUnavailable, msg))
                }
                FakeStopFault::FailUnverified(msg) => {
                    Err(ApiError::new(ErrorCode::RuntimeUnavailable, msg))
                }
            };
        }
        state.containers.remove(&found_id);
        state.adopted.remove(&ownership.env_id);
        state
            .simulated_servers
            .remove(&(ownership.env_id.clone(), ownership.generation));
        state.active_ptys.retain(|(eid, p)| {
            if eid == &ownership.env_id {
                let _ = p.close();
                false
            } else {
                true
            }
        });
        Ok(())
    }

    fn cleanup_exited_owned_container(&self, ownership: &RunOwnership) -> Result<(), ApiError> {
        let mut state = self.state.lock().expect("fake state lock");
        let Some(found_id) = state
            .containers
            .values()
            .find(|c| {
                ownership
                    .container_id
                    .as_deref()
                    .is_some_and(|cid| c.container_id == cid)
                    || c.container_name == ownership.container_name
            })
            .map(|c| c.container_id.clone())
        else {
            return Ok(());
        };
        let obs = state.containers[&found_id].clone();
        if !ownership.matches(&obs) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "refusing to clean up container with mismatched ownership",
            )
            .with_detail("ownership_status", "ambiguous"));
        }
        if obs.state == ContainerRunState::Running {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "refusing to remove running container as exited",
            ));
        }
        state.containers.remove(&found_id);
        state.adopted.remove(&ownership.env_id);
        state
            .simulated_servers
            .remove(&(ownership.env_id.clone(), ownership.generation));
        state.active_ptys.retain(|(eid, p)| {
            if eid == &ownership.env_id {
                let _ = p.close();
                false
            } else {
                true
            }
        });
        Ok(())
    }

    fn cleanup_environment_mount(&self, _env_id: &EnvironmentId) -> Result<(), ApiError> {
        Ok(())
    }

    fn observe_containers(&self) -> Result<Vec<ObservedContainer>, ApiError> {
        let state = self.state.lock().expect("fake state lock");
        Ok(state.containers.values().cloned().collect())
    }

    fn create_environment(&self, req: RuntimeCreateEnv) -> Result<EnvironmentDetail, ApiError> {
        self.require_ready()?;
        self.require_capability(Capability::LifecycleV1)?;

        let mut state = self.state.lock().expect("fake state lock");
        if state.environments.len() as u32 >= self.config.limits.max_environments {
            return Err(ApiError::new(
                ErrorCode::ResourceLimitExceeded,
                format!(
                    "maximum environment limit ({}) reached",
                    self.config.limits.max_environments
                ),
            ));
        }
        let snapshot = state
            .snapshots
            .get(&req.snapshot_id)
            .cloned()
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    format!("snapshot '{}' was not found", req.snapshot_id),
                )
            })?;

        state.next_seq += 1;
        let seq = state.next_seq;
        let env_id = derive_opaque_env_id(seq);
        let record = FakeEnvRecord {
            env_id: env_id.clone(),
            // Deliberately looks like a raw container engine handle so tests can verify
            // nothing leaks over the wire.
            _private_backend_handle: format!("podman-internal-secret-handle-{seq:08x}"),
            name: req.name,
            profile: req.profile,
            snapshot_id: snapshot.snapshot_id.clone(),
            snapshot_digest: snapshot.digest,
            state: EnvironmentState::Stopped,
            run_generation: RunGeneration::NEVER_STARTED,
            resources: req.resources,
            declared_services: req.declared_services,
            rust_status: None,
        };
        let detail = record.to_detail();
        state.storage.insert(
            env_id.clone(),
            FakeStorage {
                ownership: Some(StorageOwnership {
                    instance_id: self.standalone_instance_id.clone(),
                    env_id: env_id.clone(),
                    storage_token: StorageToken::generate(),
                    owner_uid: 0,
                }),
                _snapshot_id: Some(snapshot.snapshot_id),
                rust_status: None,
                files: BTreeMap::new(),
                staging_only: false,
                ambiguous_reason: None,
            },
        );
        state.environments.insert(env_id, record);
        Ok(detail)
    }

    fn list_environments(&self) -> Result<Vec<EnvironmentSummary>, ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        let state = self.state.lock().expect("fake state lock");
        Ok(state
            .environments
            .values()
            .map(FakeEnvRecord::to_summary)
            .collect())
    }

    fn inspect_environment(&self, env_id: &EnvironmentId) -> Result<EnvironmentDetail, ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        let state = self.state.lock().expect("fake state lock");
        state
            .environments
            .get(env_id)
            .map(FakeEnvRecord::to_detail)
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    format!("environment '{env_id}' was not found"),
                )
            })
    }

    fn start_environment(&self, env_id: &EnvironmentId) -> Result<EnvironmentDetail, ApiError> {
        self.require_ready()?;
        self.require_capability(Capability::LifecycleV1)?;
        let mut state = self.state.lock().expect("fake state lock");
        let rec = state.environments.get_mut(env_id).ok_or_else(|| {
            ApiError::new(
                ErrorCode::NotFound,
                format!("environment '{env_id}' was not found"),
            )
        })?;

        match rec.state {
            EnvironmentState::Stopped => {
                rec.run_generation = rec.run_generation.next()?;
                rec.state = EnvironmentState::Running;
                Ok(rec.to_detail())
            }
            EnvironmentState::Running => Err(ApiError::new(
                ErrorCode::InvalidStateTransition,
                format!(
                    "environment '{env_id}' is already running at generation {}",
                    rec.run_generation
                ),
            )),
            _ => Err(ApiError::new(
                ErrorCode::InvalidStateTransition,
                format!("environment '{env_id}' cannot be started from {:?}", rec.state),
            )),
        }
    }

    fn stop_environment(
        &self,
        env_id: &EnvironmentId,
        expected_generation: Option<RunGeneration>,
    ) -> Result<EnvironmentDetail, ApiError> {
        self.require_ready()?;
        self.require_capability(Capability::LifecycleV1)?;
        let mut state = self.state.lock().expect("fake state lock");
        let rec = state.environments.get_mut(env_id).ok_or_else(|| {
            ApiError::new(
                ErrorCode::NotFound,
                format!("environment '{env_id}' was not found"),
            )
        })?;

        if let Some(expected) = expected_generation {
            if expected != rec.run_generation {
                return Err(ApiError::new(
                    ErrorCode::StaleGeneration,
                    format!(
                        "stale run generation for '{env_id}': expected {expected}, current {}",
                        rec.run_generation
                    ),
                )
                .with_detail("expected_generation", expected.to_string())
                .with_detail("current_generation", rec.run_generation.to_string()));
            }
        }

        match rec.state {
            EnvironmentState::Running => {
                rec.state = EnvironmentState::Stopped;
                Ok(rec.to_detail())
            }
            EnvironmentState::Stopped => Err(ApiError::new(
                ErrorCode::InvalidStateTransition,
                format!("environment '{env_id}' is already stopped"),
            )),
            _ => Err(ApiError::new(
                ErrorCode::InvalidStateTransition,
                format!("environment '{env_id}' cannot be stopped from {:?}", rec.state),
            )),
        }
    }

    fn delete_environment(
        &self,
        env_id: &EnvironmentId,
        expected_generation: Option<RunGeneration>,
    ) -> Result<(), ApiError> {
        self.require_ready()?;
        self.require_capability(Capability::LifecycleV1)?;
        let mut state = self.state.lock().expect("fake state lock");
        let rec = state.environments.get(env_id).ok_or_else(|| {
            ApiError::new(
                ErrorCode::NotFound,
                format!("environment '{env_id}' was not found"),
            )
        })?;

        if let Some(expected) = expected_generation {
            if expected != rec.run_generation {
                return Err(ApiError::new(
                    ErrorCode::StaleGeneration,
                    format!(
                        "stale run generation for '{env_id}': expected {expected}, current {}",
                        rec.run_generation
                    ),
                )
                .with_detail("expected_generation", expected.to_string())
                .with_detail("current_generation", rec.run_generation.to_string()));
            }
        }

        if rec.state != EnvironmentState::Stopped {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!(
                    "environment '{env_id}' must be stopped before deletion (current state: {:?})",
                    rec.state
                ),
            ));
        }

        state.environments.remove(env_id);
        state.storage.remove(env_id);
        Ok(())
    }

    fn open_shell(&self, _req: RuntimeOpenShell) -> Result<RuntimeShellHandle, ApiError> {
        self.require_capability(Capability::ShellAttachV1)?;
        Err(ApiError::new(
            ErrorCode::UnsupportedCapability,
            "use RuntimeAdapter::spawn_pty via daemon ShellManager",
        ))
    }

    fn spawn_pty(&self, req: RuntimeSpawnPty) -> Result<Arc<dyn RuntimePty>, ApiError> {
        self.require_ready()?;
        self.require_capability(Capability::ShellAttachV1)?;
        let mut state = self.state.lock().expect("fake state lock");
        let found = state
            .containers
            .values()
            .find(|c| {
                req.ownership
                    .container_id
                    .as_deref()
                    .is_some_and(|cid| c.container_id == cid)
                    || c.container_name == req.ownership.container_name
            })
            .cloned()
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::ShellUnavailable,
                    "running container not found for simulated shell",
                )
            })?;
        if !req.ownership.matches(&found) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "refusing to attach simulated shell with mismatched ownership",
            )
            .with_detail("ownership_status", "ambiguous"));
        }
        if found.state != ContainerRunState::Running {
            return Err(ApiError::new(
                ErrorCode::ShellUnavailable,
                "simulated container is not running",
            ));
        }
        let pty = Arc::new(FakePty::new(
            req.ownership.env_id.clone(),
            req.ownership.generation,
            req.cols,
            req.rows,
            self.state.clone(),
        ));
        state.active_ptys.retain(|(_, p)| !p.is_closed());
        state.active_ptys.push((req.ownership.env_id, pty.clone()));
        Ok(pty)
    }

    fn resize_shell(
        &self,
        _env_id: &EnvironmentId,
        _expected_generation: RunGeneration,
        _shell_id: &ShellId,
        _cols: u16,
        _rows: u16,
    ) -> Result<(), ApiError> {
        self.require_capability(Capability::ShellAttachV1)?;
        Err(ApiError::unsupported_capability(
            Capability::ShellAttachV1,
            "interactive PTY backend is not implemented in fake runtime",
        ))
    }

    fn signal_shell(
        &self,
        _env_id: &EnvironmentId,
        _expected_generation: RunGeneration,
        _shell_id: &ShellId,
        _signal: ShellSignal,
    ) -> Result<(), ApiError> {
        self.require_capability(Capability::ShellAttachV1)?;
        Err(ApiError::unsupported_capability(
            Capability::ShellAttachV1,
            "interactive PTY backend is not implemented in fake runtime",
        ))
    }

    fn detach_shell(
        &self,
        _env_id: &EnvironmentId,
        _expected_generation: RunGeneration,
        _shell_id: &ShellId,
    ) -> Result<(), ApiError> {
        self.require_capability(Capability::ShellAttachV1)?;
        Err(ApiError::unsupported_capability(
            Capability::ShellAttachV1,
            "interactive PTY backend is not implemented in fake runtime",
        ))
    }

    fn close_shell(
        &self,
        _env_id: &EnvironmentId,
        _expected_generation: RunGeneration,
        _shell_id: &ShellId,
    ) -> Result<(), ApiError> {
        self.require_capability(Capability::ShellAttachV1)?;
        Err(ApiError::unsupported_capability(
            Capability::ShellAttachV1,
            "interactive PTY backend is not implemented in fake runtime",
        ))
    }

    fn list_services(
        &self,
        env_id: &EnvironmentId,
        expected_generation: RunGeneration,
    ) -> Result<Vec<ServiceInfo>, ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        let state = self.state.lock().expect("fake state lock");
        let rec = state.environments.get(env_id).ok_or_else(|| {
            ApiError::new(
                ErrorCode::NotFound,
                format!("environment '{env_id}' was not found"),
            )
        })?;
        if expected_generation != rec.run_generation {
            return Err(ApiError::new(
                ErrorCode::StaleGeneration,
                format!(
                    "stale run generation for '{env_id}': expected {expected_generation}, current {}",
                    rec.run_generation
                ),
            ));
        }
        let status = if rec.state == EnvironmentState::Running {
            ServiceStatus::Declared
        } else {
            ServiceStatus::Unavailable
        };
        Ok(rec
            .declared_services
            .iter()
            .map(|svc| ServiceInfo {
                name: svc.name.clone(),
                internal_port: svc.internal_port,
                status,
            })
            .collect())
    }

    fn probe_service_ports(
        &self,
        env_id: &EnvironmentId,
        expected_generation: RunGeneration,
        ports: &[u16],
    ) -> Result<BTreeMap<u16, ServiceStatus>, ApiError> {
        self.require_ready()?;
        self.require_capability(Capability::ServiceStreamV1)?;
        let state = self.state.lock().expect("fake state lock");
        Self::verify_service_target_locked(&state, env_id, expected_generation)?;
        let mut out = BTreeMap::new();
        for &port in ports {
            let status = if state
                .simulated_services
                .contains_key(&(env_id.clone(), port))
            {
                ServiceStatus::Listening
            } else {
                ServiceStatus::NotListening
            };
            out.insert(port, status);
        }
        Ok(out)
    }

    fn open_service_stream(
        &self,
        req: RuntimeOpenServiceStream,
    ) -> Result<RuntimeServiceStreamHandle, ApiError> {
        self.require_ready()?;
        self.require_capability(Capability::ServiceStreamV1)?;
        if !req.expected_generation.is_started() {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "expected_generation must be >= 1 for a running environment",
            ));
        }
        if req.internal_port == 0 {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "internal_port must be in 1..=65535",
            ));
        }
        let handler = {
            let state = self.state.lock().expect("fake state lock");
            Self::verify_service_target_locked(&state, &req.env_id, req.expected_generation)?;
            state
                .simulated_services
                .get(&(req.env_id.clone(), req.internal_port))
                .cloned()
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::ServiceNotListening,
                        format!(
                            "service port {} inside environment '{}' refused the connection (not listening)",
                            req.internal_port, req.env_id
                        ),
                    )
                })?
        };
        let (client_end, server_end) = UnixStream::pair().map_err(|e| {
            ApiError::new(
                ErrorCode::ServiceUnavailable,
                format!("failed to create simulated service socket pair: {e}"),
            )
        })?;
        std::thread::spawn(move || handler(server_end));
        let service_stream_id =
            ServiceStreamId::parse(format!("svc_{}", generate_random_hex_16()))
                .expect("generated ServiceStreamId is valid");
        Ok(RuntimeServiceStreamHandle {
            service_stream_id,
            run_generation: req.expected_generation,
            internal_port: req.internal_port,
            transport: RuntimeServiceTransport::Unix(client_end),
        })
    }

    fn rust_compiler_cache_report(
        &self,
        env_id: &EnvironmentId,
    ) -> Option<RustCompilerReuseReport> {
        self.state
            .lock()
            .expect("fake state lock")
            .compiler_cache_reports
            .get(env_id)
            .cloned()
    }

    fn rust_cache_status(
        &self,
        req: &RustCacheStatusRequest,
        env_pins: &[EnvironmentCachePin],
        reuse_overlay: Option<RustCacheReuseSummary>,
    ) -> Result<RustCacheStatusReport, ApiError> {
        self.require_ready()?;
        self.require_capability(Capability::RustCacheManagementV1)?;
        let rust_cfg = self.config.rust.as_ref().ok_or_else(|| {
            ApiError::unsupported_capability(
                Capability::RustCacheManagementV1,
                "fake runtime has no Rust state_dir configured",
            )
        })?;
        let mgr =
            RustCacheStoreManager::open(&rust_cfg.state_dir, self.config.cache_budgets.clone())?;
        mgr.status(req, env_pins, reuse_overlay)
    }

    fn rust_cache_cleanup(
        &self,
        req: &RustCacheCleanupRequest,
        env_pins: &[EnvironmentCachePin],
    ) -> Result<RustCacheCleanupResponse, ApiError> {
        self.require_ready()?;
        self.require_capability(Capability::RustCacheManagementV1)?;
        let rust_cfg = self.config.rust.as_ref().ok_or_else(|| {
            ApiError::unsupported_capability(
                Capability::RustCacheManagementV1,
                "fake runtime has no Rust state_dir configured",
            )
        })?;
        let mgr =
            RustCacheStoreManager::open(&rust_cfg.state_dir, self.config.cache_budgets.clone())?;
        mgr.cleanup(req, env_pins)
    }

    fn rust_storage_preflight(
        &self,
        req: &RustStoragePreflightRequest,
        env_pins: &[EnvironmentCachePin],
        host_limit_mib: u64,
        host_reserved_mib: u64,
    ) -> Result<RustStoragePreflightReport, ApiError> {
        self.require_ready()?;
        self.require_capability(Capability::RustCacheManagementV1)?;
        if self.config.rust.is_none() {
            return Err(ApiError::unsupported_capability(
                Capability::RustCacheManagementV1,
                "fake runtime has no Rust state_dir configured",
            ));
        }
        let manager = self
            .cache_manager
            .lock()
            .expect("fake cache manager lock")
            .clone()
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::RuntimeUnavailable,
                    "Rust cache manager is not initialized",
                )
            })?;
        manager.storage_preflight(req, env_pins, host_limit_mib, host_reserved_mib)
    }

    fn reconcile_rust_cache_stores(
        &self,
        env_pins: &[EnvironmentCachePin],
    ) -> Result<CacheReconciliationReport, ApiError> {
        if !self.config.ready || !self.capability_set().supports(Capability::RustCacheManagementV1)
        {
            return Ok(CacheReconciliationReport::default());
        }
        let Some(ref rust_cfg) = self.config.rust else {
            return Ok(CacheReconciliationReport::default());
        };
        let mgr =
            RustCacheStoreManager::open(&rust_cfg.state_dir, self.config.cache_budgets.clone())?;
        mgr.save_budgets(&self.config.cache_budgets)?;
        let report = mgr.reconcile_on_startup(env_pins)?;
        *self.cache_manager.lock().expect("fake cache manager lock") = Some(Arc::new(mgr));
        Ok(report)
    }
}

impl FakeRuntime {
    /// Inject a simulated compiler-cache reuse report for daemon/CLI reporting tests.
    pub fn set_rust_compiler_cache_report_for_tests(
        &self,
        env_id: &EnvironmentId,
        report: RustCompilerReuseReport,
    ) {
        self.state
            .lock()
            .expect("fake state lock")
            .compiler_cache_reports
            .insert(env_id.clone(), report);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{compute_snapshot_digest, UstarBuilder};
    use mitibox_protocol::SnapshotFormat;

    #[test]
    fn fake_runtime_lifecycle_and_generation_checks() {
        let rt = FakeRuntime::default_fake();
        let mut b = UstarBuilder::new();
        b.add_file("index.js", 0o644, b"console.log(1)").unwrap();
        let archive = b.finish();
        let digest = compute_snapshot_digest(&archive);

        let snap = rt
            .import_snapshot(RuntimeImportSnapshot {
                format: SnapshotFormat::UstarV1,
                declared_digest: digest,
                archive_bytes: archive,
            })
            .unwrap();

        let env = rt
            .create_environment(RuntimeCreateEnv {
                snapshot_id: snap.snapshot_id,
                name: Some("copy-a".to_string()),
                resources: ResourceProfile::default(),
                declared_services: vec![DeclaredService {
                    name: "web".to_string(),
                    internal_port: 3000,
                }],
                profile: EnvironmentProfile::NodeShell,
                rust: None,
            })
            .unwrap();
        assert_eq!(env.run_generation, RunGeneration::NEVER_STARTED);
        assert_eq!(env.state, EnvironmentState::Stopped);

        // Start -> gen 1
        let started = rt.start_environment(&env.env_id).unwrap();
        assert_eq!(started.run_generation, RunGeneration::new(1));
        assert_eq!(started.state, EnvironmentState::Running);

        // Cannot delete while running
        let del_err = rt
            .delete_environment(&env.env_id, Some(RunGeneration::new(1)))
            .unwrap_err();
        assert_eq!(del_err.code, ErrorCode::Conflict);

        // Stale generation rejected on stop
        let stale_err = rt
            .stop_environment(&env.env_id, Some(RunGeneration::new(99)))
            .unwrap_err();
        assert_eq!(stale_err.code, ErrorCode::StaleGeneration);

        // Stop -> stopped at gen 1, then restart -> gen 2
        let stopped = rt
            .stop_environment(&env.env_id, Some(RunGeneration::new(1)))
            .unwrap();
        assert_eq!(stopped.state, EnvironmentState::Stopped);
        let restarted = rt.start_environment(&env.env_id).unwrap();
        assert_eq!(restarted.run_generation, RunGeneration::new(2));

        // Explicit unsupported capabilities
        let shell_err = rt
            .open_shell(RuntimeOpenShell {
                env_id: env.env_id.clone(),
                expected_generation: RunGeneration::new(2),
                shell_id: None,
                mode: mitibox_protocol::ShellMode::ReadWrite,
                cols: 80,
                rows: 24,
                replay_bytes: 0,
            })
            .unwrap_err();
        assert_eq!(shell_err.code, ErrorCode::UnsupportedCapability);
    }
}
