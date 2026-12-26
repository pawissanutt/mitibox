use std::collections::{BTreeMap, BTreeSet};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};

use mitibox_protocol::{
    ApiError, Capability, CapabilitySet, DaemonLimits, DeclaredService, EnvironmentDetail,
    EnvironmentId, EnvironmentState, EnvironmentSummary, ErrorCode, ResourceProfile, RunGeneration,
    RuntimeHealth, ServiceInfo, ServiceStatus, ServiceStreamId, ShellId, ShellSignal,
    SnapshotDigest, SnapshotId, SnapshotMetadata, UnsupportedCapability,
};
use sha2::{Digest, Sha256};

use crate::adapter::{
    RuntimeAdapter, RuntimeCreateEnv, RuntimeImportSnapshot, RuntimeInfo, RuntimeOpenServiceStream,
    RuntimeOpenShell, RuntimeServiceStreamHandle, RuntimeServiceTransport, RuntimeShellHandle,
    StartContainerError,
};
use crate::ownership::{
    generate_random_hex_16, ContainerRunState, ObservedContainer, RunOwnership, RuntimeInstanceId,
    StorageInspection, StorageOwnership, StorageToken,
};
use crate::snapshot::validate_ustar_snapshot;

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
}

impl Default for FakeRuntimeConfig {
    fn default() -> Self {
        let mut supported = BTreeSet::new();
        supported.insert(Capability::LifecycleV1);
        supported.insert(Capability::SnapshotImportV1);
        supported.insert(Capability::StreamCancellationV1);
        Self {
            ready: true,
            summary: "in-memory fake runtime ready (Podman not required)".to_string(),
            limits: DaemonLimits::default(),
            supported_capabilities: supported,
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
}

#[derive(Debug, Clone)]
struct FakeStorage {
    ownership: Option<StorageOwnership>,
    _snapshot_id: Option<SnapshotId>,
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
    snapshot_id: SnapshotId,
    snapshot_digest: SnapshotDigest,
    state: EnvironmentState,
    run_generation: RunGeneration,
    resources: ResourceProfile,
    declared_services: Vec<DeclaredService>,
}

impl FakeEnvRecord {
    fn to_summary(&self) -> EnvironmentSummary {
        EnvironmentSummary {
            env_id: self.env_id.clone(),
            name: self.name.clone(),
            snapshot_id: self.snapshot_id.clone(),
            state: self.state.clone(),
            run_generation: self.run_generation,
        }
    }

    fn to_detail(&self) -> EnvironmentDetail {
        EnvironmentDetail {
            env_id: self.env_id.clone(),
            name: self.name.clone(),
            snapshot_id: self.snapshot_id.clone(),
            snapshot_digest: self.snapshot_digest.clone(),
            state: self.state.clone(),
            run_generation: self.run_generation,
            resources: self.resources.clone(),
            declared_services: self.declared_services.clone(),
            active_shells: 0,
            active_service_streams: 0,
        }
    }
}

#[derive(Default)]
struct FakeState {
    next_seq: u64,
    container_seq: u64,
    snapshots: BTreeMap<SnapshotId, SnapshotMetadata>,
    snapshots_by_digest: BTreeMap<SnapshotDigest, SnapshotId>,
    environments: BTreeMap<EnvironmentId, FakeEnvRecord>,
    storage: BTreeMap<EnvironmentId, FakeStorage>,
    containers: BTreeMap<String, ObservedContainer>,
    adopted: BTreeSet<EnvironmentId>,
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
    state: Mutex<FakeState>,
}

impl FakeRuntime {
    pub fn new(config: FakeRuntimeConfig) -> Self {
        Self {
            config,
            standalone_instance_id: RuntimeInstanceId::generate(),
            state: Mutex::new(FakeState::default()),
        }
    }

    pub fn default_fake() -> Self {
        Self::new(FakeRuntimeConfig::default())
    }

    pub fn with_service_streams() -> Self {
        Self::new(FakeRuntimeConfig::with_service_streams())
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
                    Capability::LifecycleV1 => "lifecycle disabled in fake runtime config",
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
}

fn derive_opaque_env_id(seq: u64) -> EnvironmentId {
    let hash = Sha256::digest(format!("mitibox-fake-env-{seq}").as_bytes());
    let hex_str = hex::encode(&hash[..16]);
    EnvironmentId::parse(format!("env_{hex_str}")).expect("derived env id is valid")
}

fn derive_opaque_snapshot_id(digest: &SnapshotDigest) -> SnapshotId {
    let hex_part = digest
        .as_str()
        .strip_prefix("sha256:")
        .expect("SnapshotDigest always has sha256: prefix");
    SnapshotId::parse(format!("snap_{}", &hex_part[..32])).expect("derived snapshot id is valid")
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

        let snapshot_id = derive_opaque_snapshot_id(&validated.digest);
        let meta = validated.to_metadata(snapshot_id.clone());
        state
            .snapshots_by_digest
            .insert(validated.digest.clone(), snapshot_id.clone());
        state.snapshots.insert(snapshot_id, meta.clone());
        Ok(meta)
    }

    fn list_snapshots(&self) -> Result<Vec<SnapshotMetadata>, ApiError> {
        let state = self.state.lock().expect("fake state lock");
        Ok(state.snapshots.values().cloned().collect())
    }

    fn provision_environment_storage(
        &self,
        ownership: &StorageOwnership,
        req: &RuntimeCreateEnv,
    ) -> Result<SnapshotMetadata, ApiError> {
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
                files,
                staging_only: false,
                ambiguous_reason: None,
            },
        );
        Ok(snapshot)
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
            snapshot_id: snapshot.snapshot_id.clone(),
            snapshot_digest: snapshot.digest,
            state: EnvironmentState::Stopped,
            run_generation: RunGeneration::NEVER_STARTED,
            resources: req.resources,
            declared_services: req.declared_services,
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
        Err(ApiError::unsupported_capability(
            Capability::ShellAttachV1,
            "interactive PTY backend is not implemented in fake runtime",
        ))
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
