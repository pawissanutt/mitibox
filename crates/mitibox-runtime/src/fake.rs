use std::collections::{BTreeMap, BTreeSet};
use std::sync::Mutex;

use mitibox_protocol::{
    ApiError, Capability, CapabilitySet, DaemonLimits, DeclaredService, EnvironmentDetail,
    EnvironmentId, EnvironmentState, EnvironmentSummary, ErrorCode, ResourceProfile, RunGeneration,
    RuntimeHealth, ServiceInfo, ServiceStatus, ShellId, ShellSignal, SnapshotDigest, SnapshotId,
    SnapshotMetadata, UnsupportedCapability,
};
use sha2::{Digest, Sha256};

use crate::adapter::{
    RuntimeAdapter, RuntimeCreateEnv, RuntimeImportSnapshot, RuntimeInfo, RuntimeOpenServiceStream,
    RuntimeOpenShell, RuntimeServiceStreamHandle, RuntimeShellHandle,
};
use crate::snapshot::validate_ustar_snapshot;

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

#[derive(Debug, Default)]
struct FakeState {
    next_seq: u64,
    snapshots: BTreeMap<SnapshotId, SnapshotMetadata>,
    snapshots_by_digest: BTreeMap<SnapshotDigest, SnapshotId>,
    environments: BTreeMap<EnvironmentId, FakeEnvRecord>,
}

/// Deterministic in-memory `RuntimeAdapter` that exercises the full MitiBox protocol and daemon
/// boundary without requiring Podman or any container engine.
#[derive(Debug)]
pub struct FakeRuntime {
    config: FakeRuntimeConfig,
    state: Mutex<FakeState>,
}

impl FakeRuntime {
    pub fn new(config: FakeRuntimeConfig) -> Self {
        Self {
            config,
            state: Mutex::new(FakeState::default()),
        }
    }

    pub fn default_fake() -> Self {
        Self::new(FakeRuntimeConfig::default())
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

    /// Expose the count of created environments for white-box tests verifying duplicate request
    /// deduplication (never exposed over the wire).
    pub fn total_created_sequence(&self) -> u64 {
        self.state.lock().expect("fake state lock").next_seq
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
        let snapshot = state.snapshots.get(&req.snapshot_id).cloned().ok_or_else(|| {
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
            snapshot_id: snapshot.snapshot_id,
            snapshot_digest: snapshot.digest,
            state: EnvironmentState::Stopped,
            run_generation: RunGeneration::NEVER_STARTED,
            resources: req.resources,
            declared_services: req.declared_services,
        };
        let detail = record.to_detail();
        state.environments.insert(env_id, record);
        Ok(detail)
    }

    fn list_environments(&self) -> Result<Vec<EnvironmentSummary>, ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        let state = self.state.lock().expect("fake state lock");
        Ok(state.environments.values().map(FakeEnvRecord::to_summary).collect())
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

    fn open_service_stream(
        &self,
        _req: RuntimeOpenServiceStream,
    ) -> Result<RuntimeServiceStreamHandle, ApiError> {
        self.require_capability(Capability::ServiceStreamV1)?;
        Err(ApiError::unsupported_capability(
            Capability::ServiceStreamV1,
            "internal service stream connector is not implemented in fake runtime",
        ))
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
