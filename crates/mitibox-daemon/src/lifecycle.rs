//! Durable lifecycle state machine, operation coalescing, and crash reconciliation.
//!
//! Invariants:
//! - Every mutating transition writes its durable intent (`Creating`/`Starting`/`Stopping`/`Deleting`
//!   plus `PendingOperation`) to `DaemonStateStore` BEFORE invoking `RuntimeAdapter`.
//! - The daemon core mutex is released before awaiting runtime calls (`spawn_blocking`).
//! - Host capacity is reserved atomically BEFORE start and released ONLY after verified exit or
//!   verified start rollback.
//! - Ambiguous ownership or storage ALWAYS transitions to `EnvironmentState::Uncertain`, blocks
//!   destructive operations, preserves unrelated and foreign containers, and never leaks internal
//!   host paths, container IDs, or ownership tokens over the wire.

use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::sync::Arc;
use std::time::Instant;

use mitibox_protocol::{DevelopmentMode, DevelopmentReport, DevelopmentTimings, ProjectId};

use mitibox_protocol::{
    ApiError, Capability, CreateEnvironmentRequest, CreateEnvironmentResponse, DaemonStatus,
    DeleteEnvironmentResponse, EnvironmentDetail, EnvironmentId, EnvironmentProfile,
    EnvironmentState, EnvironmentSummary, ErrorCode, ImportSnapshotResponse, OperationId, Response,
    RunGeneration, RustCacheCleanupRequest, RustCacheReuseSummary, RustCacheStatusReport,
    RustCacheStatusRequest, RustStoragePreflightReport, RustStoragePreflightRequest,
    RustWarmSeedOutcome, ServiceInfo, ServiceStatus, ShellCloseReason, PROTOCOL_VERSION,
};
use mitibox_protocol::messages::LifecycleMutationResponse;
use mitibox_runtime::{
    container_relates_to_env, ContainerRunState, EnvironmentCachePin, ObservedContainer,
    RunOwnership, RuntimeAdapter, RuntimeCreateEnv, RuntimeImportSnapshot, RuntimeInstanceId,
    RuntimeOpenServiceStream, RuntimeOpenShell, RuntimePty, RuntimeShellHandle,
    StartContainerError, StorageInspection, StorageOwnership, StorageToken,
};
use sha2::{Digest, Sha256};
use thiserror::Error;
use tokio::sync::{watch, Mutex};

use crate::access::{AccessLease, AccessRegistry, InvalidationReason};
use crate::capacity::{CapacityLedger, CapacityUsage, HostCapacityLimits};
use crate::operations::{mark_replayed, OperationJournal};
use crate::pty::{ShellLimits, ShellManager};
use crate::services::{OpenedServiceStream, ServiceStreamLimiter};
use crate::socket::{current_euid, SocketError};
use crate::store::{
    DaemonStateStore, PendingOpKind, PendingOperation, PersistedEnvRecord, PersistedState,
    StoreError, UncertainKind,
};

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error(transparent)]
    Socket(#[from] SocketError),

    #[error(transparent)]
    Store(#[from] StoreError),

    #[error("startup reconciliation failed: {0}")]
    Reconcile(#[from] ApiError),
}

mod snapshots;

type OpResult = Result<Response, ApiError>;

struct InFlightEntry {
    fingerprint: String,
    tx: watch::Sender<Option<OpResult>>,
}

struct DaemonCore {
    store: DaemonStateStore,
    save_failed: bool,
    persisted: PersistedState,
    journal: OperationJournal,
    capacity: CapacityLedger,
    in_flight: HashMap<OperationId, InFlightEntry>,
    warnings: Vec<String>,
    env_seq: u64,
}

impl DaemonCore {
    fn save(&mut self) -> Result<(), ApiError> {
        self.persisted.set_journal(self.journal.to_persisted());
        let result = self.store.save(&self.persisted);
        self.save_failed = result.is_err();
        result.map_err(|e| ApiError::new(ErrorCode::Internal, format!("failed to persist daemon state: {e}")))
    }

    fn ensure_durable(&mut self) -> Result<(), ApiError> {
        if self.save_failed {
            self.save()?;
        }
        Ok(())
    }

    fn record_and_save(
        &mut self,
        op_id: OperationId,
        fingerprint: String,
        response: Response,
    ) -> Result<(), ApiError> {
        self.journal.record(op_id, fingerprint, response);
        self.save()
    }

    fn next_env_id(&mut self) -> EnvironmentId {
        loop {
            self.env_seq = self.env_seq.wrapping_add(1);
            let random = mitibox_runtime::generate_random_hex_16();
            let digest = Sha256::digest(
                format!(
                    "mitibox-env-{}-{}-{random}",
                    self.persisted.instance_id, self.env_seq
                )
                .as_bytes(),
            );
            let env_id =
                EnvironmentId::parse(format!("env_{}", hex::encode(&digest[..16]))).expect("valid");
            if !self.persisted.environments.contains_key(&env_id) {
                return env_id;
            }
        }
    }
}

enum BeginOp {
    Completed(Response),
    AwaitInFlight(watch::Receiver<Option<OpResult>>),
    Proceed(InFlightTicket),
}

struct InFlightTicket {
    op_id: OperationId,
    tx: watch::Sender<Option<OpResult>>,
    finished: bool,
}

impl InFlightTicket {
    async fn finish(mut self, core: &Mutex<DaemonCore>, result: &OpResult) {
        self.finished = true;
        let mut guard = core.lock().await;
        guard.in_flight.remove(&self.op_id);
        drop(guard);
        let _ = self.tx.send(Some(result.clone()));
    }
}

impl Drop for InFlightTicket {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.tx.send(Some(Err(ApiError::new(
                ErrorCode::Internal,
                "in-flight operation terminated before completion",
            ))));
        }
    }
}

/// Verified authorization bundle returned before spawning or controlling a shell PTY.
pub struct AuthorizedShellTarget {
    pub ownership: RunOwnership,
    pub max_shells: u16,
    pub lease: AccessLease,
}

/// Coordinates durable state persistence, ownership verification, capacity reservation,
/// active access invalidation, interactive PTY sessions, and startup crash reconciliation.
pub struct LifecycleManager {
    daemon_version: String,
    instance_id: RuntimeInstanceId,
    runtime: Arc<dyn RuntimeAdapter>,
    access: Arc<AccessRegistry>,
    service_streams: Arc<ServiceStreamLimiter>,
    shells: Arc<ShellManager>,
    core: Mutex<DaemonCore>,
    snapshot_gate: snapshots::SnapshotGate,
}

impl LifecycleManager {
    pub fn open(
        daemon_version: String,
        state_dir: Option<&Path>,
        host_capacity: HostCapacityLimits,
        max_journal_entries: usize,
        max_total_service_streams: usize,
        runtime: Arc<dyn RuntimeAdapter>,
    ) -> Result<Self, DaemonError> {
        Self::open_with_shell_limits(
            daemon_version,
            state_dir,
            host_capacity,
            max_journal_entries,
            max_total_service_streams,
            ShellLimits::default(),
            runtime,
        )
    }

    pub fn open_with_shell_limits(
        daemon_version: String,
        state_dir: Option<&Path>,
        host_capacity: HostCapacityLimits,
        max_journal_entries: usize,
        max_total_service_streams: usize,
        shell_limits: ShellLimits,
        runtime: Arc<dyn RuntimeAdapter>,
    ) -> Result<Self, DaemonError> {
        let (store, mut persisted) = match state_dir {
            Some(dir) => DaemonStateStore::open_persistent(dir)?,
            None => DaemonStateStore::ephemeral(),
        };
        // Upgrade older state while project information is still available.
        for rec in persisted.environments.values() {
            let project = rec.development.as_ref().and_then(|d| d.project_id.as_ref())
                .or_else(|| rec.rust_config.as_ref().map(|r| &r.project_id));
            if let Some(project) = project {
                persisted.snapshot_projects.entry(rec.snapshot_digest.clone()).or_default().insert(project.clone());
            }
        }
        let instance_id = persisted.instance_id.clone();
        let journal = OperationJournal::from_persisted(max_journal_entries, persisted.journal_entries());
        let capacity = CapacityLedger::new(host_capacity);
        Ok(Self {
            daemon_version,
            instance_id,
            runtime,
            access: Arc::new(AccessRegistry::new()),
            service_streams: Arc::new(ServiceStreamLimiter::new(max_total_service_streams)),
            shells: ShellManager::new(shell_limits),
            snapshot_gate: snapshots::SnapshotGate::default(),
            core: Mutex::new(DaemonCore {
                store,
                save_failed: false,
                persisted,
                journal,
                capacity,
                in_flight: HashMap::new(),
                warnings: Vec::new(),
                env_seq: 0,
            }),
        })
    }

    pub fn runtime(&self) -> &Arc<dyn RuntimeAdapter> {
        &self.runtime
    }

    pub fn shells(&self) -> &Arc<ShellManager> {
        &self.shells
    }

    pub fn instance_id(&self) -> &RuntimeInstanceId {
        &self.instance_id
    }

    /// Close all active daemon PTY bridges during graceful daemon shutdown while leaving running
    /// containers alive.
    pub async fn shutdown(&self) {
        let ptys = self.shells.shutdown_all();
        Self::close_ptys_blocking(ptys).await;
    }

    async fn close_ptys_blocking(ptys: Vec<Arc<dyn RuntimePty>>) {
        if ptys.is_empty() {
            return;
        }
        let _ = tokio::task::spawn_blocking(move || {
            for pty in ptys {
                let _ = pty.close();
            }
        })
        .await;
    }

    pub async fn reserved_capacity(&self) -> CapacityUsage {
        self.core.lock().await.capacity.usage()
    }

    pub async fn reconciliation_warnings(&self) -> Vec<String> {
        self.core.lock().await.warnings.clone()
    }

    pub fn subscribe_generation_access(
        &self,
        env_id: &EnvironmentId,
        generation: RunGeneration,
    ) -> Option<AccessLease> {
        self.access.subscribe(env_id, generation)
    }

    pub fn active_service_streams_for_env(&self, env_id: &EnvironmentId) -> u16 {
        self.service_streams.active_count_for_env(env_id)
    }

    pub fn total_active_service_streams(&self) -> usize {
        self.service_streams.total_active()
    }

    /// Reconcile persisted records against live runtime containers and private storage before
    /// accepting any client connections.
    pub async fn reconcile_on_startup(&self) -> Result<(), DaemonError> {
        let rt_info = self.runtime.info();
        if !rt_info.capabilities.supports(Capability::LifecycleV1) {
            return Ok(());
        }

        // A crash after unpublishing a pair can leave an old import reply on disk.
        if rt_info.capabilities.supports(Capability::SnapshotManagementV1) {
            let live = self.call_runtime(|rt| rt.list_snapshots()).await?;
            let mut core = self.core.lock().await;
            let live: HashSet<_> = live.into_iter().map(|m| m.digest).collect();
            core.journal.retain_imports(|meta| live.contains(&meta.digest));
            // Before 1.4, the last project association may survive only in a create reply.
            let persisted = &mut core.persisted;
            for op in &persisted.operations {
                let Response::CreateEnvironment(r) = &op.response else { continue };
                let env = &r.environment;
                if !live.contains(&env.snapshot_digest) { continue; }
                let project = env.development.as_ref().and_then(|d| d.project_id.as_ref())
                    .or_else(|| env.rust.as_ref().map(|r| &r.dependency_reuse.project_id));
                if let Some(project) = project {
                    persisted.snapshot_projects.entry(env.snapshot_digest.clone()).or_default().insert(project.clone());
                }
            }
        }

        let observed = self
            .call_runtime(|rt| rt.observe_containers())
            .await
            .map_err(DaemonError::Reconcile)?;

        let (instance_id, env_ids_and_records): (RuntimeInstanceId, Vec<(EnvironmentId, PersistedEnvRecord)>) = {
            let mut core = self.core.lock().await;
            core.capacity = CapacityLedger::new(core.capacity.limits().clone());
            core.warnings.clear();
            let pairs = core
                .persisted
                .environments
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect();
            (core.persisted.instance_id.clone(), pairs)
        };

        let mut matched_container_ids = HashSet::new();

        for (env_id, rec) in env_ids_and_records {
            let expected_cid = rec
                .active_run
                .as_ref()
                .and_then(|r| r.container_id.as_deref())
                .or_else(|| rec.pending_run.as_ref().and_then(|r| r.container_id.as_deref()));

            let related: Vec<ObservedContainer> = observed
                .iter()
                .filter(|c| container_relates_to_env(&env_id, expected_cid, c))
                .cloned()
                .collect();
            for c in &related {
                matched_container_ids.insert(c.container_id.clone());
            }

            let storage_own = rec.storage_ownership.clone();
            let storage = self
                .call_runtime(move |rt| rt.inspect_environment_storage(&storage_own))
                .await
                .unwrap_or_else(|e| StorageInspection::Ambiguous {
                    reason: format!("storage inspection failed: {}", e.message),
                });

            self.reconcile_one_env(rec, related, storage).await;
        }

        // Report unknown containers carrying our instance_id without ever removing them.
        let mut orphan_warnings = Vec::new();
        for c in observed {
            if !matched_container_ids.contains(&c.container_id)
                && c.managed_label
                && c.instance_id.as_deref() == Some(instance_id.as_str())
            {
                let label = c.env_id.as_deref().unwrap_or("unknown");
                orphan_warnings.push(format!(
                    "untracked container claims this daemon instance for env '{label}'; preserved without deletion"
                ));
            }
        }

        let mut core = self.core.lock().await;
        core.warnings.extend(orphan_warnings);
        core.save().map_err(DaemonError::Reconcile)?;
        drop(core);

        // Reconcile bounded Rust cache stores after environment adoption so live/retained pins
        // are protected while abandoned incomplete writes and crashed reservations are reaped.
        let (env_pins, _) = self.collect_env_cache_pins_and_reuse().await;
        let cache_reconcile = self
            .call_runtime(move |rt| rt.reconcile_rust_cache_stores(&env_pins))
            .await
            .map_err(DaemonError::Reconcile)?;
        if !cache_reconcile.warnings.is_empty() {
            let mut core = self.core.lock().await;
            core.warnings.extend(cache_reconcile.warnings);
        }
        Ok(())
    }

    async fn collect_env_cache_pins_and_reuse(
        &self,
    ) -> (Vec<EnvironmentCachePin>, RustCacheReuseSummary) {
        let records = {
            let core = self.core.lock().await;
            core.persisted.environments.values().cloned().collect()
        };
        self.summarize_env_cache(records, true)
    }

    fn summarize_env_cache(
        &self,
        records: Vec<PersistedEnvRecord>,
        include_reuse: bool,
    ) -> (Vec<EnvironmentCachePin>, RustCacheReuseSummary) {
        let mut pins = Vec::new();
        let mut reuse = RustCacheReuseSummary::default();

        for rec in records {
            if rec.profile != EnvironmentProfile::RustShell {
                continue;
            }
            let (state_label, is_active) = match &rec.state {
                EnvironmentState::Creating
                | EnvironmentState::Starting
                | EnvironmentState::Running
                | EnvironmentState::Stopping => ("running_environment".to_string(), true),
                EnvironmentState::Uncertain { .. } => ("uncertain_environment".to_string(), true),
                EnvironmentState::Stopped
                | EnvironmentState::Deleting
                | EnvironmentState::Failed { .. } => ("retained_environment".to_string(), false),
            };
            let dep_bundle_id = rec
                .rust_status
                .as_ref()
                .map(|s| s.dependency_reuse.bundle_id.to_string())
                .or_else(|| {
                    rec.rust_config
                        .as_ref()
                        .and_then(|c| c.dep_bundle_id.as_ref().map(ToString::to_string))
                });
            let warm_seed_id = mitibox_runtime::rust_cache_store::retained_seed_pin(
                rec.rust_config.as_ref(), rec.rust_status.as_ref(), is_active,
            );
            let project_id = rec
                .rust_config
                .as_ref()
                .map(|c| c.project_id.clone())
                .or_else(|| {
                    rec.rust_status
                        .as_ref()
                        .map(|s| s.dependency_reuse.project_id.clone())
                });
            let trust_boundary = rec
                .rust_config
                .as_ref()
                .map(|c| c.trust_boundary.clone())
                .or_else(|| {
                    rec.rust_status
                        .as_ref()
                        .map(|s| s.dependency_reuse.trust_boundary.clone())
                });
            let toolchain = rec
                .rust_status
                .as_ref()
                .map(|s| s.dependency_reuse.toolchain.clone())
                .or_else(|| rec.rust_config.as_ref().and_then(|c| c.toolchain.clone()));
            let compiler_cache_enabled = rec
                .rust_config
                .as_ref()
                .is_some_and(|c| c.compiler_cache.is_enabled())
                || rec
                    .rust_status
                    .as_ref()
                    .is_some_and(|s| s.compiler_cache.enabled);

            pins.push(EnvironmentCachePin {
                env_id: rec.env_id.clone(),
                state_label,
                is_active,
                project_id,
                trust_boundary,
                toolchain,
                dep_bundle_id,
                warm_seed_id,
                compiler_cache_enabled,
                compiler_cache_namespace_id: None,
            });

            if !include_reuse {
                continue;
            }
            if let Some(mut rust_status) = rec.rust_status {
                if let Some(live) = self.runtime.rust_compiler_cache_report(&rec.env_id) {
                    rust_status.compiler_cache = live;
                }
                if rust_status.dependency_reuse.immutable_mount_verified {
                    reuse.dep_bundles_reused_envs = reuse.dep_bundles_reused_envs.saturating_add(1);
                }
                let cc = &rust_status.compiler_cache;
                if cc.enabled {
                    reuse.compiler_cache_enabled_envs =
                        reuse.compiler_cache_enabled_envs.saturating_add(1);
                    reuse.compiler_cache_hits =
                        reuse.compiler_cache_hits.saturating_add(cc.hits as u64);
                    reuse.compiler_cache_misses =
                        reuse.compiler_cache_misses.saturating_add(cc.misses as u64);
                    reuse.compiler_cache_bypasses = reuse
                        .compiler_cache_bypasses
                        .saturating_add(cc.bypasses as u64);
                    reuse.compiler_cache_rejected_restores = reuse
                        .compiler_cache_rejected_restores
                        .saturating_add(cc.rejected_restores as u64);
                    reuse.compiler_cache_restore_bytes = reuse
                        .compiler_cache_restore_bytes
                        .saturating_add(cc.restore_bytes);
                    for (reason, count) in &cc.bypass_reasons {
                        *reuse.bypass_reasons.entry(reason.clone()).or_insert(0) += *count;
                    }
                }
                if let Some(ref ws) = rust_status.warm_seed {
                    match ws.outcome {
                        RustWarmSeedOutcome::Cloned => {
                            reuse.warm_seed_cloned_envs =
                                reuse.warm_seed_cloned_envs.saturating_add(1);
                        }
                        RustWarmSeedOutcome::FallbackPrivate => {
                            reuse.warm_seed_fallback_envs =
                                reuse.warm_seed_fallback_envs.saturating_add(1);
                            if let Some(ref reason) = ws.fallback_reason {
                                *reuse.fallback_reasons.entry(reason.clone()).or_insert(0) += 1;
                            }
                        }
                    }
                }
            }
        }
        (pins, reuse)
    }

    fn require_rust_cache_management(&self) -> Result<(), ApiError> {
        let rt_info = self.runtime.info();
        if !rt_info
            .capabilities
            .supports(Capability::RustCacheManagementV1)
        {
            let reason = rt_info
                .capabilities
                .unsupported_reason(Capability::RustCacheManagementV1)
                .unwrap_or("bounded Rust cache management is not enabled");
            return Err(ApiError::unsupported_capability(
                Capability::RustCacheManagementV1,
                reason,
            ));
        }
        Ok(())
    }

    /// Return bounded Rust cache status across dependency, compiler, and warm seed stores.
    pub async fn rust_cache_status(
        &self,
        req: RustCacheStatusRequest,
    ) -> Result<RustCacheStatusReport, ApiError> {
        self.require_rust_cache_management()?;
        let (env_pins, reuse) = self.collect_env_cache_pins_and_reuse().await;
        self.call_runtime(move |rt| rt.rust_cache_status(&req, &env_pins, Some(reuse)))
            .await
    }

    /// Preview the storage headroom for a Rust workload without reserving capacity.
    pub async fn rust_storage_preflight(
        &self,
        req: RustStoragePreflightRequest,
    ) -> Result<RustStoragePreflightReport, ApiError> {
        self.require_rust_cache_management()?;
        let (records, host_limit_mib, host_reserved_mib) = {
            let core = self.core.lock().await;
            (
                core.persisted.environments.values().cloned().collect(),
                core.capacity.limits().max_total_writable_disk_mib,
                core.capacity.usage().writable_disk_mib,
            )
        };
        let (env_pins, _) = self.summarize_env_cache(records, false);
        self.call_runtime(move |rt| {
            rt.rust_storage_preflight(&req, &env_pins, host_limit_mib, host_reserved_mib)
        })
        .await
    }

    /// Run safe, bounded Rust cache cleanup with idempotent OperationId support.
    pub async fn rust_cache_cleanup(
        &self,
        req: RustCacheCleanupRequest,
        fingerprint: String,
    ) -> Result<Response, ApiError> {
        self.require_rust_cache_management()
            .map_err(|e| e.with_operation_id(req.operation_id.clone()))?;
        req.validate()
            .map_err(|e| ApiError::from(e).with_operation_id(req.operation_id.clone()))?;

        let op_id = req.operation_id.clone();
        let ticket = match self.begin_operation(&op_id, &fingerprint).await? {
            BeginOp::Completed(r) => return Ok(r),
            BeginOp::AwaitInFlight(rx) => return Self::await_in_flight(rx).await,
            BeginOp::Proceed(t) => t,
        };

        let (env_pins, _) = self.collect_env_cache_pins_and_reuse().await;
        let res = match self
            .call_runtime(move |rt| rt.rust_cache_cleanup(&req, &env_pins))
            .await
        {
            Ok(cleanup_resp) => {
                let response = Response::RustCacheCleanup(cleanup_resp);
                let mut core = self.core.lock().await;
                core.record_and_save(op_id.clone(), fingerprint, response.clone())
                    .map_err(|e| e.with_operation_id(op_id))?;
                Ok(response)
            }
            Err(err) => Err(err.with_operation_id(op_id)),
        };

        ticket.finish(&self.core, &res).await;
        res
    }

    async fn adopt_run(&self, rec: &mut PersistedEnvRecord, run: RunOwnership) -> Result<(), ApiError> {
        if let Some(cfg) = rec.rust_config.as_ref().filter(|cfg| {
            !cfg.backend.is_cargo() && cfg.warm_seed.is_some()
        }) {
            let trusted = rec.development.as_ref().is_some_and(|report| {
                report.requested == DevelopmentMode::Trusted
                    && report.effective == DevelopmentMode::Trusted
                    && report.project_id.as_ref() == Some(&cfg.project_id)
            });
            if !trusted || !self.runtime.forge_store_allowed(cfg) {
                return Err(ApiError::new(ErrorCode::Conflict, "Forge store access is no longer authorized")
                    .with_detail("reason", "forge_trust_revoked"));
            }
        }
        let resources = rec.resources.clone();
        let mut report = rec.development.clone();
        rec.development = self
            .call_runtime(move |rt| {
                rt.adopt_profiled_container(&run, report.as_mut().map(|r| (&resources, r)))?;
                Ok(report)
            })
            .await?;
        Ok(())
    }

    async fn adoption_failed(&self, mut rec: PersistedEnvRecord, error: ApiError) {
        let failure = error.details.get("reason").map(String::as_str);
        let (kind, reason) = if matches!(failure, Some("enforcement_unverified" | "forge_trust_revoked")) {
            // Exact labels and storage were verified. Block access but keep a stop path,
            // including when the daemon crashed between container launch and start commit.
            if let Some(run) = rec.pending_run.take() {
                rec.run_generation = run.generation;
                rec.active_run = Some(run);
                rec.pending_operation = None;
            }
            if failure == Some("forge_trust_revoked") {
                (UncertainKind::ForgeTrustRevoked, "Forge store access is no longer authorized")
            } else {
                (UncertainKind::EnforcementUnverified, "cannot verify the running environment's resource limits")
            }
        } else {
            (UncertainKind::AmbiguousOwnership, "failed to verify ownership while adopting running container")
        };
        self.mark_uncertain(rec, kind, reason, true).await;
    }

    async fn reconcile_one_env(
        &self,
        mut rec: PersistedEnvRecord,
        related: Vec<ObservedContainer>,
        storage: StorageInspection,
    ) {
        let env_id = rec.env_id.clone();

        match rec.state.clone() {
            EnvironmentState::Stopped => {
                if !related.is_empty() {
                    self.mark_uncertain(
                        rec,
                        UncertainKind::AmbiguousOwnership,
                        "unexpected container claims a stopped environment; container preserved",
                        true,
                    )
                    .await;
                } else if !matches!(storage, StorageInspection::VerifiedOwned) {
                    let reason = storage_reason(&storage);
                    self.mark_uncertain(rec, UncertainKind::AmbiguousStorage, &reason, false)
                        .await;
                } else {
                    rec.capacity_reserved = false;
                    rec.uncertain_kind = None;
                    self.store_env(rec, false).await;
                }
            }
            EnvironmentState::Running => {
                let active_match = rec
                    .active_run
                    .as_ref()
                    .filter(|run| related.len() == 1 && run.matches(&related[0]));

                if let Some(run) = active_match.cloned() {
                    if related[0].state == ContainerRunState::Running {
                        if !matches!(storage, StorageInspection::VerifiedOwned) {
                            let reason = storage_reason(&storage);
                            self.mark_uncertain(rec, UncertainKind::AmbiguousStorage, &reason, true)
                                .await;
                            return;
                        }
                        match self.adopt_run(&mut rec, run).await {
                            Ok(()) => {
                                rec.capacity_reserved = true;
                                rec.uncertain_kind = None;
                                self.access.activate(&env_id, rec.run_generation);
                                self.store_env(rec, true).await;
                            }
                            Err(error) => self.adoption_failed(rec, error).await,
                        }
                    } else {
                        let run_for_clean = run.clone();
                        match self
                            .call_runtime(move |rt| {
                                rt.cleanup_exited_owned_container(&run_for_clean)
                            })
                            .await
                        {
                            Ok(()) => {
                                rec.state = EnvironmentState::Stopped;
                                rec.active_run = None;
                                rec.pending_run = None;
                                rec.pending_operation = None;
                                rec.capacity_reserved = false;
                                rec.uncertain_kind = None;
                                self.store_env(rec, false).await;
                            }
                            Err(_) => {
                                self.mark_uncertain(
                                    rec,
                                    UncertainKind::RuntimeStopFailed,
                                    "exited container could not be cleaned up; capacity remains reserved",
                                    true,
                                )
                                .await;
                            }
                        }
                    }
                } else if related.is_empty() {
                    self.mark_uncertain(
                        rec,
                        UncertainKind::MissingRunningContainer,
                        "previously running container is missing; capacity remains reserved pending confirmation",
                        true,
                    )
                    .await;
                } else {
                    self.mark_uncertain(
                        rec,
                        UncertainKind::AmbiguousOwnership,
                        "container ownership labels do not match durable record; containers preserved",
                        true,
                    )
                    .await;
                }
            }
            EnvironmentState::Creating => {
                if !related.is_empty() {
                    self.mark_uncertain(
                        rec,
                        UncertainKind::AmbiguousOwnership,
                        "unexpected container exists for environment interrupted during creation",
                        true,
                    )
                    .await;
                    return;
                }
                match storage {
                    StorageInspection::VerifiedOwned => {
                        if let Some(cfg) = rec.rust_config.clone() {
                            let ownership = rec.storage_ownership.clone();
                            let requested = cfg.backend;
                            let recovered = self.call_runtime(move |rt| {
                                rt.recover_rust_status(&ownership, &cfg)
                            }).await;
                            match recovered {
                                Ok(status) if status.backend.as_ref().map_or(
                                    requested.is_cargo(), |report| report.requested == requested,
                                ) => rec.rust_status = Some(status),
                                _ => {
                                    self.mark_uncertain(
                                        rec, UncertainKind::AmbiguousStorage,
                                        "could not recover the original Rust backend selection", false,
                                    ).await;
                                    return;
                                }
                            }
                        }
                        let pending = rec.pending_operation.take();
                        rec.state = EnvironmentState::Stopped;
                        rec.capacity_reserved = false;
                        rec.uncertain_kind = None;
                        let detail = rec.to_detail();
                        let mut core = self.core.lock().await;
                        core.persisted.environments.insert(env_id, rec);
                        if let Some(op) = pending {
                            if op.kind == PendingOpKind::Create {
                                core.journal.record(
                                    op.operation_id,
                                    op.fingerprint,
                                    Response::CreateEnvironment(CreateEnvironmentResponse {
                                        environment: detail,
                                        replayed: false,
                                    }),
                                );
                            }
                        }
                    }
                    StorageInspection::StagingOnly | StorageInspection::Absent => {
                        let eid = env_id.clone();
                        let _ = self
                            .call_runtime(move |rt| rt.cleanup_staging_storage(&eid))
                            .await;
                        let mut core = self.core.lock().await;
                        core.persisted.environments.remove(&env_id);
                        core.capacity.release(&env_id);
                    }
                    StorageInspection::Ambiguous { reason } => {
                        self.mark_uncertain(rec, UncertainKind::AmbiguousStorage, &reason, false)
                            .await;
                    }
                }
            }
            EnvironmentState::Starting => {
                let pending_match = rec
                    .pending_run
                    .as_ref()
                    .filter(|run| related.len() == 1 && run.matches(&related[0]));

                if let Some(mut run) = pending_match.cloned() {
                    run.container_id = Some(related[0].container_id.clone());
                    if related[0].state == ContainerRunState::Running {
                        if !matches!(storage, StorageInspection::VerifiedOwned) {
                            let reason = storage_reason(&storage);
                            self.mark_uncertain(rec, UncertainKind::AmbiguousStorage, &reason, true)
                                .await;
                            return;
                        }
                        match self.adopt_run(&mut rec, run.clone()).await {
                            Ok(()) => {
                                let pending_op = rec.pending_operation.take();
                                rec.run_generation = run.generation;
                                rec.state = EnvironmentState::Running;
                                rec.active_run = Some(run);
                                rec.pending_run = None;
                                rec.capacity_reserved = true;
                                rec.uncertain_kind = None;
                                let detail = rec.to_detail();
                                self.access.activate(&env_id, rec.run_generation);
                                let mut core = self.core.lock().await;
                                core.capacity.force_reserve(&env_id, &rec.resources);
                                core.persisted.environments.insert(env_id, rec);
                                if let Some(op) = pending_op {
                                    if op.kind == PendingOpKind::Start {
                                        core.journal.record(
                                            op.operation_id,
                                            op.fingerprint,
                                            Response::StartEnvironment(LifecycleMutationResponse {
                                                environment: detail,
                                                replayed: false,
                                            }),
                                        );
                                    }
                                }
                            }
                            Err(error) => {
                                rec.pending_run = Some(run);
                                self.adoption_failed(rec, error).await;
                            }
                        }
                    } else {
                        let run_for_clean = run.clone();
                        match self
                            .call_runtime(move |rt| {
                                rt.cleanup_exited_owned_container(&run_for_clean)
                            })
                            .await
                        {
                            Ok(()) => {
                                rec.state = EnvironmentState::Stopped;
                                rec.pending_run = None;
                                rec.pending_operation = None;
                                rec.capacity_reserved = false;
                                rec.uncertain_kind = None;
                                self.store_env(rec, false).await;
                            }
                            Err(_) => {
                                self.mark_uncertain(
                                    rec,
                                    UncertainKind::RuntimeStartUnverified,
                                    "unstarted container from interrupted start could not be cleaned up",
                                    true,
                                )
                                .await;
                            }
                        }
                    }
                } else if related.is_empty() {
                    let eid = env_id.clone();
                    match self
                        .call_runtime(move |rt| rt.cleanup_environment_mount(&eid))
                        .await
                    {
                        Ok(()) => {
                            rec.state = EnvironmentState::Stopped;
                            rec.pending_run = None;
                            rec.pending_operation = None;
                            rec.capacity_reserved = false;
                            rec.uncertain_kind = None;
                            self.store_env(rec, false).await;
                        }
                        Err(_) => {
                            self.mark_uncertain(
                                rec,
                                UncertainKind::RuntimeStartUnverified,
                                "quota mount from interrupted start could not be verified clean",
                                true,
                            )
                            .await;
                        }
                    }
                } else {
                    self.mark_uncertain(
                        rec,
                        UncertainKind::AmbiguousOwnership,
                        "ambiguous container found for environment interrupted during start; preserved",
                        true,
                    )
                    .await;
                }
            }
            EnvironmentState::Stopping => {
                let active_match = rec
                    .active_run
                    .as_ref()
                    .filter(|run| related.len() == 1 && run.matches(&related[0]));

                if let Some(run) = active_match.cloned() {
                    let res = if related[0].state == ContainerRunState::Running {
                        self.call_runtime(move |rt| rt.stop_and_verify_owned_container(&run))
                            .await
                    } else {
                        self.call_runtime(move |rt| rt.cleanup_exited_owned_container(&run))
                            .await
                    };
                    match res {
                        Ok(()) => self.finish_reconciled_stop(rec).await,
                        Err(_) => {
                            self.mark_uncertain(
                                rec,
                                UncertainKind::RuntimeStopFailed,
                                "interrupted stop could not verify container exit; capacity remains reserved",
                                true,
                            )
                            .await;
                        }
                    }
                } else if related.is_empty() {
                    let eid = env_id.clone();
                    match self
                        .call_runtime(move |rt| rt.cleanup_environment_mount(&eid))
                        .await
                    {
                        Ok(()) => self.finish_reconciled_stop(rec).await,
                        Err(_) => {
                            self.mark_uncertain(
                                rec,
                                UncertainKind::RuntimeStopFailed,
                                "quota mount cleanup failed during interrupted stop recovery",
                                true,
                            )
                            .await;
                        }
                    }
                } else {
                    self.mark_uncertain(
                        rec,
                        UncertainKind::AmbiguousOwnership,
                        "ambiguous container found during interrupted stop; preserved",
                        true,
                    )
                    .await;
                }
            }
            EnvironmentState::Deleting => {
                if !related.is_empty() {
                    self.mark_uncertain(
                        rec,
                        UncertainKind::AmbiguousOwnership,
                        "container claims an environment interrupted during deletion; deletion blocked",
                        true,
                    )
                    .await;
                    return;
                }
                match storage {
                    StorageInspection::Absent => {
                        self.finish_reconciled_delete(rec).await;
                    }
                    StorageInspection::VerifiedOwned | StorageInspection::StagingOnly => {
                        let own = rec.storage_ownership.clone();
                        match self
                            .call_runtime(move |rt| rt.remove_environment_storage(&own))
                            .await
                        {
                            Ok(()) => self.finish_reconciled_delete(rec).await,
                            Err(_) => {
                                self.mark_uncertain(
                                    rec,
                                    UncertainKind::AmbiguousStorage,
                                    "interrupted deletion could not remove verified storage cleanly",
                                    false,
                                )
                                .await;
                            }
                        }
                    }
                    StorageInspection::Ambiguous { reason } => {
                        self.mark_uncertain(rec, UncertainKind::AmbiguousStorage, &reason, false)
                            .await;
                    }
                }
            }
            EnvironmentState::Uncertain { .. } => {
                let kind = rec
                    .uncertain_kind
                    .clone()
                    .unwrap_or(UncertainKind::AmbiguousOwnership);
                let can_auto_heal = kind != UncertainKind::MissingRunningContainer
                    && related.is_empty()
                    && matches!(storage, StorageInspection::VerifiedOwned);

                if can_auto_heal {
                    let eid = env_id.clone();
                    if self
                        .call_runtime(move |rt| rt.cleanup_environment_mount(&eid))
                        .await
                        .is_ok()
                    {
                        rec.state = EnvironmentState::Stopped;
                        rec.active_run = None;
                        rec.pending_run = None;
                        rec.pending_operation = None;
                        rec.capacity_reserved = false;
                        rec.uncertain_kind = None;
                        self.store_env(rec, false).await;
                        return;
                    }
                }
                let keep_capacity = rec.capacity_reserved || !related.is_empty();
                rec.capacity_reserved = keep_capacity;
                self.store_env(rec, keep_capacity).await;
            }
            EnvironmentState::Failed { .. } => {
                let keep_capacity = rec.capacity_reserved || !related.is_empty();
                rec.capacity_reserved = keep_capacity;
                self.store_env(rec, keep_capacity).await;
            }
        }
    }

    async fn finish_reconciled_stop(&self, mut rec: PersistedEnvRecord) {
        let env_id = rec.env_id.clone();
        let pending_op = rec.pending_operation.take();
        rec.state = EnvironmentState::Stopped;
        rec.active_run = None;
        rec.pending_run = None;
        rec.capacity_reserved = false;
        rec.uncertain_kind = None;
        let detail = rec.to_detail();
        self.access
            .invalidate_all_for_env(&env_id, InvalidationReason::EnvironmentStopped);
        let removed_ptys = self
            .shells
            .invalidate_all_for_env(&env_id, ShellCloseReason::EnvironmentStopped);
        {
            let mut core = self.core.lock().await;
            core.capacity.release(&env_id);
            core.persisted.environments.insert(env_id, rec);
            if let Some(op) = pending_op {
                if op.kind == PendingOpKind::Stop {
                    core.journal.record(
                        op.operation_id,
                        op.fingerprint,
                        Response::StopEnvironment(LifecycleMutationResponse {
                            environment: detail,
                            replayed: false,
                        }),
                    );
                }
            }
        }
        Self::close_ptys_blocking(removed_ptys).await;
    }

    async fn finish_reconciled_delete(&self, mut rec: PersistedEnvRecord) {
        let env_id = rec.env_id.clone();
        let pending_op = rec.pending_operation.take();
        self.access
            .invalidate_all_for_env(&env_id, InvalidationReason::EnvironmentDeleted);
        let removed_ptys = self
            .shells
            .invalidate_all_for_env(&env_id, ShellCloseReason::EnvironmentStopped);
        {
            let mut core = self.core.lock().await;
            core.capacity.release(&env_id);
            core.persisted.environments.remove(&env_id);
            if let Some(op) = pending_op {
                if op.kind == PendingOpKind::Delete {
                    core.journal.record(
                        op.operation_id,
                        op.fingerprint,
                        Response::DeleteEnvironment(DeleteEnvironmentResponse {
                            env_id,
                            deleted: true,
                            replayed: false,
                        }),
                    );
                }
            }
        }
        Self::close_ptys_blocking(removed_ptys).await;
    }

    async fn mark_uncertain(
        &self,
        mut rec: PersistedEnvRecord,
        kind: UncertainKind,
        reason: &str,
        reserve_capacity: bool,
    ) {
        let msg = format!("{reason}; recovery: {}", kind.recovery_hint());
        rec.state = EnvironmentState::Uncertain { reason: msg };
        rec.uncertain_kind = Some(kind);
        rec.capacity_reserved = reserve_capacity;
        self.store_env(rec, reserve_capacity).await;
    }

    async fn store_env(&self, rec: PersistedEnvRecord, reserve_capacity: bool) {
        let env_id = rec.env_id.clone();
        let resources = rec.resources.clone();
        let mut core = self.core.lock().await;
        if reserve_capacity {
            core.capacity.force_reserve(&env_id, &resources);
        } else {
            core.capacity.release(&env_id);
        }
        core.persisted.environments.insert(env_id, rec);
    }

    async fn begin_operation(&self, op_id: &OperationId, fingerprint: &str) -> Result<BeginOp, ApiError> {
        let mut core = self.core.lock().await;
        if let Some(replayed) = core.journal.check(op_id, fingerprint)? {
            // Keep the receipt in the bounded journal until its save is durable.
            // A concurrent completion could otherwise evict it before a retry saves.
            if matches!(replayed, Response::SnapshotCleanup(_)) {
                core.ensure_durable()?;
            }
            return Ok(BeginOp::Completed(replayed));
        }
        if let Some(inflight) = core.in_flight.get(op_id) {
            if inflight.fingerprint != fingerprint {
                return Err(ApiError::new(
                    ErrorCode::DuplicateOperationConflict,
                    format!(
                        "operation_id '{op_id}' is already in flight with different request parameters"
                    ),
                )
                .with_operation_id(op_id.clone()));
            }
            return Ok(BeginOp::AwaitInFlight(inflight.tx.subscribe()));
        }
        let (tx, _rx) = watch::channel(None);
        core.in_flight.insert(
            op_id.clone(),
            InFlightEntry {
                fingerprint: fingerprint.to_string(),
                tx: tx.clone(),
            },
        );
        Ok(BeginOp::Proceed(InFlightTicket {
            op_id: op_id.clone(),
            tx,
            finished: false,
        }))
    }

    async fn await_in_flight(mut rx: watch::Receiver<Option<OpResult>>) -> OpResult {
        loop {
            if let Some(ref res) = *rx.borrow() {
                return res.clone().map(mark_replayed);
            }
            if rx.changed().await.is_err() {
                return Err(ApiError::new(
                    ErrorCode::Internal,
                    "concurrent operation terminated unexpectedly",
                ));
            }
        }
    }

    async fn call_runtime<T, F>(&self, f: F) -> Result<T, ApiError>
    where
        T: Send + 'static,
        F: FnOnce(&Arc<dyn RuntimeAdapter>) -> Result<T, ApiError> + Send + 'static,
    {
        let rt = self.runtime.clone();
        tokio::task::spawn_blocking(move || f(&rt))
            .await
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("runtime task panicked: {e}")))?
    }

    async fn call_runtime_raw<T, F>(&self, f: F) -> Result<T, ApiError>
    where
        T: Send + 'static,
        F: FnOnce(&Arc<dyn RuntimeAdapter>) -> T + Send + 'static,
    {
        let rt = self.runtime.clone();
        tokio::task::spawn_blocking(move || f(&rt))
            .await
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("runtime task panicked: {e}")))
    }

    pub async fn check_duplicate_before_work(
        &self,
        op_id: &OperationId,
        fingerprint: &str,
    ) -> Result<Option<Response>, ApiError> {
        let core = self.core.lock().await;
        if let Some(replayed) = core.journal.check(op_id, fingerprint)? {
            return Ok(Some(replayed));
        }
        if let Some(inflight) = core.in_flight.get(op_id) {
            if inflight.fingerprint != fingerprint {
                return Err(ApiError::new(
                    ErrorCode::DuplicateOperationConflict,
                    format!(
                        "operation_id '{op_id}' is already in flight with different request parameters"
                    ),
                )
                .with_operation_id(op_id.clone()));
            }
        }
        Ok(None)
    }

    pub async fn status(&self) -> Result<DaemonStatus, ApiError> {
        let rt_info = self.runtime.info();
        let (env_count, running_count) = if rt_info.capabilities.supports(Capability::LifecycleV1) {
            let core = self.core.lock().await;
            let total = core.persisted.environments.len() as u32;
            let running = core
                .persisted
                .environments
                .values()
                .filter(|e| e.state == EnvironmentState::Running)
                .count() as u32;
            (total, running)
        } else {
            (0, 0)
        };
        Ok(DaemonStatus {
            protocol_version: PROTOCOL_VERSION,
            daemon_version: self.daemon_version.clone(),
            runtime: rt_info.health,
            capabilities: rt_info.capabilities,
            limits: rt_info.limits,
            environment_count: env_count,
            running_environment_count: running_count,
            snapshot_count: rt_info.snapshot_count,
        })
    }

    pub async fn import_snapshot(
        &self,
        op_id: OperationId,
        fingerprint: String,
        req: RuntimeImportSnapshot,
    ) -> Result<Response, ApiError> {
        let ticket = match self.begin_operation(&op_id, &fingerprint).await? {
            BeginOp::Completed(r) => return Ok(r),
            BeginOp::AwaitInFlight(rx) => return Self::await_in_flight(rx).await,
            BeginOp::Proceed(t) => t,
        };

        let pin = self.pin_upload(req.declared_digest.clone()).await;
        let res = match self
            .call_runtime(move |rt| {
                let _pin = pin;
                rt.import_snapshot(req)
            })
            .await
        {
            Ok(snapshot) => {
                let response = Response::ImportSnapshot(ImportSnapshotResponse {
                    snapshot,
                    replayed: false,
                });
                let mut core = self.core.lock().await;
                match core.record_and_save(op_id.clone(), fingerprint, response.clone()) {
                    Ok(()) => Ok(response),
                    Err(e) => Err(e.with_operation_id(op_id)),
                }
            }
            Err(e) => Err(e.with_operation_id(op_id)),
        };

        ticket.finish(&self.core, &res).await;
        res
    }

    pub async fn create_development_environment(
        &self,
        req: CreateEnvironmentRequest,
        project: ProjectId,
        fingerprint: String,
    ) -> Result<Response, ApiError> {
        // Revocation blocks new work, not recovery of a completed operation's reply.
        if let Some(replay) = self
            .check_duplicate_before_work(&req.operation_id, &fingerprint)
            .await?
        {
            return Ok(replay);
        }
        let caps = self.runtime.info().capabilities;
        let cap = Capability::TrustedDevelopmentV1;
        if !caps.supports(cap) {
            return Err(ApiError::unsupported_capability(
                cap, caps.unsupported_reason(cap).unwrap_or("trusted development is disabled"),
            ).with_operation_id(req.operation_id));
        }
        if !self.runtime.trusted_development_allowed(&project)
            || req.rust.as_ref().is_some_and(|cfg| cfg.project_id != project)
        {
            return Err(ApiError::new(ErrorCode::Conflict,
                "project is not authorized for trusted development")
                .with_detail("reason", "project_not_authorized")
                .with_operation_id(req.operation_id));
        }
        self.create_with_policy(req, fingerprint, Some(project)).await
    }

    pub async fn create_environment(
        &self,
        req: CreateEnvironmentRequest,
        fingerprint: String,
    ) -> Result<Response, ApiError> {
        self.create_with_policy(req, fingerprint, None).await
    }

    async fn create_with_policy(
        &self,
        req: CreateEnvironmentRequest,
        fingerprint: String,
        project: Option<ProjectId>,
    ) -> Result<Response, ApiError> {
        let rt_info = self.runtime.info();
        if !rt_info.capabilities.supports(Capability::LifecycleV1) {
            let reason = rt_info
                .capabilities
                .unsupported_reason(Capability::LifecycleV1)
                .unwrap_or("lifecycle not supported");
            return Err(ApiError::unsupported_capability(Capability::LifecycleV1, reason)
                .with_operation_id(req.operation_id));
        }
        if req.profile == EnvironmentProfile::RustShell
            && !rt_info.capabilities.supports(Capability::RustOfflineDepsV1)
        {
            let reason = rt_info
                .capabilities
                .unsupported_reason(Capability::RustOfflineDepsV1)
                .unwrap_or("offline Rust profile is not enabled");
            return Err(
                ApiError::unsupported_capability(Capability::RustOfflineDepsV1, reason)
                    .with_operation_id(req.operation_id),
            );
        }
        if req.rust.as_ref().is_some_and(|r| !r.backend.is_cargo())
            && !rt_info.capabilities.supports(Capability::RustBuildBackendV1)
        {
            return Err(ApiError::unsupported_capability(
                Capability::RustBuildBackendV1,
                "this runtime does not support Rust backend selection",
            ).with_operation_id(req.operation_id));
        }
        if req.profile == EnvironmentProfile::RustShell
            && req
                .rust
                .as_ref()
                .is_some_and(|r| r.compiler_cache.is_enabled())
            && !rt_info.capabilities.supports(Capability::RustCompilerCacheV1)
        {
            let reason = rt_info
                .capabilities
                .unsupported_reason(Capability::RustCompilerCacheV1)
                .unwrap_or("opt-in mediated Rust compiler cache is not enabled");
            return Err(
                ApiError::unsupported_capability(Capability::RustCompilerCacheV1, reason)
                    .with_operation_id(req.operation_id),
            );
        }
        req.validate(rt_info.limits.max_declared_services_per_env)?;

        let op_id = req.operation_id.clone();
        let ticket = match self.begin_operation(&op_id, &fingerprint).await? {
            BeginOp::Completed(r) => return Ok(r),
            BeginOp::AwaitInFlight(rx) => return Self::await_in_flight(rx).await,
            BeginOp::Proceed(t) => t,
        };

        let res = self
            .create_environment_inner(req, fingerprint, rt_info.limits.max_environments, project)
            .await;
        ticket.finish(&self.core, &res).await;
        res
    }

    async fn create_environment_inner(
        &self,
        req: CreateEnvironmentRequest,
        fingerprint: String,
        max_envs: u32,
        project: Option<ProjectId>,
    ) -> Result<Response, ApiError> {
        let started = Instant::now();
        let mode = if project.is_some() { DevelopmentMode::Trusted } else { DevelopmentMode::Standard };
        let mut report = DevelopmentReport {
            project_id: project,
            requested: mode,
            effective: mode,
            fallback_reason: None,
            enforcement: None,
            timings: DevelopmentTimings::default(),
        };
        let op_id = req.operation_id;
        let pin = self.pin_snapshot(snapshots::Pin::Create(req.snapshot_id.clone())).await;
        let snapshot_meta = {
            let snaps = self.call_runtime(|rt| rt.list_snapshots()).await?;
            snaps
                .into_iter()
                .find(|s| s.snapshot_id == req.snapshot_id)
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::NotFound,
                        format!("snapshot '{}' was not found", req.snapshot_id),
                    )
                    .with_operation_id(op_id.clone())
                })?
        };

        let (env_id, storage_ownership) = {
            let mut core = self.core.lock().await;
            if core.persisted.environments.len() as u32 >= max_envs {
                return Err(ApiError::new(
                    ErrorCode::ResourceLimitExceeded,
                    format!("maximum environment limit ({max_envs}) reached"),
                )
                .with_operation_id(op_id));
            }
            let env_id = core.next_env_id();
            let storage_ownership = StorageOwnership {
                instance_id: core.persisted.instance_id.clone(),
                env_id: env_id.clone(),
                storage_token: StorageToken::generate(),
                owner_uid: current_euid(),
            };
            let rec = PersistedEnvRecord {
                env_id: env_id.clone(),
                name: req.name.clone(),
                profile: req.profile,
                snapshot_id: snapshot_meta.snapshot_id.clone(),
                snapshot_digest: snapshot_meta.digest.clone(),
                state: EnvironmentState::Creating,
                run_generation: RunGeneration::NEVER_STARTED,
                resources: req.resources.clone(),
                declared_services: req.declared_services.clone(),
                rust_config: req.rust.clone(),
                rust_status: None,
                development: Some(report.clone()),
                storage_ownership: storage_ownership.clone(),
                active_run: None,
                pending_run: None,
                pending_operation: Some(PendingOperation {
                    operation_id: op_id.clone(),
                    fingerprint: fingerprint.clone(),
                    kind: PendingOpKind::Create,
                    target_generation: Some(RunGeneration::NEVER_STARTED),
                }),
                capacity_reserved: false,
                uncertain_kind: None,
            };
            if let Some(project) = report.project_id.as_ref().or_else(|| req.rust.as_ref().map(|r| &r.project_id)) {
                core.persisted.snapshot_projects.entry(rec.snapshot_digest.clone()).or_default().insert(project.clone());
            }
            core.persisted.environments.insert(env_id.clone(), rec);
            if let Err(e) = core.save() {
                core.persisted.environments.remove(&env_id);
                return Err(e.with_operation_id(op_id));
            }
            (env_id, storage_ownership)
        };

        drop(pin); // The durable Creating record now protects the snapshot.
        let rt_req = RuntimeCreateEnv {
            snapshot_id: req.snapshot_id,
            name: req.name,
            resources: req.resources,
            declared_services: req.declared_services,
            profile: req.profile,
            rust: req.rust,
        };
        let own_for_rt = storage_ownership.clone();
        let provision_res = self
            .call_runtime(move |rt| {
                let storage = rt.provision_profiled_storage(&own_for_rt, &rt_req, Some(&mut report))?;
                report.timings.create_us = Some(started.elapsed().as_micros() as u64);
                Ok((storage, report))
            })
            .await;

        match provision_res {
            Ok((provisioned, report)) => {
                let mut core = self.core.lock().await;
                let rec = core
                    .persisted
                    .environments
                    .get_mut(&env_id)
                    .expect("creating record exists");
                rec.state = EnvironmentState::Stopped;
                rec.pending_operation = None;
                rec.rust_status = provisioned.rust_status;
                rec.development = Some(report);
                let detail = rec.to_detail();
                let resp = Response::CreateEnvironment(CreateEnvironmentResponse {
                    environment: detail,
                    replayed: false,
                });
                core.record_and_save(op_id.clone(), fingerprint, resp.clone())
                    .map_err(|e| e.with_operation_id(op_id))?;
                Ok(resp)
            }
            Err(err) => {
                let eid = env_id.clone();
                let _ = self
                    .call_runtime(move |rt| rt.cleanup_staging_storage(&eid))
                    .await;
                let mut core = self.core.lock().await;
                core.persisted.environments.remove(&env_id);
                let _ = core.save();
                Err(err.with_operation_id(op_id))
            }
        }
    }

    pub async fn list_environments(&self) -> Result<Vec<EnvironmentSummary>, ApiError> {
        let rt_info = self.runtime.info();
        if !rt_info.capabilities.supports(Capability::LifecycleV1) {
            let reason = rt_info
                .capabilities
                .unsupported_reason(Capability::LifecycleV1)
                .unwrap_or("lifecycle not supported");
            return Err(ApiError::unsupported_capability(Capability::LifecycleV1, reason));
        }
        let core = self.core.lock().await;
        Ok(core
            .persisted
            .environments
            .values()
            .map(PersistedEnvRecord::to_summary)
            .collect())
    }

    pub async fn inspect_environment(
        &self,
        env_id: &EnvironmentId,
    ) -> Result<EnvironmentDetail, ApiError> {
        let rt_info = self.runtime.info();
        if !rt_info.capabilities.supports(Capability::LifecycleV1) {
            let reason = rt_info
                .capabilities
                .unsupported_reason(Capability::LifecycleV1)
                .unwrap_or("lifecycle not supported");
            return Err(ApiError::unsupported_capability(Capability::LifecycleV1, reason));
        }
        let core = self.core.lock().await;
        let mut detail = core
            .persisted
            .environments
            .get(env_id)
            .map(PersistedEnvRecord::to_detail)
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    format!("environment '{env_id}' was not found"),
                )
            })?;
        detail.active_service_streams = self.service_streams.active_count_for_env(env_id);
        detail.active_shells = self.shells.active_shell_count(env_id);
        if let Some(ref mut rust) = detail.rust {
            if let Some(live_report) = self.runtime.rust_compiler_cache_report(env_id) {
                rust.compiler_cache = live_report;
            }
        }
        Ok(detail)
    }

    pub async fn record_first_shell(&self, env_id: &EnvironmentId, generation: RunGeneration, us: u64) {
        let mut core = self.core.lock().await;
        let Some(report) = core.persisted.environments.get_mut(env_id)
            .filter(|rec| rec.run_generation == generation && rec.state == EnvironmentState::Running)
            .and_then(|rec| rec.development.as_mut()) else { return };
        if report.timings.first_shell_us.is_none() {
            report.timings.first_shell_us = Some(us);
            if core.save().is_err() {
                core.warnings.push(format!("could not persist first shell timing for {env_id}"));
            }
        }
    }

    pub async fn start_environment(
        &self,
        op_id: OperationId,
        env_id: EnvironmentId,
        fingerprint: String,
    ) -> Result<Response, ApiError> {
        let rt_info = self.runtime.info();
        if !rt_info.capabilities.supports(Capability::LifecycleV1) {
            let reason = rt_info
                .capabilities
                .unsupported_reason(Capability::LifecycleV1)
                .unwrap_or("lifecycle not supported");
            return Err(ApiError::unsupported_capability(Capability::LifecycleV1, reason)
                .with_operation_id(op_id));
        }

        let ticket = match self.begin_operation(&op_id, &fingerprint).await? {
            BeginOp::Completed(r) => return Ok(r),
            BeginOp::AwaitInFlight(rx) => return Self::await_in_flight(rx).await,
            BeginOp::Proceed(t) => t,
        };

        let res = self.start_environment_inner(op_id, env_id, fingerprint).await;
        ticket.finish(&self.core, &res).await;
        res
    }

    async fn start_environment_inner(
        &self,
        op_id: OperationId,
        env_id: EnvironmentId,
        fingerprint: String,
    ) -> Result<Response, ApiError> {
        let started = Instant::now();
        let (ownership, resources, rust, mut development) = {
            let mut core = self.core.lock().await;
            let instance_id = core.persisted.instance_id.clone();
            let rec = core
                .persisted
                .environments
                .get(&env_id)
                .cloned()
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::NotFound,
                        format!("environment '{env_id}' was not found"),
                    )
                    .with_operation_id(op_id.clone())
                })?;

            match &rec.state {
                EnvironmentState::Stopped => {}
                EnvironmentState::Uncertain { reason } => {
                    let recovery = rec
                        .uncertain_kind
                        .as_ref()
                        .map(UncertainKind::recovery_hint)
                        .unwrap_or("resolve uncertain state and restart mitiboxd");
                    return Err(ApiError::new(
                        ErrorCode::Conflict,
                        format!("environment '{env_id}' cannot be started from uncertain state: {reason}"),
                    )
                    .with_operation_id(op_id)
                    .with_detail("env_state", "uncertain")
                    .with_detail("ownership_status", "ambiguous")
                    .with_detail("recovery", recovery));
                }
                other => {
                    return Err(ApiError::new(
                        ErrorCode::InvalidStateTransition,
                        format!("environment '{env_id}' cannot be started from {other:?}"),
                    )
                    .with_operation_id(op_id));
                }
            }

            let target_gen = rec
                .run_generation
                .next()
                .map_err(|e| ApiError::from(e).with_operation_id(op_id.clone()))?;
            core.capacity
                .try_reserve(&env_id, &rec.resources)
                .map_err(|e| e.with_operation_id(op_id.clone()))?;

            let ownership =
                RunOwnership::new(instance_id, env_id.clone(), target_gen, current_euid());
            let prev_snapshot = rec.clone();
            let mut starting = rec;
            if let Some(report) = &mut starting.development {
                report.enforcement = None;
                report.timings = DevelopmentTimings {
                    create_us: report.timings.create_us,
                    snapshot_validation_us: report.timings.snapshot_validation_us,
                    snapshot_index_reused: report.timings.snapshot_index_reused,
                    ..Default::default()
                };
                if report.requested == DevelopmentMode::Trusted {
                    let allowed = report.project_id.as_ref().is_some_and(|project| {
                        self.runtime.trusted_development_allowed(project)
                            && starting.rust_config.as_ref().map_or(true, |cfg| cfg.project_id == *project)
                    });
                    report.effective = if allowed { DevelopmentMode::Trusted } else { DevelopmentMode::Standard };
                    report.fallback_reason = (!allowed).then(|| "project_not_authorized".to_string());
                }
            }
            starting.state = EnvironmentState::Starting;
            starting.pending_run = Some(ownership.clone());
            starting.pending_operation = Some(PendingOperation {
                operation_id: op_id.clone(),
                fingerprint: fingerprint.clone(),
                kind: PendingOpKind::Start,
                target_generation: Some(target_gen),
            });
            starting.capacity_reserved = true;
            core.persisted
                .environments
                .insert(env_id.clone(), starting.clone());
            if let Err(e) = core.save() {
                core.capacity.release(&env_id);
                core.persisted.environments.insert(env_id, prev_snapshot);
                return Err(e.with_operation_id(op_id));
            }
            (ownership, starting.resources, starting.rust_config, starting.development)
        };

        let own_for_rt = ownership.clone();
        let start_res = self
            .call_runtime_raw(move |rt| {
                let cid = rt.start_profiled_container(
                    &own_for_rt, &resources, rust.as_ref(), development.as_mut(),
                )?;
                if let Some(report) = &mut development {
                    report.timings.start_us = Some(started.elapsed().as_micros() as u64);
                }
                Ok((cid, development))
            })
            .await?;

        match start_res {
            Ok((cid, development)) => {
                let mut finalized = ownership;
                finalized.container_id = Some(cid);
                let mut core = self.core.lock().await;
                let rec = core
                    .persisted
                    .environments
                    .get_mut(&env_id)
                    .expect("starting record exists");
                rec.development = development;
                rec.run_generation = finalized.generation;
                rec.state = EnvironmentState::Running;
                rec.active_run = Some(finalized);
                rec.pending_run = None;
                rec.pending_operation = None;
                rec.capacity_reserved = true;
                rec.uncertain_kind = None;
                let detail = rec.to_detail();
                self.access.activate(&env_id, rec.run_generation);
                let resp = Response::StartEnvironment(LifecycleMutationResponse {
                    environment: detail,
                    replayed: false,
                });
                core.record_and_save(op_id.clone(), fingerprint, resp.clone())
                    .map_err(|e| e.with_operation_id(op_id))?;
                Ok(resp)
            }
            Err(StartContainerError::FailedCleanedUp(err)) => {
                let mut core = self.core.lock().await;
                core.capacity.release(&env_id);
                if let Some(rec) = core.persisted.environments.get_mut(&env_id) {
                    rec.state = EnvironmentState::Stopped;
                    rec.pending_run = None;
                    rec.pending_operation = None;
                    rec.capacity_reserved = false;
                    rec.uncertain_kind = None;
                }
                let _ = core.save();
                Err(err.with_operation_id(op_id))
            }
            Err(StartContainerError::Uncertain { reason, error }) => {
                let recovery = UncertainKind::RuntimeStartUnverified.recovery_hint();
                let mut core = self.core.lock().await;
                if let Some(rec) = core.persisted.environments.get_mut(&env_id) {
                    rec.state = EnvironmentState::Uncertain {
                        reason: format!("{reason}; recovery: {recovery}"),
                    };
                    rec.pending_operation = None;
                    rec.capacity_reserved = true;
                    rec.uncertain_kind = Some(UncertainKind::RuntimeStartUnverified);
                }
                let _ = core.save();
                Err(error
                    .with_operation_id(op_id)
                    .with_detail("env_state", "uncertain")
                    .with_detail("recovery", recovery))
            }
        }
    }

    pub async fn stop_environment(
        &self,
        op_id: OperationId,
        env_id: EnvironmentId,
        expected_generation: Option<RunGeneration>,
        fingerprint: String,
    ) -> Result<Response, ApiError> {
        let rt_info = self.runtime.info();
        if !rt_info.capabilities.supports(Capability::LifecycleV1) {
            let reason = rt_info
                .capabilities
                .unsupported_reason(Capability::LifecycleV1)
                .unwrap_or("lifecycle not supported");
            return Err(ApiError::unsupported_capability(Capability::LifecycleV1, reason)
                .with_operation_id(op_id));
        }

        let ticket = match self.begin_operation(&op_id, &fingerprint).await? {
            BeginOp::Completed(r) => return Ok(r),
            BeginOp::AwaitInFlight(rx) => return Self::await_in_flight(rx).await,
            BeginOp::Proceed(t) => t,
        };

        let res = self
            .stop_environment_inner(op_id, env_id, expected_generation, fingerprint)
            .await;
        ticket.finish(&self.core, &res).await;
        res
    }

    async fn stop_environment_inner(
        &self,
        op_id: OperationId,
        env_id: EnvironmentId,
        expected_generation: Option<RunGeneration>,
        fingerprint: String,
    ) -> Result<Response, ApiError> {
        enum StopAction {
            StopOwned(RunOwnership),
            ConfirmMissingContainer,
        }

        let (action, current_gen) = {
            let mut core = self.core.lock().await;
            let rec = core
                .persisted
                .environments
                .get(&env_id)
                .cloned()
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::NotFound,
                        format!("environment '{env_id}' was not found"),
                    )
                    .with_operation_id(op_id.clone())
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
                    .with_operation_id(op_id)
                    .with_detail("expected_generation", expected.to_string())
                    .with_detail("current_generation", rec.run_generation.to_string()));
                }
            }

            let action = match &rec.state {
                EnvironmentState::Running => {
                    let Some(run) = rec.active_run.clone() else {
                        return Err(ApiError::new(
                            ErrorCode::Conflict,
                            "running environment is missing active ownership metadata",
                        )
                        .with_operation_id(op_id)
                        .with_detail("ownership_status", "ambiguous")
                        .with_detail("recovery", UncertainKind::AmbiguousOwnership.recovery_hint()));
                    };
                    StopAction::StopOwned(run)
                }
                EnvironmentState::Uncertain { reason } => match rec.uncertain_kind.as_ref() {
                    Some(UncertainKind::RuntimeStopFailed | UncertainKind::EnforcementUnverified
                        | UncertainKind::ForgeTrustRevoked) => {
                        if let Some(run) = rec.active_run.clone() {
                            StopAction::StopOwned(run)
                        } else {
                            return Err(ApiError::new(
                                ErrorCode::Conflict,
                                format!("cannot stop uncertain environment without ownership metadata: {reason}"),
                            )
                            .with_operation_id(op_id)
                            .with_detail("ownership_status", "ambiguous")
                            .with_detail("recovery", UncertainKind::AmbiguousOwnership.recovery_hint()));
                        }
                    }
                    Some(UncertainKind::MissingRunningContainer) => StopAction::ConfirmMissingContainer,
                    _ => {
                        let recovery = rec
                            .uncertain_kind
                            .as_ref()
                            .map(UncertainKind::recovery_hint)
                            .unwrap_or(UncertainKind::AmbiguousOwnership.recovery_hint());
                        return Err(ApiError::new(
                            ErrorCode::Conflict,
                            format!("refusing destructive stop on uncertain environment: {reason}"),
                        )
                        .with_operation_id(op_id)
                        .with_detail("env_state", "uncertain")
                        .with_detail("ownership_status", "ambiguous")
                        .with_detail("recovery", recovery));
                    }
                },
                EnvironmentState::Stopped => {
                    return Err(ApiError::new(
                        ErrorCode::InvalidStateTransition,
                        format!("environment '{env_id}' is already stopped"),
                    )
                    .with_operation_id(op_id));
                }
                other => {
                    return Err(ApiError::new(
                        ErrorCode::InvalidStateTransition,
                        format!("environment '{env_id}' cannot be stopped from {other:?}"),
                    )
                    .with_operation_id(op_id));
                }
            };

            let prev_snapshot = rec.clone();
            let current_gen = rec.run_generation;
            let mut stopping = rec;
            stopping.state = EnvironmentState::Stopping;
            stopping.pending_operation = Some(PendingOperation {
                operation_id: op_id.clone(),
                fingerprint: fingerprint.clone(),
                kind: PendingOpKind::Stop,
                target_generation: Some(current_gen),
            });
            core.persisted.environments.insert(env_id.clone(), stopping);
            if let Err(e) = core.save() {
                core.persisted.environments.insert(env_id, prev_snapshot);
                return Err(e.with_operation_id(op_id));
            }
            (action, current_gen)
        };

        // Invalidate active access and interactive shells immediately BEFORE terminating the
        // container process tree.
        self.access
            .invalidate(&env_id, current_gen, InvalidationReason::EnvironmentStopped);
        let removed_ptys = self.shells.invalidate_env_generation(
            &env_id,
            current_gen,
            ShellCloseReason::EnvironmentStopped,
        );

        let stop_res = match action {
            StopAction::StopOwned(run) => {
                self.call_runtime(move |rt| rt.stop_and_verify_owned_container(&run))
                    .await
            }
            StopAction::ConfirmMissingContainer => {
                let eid = env_id.clone();
                let all = self.call_runtime(|rt| rt.observe_containers()).await?;
                let related: Vec<ObservedContainer> = all
                    .into_iter()
                    .filter(|c| container_relates_to_env(&eid, None, c))
                    .collect();
                if !related.is_empty() {
                    Self::close_ptys_blocking(removed_ptys).await;
                    let recovery = UncertainKind::AmbiguousOwnership.recovery_hint();
                    let mut core = self.core.lock().await;
                    if let Some(rec) = core.persisted.environments.get_mut(&env_id) {
                        rec.state = EnvironmentState::Uncertain {
                            reason: format!(
                                "unexpected container appeared while confirming missing container; recovery: {recovery}"
                            ),
                        };
                        rec.pending_operation = None;
                        rec.capacity_reserved = true;
                        rec.uncertain_kind = Some(UncertainKind::AmbiguousOwnership);
                    }
                    let _ = core.save();
                    return Err(ApiError::new(
                        ErrorCode::Conflict,
                        "unexpected container claims this environment; ownership is ambiguous",
                    )
                    .with_operation_id(op_id)
                    .with_detail("ownership_status", "ambiguous")
                    .with_detail("recovery", recovery));
                }
                self.call_runtime(move |rt| rt.cleanup_environment_mount(&eid))
                    .await
            }
        };

        Self::close_ptys_blocking(removed_ptys).await;

        match stop_res {
            Ok(()) => {
                let mut core = self.core.lock().await;
                core.capacity.release(&env_id);
                let rec = core
                    .persisted
                    .environments
                    .get_mut(&env_id)
                    .expect("stopping record exists");
                rec.state = EnvironmentState::Stopped;
                rec.active_run = None;
                rec.pending_run = None;
                rec.pending_operation = None;
                rec.capacity_reserved = false;
                rec.uncertain_kind = None;
                if let Some(ref mut rust) = rec.rust_status {
                    if let Some(final_report) = self.runtime.rust_compiler_cache_report(&env_id) {
                        rust.compiler_cache = final_report;
                    }
                }
                let detail = rec.to_detail();
                let resp = Response::StopEnvironment(LifecycleMutationResponse {
                    environment: detail,
                    replayed: false,
                });
                core.record_and_save(op_id.clone(), fingerprint, resp.clone())
                    .map_err(|e| e.with_operation_id(op_id))?;
                Ok(resp)
            }
            Err(err) => {
                let is_ambiguous = err
                    .details
                    .get("ownership_status")
                    .is_some_and(|v| v == "ambiguous");
                let kind = if is_ambiguous {
                    UncertainKind::AmbiguousOwnership
                } else {
                    UncertainKind::RuntimeStopFailed
                };
                let recovery = kind.recovery_hint();
                let mut core = self.core.lock().await;
                if let Some(rec) = core.persisted.environments.get_mut(&env_id) {
                    rec.state = EnvironmentState::Uncertain {
                        reason: format!(
                            "stop could not verify exit; capacity remains reserved; recovery: {recovery}"
                        ),
                    };
                    rec.pending_operation = None;
                    rec.capacity_reserved = true;
                    rec.uncertain_kind = Some(kind);
                }
                let _ = core.save();
                Err(err
                    .with_operation_id(op_id)
                    .with_detail("env_state", "uncertain")
                    .with_detail("recovery", recovery))
            }
        }
    }

    pub async fn delete_environment(
        &self,
        op_id: OperationId,
        env_id: EnvironmentId,
        confirm_env_id: EnvironmentId,
        expected_generation: Option<RunGeneration>,
        fingerprint: String,
    ) -> Result<Response, ApiError> {
        let rt_info = self.runtime.info();
        if !rt_info.capabilities.supports(Capability::LifecycleV1) {
            let reason = rt_info
                .capabilities
                .unsupported_reason(Capability::LifecycleV1)
                .unwrap_or("lifecycle not supported");
            return Err(ApiError::unsupported_capability(Capability::LifecycleV1, reason)
                .with_operation_id(op_id));
        }

        let ticket = match self.begin_operation(&op_id, &fingerprint).await? {
            BeginOp::Completed(r) => return Ok(r),
            BeginOp::AwaitInFlight(rx) => return Self::await_in_flight(rx).await,
            BeginOp::Proceed(t) => t,
        };

        let res = self
            .delete_environment_inner(op_id, env_id, confirm_env_id, expected_generation, fingerprint)
            .await;
        ticket.finish(&self.core, &res).await;
        res
    }

    async fn delete_environment_inner(
        &self,
        op_id: OperationId,
        env_id: EnvironmentId,
        confirm_env_id: EnvironmentId,
        expected_generation: Option<RunGeneration>,
        fingerprint: String,
    ) -> Result<Response, ApiError> {
        if env_id != confirm_env_id {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "confirm_env_id must match env_id for deletion",
            )
            .with_operation_id(op_id));
        }

        let (storage_ownership, expected_cid) = {
            let core = self.core.lock().await;
            let rec = core
                .persisted
                .environments
                .get(&env_id)
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::NotFound,
                        format!("environment '{env_id}' was not found"),
                    )
                    .with_operation_id(op_id.clone())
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
                    .with_operation_id(op_id)
                    .with_detail("expected_generation", expected.to_string())
                    .with_detail("current_generation", rec.run_generation.to_string()));
                }
            }

            match &rec.state {
                EnvironmentState::Stopped => {}
                EnvironmentState::Uncertain { reason } => {
                    let recovery = rec
                        .uncertain_kind
                        .as_ref()
                        .map(UncertainKind::recovery_hint)
                        .unwrap_or(UncertainKind::AmbiguousOwnership.recovery_hint());
                    return Err(ApiError::new(
                        ErrorCode::Conflict,
                        format!("refusing to delete environment in uncertain state: {reason}"),
                    )
                    .with_operation_id(op_id)
                    .with_detail("env_state", "uncertain")
                    .with_detail("ownership_status", "ambiguous")
                    .with_detail("recovery", recovery));
                }
                other => {
                    return Err(ApiError::new(
                        ErrorCode::Conflict,
                        format!(
                            "environment '{env_id}' must be stopped before deletion (current state: {other:?})"
                        ),
                    )
                    .with_operation_id(op_id));
                }
            }

            let cid = rec.active_run.as_ref().and_then(|r| r.container_id.clone());
            (rec.storage_ownership.clone(), cid)
        };

        // Live pre-delete verification: confirm zero related containers and exact owned storage.
        let observed = self.call_runtime(|rt| rt.observe_containers()).await?;
        let has_related = observed
            .iter()
            .any(|c| container_relates_to_env(&env_id, expected_cid.as_deref(), c));
        if has_related {
            let recovery = UncertainKind::AmbiguousOwnership.recovery_hint();
            let mut core = self.core.lock().await;
            if let Some(rec) = core.persisted.environments.get_mut(&env_id) {
                let resources = rec.resources.clone();
                rec.state = EnvironmentState::Uncertain {
                    reason: format!(
                        "unexpected container claims this environment during deletion check; recovery: {recovery}"
                    ),
                };
                rec.capacity_reserved = true;
                rec.uncertain_kind = Some(UncertainKind::AmbiguousOwnership);
                core.capacity.force_reserve(&env_id, &resources);
            }
            let _ = core.save();
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "refusing to delete environment because a container still claims it",
            )
            .with_operation_id(op_id)
            .with_detail("ownership_status", "ambiguous")
            .with_detail("recovery", recovery));
        }

        let own_for_inspect = storage_ownership.clone();
        let storage_state = self
            .call_runtime(move |rt| rt.inspect_environment_storage(&own_for_inspect))
            .await?;
        if !matches!(storage_state, StorageInspection::VerifiedOwned) {
            let recovery = UncertainKind::AmbiguousStorage.recovery_hint();
            let reason = storage_reason(&storage_state);
            let mut core = self.core.lock().await;
            if let Some(rec) = core.persisted.environments.get_mut(&env_id) {
                rec.state = EnvironmentState::Uncertain {
                    reason: format!("{reason}; recovery: {recovery}"),
                };
                rec.uncertain_kind = Some(UncertainKind::AmbiguousStorage);
            }
            let _ = core.save();
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("refusing to delete environment: {reason}"),
            )
            .with_operation_id(op_id)
            .with_detail("ownership_status", "ambiguous")
            .with_detail("recovery", recovery));
        }

        // Persist Deleting intent before removing owned storage.
        {
            let mut core = self.core.lock().await;
            let rec = core
                .persisted
                .environments
                .get(&env_id)
                .cloned()
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::NotFound,
                        format!("environment '{env_id}' was not found"),
                    )
                    .with_operation_id(op_id.clone())
                })?;
            if rec.state != EnvironmentState::Stopped {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    format!("environment '{env_id}' state changed before deletion could begin"),
                )
                .with_operation_id(op_id));
            }
            let prev = rec.clone();
            let mut deleting = rec;
            deleting.state = EnvironmentState::Deleting;
            deleting.pending_operation = Some(PendingOperation {
                operation_id: op_id.clone(),
                fingerprint: fingerprint.clone(),
                kind: PendingOpKind::Delete,
                target_generation: Some(deleting.run_generation),
            });
            core.persisted.environments.insert(env_id.clone(), deleting);
            if let Err(e) = core.save() {
                core.persisted.environments.insert(env_id, prev);
                return Err(e.with_operation_id(op_id));
            }
        }

        let own_for_rm = storage_ownership;
        match self
            .call_runtime(move |rt| rt.remove_environment_storage(&own_for_rm))
            .await
        {
            Ok(()) => {
                self.access
                    .invalidate_all_for_env(&env_id, InvalidationReason::EnvironmentDeleted);
                let removed_ptys = self
                    .shells
                    .invalidate_all_for_env(&env_id, ShellCloseReason::EnvironmentStopped);
                Self::close_ptys_blocking(removed_ptys).await;
                let mut core = self.core.lock().await;
                core.capacity.release(&env_id);
                core.persisted.environments.remove(&env_id);
                let resp = Response::DeleteEnvironment(DeleteEnvironmentResponse {
                    env_id,
                    deleted: true,
                    replayed: false,
                });
                core.record_and_save(op_id.clone(), fingerprint, resp.clone())
                    .map_err(|e| e.with_operation_id(op_id))?;
                Ok(resp)
            }
            Err(err) => {
                let recovery = UncertainKind::AmbiguousStorage.recovery_hint();
                let mut core = self.core.lock().await;
                if let Some(rec) = core.persisted.environments.get_mut(&env_id) {
                    rec.state = EnvironmentState::Uncertain {
                        reason: format!(
                            "storage removal failed without completion; recovery: {recovery}"
                        ),
                    };
                    rec.pending_operation = None;
                    rec.uncertain_kind = Some(UncertainKind::AmbiguousStorage);
                }
                let _ = core.save();
                Err(err
                    .with_operation_id(op_id)
                    .with_detail("env_state", "uncertain")
                    .with_detail("ownership_status", "ambiguous")
                    .with_detail("recovery", recovery))
            }
        }
    }

    pub async fn list_services(
        &self,
        env_id: &EnvironmentId,
        expected_generation: RunGeneration,
    ) -> Result<Vec<ServiceInfo>, ApiError> {
        let (is_running, declared) = {
            let core = self.core.lock().await;
            let rec = core
                .persisted
                .environments
                .get(env_id)
                .ok_or_else(|| {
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
                )
                .with_detail("expected_generation", expected_generation.to_string())
                .with_detail("current_generation", rec.run_generation.to_string()));
            }
            (
                rec.state == EnvironmentState::Running,
                rec.declared_services.clone(),
            )
        };

        if !is_running {
            return Ok(declared
                .into_iter()
                .map(|svc| ServiceInfo {
                    name: svc.name,
                    internal_port: svc.internal_port,
                    status: ServiceStatus::Unavailable,
                })
                .collect());
        }

        let rt_info = self.runtime.info();
        if !rt_info.capabilities.supports(Capability::ServiceStreamV1) || declared.is_empty() {
            return Ok(declared
                .into_iter()
                .map(|svc| ServiceInfo {
                    name: svc.name,
                    internal_port: svc.internal_port,
                    status: ServiceStatus::Declared,
                })
                .collect());
        }

        let eid = env_id.clone();
        let ports: Vec<u16> = declared.iter().map(|s| s.internal_port).collect();
        let probe_res = self
            .call_runtime(move |rt| rt.probe_service_ports(&eid, expected_generation, &ports))
            .await;

        let probed = match probe_res {
            Ok(map) => map,
            Err(err) if err.code == ErrorCode::StaleGeneration => return Err(err),
            Err(_) => {
                return Ok(declared
                    .into_iter()
                    .map(|svc| ServiceInfo {
                        name: svc.name,
                        internal_port: svc.internal_port,
                        status: ServiceStatus::Unavailable,
                    })
                    .collect());
            }
        };

        Ok(declared
            .into_iter()
            .map(|svc| {
                let status = probed
                    .get(&svc.internal_port)
                    .copied()
                    .unwrap_or(ServiceStatus::Unavailable);
                ServiceInfo {
                    name: svc.name,
                    internal_port: svc.internal_port,
                    status,
                }
            })
            .collect())
    }

    pub async fn authorize_shell_target(
        &self,
        env_id: &EnvironmentId,
        expected_generation: RunGeneration,
    ) -> Result<AuthorizedShellTarget, ApiError> {
        let rt_info = self.runtime.info();
        if !rt_info.capabilities.supports(Capability::ShellAttachV1) {
            let reason = rt_info
                .capabilities
                .unsupported_reason(Capability::ShellAttachV1)
                .unwrap_or("shell attach not supported");
            return Err(ApiError::unsupported_capability(
                Capability::ShellAttachV1,
                reason,
            ));
        }

        let core = self.core.lock().await;
        let rec = core.persisted.environments.get(env_id).ok_or_else(|| {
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
            )
            .with_detail("expected_generation", expected_generation.to_string())
            .with_detail("current_generation", rec.run_generation.to_string()));
        }
        if rec.state != EnvironmentState::Running {
            return Err(ApiError::new(
                ErrorCode::ShellUnavailable,
                format!("environment '{env_id}' is not running"),
            ));
        }
        let ownership = rec.active_run.clone().ok_or_else(|| {
            ApiError::new(
                ErrorCode::ShellUnavailable,
                format!("environment '{env_id}' is missing active run ownership"),
            )
        })?;
        let lease = self
            .access
            .subscribe(env_id, expected_generation)
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::ShellUnavailable,
                    format!("environment '{env_id}' generation {expected_generation} is not active"),
                )
            })?;
        Ok(AuthorizedShellTarget {
            ownership,
            max_shells: rec.resources.max_shells,
            lease,
        })
    }

    pub async fn open_shell(&self, req: RuntimeOpenShell) -> Result<RuntimeShellHandle, ApiError> {
        let rt_info = self.runtime.info();
        if !rt_info.capabilities.supports(Capability::ShellAttachV1) {
            let reason = rt_info
                .capabilities
                .unsupported_reason(Capability::ShellAttachV1)
                .unwrap_or("shell attach not supported");
            return Err(ApiError::unsupported_capability(Capability::ShellAttachV1, reason));
        }
        self.verify_running_generation(&req.env_id, req.expected_generation)
            .await?;
        self.call_runtime(move |rt| rt.open_shell(req)).await
    }

    pub async fn open_service_stream(
        &self,
        req: RuntimeOpenServiceStream,
    ) -> Result<OpenedServiceStream, ApiError> {
        let rt_info = self.runtime.info();
        if !rt_info.capabilities.supports(Capability::ServiceStreamV1) {
            let reason = rt_info
                .capabilities
                .unsupported_reason(Capability::ServiceStreamV1)
                .unwrap_or("service streams not supported");
            return Err(ApiError::unsupported_capability(
                Capability::ServiceStreamV1,
                reason,
            ));
        }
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

        let env_max_streams = {
            let core = self.core.lock().await;
            let rec = core
                .persisted
                .environments
                .get(&req.env_id)
                .ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::NotFound,
                        format!("environment '{}' was not found", req.env_id),
                    )
                })?;
            if req.expected_generation != rec.run_generation {
                return Err(ApiError::new(
                    ErrorCode::StaleGeneration,
                    format!(
                        "stale run generation for '{}': expected {}, current {}",
                        req.env_id, req.expected_generation, rec.run_generation
                    ),
                )
                .with_detail("expected_generation", req.expected_generation.to_string())
                .with_detail("current_generation", rec.run_generation.to_string()));
            }
            if rec.state != EnvironmentState::Running {
                return Err(ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    format!(
                        "environment '{}' is not running (state: {:?})",
                        req.env_id, rec.state
                    ),
                ));
            }
            rec.resources.max_service_streams
        };

        let lease = self
            .access
            .subscribe(&req.env_id, req.expected_generation)
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    format!(
                        "environment '{}' generation {} is no longer accepting service streams",
                        req.env_id, req.expected_generation
                    ),
                )
            })?;

        let permit = self
            .service_streams
            .try_acquire(req.env_id.clone(), env_max_streams)?;

        if let Some(reason) = lease.invalidation_reason() {
            return Err(match reason {
                InvalidationReason::GenerationChanged => ApiError::new(
                    ErrorCode::StaleGeneration,
                    "environment generation changed before service stream opened",
                ),
                InvalidationReason::EnvironmentStopped => ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "environment stopped before service stream opened",
                ),
                InvalidationReason::EnvironmentDeleted => ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "environment deleted before service stream opened",
                ),
            });
        }

        let handle = self.call_runtime(move |rt| rt.open_service_stream(req)).await?;

        // Re-check lease after dial so stop/delete/generation-change racing with connect
        // immediately drops the newly dialed handle and permit instead of exposing it.
        if let Some(reason) = lease.invalidation_reason() {
            drop(handle);
            drop(permit);
            return Err(match reason {
                InvalidationReason::GenerationChanged => ApiError::new(
                    ErrorCode::StaleGeneration,
                    "environment generation changed while opening service stream",
                ),
                InvalidationReason::EnvironmentStopped => ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "environment stopped while opening service stream",
                ),
                InvalidationReason::EnvironmentDeleted => ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "environment deleted while opening service stream",
                ),
            });
        }

        Ok(OpenedServiceStream {
            handle,
            lease,
            permit,
            initial_window_bytes: rt_info.limits.default_stream_window_bytes,
        })
    }

    async fn verify_running_generation(
        &self,
        env_id: &EnvironmentId,
        expected_generation: RunGeneration,
    ) -> Result<(), ApiError> {
        let core = self.core.lock().await;
        let rec = core
            .persisted
            .environments
            .get(env_id)
            .ok_or_else(|| {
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
        if rec.state != EnvironmentState::Running {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("environment '{env_id}' is not running"),
            ));
        }
        Ok(())
    }
}

fn storage_reason(storage: &StorageInspection) -> String {
    match storage {
        StorageInspection::Absent => "environment private storage is missing".to_string(),
        StorageInspection::StagingOnly => {
            "environment storage is incomplete (staging only)".to_string()
        }
        StorageInspection::VerifiedOwned => "verified owned".to_string(),
        StorageInspection::Ambiguous { reason } => reason.clone(),
    }
}
