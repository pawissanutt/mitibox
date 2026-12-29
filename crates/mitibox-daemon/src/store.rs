//! Crash-safe atomic durable state persistence for `mitiboxd`.
//!
//! Stores daemon ownership records, durable environment lifecycle transitions, pending intent
//! markers, and completed operation journal entries in `<state_dir>/daemon/state.json` (`0600`)
//! inside a `0700` directory guarded by an exclusive `flock` (`daemon.lock`).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

use mitibox_protocol::{
    DeclaredService, EnvironmentDetail, EnvironmentId, EnvironmentProfile, EnvironmentState,
    EnvironmentSummary, ResourceProfile, RunGeneration, RustEnvironmentConfig,
    RustEnvironmentStatus, SnapshotDigest, SnapshotId,
};
use mitibox_runtime::{RunOwnership, RuntimeInstanceId, StorageOwnership};
use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::operations::PersistedOperationRecord;
use crate::socket::current_euid;

pub const STATE_SCHEMA_VERSION: u32 = 1;

/// Errors raised while opening, locking, loading, or persisting daemon state.
#[derive(Debug, Error)]
pub enum StoreError {
    #[error("daemon state directory '{path}' is not owned by current user (owner uid={owner_uid}, expected uid={expected_uid})")]
    WrongOwner {
        path: PathBuf,
        owner_uid: u32,
        expected_uid: u32,
    },

    #[error("daemon state directory '{path}' has insecure permissions 0o{mode:04o} (must be 0700)")]
    InsecurePermissions { path: PathBuf, mode: u32 },

    #[error("refusing to use symlink or non-directory/file path '{0}'")]
    InvalidPathType(PathBuf),

    #[error("daemon state directory '{0}' is already locked by another mitiboxd instance")]
    StateDirInUse(PathBuf),

    #[error("unsupported daemon state schema version {found} (expected {expected})")]
    UnsupportedSchemaVersion { found: u32, expected: u32 },

    #[error("failed to parse daemon state JSON at '{path}': {source}")]
    CorruptState {
        path: PathBuf,
        #[source]
        source: serde_json::Error,
    },

    #[error("daemon state I/O error on '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Classification of why an environment is in `EnvironmentState::Uncertain`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UncertainKind {
    AmbiguousOwnership,
    AmbiguousStorage,
    MissingRunningContainer,
    RuntimeStartUnverified,
    EnforcementUnverified,
    ForgeTrustRevoked,
    RuntimeStopFailed,
}

impl UncertainKind {
    pub fn is_ownership_blocked(&self) -> bool {
        matches!(self, Self::AmbiguousOwnership | Self::AmbiguousStorage)
    }

    pub fn recovery_hint(&self) -> &'static str {
        match self {
            Self::AmbiguousOwnership => {
                "inspect conflicting container labels without touching unrelated containers, remove only the foreign conflict, then restart mitiboxd to reconcile"
            }
            Self::AmbiguousStorage => {
                "verify private environment storage integrity and ownership manually (no automatic deletion will run), then restart mitiboxd"
            }
            Self::MissingRunningContainer => {
                "the previously running container is missing; call stop to confirm release or restart mitiboxd after verifying no orphaned process remains"
            }
            Self::RuntimeStartUnverified => {
                "container start failed without verified cleanup; inspect runtime status, resolve any leftover container, then restart mitiboxd to reconcile"
            }
            Self::EnforcementUnverified => {
                "stop this environment to release its reserved capacity, then check the runtime limits before resuming"
            }
            Self::ForgeTrustRevoked => {
                "stop this environment and check the trusted project and Rust dependency policies before resuming"
            }
            Self::RuntimeStopFailed => {
                "container exit could not be verified so host capacity remains reserved; retry stop or inspect the runtime before restarting mitiboxd"
            }
        }
    }
}

/// Kind of in-flight mutating operation recorded durably before invoking the runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PendingOpKind {
    Create,
    Start,
    Stop,
    Delete,
}

/// Durable intent marker enabling exact crash recovery and idempotent journal completion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PendingOperation {
    pub operation_id: mitibox_protocol::OperationId,
    pub fingerprint: String,
    pub kind: PendingOpKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_generation: Option<RunGeneration>,
}

/// Durable record for one environment owned by this daemon instance.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedEnvRecord {
    pub env_id: EnvironmentId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "EnvironmentProfile::is_default")]
    pub profile: EnvironmentProfile,
    pub snapshot_id: SnapshotId,
    pub snapshot_digest: SnapshotDigest,
    pub state: EnvironmentState,
    pub run_generation: RunGeneration,
    pub resources: ResourceProfile,
    #[serde(default)]
    pub declared_services: Vec<DeclaredService>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_config: Option<RustEnvironmentConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust_status: Option<RustEnvironmentStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub development: Option<mitibox_protocol::DevelopmentReport>,
    pub storage_ownership: StorageOwnership,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_run: Option<RunOwnership>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_run: Option<RunOwnership>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pending_operation: Option<PendingOperation>,
    #[serde(default)]
    pub capacity_reserved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uncertain_kind: Option<UncertainKind>,
}

impl PersistedEnvRecord {
    pub fn to_summary(&self) -> EnvironmentSummary {
        EnvironmentSummary {
            env_id: self.env_id.clone(),
            name: self.name.clone(),
            profile: self.profile,
            snapshot_id: self.snapshot_id.clone(),
            state: self.state.clone(),
            run_generation: self.run_generation,
        }
    }

    pub fn to_detail(&self) -> EnvironmentDetail {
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
            development: self.development.clone().map(|mut report| {
                if self.state != EnvironmentState::Running {
                    report.enforcement = None;
                }
                Box::new(report)
            }),
        }
    }
}

/// Top-level durable state persisted atomically in `<state_dir>/daemon/state.json`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedState {
    pub schema_version: u32,
    pub instance_id: RuntimeInstanceId,
    pub owner_uid: u32,
    pub environments: BTreeMap<EnvironmentId, PersistedEnvRecord>,
    pub operations: Vec<PersistedOperationRecord>,
    // Older daemons deserialize the operations array with a closed response enum.
    // Keep new receipts outside it, preserving their positions in the same FIFO.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub snapshot_receipts: Vec<(usize, PersistedOperationRecord)>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub snapshot_projects: BTreeMap<SnapshotDigest, BTreeSet<mitibox_protocol::ProjectId>>,
}

impl PersistedState {
    pub(crate) fn journal_entries(&self) -> Vec<PersistedOperationRecord> {
        let mut entries = self.operations.clone();
        for (position, receipt) in &self.snapshot_receipts {
            entries.insert((*position).min(entries.len()), receipt.clone());
        }
        entries
    }

    pub(crate) fn set_journal(&mut self, entries: Vec<PersistedOperationRecord>) {
        self.operations.clear();
        self.snapshot_receipts.clear();
        for (position, entry) in entries.into_iter().enumerate() {
            if matches!(entry.response, mitibox_protocol::Response::SnapshotCleanup(_)) {
                self.snapshot_receipts.push((position, entry));
            } else {
                self.operations.push(entry);
            }
        }
    }

    pub fn new_fresh(owner_uid: u32) -> Self {
        Self {
            schema_version: STATE_SCHEMA_VERSION,
            instance_id: RuntimeInstanceId::generate(),
            owner_uid,
            environments: BTreeMap::new(),
            operations: Vec::new(),
            snapshot_receipts: Vec::new(),
            snapshot_projects: BTreeMap::new(),
        }
    }
}

/// Exclusive lock-guarded durable state store (or ephemeral in-memory store for fake tests).
pub struct DaemonStateStore {
    persistence: Option<PersistentPaths>,
    write_seq: u64,
}

struct PersistentPaths {
    daemon_dir: PathBuf,
    state_path: PathBuf,
    _lock_file: File,
}

impl DaemonStateStore {
    /// Open or initialize `<state_dir>/daemon/state.json` under an exclusive `flock`.
    pub fn open_persistent(state_dir: &Path) -> Result<(Self, PersistedState), StoreError> {
        let euid = current_euid();
        ensure_private_dir(state_dir, euid)?;
        let daemon_dir = state_dir.join("daemon");
        ensure_private_dir(&daemon_dir, euid)?;

        let lock_path = daemon_dir.join("daemon.lock");
        let lock_file = acquire_exclusive_lock(&lock_path)?;
        let state_path = daemon_dir.join("state.json");

        let state = match fs::symlink_metadata(&state_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(StoreError::InvalidPathType(state_path));
                }
                if meta.uid() != euid {
                    return Err(StoreError::WrongOwner {
                        path: state_path,
                        owner_uid: meta.uid(),
                        expected_uid: euid,
                    });
                }
                let mut f = OpenOptions::new()
                    .read(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&state_path)
                    .map_err(|source| StoreError::Io {
                        path: state_path.clone(),
                        source,
                    })?;
                let mut buf = Vec::new();
                f.read_to_end(&mut buf).map_err(|source| StoreError::Io {
                    path: state_path.clone(),
                    source,
                })?;
                let loaded: PersistedState =
                    serde_json::from_slice(&buf).map_err(|source| StoreError::CorruptState {
                        path: state_path.clone(),
                        source,
                    })?;
                if loaded.schema_version != STATE_SCHEMA_VERSION {
                    return Err(StoreError::UnsupportedSchemaVersion {
                        found: loaded.schema_version,
                        expected: STATE_SCHEMA_VERSION,
                    });
                }
                if loaded.owner_uid != euid {
                    return Err(StoreError::WrongOwner {
                        path: state_path,
                        owner_uid: loaded.owner_uid,
                        expected_uid: euid,
                    });
                }
                loaded
            }
            Err(e) if e.kind() == ErrorKind::NotFound => PersistedState::new_fresh(euid),
            Err(source) => {
                return Err(StoreError::Io {
                    path: state_path,
                    source,
                });
            }
        };

        let mut store = Self {
            persistence: Some(PersistentPaths {
                daemon_dir,
                state_path,
                _lock_file: lock_file,
            }),
            write_seq: 0,
        };
        if !store.persistence.as_ref().unwrap().state_path.exists() {
            store.save(&state)?;
        }
        Ok((store, state))
    }

    /// Construct an in-memory ephemeral store (no files written on disk).
    pub fn ephemeral() -> (Self, PersistedState) {
        (
            Self {
                persistence: None,
                write_seq: 0,
            },
            PersistedState::new_fresh(current_euid()),
        )
    }

    /// Atomically persist `state` via write-tmp + `fsync` + `rename` + dir `fsync`.
    pub fn save(&mut self, state: &PersistedState) -> Result<(), StoreError> {
        let Some(ref paths) = self.persistence else {
            return Ok(());
        };
        self.write_seq = self.write_seq.wrapping_add(1);
        let tmp_path = paths
            .daemon_dir
            .join(format!(".state.json.tmp.{}.{}", std::process::id(), self.write_seq));
        let encoded = serde_json::to_vec_pretty(state).map_err(|source| StoreError::CorruptState {
            path: paths.state_path.clone(),
            source,
        })?;

        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|source| StoreError::Io {
                path: tmp_path.clone(),
                source,
            })?;

        if let Err(source) = file.write_all(&encoded).and_then(|_| file.sync_all()) {
            let _ = fs::remove_file(&tmp_path);
            return Err(StoreError::Io {
                path: tmp_path,
                source,
            });
        }
        drop(file);

        if let Err(source) = fs::rename(&tmp_path, &paths.state_path) {
            let _ = fs::remove_file(&tmp_path);
            return Err(StoreError::Io {
                path: paths.state_path.clone(),
                source,
            });
        }

        // Sync directory entry so rename survives abrupt host/power loss.
        let dir = File::open(&paths.daemon_dir).map_err(|source| StoreError::Io {
            path: paths.daemon_dir.clone(),
            source,
        })?;
        dir.sync_all().map_err(|source| StoreError::Io {
            path: paths.daemon_dir.clone(),
            source,
        })?;
        Ok(())
    }
}

fn ensure_private_dir(path: &Path, expected_uid: u32) -> Result<(), StoreError> {
    if !path.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|source| StoreError::Io {
                path: path.to_path_buf(),
                source,
            })?;
    }
    let meta = fs::symlink_metadata(path).map_err(|source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(StoreError::InvalidPathType(path.to_path_buf()));
    }
    if meta.uid() != expected_uid {
        return Err(StoreError::WrongOwner {
            path: path.to_path_buf(),
            owner_uid: meta.uid(),
            expected_uid,
        });
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(StoreError::InsecurePermissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

fn acquire_exclusive_lock(lock_path: &Path) -> Result<File, StoreError> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(lock_path)
        .map_err(|source| StoreError::Io {
            path: lock_path.to_path_buf(),
            source,
        })?;
    // SAFETY: valid open file descriptor with exclusive non-blocking flock.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == ErrorKind::WouldBlock {
            return Err(StoreError::StateDirInUse(lock_path.to_path_buf()));
        }
        return Err(StoreError::Io {
            path: lock_path.to_path_buf(),
            source: err,
        });
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{symlink, PermissionsExt};

    #[test]
    fn atomic_save_reload_and_exclusive_lock() {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");

        let (mut store, mut state) = DaemonStateStore::open_persistent(&state_dir).unwrap();
        let inst = state.instance_id.clone();

        // Second opener while first lock is held must fail cleanly.
        let lock_err = DaemonStateStore::open_persistent(&state_dir)
            .err()
            .expect("second lock must fail");
        assert!(matches!(lock_err, StoreError::StateDirInUse(_)));

        let env_id = EnvironmentId::parse("env_0123456789abcdef").unwrap();
        let snap_id = SnapshotId::parse("snap_0123456789abcdef").unwrap();
        let snap_digest = SnapshotDigest::from_bytes(b"test");
        state.environments.insert(
            env_id.clone(),
            PersistedEnvRecord {
                env_id: env_id.clone(),
                name: Some("persisted".to_string()),
                profile: EnvironmentProfile::NodeShell,
                snapshot_id: snap_id,
                snapshot_digest: snap_digest,
                state: EnvironmentState::Stopped,
                run_generation: RunGeneration::NEVER_STARTED,
                resources: ResourceProfile::default(),
                declared_services: Vec::new(),
                rust_config: None,
                rust_status: None,
                development: None,
                storage_ownership: StorageOwnership {
                    instance_id: inst.clone(),
                    env_id: env_id.clone(),
                    storage_token: mitibox_runtime::StorageToken::generate(),
                    owner_uid: current_euid(),
                },
                active_run: None,
                pending_run: None,
                pending_operation: None,
                capacity_reserved: false,
                uncertain_kind: None,
            },
        );
        store.save(&state).unwrap();
        let state_file = state_dir.join("daemon/state.json");
        assert_eq!(fs::metadata(&state_file).unwrap().mode() & 0o777, 0o600);
        drop(store);

        let (_store2, reloaded) = DaemonStateStore::open_persistent(&state_dir).unwrap();
        assert_eq!(reloaded.instance_id, inst);
        assert!(reloaded.environments.contains_key(&env_id));
    }

    #[test]
    fn refuses_insecure_permissions_and_symlinked_state_file() {
        let dir = tempfile::tempdir().unwrap();
        let open_dir = dir.path().join("open");
        fs::create_dir(&open_dir).unwrap();
        fs::set_permissions(&open_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(matches!(
            DaemonStateStore::open_persistent(&open_dir),
            Err(StoreError::InsecurePermissions { .. })
        ));

        let priv_dir = dir.path().join("priv");
        fs::DirBuilder::new().mode(0o700).create(&priv_dir).unwrap();
        let daemon_dir = priv_dir.join("daemon");
        fs::DirBuilder::new().mode(0o700).create(&daemon_dir).unwrap();
        let decoy = dir.path().join("decoy.json");
        fs::write(&decoy, b"{}").unwrap();
        symlink(&decoy, daemon_dir.join("state.json")).unwrap();
        assert!(matches!(
            DaemonStateStore::open_persistent(&priv_dir),
            Err(StoreError::InvalidPathType(_))
        ));
    }
}
