use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ErrorCode, ValidationError};
use crate::ids::{
    EnvironmentId, ProjectId, RunGeneration, RustDepBundleId, SnapshotDigest, SnapshotId,
    TrustBoundaryId,
};
use crate::version::ProtocolVersion;

/// Discrete feature capabilities negotiated during `Hello`.
///
/// Capabilities are explicit: if a daemon/runtime does not support a capability,
/// it lists it in `unsupported` with a reason and rejects calls requiring it
/// with `ErrorCode::UnsupportedCapability`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Capability {
    /// Core environment lifecycle (create, inspect, list, start, stop, delete).
    LifecycleV1,
    /// Bounded snapshot archive import (`mitibox.snapshot.v1`).
    SnapshotImportV1,
    /// Interactive PTY shell open, attach, resize, signal, detach and close.
    ShellAttachV1,
    /// Bidirectional internal loopback service byte streams by environment and port.
    ServiceStreamV1,
    /// Explicit cancellation of in-flight operations and streams.
    StreamCancellationV1,
    /// Opt-in offline Rust profile with pinned toolchain and immutable vendored Cargo dependencies.
    RustOfflineDepsV1,
    /// Opt-in host-mediated read-only Rust compiler result cache for fresh private targets.
    RustCompilerCacheV1,
}

impl Capability {
    pub const ALL: &'static [Capability] = &[
        Capability::LifecycleV1,
        Capability::SnapshotImportV1,
        Capability::ShellAttachV1,
        Capability::ServiceStreamV1,
        Capability::StreamCancellationV1,
        Capability::RustOfflineDepsV1,
        Capability::RustCompilerCacheV1,
    ];
}

impl fmt::Display for Capability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::LifecycleV1 => "lifecycle_v1",
            Self::SnapshotImportV1 => "snapshot_import_v1",
            Self::ShellAttachV1 => "shell_attach_v1",
            Self::ServiceStreamV1 => "service_stream_v1",
            Self::StreamCancellationV1 => "stream_cancellation_v1",
            Self::RustOfflineDepsV1 => "rust_offline_deps_v1",
            Self::RustCompilerCacheV1 => "rust_compiler_cache_v1",
        };
        f.write_str(s)
    }
}

/// Environment container profile selected at creation time.
///
/// `NodeShell` remains the default so existing web clients and fixtures are unchanged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EnvironmentProfile {
    #[default]
    NodeShell,
    RustShell,
}

impl EnvironmentProfile {
    pub fn is_default(&self) -> bool {
        matches!(self, Self::NodeShell)
    }
}

fn validate_rust_ident_field(field: &'static str, value: &str) -> Result<(), ValidationError> {
    if value.is_empty() || value.len() > 128 {
        return Err(ValidationError::OutOfBounds {
            field,
            reason: "length must be 1..=128 bytes".to_string(),
        });
    }
    if !value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ValidationError::OutOfBounds {
            field,
            reason: "must contain only ASCII [A-Za-z0-9._-]".to_string(),
        });
    }
    Ok(())
}

/// Opt-in compiler result cache mode for a `rust_shell` environment.
///
/// Defaults to `Off` so existing environments keep plain Cargo parity. `ReadOnly` connects the
/// environment's private wrapper to a host-mediated read-only cache socket scoped to its
/// host-verified project, trust boundary, image, and toolchain; task containers can never publish
/// reusable entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RustCompilerCacheMode {
    #[default]
    Off,
    ReadOnly,
}

impl RustCompilerCacheMode {
    pub fn is_off(&self) -> bool {
        matches!(self, Self::Off)
    }

    pub fn is_enabled(&self) -> bool {
        matches!(self, Self::ReadOnly)
    }
}

/// Request configuration for an opt-in offline Rust environment.
///
/// Project and trust-boundary scoping are verified strictly outside the guest against host policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustEnvironmentConfig {
    pub project_id: ProjectId,
    pub trust_boundary: TrustBoundaryId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dep_bundle_id: Option<RustDepBundleId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub toolchain: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    #[serde(default, skip_serializing_if = "RustCompilerCacheMode::is_off")]
    pub compiler_cache: RustCompilerCacheMode,
}

impl RustEnvironmentConfig {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if let Some(ref tc) = self.toolchain {
            validate_rust_ident_field("rust.toolchain", tc)?;
        }
        if let Some(ref target) = self.target {
            validate_rust_ident_field("rust.target", target)?;
        }
        Ok(())
    }
}

/// Consistent internal container paths exposed to every Rust environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustInternalPaths {
    pub workspace_dir: String,
    pub cargo_home: String,
    pub target_dir: String,
    pub deps_dir: String,
    pub cargo_config_path: String,
    pub rustup_home: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compiler_cache_socket: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rustc_wrapper_path: Option<String>,
}

/// Dependency-reuse metrics reported strictly separately from compiler cache hits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustDependencyReuseReport {
    pub bundle_id: RustDepBundleId,
    pub project_id: ProjectId,
    pub trust_boundary: TrustBoundaryId,
    pub lockfile_sha256: SnapshotDigest,
    pub toolchain: String,
    pub target: String,
    pub total_vendored_crates: u32,
    pub registry_crates: u32,
    pub git_crates: u32,
    pub reused_crates: u32,
    pub fetched_crates: u32,
    pub unpacked_in_guest: u32,
    pub immutable_store_bytes: u64,
    pub immutable_mount_verified: bool,
}

/// Compiler-cache metrics reported strictly separately from dependency reuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustCompilerReuseReport {
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<String>,
    pub hits: u32,
    pub misses: u32,
    pub bypasses: u32,
    #[serde(default)]
    pub rejected_restores: u32,
    #[serde(default)]
    pub restore_bytes: u64,
    #[serde(default)]
    pub restore_duration_us: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bypass_reasons: BTreeMap<String, u32>,
    pub compiled_fresh: u32,
    pub target_fresh: u32,
}

impl RustCompilerReuseReport {
    /// Disabled compiler-cache report used when only immutable dependency reuse is enabled.
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            backend: None,
            hits: 0,
            misses: 0,
            bypasses: 0,
            rejected_restores: 0,
            restore_bytes: 0,
            restore_duration_us: 0,
            bypass_reasons: BTreeMap::new(),
            compiled_fresh: 0,
            target_fresh: 0,
        }
    }

    /// Enabled empty compiler-cache report for a newly provisioned environment.
    pub fn enabled_empty(backend: impl Into<String>) -> Self {
        Self {
            enabled: true,
            backend: Some(backend.into()),
            hits: 0,
            misses: 0,
            bypasses: 0,
            rejected_restores: 0,
            restore_bytes: 0,
            restore_duration_us: 0,
            bypass_reasons: BTreeMap::new(),
            compiled_fresh: 0,
            target_fresh: 0,
        }
    }
}

/// Combined Rust environment diagnostics keeping dependency reuse and compiler hits distinct.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustEnvironmentStatus {
    pub profile: EnvironmentProfile,
    pub dependency_reuse: RustDependencyReuseReport,
    pub compiler_cache: RustCompilerReuseReport,
    pub internal_paths: RustInternalPaths,
}

/// Explanation for a capability that is explicitly unavailable on the current daemon/runtime.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UnsupportedCapability {
    pub capability: Capability,
    pub reason: String,
}

/// Negotiated capability summary returned in `ServerHello` and `DaemonStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CapabilitySet {
    pub supported: BTreeSet<Capability>,
    pub unsupported: Vec<UnsupportedCapability>,
}

impl CapabilitySet {
    pub fn supports(&self, cap: Capability) -> bool {
        self.supported.contains(&cap)
    }

    pub fn unsupported_reason(&self, cap: Capability) -> Option<&str> {
        self.unsupported
            .iter()
            .find(|u| u.capability == cap)
            .map(|u| u.reason.as_str())
    }
}

/// Network isolation mode for an environment.
///
/// Offline private network namespace is the default and only mode in v1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkMode {
    #[default]
    Offline,
}

/// Bounded resource profile requested for an environment.
///
/// Contains no host paths, bind mounts, or runtime-specific options.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceProfile {
    /// CPU budget in millicores (100..=16_000; 1000 = 1 vCPU).
    pub cpu_millicores: u32,
    /// Memory ceiling in MiB (64..=32_768).
    pub memory_mib: u32,
    /// Maximum processes/threads inside the environment (16..=4096).
    pub pids_max: u32,
    /// Maximum total writable disk budget (project + home + data) in MiB (64..=65_536).
    pub writable_disk_mib: u32,
    /// Maximum concurrent interactive shells per environment (1..=16).
    pub max_shells: u16,
    /// Maximum concurrent internal service streams per environment (1..=64).
    pub max_service_streams: u16,
    /// Network isolation mode (offline by default).
    #[serde(default)]
    pub network: NetworkMode,
}

impl Default for ResourceProfile {
    fn default() -> Self {
        Self {
            cpu_millicores: 1_000,
            memory_mib: 512,
            pids_max: 256,
            writable_disk_mib: 2_048,
            max_shells: 4,
            max_service_streams: 16,
            network: NetworkMode::Offline,
        }
    }
}

impl ResourceProfile {
    pub const MIN_CPU_MILLICORES: u32 = 100;
    pub const MAX_CPU_MILLICORES: u32 = 16_000;
    pub const MIN_MEMORY_MIB: u32 = 64;
    pub const MAX_MEMORY_MIB: u32 = 32_768;
    pub const MIN_PIDS_MAX: u32 = 16;
    pub const MAX_PIDS_MAX: u32 = 4_096;
    pub const MIN_WRITABLE_DISK_MIB: u32 = 64;
    pub const MAX_WRITABLE_DISK_MIB: u32 = 65_536;
    pub const MIN_SHELLS: u16 = 1;
    pub const MAX_SHELLS: u16 = 16;
    pub const MIN_SERVICE_STREAMS: u16 = 1;
    pub const MAX_SERVICE_STREAMS: u16 = 64;

    pub fn validate(&self) -> Result<(), ValidationError> {
        if !(Self::MIN_CPU_MILLICORES..=Self::MAX_CPU_MILLICORES).contains(&self.cpu_millicores) {
            return Err(ValidationError::OutOfBounds {
                field: "cpu_millicores",
                reason: format!(
                    "must be in {}..={}",
                    Self::MIN_CPU_MILLICORES,
                    Self::MAX_CPU_MILLICORES
                ),
            });
        }
        if !(Self::MIN_MEMORY_MIB..=Self::MAX_MEMORY_MIB).contains(&self.memory_mib) {
            return Err(ValidationError::OutOfBounds {
                field: "memory_mib",
                reason: format!(
                    "must be in {}..={}",
                    Self::MIN_MEMORY_MIB,
                    Self::MAX_MEMORY_MIB
                ),
            });
        }
        if !(Self::MIN_PIDS_MAX..=Self::MAX_PIDS_MAX).contains(&self.pids_max) {
            return Err(ValidationError::OutOfBounds {
                field: "pids_max",
                reason: format!(
                    "must be in {}..={}",
                    Self::MIN_PIDS_MAX,
                    Self::MAX_PIDS_MAX
                ),
            });
        }
        if !(Self::MIN_WRITABLE_DISK_MIB..=Self::MAX_WRITABLE_DISK_MIB)
            .contains(&self.writable_disk_mib)
        {
            return Err(ValidationError::OutOfBounds {
                field: "writable_disk_mib",
                reason: format!(
                    "must be in {}..={}",
                    Self::MIN_WRITABLE_DISK_MIB,
                    Self::MAX_WRITABLE_DISK_MIB
                ),
            });
        }
        if !(Self::MIN_SHELLS..=Self::MAX_SHELLS).contains(&self.max_shells) {
            return Err(ValidationError::OutOfBounds {
                field: "max_shells",
                reason: format!("must be in {}..={}", Self::MIN_SHELLS, Self::MAX_SHELLS),
            });
        }
        if !(Self::MIN_SERVICE_STREAMS..=Self::MAX_SERVICE_STREAMS)
            .contains(&self.max_service_streams)
        {
            return Err(ValidationError::OutOfBounds {
                field: "max_service_streams",
                reason: format!(
                    "must be in {}..={}",
                    Self::MIN_SERVICE_STREAMS,
                    Self::MAX_SERVICE_STREAMS
                ),
            });
        }
        Ok(())
    }
}

/// Lifecycle state of an environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum EnvironmentState {
    Creating,
    Stopped,
    Starting,
    Running,
    Stopping,
    Deleting,
    Uncertain { reason: String },
    Failed { reason: String },
}

/// Internal loopback service declaration bound strictly to a numeric port inside the environment.
///
/// Arbitrary hostnames, IP addresses, and URLs are intentionally forbidden by the schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeclaredService {
    pub name: String,
    pub internal_port: u16,
}

impl DeclaredService {
    pub const MAX_NAME_LEN: usize = 64;

    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.name.is_empty() || self.name.len() > Self::MAX_NAME_LEN {
            return Err(ValidationError::OutOfBounds {
                field: "service.name",
                reason: format!("length must be 1..={}", Self::MAX_NAME_LEN),
            });
        }
        if !self
            .name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(ValidationError::OutOfBounds {
                field: "service.name",
                reason: "must contain only ASCII [A-Za-z0-9_-]".to_string(),
            });
        }
        if self.internal_port == 0 {
            return Err(ValidationError::OutOfBounds {
                field: "service.internal_port",
                reason: "must be in 1..=65535".to_string(),
            });
        }
        Ok(())
    }
}

/// Observed status of an internal loopback service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ServiceStatus {
    Declared,
    Listening,
    NotListening,
    Unavailable,
}

/// Inspected service entry returned by `ListServices`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceInfo {
    pub name: String,
    pub internal_port: u16,
    pub status: ServiceStatus,
}

/// Compact view of an environment (contains no Podman container IDs or host paths).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentSummary {
    pub env_id: EnvironmentId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "EnvironmentProfile::is_default")]
    pub profile: EnvironmentProfile,
    pub snapshot_id: SnapshotId,
    pub state: EnvironmentState,
    pub run_generation: RunGeneration,
}

/// Detailed view of an environment (contains no Podman container IDs or host paths).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentDetail {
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
    pub declared_services: Vec<DeclaredService>,
    pub active_shells: u16,
    pub active_service_streams: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust: Option<Box<RustEnvironmentStatus>>,
}

/// Supported bounded snapshot archive formats.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotFormat {
    /// Uncompressed POSIX ustar archive (`mitibox.snapshot.v1`), strictly validated for
    /// traversal, escaping links, special files, and byte/entry bounds.
    #[default]
    UstarV1,
}

/// Hard bounds enforced during snapshot import.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotLimits {
    pub max_archive_bytes: u64,
    pub max_entry_count: u32,
    pub max_entry_bytes: u64,
    pub max_path_bytes: u16,
    pub max_path_depth: u16,
    pub allow_relative_symlinks: bool,
}

impl Default for SnapshotLimits {
    fn default() -> Self {
        Self {
            max_archive_bytes: 256 * 1024 * 1024, // 256 MiB
            max_entry_count: 50_000,
            max_entry_bytes: 64 * 1024 * 1024, // 64 MiB
            max_path_bytes: 512,
            max_path_depth: 32,
            allow_relative_symlinks: true,
        }
    }
}

/// Metadata for an imported, immutable snapshot stored by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotMetadata {
    pub snapshot_id: SnapshotId,
    pub digest: SnapshotDigest,
    pub format: SnapshotFormat,
    pub archive_bytes: u64,
    pub entry_count: u32,
    pub total_file_bytes: u64,
}

/// Transport and daemon-level operational bounds advertised during `Hello`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonLimits {
    pub max_frame_payload_bytes: u32,
    pub max_streams_per_connection: u16,
    pub default_stream_window_bytes: u32,
    pub max_environments: u32,
    pub max_declared_services_per_env: u16,
    pub snapshot: SnapshotLimits,
}

impl Default for DaemonLimits {
    fn default() -> Self {
        Self {
            max_frame_payload_bytes: crate::frame::MAX_FRAME_PAYLOAD_BYTES,
            max_streams_per_connection: 32,
            default_stream_window_bytes: 256 * 1024,
            max_environments: 32,
            max_declared_services_per_env: 16,
            snapshot: SnapshotLimits::default(),
        }
    }
}

/// High-level runtime readiness reported in `ServerHello` and `DaemonStatus`.
///
/// Intentionally omits runtime-specific handles or socket paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeHealth {
    pub ready: bool,
    pub summary: String,
    /// True when the daemon is backed by an in-memory fake/test runtime rather than a
    /// production container backend.
    pub is_test_runtime: bool,
}

/// Daemon status response payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DaemonStatus {
    pub protocol_version: ProtocolVersion,
    pub daemon_version: String,
    pub runtime: RuntimeHealth,
    pub capabilities: CapabilitySet,
    pub limits: DaemonLimits,
    pub environment_count: u32,
    pub running_environment_count: u32,
    pub snapshot_count: u32,
}

/// Signals permitted on an interactive shell session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellSignal {
    Interrupt,
    Terminate,
    Hangup,
}

/// Attachment mode for an interactive shell session.
///
/// Only one writer may attach to a shell at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ShellMode {
    #[default]
    ReadWrite,
    ReadOnly,
}

/// Reason a shell attachment or session ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "snake_case")]
pub enum ShellCloseReason {
    Detached,
    Exited { code: i32 },
    Signaled { signal: i32 },
    EnvironmentStopped,
    GenerationChanged,
    SlowReaderDropped,
    ShellLost,
    Cancelled,
}

impl ShellCloseReason {
    pub const DETAIL_KEY: &'static str = "shell_close_reason";

    /// Encode this close reason into a typed `ApiError` suitable for `Frame::stream_reset`.
    pub fn to_api_error(&self) -> ApiError {
        let err = match self {
            Self::Exited { code } => ApiError::new(
                ErrorCode::ShellUnavailable,
                format!("shell exited with status {code}"),
            )
            .with_detail("exit_code", code.to_string()),
            Self::Signaled { signal } => ApiError::new(
                ErrorCode::ShellUnavailable,
                format!("shell terminated by signal {signal}"),
            )
            .with_detail("signal", signal.to_string()),
            Self::Detached => ApiError::new(ErrorCode::Cancelled, "shell attachment detached"),
            Self::EnvironmentStopped => {
                ApiError::new(ErrorCode::ShellUnavailable, "environment stopped")
            }
            Self::GenerationChanged => ApiError::new(
                ErrorCode::StaleGeneration,
                "environment run generation changed",
            ),
            Self::SlowReaderDropped => ApiError::new(
                ErrorCode::ResourceLimitExceeded,
                "slow shell reader dropped after exhausting flow-control window",
            ),
            Self::ShellLost => ApiError::new(
                ErrorCode::ShellLost,
                "interactive shell was lost unexpectedly",
            ),
            Self::Cancelled => ApiError::new(ErrorCode::Cancelled, "shell attachment cancelled"),
        };
        let encoded = serde_json::to_string(self).expect("ShellCloseReason serialization is infallible");
        err.with_retryable(false)
            .with_detail(Self::DETAIL_KEY, encoded)
    }

    /// Decode a `ShellCloseReason` from an `ApiError` carried on `Frame::stream_reset`.
    pub fn from_api_error(err: &ApiError) -> Option<Self> {
        if let Some(raw) = err.details.get(Self::DETAIL_KEY) {
            if let Ok(reason) = serde_json::from_str::<Self>(raw) {
                return Some(reason);
            }
        }
        match err.code {
            ErrorCode::ShellLost => Some(Self::ShellLost),
            ErrorCode::StaleGeneration => Some(Self::GenerationChanged),
            ErrorCode::ResourceLimitExceeded => Some(Self::SlowReaderDropped),
            ErrorCode::Cancelled => Some(Self::Cancelled),
            _ => None,
        }
    }
}

/// Validate an optional human-readable environment display name.
pub fn validate_env_name(name: &str) -> Result<(), ValidationError> {
    if name.is_empty() || name.len() > 64 {
        return Err(ValidationError::OutOfBounds {
            field: "name",
            reason: "length must be 1..=64 bytes".to_string(),
        });
    }
    if !name
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(ValidationError::OutOfBounds {
            field: "name",
            reason: "must contain only ASCII [A-Za-z0-9._-]".to_string(),
        });
    }
    if name == "." || name == ".." {
        return Err(ValidationError::OutOfBounds {
            field: "name",
            reason: "must not be '.' or '..'".to_string(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::frame::{Frame, FrameLimits};

    #[test]
    fn shell_close_reason_round_trips_through_stream_reset_frame() {
        let reasons = [
            ShellCloseReason::Detached,
            ShellCloseReason::Exited { code: 0 },
            ShellCloseReason::Exited { code: 42 },
            ShellCloseReason::Signaled { signal: 9 },
            ShellCloseReason::Signaled { signal: 15 },
            ShellCloseReason::EnvironmentStopped,
            ShellCloseReason::GenerationChanged,
            ShellCloseReason::SlowReaderDropped,
            ShellCloseReason::ShellLost,
            ShellCloseReason::Cancelled,
        ];

        for reason in reasons {
            let api_err = reason.to_api_error();
            assert!(!api_err.retryable);
            let frame = Frame::stream_reset(7, Some(&api_err)).unwrap();
            let wire = frame.encode().unwrap();
            let (decoded_frame, _) = Frame::decode_slice(&wire, FrameLimits::default()).unwrap();
            let decoded_err: ApiError = serde_json::from_slice(&decoded_frame.payload).unwrap();
            assert_eq!(ShellCloseReason::from_api_error(&decoded_err), Some(reason));
        }

        // Fallback mapping when detail key is absent.
        assert_eq!(
            ShellCloseReason::from_api_error(&ApiError::new(ErrorCode::ShellLost, "lost")),
            Some(ShellCloseReason::ShellLost)
        );
        assert_eq!(
            ShellCloseReason::from_api_error(&ApiError::new(ErrorCode::StaleGeneration, "stale")),
            Some(ShellCloseReason::GenerationChanged)
        );
        assert_eq!(
            ShellCloseReason::from_api_error(&ApiError::new(
                ErrorCode::ResourceLimitExceeded,
                "slow"
            )),
            Some(ShellCloseReason::SlowReaderDropped)
        );
        assert_eq!(
            ShellCloseReason::from_api_error(&ApiError::new(ErrorCode::Cancelled, "cancel")),
            Some(ShellCloseReason::Cancelled)
        );
        assert_eq!(
            ShellCloseReason::from_api_error(&ApiError::new(ErrorCode::Internal, "other")),
            None
        );
    }
}
