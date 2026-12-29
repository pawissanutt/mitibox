use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{ApiError, ValidationError};
use crate::ids::{
    EnvironmentId, OperationId, ProjectId, RunGeneration, ServiceStreamId, ShellId, SnapshotDigest,
    SnapshotId,
};
use crate::snapshots::{SnapshotCleanupRequest, SnapshotCleanupResponse, SnapshotInventory};
use crate::types::{
    validate_env_name, Capability, CapabilitySet, DaemonLimits, DaemonStatus, DeclaredService,
    EnvironmentDetail, EnvironmentProfile, EnvironmentSummary, ResourceProfile, RuntimeHealth,
    RustCacheCleanupMode, RustCacheReclaimedEntry, RustCacheSkippedEntry, RustCacheStatusReport,
    RustCacheStoreKind, RustEnvironmentConfig, ServiceInfo, ShellMode, ShellSignal, SnapshotFormat,
    SnapshotMetadata,
};
use crate::version::{ProtocolVersion, RUST_STORAGE_PREFLIGHT_VERSION};
use crate::{RustStoragePreflightReport, RustStoragePreflightRequest};

/// Envelope for every client-to-daemon JSON control frame (`stream_id = 0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RequestEnvelope {
    /// Per-connection monotonically increasing correlation identifier (`>= 1`).
    pub request_id: u64,
    pub request: Request,
}

/// Envelope for every daemon-to-client JSON control frame (`stream_id = 0`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseEnvelope {
    pub request_id: u64,
    #[serde(flatten)]
    pub outcome: ResponseOutcome,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum ResponseOutcome {
    Ok { response: Response },
    Err { error: ApiError },
}

impl ResponseEnvelope {
    pub fn ok(request_id: u64, response: Response) -> Self {
        Self {
            request_id,
            outcome: ResponseOutcome::Ok { response },
        }
    }

    pub fn err(request_id: u64, error: ApiError) -> Self {
        Self {
            request_id,
            outcome: ResponseOutcome::Err { error },
        }
    }
}

/// Handshake request sent as the first control message on every connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HelloRequest {
    pub client_version: ProtocolVersion,
    pub client_name: String,
    #[serde(default)]
    pub client_impl_version: Option<String>,
    /// Capabilities the client requires immediately. If any are unsupported, the server
    /// rejects the handshake with `ErrorCode::UnsupportedCapability`.
    #[serde(default)]
    pub required_capabilities: Vec<Capability>,
}

impl HelloRequest {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.client_name.is_empty() || self.client_name.len() > 64 {
            return Err(ValidationError::OutOfBounds {
                field: "client_name",
                reason: "length must be 1..=64 bytes".to_string(),
            });
        }
        if !self
            .client_name
            .bytes()
            .all(|b| b.is_ascii_graphic() && b != b'/')
        {
            return Err(ValidationError::OutOfBounds {
                field: "client_name",
                reason: "must contain printable ASCII without spaces or '/'".to_string(),
            });
        }
        if let Some(ref v) = self.client_impl_version {
            if v.len() > 64 {
                return Err(ValidationError::OutOfBounds {
                    field: "client_impl_version",
                    reason: "length must be <= 64 bytes".to_string(),
                });
            }
        }
        Ok(())
    }
}

/// Handshake response returned by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerHello {
    pub negotiated_version: ProtocolVersion,
    pub server_version: ProtocolVersion,
    pub daemon_version: String,
    pub runtime: RuntimeHealth,
    pub capabilities: CapabilitySet,
    pub limits: DaemonLimits,
}

/// Initiate a bounded snapshot archive import over a dedicated binary stream.
///
/// The client streams archive bytes over the returned `stream_id`; host filesystem
/// paths are never accepted as daemon authority or implicit bind mounts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportSnapshotRequest {
    pub operation_id: OperationId,
    #[serde(default)]
    pub format: SnapshotFormat,
    pub declared_bytes: u64,
    pub declared_digest: SnapshotDigest,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportSnapshotUploadReady {
    pub stream_id: u32,
    pub max_chunk_bytes: u32,
    pub initial_window_bytes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ImportSnapshotResponse {
    pub snapshot: SnapshotMetadata,
    pub replayed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateEnvironmentRequest {
    pub operation_id: OperationId,
    pub snapshot_id: SnapshotId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default)]
    pub resources: ResourceProfile,
    #[serde(default)]
    pub declared_services: Vec<DeclaredService>,
    #[serde(default, skip_serializing_if = "EnvironmentProfile::is_default")]
    pub profile: EnvironmentProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust: Option<RustEnvironmentConfig>,
}

impl CreateEnvironmentRequest {
    pub fn validate(&self, max_services: u16) -> Result<(), ValidationError> {
        if let Some(ref name) = self.name {
            validate_env_name(name)?;
        }
        self.resources.validate()?;
        match self.profile {
            EnvironmentProfile::NodeShell => {
                if self.rust.is_some() {
                    return Err(ValidationError::OutOfBounds {
                        field: "rust",
                        reason: "rust configuration is only valid when profile is 'rust_shell'"
                            .to_string(),
                    });
                }
            }
            EnvironmentProfile::RustShell => {
                let Some(ref cfg) = self.rust else {
                    return Err(ValidationError::OutOfBounds {
                        field: "rust",
                        reason: "rust configuration is required when profile is 'rust_shell'"
                            .to_string(),
                    });
                };
                cfg.validate()?;
            }
        }
        if self.declared_services.len() > max_services as usize {
            return Err(ValidationError::OutOfBounds {
                field: "declared_services",
                reason: format!("at most {max_services} declared services are permitted"),
            });
        }
        let mut seen_ports = std::collections::BTreeSet::new();
        let mut seen_names = std::collections::BTreeSet::new();
        for svc in &self.declared_services {
            svc.validate()?;
            if !seen_names.insert(svc.name.as_str()) {
                return Err(ValidationError::OutOfBounds {
                    field: "declared_services",
                    reason: format!("duplicate service name '{}'", svc.name),
                });
            }
            if !seen_ports.insert(svc.internal_port) {
                return Err(ValidationError::OutOfBounds {
                    field: "declared_services",
                    reason: format!("duplicate internal_port {}", svc.internal_port),
                });
            }
        }
        Ok(())
    }
}

/// Explicitly request a trusted development environment for a project.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateDevelopmentEnvironmentRequest {
    pub create: CreateEnvironmentRequest,
    pub project_id: ProjectId,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateEnvironmentResponse {
    pub environment: EnvironmentDetail,
    pub replayed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LifecycleMutationResponse {
    pub environment: EnvironmentDetail,
    pub replayed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeleteEnvironmentResponse {
    pub env_id: EnvironmentId,
    pub deleted: bool,
    pub replayed: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenShellRequest {
    pub env_id: EnvironmentId,
    pub expected_generation: RunGeneration,
    /// When `Some`, attach to an existing shell session inside this exact `(env_id, generation)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shell_id: Option<ShellId>,
    #[serde(default)]
    pub mode: ShellMode,
    pub cols: u16,
    pub rows: u16,
    /// Requested bounded replay bytes on reconnect (capped by daemon limits).
    #[serde(default)]
    pub replay_bytes: u32,
}

impl OpenShellRequest {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !self.expected_generation.is_started() {
            return Err(ValidationError::OutOfBounds {
                field: "expected_generation",
                reason: "must be >= 1 for a running environment".to_string(),
            });
        }
        if self.cols == 0 || self.cols > 1000 || self.rows == 0 || self.rows > 500 {
            return Err(ValidationError::OutOfBounds {
                field: "cols/rows",
                reason: "terminal dimensions must be cols in 1..=1000 and rows in 1..=500"
                    .to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenShellResponse {
    pub shell_id: ShellId,
    pub stream_id: u32,
    pub run_generation: RunGeneration,
    pub initial_window_bytes: u32,
    pub replay_truncated: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenServiceStreamRequest {
    pub env_id: EnvironmentId,
    pub expected_generation: RunGeneration,
    /// Internal loopback TCP port inside the environment (`1..=65535`).
    /// Hostnames, IP addresses, and URLs are intentionally not accepted.
    pub internal_port: u16,
}

impl OpenServiceStreamRequest {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !self.expected_generation.is_started() {
            return Err(ValidationError::OutOfBounds {
                field: "expected_generation",
                reason: "must be >= 1 for a running environment".to_string(),
            });
        }
        if self.internal_port == 0 {
            return Err(ValidationError::OutOfBounds {
                field: "internal_port",
                reason: "must be in 1..=65535".to_string(),
            });
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenServiceStreamResponse {
    pub service_stream_id: ServiceStreamId,
    pub stream_id: u32,
    pub run_generation: RunGeneration,
    pub internal_port: u16,
    pub initial_window_bytes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CancelOperationResponse {
    pub operation_id: OperationId,
    pub cancelled: bool,
}

/// Request bounded Rust cache status, accounting, limits, reuse, and fallback diagnostics.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustCacheStatusRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<RustCacheStoreKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<ProjectId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_entries_per_store: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
}

/// Request safe, bounded cleanup of inactive/corrupt/version-mismatched Rust cache entries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustCacheCleanupRequest {
    pub operation_id: OperationId,
    #[serde(default = "default_cleanup_mode")]
    pub mode: RustCacheCleanupMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store: Option<RustCacheStoreKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<ProjectId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entry_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_free_bytes: Option<u64>,
    #[serde(default)]
    pub dry_run: bool,
}

fn default_cleanup_mode() -> RustCacheCleanupMode {
    RustCacheCleanupMode::InactiveOverBudget
}

impl RustCacheCleanupRequest {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if let Some(ref entry_id) = self.entry_id {
            if entry_id.is_empty() || entry_id.len() > 160 {
                return Err(ValidationError::OutOfBounds {
                    field: "entry_id",
                    reason: "length must be 1..=160 bytes".to_string(),
                });
            }
            if entry_id == "." || entry_id == ".." || entry_id.contains("..") {
                return Err(ValidationError::OutOfBounds {
                    field: "entry_id",
                    reason: "must not contain '.' or '..' traversal".to_string(),
                });
            }
            if !entry_id.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b':')
            }) {
                return Err(ValidationError::OutOfBounds {
                    field: "entry_id",
                    reason: "must contain only ASCII [A-Za-z0-9._:-]".to_string(),
                });
            }
        }
        if self.mode == RustCacheCleanupMode::Targeted
            && self.store.is_none()
            && self.project_id.is_none()
            && self.entry_id.is_none()
        {
            return Err(ValidationError::OutOfBounds {
                field: "mode",
                reason: "targeted cleanup requires at least one of store, project_id, or entry_id"
                    .to_string(),
            });
        }
        Ok(())
    }
}

/// Result of a safe Rust cache cleanup request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustCacheCleanupResponse {
    pub replayed: bool,
    pub dry_run: bool,
    pub mode: RustCacheCleanupMode,
    #[serde(default)]
    pub reclaimed_entries: Vec<RustCacheReclaimedEntry>,
    #[serde(default)]
    pub reclaimed_entry_count: u32,
    pub reclaimed_logical_bytes: u64,
    pub reclaimed_allocated_bytes: u64,
    pub reclaimed_incomplete_writes: u32,
    pub reclaimed_orphan_blobs: u32,
    #[serde(default)]
    pub skipped_pinned_entries: Vec<RustCacheSkippedEntry>,
    #[serde(default)]
    pub skipped_pinned_count: u32,
    pub remaining_allocated_bytes: u64,
    pub within_budget: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub refusal_reason: Option<String>,
    #[serde(default)]
    pub details_truncated: bool,
}

/// Tagged control RPC request union.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "method", content = "params", rename_all = "snake_case")]
pub enum Request {
    Hello(HelloRequest),
    Status,
    ImportSnapshot(ImportSnapshotRequest),
    ListSnapshots {
        #[serde(default, skip_serializing_if = "Option::is_none")]
        after: Option<SnapshotId>,
    },
    SnapshotCleanup(SnapshotCleanupRequest),
    CreateEnvironment(CreateEnvironmentRequest),
    CreateDevelopmentEnvironment(CreateDevelopmentEnvironmentRequest),
    ListEnvironments,
    InspectEnvironment {
        env_id: EnvironmentId,
    },
    StartEnvironment {
        operation_id: OperationId,
        env_id: EnvironmentId,
    },
    StopEnvironment {
        operation_id: OperationId,
        env_id: EnvironmentId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_generation: Option<RunGeneration>,
    },
    DeleteEnvironment {
        operation_id: OperationId,
        env_id: EnvironmentId,
        confirm_env_id: EnvironmentId,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expected_generation: Option<RunGeneration>,
    },
    OpenShell(OpenShellRequest),
    ResizeShell {
        env_id: EnvironmentId,
        expected_generation: RunGeneration,
        shell_id: ShellId,
        cols: u16,
        rows: u16,
    },
    SignalShell {
        env_id: EnvironmentId,
        expected_generation: RunGeneration,
        shell_id: ShellId,
        signal: ShellSignal,
    },
    DetachShell {
        env_id: EnvironmentId,
        expected_generation: RunGeneration,
        shell_id: ShellId,
    },
    CloseShell {
        env_id: EnvironmentId,
        expected_generation: RunGeneration,
        shell_id: ShellId,
    },
    ListServices {
        env_id: EnvironmentId,
        expected_generation: RunGeneration,
    },
    OpenServiceStream(OpenServiceStreamRequest),
    CancelOperation {
        operation_id: OperationId,
    },
    RustCacheStatus(RustCacheStatusRequest),
    RustCacheCleanup(RustCacheCleanupRequest),
    RustStoragePreflight(RustStoragePreflightRequest),
}

impl Request {
    /// Check version-gated requests and options before sending or dispatching them.
    pub fn check_version(&self, negotiated: ProtocolVersion) -> Result<(), ApiError> {
        if matches!(self, Self::RustStoragePreflight(_))
            && negotiated < RUST_STORAGE_PREFLIGHT_VERSION
        {
            return Err(ApiError::unsupported_capability(
                Capability::RustCacheManagementV1,
                format!(
                    "Rust storage preflight requires negotiated protocol version \
                     {RUST_STORAGE_PREFLIGHT_VERSION} or later"
                ),
            ));
        }
        self.check_backend_version(negotiated)
    }

    /// Check both creation paths before sending or dispatching a backend request.
    pub fn check_backend_version(&self, negotiated: ProtocolVersion) -> Result<(), ApiError> {
        let create = match self {
            Self::CreateEnvironment(req) => req,
            Self::CreateDevelopmentEnvironment(req) => &req.create,
            _ => return Ok(()),
        };
        if negotiated.minor < 3 && create.rust.as_ref()
            .and_then(|r| r.warm_seed.as_ref())
            .and_then(|ws| ws.build_settings.as_ref())
            .and_then(|s| s.incremental).is_some()
        {
            return Err(ApiError::unsupported_capability(
                Capability::RustWarmSeedV1,
                "explicit incremental settings require protocol version 1.3 or later",
            ).with_operation_id(create.operation_id.clone()));
        }
        let capability = Capability::RustBuildBackendV1;
        if !capability.is_defined_in(negotiated)
            && create.rust.as_ref().is_some_and(|r| !r.backend.is_cargo())
        {
            return Err(ApiError::unsupported_capability(
                capability,
                "requires negotiated protocol version 1.2 or later",
            ).with_operation_id(create.operation_id.clone()));
        }
        Ok(())
    }

    /// Extract the idempotency `OperationId` for mutating requests.
    pub fn operation_id(&self) -> Option<&OperationId> {
        match self {
            Self::ImportSnapshot(r) => Some(&r.operation_id),
            Self::SnapshotCleanup(r) if !r.dry_run => Some(&r.operation_id),
            Self::CreateEnvironment(r) => Some(&r.operation_id),
            Self::CreateDevelopmentEnvironment(r) => Some(&r.create.operation_id),
            Self::StartEnvironment { operation_id, .. }
            | Self::StopEnvironment { operation_id, .. }
            | Self::DeleteEnvironment { operation_id, .. } => Some(operation_id),
            Self::RustCacheCleanup(r) => Some(&r.operation_id),
            _ => None,
        }
    }

    /// Compute a deterministic SHA-256 fingerprint of the request for `OperationId`
    /// deduplication conflict detection.
    pub fn canonical_fingerprint(&self) -> String {
        let bytes = serde_json::to_vec(self).expect("Request serialization is infallible");
        let digest = Sha256::digest(&bytes);
        hex::encode(digest)
    }
}

/// Tagged control RPC response union.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", content = "data", rename_all = "snake_case")]
pub enum Response {
    Hello(ServerHello),
    Status(DaemonStatus),
    ImportSnapshotUploadReady(ImportSnapshotUploadReady),
    ImportSnapshot(ImportSnapshotResponse),
    ListSnapshots(SnapshotInventory),
    SnapshotCleanup(SnapshotCleanupResponse),
    CreateEnvironment(CreateEnvironmentResponse),
    ListEnvironments {
        environments: Vec<EnvironmentSummary>,
    },
    InspectEnvironment {
        environment: EnvironmentDetail,
    },
    StartEnvironment(LifecycleMutationResponse),
    StopEnvironment(LifecycleMutationResponse),
    DeleteEnvironment(DeleteEnvironmentResponse),
    OpenShell(OpenShellResponse),
    Ack,
    ListServices {
        services: Vec<ServiceInfo>,
    },
    OpenServiceStream(OpenServiceStreamResponse),
    CancelOperation(CancelOperationResponse),
    RustCacheStatus(Box<RustCacheStatusReport>),
    RustCacheCleanup(RustCacheCleanupResponse),
    RustStoragePreflight(Box<RustStoragePreflightReport>),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_create_req(services: Vec<DeclaredService>) -> CreateEnvironmentRequest {
        CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_test_create_1").unwrap(),
            snapshot_id: SnapshotId::parse("snap_0123456789abcdef").unwrap(),
            name: Some("svc-test".to_string()),
            resources: ResourceProfile::default(),
            declared_services: services,
            profile: EnvironmentProfile::NodeShell,
            rust: None,
        }
    }

    #[test]
    fn create_env_rust_profile_validation_and_v1_backwards_compat() {
        // Legacy v1.0 JSON without `profile` or `rust` still deserializes as NodeShell.
        let legacy_json = r#"{
            "operation_id": "op_legacy_1",
            "snapshot_id": "snap_0123456789abcdef",
            "name": "web-a"
        }"#;
        let legacy: CreateEnvironmentRequest = serde_json::from_str(legacy_json).unwrap();
        assert_eq!(legacy.profile, EnvironmentProfile::NodeShell);
        assert!(legacy.rust.is_none());
        assert!(legacy.validate(4).is_ok());
        // Default fields are omitted from serialization for wire compatibility.
        let encoded = serde_json::to_value(&legacy).unwrap();
        assert!(encoded.get("profile").is_none());
        assert!(encoded.get("rust").is_none());

        let rust_cfg = RustEnvironmentConfig {
            project_id: crate::ids::ProjectId::parse("demo-app").unwrap(),
            trust_boundary: crate::ids::TrustBoundaryId::parse("local-trusted").unwrap(),
            dep_bundle_id: Some(
                crate::ids::RustDepBundleId::parse("rdep_0123456789abcdef").unwrap(),
            ),
            toolchain: Some("1.100.1-x86_64-unknown-linux-gnu".to_string()),
            target: Some("x86_64-unknown-linux-gnu".to_string()),
            backend: Default::default(),
            compiler_cache: crate::types::RustCompilerCacheMode::Off,
            warm_seed: None,
        };

        // Omitted compiler_cache defaults to Off, and Off is omitted on serialization.
        let cfg_no_cache_json = r#"{
            "project_id": "demo-app",
            "trust_boundary": "local-trusted"
        }"#;
        let parsed_no_cache: RustEnvironmentConfig =
            serde_json::from_str(cfg_no_cache_json).unwrap();
        assert_eq!(
            parsed_no_cache.compiler_cache,
            crate::types::RustCompilerCacheMode::Off
        );
        let serialized_off = serde_json::to_value(&parsed_no_cache).unwrap();
        assert!(serialized_off.get("compiler_cache").is_none());
        assert!(serialized_off.get("backend").is_none());
        assert!(parsed_no_cache.backend.is_cargo());

        // ReadOnly round-trips explicitly.
        let mut ro_cfg = parsed_no_cache;
        ro_cfg.compiler_cache = crate::types::RustCompilerCacheMode::ReadOnly;
        let ro_json = serde_json::to_value(&ro_cfg).unwrap();
        assert_eq!(ro_json["compiler_cache"], "read_only");
        let ro_back: RustEnvironmentConfig = serde_json::from_value(ro_json).unwrap();
        assert_eq!(
            ro_back.compiler_cache,
            crate::types::RustCompilerCacheMode::ReadOnly
        );

        // NodeShell rejects `rust`.
        let mut node_with_rust = sample_create_req(vec![]);
        node_with_rust.rust = Some(rust_cfg.clone());
        assert!(node_with_rust.validate(4).is_err());

        // RustShell requires `rust`.
        let mut rust_missing_cfg = sample_create_req(vec![]);
        rust_missing_cfg.profile = EnvironmentProfile::RustShell;
        assert!(rust_missing_cfg.validate(4).is_err());

        // Valid RustShell request passes and serializes profile explicitly.
        let mut rust_ok = sample_create_req(vec![]);
        rust_ok.profile = EnvironmentProfile::RustShell;
        rust_ok.rust = Some(rust_cfg.clone());
        assert!(rust_ok.validate(4).is_ok());
        let rust_json = serde_json::to_value(&rust_ok).unwrap();
        assert_eq!(rust_json["profile"], "rust_shell");

        for selection in ["forge", "forge_or_cargo"] {
            let mut json = rust_json.clone();
            json["rust"]["backend"] = selection.into();
            let mut req: CreateEnvironmentRequest = serde_json::from_value(json).unwrap();
            assert!(req.validate(4).is_ok());
            let wire = Request::CreateEnvironment(req.clone());
            assert!(wire.check_backend_version(ProtocolVersion::new(1, 1)).is_err());
            assert!(wire.check_backend_version(ProtocolVersion::new(1, 2)).is_ok());
            req.rust.as_mut().unwrap().compiler_cache = crate::RustCompilerCacheMode::ReadOnly;
            assert!(req.validate(4).is_err());
        }

        let mut incremental = rust_json;
        incremental["rust"]["warm_seed"] = serde_json::json!({
            "seed_id": "rseed_0123456789abcdef",
            "build_settings": {"cargo_profile": "dev", "target": "x86_64-unknown-linux-gnu", "incremental": true}
        });
        let request = Request::CreateEnvironment(serde_json::from_value(incremental).unwrap());
        assert!(request.check_backend_version(ProtocolVersion::new(1, 2)).is_err());
        assert!(request.check_backend_version(ProtocolVersion::new(1, 3)).is_ok());

        // Invalid toolchain string fails validation.
        let mut bad_tc = rust_ok;
        let mut bad_cfg = rust_cfg;
        bad_cfg.toolchain = Some("1.100/bad".to_string());
        bad_tc.rust = Some(bad_cfg);
        assert!(bad_tc.validate(4).is_err());
    }

    #[test]
    fn development_create_is_strict_and_fingerprints_project_scope() {
        let create = sample_create_req(vec![]);
        let mut params = CreateDevelopmentEnvironmentRequest {
            create: create.clone(),
            project_id: ProjectId::parse("project-a").unwrap(),
        };
        let request = Request::CreateDevelopmentEnvironment(params.clone());
        assert_eq!(request.operation_id(), Some(&create.operation_id));
        let fingerprint = request.canonical_fingerprint();
        assert_ne!(
            fingerprint,
            Request::CreateEnvironment(create).canonical_fingerprint()
        );
        params.project_id = ProjectId::parse("project-b").unwrap();
        assert_ne!(
            fingerprint,
            Request::CreateDevelopmentEnvironment(params).canonical_fingerprint()
        );

        let mut wire = serde_json::to_value(&request).unwrap();
        assert_eq!(wire["method"], "create_development_environment");
        assert_eq!(wire["params"]["project_id"], "project-a");
        assert_eq!(
            serde_json::from_value::<Request>(wire.clone()).unwrap(),
            request
        );
        wire["params"]["host_bind_mount"] = serde_json::json!("/tmp/project");
        assert!(serde_json::from_value::<Request>(wire).is_err());
    }

    #[test]
    fn create_env_validates_declared_service_bounds_and_uniqueness() {
        let valid = sample_create_req(vec![
            DeclaredService {
                name: "web".to_string(),
                internal_port: 3000,
            },
            DeclaredService {
                name: "halfclose".to_string(),
                internal_port: 3001,
            },
        ]);
        assert!(valid.validate(2).is_ok());
        assert!(valid.validate(1).is_err());

        let dup_name = sample_create_req(vec![
            DeclaredService {
                name: "web".to_string(),
                internal_port: 3000,
            },
            DeclaredService {
                name: "web".to_string(),
                internal_port: 3001,
            },
        ]);
        assert!(dup_name.validate(4).is_err());

        let dup_port = sample_create_req(vec![
            DeclaredService {
                name: "web".to_string(),
                internal_port: 3000,
            },
            DeclaredService {
                name: "api".to_string(),
                internal_port: 3000,
            },
        ]);
        assert!(dup_port.validate(4).is_err());

        let zero_port = sample_create_req(vec![DeclaredService {
            name: "web".to_string(),
            internal_port: 0,
        }]);
        assert!(zero_port.validate(4).is_err());

        let bad_name = sample_create_req(vec![DeclaredService {
            name: "web/host".to_string(),
            internal_port: 3000,
        }]);
        assert!(bad_name.validate(4).is_err());
    }

    #[test]
    fn open_service_stream_rejects_invalid_target_and_arbitrary_upstream_fields() {
        let env_id = EnvironmentId::parse("env_0123456789abcdef").unwrap();

        let zero_gen = OpenServiceStreamRequest {
            env_id: env_id.clone(),
            expected_generation: RunGeneration::NEVER_STARTED,
            internal_port: 3000,
        };
        assert!(zero_gen.validate().is_err());

        let zero_port = OpenServiceStreamRequest {
            env_id,
            expected_generation: RunGeneration::new(1),
            internal_port: 0,
        };
        assert!(zero_port.validate().is_err());

        for field in ["host", "addr", "ip", "url", "target"] {
            let payload = format!(
                r#"{{"env_id":"env_0123456789abcdef","expected_generation":1,"internal_port":3000,"{field}":"127.0.0.1"}}"#
            );
            assert!(
                serde_json::from_str::<OpenServiceStreamRequest>(&payload).is_err(),
                "expected unknown field '{field}' to be rejected"
            );
        }
    }
}
