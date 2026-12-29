//! Versioned local API contract for MitiBox.
//!
//! This crate is intentionally independent of any container runtime (such as Podman)
//! and any higher-level orchestrator (such as Kithyard). Downstream clients can pin
//! this crate or `mitibox-client` to speak the versioned Unix-socket protocol.

pub mod error;
pub mod frame;
pub mod ids;
pub mod messages;
pub mod snapshots;
pub mod storage;
pub mod types;
pub mod version;

pub use error::{ApiError, ErrorCode, ValidationError};
pub use frame::{
    Frame, FrameError, FrameHeader, FrameLimits, FrameType, CONTROL_STREAM_ID, FRAME_HEADER_LEN,
    MAX_FRAME_PAYLOAD_BYTES,
};
pub use ids::{
    EnvironmentId, OperationId, ProjectId, RunGeneration, RustDepBundleId, RustWarmSeedId,
    ServiceStreamId, ShellId, SnapshotDigest, SnapshotId, TrustBoundaryId,
};
pub use messages::{
    CancelOperationResponse, CreateDevelopmentEnvironmentRequest, CreateEnvironmentRequest,
    CreateEnvironmentResponse, DeleteEnvironmentResponse, HelloRequest, ImportSnapshotRequest,
    ImportSnapshotResponse, ImportSnapshotUploadReady, OpenServiceStreamRequest,
    OpenServiceStreamResponse, OpenShellRequest, OpenShellResponse, Request, RequestEnvelope,
    Response, ResponseEnvelope, RustCacheCleanupRequest, RustCacheCleanupResponse,
    RustCacheStatusRequest, ServerHello,
};
pub use snapshots::{
    SnapshotCleanupRequest, SnapshotCleanupResponse, SnapshotInventory, SnapshotItem,
    SnapshotProtection,
};
pub use storage::{
    RustStorageMode, RustStoragePreflightReport, RustStoragePreflightRequest, StorageBudget,
    StoragePeaks, StoragePreset, StorageVerdict,
};
pub use types::{
    Capability, CapabilitySet, CowMechanism, DaemonLimits, DaemonStatus, DeclaredService,
    DevelopmentMode, DevelopmentReport, DevelopmentTimings, EnvironmentDetail, EnvironmentProfile,
    EnvironmentState, EnvironmentSummary, NetworkMode, ResourceEnforcement, ResourceProfile,
    RuntimeHealth, RustBackendReport, RustBuildBackend, RustCacheBudgetConfig,
    RustCacheCleanupMode, RustCacheEntryHealth,
    RustCacheEntrySummary, RustCacheProjectUsage, RustCacheReclaimedEntry,
    RustCacheReservationSummary, RustCacheReuseSummary, RustCacheSkippedEntry,
    RustCacheStatusReport, RustCacheStoreKind, RustCacheStoreStatus, RustCompilerCacheMode,
    RustCompilerReuseReport, RustDependencyReuseReport, RustEnvironmentConfig,
    RustEnvironmentStatus, RustInternalPaths, RustWarmBuildSettings, RustWarmSeedConfig,
    RustWarmSeedMode, RustWarmSeedOutcome, RustWarmSeedReport, ServiceInfo, ServiceStatus,
    ShellCloseReason, ShellMode, ShellSignal, SnapshotFormat, SnapshotLimits, SnapshotMetadata,
    UnsupportedCapability,
};
pub use version::{
    negotiate_version, ProtocolVersion, MIN_SUPPORTED_MINOR, PROTOCOL_MAJOR, PROTOCOL_MINOR,
    PROTOCOL_VERSION,
};
