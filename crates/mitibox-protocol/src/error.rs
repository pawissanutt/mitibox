use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::ids::OperationId;

/// Validation error for protocol fields and identifiers.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum ValidationError {
    #[error("invalid {kind}: {reason}")]
    InvalidId { kind: &'static str, reason: String },

    #[error("invalid field '{field}': {reason}")]
    OutOfBounds { field: &'static str, reason: String },
}

/// Stable, typed failure codes returned over the MitiBox API.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// Client and server protocol versions are incompatible.
    ProtocolVersionMismatch,
    /// Requested operation requires a capability the active runtime/daemon does not support.
    UnsupportedCapability,
    /// Request parameters failed schema or semantic validation.
    InvalidRequest,
    /// Wire frame exceeded configured payload limits.
    FrameTooLarge,
    /// Wire frame header or JSON payload was malformed.
    MalformedFrame,
    /// Connecting Unix peer failed same-user credential verification.
    UnauthorizedPeer,
    /// Target environment, snapshot, shell, or operation was not found.
    NotFound,
    /// Resource or state conflict (e.g., environment still running during delete).
    Conflict,
    /// Supplied `expected_generation` does not match the environment's current run generation.
    StaleGeneration,
    /// Same `OperationId` was reused with different request parameters.
    DuplicateOperationConflict,
    /// Requested lifecycle state transition is invalid for the current environment state.
    InvalidStateTransition,
    /// Request exceeds daemon capacity or resource profile limits.
    ResourceLimitExceeded,
    /// Snapshot archive failed format, digest, path, link, type, or size validation.
    SnapshotInvalid,
    /// Interactive shell could not be opened or attached.
    ShellUnavailable,
    /// Previously active interactive shell disappeared or terminated unexpectedly.
    ShellLost,
    /// Another writer currently owns the target interactive shell.
    WriterConflict,
    /// Internal service cannot be reached because the environment or connector is unavailable.
    ServiceUnavailable,
    /// Internal port inside the running environment refused the connection (not listening).
    ServiceNotListening,
    /// Operation or stream was explicitly cancelled.
    Cancelled,
    /// Operation or handshake timed out.
    Timeout,
    /// Runtime backend is unavailable or failed preflight checks.
    RuntimeUnavailable,
    /// Unclassified internal daemon failure (never leaks runtime handles).
    Internal,
}

impl ErrorCode {
    /// Default retryability hint for clients.
    pub const fn default_retryable(self) -> bool {
        matches!(
            self,
            Self::Timeout | Self::RuntimeUnavailable | Self::ServiceUnavailable
        )
    }
}

/// Structured wire error returned by the daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiError {
    pub code: ErrorCode,
    pub message: String,
    pub retryable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub operation_id: Option<OperationId>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub details: BTreeMap<String, String>,
}

impl ApiError {
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            retryable: code.default_retryable(),
            operation_id: None,
            details: BTreeMap::new(),
        }
    }

    pub fn with_retryable(mut self, retryable: bool) -> Self {
        self.retryable = retryable;
        self
    }

    pub fn with_operation_id(mut self, op_id: OperationId) -> Self {
        self.operation_id = Some(op_id);
        self
    }

    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }

    pub fn unsupported_capability(capability: impl fmt::Display, reason: impl Into<String>) -> Self {
        let reason_str = reason.into();
        Self::new(
            ErrorCode::UnsupportedCapability,
            format!("capability '{capability}' is not supported: {reason_str}"),
        )
        .with_detail("capability", capability.to_string())
        .with_detail("reason", reason_str)
    }
}

impl fmt::Display for ApiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}: {}", self.code, self.message)
    }
}

impl std::error::Error for ApiError {}

impl From<ValidationError> for ApiError {
    fn from(err: ValidationError) -> Self {
        Self::new(ErrorCode::InvalidRequest, err.to_string())
    }
}
