use std::fmt;

use serde::{Deserialize, Serialize};

use crate::error::{ApiError, ErrorCode};

/// Current wire protocol major version.
pub const PROTOCOL_MAJOR: u16 = 1;
/// Current wire protocol minor version.
pub const PROTOCOL_MINOR: u16 = 5;
/// Minimum minor version supported within `PROTOCOL_MAJOR`.
pub const MIN_SUPPORTED_MINOR: u16 = 0;

pub(crate) const RUST_STORAGE_PREFLIGHT_VERSION: ProtocolVersion = ProtocolVersion::new(1, 5);

/// Current protocol version implemented by this crate.
pub const PROTOCOL_VERSION: ProtocolVersion = ProtocolVersion {
    major: PROTOCOL_MAJOR,
    minor: PROTOCOL_MINOR,
};

/// Wire protocol version (`major.minor`).
///
/// Compatibility rules:
/// - `major` versions must match exactly. Breaking wire changes increment `major`.
/// - Within the same `major`, `minor` increments are backwards-compatible additions.
///   The negotiated minor version is `min(client.minor, server.minor)` provided
///   `client.minor >= server_min_minor`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtocolVersion {
    pub major: u16,
    pub minor: u16,
}

impl ProtocolVersion {
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }
}

impl fmt::Display for ProtocolVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// Negotiate the effective wire protocol version between a client and server.
pub fn negotiate_version(
    client: ProtocolVersion,
    server: ProtocolVersion,
    min_supported_minor: u16,
) -> Result<ProtocolVersion, ApiError> {
    if client.major != server.major {
        return Err(ApiError::new(
            ErrorCode::ProtocolVersionMismatch,
            format!(
                "incompatible protocol major version: client={client}, server supports {}.{}-{}",
                server.major, min_supported_minor, server.minor
            ),
        )
        .with_detail("client_version", client.to_string())
        .with_detail("server_version", server.to_string())
        .with_detail(
            "server_min_version",
            ProtocolVersion::new(server.major, min_supported_minor).to_string(),
        ));
    }

    if client.minor < min_supported_minor {
        return Err(ApiError::new(
            ErrorCode::ProtocolVersionMismatch,
            format!(
                "client minor version {client} is older than server minimum {}.{}",
                server.major, min_supported_minor
            ),
        )
        .with_detail("client_version", client.to_string())
        .with_detail("server_version", server.to_string())
        .with_detail(
            "server_min_version",
            ProtocolVersion::new(server.major, min_supported_minor).to_string(),
        ));
    }

    Ok(ProtocolVersion::new(
        server.major,
        client.minor.min(server.minor),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiates_matching_major() {
        let negotiated = negotiate_version(
            ProtocolVersion::new(1, 0),
            ProtocolVersion::new(1, 2),
            0,
        )
        .unwrap();
        assert_eq!(negotiated, ProtocolVersion::new(1, 0));

        let newer_client = negotiate_version(
            ProtocolVersion::new(1, 4),
            ProtocolVersion::new(1, 2),
            0,
        )
        .unwrap();
        assert_eq!(newer_client, ProtocolVersion::new(1, 2));
    }

    #[test]
    fn rejects_major_mismatch() {
        let err = negotiate_version(
            ProtocolVersion::new(2, 0),
            ProtocolVersion::new(1, 0),
            0,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::ProtocolVersionMismatch);
        assert_eq!(err.details.get("client_version").map(String::as_str), Some("2.0"));
        assert_eq!(err.details.get("server_version").map(String::as_str), Some("1.0"));
    }

    #[test]
    fn rejects_too_old_minor() {
        let err = negotiate_version(
            ProtocolVersion::new(1, 0),
            ProtocolVersion::new(1, 2),
            1,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::ProtocolVersionMismatch);
    }
}
