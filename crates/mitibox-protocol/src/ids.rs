use std::fmt;
use std::str::FromStr;

use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use crate::error::ValidationError;

fn validate_prefixed_hex(
    value: &str,
    prefix: &str,
    min_hex: usize,
    max_hex: usize,
    kind: &'static str,
) -> Result<(), ValidationError> {
    let Some(rest) = value.strip_prefix(prefix) else {
        return Err(ValidationError::InvalidId {
            kind,
            reason: format!("must start with '{prefix}'"),
        });
    };
    if rest.len() < min_hex || rest.len() > max_hex {
        return Err(ValidationError::InvalidId {
            kind,
            reason: format!("hex suffix length must be in {min_hex}..={max_hex}"),
        });
    }
    if !rest
        .bytes()
        .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(ValidationError::InvalidId {
            kind,
            reason: "hex suffix must be lowercase ASCII hex digits".to_string(),
        });
    }
    Ok(())
}

macro_rules! define_prefixed_hex_id {
    ($name:ident, $prefix:literal, $min:literal, $max:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            pub const PREFIX: &'static str = $prefix;

            pub fn parse(value: impl Into<String>) -> Result<Self, ValidationError> {
                let s = value.into();
                validate_prefixed_hex(&s, $prefix, $min, $max, stringify!($name))?;
                Ok(Self(s))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = ValidationError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Self::parse(raw).map_err(de::Error::custom)
            }
        }
    };
}

define_prefixed_hex_id!(
    EnvironmentId,
    "env_",
    16,
    64,
    "Opaque daemon-issued environment identifier (`env_<16..=64 lowercase hex>`). Never exposes a Podman container ID or host path."
);

define_prefixed_hex_id!(
    SnapshotId,
    "snap_",
    16,
    64,
    "Opaque daemon-issued snapshot identifier (`snap_<16..=64 lowercase hex>`)."
);

define_prefixed_hex_id!(
    SnapshotDigest,
    "sha256:",
    64,
    64,
    "Content-addressed SHA-256 digest of a bounded snapshot archive (`sha256:<64 lowercase hex>`)."
);

impl SnapshotDigest {
    /// Compute the canonical `sha256:<hex>` digest over raw archive bytes.
    pub fn from_bytes(bytes: &[u8]) -> Self {
        let hex_digest = hex::encode(Sha256::digest(bytes));
        Self(format!("sha256:{hex_digest}"))
    }
}

define_prefixed_hex_id!(
    ShellId,
    "sh_",
    16,
    64,
    "Opaque interactive shell session identifier (`sh_<16..=64 lowercase hex>`)."
);

define_prefixed_hex_id!(
    ServiceStreamId,
    "svc_",
    16,
    64,
    "Opaque internal service stream identifier (`svc_<16..=64 lowercase hex>`)."
);

define_prefixed_hex_id!(
    RustDepBundleId,
    "rdep_",
    16,
    64,
    "Content-addressed immutable Rust dependency bundle identifier (`rdep_<16..=64 lowercase hex>`)."
);

define_prefixed_hex_id!(
    RustWarmSeedId,
    "rseed_",
    16,
    64,
    "Versioned immutable trusted warm Cargo seed identifier (`rseed_<16..=64 lowercase hex>`)."
);

fn validate_scope_id(value: &str, kind: &'static str) -> Result<(), ValidationError> {
    if value.is_empty() || value.len() > 64 {
        return Err(ValidationError::InvalidId {
            kind,
            reason: "length must be 1..=64 bytes".to_string(),
        });
    }
    if value == "." || value == ".." {
        return Err(ValidationError::InvalidId {
            kind,
            reason: "must not be '.' or '..'".to_string(),
        });
    }
    let bytes = value.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return Err(ValidationError::InvalidId {
            kind,
            reason: "must start with lowercase ASCII letter or digit [a-z0-9]".to_string(),
        });
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(ValidationError::InvalidId {
            kind,
            reason: "must contain only lowercase ASCII [a-z0-9._-]".to_string(),
        });
    }
    Ok(())
}

macro_rules! define_scope_id {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn parse(value: impl Into<String>) -> Result<Self, ValidationError> {
                let s = value.into();
                validate_scope_id(&s, stringify!($name))?;
                Ok(Self(s))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = ValidationError;

            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Self::parse(s)
            }
        }

        impl Serialize for $name {
            fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
                serializer.serialize_str(&self.0)
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let raw = String::deserialize(deserializer)?;
                Self::parse(raw).map_err(de::Error::custom)
            }
        }
    };
}

define_scope_id!(
    ProjectId,
    "Authorized project identifier scoping private Rust dependency bundles (`[a-z0-9][a-z0-9._-]{0,63}`)."
);

define_scope_id!(
    TrustBoundaryId,
    "Host-determined trust boundary identifier scoping private Rust dependency bundles (`[a-z0-9][a-z0-9._-]{0,63}`)."
);

/// Strictly monotonic run generation counter for an environment.
///
/// - `0` indicates the environment has never been started.
/// - Each successful `Start` increments the generation by 1 (`>= 1`).
/// - Active shell attachments and internal service streams are bound to an exact generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RunGeneration(u64);

impl RunGeneration {
    pub const NEVER_STARTED: Self = Self(0);

    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    pub const fn value(self) -> u64 {
        self.0
    }

    pub const fn is_started(self) -> bool {
        self.0 > 0
    }

    pub fn next(self) -> Result<Self, ValidationError> {
        self.0
            .checked_add(1)
            .map(Self)
            .ok_or_else(|| ValidationError::OutOfBounds {
                field: "run_generation",
                reason: "generation counter overflow".to_string(),
            })
    }
}

impl fmt::Display for RunGeneration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Client-supplied idempotency key for mutating operations.
///
/// Rules:
/// - Length: 1..=128 ASCII bytes.
/// - Characters: `[A-Za-z0-9._:-]` only (no whitespace, path separators, or control bytes).
/// - Must not be `"."` or `".."`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct OperationId(String);

impl OperationId {
    pub const MAX_LEN: usize = 128;

    pub fn parse(value: impl Into<String>) -> Result<Self, ValidationError> {
        let s = value.into();
        if s.is_empty() || s.len() > Self::MAX_LEN {
            return Err(ValidationError::InvalidId {
                kind: "OperationId",
                reason: format!("length must be 1..={} bytes", Self::MAX_LEN),
            });
        }
        if s == "." || s == ".." {
            return Err(ValidationError::InvalidId {
                kind: "OperationId",
                reason: "must not be '.' or '..'".to_string(),
            });
        }
        if !s.bytes().all(|b| {
            b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-')
        }) {
            return Err(ValidationError::InvalidId {
                kind: "OperationId",
                reason: "only ASCII [A-Za-z0-9._:-] characters are allowed".to_string(),
            });
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for OperationId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl FromStr for OperationId {
    type Err = ValidationError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse(s)
    }
}

impl Serialize for OperationId {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for OperationId {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = String::deserialize(deserializer)?;
        Self::parse(raw).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_environment_id() {
        assert!(EnvironmentId::parse("env_0123456789abcdef").is_ok());
        assert!(EnvironmentId::parse("env_0123456789abcdef0123456789abcdef").is_ok());
        // Reject raw Podman-style 64-hex container ID without opaque prefix
        assert!(EnvironmentId::parse(
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
        )
        .is_err());
        // Reject path traversal and uppercase
        assert!(EnvironmentId::parse("env_../etc/passwd").is_err());
        assert!(EnvironmentId::parse("env_0123456789ABCDEF").is_err());
        assert!(EnvironmentId::parse("env_short").is_err());
    }

    #[test]
    fn validates_operation_id() {
        assert!(OperationId::parse("op:create-1.0_a").is_ok());
        assert!(OperationId::parse("").is_err());
        assert!(OperationId::parse("..").is_err());
        assert!(OperationId::parse("op/with/slash").is_err());
        assert!(OperationId::parse("op with space").is_err());
        assert!(OperationId::parse("a".repeat(129)).is_err());
    }

    #[test]
    fn run_generation_increments() {
        let g0 = RunGeneration::NEVER_STARTED;
        assert!(!g0.is_started());
        let g1 = g0.next().unwrap();
        assert_eq!(g1.value(), 1);
        assert!(g1.is_started());
    }

    #[test]
    fn validates_rust_dep_bundle_and_scope_ids() {
        assert!(RustDepBundleId::parse("rdep_0123456789abcdef").is_ok());
        assert!(RustDepBundleId::parse("rdep_0123456789abcdef0123456789abcdef").is_ok());
        assert!(RustDepBundleId::parse("rdep_short").is_err());
        assert!(RustDepBundleId::parse("rdep_0123456789ABCDEF").is_err());
        assert!(RustDepBundleId::parse("snap_0123456789abcdef").is_err());

        for valid in ["demo-app", "a", "proj_1.0", "0boundary", "local-trusted"] {
            assert!(ProjectId::parse(valid).is_ok(), "project {valid}");
            assert!(TrustBoundaryId::parse(valid).is_ok(), "boundary {valid}");
        }
        for invalid in [
            "",
            ".",
            "..",
            ".hidden",
            "-dash",
            "Upper",
            "a/b",
            "a b",
            "a\\b",
            "a\0b",
        ] {
            assert!(ProjectId::parse(invalid).is_err(), "project {invalid:?}");
            assert!(
                TrustBoundaryId::parse(invalid).is_err(),
                "boundary {invalid:?}"
            );
        }
        assert!(ProjectId::parse("a".repeat(65)).is_err());
        assert!(TrustBoundaryId::parse("a".repeat(65)).is_err());

        assert!(RustWarmSeedId::parse("rseed_0123456789abcdef").is_ok());
        assert!(RustWarmSeedId::parse("rseed_0123456789abcdef0123456789abcdef").is_ok());
        assert!(RustWarmSeedId::parse("rseed_short").is_err());
        assert!(RustWarmSeedId::parse("rseed_0123456789ABCDEF").is_err());
        assert!(RustWarmSeedId::parse("rdep_0123456789abcdef").is_err());
    }
}
