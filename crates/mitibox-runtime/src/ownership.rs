//! Private runtime ownership identifiers and verification types.
//!
//! These identifiers are strictly internal to `mitibox-runtime` and `mitibox-daemon`.
//! They MUST NEVER be serialized onto the public client wire protocol (`mitibox-protocol`).

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::str::FromStr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use mitibox_protocol::{EnvironmentId, RunGeneration, ValidationError};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

static FALLBACK_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Generate 32 lowercase hex characters from 16 bytes of entropy (`/dev/urandom`), falling back
/// to a SHA-256 hash of pid, monotonic counter, and monotonic/wall timestamp if unavailable.
pub fn generate_random_hex_16() -> String {
    let mut buf = [0u8; 16];
    if let Ok(mut f) = File::open("/dev/urandom") {
        if f.read_exact(&mut buf).is_ok() {
            return hex::encode(buf);
        }
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = FALLBACK_COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let digest = Sha256::digest(format!("mitibox-fallback-{pid}-{seq}-{nanos}").as_bytes());
    hex::encode(&digest[..16])
}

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

macro_rules! define_ownership_id {
    ($name:ident, $prefix:literal, $min:literal, $max:literal, $doc:literal) => {
        #[doc = $doc]
        #[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
        pub struct $name(String);

        impl $name {
            pub const PREFIX: &'static str = $prefix;

            pub fn generate() -> Self {
                Self(format!("{}{}", $prefix, generate_random_hex_16()))
            }

            pub fn parse(value: impl Into<String>) -> Result<Self, ValidationError> {
                let s = value.into();
                validate_prefixed_hex(&s, $prefix, $min, $max, stringify!($name))?;
                Ok(Self(s))
            }

            pub fn as_str(&self) -> &str {
                &self.0
            }

            pub fn hex_suffix(&self) -> &str {
                self.0
                    .strip_prefix($prefix)
                    .expect("ownership id always carries its prefix")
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

define_ownership_id!(
    RuntimeInstanceId,
    "inst_",
    16,
    64,
    "Unique identifier of a daemon state-store instance (`inst_<16..=64 lowercase hex>`)."
);

define_ownership_id!(
    OwnershipToken,
    "own_",
    16,
    64,
    "Per-run cryptographic ownership token embedded in container labels (`own_<16..=64 lowercase hex>`)."
);

define_ownership_id!(
    StorageToken,
    "stor_",
    16,
    64,
    "Per-environment storage ownership token stored outside container mounts (`stor_<16..=64 lowercase hex>`)."
);

/// Durable ownership record binding private environment storage to one daemon instance and UID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageOwnership {
    pub instance_id: RuntimeInstanceId,
    pub env_id: EnvironmentId,
    pub storage_token: StorageToken,
    pub owner_uid: u32,
}

/// Durable ownership record binding a specific container run generation to one daemon instance.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunOwnership {
    pub instance_id: RuntimeInstanceId,
    pub env_id: EnvironmentId,
    pub generation: RunGeneration,
    pub ownership_token: OwnershipToken,
    pub owner_uid: u32,
    pub container_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub container_id: Option<String>,
}

impl RunOwnership {
    /// Deterministic unique container name scoped by environment ID, generation, and token prefix.
    pub fn container_name_for(
        env_id: &EnvironmentId,
        generation: RunGeneration,
        token: &OwnershipToken,
    ) -> String {
        let suffix = &token.hex_suffix()[..8];
        format!("mitibox-{}-g{}-{}", env_id.as_str(), generation.value(), suffix)
    }

    /// Construct a new `RunOwnership` with a freshly generated token and matching container name.
    pub fn new(
        instance_id: RuntimeInstanceId,
        env_id: EnvironmentId,
        generation: RunGeneration,
        owner_uid: u32,
    ) -> Self {
        let ownership_token = OwnershipToken::generate();
        let container_name = Self::container_name_for(&env_id, generation, &ownership_token);
        Self {
            instance_id,
            env_id,
            generation,
            ownership_token,
            owner_uid,
            container_name,
            container_id: None,
        }
    }

    /// Verify that an observed runtime container matches every recorded ownership attribute.
    ///
    /// A running container or matching name alone is never sufficient proof of ownership.
    pub fn matches(&self, observed: &ObservedContainer) -> bool {
        if !observed.managed_label {
            return false;
        }
        if observed.instance_id.as_deref() != Some(self.instance_id.as_str()) {
            return false;
        }
        if observed.env_id.as_deref() != Some(self.env_id.as_str()) {
            return false;
        }
        if observed.generation != Some(self.generation) {
            return false;
        }
        if observed.ownership_token.as_deref() != Some(self.ownership_token.as_str()) {
            return false;
        }
        if observed.owner_uid != Some(self.owner_uid) {
            return false;
        }
        if observed.container_name != self.container_name {
            return false;
        }
        if let Some(ref cid) = self.container_id {
            if observed.container_id != *cid {
                return false;
            }
        }
        true
    }
}

/// Normalized runtime state of an observed container.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ContainerRunState {
    Created,
    Running,
    Exited,
    Dead,
    Other,
}

/// Snapshot of a container observed from the local runtime backend.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedContainer {
    pub container_id: String,
    pub container_name: String,
    pub state: ContainerRunState,
    pub managed_label: bool,
    pub instance_id: Option<String>,
    pub env_id: Option<String>,
    pub generation: Option<RunGeneration>,
    pub ownership_token: Option<String>,
    pub owner_uid: Option<u32>,
}

/// Return `true` if `observed` claims or appears connected to `env_id` (even if its ownership
/// labels are missing, forged, or mismatched). Unrelated containers return `false`.
pub fn container_relates_to_env(
    env_id: &EnvironmentId,
    expected_container_id: Option<&str>,
    observed: &ObservedContainer,
) -> bool {
    if observed.env_id.as_deref() == Some(env_id.as_str()) {
        return true;
    }
    let prefix = format!("mitibox-{}-", env_id.as_str());
    let exact = format!("mitibox-{}", env_id.as_str());
    if observed.container_name.starts_with(&prefix) || observed.container_name == exact {
        return true;
    }
    if let Some(cid) = expected_container_id {
        if observed.container_id == cid {
            return true;
        }
    }
    false
}

/// Result of inspecting private host storage for an environment without following symlinks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StorageInspection {
    Absent,
    StagingOnly,
    VerifiedOwned,
    Ambiguous { reason: String },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_env_id() -> EnvironmentId {
        EnvironmentId::parse("env_0123456789abcdef").unwrap()
    }

    fn make_matching_observed(run: &RunOwnership) -> ObservedContainer {
        ObservedContainer {
            container_id: run
                .container_id
                .clone()
                .unwrap_or_else(|| "a".repeat(64)),
            container_name: run.container_name.clone(),
            state: ContainerRunState::Running,
            managed_label: true,
            instance_id: Some(run.instance_id.as_str().to_string()),
            env_id: Some(run.env_id.as_str().to_string()),
            generation: Some(run.generation),
            ownership_token: Some(run.ownership_token.as_str().to_string()),
            owner_uid: Some(run.owner_uid),
        }
    }

    #[test]
    fn ownership_ids_generate_and_validate() {
        let inst = RuntimeInstanceId::generate();
        let own = OwnershipToken::generate();
        let stor = StorageToken::generate();
        assert_eq!(RuntimeInstanceId::parse(inst.as_str()).unwrap(), inst);
        assert_eq!(OwnershipToken::parse(own.as_str()).unwrap(), own);
        assert_eq!(StorageToken::parse(stor.as_str()).unwrap(), stor);
        assert!(RuntimeInstanceId::parse("own_0123456789abcdef").is_err());
        assert!(OwnershipToken::parse("own_INVALIDHEX000000").is_err());
        assert!(StorageToken::parse("stor_short").is_err());
    }

    #[test]
    fn run_ownership_matches_only_when_every_field_agrees() {
        let mut run = RunOwnership::new(
            RuntimeInstanceId::generate(),
            sample_env_id(),
            RunGeneration::new(2),
            1000,
        );
        run.container_id = Some("b".repeat(64));

        let valid = make_matching_observed(&run);
        assert!(run.matches(&valid));

        let mut bad = valid.clone();
        bad.managed_label = false;
        assert!(!run.matches(&bad));

        let mut bad = valid.clone();
        bad.instance_id = Some(RuntimeInstanceId::generate().as_str().to_string());
        assert!(!run.matches(&bad));

        let mut bad = valid.clone();
        bad.env_id = Some("env_fedcba9876543210".to_string());
        assert!(!run.matches(&bad));

        let mut bad = valid.clone();
        bad.generation = Some(RunGeneration::new(1));
        assert!(!run.matches(&bad));

        let mut bad = valid.clone();
        bad.ownership_token = Some(OwnershipToken::generate().as_str().to_string());
        assert!(!run.matches(&bad));

        let mut bad = valid.clone();
        bad.owner_uid = Some(1001);
        assert!(!run.matches(&bad));

        let mut bad = valid.clone();
        bad.container_name = "mitibox-other".to_string();
        assert!(!run.matches(&bad));

        let mut bad = valid.clone();
        bad.container_id = "c".repeat(64);
        assert!(!run.matches(&bad));
    }

    #[test]
    fn container_relates_to_env_ignores_unrelated_containers() {
        let env_id = sample_env_id();
        let unrelated = ObservedContainer {
            container_id: "d".repeat(64),
            container_name: "my-postgres-db".to_string(),
            state: ContainerRunState::Running,
            managed_label: false,
            instance_id: None,
            env_id: None,
            generation: None,
            ownership_token: None,
            owner_uid: None,
        };
        assert!(!container_relates_to_env(&env_id, None, &unrelated));
        assert!(!container_relates_to_env(
            &env_id,
            Some(&"e".repeat(64)),
            &unrelated
        ));

        let mut by_label = unrelated.clone();
        by_label.env_id = Some(env_id.as_str().to_string());
        assert!(container_relates_to_env(&env_id, None, &by_label));

        let mut by_name = unrelated.clone();
        by_name.container_name = format!("mitibox-{}-g1-deadbeef", env_id.as_str());
        assert!(container_relates_to_env(&env_id, None, &by_name));

        let mut by_exact_name = unrelated.clone();
        by_exact_name.container_name = format!("mitibox-{}", env_id.as_str());
        assert!(container_relates_to_env(&env_id, None, &by_exact_name));

        let cid = "f".repeat(64);
        let mut by_cid = unrelated;
        by_cid.container_id = cid.clone();
        assert!(container_relates_to_env(&env_id, Some(&cid), &by_cid));
    }
}
