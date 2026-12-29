use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::error::{ApiError, ErrorCode, ValidationError};
use crate::ids::{
    EnvironmentId, ProjectId, RunGeneration, RustDepBundleId, RustWarmSeedId, SnapshotDigest,
    SnapshotId, TrustBoundaryId,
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
    /// Opt-in versioned immutable trusted warm Cargo build seeds cloned via copy-on-write.
    RustWarmSeedV1,
    /// Bounded Rust cache storage governance, status accounting, active pin protection, and safe cleanup.
    RustCacheManagementV1,
    /// Opt-in trusted development environment creation (protocol 1.1 and later).
    TrustedDevelopmentV1,
    /// Per-environment Rust build backend selection (protocol 1.2 and later).
    RustBuildBackendV1,
    /// Snapshot inventory and confirmed cleanup (protocol 1.4 and later).
    SnapshotManagementV1,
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
        Capability::RustWarmSeedV1,
        Capability::RustCacheManagementV1,
        Capability::TrustedDevelopmentV1,
        Capability::RustBuildBackendV1,
        Capability::SnapshotManagementV1,
    ];

    /// Whether the capability is defined by the negotiated v1 protocol version.
    pub const fn is_defined_in(self, version: ProtocolVersion) -> bool {
        match self {
            Self::LifecycleV1
            | Self::SnapshotImportV1
            | Self::ShellAttachV1
            | Self::ServiceStreamV1
            | Self::StreamCancellationV1
            | Self::RustOfflineDepsV1
            | Self::RustCompilerCacheV1
            | Self::RustWarmSeedV1
            | Self::RustCacheManagementV1 => true,
            Self::TrustedDevelopmentV1 => version.minor >= 1,
            Self::RustBuildBackendV1 => version.minor >= 2,
            Self::SnapshotManagementV1 => version.minor >= 4,
        }
    }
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
            Self::RustWarmSeedV1 => "rust_warm_seed_v1",
            Self::RustCacheManagementV1 => "rust_cache_management_v1",
            Self::TrustedDevelopmentV1 => "trusted_development_v1",
            Self::RustBuildBackendV1 => "rust_build_backend_v1",
            Self::SnapshotManagementV1 => "snapshot_management_v1",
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

/// Behavior when a requested warm Cargo seed is incompatible or CoW storage is unsupported.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RustWarmSeedMode {
    /// Report the reason and fall back to a safe private build with an empty target.
    #[default]
    FallbackToPrivate,
    /// Refuse environment creation if the warm seed cannot be cloned safely with CoW.
    Require,
}

/// Supported copy-on-write cloning mechanism (never writable hard links).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CowMechanism {
    Reflink,
    KernelOverlay,
}

/// Outcome of requesting a warm Cargo build seed for a new environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RustWarmSeedOutcome {
    Cloned,
    FallbackPrivate,
}

fn is_forbidden_build_env_key(key: &str) -> bool {
    const EXACT: &[&str] = &[
        "HOME",
        "USER",
        "LOGNAME",
        "PATH",
        "SHELL",
        "TMPDIR",
        "CARGO_HOME",
        "CARGO_TARGET_DIR",
        "RUSTUP_HOME",
        "RUSTUP_TOOLCHAIN",
        "CARGO_NET_OFFLINE",
        "RUSTFLAGS",
        "CARGO_ENCODED_RUSTFLAGS",
        "RUSTC_WRAPPER",
        "RUSTC_WORKSPACE_WRAPPER",
        "MITIBOX_RUST_CACHE_SOCK",
        "MITIBOX_RUST_CACHE_ROLE",
        "MITIBOX_RUST_DEPS_DIR",
    ];
    if EXACT.contains(&key) {
        return true;
    }
    const PREFIXES: &[&str] = &[
        "SSH_",
        "AWS_",
        "GITHUB_",
        "GIT_",
        "CARGO_REGISTRY_",
        "CARGO_REGISTRIES_",
    ];
    if PREFIXES.iter().any(|p| key.starts_with(p)) {
        return true;
    }
    const SUBSTRINGS: &[&str] = &[
        "SECRET",
        "TOKEN",
        "PASSWORD",
        "PASSWD",
        "CREDENTIAL",
        "PRIVATE_KEY",
        "API_KEY",
        "AUTH",
    ];
    SUBSTRINGS.iter().any(|s| key.contains(s))
}

/// Explicit build settings pinned to a warm Cargo seed and validated before cloning.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustWarmBuildSettings {
    /// None leaves the profile in control; an explicit value sets CARGO_INCREMENTAL.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incremental: Option<bool>,
    pub cargo_profile: String,
    pub target: String,
    #[serde(default)]
    pub features: Vec<String>,
    #[serde(default)]
    pub all_features: bool,
    #[serde(default)]
    pub no_default_features: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rustflags: Option<String>,
    #[serde(default)]
    pub cargo_args: Vec<String>,
    #[serde(default)]
    pub build_env: BTreeMap<String, String>,
}

impl RustWarmBuildSettings {
    pub fn default_for_target(target: impl Into<String>) -> Self {
        Self {
            incremental: None,
            cargo_profile: "dev".to_string(),
            target: target.into(),
            features: Vec::new(),
            all_features: false,
            no_default_features: false,
            rustflags: None,
            cargo_args: vec![
                "build".to_string(),
                "--offline".to_string(),
                "--locked".to_string(),
            ],
            build_env: BTreeMap::new(),
        }
    }

    /// Before protocol 1.3 Cargo seeds could pin this through the build environment.
    pub fn incremental_override(&self) -> Option<bool> {
        self.incremental.or_else(|| self.build_env.get("CARGO_INCREMENTAL").map(|v| v == "1"))
    }

    /// Return a canonicalized copy with deduplicated sorted features and default `cargo_args` if empty.
    pub fn canonicalized(&self) -> Self {
        let mut features = self.features.clone();
        features.sort();
        features.dedup();
        let cargo_args = if self.cargo_args.is_empty() {
            vec![
                "build".to_string(),
                "--offline".to_string(),
                "--locked".to_string(),
            ]
        } else {
            self.cargo_args.clone()
        };
        Self {
            incremental: self.incremental,
            cargo_profile: self.cargo_profile.clone(),
            target: self.target.clone(),
            features,
            all_features: self.all_features,
            no_default_features: self.no_default_features,
            rustflags: self.rustflags.clone(),
            cargo_args,
            build_env: self.build_env.clone(),
        }
    }

    /// Compute the deterministic SHA-256 digest of the canonicalized build settings.
    pub fn canonical_sha256(&self) -> SnapshotDigest {
        let encoded = serde_json::to_vec(&self.canonicalized())
            .expect("RustWarmBuildSettings serialization is infallible");
        let hex_digest = hex::encode(Sha256::digest(&encoded));
        SnapshotDigest::parse(format!("sha256:{hex_digest}"))
            .expect("sha256 hex digest always matches format")
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.cargo_profile.is_empty() || self.cargo_profile.len() > 64 {
            return Err(ValidationError::OutOfBounds {
                field: "warm_seed.build_settings.cargo_profile",
                reason: "length must be 1..=64 bytes".to_string(),
            });
        }
        if !self
            .cargo_profile
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        {
            return Err(ValidationError::OutOfBounds {
                field: "warm_seed.build_settings.cargo_profile",
                reason: "must contain only ASCII [A-Za-z0-9_-]".to_string(),
            });
        }
        validate_rust_ident_field("warm_seed.build_settings.target", &self.target)?;
        if self.features.len() > 64 {
            return Err(ValidationError::OutOfBounds {
                field: "warm_seed.build_settings.features",
                reason: "at most 64 features are permitted".to_string(),
            });
        }
        for feat in &self.features {
            if feat.is_empty() || feat.len() > 128 {
                return Err(ValidationError::OutOfBounds {
                    field: "warm_seed.build_settings.features",
                    reason: "feature length must be 1..=128 bytes".to_string(),
                });
            }
            if !feat
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'))
            {
                return Err(ValidationError::OutOfBounds {
                    field: "warm_seed.build_settings.features",
                    reason: format!("invalid feature name '{feat}'"),
                });
            }
        }
        if let Some(ref flags) = self.rustflags {
            if flags.len() > 1024 {
                return Err(ValidationError::OutOfBounds {
                    field: "warm_seed.build_settings.rustflags",
                    reason: "length must be <= 1024 bytes".to_string(),
                });
            }
            if flags.bytes().any(|b| b.is_ascii_control()) {
                return Err(ValidationError::OutOfBounds {
                    field: "warm_seed.build_settings.rustflags",
                    reason: "must not contain control characters or newlines".to_string(),
                });
            }
        }
        if self.cargo_args.len() > 32 {
            return Err(ValidationError::OutOfBounds {
                field: "warm_seed.build_settings.cargo_args",
                reason: "at most 32 cargo_args are permitted".to_string(),
            });
        }
        if !self.cargo_args.is_empty() {
            let first = self.cargo_args[0].as_str();
            if !matches!(first, "build" | "check" | "test" | "bench") {
                return Err(ValidationError::OutOfBounds {
                    field: "warm_seed.build_settings.cargo_args",
                    reason: format!(
                        "first cargo arg must be one of build|check|test|bench (got '{first}')"
                    ),
                });
            }
            for arg in &self.cargo_args {
                if arg.is_empty() || arg.len() > 256 || arg.bytes().any(|b| b.is_ascii_control()) {
                    return Err(ValidationError::OutOfBounds {
                        field: "warm_seed.build_settings.cargo_args",
                        reason: "cargo arg is empty, too long, or contains control characters"
                            .to_string(),
                    });
                }
                if arg == "--target-dir"
                    || arg.starts_with("--target-dir=")
                    || arg == "--manifest-path"
                    || arg.starts_with("--manifest-path=")
                    || arg == "--config"
                    || arg.starts_with("--config=")
                    || arg == "-Z"
                    || arg.starts_with("-Z")
                    || arg == "--offline=false"
                    || arg == "--frozen=false"
                {
                    return Err(ValidationError::OutOfBounds {
                        field: "warm_seed.build_settings.cargo_args",
                        reason: format!("forbidden cargo argument '{arg}'"),
                    });
                }
                if arg.contains("..") {
                    return Err(ValidationError::OutOfBounds {
                        field: "warm_seed.build_settings.cargo_args",
                        reason: "cargo arguments must not contain '..' path traversal".to_string(),
                    });
                }
            }
        }
        if self.incremental.is_some() && self.build_env.contains_key("CARGO_INCREMENTAL") {
            return Err(ValidationError::OutOfBounds {
                field: "warm_seed.build_settings.incremental",
                reason: "Set incremental mode only once, not also through CARGO_INCREMENTAL".into(),
            });
        }
        if self.build_env.len() > 32 {
            return Err(ValidationError::OutOfBounds {
                field: "warm_seed.build_settings.build_env",
                reason: "at most 32 build_env entries are permitted".to_string(),
            });
        }
        for (key, val) in &self.build_env {
            if key.is_empty() || key.len() > 64 {
                return Err(ValidationError::OutOfBounds {
                    field: "warm_seed.build_settings.build_env",
                    reason: "env key length must be 1..=64 bytes".to_string(),
                });
            }
            if !key
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
                || key.as_bytes()[0].is_ascii_digit()
            {
                return Err(ValidationError::OutOfBounds {
                    field: "warm_seed.build_settings.build_env",
                    reason: format!("env key '{key}' must match [A-Z_][A-Z0-9_]*"),
                });
            }
            if is_forbidden_build_env_key(key) {
                return Err(ValidationError::OutOfBounds {
                    field: "warm_seed.build_settings.build_env",
                    reason: format!("env key '{key}' is reserved or secret-like and forbidden"),
                });
            }
            if val.len() > 512 || val.bytes().any(|b| b == 0 || b == b'\n' || b == b'\r') {
                return Err(ValidationError::OutOfBounds {
                    field: "warm_seed.build_settings.build_env",
                    reason: format!("env value for '{key}' is too long or contains NUL/newlines"),
                });
            }
        }
        Ok(())
    }
}

/// Request configuration for cloning a trusted warm Cargo seed into a private CoW environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustWarmSeedConfig {
    pub seed_id: RustWarmSeedId,
    #[serde(default)]
    pub mode: RustWarmSeedMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_base_snapshot_digest: Option<SnapshotDigest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_base_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub build_settings: Option<RustWarmBuildSettings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub require_cow_mechanism: Option<CowMechanism>,
}

impl RustWarmSeedConfig {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if let Some(ref rev) = self.expected_base_revision {
            if rev.is_empty() || rev.len() > 128 {
                return Err(ValidationError::OutOfBounds {
                    field: "warm_seed.expected_base_revision",
                    reason: "length must be 1..=128 bytes".to_string(),
                });
            }
            if !rev.bytes().all(|b| {
                b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-')
            }) {
                return Err(ValidationError::OutOfBounds {
                    field: "warm_seed.expected_base_revision",
                    reason: "must contain only ASCII [A-Za-z0-9._:/-]".to_string(),
                });
            }
        }
        if let Some(ref settings) = self.build_settings {
            settings.validate()?;
        }
        Ok(())
    }
}

/// Diagnostic report describing warm Cargo seed cloning or safe fallback behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustWarmSeedReport {
    /// Time spent validating and materializing the selected seed or cold fallback.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restore_us: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub incremental: Option<bool>,
    pub seed_id: RustWarmSeedId,
    pub schema_version: u32,
    pub outcome: RustWarmSeedOutcome,
    pub mode: RustWarmSeedMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cow_mechanism: Option<CowMechanism>,
    pub backing_filesystem: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_snapshot_digest: Option<SnapshotDigest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_revision: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fallback_detail: Option<String>,
    pub unchanged_files: u32,
    pub modified_files: u32,
    pub added_files: u32,
    pub deleted_files: u32,
    pub seed_logical_bytes: u64,
    pub seed_allocated_bytes: u64,
    pub clone_initial_allocated_bytes: u64,
    pub private_target_verified: bool,
}

/// A fallback is a creation-time choice, never a retry of a failed project build.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RustBuildBackend {
    #[default]
    Cargo,
    Forge,
    ForgeOrCargo,
}

impl RustBuildBackend {
    pub fn is_cargo(&self) -> bool {
        matches!(self, Self::Cargo)
    }
}

/// Resolved once per environment. `active` is either Cargo (LLVM) or Forge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustBackendReport {
    pub requested: RustBuildBackend,
    pub active: RustBuildBackend,
    pub toolchain: String,
    pub rustc_release: String,
    pub rustc_commit_hash: String,
    pub cargo_version: String,
    pub target: String,
    pub forge_version: Option<String>,
    pub forge_sha256: Option<String>,
    pub backend_sha256: Option<String>,
    /// None when plain Cargo was requested and Forge was not checked.
    pub compatible: Option<bool>,
    pub llvm_fallback: bool,
    pub fallback_reason: Option<String>,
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
    #[serde(default, skip_serializing_if = "RustBuildBackend::is_cargo")]
    pub backend: RustBuildBackend,
    #[serde(default, skip_serializing_if = "RustCompilerCacheMode::is_off")]
    pub compiler_cache: RustCompilerCacheMode,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_seed: Option<Box<RustWarmSeedConfig>>,
}

impl RustEnvironmentConfig {
    pub fn validate(&self) -> Result<(), ValidationError> {
        self.check_settings(false)
    }

    /// Older Cargo environments could override CARGO_INCREMENTAL through build_env.
    /// Keep their stored configuration startable without admitting new conflicts.
    pub fn validate_retained(&self) -> Result<(), ValidationError> {
        self.check_settings(true)
    }

    fn check_settings(&self, retained: bool) -> Result<(), ValidationError> {
        if let Some(ref tc) = self.toolchain {
            validate_rust_ident_field("rust.toolchain", tc)?;
        }
        if let Some(ref target) = self.target {
            validate_rust_ident_field("rust.target", target)?;
        }
        if !self.backend.is_cargo() && self.compiler_cache.is_enabled() {
            return Err(ValidationError::OutOfBounds {
                field: "rust.backend",
                reason: "Forge cannot use the mediated rustc wrapper".into(),
            });
        }
        if let Some(ref ws) = self.warm_seed {
            ws.validate()?;
            let incremental = ws.build_settings.as_ref().and_then(|s| {
                if retained { s.incremental } else { s.incremental_override() }
            });
            if self.compiler_cache.is_enabled() && incremental == Some(true) {
                return Err(ValidationError::OutOfBounds {
                    field: "rust.compiler_cache",
                    reason: "The mediated compiler cache requires incremental compilation off".into(),
                });
            }
            if !self.backend.is_cargo()
                && (self.backend != RustBuildBackend::Forge
                    || ws.build_settings.as_ref().is_some_and(|s| !s.build_env.is_empty()))
            {
                return Err(ValidationError::OutOfBounds {
                    field: "rust.warm_seed",
                    reason: "Forge seeds require forge without build environment overrides".into(),
                });
            }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub backend: Option<Box<RustBackendReport>>,
    pub compiler_cache: RustCompilerReuseReport,
    pub internal_paths: RustInternalPaths,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub warm_seed: Option<RustWarmSeedReport>,
}

/// The three bounded Rust shared cache stores governed by common versioning, trust, and eviction rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RustCacheStoreKind {
    Dependencies,
    CompilerCache,
    WarmSeeds,
}

impl RustCacheStoreKind {
    pub const ALL: &'static [RustCacheStoreKind] = &[
        RustCacheStoreKind::Dependencies,
        RustCacheStoreKind::CompilerCache,
        RustCacheStoreKind::WarmSeeds,
    ];
}

impl fmt::Display for RustCacheStoreKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Dependencies => f.write_str("dependencies"),
            Self::CompilerCache => f.write_str("compiler_cache"),
            Self::WarmSeeds => f.write_str("warm_seeds"),
        }
    }
}

/// Common integrity and version health classification across all three Rust cache stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RustCacheEntryHealth {
    Valid,
    VersionMismatch,
    Corrupt,
    Incomplete,
}

impl fmt::Display for RustCacheEntryHealth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Valid => f.write_str("valid"),
            Self::VersionMismatch => f.write_str("version_mismatch"),
            Self::Corrupt => f.write_str("corrupt"),
            Self::Incomplete => f.write_str("incomplete"),
        }
    }
}

/// Supported safe cleanup modes exposed over the local API and CLI.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RustCacheCleanupMode {
    /// Reclaim unpinned inactive entries (incomplete/corrupt/version-mismatch first, then LRU)
    /// until within configured global, per-store, and per-project budgets (or `target_free_bytes`).
    InactiveOverBudget,
    /// Reclaim only unpinned incomplete writes, corrupt entries, orphan blobs, and version mismatches.
    CorruptAndIncomplete,
    /// Reclaim only unpinned entries whose schema version does not match the current store version.
    VersionMismatch,
    /// Reclaim unpinned entries matching the requested store/project/entry_id filter.
    Targeted,
    /// Reclaim all unpinned inactive entries in scope, preserving active pins and retained env data.
    AllInactive,
}

impl RustCacheCleanupMode {
    pub const ALL: &'static [RustCacheCleanupMode] = &[
        RustCacheCleanupMode::InactiveOverBudget,
        RustCacheCleanupMode::CorruptAndIncomplete,
        RustCacheCleanupMode::VersionMismatch,
        RustCacheCleanupMode::Targeted,
        RustCacheCleanupMode::AllInactive,
    ];
}

impl fmt::Display for RustCacheCleanupMode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InactiveOverBudget => f.write_str("inactive_over_budget"),
            Self::CorruptAndIncomplete => f.write_str("corrupt_and_incomplete"),
            Self::VersionMismatch => f.write_str("version_mismatch"),
            Self::Targeted => f.write_str("targeted"),
            Self::AllInactive => f.write_str("all_inactive"),
        }
    }
}

/// Bounded global, per-store, and per-project Rust cache storage budgets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustCacheBudgetConfig {
    /// Maximum total allocated bytes across all three Rust cache stores combined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_max_bytes: Option<u64>,
    /// Optional per-store allocated byte caps.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub per_store_max_bytes: BTreeMap<RustCacheStoreKind, u64>,
    /// Default maximum allocated bytes per project across all three stores combined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_per_project_max_bytes: Option<u64>,
    /// Optional explicit per-project allocated byte caps overriding `default_per_project_max_bytes`.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub per_project_max_bytes: BTreeMap<ProjectId, u64>,
    /// Stores explicitly disabled by host configuration (bypasses/refuses new cache reuse).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub disabled_stores: BTreeSet<RustCacheStoreKind>,
}

impl Default for RustCacheBudgetConfig {
    fn default() -> Self {
        Self {
            global_max_bytes: Some(10 * 1024 * 1024 * 1024), // 10 GiB
            per_store_max_bytes: BTreeMap::new(),
            default_per_project_max_bytes: Some(4 * 1024 * 1024 * 1024), // 4 GiB
            per_project_max_bytes: BTreeMap::new(),
            disabled_stores: BTreeSet::new(),
        }
    }
}

impl RustCacheBudgetConfig {
    /// Effective allocated-byte cap for `project_id`, if any.
    pub fn project_budget_bytes(&self, project_id: &ProjectId) -> Option<u64> {
        self.per_project_max_bytes
            .get(project_id)
            .copied()
            .or(self.default_per_project_max_bytes)
    }

    /// Effective allocated-byte cap for `store`, if any.
    pub fn store_budget_bytes(&self, store: RustCacheStoreKind) -> Option<u64> {
        self.per_store_max_bytes.get(&store).copied()
    }

    pub fn is_store_disabled(&self, store: RustCacheStoreKind) -> bool {
        self.disabled_stores.contains(&store)
    }
}

/// Opaque summary of a single cache entry across any of the three stores (never leaks host paths).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustCacheEntrySummary {
    pub store: RustCacheStoreKind,
    pub entry_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<ProjectId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust_boundary: Option<TrustBoundaryId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub schema_version: Option<u32>,
    pub health: RustCacheEntryHealth,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub health_detail: Option<String>,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub last_used_unix_secs: u64,
    pub pinned: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pin_reasons: Vec<String>,
    pub reclaimable: bool,
}

/// Per-store governance, versioning, trust, invalidation, and storage status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustCacheStoreStatus {
    pub store: RustCacheStoreKind,
    pub schema_version: u32,
    pub enabled: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disabled_reason: Option<String>,
    pub trust_rule: String,
    pub invalidation_rules: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_bytes: Option<u64>,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub reserved_bytes: u64,
    pub reclaimable_allocated_bytes: u64,
    pub pinned_allocated_bytes: u64,
    pub entry_count: u32,
    pub pinned_entry_count: u32,
    pub corrupt_entry_count: u32,
    pub version_mismatch_count: u32,
    pub incomplete_write_count: u32,
    #[serde(default)]
    pub entries: Vec<RustCacheEntrySummary>,
    #[serde(default)]
    pub entries_truncated: bool,
    #[serde(default)]
    pub omitted_entry_count: u32,
}

/// Per-project aggregated storage accounting across all three Rust cache stores.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustCacheProjectUsage {
    pub project_id: ProjectId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_bytes: Option<u64>,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub reserved_bytes: u64,
    pub reclaimable_allocated_bytes: u64,
    pub pinned_allocated_bytes: u64,
    pub entry_count: u32,
}

/// Summary of an active in-flight write budget reservation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustCacheReservationSummary {
    pub reservation_id: String,
    pub store: RustCacheStoreKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<ProjectId>,
    pub reserved_bytes: u64,
    pub holder_kind: String,
}

/// Aggregated reuse, bypass, fallback, and budget refusal metrics exposed in cache status.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustCacheReuseSummary {
    pub dep_bundles_reused_envs: u32,
    pub compiler_cache_enabled_envs: u32,
    pub compiler_cache_hits: u64,
    pub compiler_cache_misses: u64,
    pub compiler_cache_bypasses: u64,
    pub compiler_cache_rejected_restores: u64,
    pub compiler_cache_restore_bytes: u64,
    pub warm_seed_cloned_envs: u32,
    pub warm_seed_fallback_envs: u32,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub bypass_reasons: BTreeMap<String, u32>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fallback_reasons: BTreeMap<String, u32>,
    pub budget_refusals: u64,
    pub budget_bypasses: u64,
}

/// Complete bounded Rust cache status report returned by `Request::RustCacheStatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustCacheStatusReport {
    pub governance_schema_version: u32,
    pub backing_filesystem: String,
    pub shared_block_accounting_model: String,
    pub limits: RustCacheBudgetConfig,
    pub total_logical_bytes: u64,
    pub total_allocated_bytes: u64,
    pub total_reserved_bytes: u64,
    pub reclaimable_allocated_bytes: u64,
    pub pinned_allocated_bytes: u64,
    pub stores: Vec<RustCacheStoreStatus>,
    pub projects: Vec<RustCacheProjectUsage>,
    pub reuse_summary: RustCacheReuseSummary,
    pub supported_cleanup_modes: Vec<RustCacheCleanupMode>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub active_reservations: Vec<RustCacheReservationSummary>,
    #[serde(default)]
    pub details_truncated: bool,
    #[serde(default)]
    pub omitted_project_count: u32,
    #[serde(default)]
    pub omitted_reservation_count: u32,
}

/// Record of one cache entry reclaimed (or planned for reclamation in dry-run) during cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustCacheReclaimedEntry {
    pub store: RustCacheStoreKind,
    pub entry_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<ProjectId>,
    pub health: RustCacheEntryHealth,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub reason: String,
}

/// Record of one pinned cache entry safely skipped during cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustCacheSkippedEntry {
    pub store: RustCacheStoreKind,
    pub entry_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<ProjectId>,
    pub allocated_bytes: u64,
    pub pin_reasons: Vec<String>,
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
    /// Hide capabilities that a strict client of the negotiated version cannot decode.
    pub fn retain_for_version(&mut self, version: ProtocolVersion) {
        self.supported.retain(|cap| cap.is_defined_in(version));
        self.unsupported
            .retain(|entry| entry.capability.is_defined_in(version));
    }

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

/// Requested or effective development environment mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DevelopmentMode {
    Standard,
    Trusted,
}

/// Limits enforced for the environment's development mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceEnforcement {
    pub cpu_millicores: u32,
    pub memory_mib: u32,
    pub pids_max: u32,
    pub persistent_quota_bytes: u64,
    pub tmpfs_mib: u32,
}

/// Measured development lifecycle phases, in microseconds where applicable.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DevelopmentTimings {
    pub create_us: Option<u64>,
    pub snapshot_validation_us: Option<u64>,
    pub snapshot_index_reused: bool,
    pub start_us: Option<u64>,
    pub start_validation_us: Option<u64>,
    pub quota_mount_us: Option<u64>,
    pub first_shell_us: Option<u64>,
    pub container_inspections: u32,
}

/// Requested and effective development mode, enforcement, and measured timings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DevelopmentReport {
    pub project_id: Option<ProjectId>,
    pub requested: DevelopmentMode,
    pub effective: DevelopmentMode,
    pub fallback_reason: Option<String>,
    pub enforcement: Option<ResourceEnforcement>,
    pub timings: DevelopmentTimings,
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
    /// Development mode and diagnostics (protocol 1.1 and later).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub development: Option<Box<DevelopmentReport>>,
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
    fn capability_set_hides_new_variants_from_v1_0() {
        let trusted = Capability::TrustedDevelopmentV1;
        for supported in [false, true] {
            let mut capabilities = CapabilitySet::default();
            capabilities.supported.insert(Capability::LifecycleV1);
            if supported {
                capabilities.supported.insert(trusted);
            } else {
                capabilities.unsupported.push(UnsupportedCapability {
                    capability: trusted,
                    reason: "unavailable".to_string(),
                });
            }
            let mut modern = capabilities.clone();
            modern.retain_for_version(ProtocolVersion::new(1, 1));
            assert_eq!(modern, capabilities);

            capabilities.retain_for_version(ProtocolVersion::new(1, 0));
            assert_eq!(
                capabilities.supported,
                BTreeSet::from([Capability::LifecycleV1])
            );
            assert!(capabilities.unsupported.is_empty());
        }
    }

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

    #[test]
    fn warm_seed_build_settings_and_v1_compat() {
        // Legacy RustEnvironmentConfig JSON without `warm_seed` still deserializes cleanly.
        let raw = r#"{
            "project_id": "demo-app",
            "trust_boundary": "local-trusted",
            "dep_bundle_id": "rdep_0123456789abcdef"
        }"#;
        let cfg: RustEnvironmentConfig = serde_json::from_str(raw).unwrap();
        assert_eq!(cfg.compiler_cache, RustCompilerCacheMode::Off);
        assert!(cfg.warm_seed.is_none());
        assert!(cfg.validate().is_ok());
        let reencoded = serde_json::to_value(&cfg).unwrap();
        assert!(reencoded.get("compiler_cache").is_none());
        assert!(reencoded.get("warm_seed").is_none());

        let mut settings = RustWarmBuildSettings::default_for_target("x86_64-unknown-linux-gnu");
        settings.features = vec!["beta".to_string(), "alpha".to_string(), "beta".to_string()];
        settings
            .build_env
            .insert("WARM_BUILD_TAG".to_string(), "base".to_string());
        assert!(settings.validate().is_ok());
        let canon = settings.canonicalized();
        assert_eq!(canon.features, vec!["alpha", "beta"]);
        let mut settings2 = settings.clone();
        settings2.features = vec!["alpha".to_string(), "beta".to_string()];
        assert_eq!(settings.canonical_sha256(), settings2.canonical_sha256());

        settings2.incremental = Some(true);
        assert_ne!(settings.canonical_sha256(), settings2.canonical_sha256());
        settings.incremental = Some(false);
        assert_ne!(settings.canonical_sha256(), settings2.canonical_sha256());

        settings.build_env.insert("CARGO_INCREMENTAL".into(), "1".into());
        assert!(settings.validate().is_err());
        settings.incremental = None;
        settings.validate().unwrap();
        assert_eq!(settings.incremental_override(), Some(true));

        for bad_key in [
            "HOME",
            "PATH",
            "RUSTFLAGS",
            "RUSTC_WRAPPER",
            "RUSTC_WORKSPACE_WRAPPER",
            "MITIBOX_RUST_CACHE_SOCK",
            "MITIBOX_RUST_CACHE_ROLE",
            "MITIBOX_RUST_DEPS_DIR",
            "CARGO_TARGET_DIR",
            "SSH_AUTH_SOCK",
            "AWS_SECRET_ACCESS_KEY",
            "MY_TOKEN",
            "GITHUB_PAT",
            "DB_PASSWORD",
            "API_KEY",
            "CARGO_REGISTRY_TOKEN",
            "GIT_CONFIG_GLOBAL",
            "1BAD",
        ] {
            let mut s = RustWarmBuildSettings::default_for_target("x86_64-unknown-linux-gnu");
            s.build_env.insert(bad_key.to_string(), "x".to_string());
            assert!(s.validate().is_err(), "expected env key '{bad_key}' to be rejected");
        }

        for bad_arg in ["--target-dir", "--target-dir=/tmp/x", "--manifest-path", "--config=a", "-Zunstable-options", "--offline=false"] {
            let mut s = RustWarmBuildSettings::default_for_target("x86_64-unknown-linux-gnu");
            s.cargo_args = vec!["build".to_string(), bad_arg.to_string()];
            assert!(s.validate().is_err(), "expected cargo arg '{bad_arg}' to be rejected");
        }
    }
}
