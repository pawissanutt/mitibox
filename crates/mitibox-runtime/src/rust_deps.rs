//! Trusted preparation, verification, policy scoping, and reuse reporting for immutable offline
//! Rust toolchains and vendored Cargo dependencies.
//!
//! Design choices:
//! - Uses **immutable read-only vendored sources** (bind-mounted `ro=true` at `/mitibox/rust/deps`
//!   plus immutable `/.cargo/config.toml`) instead of a read-only `$CARGO_HOME` with overlays.
//!   Cargo reads directory sources and `.cargo-checksum.json` strictly read-only with zero guest
//!   unpacking, zero `.package-cache` lock contention, zero guest `git` invocation, and uniform
//!   compatibility across ext4, xfs, btrfs, and tmpfs under rootless Podman without FUSE-on-FUSE
//!   stacking or overlay upperdirs that bypass `mitibox-quotafs`.
//! - Keeps all writable Cargo state (`CARGO_HOME=/home/mitibox/.cargo`,
//!   `CARGO_TARGET_DIR=/data/cargo-target`) private to each environment and charged against
//!   `ResourceProfile.writable_disk_mib`.
//! - Runs dependency preparation on a separate trusted host path with `env_clear()`, direct
//!   sysroot `cargo`, isolated temp `$HOME`/`$CARGO_HOME`, disabled Git hooks/configs/prompts,
//!   and explicit network opt-in.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use mitibox_protocol::{
    ApiError, EnvironmentProfile, ErrorCode, ProjectId, RustCacheStoreKind,
    RustCompilerReuseReport, RustDepBundleId, RustDependencyReuseReport, RustEnvironmentConfig,
    RustEnvironmentStatus, RustInternalPaths, SnapshotDigest, TrustBoundaryId,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::cow::measure_disk_allocation;
use crate::podman::PinnedImageRef;
use crate::rust_cache_store::{LeaseHolderKind, RustCacheStoreManager};

pub const RUST_DEP_BUNDLE_SCHEMA_VERSION: u32 = 1;

pub const CONTAINER_RUST_WORKSPACE_DIR: &str = "/workspace";
pub const CONTAINER_RUST_CARGO_HOME: &str = "/home/mitibox/.cargo";
pub const CONTAINER_RUST_TARGET_DIR: &str = "/data/cargo-target";
pub const CONTAINER_RUST_DEPS_DIR: &str = "/mitibox/rust/deps";
pub const CONTAINER_RUST_VENDOR_DIR: &str = "/mitibox/rust/deps/vendor";
pub const CONTAINER_RUST_CARGO_CONFIG_DIR: &str = "/.cargo";
pub const CONTAINER_RUST_CARGO_CONFIG_FILE: &str = "/.cargo/config.toml";
pub const CONTAINER_RUSTUP_HOME: &str = "/usr/local/rustup";

const RUST_DEPS_SUBDIR: &str = "rust-deps";
const BUNDLES_SUBDIR: &str = "bundles";
const BUNDLE_MANIFEST_FILE: &str = "bundle.manifest.json";
const READONLY_SUBDIR: &str = "readonly";
const VENDOR_SUBDIR: &str = "vendor";
const DOT_CARGO_SUBDIR: &str = "dot-cargo";
const CONFIG_FILE: &str = "config.toml";
const GUEST_MANIFEST_FILE: &str = "manifest.json";
const CARGO_CHECKSUM_FILE: &str = ".cargo-checksum.json";

/// Return the consistent internal container paths exposed to every Rust environment.
pub fn rust_internal_paths() -> RustInternalPaths {
    rust_internal_paths_with_cache(false)
}

/// Return internal container paths, optionally including the mediated compiler cache socket and
/// wrapper paths when `compiler_cache_enabled` is true.
pub fn rust_internal_paths_with_cache(compiler_cache_enabled: bool) -> RustInternalPaths {
    RustInternalPaths {
        workspace_dir: CONTAINER_RUST_WORKSPACE_DIR.to_string(),
        cargo_home: CONTAINER_RUST_CARGO_HOME.to_string(),
        target_dir: CONTAINER_RUST_TARGET_DIR.to_string(),
        deps_dir: CONTAINER_RUST_DEPS_DIR.to_string(),
        cargo_config_path: CONTAINER_RUST_CARGO_CONFIG_FILE.to_string(),
        rustup_home: CONTAINER_RUSTUP_HOME.to_string(),
        compiler_cache_socket: compiler_cache_enabled
            .then(|| crate::rust_cache::CONTAINER_RUST_CACHE_SOCK.to_string()),
        rustc_wrapper_path: compiler_cache_enabled
            .then(|| crate::rust_cache::CONTAINER_RUSTC_WRAPPER_PATH.to_string()),
    }
}

/// Pinned toolchain identity recorded in a dependency bundle manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustToolchainRecord {
    pub toolchain: String,
    pub rustc_release: String,
    pub rustc_commit_hash: String,
    pub cargo_version: String,
    pub target: String,
}

/// Toolchain details probed directly from a locally staged Rust profile image offline.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedImageToolchain {
    pub toolchain: String,
    pub rustc_release: String,
    pub rustc_commit_hash: String,
    pub cargo_version: String,
    pub installed_targets: Vec<String>,
}

impl VerifiedImageToolchain {
    pub fn default_target(&self) -> Result<&str, ApiError> {
        self.installed_targets
            .first()
            .map(String::as_str)
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::RuntimeUnavailable,
                    "Rust profile image has no installed rustc targets",
                )
            })
    }

    pub fn to_record(&self, target: Option<&str>) -> Result<RustToolchainRecord, ApiError> {
        let selected = match target {
            Some(t) => {
                if !self.installed_targets.iter().any(|x| x == t) {
                    return Err(ApiError::new(
                        ErrorCode::InvalidRequest,
                        format!(
                            "requested Rust target '{t}' is not installed in the pinned image (installed: {:?})",
                            self.installed_targets
                        ),
                    ));
                }
                t.to_string()
            }
            None => self.default_target()?.to_string(),
        };
        Ok(RustToolchainRecord {
            toolchain: self.toolchain.clone(),
            rustc_release: self.rustc_release.clone(),
            rustc_commit_hash: self.rustc_commit_hash.clone(),
            cargo_version: self.cargo_version.clone(),
            target: selected,
        })
    }
}

/// Kind of external Cargo dependency source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerifiedSourceKind {
    Registry,
    Git,
}

/// Verified external crate provenance recorded during trusted preparation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedCrateSource {
    pub name: String,
    pub version: String,
    pub kind: VerifiedSourceKind,
    pub source: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package_checksum: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub git_revision: Option<String>,
    pub vendor_subdir: String,
    pub checksum_file_sha256: String,
}

/// Host-authoritative immutable dependency bundle manifest (`bundle.manifest.json`, mode `0400`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustDepBundleManifest {
    pub schema_version: u32,
    pub bundle_id: RustDepBundleId,
    pub project_id: ProjectId,
    pub trust_boundary: TrustBoundaryId,
    pub image_ref: String,
    pub image_digest: String,
    pub toolchain: RustToolchainRecord,
    pub lockfile_sha256: SnapshotDigest,
    pub sources: Vec<VerifiedCrateSource>,
    pub config_sha256: SnapshotDigest,
    pub tree_sha256: SnapshotDigest,
    pub total_files: u64,
    pub total_bytes: u64,
}

/// Sanitized read-only manifest exposed inside the guest at `/mitibox/rust/deps/manifest.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SanitizedBundleManifest {
    pub schema_version: u32,
    pub bundle_id: RustDepBundleId,
    pub project_id: ProjectId,
    pub trust_boundary: TrustBoundaryId,
    pub image_digest: String,
    pub toolchain: RustToolchainRecord,
    pub lockfile_sha256: SnapshotDigest,
    pub registry_crates: u32,
    pub git_crates: u32,
    pub total_vendored_crates: u32,
    pub config_sha256: SnapshotDigest,
    pub tree_sha256: SnapshotDigest,
}

/// Host-determined authorization policy scoping private Rust dependencies outside the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RustDependencyPolicy {
    pub trust_boundary: TrustBoundaryId,
    /// When non-empty, only explicitly listed project IDs may use this daemon's Rust store.
    pub allowed_projects: BTreeSet<ProjectId>,
}

impl RustDependencyPolicy {
    pub fn new(trust_boundary: TrustBoundaryId) -> Self {
        Self {
            trust_boundary,
            allowed_projects: BTreeSet::new(),
        }
    }

    pub fn with_allowed_projects(
        trust_boundary: TrustBoundaryId,
        allowed_projects: impl IntoIterator<Item = ProjectId>,
    ) -> Self {
        Self {
            trust_boundary,
            allowed_projects: allowed_projects.into_iter().collect(),
        }
    }

    pub fn authorize(
        &self,
        project_id: &ProjectId,
        trust_boundary: &TrustBoundaryId,
    ) -> Result<(), ApiError> {
        if trust_boundary != &self.trust_boundary {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "requested trust boundary is not authorized by host policy",
            )
            .with_detail("reason", "project_or_trust_boundary_denied"));
        }
        if !self.allowed_projects.is_empty() && !self.allowed_projects.contains(project_id) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("project '{project_id}' is not authorized by host policy"),
            )
            .with_detail("reason", "project_or_trust_boundary_denied"));
        }
        Ok(())
    }
}

/// Parsed external or local package entry from `Cargo.lock`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct LockedPackage {
    pub name: String,
    pub version: String,
    pub source: Option<String>,
    pub checksum: Option<String>,
}

/// Actionable diff between a project's current `Cargo.lock` and a prepared bundle manifest.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LockfileDiff {
    pub added: Vec<String>,
    pub removed: Vec<String>,
    pub changed: Vec<String>,
}

impl LockfileDiff {
    pub fn is_empty(&self) -> bool {
        self.added.is_empty() && self.removed.is_empty() && self.changed.is_empty()
    }

    pub fn summary(&self) -> String {
        let mut parts = Vec::new();
        if !self.added.is_empty() {
            parts.push(format!("added=[{}]", self.added.join(", ")));
        }
        if !self.removed.is_empty() {
            parts.push(format!("removed=[{}]", self.removed.join(", ")));
        }
        if !self.changed.is_empty() {
            parts.push(format!("changed=[{}]", self.changed.join(", ")));
        }
        parts.join(" ")
    }
}

/// Inputs for the separate trusted host-side Rust dependency preparation path.
#[derive(Debug, Clone)]
pub struct PrepareRustDepsRequest {
    pub state_dir: PathBuf,
    pub source_dir: PathBuf,
    pub project_id: ProjectId,
    pub trust_boundary: TrustBoundaryId,
    pub image: PinnedImageRef,
    pub expected_toolchain: RustToolchainRecord,
    pub local_registry_dir: Option<PathBuf>,
    pub allow_network: bool,
    pub cargo_bin: Option<PathBuf>,
    pub git_bin: Option<PathBuf>,
}

/// Result returned by `prepare_rust_dependency_bundle`.
#[derive(Debug, Clone)]
pub struct PreparedRustBundle {
    pub manifest: RustDepBundleManifest,
    pub bundle_dir: PathBuf,
    pub reused_existing: bool,
}

/// Verified immutable Rust dependency bundle ready to mount read-only into a container.
#[derive(Debug, Clone)]
pub struct VerifiedRustBundleMount {
    pub readonly_dir: PathBuf,
    pub dot_cargo_dir: PathBuf,
    pub manifest: RustDepBundleManifest,
    pub reuse_report: RustDependencyReuseReport,
}

pub(crate) fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

pub(crate) fn current_euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

fn ensure_private_dir_chain(state_dir: &Path) -> Result<PathBuf, ApiError> {
    let euid = current_euid();
    let rust_deps_dir = state_dir.join(RUST_DEPS_SUBDIR);
    let bundles_dir = rust_deps_dir.join(BUNDLES_SUBDIR);
    for dir in [state_dir, &rust_deps_dir, &bundles_dir] {
        if !dir.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| {
                    ApiError::new(
                        ErrorCode::RuntimeUnavailable,
                        format!("failed to create private Rust dependency directory: {e}"),
                    )
                })?;
        }
        let meta = fs::symlink_metadata(dir).map_err(|e| {
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("failed to inspect private Rust dependency directory: {e}"),
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "Rust dependency store path must be a real directory, not a symlink",
            )
            .with_detail("reason", "corrupt_dependency_bundle"));
        }
        if meta.uid() != euid {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "Rust dependency store directory owner UID mismatch",
            )
            .with_detail("reason", "corrupt_dependency_bundle"));
        }
        let mode = meta.mode() & 0o7777;
        if mode & 0o077 != 0 {
            return Err(ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!(
                    "Rust dependency store directory has insecure mode 0o{mode:04o} (must be 0700)"
                ),
            ));
        }
    }
    Ok(bundles_dir)
}

pub(crate) fn read_file_nofollow(path: &Path) -> Result<Vec<u8>, ApiError> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|e| {
            ApiError::new(
                ErrorCode::Conflict,
                format!("failed to safely read '{}': {e}", path.display()),
            )
        })?;
    let meta = file.metadata().map_err(|e| {
        ApiError::new(
            ErrorCode::Conflict,
            format!("failed to stat '{}': {e}", path.display()),
        )
    })?;
    if !meta.is_file() {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            format!("path '{}' is not a regular file", path.display()),
        ));
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf).map_err(|e| {
        ApiError::new(
            ErrorCode::Conflict,
            format!("failed to read '{}': {e}", path.display()),
        )
    })?;
    Ok(buf)
}

pub(crate) fn write_file_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), ApiError> {
    let parent = path.parent().ok_or_else(|| {
        ApiError::new(ErrorCode::Internal, "target file has no parent directory")
    })?;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let tmp = parent.join(format!(".tmp-{}-{nanos}", std::process::id()));
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("temp write failed: {e}")))?;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(ApiError::new(
            ErrorCode::Internal,
            format!("failed to write file: {e}"),
        ));
    }
    drop(f);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ApiError::new(
            ErrorCode::Internal,
            format!("failed to set file mode: {e}"),
        )
    })?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ApiError::new(
            ErrorCode::Internal,
            format!("failed to commit file atomically: {e}"),
        )
    })?;
    Ok(())
}

/// Remove a directory tree containing read-only (`0500`/`0400`) entries without following symlinks
/// or altering the permissions of any non-directory child (symlink or hardlink target).
pub fn remove_readonly_tree(path: &Path) -> std::io::Result<()> {
    let meta = match fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return fs::remove_file(path);
    }
    if meta.uid() != current_euid() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to remove directory not owned by current user",
        ));
    }
    // Only chmod verified non-symlink directories owned by current user; on POSIX, unlinking
    // files/symlinks/hardlinks depends solely on parent directory write permission and never
    // requires chmod on the child itself.
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o700));
    for entry in fs::read_dir(path)? {
        let entry = entry?;
        let child = entry.path();
        let child_meta = fs::symlink_metadata(&child)?;
        if child_meta.file_type().is_dir() && !child_meta.file_type().is_symlink() {
            remove_readonly_tree(&child)?;
        } else {
            fs::remove_file(&child)?;
        }
    }
    fs::remove_dir(path)
}

fn parse_toml_string_value(raw: &str) -> Result<String, ApiError> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed.strip_prefix('"') {
        let mut out = String::new();
        let mut chars = rest.chars();
        while let Some(ch) = chars.next() {
            match ch {
                '"' => {
                    let tail = chars.as_str().trim();
                    if !tail.is_empty() && !tail.starts_with('#') {
                        return Err(ApiError::new(
                            ErrorCode::InvalidRequest,
                            format!("unexpected trailing tokens in Cargo.lock value: {trimmed}"),
                        ));
                    }
                    return Ok(out);
                }
                '\\' => match chars.next() {
                    Some('"') => out.push('"'),
                    Some('\\') => out.push('\\'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    other => {
                        return Err(ApiError::new(
                            ErrorCode::InvalidRequest,
                            format!("unsupported escape sequence '\\{other:?}' in Cargo.lock"),
                        ));
                    }
                },
                c if c.is_control() => {
                    return Err(ApiError::new(
                        ErrorCode::InvalidRequest,
                        "control character in Cargo.lock string value",
                    ));
                }
                c => out.push(c),
            }
        }
        Err(ApiError::new(
            ErrorCode::InvalidRequest,
            format!("unterminated string in Cargo.lock: {trimmed}"),
        ))
    } else if let Some(rest) = trimmed.strip_prefix('\'') {
        let Some((val, tail)) = rest.split_once('\'') else {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!("unterminated literal string in Cargo.lock: {trimmed}"),
            ));
        };
        let tail = tail.trim();
        if !tail.is_empty() && !tail.starts_with('#') {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!("unexpected trailing tokens in Cargo.lock literal value: {trimmed}"),
            ));
        }
        if val.bytes().any(|b| b.is_ascii_control()) {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "control character in Cargo.lock literal string",
            ));
        }
        Ok(val.to_string())
    } else {
        Err(ApiError::new(
            ErrorCode::InvalidRequest,
            format!("expected quoted string in Cargo.lock, got: {trimmed}"),
        ))
    }
}

fn is_lower_hex_len(s: &str, len: usize) -> bool {
    s.len() == len
        && s.bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn validate_external_package(pkg: &LockedPackage) -> Result<VerifiedSourceKind, ApiError> {
    let source = pkg.source.as_deref().ok_or_else(|| {
        ApiError::new(
            ErrorCode::InvalidRequest,
            "internal package passed to validate_external_package",
        )
    })?;
    if source.is_empty()
        || source
            .bytes()
            .any(|b| b.is_ascii_control() || b == b'"' || b.is_ascii_whitespace())
    {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            format!(
                "invalid source URL '{source}' for package '{} {}'",
                pkg.name, pkg.version
            ),
        ));
    }
    if source.starts_with("registry+") {
        let checksum = pkg.checksum.as_deref().ok_or_else(|| {
            ApiError::new(
                ErrorCode::InvalidRequest,
                format!(
                    "registry package '{} {}' is missing a checksum in Cargo.lock",
                    pkg.name, pkg.version
                ),
            )
        })?;
        if !is_lower_hex_len(checksum, 64) {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!(
                    "registry package '{} {}' has invalid SHA-256 checksum '{checksum}'",
                    pkg.name, pkg.version
                ),
            ));
        }
        Ok(VerifiedSourceKind::Registry)
    } else if let Some(rest) = source.strip_prefix("git+") {
        let Some((_base, rev)) = rest.rsplit_once('#') else {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!(
                    "git package '{} {}' is missing a pinned '#<40-hex>' revision in Cargo.lock",
                    pkg.name, pkg.version
                ),
            ));
        };
        if !is_lower_hex_len(rev, 40) {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!(
                    "git package '{} {}' must pin an exact 40-char lowercase hex commit revision (got '{rev}')",
                    pkg.name, pkg.version
                ),
            ));
        }
        Ok(VerifiedSourceKind::Git)
    } else {
        Err(ApiError::new(
            ErrorCode::InvalidRequest,
            format!(
                "unsupported Cargo.lock source scheme '{source}' for package '{} {}'",
                pkg.name, pkg.version
            ),
        ))
    }
}

/// Parse `Cargo.lock` (v3/v4) strictly in pure Rust and validate every external package has
/// either a SHA-256 registry checksum or a pinned 40-char Git commit revision.
pub fn parse_cargo_lock(contents: &str) -> Result<Vec<LockedPackage>, ApiError> {
    #[derive(Default)]
    struct PendingPkg {
        name: Option<String>,
        version: Option<String>,
        source: Option<String>,
        checksum: Option<String>,
    }

    let finish_pkg = |pending: PendingPkg, out: &mut Vec<LockedPackage>| -> Result<(), ApiError> {
        let name = pending.name.ok_or_else(|| {
            ApiError::new(
                ErrorCode::InvalidRequest,
                "Cargo.lock [[package]] entry missing 'name'",
            )
        })?;
        let version = pending.version.ok_or_else(|| {
            ApiError::new(
                ErrorCode::InvalidRequest,
                format!("Cargo.lock [[package]] '{name}' missing 'version'"),
            )
        })?;
        let pkg = LockedPackage {
            name,
            version,
            source: pending.source,
            checksum: pending.checksum,
        };
        if pkg.source.is_some() {
            validate_external_package(&pkg)?;
        }
        out.push(pkg);
        Ok(())
    };

    let mut packages = Vec::new();
    let mut current: Option<PendingPkg> = None;

    for raw_line in contents.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line == "[[package]]" {
            if let Some(prev) = current.take() {
                finish_pkg(prev, &mut packages)?;
            }
            current = Some(PendingPkg::default());
            continue;
        }
        if line.starts_with('[') {
            if let Some(prev) = current.take() {
                finish_pkg(prev, &mut packages)?;
            }
            continue;
        }
        if let Some(pkg) = current.as_mut() {
            if let Some((k, v)) = line.split_once('=') {
                let key = k.trim();
                match key {
                    "name" => pkg.name = Some(parse_toml_string_value(v)?),
                    "version" => pkg.version = Some(parse_toml_string_value(v)?),
                    "source" => pkg.source = Some(parse_toml_string_value(v)?),
                    "checksum" => pkg.checksum = Some(parse_toml_string_value(v)?),
                    _ => {}
                }
            }
        }
    }
    if let Some(prev) = current.take() {
        finish_pkg(prev, &mut packages)?;
    }
    packages.sort();
    Ok(packages)
}

/// Compare external packages in `lockfile_contents` against a prepared bundle manifest.
pub fn diff_lockfile_against_manifest(
    lockfile_contents: &str,
    manifest: &RustDepBundleManifest,
) -> Result<LockfileDiff, ApiError> {
    let packages = parse_cargo_lock(lockfile_contents)?;
    let mut lock_map: BTreeMap<(String, String), (String, Option<String>)> = BTreeMap::new();
    for pkg in packages {
        if let Some(src) = pkg.source {
            lock_map.insert((pkg.name, pkg.version), (src, pkg.checksum));
        }
    }
    let mut man_map: BTreeMap<(String, String), (String, Option<String>)> = BTreeMap::new();
    for src in &manifest.sources {
        man_map.insert(
            (src.name.clone(), src.version.clone()),
            (src.source.clone(), src.package_checksum.clone()),
        );
    }

    let mut diff = LockfileDiff::default();
    for (k, v) in &lock_map {
        match man_map.get(k) {
            None => diff.added.push(format!("{}@{}", k.0, k.1)),
            Some(mv) if mv != v => diff.changed.push(format!("{}@{}", k.0, k.1)),
            Some(_) => {}
        }
    }
    for k in man_map.keys() {
        if !lock_map.contains_key(k) {
            diff.removed.push(format!("{}@{}", k.0, k.1));
        }
    }
    Ok(diff)
}

/// Probe the locally staged pinned Rust profile image offline (`--pull=never --network=none`)
/// to record its exact toolchain, rustc release/commit, cargo version, and installed targets,
/// and assert no mutable/credential Cargo files exist inside the image.
pub fn probe_rust_image_toolchain(
    podman_bin: &Path,
    image_id: &str,
) -> Result<VerifiedImageToolchain, ApiError> {
    probe_image_with_command(Command::new(podman_bin), image_id)
}

pub(crate) fn probe_image_with_command(
    mut command: Command,
    image_id: &str,
) -> Result<VerifiedImageToolchain, ApiError> {
    let script = r#"set -eu
for f in /usr/local/cargo/credentials /usr/local/cargo/credentials.toml /usr/local/cargo/config /usr/local/cargo/config.toml; do
  if [ -e "$f" ]; then
    echo "FORBIDDEN_CARGO_FILE=$f" >&2
    exit 12
  fi
done
rustc_vv="$(rustc -Vv)"
printf "RUSTC_RELEASE=%s\n" "$(printf '%s\n' "$rustc_vv" | sed -n 's/^release: //p')"
printf "RUSTC_COMMIT=%s\n" "$(printf '%s\n' "$rustc_vv" | sed -n 's/^commit-hash: //p')"
printf "CARGO_VERSION=%s\n" "$(cargo -V)"
printf "TOOLCHAIN=%s\n" "$(rustup show active-toolchain | awk '{print $1}')"
rustup target list --installed | while IFS= read -r t; do
  [ -n "$t" ] && printf "TARGET=%s\n" "$t"
done
"#;
    let mut probe_args: Vec<String> = vec![
        "run".to_string(),
        "--rm".to_string(),
        "--pull=never".to_string(),
        "--network=none".to_string(),
        "--read-only".to_string(),
        "--read-only-tmpfs=false".to_string(),
        "--tmpfs".to_string(),
        "/tmp:rw,nosuid,nodev,size=16m".to_string(),
        "--userns=keep-id:uid=1000,gid=1000".to_string(),
        "--user=1000:1000".to_string(),
        "--cap-drop=ALL".to_string(),
        "--security-opt=no-new-privileges:true".to_string(),
        "--cpu-period=100000".to_string(),
        "--cpu-quota=100000".to_string(),
        "--memory=256m".to_string(),
        "--memory-swap=256m".to_string(),
        "--pids-limit=32".to_string(),
    ];
    probe_args.extend(crate::podman::extra_bench_podman_args());
    probe_args.extend([
        image_id.to_string(),
        "/bin/sh".to_string(),
        "-c".to_string(),
        script.to_string(),
    ]);
    let out = command
        .args(&probe_args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("failed to probe Rust profile image offline: {e}"),
            )
        })?;
    if !out.status.success() {
        return Err(ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!(
                "Rust profile image offline probe failed: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut toolchain = String::new();
    let mut rustc_release = String::new();
    let mut rustc_commit_hash = String::new();
    let mut cargo_version = String::new();
    let mut installed_targets = Vec::new();
    for line in stdout.lines() {
        if let Some(v) = line.strip_prefix("TOOLCHAIN=") {
            toolchain = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("RUSTC_RELEASE=") {
            rustc_release = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("RUSTC_COMMIT=") {
            rustc_commit_hash = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("CARGO_VERSION=") {
            cargo_version = v.trim().to_string();
        } else if let Some(v) = line.strip_prefix("TARGET=") {
            installed_targets.push(v.trim().to_string());
        }
    }
    if toolchain.is_empty()
        || rustc_release.is_empty()
        || rustc_commit_hash.is_empty()
        || cargo_version.is_empty()
        || installed_targets.is_empty()
    {
        return Err(ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!(
                "Rust profile image probe returned incomplete toolchain metadata: {}",
                stdout.trim()
            ),
        ));
    }

    Ok(VerifiedImageToolchain {
        toolchain,
        rustc_release,
        rustc_commit_hash,
        cargo_version,
        installed_targets,
    })
}

fn should_skip_project_entry(rel: &Path, name: &str) -> bool {
    let is_root = rel.components().count() == 1;
    if name == ".git" || name == ".cargo" || name == ".netrc" {
        return true;
    }
    if is_root && (name == "target" || name == ".env" || name.starts_with(".env.")) {
        return true;
    }
    if name == "credentials" || name == "credentials.toml" {
        return true;
    }
    false
}

pub(crate) fn copy_sanitized_project(src_root: &Path, dst_root: &Path) -> Result<(), ApiError> {
    copy_sanitized_dir(src_root, Path::new(""), dst_root)
}

fn copy_sanitized_dir(
    cur_src: &Path,
    rel: &Path,
    dst_root: &Path,
) -> Result<(), ApiError> {
    let mut entries: Vec<_> = fs::read_dir(cur_src)
        .map_err(|e| {
            ApiError::new(
                ErrorCode::InvalidRequest,
                format!("failed to read source directory '{}': {e}", cur_src.display()),
            )
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            ApiError::new(
                ErrorCode::InvalidRequest,
                format!("failed to iterate source directory: {e}"),
            )
        })?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let fname = entry.file_name();
        let name = fname.to_str().ok_or_else(|| {
            ApiError::new(ErrorCode::InvalidRequest, "non-UTF-8 filename in source dir")
        })?;
        let child_rel = if rel.as_os_str().is_empty() {
            PathBuf::from(name)
        } else {
            rel.join(name)
        };
        if should_skip_project_entry(&child_rel, name) {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst_root.join(&child_rel);
        let meta = fs::symlink_metadata(&src_path).map_err(|e| {
            ApiError::new(
                ErrorCode::InvalidRequest,
                format!("failed to stat '{}': {e}", src_path.display()),
            )
        })?;
        let ft = meta.file_type();
        if ft.is_dir() {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&dst_path)
                .map_err(|e| {
                    ApiError::new(
                        ErrorCode::Internal,
                        format!("failed to create staging dir: {e}"),
                    )
                })?;
            copy_sanitized_dir(&src_path, &child_rel, dst_root)?;
        } else if ft.is_file() {
            let bytes = read_file_nofollow(&src_path)?;
            let mut out = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode((meta.mode() & 0o0777) | 0o0600)
                .open(&dst_path)
                .map_err(|e| {
                    ApiError::new(
                        ErrorCode::Internal,
                        format!("failed to create staging file: {e}"),
                    )
                })?;
            out.write_all(&bytes).map_err(|e| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to copy staging file: {e}"),
                )
            })?;
        } else if ft.is_symlink() {
            let target = fs::read_link(&src_path).map_err(|e| {
                ApiError::new(
                    ErrorCode::InvalidRequest,
                    format!("failed to read symlink '{}': {e}", src_path.display()),
                )
            })?;
            if target.is_absolute() {
                return Err(ApiError::new(
                    ErrorCode::InvalidRequest,
                    format!("absolute symlink '{}' rejected during Rust dep prep", child_rel.display()),
                ));
            }
            let target_str = target.to_str().ok_or_else(|| {
                ApiError::new(ErrorCode::InvalidRequest, "non-UTF-8 symlink target")
            })?;
            // Reject any symlink escaping `root`.
            let mut depth = child_rel.components().count().saturating_sub(1) as isize;
            for seg in target_str.split('/') {
                match seg {
                    "" | "." => {}
                    ".." => {
                        depth -= 1;
                        if depth < 0 {
                            return Err(ApiError::new(
                                ErrorCode::InvalidRequest,
                                format!(
                                    "escaping symlink '{}' -> '{target_str}' rejected during Rust dep prep",
                                    child_rel.display()
                                ),
                            ));
                        }
                    }
                    _ => depth += 1,
                }
            }
            std::os::unix::fs::symlink(target, &dst_path).map_err(|e| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to copy relative symlink: {e}"),
                )
            })?;
        } else {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!("special file '{}' rejected during Rust dep prep", child_rel.display()),
            ));
        }
    }
    Ok(())
}

fn resolve_direct_cargo_bin(explicit: Option<&Path>) -> Result<PathBuf, ApiError> {
    if let Some(p) = explicit {
        return fs::canonicalize(p).map_err(|e| {
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("explicit cargo binary '{}' unavailable: {e}", p.display()),
            )
        });
    }
    // Resolve via `rustc --print sysroot` to bypass host shims (e.g., forge-cargo-shim) and rustup
    // proxy state tied to the caller's $CARGO_HOME/$RUSTUP_HOME.
    let rustc_candidates = [
        PathBuf::from("rustc"),
        PathBuf::from("/usr/local/cargo/bin/rustc"),
    ];
    for rustc in rustc_candidates {
        if let Ok(out) = Command::new(&rustc)
            .args(["--print", "sysroot"])
            .stdin(Stdio::null())
            .output()
        {
            if out.status.success() {
                let sysroot = String::from_utf8_lossy(&out.stdout).trim().to_string();
                let candidate = PathBuf::from(sysroot).join("bin/cargo");
                if candidate.is_file() {
                    return fs::canonicalize(&candidate).map_err(|e| {
                        ApiError::new(
                            ErrorCode::RuntimeUnavailable,
                            format!("failed to canonicalize sysroot cargo: {e}"),
                        )
                    });
                }
            }
        }
    }
    Err(ApiError::new(
        ErrorCode::RuntimeUnavailable,
        "could not locate direct sysroot cargo binary; pass --cargo-bin explicitly",
    ))
}

fn resolve_git_dir(explicit: Option<&Path>) -> Result<PathBuf, ApiError> {
    if let Some(p) = explicit {
        let canon = fs::canonicalize(p).map_err(|e| {
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("explicit git binary '{}' unavailable: {e}", p.display()),
            )
        })?;
        return canon.parent().map(Path::to_path_buf).ok_or_else(|| {
            ApiError::new(ErrorCode::RuntimeUnavailable, "git binary has no parent dir")
        });
    }
    Ok(PathBuf::from("/usr/bin"))
}

struct IsolatedCargoEnv<'a> {
    cargo_bin: &'a Path,
    git_dir: &'a Path,
    home: &'a Path,
    cargo_home: &'a Path,
    tmp_dir: &'a Path,
    empty_git_template: &'a Path,
    allow_network: bool,
}

fn run_isolated_cargo(
    env: &IsolatedCargoEnv<'_>,
    cwd: &Path,
    args: &[&str],
) -> Result<std::process::Output, ApiError> {
    let cargo_dir = env
        .cargo_bin
        .parent()
        .unwrap_or_else(|| Path::new("/usr/bin"));
    let path_env = format!(
        "{}:{}:/usr/bin:/bin",
        cargo_dir.display(),
        env.git_dir.display()
    );
    let mut cmd = Command::new(env.cargo_bin);
    cmd.env_clear()
        .current_dir(cwd)
        .args(args)
        .stdin(Stdio::null())
        .env("HOME", env.home)
        .env("CARGO_HOME", env.cargo_home)
        .env("TMPDIR", env.tmp_dir)
        .env("PATH", path_env)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_ATTR_NOSYSTEM", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_ASKPASS", "/bin/false")
        .env("GIT_SSH_COMMAND", "/bin/false")
        .env("GIT_TEMPLATE_DIR", env.empty_git_template)
        .env("GIT_CONFIG_COUNT", "2")
        .env("GIT_CONFIG_KEY_0", "core.hooksPath")
        .env("GIT_CONFIG_VALUE_0", "/dev/null")
        .env("GIT_CONFIG_KEY_1", "core.fsmonitor")
        .env("GIT_CONFIG_VALUE_1", "false");
    if !env.allow_network {
        cmd.env("GIT_ALLOW_PROTOCOL", "file");
    }
    cmd.output().map_err(|e| {
        ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!(
                "failed to run isolated cargo '{}': {e}",
                env.cargo_bin.display()
            ),
        )
    })
}

fn audit_and_verify_vendor_dir(
    vendor_dir: &Path,
    external_pkgs: &[LockedPackage],
) -> Result<Vec<VerifiedCrateSource>, ApiError> {
    let meta = fs::symlink_metadata(vendor_dir).map_err(|e| {
        ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!("vendor directory unavailable after cargo vendor: {e}"),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "vendor directory must be a real directory",
        ));
    }

    // Collect actual top-level vendored crate directories and verify no stray symlinks/files.
    let mut actual_subdirs = BTreeSet::new();
    for entry in fs::read_dir(vendor_dir).map_err(|e| {
        ApiError::new(ErrorCode::Internal, format!("failed to read vendor dir: {e}"))
    })? {
        let entry = entry.map_err(|e| {
            ApiError::new(ErrorCode::Internal, format!("vendor dir iteration failed: {e}"))
        })?;
        let fname = entry.file_name();
        let name = fname.to_str().ok_or_else(|| {
            ApiError::new(ErrorCode::Conflict, "non-UTF-8 entry in vendor dir")
        })?;
        let emeta = fs::symlink_metadata(entry.path()).map_err(|e| {
            ApiError::new(ErrorCode::Internal, format!("failed to stat vendor entry: {e}"))
        })?;
        if emeta.file_type().is_symlink() || !emeta.is_dir() {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("unexpected non-directory or symlink '{name}' in vendor directory"),
            ));
        }
        actual_subdirs.insert(name.to_string());
    }

    let mut verified_sources = Vec::with_capacity(external_pkgs.len());
    let mut expected_subdirs = BTreeSet::new();

    for pkg in external_pkgs {
        let source = pkg.source.as_deref().expect("external package has source");
        let kind = validate_external_package(pkg)?;
        let subdir_name = format!("{}-{}", pkg.name, pkg.version);
        if !expected_subdirs.insert(subdir_name.clone()) {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!(
                    "duplicate vendored crate directory name '{subdir_name}' from multiple sources is not supported"
                ),
            ));
        }
        let crate_dir = vendor_dir.join(&subdir_name);
        if !actual_subdirs.contains(&subdir_name) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("vendored source missing for locked package '{} {}'", pkg.name, pkg.version),
            ));
        }

        let checksum_path = crate_dir.join(CARGO_CHECKSUM_FILE);
        let checksum_bytes = read_file_nofollow(&checksum_path)?;
        let checksum_file_sha256 = sha256_hex(&checksum_bytes);
        let checksum_json: Value = serde_json::from_slice(&checksum_bytes).map_err(|e| {
            ApiError::new(
                ErrorCode::Conflict,
                format!("invalid {CARGO_CHECKSUM_FILE} in '{subdir_name}': {e}"),
            )
        })?;

        let (package_checksum, git_revision) = match kind {
            VerifiedSourceKind::Registry => {
                let expected = pkg.checksum.as_deref().expect("validated registry checksum");
                let actual = checksum_json
                    .get("package")
                    .and_then(Value::as_str)
                    .ok_or_else(|| {
                        ApiError::new(
                            ErrorCode::Conflict,
                            format!(
                                "registry crate '{subdir_name}' missing package checksum in {CARGO_CHECKSUM_FILE}"
                            ),
                        )
                    })?;
                if actual != expected {
                    return Err(ApiError::new(
                        ErrorCode::Conflict,
                        format!(
                            "checksum mismatch for registry crate '{subdir_name}': Cargo.lock={expected}, vendor={actual}"
                        ),
                    ));
                }
                (Some(expected.to_string()), None)
            }
            VerifiedSourceKind::Git => {
                if !checksum_json
                    .get("package")
                    .is_some_and(Value::is_null)
                {
                    return Err(ApiError::new(
                        ErrorCode::Conflict,
                        format!(
                            "git crate '{subdir_name}' must have null package checksum in {CARGO_CHECKSUM_FILE}"
                        ),
                    ));
                }
                let (_, rev) = source.rsplit_once('#').expect("validated git rev");
                (None, Some(rev.to_string()))
            }
        };

        let expected_files_obj = checksum_json
            .get("files")
            .and_then(Value::as_object)
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::Conflict,
                    format!("missing 'files' map in '{subdir_name}/{CARGO_CHECKSUM_FILE}'"),
                )
            })?;

        let mut actual_files = BTreeMap::new();
        walk_crate_dir_for_audit(&crate_dir, &crate_dir, &mut actual_files)?;

        // Exact 1:1 match between disk files and `.cargo-checksum.json["files"]`.
        for (rel, digest) in &actual_files {
            let Some(expected_hex) = expected_files_obj.get(rel).and_then(Value::as_str) else {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    format!("unchecksummed extra file '{subdir_name}/{rel}' in vendored crate"),
                ));
            };
            if expected_hex != digest {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    format!(
                        "file checksum mismatch for '{subdir_name}/{rel}': expected={expected_hex}, actual={digest}"
                    ),
                ));
            }
        }
        for rel in expected_files_obj.keys() {
            if !actual_files.contains_key(rel) {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    format!("missing checksummed file '{subdir_name}/{rel}' in vendored crate"),
                ));
            }
        }

        verified_sources.push(VerifiedCrateSource {
            name: pkg.name.clone(),
            version: pkg.version.clone(),
            kind,
            source: source.to_string(),
            package_checksum,
            git_revision,
            vendor_subdir: subdir_name,
            checksum_file_sha256,
        });
    }

    if let Some(extra) = actual_subdirs.difference(&expected_subdirs).next() {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            format!("unexpected unreferenced crate directory '{extra}' in vendor store"),
        ));
    }

    verified_sources.sort_by(|a, b| a.vendor_subdir.cmp(&b.vendor_subdir));
    Ok(verified_sources)
}

fn walk_crate_dir_for_audit(
    crate_root: &Path,
    cur: &Path,
    out_files: &mut BTreeMap<String, String>,
) -> Result<(), ApiError> {
    let mut entries: Vec<_> = fs::read_dir(cur)
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("failed to read crate dir: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("crate dir read error: {e}")))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let rel_path = path.strip_prefix(crate_root).expect("prefix matches");
        let rel_str = rel_path.to_str().ok_or_else(|| {
            ApiError::new(ErrorCode::Conflict, "non-UTF-8 path inside vendored crate")
        })?;
        let name = entry.file_name();
        let name_str = name.to_str().ok_or_else(|| {
            ApiError::new(ErrorCode::Conflict, "non-UTF-8 name inside vendored crate")
        })?;
        if name_str == ".git" || name_str == ".netrc" {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("forbidden git/credential entry '{rel_str}' found in vendored crate"),
            ));
        }
        if name_str == "credentials" || name_str == "credentials.toml" {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("forbidden Cargo credential file '{rel_str}' found in vendored crate"),
            ));
        }

        let meta = fs::symlink_metadata(&path).map_err(|e| {
            ApiError::new(ErrorCode::Internal, format!("failed to stat '{rel_str}': {e}"))
        })?;
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("symlink '{rel_str}' is forbidden inside immutable vendor store"),
            ));
        }
        if ft.is_dir() {
            walk_crate_dir_for_audit(crate_root, &path, out_files)?;
        } else if ft.is_file() {
            if meta.nlink() > 1 {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    format!("hardlink '{rel_str}' (nlink={}) is forbidden in vendor store", meta.nlink()),
                ));
            }
            if rel_str == CARGO_CHECKSUM_FILE {
                continue;
            }
            let bytes = read_file_nofollow(&path)?;
            out_files.insert(rel_str.to_string(), sha256_hex(&bytes));
        } else {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("special file '{rel_str}' is forbidden in vendor store"),
            ));
        }
    }
    Ok(())
}

/// Generate the deterministic immutable Cargo offline config mounted at `/.cargo/config.toml`.
pub fn generate_offline_cargo_config(sources: &[VerifiedCrateSource]) -> Result<String, ApiError> {
    let mut cfg = String::new();
    cfg.push_str("# Generated by MitiBox trusted Rust dependency preparation.\n");
    cfg.push_str("# Immutable offline configuration; host credentials and configs are excluded.\n\n");
    cfg.push_str("[net]\noffline = true\n\n");
    cfg.push_str("[source.crates-io]\nreplace-with = \"mitibox-vendored\"\n\n");

    let mut git_keys = BTreeSet::new();
    for src in sources {
        if src.kind == VerifiedSourceKind::Git {
            let (without_frag, _) = src.source.rsplit_once('#').ok_or_else(|| {
                ApiError::new(
                    ErrorCode::InvalidRequest,
                    format!("git source '{}' missing '#<rev>'", src.source),
                )
            })?;
            git_keys.insert(without_frag.to_string());
        }
    }

    for git_key in git_keys {
        let raw_git = git_key.strip_prefix("git+").ok_or_else(|| {
            ApiError::new(
                ErrorCode::InvalidRequest,
                format!("git source '{git_key}' missing 'git+' prefix"),
            )
        })?;
        let (repo_url, query_opt) = match raw_git.split_once('?') {
            Some((u, q)) => (u, Some(q)),
            None => (raw_git, None),
        };
        if repo_url.contains('"') || git_key.contains('"') {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!("invalid quote in git source '{git_key}'"),
            ));
        }
        cfg.push_str(&format!("[source.\"{git_key}\"]\n"));
        cfg.push_str(&format!("git = \"{repo_url}\"\n"));
        if let Some(query) = query_opt {
            for param in query.split('&') {
                if let Some(val) = param.strip_prefix("rev=") {
                    cfg.push_str(&format!("rev = \"{val}\"\n"));
                } else if let Some(val) = param.strip_prefix("tag=") {
                    cfg.push_str(&format!("tag = \"{val}\"\n"));
                } else if let Some(val) = param.strip_prefix("branch=") {
                    cfg.push_str(&format!("branch = \"{val}\"\n"));
                }
            }
        }
        cfg.push_str("replace-with = \"mitibox-vendored\"\n\n");
    }

    cfg.push_str(&format!(
        "[source.mitibox-vendored]\ndirectory = \"{CONTAINER_RUST_VENDOR_DIR}\"\n"
    ));
    Ok(cfg)
}

fn copy_tree_readonly(src: &Path, dst: &Path) -> Result<(), ApiError> {
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dst)
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("failed to create dir: {e}")))?;
    let mut entries: Vec<_> = fs::read_dir(src)
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("failed to read dir: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("dir entry error: {e}")))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        let meta = fs::symlink_metadata(&sp).map_err(|e| {
            ApiError::new(ErrorCode::Internal, format!("failed to stat entry: {e}"))
        })?;
        if meta.file_type().is_dir() {
            copy_tree_readonly(&sp, &dp)?;
        } else if meta.file_type().is_file() {
            let bytes = read_file_nofollow(&sp)?;
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(&dp)
                .map_err(|e| ApiError::new(ErrorCode::Internal, format!("failed to write ro file: {e}")))?;
            f.write_all(&bytes)
                .and_then(|_| f.sync_all())
                .map_err(|e| ApiError::new(ErrorCode::Internal, format!("failed to sync ro file: {e}")))?;
            drop(f);
            fs::set_permissions(&dp, fs::Permissions::from_mode(0o400)).map_err(|e| {
                ApiError::new(ErrorCode::Internal, format!("failed to chmod ro file: {e}"))
            })?;
        } else {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "unexpected symlink or special file during readonly copy",
            ));
        }
    }
    Ok(())
}

fn chmod_tree_readonly_dirs(dir: &Path) -> Result<(), ApiError> {
    for entry in fs::read_dir(dir)
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("failed to read dir: {e}")))?
    {
        let entry = entry.map_err(|e| {
            ApiError::new(ErrorCode::Internal, format!("dir entry error: {e}"))
        })?;
        let p = entry.path();
        let meta = fs::symlink_metadata(&p).map_err(|e| {
            ApiError::new(ErrorCode::Internal, format!("failed to stat dir entry: {e}"))
        })?;
        if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
            chmod_tree_readonly_dirs(&p)?;
        } else if meta.file_type().is_file() {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).map_err(|e| {
                ApiError::new(ErrorCode::Internal, format!("failed to chmod file: {e}"))
            })?;
        }
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o500)).map_err(|e| {
        ApiError::new(ErrorCode::Internal, format!("failed to chmod dir: {e}"))
    })?;
    Ok(())
}

/// Compute canonical `(tree_sha256, total_files, total_bytes)` over `readonly/vendor/` and
/// `readonly/config.toml`, enforcing zero symlinks, hardlinks, credentials, or writable bits.
fn hash_readonly_store(
    readonly_dir: &Path,
    require_readonly_modes: bool,
) -> Result<(SnapshotDigest, u64, u64), ApiError> {
    let mut records = Vec::new();
    let mut total_files = 0u64;
    let mut total_bytes = 0u64;

    let vendor_dir = readonly_dir.join(VENDOR_SUBDIR);
    let vendor_meta = fs::symlink_metadata(&vendor_dir).map_err(|e| {
        corrupt_bundle_err(format!("immutable vendor directory missing or unreadable: {e}"))
    })?;
    if vendor_meta.file_type().is_symlink() || !vendor_meta.is_dir() {
        return Err(corrupt_bundle_err("immutable vendor path is not a directory"));
    }
    if require_readonly_modes && (vendor_meta.mode() & 0o222 != 0) {
        return Err(corrupt_bundle_err("immutable vendor directory is writable"));
    }

    hash_dir_recursive(
        readonly_dir,
        &vendor_dir,
        require_readonly_modes,
        &mut records,
        &mut total_files,
        &mut total_bytes,
    )?;

    let config_path = readonly_dir.join(CONFIG_FILE);
    let config_meta = fs::symlink_metadata(&config_path)
        .map_err(|e| corrupt_bundle_err(format!("immutable Cargo config missing: {e}")))?;
    if config_meta.file_type().is_symlink() || !config_meta.is_file() {
        return Err(corrupt_bundle_err("immutable Cargo config is not a regular file"));
    }
    if require_readonly_modes && (config_meta.mode() & 0o222 != 0) {
        return Err(corrupt_bundle_err("immutable Cargo config is writable"));
    }
    let config_bytes = read_file_nofollow(&config_path)
        .map_err(|e| corrupt_bundle_err(format!("failed to read immutable Cargo config: {}", e.message)))?;
    total_files += 1;
    total_bytes += config_bytes.len() as u64;
    records.push((CONFIG_FILE.to_string(), config_bytes.len() as u64, sha256_hex(&config_bytes)));

    records.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256::new();
    for (rel, len, digest) in records {
        hasher.update(rel.as_bytes());
        hasher.update([0]);
        hasher.update(len.to_be_bytes());
        hasher.update(digest.as_bytes());
        hasher.update(b"\n");
    }
    let tree_digest = SnapshotDigest::parse(format!("sha256:{}", hex::encode(hasher.finalize())))
        .expect("sha256 hex digest is valid");
    Ok((tree_digest, total_files, total_bytes))
}

fn hash_dir_recursive(
    root: &Path,
    cur: &Path,
    require_readonly_modes: bool,
    records: &mut Vec<(String, u64, String)>,
    total_files: &mut u64,
    total_bytes: &mut u64,
) -> Result<(), ApiError> {
    let mut entries: Vec<_> = fs::read_dir(cur)
        .map_err(|e| corrupt_bundle_err(format!("failed to read immutable store dir: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| corrupt_bundle_err(format!("failed to iterate immutable store dir: {e}")))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let path = entry.path();
        let rel = path.strip_prefix(root).expect("prefix matches");
        let rel_str = rel
            .to_str()
            .ok_or_else(|| corrupt_bundle_err("non-UTF-8 path in immutable store"))?;
        let fname = entry.file_name();
        let name_str = fname
            .to_str()
            .ok_or_else(|| corrupt_bundle_err("non-UTF-8 entry in immutable store"))?;
        if name_str == ".git" || name_str == ".netrc" {
            return Err(corrupt_bundle_err(format!(
                "forbidden entry '{rel_str}' in immutable store"
            )));
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| corrupt_bundle_err(format!("failed to stat '{rel_str}': {e}")))?;
        if require_readonly_modes && (meta.mode() & 0o222 != 0) {
            return Err(corrupt_bundle_err(format!(
                "immutable store entry '{rel_str}' has writable mode 0o{:04o}",
                meta.mode() & 0o7777
            )));
        }
        let ft = meta.file_type();
        if ft.is_symlink() {
            return Err(corrupt_bundle_err(format!(
                "symlink '{rel_str}' forbidden in immutable store"
            )));
        } else if ft.is_dir() {
            hash_dir_recursive(
                root,
                &path,
                require_readonly_modes,
                records,
                total_files,
                total_bytes,
            )?;
        } else if ft.is_file() {
            if meta.nlink() > 1 {
                return Err(corrupt_bundle_err(format!(
                    "hardlink '{rel_str}' forbidden in immutable store"
                )));
            }
            let bytes = read_file_nofollow(&path).map_err(|e| {
                corrupt_bundle_err(format!("failed to read '{rel_str}': {}", e.message))
            })?;
            *total_files += 1;
            *total_bytes += bytes.len() as u64;
            records.push((rel_str.to_string(), bytes.len() as u64, sha256_hex(&bytes)));
        } else {
            return Err(corrupt_bundle_err(format!(
                "special file '{rel_str}' forbidden in immutable store"
            )));
        }
    }
    Ok(())
}

fn corrupt_bundle_err(msg: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::Conflict, msg).with_detail("reason", "corrupt_dependency_bundle")
}

/// Prepare a verified, content-addressed, immutable Rust dependency bundle on the trusted host path.
///
/// Never imports host credentials, mutable Cargo config, Git hooks, or host home directories.
/// Never silently enables networking when `allow_network == false`.
pub fn prepare_rust_dependency_bundle(
    req: &PrepareRustDepsRequest,
) -> Result<PreparedRustBundle, ApiError> {
    let bundles_dir = ensure_private_dir_chain(&req.state_dir)?;
    let store_mgr = RustCacheStoreManager::open_with_persisted_budgets(&req.state_dir)?;
    if store_mgr
        .budgets()
        .is_store_disabled(RustCacheStoreKind::Dependencies)
    {
        store_mgr.record_budget_refusal("cache_store_disabled");
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "Rust dependency bundle store is explicitly disabled by host configuration",
        )
        .with_detail("reason", "cache_store_disabled")
        .with_detail("store", "dependencies"));
    }

    let cargo_toml_path = req.source_dir.join("Cargo.toml");
    let cargo_lock_path = req.source_dir.join("Cargo.lock");
    if !cargo_toml_path.is_file() {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            format!("missing Cargo.toml in '{}'", req.source_dir.display()),
        ));
    }
    if !cargo_lock_path.is_file() {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            format!(
                "missing Cargo.lock in '{}'; MitiBox requires a locked dependency graph",
                req.source_dir.display()
            ),
        ));
    }
    let lock_bytes = read_file_nofollow(&cargo_lock_path)?;
    let lock_str = std::str::from_utf8(&lock_bytes).map_err(|_| {
        ApiError::new(ErrorCode::InvalidRequest, "Cargo.lock is not valid UTF-8")
    })?;
    let lockfile_sha256 = SnapshotDigest::from_bytes(&lock_bytes);
    let all_pkgs = parse_cargo_lock(lock_str)?;
    let external_pkgs: Vec<LockedPackage> = all_pkgs
        .into_iter()
        .filter(|p| p.source.is_some())
        .collect();

    // Enforce explicit offline mode during preparation — never silently enable networking.
    if !req.allow_network {
        for pkg in &external_pkgs {
            let src = pkg.source.as_deref().unwrap_or("");
            if src.starts_with("registry+") && req.local_registry_dir.is_none() {
                return Err(ApiError::new(
                    ErrorCode::InvalidRequest,
                    format!(
                        "offline preparation cannot fetch registry crate '{} {}' without --local-registry or explicit --allow-network",
                        pkg.name, pkg.version
                    ),
                )
                .with_detail("network_mode", "offline"));
            }
            if let Some(rest) = src.strip_prefix("git+") {
                if !rest.starts_with("file://") {
                    return Err(ApiError::new(
                        ErrorCode::InvalidRequest,
                        format!(
                            "offline preparation cannot fetch non-file git crate '{} {}' ({src}) without explicit --allow-network",
                            pkg.name, pkg.version
                        ),
                    )
                    .with_detail("network_mode", "offline"));
                }
            }
        }
    }

    let cargo_bin = resolve_direct_cargo_bin(req.cargo_bin.as_deref())?;
    let git_dir = resolve_git_dir(req.git_bin.as_deref())?;

    struct TempPrepDir(PathBuf);
    impl TempPrepDir {
        fn create() -> Result<Self, ApiError> {
            let base = std::env::temp_dir();
            let pid = std::process::id();
            for attempt in 0u64..16 {
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                let p = base.join(format!("mitibox-rust-prep-{pid}-{nanos}-{attempt}"));
                match fs::DirBuilder::new().mode(0o700).create(&p) {
                    Ok(()) => return Ok(Self(p)),
                    Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
                    Err(e) => {
                        return Err(ApiError::new(
                            ErrorCode::Internal,
                            format!("failed to create preparation temp dir: {e}"),
                        ));
                    }
                }
            }
            Err(ApiError::new(
                ErrorCode::Internal,
                "failed to allocate unique preparation temp dir",
            ))
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }
    impl Drop for TempPrepDir {
        fn drop(&mut self) {
            let _ = remove_readonly_tree(&self.0);
        }
    }

    let prep_tmp_root = TempPrepDir::create()?;
    let prep_home = prep_tmp_root.path().join("home");
    let prep_cargo_home = prep_tmp_root.path().join("cargo-home");
    let prep_tmp = prep_tmp_root.path().join("tmp");
    let prep_project = prep_tmp_root.path().join("project");
    let empty_git_template = prep_tmp_root.path().join("empty-git-template");
    let raw_vendor = prep_tmp_root.path().join("raw-vendor");
    for d in [
        &prep_home,
        &prep_cargo_home,
        &prep_tmp,
        &prep_project,
        &empty_git_template,
    ] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(d)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("mkdir failed: {e}")))?;
    }

    // Verify isolated cargo binary version matches the pinned image toolchain.
    let isolated_env = IsolatedCargoEnv {
        cargo_bin: &cargo_bin,
        git_dir: &git_dir,
        home: &prep_home,
        cargo_home: &prep_cargo_home,
        tmp_dir: &prep_tmp,
        empty_git_template: &empty_git_template,
        allow_network: false,
    };
    let cargo_ver_out = run_isolated_cargo(&isolated_env, &prep_project, &["-V"])?;
    if !cargo_ver_out.status.success() {
        return Err(ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!(
                "isolated cargo '-V' failed: {}",
                String::from_utf8_lossy(&cargo_ver_out.stderr).trim()
            ),
        ));
    }
    let host_cargo_ver = String::from_utf8_lossy(&cargo_ver_out.stdout)
        .trim()
        .to_string();
    if host_cargo_ver != req.expected_toolchain.cargo_version {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            format!(
                "preparation cargo version '{host_cargo_ver}' does not match pinned image cargo version '{}'",
                req.expected_toolchain.cargo_version
            ),
        ));
    }

    copy_sanitized_project(&req.source_dir, &prep_project)?;

    // Configure ONLY the explicit local registry mirror inside the ephemeral prep CARGO_HOME.
    if let Some(ref reg_dir) = req.local_registry_dir {
        let canon_reg = fs::canonicalize(reg_dir).map_err(|e| {
            ApiError::new(
                ErrorCode::InvalidRequest,
                format!("local registry directory '{}' unavailable: {e}", reg_dir.display()),
            )
        })?;
        let prep_cfg = format!(
            "[source.crates-io]\nreplace-with = \"prep-local-registry\"\n\n[source.prep-local-registry]\nlocal-registry = \"{}\"\n",
            canon_reg.display()
        );
        write_file_atomic(&prep_cargo_home.join(CONFIG_FILE), prep_cfg.as_bytes(), 0o600)?;
    }

    let vendor_env = IsolatedCargoEnv {
        allow_network: req.allow_network,
        ..isolated_env
    };
    let vendor_out = run_isolated_cargo(
        &vendor_env,
        &prep_project,
        &[
            "vendor",
            "--locked",
            "--versioned-dirs",
            "--respect-source-config",
            raw_vendor
                .to_str()
                .ok_or_else(|| ApiError::new(ErrorCode::Internal, "raw vendor path not UTF-8"))?,
        ],
    )?;
    if !vendor_out.status.success() {
        return Err(ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!(
                "cargo vendor failed during trusted preparation: {}",
                String::from_utf8_lossy(&vendor_out.stderr).trim()
            ),
        ));
    }

    let sources = if external_pkgs.is_empty() {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&raw_vendor)
            .or_else(|e| {
                if e.kind() == std::io::ErrorKind::AlreadyExists {
                    Ok(())
                } else {
                    Err(e)
                }
            })
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("vendor mkdir failed: {e}")))?;
        Vec::new()
    } else {
        audit_and_verify_vendor_dir(&raw_vendor, &external_pkgs)?
    };

    let offline_cfg = generate_offline_cargo_config(&sources)?;
    let config_sha256 = SnapshotDigest::from_bytes(offline_cfg.as_bytes());

    let round_alloc = |byte_len: usize| -> u64 {
        (byte_len as u64)
            .div_ceil(4096)
            .max(1)
            .saturating_mul(4096)
    };

    // Bound ACTUAL in-progress staging bytes BEFORE writing into `bundles_dir`, including exact
    // variable-length Cargo configs (x2) and variable-length `sources`-bearing manifests!
    let raw_vendor_alloc = measure_disk_allocation(&raw_vendor)?.allocated_bytes;
    let placeholder_id = RustDepBundleId::parse(format!("rdep_{}", "0".repeat(32)))
        .expect("placeholder bundle id is valid");
    let placeholder_tree = SnapshotDigest::parse(format!("sha256:{}", "0".repeat(64)))
        .expect("placeholder tree digest is valid");
    let est_registry_crates = sources
        .iter()
        .filter(|s| s.kind == VerifiedSourceKind::Registry)
        .count() as u32;
    let est_git_crates = sources
        .iter()
        .filter(|s| s.kind == VerifiedSourceKind::Git)
        .count() as u32;
    let est_host_manifest_len = serde_json::to_vec_pretty(&RustDepBundleManifest {
        schema_version: RUST_DEP_BUNDLE_SCHEMA_VERSION,
        bundle_id: placeholder_id.clone(),
        project_id: req.project_id.clone(),
        trust_boundary: req.trust_boundary.clone(),
        image_ref: req.image.as_str().to_string(),
        image_digest: req.image.digest().to_string(),
        toolchain: req.expected_toolchain.clone(),
        lockfile_sha256: lockfile_sha256.clone(),
        sources: sources.clone(),
        config_sha256: config_sha256.clone(),
        tree_sha256: placeholder_tree.clone(),
        total_files: u64::MAX,
        total_bytes: u64::MAX,
    })
    .map(|v| v.len())
    .unwrap_or(4096);
    let est_guest_manifest_len = serde_json::to_vec_pretty(&SanitizedBundleManifest {
        schema_version: RUST_DEP_BUNDLE_SCHEMA_VERSION,
        bundle_id: placeholder_id,
        project_id: req.project_id.clone(),
        trust_boundary: req.trust_boundary.clone(),
        image_digest: req.image.digest().to_string(),
        toolchain: req.expected_toolchain.clone(),
        lockfile_sha256: lockfile_sha256.clone(),
        registry_crates: est_registry_crates,
        git_crates: est_git_crates,
        total_vendored_crates: sources.len() as u32,
        config_sha256: config_sha256.clone(),
        tree_sha256: placeholder_tree,
    })
    .map(|v| v.len())
    .unwrap_or(4096);
    let pre_stage_est = raw_vendor_alloc
        .saturating_add(round_alloc(offline_cfg.len()).saturating_mul(2))
        .saturating_add(round_alloc(est_guest_manifest_len))
        .saturating_add(round_alloc(est_host_manifest_len));
    let mut pre_reservation = match store_mgr.reserve_budget(
        RustCacheStoreKind::Dependencies,
        Some(&req.project_id),
        pre_stage_est,
        "dep_bundle_stage",
        &[],
    ) {
        Ok(r) => Some(r),
        Err(err) => {
            if err.details.get("reason").map(String::as_str) != Some("cache_store_disabled") {
                store_mgr.record_budget_refusal("cache_budget_exceeded");
            }
            return Err(err);
        }
    };

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let staging_name = format!(".staging-{}-{nanos}", std::process::id());
    let staging_dir = bundles_dir.join(&staging_name);
    let _staging_lease = store_mgr.acquire_lease(
        RustCacheStoreKind::Dependencies,
        &staging_name,
        LeaseHolderKind::ActiveWriter,
        req.project_id.as_str(),
    )?;
    let res = (|| -> Result<PreparedRustBundle, ApiError> {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&staging_dir)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("staging mkdir failed: {e}")))?;
        let ro_dir = staging_dir.join(READONLY_SUBDIR);
        let ro_vendor = ro_dir.join(VENDOR_SUBDIR);
        let ro_dot_cargo = ro_dir.join(DOT_CARGO_SUBDIR);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&ro_dir)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("ro mkdir failed: {e}")))?;
        copy_tree_readonly(&raw_vendor, &ro_vendor)?;
        write_file_atomic(&ro_dir.join(CONFIG_FILE), offline_cfg.as_bytes(), 0o400)?;
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&ro_dot_cargo)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("dot-cargo mkdir failed: {e}")))?;
        write_file_atomic(&ro_dot_cargo.join(CONFIG_FILE), offline_cfg.as_bytes(), 0o400)?;

        let (tree_sha256, total_files, total_bytes) = hash_readonly_store(&ro_dir, false)?;

        // Content-addressed bundle ID binds project, trust boundary, image, toolchain, lockfile, and tree.
        let id_material = format!(
            "v{RUST_DEP_BUNDLE_SCHEMA_VERSION}|{}|{}|{}|{}|{}|{}|{}|{}",
            req.project_id,
            req.trust_boundary,
            req.image.digest(),
            req.expected_toolchain.toolchain,
            req.expected_toolchain.rustc_commit_hash,
            req.expected_toolchain.target,
            lockfile_sha256,
            tree_sha256,
        );
        let id_hex = &sha256_hex(id_material.as_bytes())[..32];
        let bundle_id = RustDepBundleId::parse(format!("rdep_{id_hex}"))
            .expect("derived RustDepBundleId is valid");

        let registry_crates = sources
            .iter()
            .filter(|s| s.kind == VerifiedSourceKind::Registry)
            .count() as u32;
        let git_crates = sources
            .iter()
            .filter(|s| s.kind == VerifiedSourceKind::Git)
            .count() as u32;

        let manifest = RustDepBundleManifest {
            schema_version: RUST_DEP_BUNDLE_SCHEMA_VERSION,
            bundle_id: bundle_id.clone(),
            project_id: req.project_id.clone(),
            trust_boundary: req.trust_boundary.clone(),
            image_ref: req.image.as_str().to_string(),
            image_digest: req.image.digest().to_string(),
            toolchain: req.expected_toolchain.clone(),
            lockfile_sha256: lockfile_sha256.clone(),
            sources,
            config_sha256: config_sha256.clone(),
            tree_sha256: tree_sha256.clone(),
            total_files,
            total_bytes,
        };
        let sanitized = SanitizedBundleManifest {
            schema_version: manifest.schema_version,
            bundle_id: manifest.bundle_id.clone(),
            project_id: manifest.project_id.clone(),
            trust_boundary: manifest.trust_boundary.clone(),
            image_digest: manifest.image_digest.clone(),
            toolchain: manifest.toolchain.clone(),
            lockfile_sha256: manifest.lockfile_sha256.clone(),
            registry_crates,
            git_crates,
            total_vendored_crates: manifest.sources.len() as u32,
            config_sha256: manifest.config_sha256.clone(),
            tree_sha256: manifest.tree_sha256.clone(),
        };

        let guest_bytes = serde_json::to_vec_pretty(&sanitized)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("manifest encode failed: {e}")))?;
        let host_bytes = serde_json::to_vec_pretty(&manifest)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("manifest encode failed: {e}")))?;

        // Extend reservation BEFORE writing variable-size manifests if actual staging + manifests
        // exceeds the pre-stage reservation!
        let cur_stage_alloc = measure_disk_allocation(&staging_dir)?.allocated_bytes;
        let needed_with_manifests = cur_stage_alloc
            .saturating_add(round_alloc(guest_bytes.len()))
            .saturating_add(round_alloc(host_bytes.len()));
        if let Some(ref cur_res) = pre_reservation {
            if needed_with_manifests > cur_res.reserved_bytes() {
                drop(pre_reservation.take());
                match store_mgr.reserve_budget_excluding(
                    RustCacheStoreKind::Dependencies,
                    Some(&req.project_id),
                    needed_with_manifests,
                    "dep_bundle_stage_extend",
                    &[],
                    Some(&staging_name),
                ) {
                    Ok(r) => {
                        pre_reservation = Some(r);
                    }
                    Err(err) => {
                        if err.details.get("reason").map(String::as_str)
                            != Some("cache_store_disabled")
                        {
                            store_mgr.record_budget_refusal("cache_budget_exceeded");
                        }
                        return Err(err);
                    }
                }
            }
        }

        write_file_atomic(&ro_dir.join(GUEST_MANIFEST_FILE), &guest_bytes, 0o400)?;
        write_file_atomic(&staging_dir.join(BUNDLE_MANIFEST_FILE), &host_bytes, 0o400)?;

        chmod_tree_readonly_dirs(&ro_dir)?;
        fs::set_permissions(&staging_dir, fs::Permissions::from_mode(0o700)).map_err(|e| {
            ApiError::new(ErrorCode::Internal, format!("failed to lock bundle dir: {e}"))
        })?;

        let final_dir = bundles_dir.join(bundle_id.as_str());
        if final_dir.exists() {
            let _ = remove_readonly_tree(&staging_dir);
            drop(pre_reservation.take());
            let policy = RustDependencyPolicy::with_allowed_projects(
                req.trust_boundary.clone(),
                [req.project_id.clone()],
            );
            let verified_tc = VerifiedImageToolchain {
                toolchain: req.expected_toolchain.toolchain.clone(),
                rustc_release: req.expected_toolchain.rustc_release.clone(),
                rustc_commit_hash: req.expected_toolchain.rustc_commit_hash.clone(),
                cargo_version: req.expected_toolchain.cargo_version.clone(),
                installed_targets: vec![req.expected_toolchain.target.clone()],
            };
            verify_rust_dep_bundle(
                &req.state_dir,
                &policy,
                req.image.digest(),
                &verified_tc,
                &RustEnvironmentConfig {
                    project_id: req.project_id.clone(),
                    trust_boundary: req.trust_boundary.clone(),
                    dep_bundle_id: Some(bundle_id),
                    toolchain: Some(req.expected_toolchain.toolchain.clone()),
                    target: Some(req.expected_toolchain.target.clone()),
                    backend: Default::default(),
                    compiler_cache: mitibox_protocol::RustCompilerCacheMode::Off,
                    warm_seed: None,
                },
                lock_str,
            )?;
            store_mgr.touch_entry(RustCacheStoreKind::Dependencies, manifest.bundle_id.as_str());
            return Ok(PreparedRustBundle {
                manifest,
                bundle_dir: final_dir,
                reused_existing: true,
            });
        }

        // Release initial pre-stage estimate and reserve exact sealed staging directory footprint
        // (including `readonly/` and `bundle.manifest.json`) before atomic publish.
        drop(pre_reservation.take());
        let staging_alloc = measure_disk_allocation(&staging_dir)?.allocated_bytes;
        let reservation = match store_mgr.reserve_budget_excluding(
            RustCacheStoreKind::Dependencies,
            Some(&req.project_id),
            staging_alloc,
            "dep_bundle_prepare",
            &[],
            Some(&staging_name),
        ) {
            Ok(r) => r,
            Err(err) => {
                if err.details.get("reason").map(String::as_str) != Some("cache_store_disabled") {
                    store_mgr.record_budget_refusal("cache_budget_exceeded");
                }
                return Err(err);
            }
        };

        fs::rename(&staging_dir, &final_dir).map_err(|e| {
            ApiError::new(
                ErrorCode::Internal,
                format!("failed to publish dependency bundle atomically: {e}"),
            )
        })?;
        if let Ok(dir) = fs::File::open(&bundles_dir) {
            let _ = dir.sync_all();
        }
        store_mgr.touch_entry(RustCacheStoreKind::Dependencies, manifest.bundle_id.as_str());
        reservation.commit();
        Ok(PreparedRustBundle {
            manifest,
            bundle_dir: final_dir,
            reused_existing: false,
        })
    })();

    if res.is_err() {
        let _ = remove_readonly_tree(&staging_dir);
    }
    res
}

fn missing_offline_inputs_err(
    project_id: &ProjectId,
    trust_boundary: &TrustBoundaryId,
    bundle_id: Option<&RustDepBundleId>,
) -> ApiError {
    let target_desc = match bundle_id {
        Some(id) => format!("offline Rust dependency bundle '{id}' is missing"),
        None => "no offline Rust dependency bundle was supplied".to_string(),
    };
    let action = format!(
        "run `mitibox rust prepare --source <project-dir> --project {project_id} --trust-boundary {trust_boundary} --image <repo>@sha256:<digest>` on the trusted host path and retry with `--rust-bundle <rdep_...>` (networking remains disabled)"
    );
    ApiError::new(
        ErrorCode::NotFound,
        format!("{target_desc}; {action}"),
    )
    .with_detail("reason", "missing_offline_rust_inputs")
    .with_detail("network_mode", "offline")
    .with_detail("action", action)
}

/// Inspect one bundle manifest from `<state_dir>/rust-deps/bundles/<bundle_id>`.
pub fn inspect_rust_dep_bundle(
    state_dir: &Path,
    bundle_id: &RustDepBundleId,
) -> Result<RustDepBundleManifest, ApiError> {
    let bundles_dir = ensure_private_dir_chain(state_dir)?;
    let bundle_dir = bundles_dir.join(bundle_id.as_str());
    let dir_meta = fs::symlink_metadata(&bundle_dir).map_err(|_| {
        ApiError::new(
            ErrorCode::NotFound,
            format!("Rust dependency bundle '{bundle_id}' was not found"),
        )
        .with_detail("reason", "missing_offline_rust_inputs")
        .with_detail("network_mode", "offline")
    })?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return Err(corrupt_bundle_err(
            "Rust dependency bundle path is not a regular directory",
        ));
    }
    let manifest_path = bundle_dir.join(BUNDLE_MANIFEST_FILE);
    let manifest_meta = fs::symlink_metadata(&manifest_path)
        .map_err(|_| corrupt_bundle_err("Rust dependency bundle manifest is missing"))?;
    if manifest_meta.file_type().is_symlink() || !manifest_meta.is_file() {
        return Err(corrupt_bundle_err(
            "Rust dependency bundle manifest is not a regular file",
        ));
    }
    if manifest_meta.uid() != current_euid() {
        return Err(corrupt_bundle_err(
            "Rust dependency bundle manifest owner UID mismatch",
        ));
    }
    let bytes = read_file_nofollow(&manifest_path)
        .map_err(|_| corrupt_bundle_err("Rust dependency bundle manifest unreadable"))?;
    let manifest: RustDepBundleManifest = serde_json::from_slice(&bytes)
        .map_err(|e| corrupt_bundle_err(format!("Rust dependency bundle manifest malformed: {e}")))?;
    if manifest.schema_version != RUST_DEP_BUNDLE_SCHEMA_VERSION {
        return Err(corrupt_bundle_err(format!(
            "unsupported Rust dependency bundle schema version {}",
            manifest.schema_version
        )));
    }
    if &manifest.bundle_id != bundle_id {
        return Err(corrupt_bundle_err(
            "Rust dependency bundle ID does not match manifest",
        ));
    }
    Ok(manifest)
}

/// List all valid bundle manifests under `<state_dir>/rust-deps/bundles/`.
pub fn list_rust_dep_bundles(state_dir: &Path) -> Result<Vec<RustDepBundleManifest>, ApiError> {
    let bundles_dir = ensure_private_dir_chain(state_dir)?;
    let mut entries: Vec<_> = fs::read_dir(&bundles_dir)
        .map_err(|e| {
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("failed to read Rust dependency bundles dir: {e}"),
            )
        })?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| {
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("failed to iterate Rust dependency bundles dir: {e}"),
            )
        })?;
    entries.sort_by_key(|e| e.file_name());
    let mut out = Vec::new();
    for entry in entries {
        let name = entry.file_name();
        let Some(name_str) = name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') {
            continue;
        }
        let Ok(bundle_id) = RustDepBundleId::parse(name_str) else {
            continue;
        };
        if let Ok(manifest) = inspect_rust_dep_bundle(state_dir, &bundle_id) {
            out.push(manifest);
        }
    }
    Ok(out)
}

/// Authorize, verify integrity, verify toolchain/image/lockfile match, and return the immutable
/// mount paths and dependency reuse report for a Rust environment.
pub fn verify_rust_dep_bundle(
    state_dir: &Path,
    policy: &RustDependencyPolicy,
    image_digest: &str,
    image_toolchain: &VerifiedImageToolchain,
    rust_cfg: &RustEnvironmentConfig,
    lockfile_contents: &str,
) -> Result<VerifiedRustBundleMount, ApiError> {
    check_rust_dep_bundle(state_dir, policy, image_digest, image_toolchain, rust_cfg, lockfile_contents, false)
}

pub(crate) fn check_rust_dep_bundle(
    state_dir: &Path,
    policy: &RustDependencyPolicy,
    image_digest: &str,
    image_toolchain: &VerifiedImageToolchain,
    rust_cfg: &RustEnvironmentConfig,
    lockfile_contents: &str,
    payload_unchanged: bool,
) -> Result<VerifiedRustBundleMount, ApiError> {
    policy.authorize(&rust_cfg.project_id, &rust_cfg.trust_boundary)?;

    let Some(ref bundle_id) = rust_cfg.dep_bundle_id else {
        return Err(missing_offline_inputs_err(
            &rust_cfg.project_id,
            &rust_cfg.trust_boundary,
            None,
        ));
    };

    let bundles_dir = ensure_private_dir_chain(state_dir)?;
    let store_mgr = RustCacheStoreManager::open_with_persisted_budgets(state_dir)?;
    if store_mgr
        .budgets()
        .is_store_disabled(RustCacheStoreKind::Dependencies)
    {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "Rust dependency bundle store is explicitly disabled by host configuration",
        )
        .with_detail("reason", "cache_store_disabled")
        .with_detail("store", "dependencies"));
    }
    let _reader_lease = store_mgr.acquire_lease(
        RustCacheStoreKind::Dependencies,
        bundle_id.as_str(),
        LeaseHolderKind::ActiveReader,
        rust_cfg.project_id.as_str(),
    )?;
    let bundle_dir = bundles_dir.join(bundle_id.as_str());
    if fs::symlink_metadata(&bundle_dir).is_err() {
        return Err(missing_offline_inputs_err(
            &rust_cfg.project_id,
            &rust_cfg.trust_boundary,
            Some(bundle_id),
        ));
    }

    let manifest = inspect_rust_dep_bundle(state_dir, bundle_id)?;

    // Enforce project and trust boundary scoping strictly outside the guest without leaking the
    // owning project or boundary name in the error payload.
    if manifest.project_id != rust_cfg.project_id
        || manifest.trust_boundary != rust_cfg.trust_boundary
    {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "requested Rust dependency bundle is not authorized for this project or trust boundary",
        )
        .with_detail("reason", "project_or_trust_boundary_denied"));
    }

    if manifest.image_digest != image_digest {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            format!(
                "Rust dependency bundle image digest mismatch (bundle={}, runtime={image_digest})",
                manifest.image_digest
            ),
        )
        .with_detail("reason", "toolchain_or_image_mismatch"));
    }

    if manifest.toolchain.toolchain != image_toolchain.toolchain
        || manifest.toolchain.rustc_commit_hash != image_toolchain.rustc_commit_hash
    {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            format!(
                "Rust dependency bundle toolchain mismatch (bundle={}, runtime={})",
                manifest.toolchain.toolchain, image_toolchain.toolchain
            ),
        )
        .with_detail("reason", "toolchain_or_image_mismatch"));
    }
    if let Some(ref req_tc) = rust_cfg.toolchain {
        if req_tc != &manifest.toolchain.toolchain {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!(
                    "requested toolchain '{req_tc}' does not match bundle toolchain '{}'",
                    manifest.toolchain.toolchain
                ),
            )
            .with_detail("reason", "toolchain_or_image_mismatch"));
        }
    }
    if !image_toolchain
        .installed_targets
        .iter()
        .any(|t| t == &manifest.toolchain.target)
    {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            format!(
                "bundle target '{}' is not installed in the active Rust image",
                manifest.toolchain.target
            ),
        )
        .with_detail("reason", "toolchain_or_image_mismatch"));
    }
    if let Some(ref req_target) = rust_cfg.target {
        if req_target != &manifest.toolchain.target {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!(
                    "requested target '{req_target}' does not match bundle target '{}'",
                    manifest.toolchain.target
                ),
            )
            .with_detail("reason", "toolchain_or_image_mismatch"));
        }
    }

    // Verify exact Cargo.lock match before touching the container.
    let actual_lock_digest = SnapshotDigest::from_bytes(lockfile_contents.as_bytes());
    if actual_lock_digest != manifest.lockfile_sha256 {
        let diff_summary = diff_lockfile_against_manifest(lockfile_contents, &manifest)
            .map(|d| d.summary())
            .unwrap_or_else(|_| "lockfile changed or unparseable".to_string());
        let action = format!(
            "Cargo.lock changed relative to bundle '{bundle_id}' ({diff_summary}); re-run `mitibox rust prepare --source <project-dir> --project {} --trust-boundary {} --image <repo>@sha256:<digest>` (networking remains disabled)",
            rust_cfg.project_id, rust_cfg.trust_boundary
        );
        return Err(ApiError::new(ErrorCode::Conflict, action.clone())
            .with_detail("reason", "lockfile_mismatch")
            .with_detail("lockfile_diff", diff_summary)
            .with_detail("network_mode", "offline")
            .with_detail("action", action));
    }

    if !payload_unchanged {
        verify_dep_bundle_payload_integrity(&bundle_dir, &manifest).map_err(corrupt_bundle_err)?;
    }
    let readonly_dir = bundle_dir.join(READONLY_SUBDIR);
    let dot_cargo_dir = readonly_dir.join(DOT_CARGO_SUBDIR);

    let registry_crates = manifest
        .sources
        .iter()
        .filter(|s| s.kind == VerifiedSourceKind::Registry)
        .count() as u32;
    let git_crates = manifest
        .sources
        .iter()
        .filter(|s| s.kind == VerifiedSourceKind::Git)
        .count() as u32;
    let total_vendored_crates = manifest.sources.len() as u32;

    let reuse_report = RustDependencyReuseReport {
        bundle_id: manifest.bundle_id.clone(),
        project_id: manifest.project_id.clone(),
        trust_boundary: manifest.trust_boundary.clone(),
        lockfile_sha256: manifest.lockfile_sha256.clone(),
        toolchain: manifest.toolchain.toolchain.clone(),
        target: manifest.toolchain.target.clone(),
        total_vendored_crates,
        registry_crates,
        git_crates,
        reused_crates: total_vendored_crates,
        fetched_crates: 0,
        unpacked_in_guest: 0,
        immutable_store_bytes: manifest.total_bytes,
        immutable_mount_verified: true,
    };

    store_mgr.touch_entry(RustCacheStoreKind::Dependencies, bundle_id.as_str());
    Ok(VerifiedRustBundleMount {
        readonly_dir,
        dot_cargo_dir,
        manifest,
        reuse_report,
    })
}

/// Verify full payload integrity, immutability, Cargo configs, and `tree_sha256` of a dependency
/// bundle against its parsed manifest without following symlinks.
pub fn verify_dep_bundle_payload_integrity(
    bundle_dir: &Path,
    manifest: &RustDepBundleManifest,
) -> Result<(), String> {
    let readonly_dir = bundle_dir.join(READONLY_SUBDIR);
    let dot_cargo_dir = readonly_dir.join(DOT_CARGO_SUBDIR);
    let ro_meta = fs::symlink_metadata(&readonly_dir)
        .map_err(|_| "immutable readonly directory missing".to_string())?;
    if ro_meta.file_type().is_symlink() || !ro_meta.is_dir() || (ro_meta.mode() & 0o222 != 0) {
        return Err("immutable readonly directory is invalid or writable".to_string());
    }

    for cfg_path in [
        readonly_dir.join(CONFIG_FILE),
        dot_cargo_dir.join(CONFIG_FILE),
    ] {
        let cmeta = fs::symlink_metadata(&cfg_path)
            .map_err(|_| "immutable Cargo config file missing".to_string())?;
        if cmeta.file_type().is_symlink() || !cmeta.is_file() || (cmeta.mode() & 0o222 != 0) {
            return Err("immutable Cargo config file is invalid or writable".to_string());
        }
        let cbytes = read_file_nofollow(&cfg_path)
            .map_err(|_| "immutable Cargo config file unreadable".to_string())?;
        if SnapshotDigest::from_bytes(&cbytes) != manifest.config_sha256 {
            return Err("immutable Cargo config digest mismatch".to_string());
        }
    }

    let (tree_sha256, total_files, total_bytes) =
        hash_readonly_store(&readonly_dir, true).map_err(|e| e.message)?;
    if tree_sha256 != manifest.tree_sha256
        || total_files != manifest.total_files
        || total_bytes != manifest.total_bytes
    {
        return Err(format!(
            "immutable Rust dependency bundle '{}' failed integrity check",
            manifest.bundle_id
        ));
    }
    Ok(())
}

/// Build the initial `RustEnvironmentStatus` from a verified dependency reuse report with
/// compiler cache explicitly disabled (`hits = 0`).
pub fn initial_rust_environment_status(
    reuse_report: RustDependencyReuseReport,
) -> RustEnvironmentStatus {
    RustEnvironmentStatus {
        profile: EnvironmentProfile::RustShell,
        dependency_reuse: reuse_report,
        backend: None,
        compiler_cache: RustCompilerReuseReport::disabled(),
        internal_paths: rust_internal_paths(),
        warm_seed: None,
    }
}

/// Build the initial `RustEnvironmentStatus` with the opt-in mediated compiler cache enabled.
pub fn initial_rust_environment_status_with_cache(
    reuse_report: RustDependencyReuseReport,
) -> RustEnvironmentStatus {
    RustEnvironmentStatus {
        profile: EnvironmentProfile::RustShell,
        dependency_reuse: reuse_report,
        backend: None,
        compiler_cache: RustCompilerReuseReport::enabled_empty(
            crate::rust_cache_wire::RUST_CACHE_BACKEND_NAME,
        ),
        internal_paths: rust_internal_paths_with_cache(true),
        warm_seed: None,
    }
}

/// Parse NDJSON lines from `cargo build --offline --locked --message-format=json` into a
/// `RustCompilerReuseReport` kept strictly separate from `RustDependencyReuseReport`.
pub fn parse_cargo_json_build_report(ndjson: &str) -> RustCompilerReuseReport {
    let mut compiled_fresh = 0u32;
    let mut target_fresh = 0u32;
    for line in ndjson.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with('{') {
            continue;
        }
        let Ok(val) = serde_json::from_str::<Value>(trimmed) else {
            continue;
        };
        if val.get("reason").and_then(Value::as_str) != Some("compiler-artifact") {
            continue;
        }
        match val.get("fresh").and_then(Value::as_bool) {
            Some(true) => target_fresh += 1,
            Some(false) => compiled_fresh += 1,
            None => {}
        }
    }
    RustCompilerReuseReport {
        enabled: false,
        backend: None,
        hits: 0,
        misses: compiled_fresh,
        bypasses: 0,
        rejected_restores: 0,
        restore_bytes: 0,
        restore_duration_us: 0,
        bypass_reasons: BTreeMap::new(),
        compiled_fresh,
        target_fresh,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_toolchain() -> RustToolchainRecord {
        let rustc_out = Command::new("rustc").args(["-Vv"]).output().unwrap();
        assert!(rustc_out.status.success());
        let vv = String::from_utf8_lossy(&rustc_out.stdout);
        let release = vv
            .lines()
            .find_map(|l| l.strip_prefix("release: "))
            .unwrap()
            .to_string();
        let commit = vv
            .lines()
            .find_map(|l| l.strip_prefix("commit-hash: "))
            .unwrap()
            .to_string();
        let host = vv
            .lines()
            .find_map(|l| l.strip_prefix("host: "))
            .unwrap()
            .to_string();
        let cargo_bin = resolve_direct_cargo_bin(None).unwrap();
        let cargo_out = Command::new(cargo_bin).arg("-V").output().unwrap();
        let cargo_version = String::from_utf8_lossy(&cargo_out.stdout)
            .trim()
            .to_string();
        RustToolchainRecord {
            toolchain: format!("{release}-{host}"),
            rustc_release: release,
            rustc_commit_hash: commit,
            cargo_version,
            target: host,
        }
    }

    fn write_min_tar_gz_crate(crate_name: &str, version: &str, lib_rs: &str) -> (Vec<u8>, String) {
        let dir = tempfile::tempdir().unwrap();
        let pkg_dir = dir.path().join(format!("{crate_name}-{version}"));
        fs::create_dir_all(pkg_dir.join("src")).unwrap();
        fs::write(
            pkg_dir.join("Cargo.toml"),
            format!("[package]\nname = \"{crate_name}\"\nversion = \"{version}\"\nedition = \"2021\"\n"),
        )
        .unwrap();
        fs::write(pkg_dir.join("src/lib.rs"), lib_rs).unwrap();
        let crate_file = dir.path().join(format!("{crate_name}-{version}.crate"));
        let status = Command::new("tar")
            .args([
                "-czf",
                crate_file.to_str().unwrap(),
                "-C",
                dir.path().to_str().unwrap(),
                &format!("{crate_name}-{version}"),
            ])
            .status()
            .unwrap();
        assert!(status.success());
        let bytes = fs::read(&crate_file).unwrap();
        let cksum = sha256_hex(&bytes);
        (bytes, cksum)
    }

    fn build_local_registry(reg_dir: &Path, crate_name: &str, version: &str, lib_rs: &str) -> String {
        let (bytes, cksum) = write_min_tar_gz_crate(crate_name, version, lib_rs);
        fs::create_dir_all(reg_dir.join("index")).unwrap();
        fs::write(reg_dir.join(format!("{crate_name}-{version}.crate")), &bytes).unwrap();
        // Cargo local-registry index layout: 1/2/3/3+ chars.
        let index_rel = match crate_name.len() {
            1 => format!("1/{crate_name}"),
            2 => format!("2/{crate_name}"),
            3 => format!("3/{}/{crate_name}", &crate_name[..1]),
            _ => format!("{}/{}/{crate_name}", &crate_name[..2], &crate_name[2..4]),
        };
        let index_path = reg_dir.join("index").join(index_rel);
        fs::create_dir_all(index_path.parent().unwrap()).unwrap();
        let line = serde_json::json!({
            "name": crate_name,
            "vers": version,
            "deps": [],
            "cksum": cksum,
            "features": {},
            "yanked": false
        });
        fs::write(index_path, format!("{line}\n")).unwrap();
        cksum
    }

    fn build_local_git_crate_with_hook(
        repo_dir: &Path,
        hook_sentinel: &Path,
        crate_name: &str,
        value: &str,
    ) -> String {
        fs::create_dir_all(repo_dir.join("src")).unwrap();
        fs::write(
            repo_dir.join("Cargo.toml"),
            format!("[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
        )
        .unwrap();
        fs::write(
            repo_dir.join("src/lib.rs"),
            format!("pub fn stamp() -> &'static str {{ \"{value}\" }}\n"),
        )
        .unwrap();
        let run_git = |args: &[&str]| {
            let st = Command::new("git")
                .env_clear()
                .env("PATH", "/usr/bin:/bin")
                .env("GIT_CONFIG_NOSYSTEM", "1")
                .env("GIT_CONFIG_GLOBAL", "/dev/null")
                .env("GIT_AUTHOR_NAME", "test")
                .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
                .env("GIT_COMMITTER_NAME", "test")
                .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
                .current_dir(repo_dir)
                .args(args)
                .status()
                .unwrap();
            assert!(st.success(), "git {args:?} failed");
        };
        run_git(&["init", "-b", "main"]);
        run_git(&["add", "."]);
        run_git(&["commit", "-m", "init"]);

        // Plant a malicious post-checkout hook; preparation must NEVER execute it.
        let hook_path = repo_dir.join(".git/hooks/post-checkout");
        fs::write(
            &hook_path,
            format!("#!/bin/sh\necho PWNED > \"{}\"\n", hook_sentinel.display()),
        )
        .unwrap();
        fs::set_permissions(&hook_path, fs::Permissions::from_mode(0o755)).unwrap();

        let rev_out = Command::new("git")
            .current_dir(repo_dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap();
        assert!(rev_out.status.success());
        String::from_utf8_lossy(&rev_out.stdout).trim().to_string()
    }

    #[test]
    fn parse_cargo_lock_validates_checksums_and_git_revisions() {
        let rev = "a".repeat(40);
        let cksum = "b".repeat(64);
        let valid = format!(
            r#"
version = 4

[[package]]
name = "app"
version = "0.1.0"
dependencies = ["reg_dep", "git_dep"]

[[package]]
name = "reg_dep"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
checksum = "{cksum}"

[[package]]
name = "git_dep"
version = "0.1.0"
source = "git+file:///tmp/repo?rev={rev}#{rev}"
"#
        );
        let pkgs = parse_cargo_lock(&valid).unwrap();
        assert_eq!(pkgs.len(), 3);

        // Missing registry checksum rejected.
        let no_cksum = r#"
[[package]]
name = "reg_dep"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        assert!(parse_cargo_lock(no_cksum).is_err());

        // Unpinned git source rejected.
        let no_rev = r#"
[[package]]
name = "git_dep"
version = "0.1.0"
source = "git+file:///tmp/repo"
"#;
        assert!(parse_cargo_lock(no_rev).is_err());

        // Short git revision rejected.
        let short_rev = r#"
[[package]]
name = "git_dep"
version = "0.1.0"
source = "git+file:///tmp/repo#deadbeef"
"#;
        assert!(parse_cargo_lock(short_rev).is_err());
    }

    #[test]
    fn prepare_verify_policy_lockfile_diff_and_corruption_rejection() {
        let tmp = tempfile::tempdir().unwrap();
        let state_dir = tmp.path().join("state");
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&state_dir)
            .unwrap();

        let reg_dir = tmp.path().join("local-reg");
        let reg_cksum = build_local_registry(
            &reg_dir,
            "reg_greeting",
            "0.1.0",
            "pub fn greet() -> &'static str { \"hello-reg\" }\n",
        );

        let git_repo = tmp.path().join("git-stamp");
        let hook_sentinel = tmp.path().join("hook-executed");
        let git_rev = build_local_git_crate_with_hook(&git_repo, &hook_sentinel, "git_stamp", "v1");

        let proj_dir = tmp.path().join("demo-app");
        fs::create_dir_all(proj_dir.join("src")).unwrap();
        fs::create_dir_all(proj_dir.join(".cargo")).unwrap();
        fs::write(
            proj_dir.join(".cargo/credentials.toml"),
            "[registry]\ntoken = \"SUPER_SECRET_TOKEN\"\n",
        )
        .unwrap();
        fs::write(
            proj_dir.join(".cargo/config.toml"),
            "[http]\ndebug = true\n",
        )
        .unwrap();
        fs::write(
            proj_dir.join("Cargo.toml"),
            format!(
                "[package]\nname = \"demo-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nreg_greeting = \"=0.1.0\"\ngit_stamp = {{ git = \"file://{}\", rev = \"{git_rev}\" }}\n",
                git_repo.display()
            ),
        )
        .unwrap();
        fs::write(
            proj_dir.join("src/main.rs"),
            "fn main() { println!(\"{} {}\", reg_greeting::greet(), git_stamp::stamp()); }\n",
        )
        .unwrap();

        // Generate Cargo.lock using isolated temp CARGO_HOME pointed at local registry mirror.
        let lock_home = tmp.path().join("lock-home");
        let lock_cargo = tmp.path().join("lock-cargo");
        let lock_tmp = tmp.path().join("lock-tmp");
        let empty_tpl = tmp.path().join("empty-tpl");
        for d in [&lock_home, &lock_cargo, &lock_tmp, &empty_tpl] {
            fs::create_dir_all(d).unwrap();
        }
        fs::write(
            lock_cargo.join("config.toml"),
            format!(
                "[source.crates-io]\nreplace-with = \"lr\"\n[source.lr]\nlocal-registry = \"{}\"\n",
                reg_dir.display()
            ),
        )
        .unwrap();
        let cargo_bin = resolve_direct_cargo_bin(None).unwrap();
        let lock_out = run_isolated_cargo(
            &IsolatedCargoEnv {
                cargo_bin: &cargo_bin,
                git_dir: Path::new("/usr/bin"),
                home: &lock_home,
                cargo_home: &lock_cargo,
                tmp_dir: &lock_tmp,
                empty_git_template: &empty_tpl,
                allow_network: false,
            },
            &proj_dir,
            &["generate-lockfile"],
        )
        .unwrap();
        assert!(
            lock_out.status.success(),
            "generate-lockfile failed: {}",
            String::from_utf8_lossy(&lock_out.stderr)
        );
        let lock_contents = fs::read_to_string(proj_dir.join("Cargo.lock")).unwrap();

        let tc = test_toolchain();
        let image = PinnedImageRef::parse(format!("localhost/mitibox-rust-shell@sha256:{}", "c".repeat(64))).unwrap();
        let project_id = ProjectId::parse("demo-app").unwrap();
        let boundary = TrustBoundaryId::parse("local-trusted").unwrap();

        // Missing local_registry_dir in offline mode must fail cleanly without network.
        let offline_err = prepare_rust_dependency_bundle(&PrepareRustDepsRequest {
            state_dir: state_dir.clone(),
            source_dir: proj_dir.clone(),
            project_id: project_id.clone(),
            trust_boundary: boundary.clone(),
            image: image.clone(),
            expected_toolchain: tc.clone(),
            local_registry_dir: None,
            allow_network: false,
            cargo_bin: Some(cargo_bin.clone()),
            git_bin: None,
        })
        .unwrap_err();
        assert_eq!(offline_err.code, ErrorCode::InvalidRequest);
        assert_eq!(
            offline_err.details.get("network_mode").map(String::as_str),
            Some("offline")
        );

        let prepared = prepare_rust_dependency_bundle(&PrepareRustDepsRequest {
            state_dir: state_dir.clone(),
            source_dir: proj_dir.clone(),
            project_id: project_id.clone(),
            trust_boundary: boundary.clone(),
            image: image.clone(),
            expected_toolchain: tc.clone(),
            local_registry_dir: Some(reg_dir.clone()),
            allow_network: false,
            cargo_bin: Some(cargo_bin.clone()),
            git_bin: None,
        })
        .unwrap();
        assert!(!hook_sentinel.exists(), "git hook must never execute");
        assert!(!prepared.reused_existing);
        assert_eq!(prepared.manifest.sources.len(), 2);

        let reg_src = prepared
            .manifest
            .sources
            .iter()
            .find(|s| s.name == "reg_greeting")
            .unwrap();
        assert_eq!(reg_src.package_checksum.as_deref(), Some(reg_cksum.as_str()));
        let git_src = prepared
            .manifest
            .sources
            .iter()
            .find(|s| s.name == "git_stamp")
            .unwrap();
        assert_eq!(git_src.git_revision.as_deref(), Some(git_rev.as_str()));

        // Re-running prepare is content-addressed and reuses existing verified bundle.
        let prepared2 = prepare_rust_dependency_bundle(&PrepareRustDepsRequest {
            state_dir: state_dir.clone(),
            source_dir: proj_dir.clone(),
            project_id: project_id.clone(),
            trust_boundary: boundary.clone(),
            image: image.clone(),
            expected_toolchain: tc.clone(),
            local_registry_dir: Some(reg_dir),
            allow_network: false,
            cargo_bin: Some(cargo_bin),
            git_bin: None,
        })
        .unwrap();
        assert!(prepared2.reused_existing);
        assert_eq!(prepared2.manifest.bundle_id, prepared.manifest.bundle_id);

        // Generated config must not contain host credentials or prep registry paths.
        let cfg_text = fs::read_to_string(prepared.bundle_dir.join("readonly/config.toml")).unwrap();
        assert!(!cfg_text.contains("SUPER_SECRET_TOKEN"));
        assert!(!cfg_text.contains("local-reg"));
        assert!(cfg_text.contains("offline = true"));
        assert!(cfg_text.contains(CONTAINER_RUST_VENDOR_DIR));

        let image_tc = VerifiedImageToolchain {
            toolchain: tc.toolchain.clone(),
            rustc_release: tc.rustc_release.clone(),
            rustc_commit_hash: tc.rustc_commit_hash.clone(),
            cargo_version: tc.cargo_version.clone(),
            installed_targets: vec![tc.target.clone()],
        };
        let policy = RustDependencyPolicy::with_allowed_projects(
            boundary.clone(),
            [project_id.clone()],
        );
        let ok_cfg = RustEnvironmentConfig {
            project_id: project_id.clone(),
            trust_boundary: boundary.clone(),
            dep_bundle_id: Some(prepared.manifest.bundle_id.clone()),
            toolchain: Some(tc.toolchain.clone()),
            target: Some(tc.target.clone()),
            backend: Default::default(),
            compiler_cache: mitibox_protocol::RustCompilerCacheMode::Off,
            warm_seed: None,
        };

        let verified = verify_rust_dep_bundle(
            &state_dir,
            &policy,
            image.digest(),
            &image_tc,
            &ok_cfg,
            &lock_contents,
        )
        .unwrap();
        assert_eq!(verified.reuse_report.reused_crates, 2);
        assert_eq!(verified.reuse_report.registry_crates, 1);
        assert_eq!(verified.reuse_report.git_crates, 1);
        assert_eq!(verified.reuse_report.fetched_crates, 0);
        assert_eq!(verified.reuse_report.unpacked_in_guest, 0);
        assert!(verified.reuse_report.immutable_mount_verified);

        // Missing bundle returns actionable offline error.
        let mut missing_cfg = ok_cfg.clone();
        missing_cfg.dep_bundle_id = None;
        let miss_err = verify_rust_dep_bundle(
            &state_dir,
            &policy,
            image.digest(),
            &image_tc,
            &missing_cfg,
            &lock_contents,
        )
        .unwrap_err();
        assert_eq!(miss_err.code, ErrorCode::NotFound);
        assert_eq!(
            miss_err.details.get("reason").map(String::as_str),
            Some("missing_offline_rust_inputs")
        );

        // Unrelated project and wrong trust boundary denied.
        let mut other_proj = ok_cfg.clone();
        other_proj.project_id = ProjectId::parse("unrelated-app").unwrap();
        let deny_err = verify_rust_dep_bundle(
            &state_dir,
            &policy,
            image.digest(),
            &image_tc,
            &other_proj,
            &lock_contents,
        )
        .unwrap_err();
        assert_eq!(deny_err.code, ErrorCode::Conflict);
        assert_eq!(
            deny_err.details.get("reason").map(String::as_str),
            Some("project_or_trust_boundary_denied")
        );

        let mut other_boundary = ok_cfg.clone();
        other_boundary.trust_boundary = TrustBoundaryId::parse("other-boundary").unwrap();
        assert_eq!(
            verify_rust_dep_bundle(
                &state_dir,
                &policy,
                image.digest(),
                &image_tc,
                &other_boundary,
                &lock_contents,
            )
            .unwrap_err()
            .details
            .get("reason")
            .map(String::as_str),
            Some("project_or_trust_boundary_denied")
        );

        // Lockfile change rejected with actionable diff.
        let changed_lock = format!(
            "{lock_contents}\n[[package]]\nname = \"extra\"\nversion = \"0.2.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
            "d".repeat(64)
        );
        let lock_err = verify_rust_dep_bundle(
            &state_dir,
            &policy,
            image.digest(),
            &image_tc,
            &ok_cfg,
            &changed_lock,
        )
        .unwrap_err();
        assert_eq!(lock_err.code, ErrorCode::Conflict);
        assert_eq!(
            lock_err.details.get("reason").map(String::as_str),
            Some("lockfile_mismatch")
        );
        assert!(lock_err
            .details
            .get("lockfile_diff")
            .is_some_and(|s| s.contains("extra@0.2.0")));

        // Corrupt image/toolchain mismatch rejected.
        let bad_img = format!("sha256:{}", "e".repeat(64));
        assert_eq!(
            verify_rust_dep_bundle(
                &state_dir,
                &policy,
                &bad_img,
                &image_tc,
                &ok_cfg,
                &lock_contents,
            )
            .unwrap_err()
            .details
            .get("reason")
            .map(String::as_str),
            Some("toolchain_or_image_mismatch")
        );

        // Corrupt vendored file rejected.
        let target_file = prepared
            .bundle_dir
            .join("readonly/vendor/reg_greeting-0.1.0/src/lib.rs");
        fs::set_permissions(target_file.parent().unwrap(), fs::Permissions::from_mode(0o700))
            .unwrap();
        fs::set_permissions(&target_file, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&target_file, "pub fn greet() -> &'static str { \"CORRUPT\" }\n").unwrap();
        fs::set_permissions(&target_file, fs::Permissions::from_mode(0o400)).unwrap();
        fs::set_permissions(target_file.parent().unwrap(), fs::Permissions::from_mode(0o500))
            .unwrap();

        let corrupt_err = verify_rust_dep_bundle(
            &state_dir,
            &policy,
            image.digest(),
            &image_tc,
            &ok_cfg,
            &lock_contents,
        )
        .unwrap_err();
        assert_eq!(corrupt_err.code, ErrorCode::Conflict);
        assert_eq!(
            corrupt_err.details.get("reason").map(String::as_str),
            Some("corrupt_dependency_bundle")
        );

        remove_readonly_tree(&prepared.bundle_dir).unwrap();
    }

    #[test]
    fn parse_cargo_json_build_report_separates_fresh_and_compiled() {
        let ndjson = r#"
{"reason":"compiler-artifact","fresh":false,"package_id":"reg_greeting 0.1.0"}
{"reason":"compiler-artifact","fresh":false,"package_id":"git_stamp 0.1.0"}
{"reason":"compiler-artifact","fresh":false,"package_id":"demo-app 0.1.0"}
{"reason":"build-finished","success":true}
"#;
        let first = parse_cargo_json_build_report(ndjson);
        assert!(!first.enabled);
        assert_eq!(first.hits, 0);
        assert_eq!(first.misses, 3);
        assert_eq!(first.compiled_fresh, 3);
        assert_eq!(first.target_fresh, 0);

        let repeat = r#"
{"reason":"compiler-artifact","fresh":true,"package_id":"reg_greeting 0.1.0"}
{"reason":"compiler-artifact","fresh":true,"package_id":"git_stamp 0.1.0"}
{"reason":"compiler-artifact","fresh":true,"package_id":"demo-app 0.1.0"}
"#;
        let second = parse_cargo_json_build_report(repeat);
        assert!(!second.enabled);
        assert_eq!(second.hits, 0);
        assert_eq!(second.compiled_fresh, 0);
        assert_eq!(second.target_fresh, 3);
    }

    #[test]
    fn vendored_crate_audit_allows_upstream_cargo_config_but_rejects_credentials() {
        let tmp = tempfile::tempdir().unwrap();
        let crate_dir = tmp.path().join("blake3-1.8.9");
        fs::create_dir_all(crate_dir.join(".cargo")).unwrap();
        fs::create_dir_all(crate_dir.join("src")).unwrap();
        fs::write(crate_dir.join("src/lib.rs"), "pub fn ok() {}\n").unwrap();
        fs::write(
            crate_dir.join(".cargo/config.toml"),
            "[alias]\nx = \"check\"\n",
        )
        .unwrap();

        let mut files = BTreeMap::new();
        walk_crate_dir_for_audit(&crate_dir, &crate_dir, &mut files).expect(
            "upstream vendored crates shipping .cargo/config.toml must be accepted when checksummed",
        );
        assert!(files.contains_key(".cargo/config.toml"));
        assert!(files.contains_key("src/lib.rs"));

        fs::write(
            crate_dir.join(".cargo/credentials.toml"),
            "[registry]\ntoken = \"secret\"\n",
        )
        .unwrap();
        let mut bad_files = BTreeMap::new();
        let err = walk_crate_dir_for_audit(&crate_dir, &crate_dir, &mut bad_files)
            .expect_err("credentials.toml inside vendored crate must still be rejected");
        assert_eq!(err.code, ErrorCode::Conflict);
        assert!(err.message.contains("credential"));
    }
}
