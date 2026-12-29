//! Immutable Cargo target and Forge unit seeds, and exact snapshot diff application.
//!
//! Security and correctness invariants:
//! - Seeds are built ONLY on an explicitly trusted host path (`trusted_producer == true`) from a
//!   pinned base snapshot inside a clean, single-use, offline (`--network=none`), resource-capped
//!   rootless Podman container using a verified immutable dependency bundle.
//! - No automatic task promotion, no secret-bearing homes (`backing/home` discarded), no unrelated
//!   service state (publish only the selected payload), no in-progress output
//!   (published via `0500`/`0400` atomic rename only after exit status 0 and post-build audit).
//! - Unchanged workspace files are NOT touched when applying a snapshot diff, preserving exact
//!   nanosecond `mtime` and avoiding overlay copy-up. Changed/added files have `mtime` guaranteed
//!   strictly newer than `max(old_mtime, seed_max_mtime)` so Cargo never trusts stale fingerprints.
//! - Deleted files and directories are removed cleanly (whiteout on overlayfs, unlink/rmdir on
//!   reflink).
//! - Host policy denial, untrusted seeds, and corrupt seeds always hard-fail even in
//!   `FallbackToPrivate` mode.

mod forge;
mod target;
pub(crate) use target::build_env;
pub use target::verify_seed_source;
#[cfg(test)]
mod forge_tests;
#[cfg(test)]
mod target_tests;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use mitibox_protocol::{
    ApiError, CowMechanism, ErrorCode, ProjectId, ResourceProfile, RustBuildBackend, RustCacheStoreKind,
    RustCompilerCacheMode, RustCompilerReuseReport, RustDepBundleId, RustEnvironmentConfig,
    RustWarmBuildSettings, RustWarmSeedId, RustWarmSeedMode, RustWarmSeedOutcome,
    RustWarmSeedReport, SnapshotDigest, SnapshotLimits, TrustBoundaryId,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cow::{measure_disk_allocation, CowCapabilities};
use crate::ownership::{generate_random_hex_16, RunOwnership, RuntimeInstanceId};
use crate::podman::{
    build_podman_create_args_with_rust, locate_quotafs_bin, resolve_local_pinned_image,
    shutdown_quotafs_for_env, spawn_quotafs_persistent, PinnedImageRef, RustContainerMounts,
    WritableBudgetSplit,
};
use crate::quotafs::{mount_kernel_overlay, unmount_overlay_path};
use crate::rust_cache_store::{
    BudgetReservationGuard, CacheLeaseGuard, LeaseHolderKind, RustCacheStoreManager,
};
use crate::rust_deps::{
    copy_sanitized_project, current_euid, parse_cargo_json_build_report,
    probe_rust_image_toolchain, read_file_nofollow, remove_readonly_tree,
    verify_rust_dep_bundle, write_file_atomic, RustDependencyPolicy, RustToolchainRecord,
    VerifiedImageToolchain,
};
use crate::snapshot::{
    extract_validated_ustar_snapshot, pack_directory_snapshot, validate_ustar_snapshot,
    SnapshotEntryKind, ValidatedSnapshot,
};

pub const RUST_WARM_SEED_SCHEMA_VERSION: u32 = 1;
pub(crate) const MANIFEST_HEADROOM_BYTES: u64 = 64 * 1024;

const SEEDS_ROOT_SUBDIR: &str = "rust-warm-seeds";
const SEEDS_SUBDIR: &str = "seeds";
const SEED_MANIFEST_FILE: &str = "seed.manifest.json";
const PAYLOAD_SUBDIR: &str = "payload";
const PROJECT_SUBDIR: &str = "project";
const DATA_SUBDIR: &str = "data";
const TARGET_SUBDIR: &str = "cargo-target";
const QUOTAFS_META_FILE: &str = "quotafs.meta.json";

/// Entry kind stored in a warm seed's base workspace inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SeedWorkspaceEntryKind {
    File { size: u64, sha256: SnapshotDigest },
    Directory,
    RelativeSymlink { target: String },
}

/// Recorded base workspace entry used to compute exact snapshot diffs and preserve unchanged mtimes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedWorkspaceEntry {
    pub path: String,
    pub mode: u32,
    pub kind: SeedWorkspaceEntryKind,
    pub mtime_sec: i64,
    pub mtime_nsec: i64,
}

/// Authoritative host-side manifest for a versioned immutable trusted warm Cargo seed (`0400`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustWarmSeedManifest {
    pub schema_version: u32,
    /// Present only for private-copy Forge unit seeds, never for CoW targets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forge: Option<Box<mitibox_protocol::RustBackendReport>>,
    /// A Forge-built target uses the same CoW layout as Cargo, not the unit store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub forge_target: Option<Box<mitibox_protocol::RustBackendReport>>,
    pub seed_id: RustWarmSeedId,
    pub project_id: ProjectId,
    pub trust_boundary: TrustBoundaryId,
    pub trusted_origin: bool,
    pub clean_environment: bool,
    pub build_succeeded: bool,
    pub base_snapshot_digest: SnapshotDigest,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_revision: Option<String>,
    pub dep_bundle_id: RustDepBundleId,
    pub lockfile_sha256: SnapshotDigest,
    pub image_ref: String,
    pub image_digest: String,
    pub toolchain: RustToolchainRecord,
    pub build_settings: RustWarmBuildSettings,
    pub build_settings_sha256: SnapshotDigest,
    pub max_seed_mtime_sec: i64,
    pub max_seed_mtime_nsec: i64,
    pub workspace_entries: Vec<SeedWorkspaceEntry>,
    pub project_tree_sha256: SnapshotDigest,
    pub target_tree_sha256: SnapshotDigest,
    pub tree_sha256: SnapshotDigest,
    pub total_files: u64,
    pub total_bytes: u64,
    pub allocated_bytes: u64,
}

/// Inputs for the explicit trusted host-side warm Cargo seed builder.
#[derive(Debug, Clone)]
pub struct BuildRustWarmSeedRequest {
    pub state_dir: PathBuf,
    pub base_source_dir: PathBuf,
    pub project_id: ProjectId,
    pub trust_boundary: TrustBoundaryId,
    pub policy: RustDependencyPolicy,
    /// Must be explicitly `true` from a trusted operator/builder outside the guest.
    pub trusted_producer: bool,
    pub dep_bundle_id: RustDepBundleId,
    pub image: PinnedImageRef,
    pub base_revision: Option<String>,
    pub build_settings: RustWarmBuildSettings,
    pub resources: ResourceProfile,
    pub snapshot_limits: SnapshotLimits,
    pub podman_bin: PathBuf,
    pub quotafs_bin: Option<PathBuf>,
}

/// Result returned by `build_rust_warm_seed`.
#[derive(Debug, Clone)]
pub struct BuiltRustWarmSeed {
    pub manifest: RustWarmSeedManifest,
    pub seed_dir: PathBuf,
    pub reused_existing: bool,
    pub build_report: RustCompilerReuseReport,
}

/// Statistics returned after applying an exact snapshot diff onto a cloned workspace.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WorkspaceDiffStats {
    pub unchanged_files: u32,
    pub modified_files: u32,
    pub added_files: u32,
    pub deleted_files: u32,
}

/// Verified compatible warm seed ready for CoW cloning.
#[derive(Debug, Clone)]
pub struct VerifiedWarmSeed {
    pub seed_dir: PathBuf,
    pub project_payload_dir: PathBuf,
    pub target_payload_dir: PathBuf,
    pub manifest: RustWarmSeedManifest,
    pub cow_mechanism: CowMechanism,
    pub backing_filesystem: String,
}

/// Validation outcome distinguishing compatible seeds from safe-fallback incompatibilities.
#[derive(Debug, Clone)]
pub enum WarmSeedValidationOutcome {
    Compatible(Box<VerifiedWarmSeed>),
    ForgeStore { store: PathBuf, manifest: Box<RustWarmSeedManifest> },
    Incompatible { reason: String, detail: String },
}

/// Plan serialized for `mitibox-quotafs --stage-overlay-diff` running inside `podman unshare`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayStagingPlan {
    pub lower_project_dir: PathBuf,
    pub upper_project_dir: PathBuf,
    pub work_project_dir: PathBuf,
    pub merged_project_dir: PathBuf,
    pub snapshot_archive_path: PathBuf,
    pub expected_snapshot_digest: SnapshotDigest,
    pub snapshot_limits: SnapshotLimits,
    pub seed_manifest_path: PathBuf,
    pub expected_manifest_digest: SnapshotDigest,
}

impl RustWarmSeedManifest {
    pub(crate) fn digest(&self) -> SnapshotDigest {
        SnapshotDigest::from_bytes(&serde_json::to_vec(self).expect("serializable seed manifest"))
    }
}

fn ensure_private_seeds_dir(state_dir: &Path) -> Result<PathBuf, ApiError> {
    let euid = current_euid();
    let root = state_dir.join(SEEDS_ROOT_SUBDIR);
    let seeds_dir = root.join(SEEDS_SUBDIR);
    for dir in [state_dir, &root, &seeds_dir] {
        if !dir.exists() {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|e| {
                    ApiError::new(
                        ErrorCode::RuntimeUnavailable,
                        format!("failed to create private warm seed directory: {e}"),
                    )
                })?;
        }
        let meta = fs::symlink_metadata(dir).map_err(|e| {
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("failed to inspect private warm seed directory: {e}"),
            )
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(corrupt_seed_err(
                "warm seed store path must be a real directory, not a symlink",
            ));
        }
        if meta.uid() != euid {
            return Err(corrupt_seed_err("warm seed store directory owner UID mismatch"));
        }
        let mode = meta.mode() & 0o7777;
        if mode & 0o077 != 0 {
            return Err(ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!(
                    "warm seed store directory has insecure mode 0o{mode:04o} (must be 0700)"
                ),
            ));
        }
    }
    Ok(seeds_dir)
}

pub fn warm_seed_dir_path(state_dir: &Path, seed_id: &RustWarmSeedId) -> PathBuf {
    state_dir
        .join(SEEDS_ROOT_SUBDIR)
        .join(SEEDS_SUBDIR)
        .join(seed_id.as_str())
}

fn corrupt_seed_err(msg: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::Conflict, msg).with_detail("reason", "corrupt_warm_seed")
}

fn untrusted_seed_err(msg: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::Conflict, msg).with_detail("reason", "untrusted_warm_seed")
}

fn is_forbidden_seed_filename(rel: &Path, name: &str) -> bool {
    if name == ".git" || name == ".netrc" || name == "credentials" || name == "credentials.toml" {
        return true;
    }
    let is_root = rel.components().count() == 1;
    if is_root && (name == ".env" || name.starts_with(".env.")) {
        return true;
    }
    if name == "id_rsa" || name == "id_ed25519" {
        return true;
    }
    if rel
        .parent()
        .and_then(|p| p.file_name())
        .is_some_and(|n| n == ".cargo")
        && matches!(name, "credentials" | "credentials.toml" | "config" | "config.toml")
    {
        return true;
    }
    false
}

fn check_symlink_stays_inside(rel: &Path, target: &str) -> Result<(), ApiError> {
    if target.is_empty() || target.starts_with('/') || target.contains('\0') || target.contains('\\')
    {
        return Err(corrupt_seed_err(format!(
            "forbidden symlink '{}' -> '{target}' inside warm seed",
            rel.display()
        )));
    }
    let mut depth = rel.components().count().saturating_sub(1) as isize;
    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                depth -= 1;
                if depth < 0 {
                    return Err(corrupt_seed_err(format!(
                        "escaping symlink '{}' -> '{target}' inside warm seed",
                        rel.display()
                    )));
                }
            }
            _ => depth += 1,
        }
    }
    Ok(())
}

struct SeedTreeAudit {
    digest: SnapshotDigest,
    total_files: u64,
    total_bytes: u64,
    max_mtime: (i64, i64),
    workspace_entries: Vec<SeedWorkspaceEntry>,
}

fn hash_and_audit_seed_tree(
    root: &Path,
    label: &str,
    collect_workspace: bool,
) -> Result<SeedTreeAudit, ApiError> {
    let meta = fs::symlink_metadata(root).map_err(|e| {
        corrupt_seed_err(format!("warm seed {label} directory missing: {e}"))
    })?;
    if !meta.is_dir() || (label == forge::STORE && meta.mode() & 0o7777 != 0o500) {
        return Err(corrupt_seed_err(format!(
            "warm seed {label} path is not a sealed directory"
        )));
    }
    let mut records: Vec<(String, u64, String)> = Vec::new();
    let mut workspace_entries: Vec<SeedWorkspaceEntry> = Vec::new();
    let mut total_files = 0u64;
    let mut total_bytes = 0u64;
    let mut max_mtime = (0i64, 0i64);

    walk_seed_tree(
        root,
        root,
        label,
        collect_workspace,
        &mut records,
        &mut workspace_entries,
        &mut total_files,
        &mut total_bytes,
        &mut max_mtime,
    )?;

    records.sort_by(|a, b| a.0.cmp(&b.0));
    workspace_entries.sort_by(|a, b| a.path.cmp(&b.path));

    let mut hasher = Sha256::new();
    hasher.update(label.as_bytes());
    hasher.update(b"\0");
    for (rel, len, digest) in records {
        hasher.update(rel.as_bytes());
        hasher.update([0]);
        hasher.update(len.to_be_bytes());
        hasher.update(digest.as_bytes());
        hasher.update(b"\n");
    }
    let digest = SnapshotDigest::parse(format!("sha256:{}", hex::encode(hasher.finalize())))
        .expect("sha256 digest is valid");
    Ok(SeedTreeAudit {
        digest,
        total_files,
        total_bytes,
        max_mtime,
        workspace_entries,
    })
}

#[allow(clippy::too_many_arguments)]
fn walk_seed_tree(
    root: &Path,
    cur: &Path,
    label: &str,
    collect_workspace: bool,
    records: &mut Vec<(String, u64, String)>,
    workspace_entries: &mut Vec<SeedWorkspaceEntry>,
    total_files: &mut u64,
    total_bytes: &mut u64,
    max_mtime: &mut (i64, i64),
) -> Result<(), ApiError> {
    let mut entries: Vec<_> = fs::read_dir(cur)
        .map_err(|e| corrupt_seed_err(format!("failed to read warm seed {label} dir: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| corrupt_seed_err(format!("warm seed {label} dir entry error: {e}")))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let path = entry.path();
        let rel = path.strip_prefix(root).expect("prefix matches");
        let rel_str = rel
            .to_str()
            .ok_or_else(|| corrupt_seed_err("non-UTF-8 path in warm seed"))?;
        let fname = entry.file_name();
        let name_str = fname
            .to_str()
            .ok_or_else(|| corrupt_seed_err("non-UTF-8 entry name in warm seed"))?;
        if is_forbidden_seed_filename(rel, name_str) {
            return Err(corrupt_seed_err(format!(
                "forbidden secret/git/config entry '{rel_str}' in warm seed {label}"
            )));
        }
        let meta = fs::symlink_metadata(&path)
            .map_err(|e| corrupt_seed_err(format!("failed to stat '{rel_str}': {e}")))?;
        if meta.mode() & 0o7000 != 0 {
            return Err(corrupt_seed_err(format!(
                "forbidden special mode bits 0o{:o} on '{rel_str}' in warm seed",
                meta.mode() & 0o7777
            )));
        }
        let mtime = (meta.mtime(), meta.mtime_nsec());
        if label == target::LABEL {
            // Cargo compares source and fingerprint times, not just file contents.
            records.push((format!("mtime:{rel_str}"), mtime.0 as u64, mtime.1.to_string()));
        }
        if mtime > *max_mtime {
            *max_mtime = mtime;
        }
        let mode = meta.mode() & 0o0777;
        let ft = meta.file_type();
        if label == forge::STORE && !(ft.is_dir() && mode == 0o500 || ft.is_file() && mode == 0o400) {
            return Err(corrupt_seed_err("invalid Forge store entry or permissions"));
        }
        if ft.is_dir() {
            records.push((format!("d:{rel_str}"), mode as u64, "dir".to_string()));
            if collect_workspace {
                workspace_entries.push(SeedWorkspaceEntry {
                    path: rel_str.to_string(),
                    mode,
                    kind: SeedWorkspaceEntryKind::Directory,
                    mtime_sec: mtime.0,
                    mtime_nsec: mtime.1,
                });
            }
            walk_seed_tree(
                root,
                &path,
                label,
                collect_workspace,
                records,
                workspace_entries,
                total_files,
                total_bytes,
                max_mtime,
            )?;
        } else if ft.is_file() {
            if meta.nlink() > 1 {
                return Err(corrupt_seed_err(format!(
                    "hardlink '{rel_str}' (nlink={}) forbidden in warm seed {label}",
                    meta.nlink()
                )));
            }
            let bytes = read_file_nofollow(&path).map_err(|e| {
                corrupt_seed_err(format!("failed to read '{rel_str}' in warm seed: {}", e.message))
            })?;
            let digest_hex = crate::podman::verified_inputs::digest(&path, &bytes);
            *total_files += 1;
            *total_bytes = total_bytes.saturating_add(bytes.len() as u64);
            records.push((format!("f:{rel_str}"), bytes.len() as u64, format!("{mode:o}:{digest_hex}")));
            if collect_workspace {
                workspace_entries.push(SeedWorkspaceEntry {
                    path: rel_str.to_string(),
                    mode,
                    kind: SeedWorkspaceEntryKind::File {
                        size: bytes.len() as u64,
                        sha256: SnapshotDigest::parse(format!("sha256:{digest_hex}"))
                            .expect("valid sha256"),
                    },
                    mtime_sec: mtime.0,
                    mtime_nsec: mtime.1,
                });
            }
        } else if ft.is_symlink() {
            let target = fs::read_link(&path)
                .map_err(|e| corrupt_seed_err(format!("readlink '{rel_str}' failed: {e}")))?;
            let target_str = target
                .to_str()
                .ok_or_else(|| corrupt_seed_err("non-UTF-8 symlink target in warm seed"))?;
            check_symlink_stays_inside(rel, target_str)?;
            records.push((format!("l:{rel_str}"), 0, target_str.to_string()));
            if collect_workspace {
                workspace_entries.push(SeedWorkspaceEntry {
                    path: rel_str.to_string(),
                    mode: 0o777,
                    kind: SeedWorkspaceEntryKind::RelativeSymlink {
                        target: target_str.to_string(),
                    },
                    mtime_sec: mtime.0,
                    mtime_nsec: mtime.1,
                });
            }
        } else {
            return Err(corrupt_seed_err(format!(
                "unsupported special file '{rel_str}' in warm seed {label}"
            )));
        }
    }
    Ok(())
}

fn combine_seed_tree_digest(
    project_digest: &SnapshotDigest,
    target_digest: &SnapshotDigest,
) -> SnapshotDigest {
    let mut hasher = Sha256::new();
    hasher.update(project_digest.as_str().as_bytes());
    hasher.update(b"\n");
    hasher.update(target_digest.as_str().as_bytes());
    SnapshotDigest::parse(format!("sha256:{}", hex::encode(hasher.finalize())))
        .expect("sha256 digest is valid")
}

fn derive_seed_id(
    project_id: &ProjectId,
    trust_boundary: &TrustBoundaryId,
    base_snapshot_digest: &SnapshotDigest,
    dep_bundle_id: &RustDepBundleId,
    image_digest: &str,
    toolchain: &RustToolchainRecord,
    build_settings_sha256: &SnapshotDigest,
) -> RustWarmSeedId {
    let mut hasher = Sha256::new();
    hasher.update(RUST_WARM_SEED_SCHEMA_VERSION.to_be_bytes());
    hasher.update(project_id.as_str().as_bytes());
    hasher.update([0]);
    hasher.update(trust_boundary.as_str().as_bytes());
    hasher.update([0]);
    hasher.update(base_snapshot_digest.as_str().as_bytes());
    hasher.update([0]);
    hasher.update(dep_bundle_id.as_str().as_bytes());
    hasher.update([0]);
    hasher.update(image_digest.as_bytes());
    hasher.update([0]);
    hasher.update(toolchain.toolchain.as_bytes());
    hasher.update([0]);
    hasher.update(toolchain.rustc_commit_hash.as_bytes());
    hasher.update([0]);
    hasher.update(toolchain.target.as_bytes());
    hasher.update([0]);
    hasher.update(build_settings_sha256.as_str().as_bytes());
    let digest = hasher.finalize();
    RustWarmSeedId::parse(format!("rseed_{}", hex::encode(&digest[..16])))
        .expect("derived RustWarmSeedId is valid")
}

fn build_cargo_command_args(
    settings: &RustWarmBuildSettings,
    image_default_target: &str,
) -> Vec<String> {
    let mut args = if settings.cargo_args.is_empty() {
        vec![
            "build".to_string(),
            "--offline".to_string(),
            "--locked".to_string(),
        ]
    } else {
        settings.cargo_args.clone()
    };
    if !args.iter().any(|a| a == "--offline") {
        args.push("--offline".to_string());
    }
    if !args.iter().any(|a| a == "--locked" || a == "--frozen") {
        args.push("--locked".to_string());
    }
    if settings.cargo_profile != "dev"
        && !args
            .iter()
            .any(|a| a == "--profile" || a.starts_with("--profile=") || a == "--release")
    {
        if settings.cargo_profile == "release" {
            args.push("--release".to_string());
        } else {
            args.push("--profile".to_string());
            args.push(settings.cargo_profile.clone());
        }
    }
    if settings.target != image_default_target
        && !args
            .iter()
            .any(|a| a == "--target" || a.starts_with("--target="))
    {
        args.push("--target".to_string());
        args.push(settings.target.clone());
    }
    if settings.no_default_features && !args.iter().any(|a| a == "--no-default-features") {
        args.push("--no-default-features".to_string());
    }
    if settings.all_features && !args.iter().any(|a| a == "--all-features") {
        args.push("--all-features".to_string());
    }
    if !settings.features.is_empty()
        && !args
            .iter()
            .any(|a| a == "--features" || a.starts_with("--features="))
    {
        args.push("--features".to_string());
        args.push(settings.features.join(","));
    }
    if !args.iter().any(|a| a.starts_with("--message-format")) {
        args.push("--message-format=json".to_string());
    }
    args
}

/// Build, audit, sanitize, and atomically publish a versioned immutable trusted warm Cargo seed.
///
/// Trust is enforced strictly outside the guest: `req.trusted_producer` must be `true`,
/// `req.policy` must authorize `(project_id, trust_boundary)`, and the build must succeed with
/// exit code `0` inside a clean, single-use, offline rootless Podman container.
pub fn build_rust_warm_seed(req: &BuildRustWarmSeedRequest) -> Result<BuiltRustWarmSeed, ApiError> {
    build_seed(req, SeedKind::CargoTarget)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SeedKind {
    CargoTarget,
    ForgeTarget,
    ForgeStore,
}

/// Build a Forge target for private CoW cloning. No producer Forge home is published.
pub fn build_forge_target_seed(req: &BuildRustWarmSeedRequest) -> Result<BuiltRustWarmSeed, ApiError> {
    build_seed(req, SeedKind::ForgeTarget)
}

/// Prewarm only Forge units using the same trusted offline producer and cache reservations.
pub fn build_forge_store_seed(req: &BuildRustWarmSeedRequest) -> Result<BuiltRustWarmSeed, ApiError> {
    build_seed(req, SeedKind::ForgeStore)
}

fn build_seed(req: &BuildRustWarmSeedRequest, kind: SeedKind) -> Result<BuiltRustWarmSeed, ApiError> {
    let forge_store = kind == SeedKind::ForgeStore;
    let use_forge = kind != SeedKind::CargoTarget;
    if use_forge && !req.build_settings.build_env.is_empty() {
        return Err(ApiError::new(ErrorCode::InvalidRequest,
            "Forge seeds do not support build environment overrides"));
    }
    if forge_store && req.build_settings.incremental.is_some() {
        return Err(ApiError::new(ErrorCode::InvalidRequest,
            "Incremental settings require a target seed, not a Forge store"));
    }
    if !req.trusted_producer {
        return Err(untrusted_seed_err(
            "Rust seeds may only be created by an explicitly trusted producer outside the guest",
        ));
    }
    req.policy.authorize(&req.project_id, &req.trust_boundary)?;
    req.resources.validate()?;
    req.build_settings.validate()?;
    target::validate_producer(&req.build_settings)?;
    if let Some(ref rev) = req.base_revision {
        if rev.is_empty()
            || rev.len() > 128
            || !rev
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'/' | b'-'))
        {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "invalid base_revision: must be 1..=128 ASCII [A-Za-z0-9._:/-]",
            ));
        }
    }

    let seeds_dir = ensure_private_seeds_dir(&req.state_dir)?;
    let store_mgr = RustCacheStoreManager::open_with_persisted_budgets(&req.state_dir)?;
    if store_mgr
        .budgets()
        .is_store_disabled(RustCacheStoreKind::WarmSeeds)
    {
        store_mgr.record_budget_refusal("cache_store_disabled");
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "Rust warm seed store is explicitly disabled by host configuration",
        )
        .with_detail("reason", "cache_store_disabled")
        .with_detail("store", "warm_seeds"));
    }
    let _dep_reader_lease = store_mgr.acquire_lease(
        RustCacheStoreKind::Dependencies,
        req.dep_bundle_id.as_str(),
        LeaseHolderKind::ActiveReader,
        format!("warm_seed_build:{}", req.project_id),
    )?;
    let split = WritableBudgetSplit::from_total_mib(req.resources.writable_disk_mib)?;
    let resolved_image_id = resolve_local_pinned_image(&req.podman_bin, &req.image)?;
    let image_tc = probe_rust_image_toolchain(&req.podman_bin, &resolved_image_id)?;
    let tc_record = image_tc.to_record(Some(&req.build_settings.target))?;
    let default_target = image_tc.default_target()?.to_string();

    let canonical_settings = req.build_settings.canonicalized();
    let settings_sha256 = canonical_settings.canonical_sha256();
    let (forge_backend, forge_dir) = if use_forge {
        let (report, tools) = crate::rust_forge::resolve(
            &req.state_dir, RustBuildBackend::Forge, &tc_record,
        )?;
        (Some(report), tools)
    } else {
        (None, None)
    };

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id();

    // Protect the base continuously, including the gap between build teardown and publication.
    let _publish_guard = crate::retention::seed_publish_guard(&req.state_dir)?;
    // Sanitize and pack the base workspace in a private temporary directory OUTSIDE `seeds_dir`
    // so we can derive `seed_id`, verify dependencies, and reuse an existing published seed
    // BEFORE consuming shared cache space or requesting build-quota eviction!
    let (base_archive, validated_base, lock_bytes) =
        target::pack_base(&req.base_source_dir, &req.snapshot_limits)?;

    let base_snapshot_digest = validated_base.digest.clone();
    let lock_str = std::str::from_utf8(&lock_bytes).map_err(|_| {
        ApiError::new(ErrorCode::InvalidRequest, "Cargo.lock is not valid UTF-8")
    })?;
    let lockfile_sha256 = SnapshotDigest::from_bytes(&lock_bytes);

    let rust_cfg_for_deps = RustEnvironmentConfig {
        project_id: req.project_id.clone(),
        trust_boundary: req.trust_boundary.clone(),
        dep_bundle_id: Some(req.dep_bundle_id.clone()),
        toolchain: Some(tc_record.toolchain.clone()),
        target: Some(tc_record.target.clone()),
        backend: Default::default(),
        compiler_cache: RustCompilerCacheMode::Off,
        warm_seed: None,
    };
    let verified_deps = verify_rust_dep_bundle(
        &req.state_dir,
        &req.policy,
        req.image.digest(),
        &image_tc,
        &rust_cfg_for_deps,
        lock_str,
    )?;

    let settings_key = if forge_store {
        forge::settings_key(&settings_sha256, forge_backend.as_deref().expect("Forge resolved"))
    } else {
        target::settings_key(&settings_sha256, &tc_record, forge_backend.as_deref(),
            req.base_revision.as_deref(), &lockfile_sha256)
    };
    let seed_id = derive_seed_id(
        &req.project_id,
        &req.trust_boundary,
        &base_snapshot_digest,
        &req.dep_bundle_id,
        req.image.digest(),
        &tc_record,
        &settings_key,
    );
    let final_seed_dir = seeds_dir.join(seed_id.as_str());

    // Check and protect an already reusable published seed BEFORE reserving build quota so a
    // repeat build never evicts its own cache hit!
    if let Some((existing_manifest, reused_dir, _reuse_lease)) = try_reuse_existing_warm_seed(
        &req.state_dir,
        &store_mgr,
        &seed_id,
        &req.project_id,
        &req.trust_boundary,
    )? {
        return Ok(BuiltRustWarmSeed {
            manifest: existing_manifest,
            seed_dir: reused_dir,
            reused_existing: true,
            build_report: RustCompilerReuseReport::disabled(),
        });
    }

    if let Some(dir) = &forge_dir {
        crate::rust_forge::probe(&req.podman_bin, &resolved_image_id, dir)?;
    }
    let quotafs_bin = locate_quotafs_bin(req.quotafs_bin.as_deref())?;

    // Bound ACTUAL in-progress warm-seed build output BEFORE creating `build_root` inside
    // `seeds_dir`: reserve up to `split.persistent_bytes() + manifest_headroom` strictly within
    // remaining shared cache headroom, and cap `mitibox-quotafs` by that reserved byte budget!
    let base_est: u64 = validated_base
        .entries
        .iter()
        .map(|e| match e.kind {
            SnapshotEntryKind::File { size } => size.div_ceil(4096).max(1).saturating_mul(4096),
            SnapshotEntryKind::Directory | SnapshotEntryKind::RelativeSymlink { .. } => 4096,
        })
        .fold(4096u64, |acc, v| acc.saturating_add(v));
    let min_build_bytes = base_est.saturating_add(16 * 1024);
    let desired_build_bytes = split
        .persistent_bytes()
        .saturating_add(MANIFEST_HEADROOM_BYTES);
    let mut pre_reservation = match store_mgr.reserve_up_to_budget(
        RustCacheStoreKind::WarmSeeds,
        Some(&req.project_id),
        min_build_bytes,
        desired_build_bytes,
        "warm_seed_build_quota",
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
    let reserved_for_build = pre_reservation
        .as_ref()
        .map(|r| r.reserved_bytes())
        .unwrap_or(0);
    let manifest_reserve = MANIFEST_HEADROOM_BYTES.min(reserved_for_build / 2).max(4096);
    let effective_build_quota_bytes = split
        .persistent_bytes()
        .min(reserved_for_build.saturating_sub(manifest_reserve));

    let build_name = format!(".build-{pid}-{nanos}");
    let stage_name = format!(".stage-{pid}-{nanos}");
    let build_root = seeds_dir.join(&build_name);
    let stage_root = seeds_dir.join(&stage_name);
    let _build_lease = store_mgr.acquire_lease(
        RustCacheStoreKind::WarmSeeds,
        &build_name,
        LeaseHolderKind::ActiveWriter,
        req.project_id.as_str(),
    )?;
    let _stage_lease = store_mgr.acquire_lease(
        RustCacheStoreKind::WarmSeeds,
        &stage_name,
        LeaseHolderKind::ActiveWriter,
        req.project_id.as_str(),
    )?;

    struct CleanupGuard {
        podman_bin: PathBuf,
        container_name: Option<String>,
        build_root: PathBuf,
        stage_root: PathBuf,
        mnt_dir: PathBuf,
    }
    impl Drop for CleanupGuard {
        fn drop(&mut self) {
            if let Some(ref name) = self.container_name {
                let _ = Command::new(&self.podman_bin)
                    .args(["rm", "-f", "--ignore", name])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
            if self.build_root.exists() {
                let _ = shutdown_quotafs_for_env(&self.podman_bin, &self.build_root);
                let _ = remove_readonly_tree(&self.build_root);
            } else if self.mnt_dir.exists() {
                let _ = shutdown_quotafs_for_env(&self.podman_bin, &self.build_root);
            }
            if self.stage_root.exists() {
                let _ = remove_readonly_tree(&self.stage_root);
            }
        }
    }

    let mut guard = CleanupGuard {
        podman_bin: req.podman_bin.clone(),
        container_name: None,
        build_root: build_root.clone(),
        stage_root: stage_root.clone(),
        mnt_dir: build_root.join("mnt"),
    };

    let backing_dir = build_root.join("backing");
    let project_dir = backing_dir.join(PROJECT_SUBDIR);
    let home_dir = backing_dir.join("home");
    let data_dir = backing_dir.join(DATA_SUBDIR);
    let mnt_dir = build_root.join("mnt");
    let pid_file = build_root.join(QUOTAFS_META_FILE);

    for (d, mode) in [
        (&build_root, 0o700),
        (&backing_dir, 0o700),
        (&project_dir, 0o755),
        (&home_dir, 0o700),
        (&home_dir.join(".cargo"), 0o700),
        (&data_dir, 0o700),
        (&data_dir.join(TARGET_SUBDIR), 0o700),
        (&mnt_dir, 0o700),
    ] {
        fs::DirBuilder::new()
            .mode(mode)
            .create(d)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("mkdir failed: {e}")))?;
        let _ = fs::set_permissions(d, fs::Permissions::from_mode(mode));
    }

    extract_validated_ustar_snapshot(
        &base_archive,
        &base_snapshot_digest,
        &req.snapshot_limits,
        &project_dir,
    )?;

    spawn_quotafs_persistent(
        &req.podman_bin,
        &quotafs_bin,
        &backing_dir,
        &mnt_dir,
        &pid_file,
        effective_build_quota_bytes,
        None,
    )?;

    let instance_id = RuntimeInstanceId::generate();
    let dummy_env_id = mitibox_protocol::EnvironmentId::parse(format!(
        "env_{}",
        generate_random_hex_16()
    ))
    .expect("valid synthetic seed env id");
    let mut ownership = RunOwnership::new(
        instance_id,
        dummy_env_id,
        mitibox_protocol::RunGeneration::new(1),
        current_euid(),
    );
    ownership.container_name = format!("mitibox-seed-build-{pid}-{nanos}");
    guard.container_name = Some(ownership.container_name.clone());

    let rust_mounts = RustContainerMounts {
        readonly_deps_dir: verified_deps.readonly_dir,
        dot_cargo_dir: verified_deps.dot_cargo_dir,
        toolchain: tc_record.toolchain.clone(),
        forge_dir,
        compiler_cache_sock_dir: None,
        build_rustflags: canonical_settings.rustflags.clone(),
        build_env: build_env(&canonical_settings),
    };
    let mut create_args = build_podman_create_args_with_rust(
        &ownership,
        &req.resources,
        split,
        &mnt_dir,
        &resolved_image_id,
        Some(&rust_mounts),
    );
    create_args.splice(
        1..1,
        [
            "--label".to_string(),
            "mitibox.producer=warm_seed".to_string(),
        ],
    );
    if use_forge {
        create_args.insert(1, "--image-volume=ignore".into());
    }
    if forge_store {
        // Only unit copies retain the producer's keys for --explain-misses.
        create_args.splice(1..1, ["-e".into(), "FORGE_EXPLAIN_MISSES=1".into()]);
    }
    let create_out = Command::new(&req.podman_bin)
        .args(&create_args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("failed to create seed build container: {e}"),
            )
        })?;
    if !create_out.status.success() {
        return Err(ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!(
                "seed build container creation failed: {}",
                String::from_utf8_lossy(&create_out.stderr).trim()
            ),
        ));
    }

    let start_out = Command::new(&req.podman_bin)
        .args(["start", &ownership.container_name])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("failed to start seed build container: {e}"),
            )
        })?;
    if !start_out.status.success() {
        return Err(ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!(
                "seed build container start failed: {}",
                String::from_utf8_lossy(&start_out.stderr).trim()
            ),
        ));
    }

    let cargo_args = build_cargo_command_args(&canonical_settings, &default_target);
    let mut exec_args = vec![
        "exec".to_string(),
        ownership.container_name.clone(),
        "cargo".to_string(),
    ];
    exec_args.extend(cargo_args);
    let build_out = Command::new(&req.podman_bin)
        .args(&exec_args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("failed to execute cargo in seed build container: {e}"),
            )
        })?;

    // Always tear down the single-use build container (fail-closed) and quotafs mount before auditing/sealing.
    let rm_res =
        crate::podman::force_remove_container_checked(&req.podman_bin, &ownership.container_name);
    if rm_res.is_ok() {
        guard.container_name = None;
    }
    let umount_res = shutdown_quotafs_for_env(&req.podman_bin, &build_root).map_err(|e| {
        ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!("failed to unmount seed build quota storage: {e}"),
        )
    });
    rm_res?;
    umount_res?;

    if !build_out.status.success() {
        let stderr = String::from_utf8_lossy(&build_out.stderr);
        let excerpt: String = stderr.chars().take(1500).collect();
        return Err(ApiError::new(
            ErrorCode::Conflict,
            format!(
                "trusted warm seed build failed (exit {:?}); nothing was published: {}",
                build_out.status.code(),
                excerpt.trim()
            ),
        )
        .with_detail("reason", "seed_build_failed"));
    }
    let build_report = if use_forge {
        forge::build_report(&build_out.stderr)?
    } else {
        parse_cargo_json_build_report(&String::from_utf8_lossy(&build_out.stdout))
    };

    // Discard `backing/home` completely right after build teardown (never store secret-bearing or
    // mutable Cargo homes, and release its blocks before measuring hardlink expansion).
    if home_dir.exists() {
        let _ = remove_readonly_tree(&home_dir);
    }
    // Only the selected build payload may leave this staging tree.
    let data_entries: Vec<_> = fs::read_dir(&data_dir)
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("read data dir failed: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("data dir entry error: {e}")))?;
    for entry in data_entries {
        if entry.file_name() != TARGET_SUBDIR && !(use_forge && entry.file_name() == "forge") {
            return Err(corrupt_seed_err(format!(
                "unexpected unrelated state '{}' in seed data directory; refusing to publish",
                entry.file_name().to_string_lossy()
            )));
        }
    }

    let target = data_dir.join(TARGET_SUBDIR);
    if !forge_store {
        let _ = fs::remove_file(target.join(".cargo-lock"));
        // Cargo links target/debug/<bin> to deps/<bin>-<hash>. Reserve expansion first.
        break_internal_target_hardlinks_with_budget(
            &target, &build_root, &store_mgr, &req.project_id, Some(&build_name), &mut pre_reservation,
        )?;
    }

    // Verify clean build did not mutate the pinned base workspace files.
    let mut proj_audit = hash_and_audit_seed_tree(&project_dir, "project", true)?;
    verify_workspace_matches_base(&validated_base, &base_archive, &proj_audit.workspace_entries)?;

    // Stage immutable payload atomically inside the same parent directory.
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&stage_root)
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("stage mkdir failed: {e}")))?;
    let payload_dir = stage_root.join(PAYLOAD_SUBDIR);
    let payload_data_dir = payload_dir.join(DATA_SUBDIR);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&payload_dir)
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("payload mkdir failed: {e}")))?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&payload_data_dir)
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("payload/data mkdir failed: {e}")))?;

    let tgt_audit = if forge_store {
        let tools = rust_mounts.forge_dir.as_ref().expect("Forge resolved");
        forge::config_only(&mut proj_audit);
        let audit = forge::stage_store(&data_dir, &payload_data_dir)?;
        crate::rust_forge::verify_store(
            &req.podman_bin, &resolved_image_id, tools, &payload_data_dir.join(forge::STORE),
        )?;
        audit
    } else {
        let audit = hash_and_audit_seed_tree(&target, target::LABEL, false)?;
        if audit.total_files == 0 {
            return Err(corrupt_seed_err("build produced no target files"));
        }
        fs::rename(&project_dir, payload_dir.join(PROJECT_SUBDIR)).map_err(|e| {
            ApiError::new(ErrorCode::Internal, format!("failed to move seed project payload: {e}"))
        })?;
        fs::rename(&target, payload_data_dir.join(TARGET_SUBDIR)).map_err(|e| {
            ApiError::new(ErrorCode::Internal, format!("failed to move seed target payload: {e}"))
        })?;
        audit
    };
    let max_seed_mtime = proj_audit.max_mtime.max(tgt_audit.max_mtime);
    let tree_sha256 = combine_seed_tree_digest(&proj_audit.digest, &tgt_audit.digest);

    // Measure the sealed payload independently of the disposable build.
    let alloc = measure_disk_allocation(&payload_dir)?;

    let manifest = RustWarmSeedManifest {
        forge: forge_backend.clone().filter(|_| forge_store),
        forge_target: forge_backend.filter(|_| !forge_store),
        schema_version: RUST_WARM_SEED_SCHEMA_VERSION,
        seed_id: seed_id.clone(),
        project_id: req.project_id.clone(),
        trust_boundary: req.trust_boundary.clone(),
        trusted_origin: true,
        clean_environment: true,
        build_succeeded: true,
        base_snapshot_digest,
        base_revision: req.base_revision.clone(),
        dep_bundle_id: req.dep_bundle_id.clone(),
        lockfile_sha256,
        image_ref: req.image.as_str().to_string(),
        image_digest: req.image.digest().to_string(),
        toolchain: tc_record,
        build_settings: canonical_settings,
        build_settings_sha256: settings_sha256,
        max_seed_mtime_sec: max_seed_mtime.0,
        max_seed_mtime_nsec: max_seed_mtime.1,
        workspace_entries: proj_audit.workspace_entries,
        project_tree_sha256: proj_audit.digest,
        target_tree_sha256: tgt_audit.digest,
        tree_sha256,
        total_files: proj_audit.total_files + tgt_audit.total_files,
        total_bytes: proj_audit.total_bytes + tgt_audit.total_bytes,
        allocated_bytes: alloc.allocated_bytes,
    };
    let manifest_bytes = serde_json::to_vec_pretty(&manifest).map_err(|e| {
        ApiError::new(
            ErrorCode::Internal,
            format!("failed to encode seed manifest: {e}"),
        )
    })?;

    // Tear down temporary build workspace BEFORE reserving the final sealed seed + manifest and
    // BEFORE writing `seed.manifest.json` onto disk so shared budgets are never exceeded even
    // transiently during final staging.
    if build_root.exists() {
        let _ = shutdown_quotafs_for_env(&req.podman_bin, &build_root);
        let _ = remove_readonly_tree(&build_root);
    }
    drop(_build_lease);
    drop(pre_reservation.take());

    let payload_stage_alloc = measure_disk_allocation(&stage_root)?.allocated_bytes;
    let manifest_alloc = (manifest_bytes.len() as u64)
        .div_ceil(4096)
        .max(1)
        .saturating_mul(4096);
    let projected_sealed_alloc = payload_stage_alloc.saturating_add(manifest_alloc);

    // Reserve bounded global/store/project cache budget for the COMPLETE sealed seed BEFORE
    // writing `seed.manifest.json`!
    let _publish_lease = store_mgr.acquire_lease(
        RustCacheStoreKind::WarmSeeds, seed_id.as_str(), LeaseHolderKind::ActiveWriter,
        req.project_id.as_str(),
    )?;
    if final_seed_dir.exists() {
        let (_, existing) = verify_rust_warm_seed_integrity(&req.state_dir, &seed_id)?;
        store_mgr.touch_entry(RustCacheStoreKind::WarmSeeds, seed_id.as_str());
        return Ok(BuiltRustWarmSeed {
            manifest: existing, seed_dir: final_seed_dir, reused_existing: true, build_report,
        });
    }
    let reserve = |bytes, operation| {
        match store_mgr.reserve_budget_excluding(
            RustCacheStoreKind::WarmSeeds,
            Some(&req.project_id),
            bytes,
            operation,
            &[],
            Some(&stage_name),
        ) {
            Ok(r) => Ok(r),
            Err(err) => {
                if err.details.get("reason").map(String::as_str) != Some("cache_store_disabled") {
                    store_mgr.record_budget_refusal("cache_budget_exceeded");
                }
                Err(err)
            }
        }
    };
    let mut reservation = reserve(projected_sealed_alloc, "warm_seed_build")?;

    write_file_atomic(&stage_root.join(SEED_MANIFEST_FILE), &manifest_bytes, 0o400)?;

    // Lock outer seed directories (`0500`) while keeping user-accessible modes INSIDE
    // `payload/project/` and `payload/data/cargo-target/` so overlayfs copy-up works for UID 1000.
    fs::set_permissions(&payload_data_dir, fs::Permissions::from_mode(0o500)).map_err(|e| {
        ApiError::new(ErrorCode::Internal, format!("chmod payload/data failed: {e}"))
    })?;
    fs::set_permissions(&payload_dir, fs::Permissions::from_mode(0o500)).map_err(|e| {
        ApiError::new(ErrorCode::Internal, format!("chmod payload failed: {e}"))
    })?;
    fs::set_permissions(&stage_root, fs::Permissions::from_mode(0o500)).map_err(|e| {
        ApiError::new(ErrorCode::Internal, format!("chmod stage root failed: {e}"))
    })?;

    // Verify actual on-disk sealed allocation fits inside our reservation; extend or refuse
    // before atomic publish if the filesystem allocated extra blocks.
    let actual_sealed_alloc = measure_disk_allocation(&stage_root)?.allocated_bytes;
    if actual_sealed_alloc > reservation.reserved_bytes() {
        drop(reservation);
        reservation = reserve(actual_sealed_alloc, "warm_seed_build_exact")?;
    }

    if let Err(e) = fs::rename(&stage_root, &final_seed_dir) {
        if final_seed_dir.exists() {
            let (_, existing_manifest) =
                verify_rust_warm_seed_integrity(&req.state_dir, &seed_id)?;
            store_mgr.touch_entry(RustCacheStoreKind::WarmSeeds, seed_id.as_str());
            return Ok(BuiltRustWarmSeed {
                manifest: existing_manifest,
                seed_dir: final_seed_dir,
                reused_existing: true,
                build_report,
            });
        }
        return Err(ApiError::new(
            ErrorCode::Internal,
            format!("failed to atomically publish warm seed: {e}"),
        ));
    }
    if let Ok(dir) = fs::File::open(&seeds_dir) {
        let _ = dir.sync_all();
    }
    store_mgr.touch_entry(RustCacheStoreKind::WarmSeeds, seed_id.as_str());
    reservation.commit();

    Ok(BuiltRustWarmSeed {
        manifest,
        seed_dir: final_seed_dir,
        reused_existing: false,
        build_report,
    })
}

/// Check for and protect an already published warm seed before requesting build quota.
///
/// Acquires an `ActiveReader` lease on `seed_id` before verifying integrity and ownership so a
/// concurrent cleanup or reservation cannot evict the seed while it is validated for reuse.
pub fn try_reuse_existing_warm_seed(
    state_dir: &Path,
    store_mgr: &RustCacheStoreManager,
    seed_id: &RustWarmSeedId,
    project_id: &ProjectId,
    trust_boundary: &TrustBoundaryId,
) -> Result<Option<(RustWarmSeedManifest, PathBuf, CacheLeaseGuard)>, ApiError> {
    let final_seed_dir = warm_seed_dir_path(state_dir, seed_id);
    if !final_seed_dir.exists() {
        return Ok(None);
    }
    let lease = store_mgr.acquire_lease(
        RustCacheStoreKind::WarmSeeds,
        seed_id.as_str(),
        LeaseHolderKind::ActiveReader,
        format!("warm_seed_reuse:{project_id}"),
    )?;
    if !final_seed_dir.exists() {
        return Ok(None);
    }
    let (_, existing_manifest) = verify_rust_warm_seed_integrity(state_dir, seed_id)?;
    if existing_manifest.project_id != *project_id
        || existing_manifest.trust_boundary != *trust_boundary
    {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "existing warm seed belongs to another project or trust boundary",
        )
        .with_detail("reason", "project_or_trust_boundary_denied"));
    }
    store_mgr.touch_entry(RustCacheStoreKind::WarmSeeds, seed_id.as_str());
    Ok(Some((existing_manifest, final_seed_dir, lease)))
}

/// Break legitimate Cargo-internal hardlinks inside `target_root` while reserving the additional
/// disk blocks required for independent copies BEFORE writing any extra file onto disk.
///
/// If the projected allocation of `accounting_root` after turning extra links into independent
/// files exceeds the currently held `reservation`, `reservation` is replaced with a fresh budget
/// reservation for the projected total (excluding `excluded_entry_name`, whose existing blocks are
/// already counted inside `accounting_root`). On budget refusal, no copies are written.
pub fn break_internal_target_hardlinks_with_budget(
    target_root: &Path,
    accounting_root: &Path,
    store_mgr: &RustCacheStoreManager,
    project_id: &ProjectId,
    excluded_entry_name: Option<&str>,
    reservation: &mut Option<BudgetReservationGuard>,
) -> Result<(), ApiError> {
    let mut inode_paths: BTreeMap<(u64, u64), (u64, Vec<PathBuf>)> = BTreeMap::new();
    collect_target_hardlinks(target_root, &mut inode_paths)?;

    if inode_paths.is_empty() {
        return Ok(());
    }

    // Validate all hardlinks stay strictly inside `target_root` and calculate the exact extra
    // allocated bytes needed before modifying any file on disk.
    let mut extra_alloc_bytes: u64 = 0;
    for ((_dev, _ino), (nlink, paths)) in &inode_paths {
        if *nlink as usize != paths.len() {
            return Err(corrupt_seed_err(format!(
                "hardlink escaping seed target directory detected (nlink={nlink}, internal_refs={})",
                paths.len()
            )));
        }
        if paths.len() > 1 {
            let meta = fs::symlink_metadata(&paths[0]).map_err(|e| {
                corrupt_seed_err(format!("failed to stat hardlinked target file: {e}"))
            })?;
            let blk_size = (meta.blksize() as u64).max(4096);
            let blocks_bytes = meta.blocks().saturating_mul(512);
            let logical_rounded = meta.len().div_ceil(blk_size).saturating_mul(blk_size);
            let per_copy_alloc = blocks_bytes.max(logical_rounded);
            let extra_copies = (paths.len() - 1) as u64;
            extra_alloc_bytes =
                extra_alloc_bytes.saturating_add(per_copy_alloc.saturating_mul(extra_copies));
        }
    }

    if extra_alloc_bytes > 0 {
        let current_alloc = measure_disk_allocation(accounting_root)?.allocated_bytes;
        let projected_total = current_alloc.saturating_add(extra_alloc_bytes);
        let already_covered = reservation
            .as_ref()
            .map(|r| projected_total <= r.reserved_bytes())
            .unwrap_or(false);
        if !already_covered {
            drop(reservation.take());
            match store_mgr.reserve_budget_excluding(
                RustCacheStoreKind::WarmSeeds,
                Some(project_id),
                projected_total,
                "warm_seed_hardlink_break",
                &[],
                excluded_entry_name,
            ) {
                Ok(new_res) => {
                    *reservation = Some(new_res);
                }
                Err(err) => {
                    if err.details.get("reason").map(String::as_str) != Some("cache_store_disabled")
                    {
                        store_mgr.record_budget_refusal("cache_budget_exceeded");
                    }
                    return Err(err);
                }
            }
        }
    }

    for ((_dev, _ino), (_nlink, paths)) in inode_paths {
        // Keep the first occurrence as-is and replace each remaining hardlinked path atomically
        // with an independent copy preserving sanitized mode and exact nanosecond mtime.
        for dup_path in paths.into_iter().skip(1) {
            let meta = fs::symlink_metadata(&dup_path).map_err(|e| {
                corrupt_seed_err(format!("failed to stat hardlinked target file: {e}"))
            })?;
            let mode = meta.mode() & 0o0777;
            let mtime_sec = meta.mtime();
            let mtime_nsec = meta.mtime_nsec();
            let bytes = read_file_nofollow(&dup_path)?;
            let parent = dup_path.parent().ok_or_else(|| {
                corrupt_seed_err("hardlinked target file missing parent directory")
            })?;
            let nanos = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos();
            let tmp_path = parent.join(format!(".unlink-hl-{}-{nanos}", std::process::id()));
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode | 0o0600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&tmp_path)
                .map_err(|e| {
                    ApiError::new(
                        ErrorCode::Internal,
                        format!("failed to create temp file while breaking hardlink: {e}"),
                    )
                })?;
            if let Err(e) = f.write_all(&bytes) {
                let _ = fs::remove_file(&tmp_path);
                return Err(ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to copy hardlinked target file: {e}"),
                ));
            }
            drop(f);
            if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(mode)) {
                let _ = fs::remove_file(&tmp_path);
                return Err(ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to restore mode while breaking hardlink: {e}"),
                ));
            }
            let c_tmp = CString::new(tmp_path.as_os_str().as_bytes())
                .map_err(|_| ApiError::new(ErrorCode::Internal, "temp path contains NUL byte"))?;
            let ts = [
                libc::timespec {
                    tv_sec: mtime_sec as libc::time_t,
                    tv_nsec: mtime_nsec as libc::c_long,
                },
                libc::timespec {
                    tv_sec: mtime_sec as libc::time_t,
                    tv_nsec: mtime_nsec as libc::c_long,
                },
            ];
            // SAFETY: valid NUL-terminated temp file path and timespec pair.
            let rc = unsafe {
                libc::utimensat(
                    libc::AT_FDCWD,
                    c_tmp.as_ptr(),
                    ts.as_ptr(),
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                let _ = fs::remove_file(&tmp_path);
                return Err(ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to restore mtime while breaking hardlink: {err}"),
                ));
            }
            fs::rename(&tmp_path, &dup_path).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to replace hardlinked target file: {e}"),
                )
            })?;
        }
    }
    Ok(())
}

fn collect_target_hardlinks(
    cur: &Path,
    out: &mut BTreeMap<(u64, u64), (u64, Vec<PathBuf>)>,
) -> Result<(), ApiError> {
    let mut entries: Vec<_> = fs::read_dir(cur)
        .map_err(|e| corrupt_seed_err(format!("failed to scan seed target dir: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| corrupt_seed_err(format!("seed target dir entry error: {e}")))?;
    entries.sort_by_key(|e| e.file_name());
    for entry in entries {
        let p = entry.path();
        let meta = fs::symlink_metadata(&p)
            .map_err(|e| corrupt_seed_err(format!("failed to stat target entry: {e}")))?;
        let ft = meta.file_type();
        if ft.is_dir() && !ft.is_symlink() {
            collect_target_hardlinks(&p, out)?;
        } else if ft.is_file() && meta.nlink() > 1 {
            let entry = out
                .entry((meta.dev(), meta.ino()))
                .or_insert_with(|| (meta.nlink(), Vec::new()));
            entry.1.push(p);
        }
    }
    Ok(())
}

fn verify_workspace_matches_base(
    validated_base: &ValidatedSnapshot,
    base_archive: &[u8],
    actual_entries: &[SeedWorkspaceEntry],
) -> Result<(), ApiError> {
    let mut expected_files: BTreeMap<String, SnapshotDigest> = BTreeMap::new();
    let mut expected_symlinks: BTreeMap<String, String> = BTreeMap::new();
    for entry in &validated_base.entries {
        match &entry.kind {
            SnapshotEntryKind::File { size } => {
                let end = entry.data_offset + (*size as usize);
                expected_files.insert(
                    entry.path.clone(),
                    SnapshotDigest::from_bytes(&base_archive[entry.data_offset..end]),
                );
            }
            SnapshotEntryKind::RelativeSymlink { target } => {
                expected_symlinks.insert(entry.path.clone(), target.clone());
            }
            SnapshotEntryKind::Directory => {}
        }
    }
    let mut actual_files = BTreeMap::new();
    let mut actual_symlinks = BTreeMap::new();
    for entry in actual_entries {
        match &entry.kind {
            SeedWorkspaceEntryKind::File { sha256, .. } => {
                actual_files.insert(entry.path.clone(), sha256.clone());
            }
            SeedWorkspaceEntryKind::RelativeSymlink { target } => {
                actual_symlinks.insert(entry.path.clone(), target.clone());
            }
            SeedWorkspaceEntryKind::Directory => {}
        }
    }
    if actual_files != expected_files || actual_symlinks != expected_symlinks {
        return Err(corrupt_seed_err(
            "warm seed build mutated workspace source files relative to pinned base snapshot; refusing to publish",
        ));
    }
    Ok(())
}

/// Inspect a published warm seed manifest without scanning the entire target tree.
pub fn inspect_rust_warm_seed(
    state_dir: &Path,
    seed_id: &RustWarmSeedId,
) -> Result<RustWarmSeedManifest, ApiError> {
    let seeds_dir = ensure_private_seeds_dir(state_dir)?;
    let seed_dir = seeds_dir.join(seed_id.as_str());
    let seed_meta = fs::symlink_metadata(&seed_dir).map_err(|_| {
        ApiError::new(
            ErrorCode::NotFound,
            format!("Rust seed '{seed_id}' was not found"),
        )
        .with_detail("reason", "seed_not_found")
    })?;
    if seed_meta.file_type().is_symlink() || !seed_meta.is_dir() {
        return Err(corrupt_seed_err("warm seed directory is not a regular directory"));
    }
    if seed_meta.uid() != current_euid() {
        return Err(corrupt_seed_err("warm seed directory owner UID mismatch"));
    }
    if seed_meta.mode() & 0o222 != 0 {
        return Err(corrupt_seed_err("warm seed outer directory is writable"));
    }

    let manifest_path = seed_dir.join(SEED_MANIFEST_FILE);
    let mmeta = fs::symlink_metadata(&manifest_path)
        .map_err(|_| corrupt_seed_err("warm seed manifest is missing"))?;
    if mmeta.file_type().is_symlink() || !mmeta.is_file() || (mmeta.mode() & 0o222 != 0) {
        return Err(corrupt_seed_err("warm seed manifest is invalid or writable"));
    }
    let bytes = read_file_nofollow(&manifest_path)
        .map_err(|_| corrupt_seed_err("warm seed manifest is unreadable"))?;
    let manifest: RustWarmSeedManifest = serde_json::from_slice(&bytes)
        .map_err(|e| corrupt_seed_err(format!("warm seed manifest is malformed: {e}")))?;
    if manifest.seed_id != *seed_id {
        return Err(corrupt_seed_err("warm seed manifest seed_id mismatch"));
    }
    Ok(manifest)
}

/// List all published immutable warm Cargo seeds in `<state_dir>`.
pub fn list_rust_warm_seeds(state_dir: &Path) -> Result<Vec<RustWarmSeedManifest>, ApiError> {
    let seeds_dir = ensure_private_seeds_dir(state_dir)?;
    let mut out = Vec::new();
    for entry in fs::read_dir(&seeds_dir).map_err(|e| {
        ApiError::new(
            ErrorCode::Internal,
            format!("failed to list warm seeds: {e}"),
        )
    })? {
        let entry = entry
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("dir entry error: {e}")))?;
        let fname = entry.file_name();
        let Some(name) = fname.to_str() else {
            continue;
        };
        if name.starts_with('.') {
            continue;
        }
        let Ok(seed_id) = RustWarmSeedId::parse(name) else {
            continue;
        };
        if let Ok(manifest) = inspect_rust_warm_seed(state_dir, &seed_id) {
            out.push(manifest);
        }
    }
    out.sort_by(|a, b| a.seed_id.cmp(&b.seed_id));
    Ok(out)
}

/// Verify trust flags, outer immutability and the complete Cargo or Forge payload.
pub fn verify_rust_warm_seed_integrity(
    state_dir: &Path,
    seed_id: &RustWarmSeedId,
) -> Result<(PathBuf, RustWarmSeedManifest), ApiError> {
    let manifest = inspect_rust_warm_seed(state_dir, seed_id)?;
    check_manifest(state_dir, manifest)
}

fn check_manifest(
    state_dir: &Path,
    manifest: RustWarmSeedManifest,
) -> Result<(PathBuf, RustWarmSeedManifest), ApiError> {
    if manifest.schema_version != RUST_WARM_SEED_SCHEMA_VERSION {
        return Err(corrupt_seed_err(format!(
            "warm seed schema version {} does not match supported version {}",
            manifest.schema_version, RUST_WARM_SEED_SCHEMA_VERSION
        )));
    }
    if !manifest.trusted_origin || !manifest.clean_environment || !manifest.build_succeeded {
        return Err(untrusted_seed_err(
            "warm seed manifest does not attest a trusted successful clean build",
        ));
    }

    let seed_dir = warm_seed_dir_path(state_dir, &manifest.seed_id);
    verify_warm_seed_payload_integrity(&seed_dir, &manifest).map_err(corrupt_seed_err)?;
    Ok((seed_dir, manifest))
}

/// Verify the selected seed layout and tree digest without following symlinks.
pub fn verify_warm_seed_payload_integrity(
    seed_dir: &Path,
    manifest: &RustWarmSeedManifest,
) -> Result<(), String> {
    let payload_dir = seed_dir.join(PAYLOAD_SUBDIR);
    let payload_data_dir = payload_dir.join(DATA_SUBDIR);
    for (p, label) in [(&payload_dir, "payload"), (&payload_data_dir, "payload/data")] {
        let pm = fs::symlink_metadata(p)
            .map_err(|_| format!("warm seed {label} dir missing"))?;
        if pm.file_type().is_symlink() || !pm.is_dir() || (pm.mode() & 0o222 != 0) {
            return Err(format!("warm seed {label} dir is invalid or writable"));
        }
    }

    let expected = if manifest.forge.is_some() { forge::STORE } else { TARGET_SUBDIR };
    let data_entries: Vec<_> = fs::read_dir(&payload_data_dir)
        .map_err(|e| format!("failed to inspect payload/data: {e}"))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("payload/data entry error: {e}"))?;
    for entry in data_entries {
        if entry.file_name() != expected {
            return Err(format!(
                "unexpected unrelated entry '{}' in warm seed payload/data",
                entry.file_name().to_string_lossy()
            ));
        }
    }

    if let Some(backend) = &manifest.forge {
        if manifest.forge_target.is_some() || manifest.build_settings.incremental.is_some() {
            return Err("Forge unit seed has conflicting target settings".into());
        }
        return forge::verify(&payload_data_dir, manifest, backend);
    }
    let label = target::audit_label(manifest)?;
    let project_dir = payload_dir.join(PROJECT_SUBDIR);
    let target_dir = payload_data_dir.join(TARGET_SUBDIR);
    let proj_audit = hash_and_audit_seed_tree(&project_dir, "project", label == target::LABEL)
        .map_err(|e| e.message)?;
    let tgt_audit = hash_and_audit_seed_tree(&target_dir, label, false)
        .map_err(|e| e.message)?;
    if label == target::LABEL && (proj_audit.workspace_entries != manifest.workspace_entries
        || proj_audit.max_mtime.max(tgt_audit.max_mtime)
            != (manifest.max_seed_mtime_sec, manifest.max_seed_mtime_nsec))
    {
        return Err("warm seed workspace inventory or timestamp mismatch".into());
    }
    let combined = combine_seed_tree_digest(&proj_audit.digest, &tgt_audit.digest);

    if proj_audit.digest != manifest.project_tree_sha256
        || tgt_audit.digest != manifest.target_tree_sha256
        || combined != manifest.tree_sha256
        || proj_audit.total_files + tgt_audit.total_files != manifest.total_files
        || proj_audit.total_bytes + tgt_audit.total_bytes != manifest.total_bytes
    {
        return Err(format!(
            "warm target seed '{}' failed integrity verification",
            manifest.seed_id
        ));
    }

    Ok(())
}

fn diff_build_settings(
    expected: &RustWarmBuildSettings,
    seed: &RustWarmBuildSettings,
) -> Vec<&'static str> {
    let e = expected.canonicalized();
    let s = seed.canonicalized();
    let mut diffs = Vec::new();
    if e.incremental != s.incremental {
        diffs.push("incremental");
    }
    if e.cargo_profile != s.cargo_profile {
        diffs.push("cargo_profile");
    }
    if e.target != s.target {
        diffs.push("target");
    }
    if e.features != s.features {
        diffs.push("features");
    }
    if e.all_features != s.all_features {
        diffs.push("all_features");
    }
    if e.no_default_features != s.no_default_features {
        diffs.push("no_default_features");
    }
    if e.rustflags != s.rustflags {
        diffs.push("rustflags");
    }
    if e.cargo_args != s.cargo_args {
        diffs.push("cargo_args");
    }
    if e.build_env != s.build_env {
        diffs.push("build_env");
    }
    diffs
}

fn is_toolchain_or_build_config_path(rel: &str) -> bool {
    matches!(
        rel,
        ".cargo/config" | ".cargo/config.toml" | "rust-toolchain" | "rust-toolchain.toml"
    )
}

/// Validate a Cargo or Forge CoW target or a private-copy Forge store. The caller must hold an
/// active-clone lease across validation and materialization.
///
/// Hard-refuses (`Err`) on policy denial, untrusted seeds, and corrupt seeds regardless of
/// `FallbackToPrivate` vs `Require`. Returns `Ok(WarmSeedValidationOutcome::Incompatible { .. })`
/// for version/base/lockfile/settings/toolchain/config mismatches or unsupported CoW storage so
/// callers can either refuse (`Require`) or safely fall back to a fresh empty private target.
#[allow(clippy::too_many_arguments)]
pub fn verify_rust_warm_seed_for_clone(
    state_dir: &Path,
    policy: &RustDependencyPolicy,
    image_digest: &str,
    image_toolchain: &VerifiedImageToolchain,
    cow_caps: &CowCapabilities,
    rust_cfg: &RustEnvironmentConfig,
    requested_snapshot: &ValidatedSnapshot,
    requested_archive: &[u8],
    requested_lockfile: &str,
) -> Result<WarmSeedValidationOutcome, ApiError> {
    policy.authorize(&rust_cfg.project_id, &rust_cfg.trust_boundary)?;
    let ws_cfg = rust_cfg.warm_seed.as_ref().ok_or_else(|| {
        ApiError::new(
            ErrorCode::InvalidRequest,
            "warm_seed config missing in verify_rust_warm_seed_for_clone",
        )
    })?;
    ws_cfg.validate()?;

    let store_mgr = RustCacheStoreManager::open_with_persisted_budgets(state_dir)?;
    if store_mgr
        .budgets()
        .is_store_disabled(RustCacheStoreKind::WarmSeeds)
    {
        store_mgr.record_budget_bypass("cache_store_disabled");
        return Ok(WarmSeedValidationOutcome::Incompatible {
            reason: "cache_store_disabled".to_string(),
            detail: "Rust warm seed store is explicitly disabled by host configuration".to_string(),
        });
    }
    let _reader_lease = store_mgr.acquire_lease(
        RustCacheStoreKind::WarmSeeds,
        ws_cfg.seed_id.as_str(),
        LeaseHolderKind::ActiveReader,
        rust_cfg.project_id.as_str(),
    )?;

    let seed_dir = warm_seed_dir_path(state_dir, &ws_cfg.seed_id);
    if fs::symlink_metadata(&seed_dir).is_err() {
        return Ok(WarmSeedValidationOutcome::Incompatible {
            reason: "seed_not_found".to_string(),
            detail: format!("Rust seed '{}' was not found", ws_cfg.seed_id),
        });
    }

    let manifest = inspect_rust_warm_seed(state_dir, &ws_cfg.seed_id)?;

    // Enforce project/trust-boundary scoping strictly outside the guest without leaking owner.
    if manifest.project_id != rust_cfg.project_id
        || manifest.trust_boundary != rust_cfg.trust_boundary
    {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "requested Rust seed is not authorized for this project or trust boundary",
        )
        .with_detail("reason", "project_or_trust_boundary_denied"));
    }

    if manifest.schema_version != RUST_WARM_SEED_SCHEMA_VERSION {
        return Ok(WarmSeedValidationOutcome::Incompatible {
            reason: "seed_version_mismatch".to_string(),
            detail: format!(
                "warm seed schema version {} does not match runtime version {}",
                manifest.schema_version, RUST_WARM_SEED_SCHEMA_VERSION
            ),
        });
    }

    // Hard-refuse untrusted or corrupt seeds regardless of mode.
    let (verified_seed_dir, verified_manifest) = check_manifest(state_dir, manifest)?;

    let is_forge = verified_manifest.forge.is_some() || verified_manifest.forge_target.is_some();
    let expected_backend = if is_forge { RustBuildBackend::Forge } else { RustBuildBackend::Cargo };
    if rust_cfg.backend != expected_backend {
        return Err(ApiError::new(ErrorCode::Conflict, format!(
            "seed is for a different build backend: seed={expected_backend:?}, requested={:?}",
            rust_cfg.backend,
        )).with_detail("reason", "seed_backend_mismatch"));
    }
    if rust_cfg.dep_bundle_id.as_ref() != Some(&verified_manifest.dep_bundle_id) {
        return Ok(WarmSeedValidationOutcome::Incompatible {
            reason: "dep_bundle_mismatch".to_string(),
            detail: format!(
                "requested dependency bundle ({:?}) does not match seed bundle '{}'",
                rust_cfg.dep_bundle_id, verified_manifest.dep_bundle_id
            ),
        });
    }

    if let Some(ref expected_base) = ws_cfg.expected_base_snapshot_digest {
        if expected_base != &verified_manifest.base_snapshot_digest {
            return Ok(WarmSeedValidationOutcome::Incompatible {
                reason: "base_mismatch".to_string(),
                detail: format!(
                    "expected base snapshot digest {expected_base} does not match seed base {}",
                    verified_manifest.base_snapshot_digest
                ),
            });
        }
    }
    if let Some(ref expected_rev) = ws_cfg.expected_base_revision {
        if verified_manifest.base_revision.as_deref() != Some(expected_rev.as_str()) {
            return Ok(WarmSeedValidationOutcome::Incompatible {
                reason: "base_mismatch".to_string(),
                detail: format!(
                    "expected base revision '{expected_rev}' does not match seed revision {:?}",
                    verified_manifest.base_revision
                ),
            });
        }
    }

    let actual_lock_digest = SnapshotDigest::from_bytes(requested_lockfile.as_bytes());
    if actual_lock_digest != verified_manifest.lockfile_sha256 {
        return Ok(WarmSeedValidationOutcome::Incompatible {
            reason: "lockfile_mismatch".to_string(),
            detail: "Cargo.lock changed relative to the Rust seed".to_string(),
        });
    }

    if verified_manifest.image_digest != image_digest
        || verified_manifest.toolchain.toolchain != image_toolchain.toolchain
        || verified_manifest.toolchain.rustc_commit_hash != image_toolchain.rustc_commit_hash
        || verified_manifest.toolchain.rustc_release != image_toolchain.rustc_release
        || verified_manifest.toolchain.cargo_version != image_toolchain.cargo_version
        || !image_toolchain
            .installed_targets
            .iter()
            .any(|t| t == &verified_manifest.toolchain.target)
    {
        return Ok(WarmSeedValidationOutcome::Incompatible {
            reason: "toolchain_or_image_mismatch".to_string(),
            detail: format!(
                "warm seed toolchain/image ({}/{}) does not match active runtime ({}/{})",
                verified_manifest.toolchain.toolchain,
                verified_manifest.image_digest,
                image_toolchain.toolchain,
                image_digest
            ),
        });
    }
    if let Some(ref req_tc) = rust_cfg.toolchain {
        if req_tc != &verified_manifest.toolchain.toolchain {
            return Ok(WarmSeedValidationOutcome::Incompatible {
                reason: "toolchain_or_image_mismatch".to_string(),
                detail: format!(
                    "requested toolchain '{req_tc}' does not match seed toolchain '{}'",
                    verified_manifest.toolchain.toolchain
                ),
            });
        }
    }
    if let Some(ref req_target) = rust_cfg.target {
        if req_target != &verified_manifest.toolchain.target {
            return Ok(WarmSeedValidationOutcome::Incompatible {
                reason: "toolchain_or_image_mismatch".to_string(),
                detail: format!(
                    "requested target '{req_target}' does not match seed target '{}'",
                    verified_manifest.toolchain.target
                ),
            });
        }
    }

    let effective_req_settings = ws_cfg.build_settings.clone().unwrap_or_else(|| {
        RustWarmBuildSettings::default_for_target(&verified_manifest.toolchain.target)
    });
    let diffs = diff_build_settings(&effective_req_settings, &verified_manifest.build_settings);
    if !diffs.is_empty() {
        let mut detail = format!("Warm seed settings differ: {}", diffs.join(", "));
        if diffs.contains(&"incremental") {
            let mode = |setting| match setting {
                Some(true) => "on",
                Some(false) => "off",
                None => "Cargo profile",
            };
            detail.push_str(&format!(" (incremental: seed={}, requested={})",
                mode(verified_manifest.build_settings.incremental), mode(effective_req_settings.incremental)));
        }
        return Ok(WarmSeedValidationOutcome::Incompatible {
            reason: "build_settings_mismatch".to_string(), detail,
        });
    }

    // Reject snapshots that drop Cargo.toml or alter/add toolchain or Cargo config files.
    let is_config = if is_forge || target::audit_label(&verified_manifest).map_err(corrupt_seed_err)? == target::LABEL {
        forge::is_config
    } else {
        is_toolchain_or_build_config_path
    };
    let mut seed_config_files: BTreeMap<&str, &SnapshotDigest> = BTreeMap::new();
    for entry in &verified_manifest.workspace_entries {
        if is_config(&entry.path) {
            if let SeedWorkspaceEntryKind::File { ref sha256, .. } = entry.kind {
                seed_config_files.insert(entry.path.as_str(), sha256);
            }
        }
    }
    let mut has_cargo_toml = false;
    let mut req_config_files: BTreeMap<&str, SnapshotDigest> = BTreeMap::new();
    for entry in &requested_snapshot.entries {
        if entry.path == "Cargo.toml" && matches!(entry.kind, SnapshotEntryKind::File { .. }) {
            has_cargo_toml = true;
        }
        if is_config(&entry.path) {
            if let SnapshotEntryKind::File { size } = entry.kind {
                let end = entry.data_offset + (size as usize);
                req_config_files.insert(
                    entry.path.as_str(),
                    SnapshotDigest::from_bytes(&requested_archive[entry.data_offset..end]),
                );
            } else {
                return Ok(WarmSeedValidationOutcome::Incompatible {
                    reason: "toolchain_or_build_config_changed".to_string(),
                    detail: format!("toolchain/config entry '{}' changed kind", entry.path),
                });
            }
        }
    }
    if !has_cargo_toml {
        return Ok(WarmSeedValidationOutcome::Incompatible {
            reason: "toolchain_or_build_config_changed".to_string(),
            detail: "requested snapshot is missing Cargo.toml".to_string(),
        });
    }
    if req_config_files.len() != seed_config_files.len()
        || req_config_files
            .iter()
            .any(|(k, v)| seed_config_files.get(k).copied() != Some(v))
    {
        return Ok(WarmSeedValidationOutcome::Incompatible {
            reason: "toolchain_or_build_config_changed".to_string(),
            detail: "requested snapshot changed a checked Cargo manifest, config or toolchain file"
                .to_string(),
        });
    }

    if let Some(backend) = &verified_manifest.forge {
        if rust_cfg.backend != RustBuildBackend::Forge || ws_cfg.require_cow_mechanism.is_some()
            || backend.as_ref() != &crate::rust_forge::pinned_report()
        {
            return Ok(WarmSeedValidationOutcome::Incompatible {
                reason: "forge_backend_mismatch".into(),
                detail: "Forge store does not match the pinned backend or copy mode".into(),
            });
        }
        return Ok(WarmSeedValidationOutcome::ForgeStore {
            store: verified_seed_dir.join(PAYLOAD_SUBDIR).join(DATA_SUBDIR).join(forge::STORE),
            manifest: Box::new(verified_manifest),
        });
    }

    if let Some(pins) = verified_manifest.forge_target.as_deref() {
        if pins != &crate::rust_forge::pinned_report() {
            return Ok(WarmSeedValidationOutcome::Incompatible {
                reason: "forge_backend_mismatch".into(),
                detail: "Forge target does not match the pinned backend".into(),
            });
        }
    }
    let selected_cow = match ws_cfg.require_cow_mechanism {
        Some(mech) => {
            if !cow_caps.supports(mech) {
                return Ok(WarmSeedValidationOutcome::Incompatible {
                    reason: "cow_storage_unsupported".to_string(),
                    detail: cow_caps.unsupported_summary(Some(mech)),
                });
            }
            mech
        }
        None => match cow_caps.selected {
            Some(mech) => mech,
            None => {
                return Ok(WarmSeedValidationOutcome::Incompatible {
                    reason: "cow_storage_unsupported".to_string(),
                    detail: cow_caps.unsupported_summary(None),
                });
            }
        },
    };

    Ok(WarmSeedValidationOutcome::Compatible(Box::new(VerifiedWarmSeed {
        project_payload_dir: verified_seed_dir.join(PAYLOAD_SUBDIR).join(PROJECT_SUBDIR),
        target_payload_dir: verified_seed_dir
            .join(PAYLOAD_SUBDIR)
            .join(DATA_SUBDIR)
            .join(TARGET_SUBDIR),
        seed_dir: verified_seed_dir,
        manifest: verified_manifest,
        cow_mechanism: selected_cow,
        backing_filesystem: cow_caps.filesystem_type.clone(),
    })))
}

fn ensure_mtime_strictly_after(path: &Path, threshold: (i64, i64)) -> Result<(), ApiError> {
    let mut meta = fs::symlink_metadata(path).map_err(|e| {
        ApiError::new(
            ErrorCode::Internal,
            format!("failed to stat modified file '{}': {e}", path.display()),
        )
    })?;
    let mut cur = (meta.mtime(), meta.mtime_nsec());
    if cur > threshold {
        return Ok(());
    }
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| ApiError::new(ErrorCode::Internal, "path contains NUL byte"))?;
    let now_times = [
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_NOW,
        },
        libc::timespec {
            tv_sec: 0,
            tv_nsec: libc::UTIME_NOW,
        },
    ];
    for _ in 0..25 {
        thread::sleep(Duration::from_millis(2));
        // SAFETY: valid C path and timespec pair with AT_SYMLINK_NOFOLLOW.
        let rc = unsafe {
            libc::utimensat(
                libc::AT_FDCWD,
                c_path.as_ptr(),
                now_times.as_ptr(),
                libc::AT_SYMLINK_NOFOLLOW,
            )
        };
        if rc != 0 {
            return Err(ApiError::new(
                ErrorCode::Internal,
                format!(
                    "utimensat(UTIME_NOW) failed on '{}': {}",
                    path.display(),
                    io::Error::last_os_error()
                ),
            ));
        }
        meta = fs::symlink_metadata(path).map_err(|e| {
            ApiError::new(ErrorCode::Internal, format!("restat failed: {e}"))
        })?;
        cur = (meta.mtime(), meta.mtime_nsec());
        if cur > threshold {
            return Ok(());
        }
    }
    // Fallback strictly for backward clock jumps: bump 1ms past threshold.
    let (mut sec, mut nsec) = threshold;
    nsec += 1_000_000;
    if nsec >= 1_000_000_000 {
        sec += 1;
        nsec -= 1_000_000_000;
    }
    let bump = [
        libc::timespec {
            tv_sec: sec as libc::time_t,
            tv_nsec: nsec as libc::c_long,
        },
        libc::timespec {
            tv_sec: sec as libc::time_t,
            tv_nsec: nsec as libc::c_long,
        },
    ];
    // SAFETY: valid C path and timespec pair with AT_SYMLINK_NOFOLLOW.
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            bump.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(ApiError::new(
            ErrorCode::Internal,
            format!(
                "utimensat bump failed on '{}': {}",
                path.display(),
                io::Error::last_os_error()
            ),
        ));
    }
    Ok(())
}

fn ensure_safe_parent_dir(root: &Path, rel: &str) -> Result<PathBuf, ApiError> {
    let mut cur = root.to_path_buf();
    let comps: Vec<&str> = Path::new(rel)
        .components()
        .filter_map(|c| match c {
            Component::Normal(s) => s.to_str(),
            _ => None,
        })
        .collect();
    if comps.len() <= 1 {
        return Ok(cur);
    }
    for seg in &comps[..comps.len() - 1] {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(ApiError::new(
                        ErrorCode::SnapshotInvalid,
                        format!("parent component '{seg}' in '{rel}' is not a directory"),
                    ));
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .mode(0o755)
                    .create(&cur)
                    .map_err(|err| {
                        ApiError::new(
                            ErrorCode::Internal,
                            format!("failed to create dir '{}': {err}", cur.display()),
                        )
                    })?;
            }
            Err(e) => {
                return Err(ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to stat '{}': {e}", cur.display()),
                ));
            }
        }
    }
    Ok(cur)
}

fn remove_tree_if_exists(path: &Path) -> Result<(), ApiError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                remove_readonly_tree(path).map_err(|e| {
                    ApiError::new(
                        ErrorCode::Internal,
                        format!("failed to remove directory '{}': {e}", path.display()),
                    )
                })
            } else {
                fs::remove_file(path).map_err(|e| {
                    ApiError::new(
                        ErrorCode::Internal,
                        format!("failed to remove file '{}': {e}", path.display()),
                    )
                })
            }
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(ApiError::new(
            ErrorCode::Internal,
            format!("failed to stat '{}': {e}", path.display()),
        )),
    }
}

/// Apply `requested_snapshot` exactly onto a CoW-cloned workspace `workspace_dir` (either a
/// mounted kernel overlayfs `merged` dir or a `reflink_clone_tree` destination).
///
/// - Unchanged files/symlinks/dirs are NOT touched (preserving exact `mtime` and avoiding copy-up).
/// - Deleted files/symlinks are unlinked first, then deleted directories removed deepest-first.
/// - Modified/added entries have `mtime` guaranteed strictly newer than
///   `max(old_entry_mtime, seed_max_mtime)` so Cargo never reuses stale fingerprints.
pub fn apply_snapshot_diff_to_workspace(
    workspace_dir: &Path,
    seed_manifest: &RustWarmSeedManifest,
    requested_snapshot: &ValidatedSnapshot,
    requested_archive: &[u8],
) -> Result<WorkspaceDiffStats, ApiError> {
    let mut seed_map: BTreeMap<&str, &SeedWorkspaceEntry> = BTreeMap::new();
    for entry in &seed_manifest.workspace_entries {
        seed_map.insert(entry.path.as_str(), entry);
    }

    let mut req_dirs: BTreeMap<String, u32> = BTreeMap::new();
    let mut req_leaves: BTreeMap<&str, &crate::snapshot::ValidatedEntry> = BTreeMap::new();
    for entry in &requested_snapshot.entries {
        let parts: Vec<&str> = entry.path.split('/').collect();
        for i in 1..parts.len() {
            req_dirs.entry(parts[..i].join("/")).or_insert(0o755);
        }
        match entry.kind {
            SnapshotEntryKind::Directory => {
                req_dirs.insert(entry.path.clone(), (entry.mode & 0o0777) | 0o0700);
            }
            SnapshotEntryKind::File { .. } | SnapshotEntryKind::RelativeSymlink { .. } => {
                req_leaves.insert(entry.path.as_str(), entry);
            }
        }
    }

    let seed_max_mtime = (
        seed_manifest.max_seed_mtime_sec,
        seed_manifest.max_seed_mtime_nsec,
    );
    let mut stats = WorkspaceDiffStats::default();

    // 1. Identify and remove deleted leaves and kind-changed paths first.
    let mut deleted_dirs: Vec<String> = Vec::new();
    let mut replaced_paths: BTreeSet<String> = BTreeSet::new();
    for (path, seed_entry) in &seed_map {
        match &seed_entry.kind {
            SeedWorkspaceEntryKind::Directory => {
                if !req_dirs.contains_key(*path) {
                    deleted_dirs.push((*path).to_string());
                    if req_leaves.contains_key(path) {
                        replaced_paths.insert((*path).to_string());
                    }
                }
            }
            SeedWorkspaceEntryKind::File { .. } | SeedWorkspaceEntryKind::RelativeSymlink { .. } => {
                match req_leaves.get(path) {
                    None => {
                        let target = workspace_dir.join(path);
                        remove_tree_if_exists(&target)?;
                        stats.deleted_files += 1;
                        if req_dirs.contains_key(*path) {
                            replaced_paths.insert((*path).to_string());
                        }
                    }
                    Some(req_entry) => {
                        let kind_same = matches!(
                            (&seed_entry.kind, &req_entry.kind),
                            (
                                SeedWorkspaceEntryKind::File { .. },
                                SnapshotEntryKind::File { .. }
                            ) | (
                                SeedWorkspaceEntryKind::RelativeSymlink { .. },
                                SnapshotEntryKind::RelativeSymlink { .. }
                            )
                        );
                        if !kind_same {
                            remove_tree_if_exists(&workspace_dir.join(path))?;
                            replaced_paths.insert((*path).to_string());
                        }
                    }
                }
            }
        }
    }

    // Remove deleted directories deepest-first.
    deleted_dirs.sort_by(|a, b| b.matches('/').count().cmp(&a.matches('/').count()).then(b.cmp(a)));
    for dir_rel in deleted_dirs {
        let full = workspace_dir.join(&dir_rel);
        match fs::symlink_metadata(&full) {
            Ok(meta) => {
                if meta.file_type().is_dir() && !meta.file_type().is_symlink() {
                    let _ = fs::remove_dir(&full).or_else(|_| remove_readonly_tree(&full));
                } else {
                    let _ = fs::remove_file(&full);
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to stat deleted dir '{dir_rel}': {e}"),
                ));
            }
        }
    }

    // 2. Ensure requested directories exist (shallowest-first).
    let mut dir_list: Vec<(String, u32)> = req_dirs.into_iter().collect();
    dir_list.sort_by(|a, b| a.0.matches('/').count().cmp(&b.0.matches('/').count()).then(a.0.cmp(&b.0)));
    for (dir_rel, mode) in dir_list {
        let full = workspace_dir.join(&dir_rel);
        if let Some(seed_entry) = seed_map.get(dir_rel.as_str()) {
            if matches!(seed_entry.kind, SeedWorkspaceEntryKind::Directory) {
                continue; // Unchanged directory — avoid copy-up.
            }
        }
        match fs::symlink_metadata(&full) {
            Ok(meta) if meta.is_dir() && !meta.file_type().is_symlink() => {}
            Ok(_) => {
                remove_tree_if_exists(&full)?;
                fs::DirBuilder::new()
                    .mode(mode)
                    .create(&full)
                    .map_err(|e| {
                        ApiError::new(
                            ErrorCode::Internal,
                            format!("failed to create dir '{dir_rel}': {e}"),
                        )
                    })?;
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .mode(mode)
                    .create(&full)
                    .map_err(|e| {
                        ApiError::new(
                            ErrorCode::Internal,
                            format!("failed to create dir '{dir_rel}': {e}"),
                        )
                    })?;
            }
            Err(e) => {
                return Err(ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to stat dir '{dir_rel}': {e}"),
                ));
            }
        }
    }

    // 3. Apply added and modified files/symlinks; leave unchanged entries untouched.
    for (rel, req_entry) in &req_leaves {
        let existing_seed = seed_map.get(rel).copied();
        let threshold = match existing_seed {
            Some(s) => seed_max_mtime.max((s.mtime_sec, s.mtime_nsec)),
            None => seed_max_mtime,
        };
        let parent_dir = ensure_safe_parent_dir(workspace_dir, rel)?;
        let file_name = Path::new(rel).file_name().ok_or_else(|| {
            ApiError::new(ErrorCode::SnapshotInvalid, format!("invalid path '{rel}'"))
        })?;
        let full_path = parent_dir.join(file_name);

        match &req_entry.kind {
            SnapshotEntryKind::File { size } => {
                let end = req_entry.data_offset + (*size as usize);
                let data = &requested_archive[req_entry.data_offset..end];
                let digest = SnapshotDigest::from_bytes(data);
                let sanitized_mode = (req_entry.mode & 0o0777) | 0o0600;
                if let Some(s) = existing_seed {
                    if !replaced_paths.contains(*rel) {
                        if let SeedWorkspaceEntryKind::File {
                            size: s_size,
                            sha256: ref s_sha,
                        } = s.kind
                        {
                            if s_size == *size && s_sha == &digest && s.mode == sanitized_mode {
                                stats.unchanged_files += 1;
                                continue;
                            }
                        }
                    }
                }
                let mut f = OpenOptions::new()
                    .write(true)
                    .create(true)
                    .truncate(true)
                    .mode(sanitized_mode)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&full_path)
                    .map_err(|e| {
                        ApiError::new(
                            ErrorCode::Internal,
                            format!("failed to write '{rel}': {e}"),
                        )
                    })?;
                f.write_all(data).map_err(|e| {
                    ApiError::new(
                        ErrorCode::Internal,
                        format!("failed to write payload for '{rel}': {e}"),
                    )
                })?;
                drop(f);
                fs::set_permissions(&full_path, fs::Permissions::from_mode(sanitized_mode))
                    .map_err(|e| {
                        ApiError::new(
                            ErrorCode::Internal,
                            format!("failed to chmod '{rel}': {e}"),
                        )
                    })?;
                ensure_mtime_strictly_after(&full_path, threshold)?;
                if existing_seed.is_some() {
                    stats.modified_files += 1;
                } else {
                    stats.added_files += 1;
                }
            }
            SnapshotEntryKind::RelativeSymlink { target } => {
                if let Some(s) = existing_seed {
                    if !replaced_paths.contains(*rel) {
                        if let SeedWorkspaceEntryKind::RelativeSymlink { target: ref s_target } =
                            s.kind
                        {
                            if s_target == target {
                                stats.unchanged_files += 1;
                                continue;
                            }
                        }
                    }
                }
                let _ = remove_tree_if_exists(&full_path);
                std::os::unix::fs::symlink(target, &full_path).map_err(|e| {
                    ApiError::new(
                        ErrorCode::Internal,
                        format!("failed to create symlink '{rel}': {e}"),
                    )
                })?;
                ensure_mtime_strictly_after(&full_path, threshold)?;
                if existing_seed.is_some() {
                    stats.modified_files += 1;
                } else {
                    stats.added_files += 1;
                }
            }
            SnapshotEntryKind::Directory => unreachable!(),
        }
    }

    // 4. Post-verify deletions are gone and every requested leaf exists.
    for (path, seed_entry) in &seed_map {
        if !matches!(seed_entry.kind, SeedWorkspaceEntryKind::Directory)
            && !req_leaves.contains_key(path)
            && !replaced_paths.contains(*path)
            && fs::symlink_metadata(workspace_dir.join(path)).is_ok()
        {
            return Err(ApiError::new(
                ErrorCode::Internal,
                format!("post-diff verification failed: deleted file '{path}' still exists"),
            ));
        }
    }

    Ok(stats)
}

/// Mount the clone's project overlay inside `podman unshare`, apply the exact snapshot diff,
/// and unmount cleanly via an RAII guard.
pub fn execute_overlay_staging_plan(plan_path: &Path) -> Result<WorkspaceDiffStats, String> {
    let raw = fs::read(plan_path)
        .map_err(|e| format!("failed to read staging plan '{}': {e}", plan_path.display()))?;
    let plan: OverlayStagingPlan = serde_json::from_slice(&raw)
        .map_err(|e| format!("failed to parse staging plan JSON: {e}"))?;
    let archive = fs::read(&plan.snapshot_archive_path)
        .map_err(|e| format!("failed to read snapshot archive: {e}"))?;
    let validated = validate_ustar_snapshot(
        &archive,
        Some(&plan.expected_snapshot_digest),
        &plan.snapshot_limits,
    )
    .map_err(|e| e.message)?;
    let seed_bytes = fs::read(&plan.seed_manifest_path)
        .map_err(|e| format!("failed to read seed manifest: {e}"))?;
    let seed_manifest: RustWarmSeedManifest = serde_json::from_slice(&seed_bytes)
        .map_err(|e| format!("failed to parse seed manifest: {e}"))?;
    if seed_manifest.digest() != plan.expected_manifest_digest {
        return Err("warm seed manifest changed before applying the snapshot".into());
    }

    mount_kernel_overlay(
        &plan.lower_project_dir,
        &plan.upper_project_dir,
        &plan.work_project_dir,
        &plan.merged_project_dir,
    )?;

    struct UnmountGuard(PathBuf);
    impl Drop for UnmountGuard {
        fn drop(&mut self) {
            unmount_overlay_path(&self.0);
        }
    }
    let _guard = UnmountGuard(plan.merged_project_dir.clone());

    apply_snapshot_diff_to_workspace(
        &plan.merged_project_dir,
        &seed_manifest,
        &validated,
        &archive,
    )
    .map_err(|e| e.message)
}

/// Read a file from a kernel overlayfs clone without mounting it, honoring upper whiteouts.
pub fn read_overlay_file(
    upper_dir: &Path,
    lower_dir: &Path,
    rel_path: &str,
) -> Result<Vec<u8>, io::Error> {
    let upper = upper_dir.join(rel_path);
    match fs::symlink_metadata(&upper) {
        Ok(meta) => {
            if (meta.mode() & libc::S_IFMT) == libc::S_IFCHR && meta.rdev() == 0 {
                return Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("'{rel_path}' is deleted (whiteout) in overlay upperdir"),
                ));
            }
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("'{rel_path}' in overlay upperdir is not a regular file"),
                ));
            }
            read_file_nofollow(&upper).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.message))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let lower = lower_dir.join(rel_path);
            let meta = fs::symlink_metadata(&lower)?;
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("'{rel_path}' in overlay lowerdir is not a regular file"),
                ));
            }
            read_file_nofollow(&lower).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.message))
        }
        Err(e) => Err(e),
    }
}

/// Helper to build a `RustWarmSeedReport` for a cloned environment.
pub fn cloned_warm_seed_report(
    verified: &VerifiedWarmSeed,
    mode: RustWarmSeedMode,
    diff: &WorkspaceDiffStats,
    clone_initial_allocated_bytes: u64,
) -> RustWarmSeedReport {
    RustWarmSeedReport {
        restore_us: None,
        incremental: verified.manifest.build_settings.incremental_override(),
        seed_id: verified.manifest.seed_id.clone(),
        schema_version: verified.manifest.schema_version,
        outcome: RustWarmSeedOutcome::Cloned,
        mode,
        cow_mechanism: Some(verified.cow_mechanism),
        backing_filesystem: verified.backing_filesystem.clone(),
        base_snapshot_digest: Some(verified.manifest.base_snapshot_digest.clone()),
        base_revision: verified.manifest.base_revision.clone(),
        fallback_reason: None,
        fallback_detail: None,
        unchanged_files: diff.unchanged_files,
        modified_files: diff.modified_files,
        added_files: diff.added_files,
        deleted_files: diff.deleted_files,
        seed_logical_bytes: verified.manifest.total_bytes,
        seed_allocated_bytes: verified.manifest.allocated_bytes,
        clone_initial_allocated_bytes,
        private_target_verified: true,
    }
}

/// Helper to build a `RustWarmSeedReport` for a safe fallback to a fresh empty private target.
pub fn fallback_warm_seed_report(
    seed_id: &RustWarmSeedId,
    mode: RustWarmSeedMode,
    backing_filesystem: &str,
    reason: String,
    detail: String,
) -> RustWarmSeedReport {
    RustWarmSeedReport {
        restore_us: None,
        incremental: None,
        seed_id: seed_id.clone(),
        schema_version: RUST_WARM_SEED_SCHEMA_VERSION,
        outcome: RustWarmSeedOutcome::FallbackPrivate,
        mode,
        cow_mechanism: None,
        backing_filesystem: backing_filesystem.to_string(),
        base_snapshot_digest: None,
        base_revision: None,
        fallback_reason: Some(reason),
        fallback_detail: Some(detail),
        unchanged_files: 0,
        modified_files: 0,
        added_files: 0,
        deleted_files: 0,
        seed_logical_bytes: 0,
        seed_allocated_bytes: 0,
        clone_initial_allocated_bytes: 0,
        private_target_verified: true,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::snapshot::UstarBuilder;

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn make_synthetic_seed(
        state_dir: &Path,
        project_id: &str,
        boundary: &str,
        dep_bundle_id: &RustDepBundleId,
        image_digest: &str,
        tc: &RustToolchainRecord,
        build_settings: RustWarmBuildSettings,
        trusted: bool,
        base_rev: Option<&str>,
    ) -> (RustWarmSeedManifest, PathBuf, Vec<u8>) {
        let seeds_dir = ensure_private_seeds_dir(state_dir).unwrap();
        let mut b = UstarBuilder::new();
        b.add_file("Cargo.toml", 0o644, b"[package]\nname=\"demo\"\nversion=\"0.1.0\"\n")
            .unwrap();
        b.add_file("Cargo.lock", 0o644, b"version = 4\n").unwrap();
        b.add_dir("src", 0o755).unwrap();
        b.add_file("src/main.rs", 0o644, b"fn main() { println!(\"base\"); }\n")
            .unwrap();
        b.add_file("src/extra.rs", 0o644, b"pub fn x() {}\n").unwrap();
        b.add_dir("gone_dir", 0o755).unwrap();
        b.add_file("gone_dir/item.txt", 0o644, b"old\n").unwrap();
        let archive = b.finish();
        let validated = validate_ustar_snapshot(&archive, None, &SnapshotLimits::default()).unwrap();

        let proj_id = ProjectId::parse(project_id).unwrap();
        let tb = TrustBoundaryId::parse(boundary).unwrap();
        let settings_canon = build_settings.canonicalized();
        let settings_sha = settings_canon.canonical_sha256();
        let seed_id = derive_seed_id(
            &proj_id,
            &tb,
            &validated.digest,
            dep_bundle_id,
            image_digest,
            tc,
            &settings_sha,
        );
        let seed_dir = seeds_dir.join(seed_id.as_str());
        let payload = seed_dir.join(PAYLOAD_SUBDIR);
        let proj = payload.join(PROJECT_SUBDIR);
        let data = payload.join(DATA_SUBDIR);
        let tgt = data.join(TARGET_SUBDIR);
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&tgt).unwrap();
        extract_validated_ustar_snapshot(&archive, &validated.digest, &SnapshotLimits::default(), &proj)
            .unwrap();
        fs::write(tgt.join("artifact.bin"), b"compiled").unwrap();

        let proj_audit = hash_and_audit_seed_tree(&proj, "project", true).unwrap();
        let tgt_audit = hash_and_audit_seed_tree(&tgt, "target", false).unwrap();
        let combined = combine_seed_tree_digest(&proj_audit.digest, &tgt_audit.digest);
        let max_mtime = proj_audit.max_mtime.max(tgt_audit.max_mtime);
        let alloc = measure_disk_allocation(&payload).unwrap();
        let manifest = RustWarmSeedManifest {
            forge: None,
            forge_target: None,
            schema_version: RUST_WARM_SEED_SCHEMA_VERSION,
            seed_id,
            project_id: proj_id,
            trust_boundary: tb,
            trusted_origin: trusted,
            clean_environment: true,
            build_succeeded: true,
            base_snapshot_digest: validated.digest,
            base_revision: base_rev.map(ToOwned::to_owned),
            dep_bundle_id: dep_bundle_id.clone(),
            lockfile_sha256: SnapshotDigest::from_bytes(b"version = 4\n"),
            image_ref: format!("localhost/rust@{image_digest}"),
            image_digest: image_digest.to_string(),
            toolchain: tc.clone(),
            build_settings: settings_canon,
            build_settings_sha256: settings_sha,
            max_seed_mtime_sec: max_mtime.0,
            max_seed_mtime_nsec: max_mtime.1,
            workspace_entries: proj_audit.workspace_entries,
            project_tree_sha256: proj_audit.digest,
            target_tree_sha256: tgt_audit.digest,
            tree_sha256: combined,
            total_files: proj_audit.total_files + tgt_audit.total_files,
            total_bytes: proj_audit.total_bytes + tgt_audit.total_bytes,
            allocated_bytes: alloc.allocated_bytes,
        };
        write_file_atomic(
            &seed_dir.join(SEED_MANIFEST_FILE),
            &serde_json::to_vec_pretty(&manifest).unwrap(),
            0o400,
        )
        .unwrap();
        fs::set_permissions(&data, fs::Permissions::from_mode(0o500)).unwrap();
        fs::set_permissions(&payload, fs::Permissions::from_mode(0o500)).unwrap();
        fs::set_permissions(&seed_dir, fs::Permissions::from_mode(0o500)).unwrap();
        (manifest, seed_dir, archive)
    }

    #[test]
    fn diff_applier_preserves_unchanged_mtime_bumps_edits_and_deletes_entries() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
        let dep_id = RustDepBundleId::parse("rdep_0123456789abcdef").unwrap();
        let img = format!("sha256:{}", "1".repeat(64));
        let tc = RustToolchainRecord {
            toolchain: "1.100.1-x86_64-unknown-linux-gnu".into(),
            rustc_release: "1.100.1".into(),
            rustc_commit_hash: "deadbeef".into(),
            cargo_version: "cargo 1.100.1".into(),
            target: "x86_64-unknown-linux-gnu".into(),
        };
        let (manifest, seed_dir, _) = make_synthetic_seed(
            &state,
            "demo",
            "local-trusted",
            &dep_id,
            &img,
            &tc,
            RustWarmBuildSettings::default_for_target(&tc.target),
            true,
            Some("rev1"),
        );

        let clone_dir = tmp.path().join("clone");
        fs::create_dir(&clone_dir).unwrap();
        copy_dir_preserving_mtimes(&seed_dir.join("payload/project"), &clone_dir);
        let cargo_toml_before = fs::symlink_metadata(clone_dir.join("Cargo.toml")).unwrap();

        let mut b = UstarBuilder::new();
        b.add_file("Cargo.toml", 0o644, b"[package]\nname=\"demo\"\nversion=\"0.1.0\"\n")
            .unwrap();
        b.add_file("Cargo.lock", 0o644, b"version = 4\n").unwrap();
        b.add_dir("src", 0o755).unwrap();
        b.add_file("src/main.rs", 0o644, b"fn main() { println!(\"edited\"); }\n")
            .unwrap();
        b.add_file("src/new.rs", 0o644, b"pub fn n() {}\n").unwrap();
        // `src/extra.rs` and `gone_dir/` are intentionally omitted (deleted).
        let req_archive = b.finish();
        let req_snap = validate_ustar_snapshot(&req_archive, None, &SnapshotLimits::default()).unwrap();

        let stats =
            apply_snapshot_diff_to_workspace(&clone_dir, &manifest, &req_snap, &req_archive)
                .unwrap();
        assert_eq!(stats.unchanged_files, 2); // Cargo.toml, Cargo.lock
        assert_eq!(stats.modified_files, 1); // src/main.rs
        assert_eq!(stats.added_files, 1); // src/new.rs
        assert_eq!(stats.deleted_files, 2); // src/extra.rs, gone_dir/item.txt

        let cargo_toml_after = fs::symlink_metadata(clone_dir.join("Cargo.toml")).unwrap();
        assert_eq!(cargo_toml_before.mtime(), cargo_toml_after.mtime());
        assert_eq!(cargo_toml_before.mtime_nsec(), cargo_toml_after.mtime_nsec());

        let edited_after = fs::symlink_metadata(clone_dir.join("src/main.rs")).unwrap();
        assert!(
            (edited_after.mtime(), edited_after.mtime_nsec())
                > (manifest.max_seed_mtime_sec, manifest.max_seed_mtime_nsec)
        );
        assert!(!clone_dir.join("src/extra.rs").exists());
        assert!(!clone_dir.join("gone_dir").exists());
        assert!(clone_dir.join("src/new.rs").is_file());

        remove_readonly_tree(&seed_dir).unwrap();
    }

    fn copy_dir_preserving_mtimes(src: &Path, dst: &Path) {
        for entry in fs::read_dir(src).unwrap() {
            let entry = entry.unwrap();
            let sp = entry.path();
            let dp = dst.join(entry.file_name());
            let meta = fs::symlink_metadata(&sp).unwrap();
            if meta.is_dir() {
                fs::create_dir(&dp).unwrap();
                copy_dir_preserving_mtimes(&sp, &dp);
            } else {
                fs::copy(&sp, &dp).unwrap();
                fs::set_permissions(&dp, fs::Permissions::from_mode(meta.mode() & 0o0777)).unwrap();
                let c_dp = CString::new(dp.as_os_str().as_bytes()).unwrap();
                let ts = [
                    libc::timespec {
                        tv_sec: meta.mtime() as libc::time_t,
                        tv_nsec: meta.mtime_nsec() as libc::c_long,
                    },
                    libc::timespec {
                        tv_sec: meta.mtime() as libc::time_t,
                        tv_nsec: meta.mtime_nsec() as libc::c_long,
                    },
                ];
                unsafe {
                    libc::utimensat(libc::AT_FDCWD, c_dp.as_ptr(), ts.as_ptr(), 0);
                }
            }
        }
    }

    #[test]
    fn validation_matrix_enforces_trust_policy_compatibility_corruption_and_cow() {
        let tmp = tempfile::tempdir().unwrap();
        let state = tmp.path().join("state");
        fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
        let dep_id = RustDepBundleId::parse("rdep_0123456789abcdef").unwrap();
        let img = format!("sha256:{}", "2".repeat(64));
        let tc = RustToolchainRecord {
            toolchain: "1.100.1-x86_64-unknown-linux-gnu".into(),
            rustc_release: "1.100.1".into(),
            rustc_commit_hash: "deadbeef".into(),
            cargo_version: "cargo 1.100.1".into(),
            target: "x86_64-unknown-linux-gnu".into(),
        };
        let image_tc = VerifiedImageToolchain {
            toolchain: tc.toolchain.clone(),
            rustc_release: tc.rustc_release.clone(),
            rustc_commit_hash: tc.rustc_commit_hash.clone(),
            cargo_version: tc.cargo_version.clone(),
            installed_targets: vec![tc.target.clone()],
        };
        let settings = RustWarmBuildSettings::default_for_target(&tc.target);
        let (manifest, seed_dir, archive) = make_synthetic_seed(
            &state,
            "demo",
            "local-trusted",
            &dep_id,
            &img,
            &tc,
            settings.clone(),
            true,
            Some("rev-a"),
        );
        let snap = validate_ustar_snapshot(&archive, None, &SnapshotLimits::default()).unwrap();
        let policy = RustDependencyPolicy::with_allowed_projects(
            TrustBoundaryId::parse("local-trusted").unwrap(),
            [ProjectId::parse("demo").unwrap()],
        );
        let cow_ok = CowCapabilities::select_preferred("ext4".into(), false, Some("EOPNOTSUPP".into()), true, None);
        let base_cfg = RustEnvironmentConfig {
            project_id: ProjectId::parse("demo").unwrap(),
            trust_boundary: TrustBoundaryId::parse("local-trusted").unwrap(),
            dep_bundle_id: Some(dep_id.clone()),
            toolchain: Some(tc.toolchain.clone()),
            target: Some(tc.target.clone()),
            backend: Default::default(),
            compiler_cache: RustCompilerCacheMode::Off,
            warm_seed: Some(Box::new(mitibox_protocol::RustWarmSeedConfig {
                seed_id: manifest.seed_id.clone(),
                mode: RustWarmSeedMode::FallbackToPrivate,
                expected_base_snapshot_digest: Some(manifest.base_snapshot_digest.clone()),
                expected_base_revision: Some("rev-a".into()),
                build_settings: Some(settings),
                require_cow_mechanism: None,
            })),
        };

        // Compatible!
        let ok = verify_rust_warm_seed_for_clone(
            &state, &policy, &img, &image_tc, &cow_ok, &base_cfg, &snap, &archive, "version = 4\n",
        )
        .unwrap();
        assert!(matches!(ok, WarmSeedValidationOutcome::Compatible(_)));

        // Policy denial -> hard Err!
        let mut wrong_proj = base_cfg.clone();
        wrong_proj.project_id = ProjectId::parse("other").unwrap();
        assert_eq!(
            verify_rust_warm_seed_for_clone(
                &state, &policy, &img, &image_tc, &cow_ok, &wrong_proj, &snap, &archive, "version = 4\n",
            )
            .unwrap_err()
            .details
            .get("reason")
            .map(String::as_str),
            Some("project_or_trust_boundary_denied")
        );

        // Lockfile mismatch -> Incompatible.
        match verify_rust_warm_seed_for_clone(
            &state, &policy, &img, &image_tc, &cow_ok, &base_cfg, &snap, &archive, "version = 3\n",
        )
        .unwrap()
        {
            WarmSeedValidationOutcome::Incompatible { reason, .. } => {
                assert_eq!(reason, "lockfile_mismatch");
            }
            _ => panic!("expected lockfile_mismatch"),
        }

        // Base revision mismatch -> Incompatible.
        let mut bad_base = base_cfg.clone();
        bad_base.warm_seed.as_mut().unwrap().expected_base_revision = Some("rev-b".into());
        match verify_rust_warm_seed_for_clone(
            &state, &policy, &img, &image_tc, &cow_ok, &bad_base, &snap, &archive, "version = 4\n",
        )
        .unwrap()
        {
            WarmSeedValidationOutcome::Incompatible { reason, .. } => {
                assert_eq!(reason, "base_mismatch");
            }
            _ => panic!("expected base_mismatch"),
        }

        // Build settings mismatch -> Incompatible.
        let mut bad_bs = base_cfg.clone();
        bad_bs
            .warm_seed
            .as_mut()
            .unwrap()
            .build_settings
            .as_mut()
            .unwrap()
            .rustflags = Some("-C opt-level=2".into());
        match verify_rust_warm_seed_for_clone(
            &state, &policy, &img, &image_tc, &cow_ok, &bad_bs, &snap, &archive, "version = 4\n",
        )
        .unwrap()
        {
            WarmSeedValidationOutcome::Incompatible { reason, detail } => {
                assert_eq!(reason, "build_settings_mismatch");
                assert!(detail.contains("rustflags"));
            }
            _ => panic!("expected build_settings_mismatch"),
        }

        // Unsupported reflink on ext4 -> Incompatible.
        let mut need_reflink = base_cfg.clone();
        need_reflink.warm_seed.as_mut().unwrap().require_cow_mechanism =
            Some(CowMechanism::Reflink);
        match verify_rust_warm_seed_for_clone(
            &state, &policy, &img, &image_tc, &cow_ok, &need_reflink, &snap, &archive, "version = 4\n",
        )
        .unwrap()
        {
            WarmSeedValidationOutcome::Incompatible { reason, detail } => {
                assert_eq!(reason, "cow_storage_unsupported");
                assert!(detail.contains("ext4"));
            }
            _ => panic!("expected cow_storage_unsupported"),
        }

        // Corrupt target file -> hard Err!
        let tgt_file = seed_dir.join("payload/data/cargo-target/artifact.bin");
        fs::set_permissions(seed_dir.join("payload/data"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(seed_dir.join("payload"), fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&seed_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(&tgt_file, b"TAMPERED").unwrap();
        fs::set_permissions(seed_dir.join("payload/data"), fs::Permissions::from_mode(0o500)).unwrap();
        fs::set_permissions(seed_dir.join("payload"), fs::Permissions::from_mode(0o500)).unwrap();
        fs::set_permissions(&seed_dir, fs::Permissions::from_mode(0o500)).unwrap();

        assert_eq!(
            verify_rust_warm_seed_for_clone(
                &state, &policy, &img, &image_tc, &cow_ok, &base_cfg, &snap, &archive, "version = 4\n",
            )
            .unwrap_err()
            .details
            .get("reason")
            .map(String::as_str),
            Some("corrupt_warm_seed")
        );

        remove_readonly_tree(&seed_dir).unwrap();
    }
}
