//! Unified cache storage governance, bounded global and per-project budgets, crash-safe
//! reservations, kernel-backed active leases, safe eviction, corruption/incomplete-write handling,
//! and restart reconciliation across all three Rust stores:
//!
//! 1. **Dependencies** (`<state_dir>/rust-deps/bundles/<rdep_...>`)
//! 2. **CompilerCache** (`<state_dir>/rust-cache/namespaces/<ns_id>`)
//! 3. **WarmSeeds** (`<state_dir>/rust-warm-seeds/seeds/<rseed_...>`)
//!
//! ## Safety & Isolation Invariants
//! - Private source directories, `<state_dir>/envs/`, `<state_dir>/snapshots/`, and
//!   `<state_dir>/daemon/` are structurally outside all three cache store roots and are NEVER
//!   modified or deleted by cache eviction or cleanup.
//! - Planted symlinks inside cache stores are detected via `symlink_metadata` / `O_NOFOLLOW`,
//!   marked `Corrupt`, and unlinked without ever traversing their target.
//! - Active readers, writers, clones, running environments, and prebuilt-output workflows hold
//!   kernel `flock(LOCK_SH)` leases under `<state_dir>/rust-cache-meta/leases/`. Eviction tests
//!   `flock(LOCK_EX | LOCK_NB)` and refuses to remove any locked entry. If a holder crashes
//!   (`SIGKILL`), the kernel releases its `flock` immediately so restart reconciliation and future
//!   cleanup can reclaim abandoned resources.
//! - Retained environments (including stopped environments that still depend on a dependency bundle
//!   or `KernelOverlay` warm seed lowerdir for `env resume`) durably pin their referenced entries
//!   until `DeleteEnvironment` removes the environment.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use mitibox_protocol::{
    ApiError, EnvironmentId, EnvironmentProfile, EnvironmentState, ErrorCode, ProjectId,
    RustCacheBudgetConfig, RustCacheCleanupMode, RustCacheCleanupRequest, RustCacheCleanupResponse,
    RustCacheEntryHealth, RustCacheEntrySummary, RustCacheProjectUsage, RustCacheReclaimedEntry,
    RustCacheReservationSummary, RustCacheReuseSummary, RustCacheSkippedEntry,
    RustCacheStatusReport, RustCacheStatusRequest, RustCacheStoreKind, RustCacheStoreStatus,
    RustWarmSeedOutcome, TrustBoundaryId,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::cow::probe_filesystem_type;
use crate::rust_cache::{inspect_signed_action_bytes, inspect_signed_manifest_bytes};
use crate::rust_cache_wire::{is_lower_hex_64, RUST_CACHE_SCHEMA_VERSION};
use crate::rust_deps::{
    current_euid, remove_readonly_tree, verify_dep_bundle_payload_integrity, write_file_atomic,
    RustDepBundleManifest, RUST_DEP_BUNDLE_SCHEMA_VERSION,
};
use crate::rust_warm_seed::{
    verify_warm_seed_payload_integrity, RustWarmSeedManifest, RUST_WARM_SEED_SCHEMA_VERSION,
};

pub const RUST_CACHE_GOVERNANCE_SCHEMA_VERSION: u32 = 1;

/// Safe JSON budget for cache status and cleanup control responses so they always fit inside
/// `mitibox_protocol::MAX_FRAME_PAYLOAD_BYTES` (256 KiB) with comfortable envelope headroom.
const MAX_CACHE_RESPONSE_WIRE_BYTES: usize = 200 * 1024;

const DEPS_BUNDLES_COMPONENTS: &[&str] = &["rust-deps", "bundles"];
const COMPILER_NAMESPACES_COMPONENTS: &[&str] = &["rust-cache", "namespaces"];
const WARM_SEEDS_COMPONENTS: &[&str] = &["rust-warm-seeds", "seeds"];

/// Unpublished seed entries are not manifests, even after an interrupted build.
pub(crate) fn is_incomplete_seed(name: &str) -> bool {
    [".staging-", ".stage-", ".build-", ".tmp-", ".evicting-"]
        .iter()
        .any(|prefix| name.starts_with(prefix))
}

const META_SUBDIR: &str = "rust-cache-meta";
const LEASES_SUBDIR: &str = "leases";
const RESERVATIONS_SUBDIR: &str = "reservations";
const LRU_SUBDIR: &str = "lru";
const GOVERNANCE_LOCK_FILE: &str = "governance.lock";
const VERSIONS_FILE: &str = "store-versions.json";
const BUDGETS_FILE: &str = "budgets.json";
const TELEMETRY_FILE: &str = "telemetry.json";

const COMPILER_CACHE_ROOT_REL: &str = "rust-cache";

static UNIQUE_SEQ: AtomicU64 = AtomicU64::new(1);

fn next_unique_token() -> String {
    let seq = UNIQUE_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    format!("{}-{seq}-{nanos}", std::process::id())
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn read_proc_starttime(pid: u32) -> Option<u64> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = raw.rfind(')')?;
    let after = raw.get(rparen + 2..)?;
    let fields: Vec<&str> = after.split_whitespace().collect();
    // Field 22 in /proc/<pid>/stat is starttime; after comm + state, index 19.
    fields.get(19)?.parse::<u64>().ok()
}

/// Classification of an active lease holder protecting a cache entry from eviction.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaseHolderKind {
    ActiveReader,
    ActiveWriter,
    ActiveClone,
    PrebuiltOutput,
    RunningEnvironment,
    RetainedEnvironment,
    UncertainEnvironment,
}

impl LeaseHolderKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ActiveReader => "active_reader",
            Self::ActiveWriter => "active_writer",
            Self::ActiveClone => "active_clone",
            Self::PrebuiltOutput => "prebuilt_output",
            Self::RunningEnvironment => "running_environment",
            Self::RetainedEnvironment => "retained_environment",
            Self::UncertainEnvironment => "uncertain_environment",
        }
    }
}

/// Durable or live environment pin passed from `LifecycleManager` into cache governance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvironmentCachePin {
    pub env_id: EnvironmentId,
    pub state_label: String,
    /// True for Starting, Running, Stopping, Creating, or Uncertain environments.
    pub is_active: bool,
    pub project_id: Option<ProjectId>,
    pub trust_boundary: Option<TrustBoundaryId>,
    pub toolchain: Option<String>,
    pub dep_bundle_id: Option<String>,
    pub warm_seed_id: Option<String>,
    pub compiler_cache_enabled: bool,
    pub compiler_cache_namespace_id: Option<String>,
}

/// Common per-store version record persisted in `<state_dir>/rust-cache-meta/store-versions.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoreVersionsRecord {
    pub governance_schema_version: u32,
    pub dependencies: u32,
    pub compiler_cache: u32,
    pub warm_seeds: u32,
}

impl Default for StoreVersionsRecord {
    fn default() -> Self {
        Self {
            governance_schema_version: RUST_CACHE_GOVERNANCE_SCHEMA_VERSION,
            dependencies: RUST_DEP_BUNDLE_SCHEMA_VERSION,
            compiler_cache: RUST_CACHE_SCHEMA_VERSION,
            warm_seeds: RUST_WARM_SEED_SCHEMA_VERSION,
        }
    }
}

/// Durable telemetry counters for budget refusals, bypasses, and fallback reasons.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheGovernanceTelemetry {
    pub budget_refusals: u64,
    pub budget_bypasses: u64,
    #[serde(default)]
    pub fallback_reasons: BTreeMap<String, u32>,
}

/// Summary returned by startup crash reconciliation of the three Rust cache stores.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CacheReconciliationReport {
    pub cleaned_incomplete_writes: u32,
    pub cleaned_stale_reservations: u32,
    pub cleaned_stale_lease_meta: u32,
    pub cleaned_orphan_blobs: u32,
    pub corrupt_entries: u32,
    pub version_mismatch_entries: u32,
    pub warnings: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LeaseMetaRecord {
    lease_id: String,
    store: RustCacheStoreKind,
    entry_id: String,
    holder_kind: LeaseHolderKind,
    owner_tag: String,
    pid: u32,
    proc_starttime: Option<u64>,
    created_at_unix_secs: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ReservationRecord {
    reservation_id: String,
    store: RustCacheStoreKind,
    project_id: Option<ProjectId>,
    reserved_bytes: u64,
    holder_kind: String,
    pid: u32,
    created_at_unix_secs: u64,
}

/// Kernel-backed shared lease (`flock(LOCK_SH)`) protecting an active cache entry from eviction.
///
/// While this guard is held, any eviction or cleanup attempt across threads or processes will see
/// `EWOULDBLOCK` on `flock(LOCK_EX | LOCK_NB)` and skip the entry safely. For compiler cache
/// action-level leases (`<ns_id>:<action_key>`), this guard ALSO holds `flock(LOCK_SH)` on the
/// parent namespace's `.actions.lock` so whole-namespace eviction can never delete the namespace
/// while an action lease is active. If the owning process crashes (`SIGKILL`), the OS kernel
/// immediately releases all locks.
#[derive(Debug)]
pub struct CacheLeaseGuard {
    _ns_actions_lock_file: Option<File>,
    _entry_lock_file: File,
    meta_file: Option<File>,
    meta_path: PathBuf,
}

impl Drop for CacheLeaseGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.meta_path);
        drop(self.meta_file.take());
    }
}

/// Exclusive non-blocking eviction lock(s) proving zero live readers/writers/action-pin holders
/// exist before deleting an entry or namespace.
#[derive(Debug, Default)]
struct EvictionLockGuard {
    _primary: Option<File>,
    _secondary: Option<File>,
}

/// Crash-safe budget reservation (`flock(LOCK_EX)`) preventing concurrent writers from
/// overcommitting global, per-store, or per-project cache budgets.
#[derive(Debug)]
pub struct BudgetReservationGuard {
    reservation_id: String,
    reserved_bytes: u64,
    res_file: Option<File>,
    res_path: PathBuf,
    committed: bool,
}

impl BudgetReservationGuard {
    pub fn reservation_id(&self) -> &str {
        &self.reservation_id
    }

    pub fn reserved_bytes(&self) -> u64 {
        self.reserved_bytes
    }

    /// Release the reservation after the entry has been atomically committed on disk.
    pub fn commit(mut self) {
        self.committed = true;
        let _ = fs::remove_file(&self.res_path);
        drop(self.res_file.take());
    }
}

impl Drop for BudgetReservationGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.res_path);
        drop(self.res_file.take());
    }
}

/// Common trust rule summary for each of the three Rust stores.
pub fn store_trust_rule(store: RustCacheStoreKind) -> &'static str {
    match store {
        RustCacheStoreKind::Dependencies => {
            "host-trusted preparation only (0500/0400 immutable vendored sources); mounted ro=true inside guests; verified by project_id, trust_boundary, image_digest, toolchain, Cargo.lock, and tree_sha256"
        }
        RustCacheStoreKind::CompilerCache => {
            "host-trusted producer writes only (MediatorRole::TrustedProducer); guests receive Consumer-only ro=true socket dir; every manifest and action authenticated by host-only 0400 HMAC-SHA256 key and artifact SHA-256"
        }
        RustCacheStoreKind::WarmSeeds => {
            "host-trusted clean build publication only (trusted_origin && clean_environment && build_succeeded); verify tree_sha256 before private Cargo CoW clone or Forge unit copy; never share writable hard links"
        }
    }
}

/// A Forge unit copy needs no lowerdir after restore. Forge target clones, like
/// Cargo clones, must retain the seed while stopped as well as while running.
pub fn retained_seed_pin(
    config: Option<&mitibox_protocol::RustEnvironmentConfig>,
    status: Option<&mitibox_protocol::RustEnvironmentStatus>,
    active: bool,
) -> Option<String> {
    if config.is_some_and(|c| c.backend == mitibox_protocol::RustBuildBackend::Forge)
        && (status.is_some() || !active)
        && status.and_then(|s| s.warm_seed.as_ref()).and_then(|ws| ws.cow_mechanism).is_none()
    {
        return None;
    }
    status.and_then(|s| s.warm_seed.as_ref())
        .filter(|ws| ws.outcome == RustWarmSeedOutcome::Cloned)
        .map(|ws| ws.seed_id.to_string())
        .or_else(|| {
            config.filter(|_| active || status.is_none())
                .and_then(|c| c.warm_seed.as_ref())
                .map(|ws| ws.seed_id.to_string())
        })
}

/// Common invalidation rules enforced for each of the three Rust stores.
pub fn store_invalidation_rules(store: RustCacheStoreKind) -> Vec<String> {
    match store {
        RustCacheStoreKind::Dependencies => vec![
            "schema_version mismatch against expected store version".to_string(),
            "project_id or trust_boundary policy mismatch".to_string(),
            "image_digest, toolchain, rustc_commit_hash, cargo_version, or target change".to_string(),
            "Cargo.lock SHA-256 change".to_string(),
            "missing/corrupt manifest, writable mode, unexpected symlink/hardlink, or tree_sha256 mismatch".to_string(),
        ],
        RustCacheStoreKind::CompilerCache => vec![
            "schema_version mismatch against expected store version".to_string(),
            "namespace mismatch (trust_boundary, project_id, image_digest, toolchain)".to_string(),
            "compiler/flag/source/dep-info/env-dep/native-input primary_key or action_key change".to_string(),
            "invalid HMAC-SHA256 tag, corrupt JSON, missing/corrupt artifact blob, or unsafe artifact filename".to_string(),
        ],
        RustCacheStoreKind::WarmSeeds => vec![
            "schema_version mismatch against expected store version".to_string(),
            "project_id, trust_boundary, or untrusted_origin/clean_environment/build_succeeded failure".to_string(),
            "base snapshot digest/revision, dep_bundle_id, Cargo.lock, image/toolchain, or build_settings mismatch".to_string(),
            "workspace dropped Cargo.toml or modified .cargo/config* or rust-toolchain*".to_string(),
            "Forge binary, plugin or Cargo manifest change for Forge unit seeds".to_string(),
            "tampered payload, writable outer dir, forbidden secret/special file, or tree_sha256 mismatch".to_string(),
        ],
    }
}

/// Concise explanation of how shared blocks are charged on the backing filesystem without
/// double-counting or hiding storage pressure.
pub fn shared_block_accounting_summary(fs_type: &str) -> String {
    let mut summary = match fs_type {
        "ext4" => {
            "ext4 (overlayfs userxattr): logical bytes sum unique regular-file st_size; allocated bytes sum unique regular-file st_blocks*512 deduplicated by (st_dev, st_ino). Compiler cache content-addressed blobs are scanned once per namespace (never multiplied per action) including orphan blobs. Warm seed lowerdir blocks are charged once to the warm_seeds cache budget; clone copy-up deltas and whiteouts are charged separately to each environment's writable_disk_mib via overlay-aware mitibox-quotafs."
                .to_string()
        }
        "btrfs" | "xfs" | "bcachefs" => format!(
            "{fs_type} (FICLONE reflink capable): logical bytes sum unique regular-file st_size; allocated bytes sum st_blocks*512 deduplicated by (st_dev, st_ino). Warm seed extents are charged once to warm_seeds while reflink clones hold private inodes sharing underlying extents until copy-on-write mutation; deleting a seed while a reflink clone exists does not release shared extents on disk until all clones release them, so clones pin their seed until environment deletion. Compiler cache blobs are scanned once per namespace including orphan blobs."
        ),
        other => format!(
            "{other}: logical bytes sum unique regular-file st_size; allocated bytes sum unique regular-file st_blocks*512 deduplicated by (st_dev, st_ino). Compiler cache blobs are counted once per namespace including orphan blobs; warm seeds and dependency bundles are charged to their respective cache budgets while private environment writes are charged to writable_disk_mib."
        ),
    };
    summary.push_str(" Forge unit seeds count once under warm_seeds. Each full private copy counts against writable_disk_mib.");
    summary
}

fn store_slug(store: RustCacheStoreKind) -> &'static str {
    match store {
        RustCacheStoreKind::Dependencies => "deps",
        RustCacheStoreKind::CompilerCache => "ccache",
        RustCacheStoreKind::WarmSeeds => "wseed",
    }
}

fn lease_key_filename(store: RustCacheStoreKind, entry_id: &str) -> String {
    // Hash entry_id if it contains non-alphanumeric chars like ':' (e.g., ns:action) or is long,
    // while keeping standard IDs readable and strictly single-component.
    let safe_simple = !entry_id.is_empty()
        && entry_id.len() <= 80
        && entry_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    if safe_simple {
        format!("{}-{entry_id}", store_slug(store))
    } else {
        let h = hex::encode(Sha256::digest(entry_id.as_bytes()));
        format!("{}-h{}", store_slug(store), &h[..32])
    }
}

fn ensure_private_dir(path: &Path) -> Result<(), ApiError> {
    if !path.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(|e| {
                ApiError::new(
                    ErrorCode::RuntimeUnavailable,
                    format!("failed to create private cache directory: {e}"),
                )
            })?;
    }
    let meta = fs::symlink_metadata(path).map_err(|e| {
        ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!("failed to inspect private cache directory: {e}"),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "cache governance directory path must be a real directory, not a symlink",
        ));
    }
    if meta.uid() != current_euid() {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "cache governance directory owner UID mismatch",
        ));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!(
                "cache governance directory has insecure mode 0o{mode:04o} (must be 0700)"
            ),
        ));
    }
    Ok(())
}

fn read_regular_nofollow_small(path: &Path, max_bytes: usize) -> Option<Vec<u8>> {
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .ok()?;
    let meta = f.metadata().ok()?;
    if !meta.is_file() || meta.uid() != current_euid() || meta.len() as usize > max_bytes {
        return None;
    }
    let mut buf = Vec::with_capacity(meta.len() as usize);
    f.read_to_end(&mut buf).ok()?;
    Some(buf)
}

/// Stream-verify a regular non-symlink file's size and SHA-256 without imposing an artificial
/// small-buffer limit (supports large compiler artifacts up to the wire protocol limit).
fn verify_regular_nofollow_sha256(path: &Path, expected_size: u64, expected_sha256: &str) -> bool {
    let Ok(mut f) = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
    else {
        return false;
    };
    let Ok(meta) = f.metadata() else {
        return false;
    };
    if !meta.is_file() || meta.uid() != current_euid() || meta.len() != expected_size {
        return false;
    }
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    let mut total = 0u64;
    loop {
        match f.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                total = total.saturating_add(n as u64);
                if total > expected_size {
                    return false;
                }
                hasher.update(&buf[..n]);
            }
            Err(_) => return false,
        }
    }
    if total != expected_size {
        return false;
    }
    hex::encode(hasher.finalize()) == expected_sha256
}

fn is_safe_single_component(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.contains('\0')
}

/// Walk `rel_components` starting from `base`, checking EVERY directory component via
/// `symlink_metadata` so no symlink or foreign-owned directory is ever traversed.
///
/// Returns `Ok(None)` when a component does not exist, `Ok(Some(path))` when every component is a
/// verified non-symlink directory owned by `current_euid()`, or `Err(reason)` if a symlink,
/// non-directory, or foreign-owned directory is encountered.
fn verify_non_symlink_owned_dir(base: &Path, rel_components: &[&str]) -> Result<Option<PathBuf>, String> {
    let base_meta = match fs::symlink_metadata(base) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("failed to stat base dir: {e}")),
    };
    if base_meta.file_type().is_symlink() || !base_meta.is_dir() {
        return Err("base path is a symlink or non-directory".to_string());
    }
    if base_meta.uid() != current_euid() {
        return Err("base path owner UID mismatch".to_string());
    }
    let mut cur = base.to_path_buf();
    for &comp in rel_components {
        if !is_safe_single_component(comp) {
            return Err(format!("unsafe path component '{comp}'"));
        }
        cur = cur.join(comp);
        let meta = match fs::symlink_metadata(&cur) {
            Ok(m) => m,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(format!("failed to stat directory component '{comp}': {e}")),
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(format!("directory component '{comp}' is a symlink or non-directory"));
        }
        if meta.uid() != current_euid() {
            return Err(format!("directory component '{comp}' owner UID mismatch"));
        }
    }
    Ok(Some(cur))
}

fn store_root_components(store: RustCacheStoreKind) -> &'static [&'static str] {
    match store {
        RustCacheStoreKind::Dependencies => DEPS_BUNDLES_COMPONENTS,
        RustCacheStoreKind::CompilerCache => COMPILER_NAMESPACES_COMPONENTS,
        RustCacheStoreKind::WarmSeeds => WARM_SEEDS_COMPONENTS,
    }
}

/// Acquire an inode-verified shared `flock(LOCK_SH)` on `lock_path`.
///
/// Re-checks `(st_dev, st_ino)` against `symlink_metadata(lock_path)` after acquiring the lock so
/// concurrent GC unlinking an unlocked lock file can never split a live lock across two inodes.
fn acquire_inode_verified_flock_sh(lock_path: &Path) -> Result<File, ApiError> {
    for _ in 0..32 {
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(lock_path)
            .map_err(|e| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to open cache lease lock: {e}"),
                )
            })?;
        flock_blocking(&file, false).map_err(|e| {
            ApiError::new(
                ErrorCode::Internal,
                format!("failed to acquire shared cache lease: {e}"),
            )
        })?;
        if let (Ok(fd_meta), Ok(path_meta)) = (file.metadata(), fs::symlink_metadata(lock_path)) {
            if !path_meta.file_type().is_symlink()
                && fd_meta.dev() == path_meta.dev()
                && fd_meta.ino() == path_meta.ino()
            {
                return Ok(file);
            }
        }
        // Lock file was unlinked by GC while we waited; retry on the live path.
    }
    Err(ApiError::new(
        ErrorCode::Internal,
        "failed to acquire stable inode-verified shared cache lease after retries",
    ))
}

/// Acquire an inode-verified non-blocking exclusive `flock(LOCK_EX | LOCK_NB)` on `lock_path`.
///
/// When `dry_run` is true, NEVER creates a new lock file on disk; a missing lock file immediately
/// proves zero live holders.
fn try_acquire_inode_verified_flock_ex(
    lock_path: &Path,
    dry_run: bool,
) -> Result<Option<File>, ApiError> {
    if dry_run {
        let f = match OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(lock_path)
        {
            Ok(f) => f,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(None),
            Err(e) => {
                return Err(ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to open entry eviction lock: {e}"),
                ));
            }
        };
        return match try_flock_nonblocking(&f, true) {
            Ok(true) => Ok(Some(f)),
            Ok(false) => Err(ApiError::new(ErrorCode::Conflict, "entry_locked")),
            Err(e) => Err(ApiError::new(
                ErrorCode::Internal,
                format!("failed to test entry eviction lock: {e}"),
            )),
        };
    }

    for _ in 0..32 {
        let f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(lock_path)
            .map_err(|e| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to open entry eviction lock: {e}"),
                )
            })?;
        match try_flock_nonblocking(&f, true) {
            Ok(true) => {
                if let (Ok(fd_meta), Ok(path_meta)) =
                    (f.metadata(), fs::symlink_metadata(lock_path))
                {
                    if !path_meta.file_type().is_symlink()
                        && fd_meta.dev() == path_meta.dev()
                        && fd_meta.ino() == path_meta.ino()
                    {
                        return Ok(Some(f));
                    }
                }
                continue;
            }
            Ok(false) => return Err(ApiError::new(ErrorCode::Conflict, "entry_locked")),
            Err(e) => {
                return Err(ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to test entry eviction lock: {e}"),
                ));
            }
        }
    }
    Err(ApiError::new(ErrorCode::Conflict, "entry_locked"))
}

fn try_flock_nonblocking(file: &File, exclusive: bool) -> io::Result<bool> {
    let op = if exclusive {
        libc::LOCK_EX | libc::LOCK_NB
    } else {
        libc::LOCK_SH | libc::LOCK_NB
    };
    // SAFETY: valid open file descriptor.
    let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
    if rc == 0 {
        Ok(true)
    } else {
        let err = io::Error::last_os_error();
        if err.kind() == ErrorKind::WouldBlock {
            Ok(false)
        } else {
            Err(err)
        }
    }
}

fn flock_blocking(file: &File, exclusive: bool) -> io::Result<()> {
    let op = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    // SAFETY: valid open file descriptor.
    let rc = unsafe { libc::flock(file.as_raw_fd(), op) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn measure_tree_dedup(
    path: &Path,
    seen_inodes: &mut BTreeSet<(u64, u64)>,
) -> (u64, u64, u64) {
    let mut logical = 0u64;
    let mut allocated = 0u64;
    let mut max_mtime = 0u64;
    measure_tree_recursive(path, seen_inodes, &mut logical, &mut allocated, &mut max_mtime);
    (logical, allocated, max_mtime)
}

fn measure_tree_recursive(
    path: &Path,
    seen_inodes: &mut BTreeSet<(u64, u64)>,
    logical: &mut u64,
    allocated: &mut u64,
    max_mtime: &mut u64,
) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    let mt = meta.mtime().max(0) as u64;
    if mt > *max_mtime {
        *max_mtime = mt;
    }
    let ft = meta.file_type();
    if ft.is_symlink() {
        return;
    }
    if ft.is_file() {
        if seen_inodes.insert((meta.dev(), meta.ino())) {
            *logical = logical.saturating_add(meta.len());
            *allocated = allocated.saturating_add(meta.blocks().saturating_mul(512));
        }
        return;
    }
    if ft.is_dir() {
        let Ok(rd) = fs::read_dir(path) else {
            return;
        };
        for ent in rd.flatten() {
            measure_tree_recursive(&ent.path(), seen_inodes, logical, allocated, max_mtime);
        }
    }
}

/// Safely remove one direct child inside a verified store root under `state_dir`.
///
/// Security invariants:
/// - Verifies EVERY directory component from `state_dir` down to the store root without following
///   symlinks and checks owner UID.
/// - Rejects path traversal or multi-component names.
/// - Never follows symlinks and never chmods non-directory children.
/// - For real directories, atomically renames to `.evicting-...` inside the verified store root
///   before removing recursively so crashes leave clean reclaimable tombstones.
fn safe_remove_store_child(
    state_dir: &Path,
    store_rel_components: &[&str],
    child_name: &str,
) -> Result<(), ApiError> {
    if !is_safe_single_component(child_name) {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            format!("refusing unsafe cache child name '{child_name}'"),
        ));
    }
    let parent_store_dir = match verify_non_symlink_owned_dir(state_dir, store_rel_components) {
        Ok(Some(p)) => p,
        Ok(None) => return Ok(()),
        Err(reason) => {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("refusing cache deletion inside unverified store root: {reason}"),
            ));
        }
    };
    let target = parent_store_dir.join(child_name);
    if target.parent() != Some(parent_store_dir.as_path()) {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "refusing cache deletion outside expected store root",
        ));
    }
    let meta = match fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(ApiError::new(
                ErrorCode::Internal,
                format!("failed to stat cache entry before removal: {e}"),
            ));
        }
    };
    if meta.file_type().is_symlink() || meta.is_file() {
        if !meta.file_type().is_symlink() && meta.uid() != current_euid() {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "refusing to remove cache file not owned by current user",
            ));
        }
        fs::remove_file(&target).map_err(|e| {
            ApiError::new(
                ErrorCode::Internal,
                format!("failed to remove cache file/symlink: {e}"),
            )
        })?;
        return Ok(());
    }
    if meta.is_dir() {
        if meta.uid() != current_euid() {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "refusing to remove cache directory not owned by current user",
            ));
        }
        // Make outer verified directory writable before rename if read-only (0500).
        let _ = fs::set_permissions(&target, fs::Permissions::from_mode(0o700));
        let evicting_name = format!(".evicting-{}", next_unique_token());
        let evicting_path = parent_store_dir.join(evicting_name);
        let remove_path = match fs::rename(&target, &evicting_path) {
            Ok(()) => evicting_path,
            Err(_) => target,
        };
        remove_readonly_tree(&remove_path).map_err(|e| {
            ApiError::new(
                ErrorCode::Internal,
                format!("failed to remove evicted cache directory: {e}"),
            )
        })?;
        return Ok(());
    }
    // Special file: unlink without following.
    fs::remove_file(&target).map_err(|e| {
        ApiError::new(
            ErrorCode::Internal,
            format!("failed to unlink unexpected cache entry: {e}"),
        )
    })
}

/// Safely remove one regular file or symlink inside a verified chain of non-symlink directories
/// starting at `state_dir`. Returns `Ok(true)` if removed, `Ok(false)` if already absent.
fn safe_remove_verified_file(
    state_dir: &Path,
    dir_rel_components: &[&str],
    filename: &str,
) -> Result<bool, ApiError> {
    if !is_safe_single_component(filename) {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            format!("refusing unsafe cache filename '{filename}'"),
        ));
    }
    let dir = match verify_non_symlink_owned_dir(state_dir, dir_rel_components) {
        Ok(Some(d)) => d,
        Ok(None) => return Ok(false),
        Err(reason) => {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("refusing file removal inside unverified cache directory: {reason}"),
            ));
        }
    };
    let target = dir.join(filename);
    if target.parent() != Some(dir.as_path()) {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "refusing cache file deletion outside verified parent directory",
        ));
    }
    let meta = match fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(false),
        Err(e) => {
            return Err(ApiError::new(
                ErrorCode::Internal,
                format!("failed to stat cache file before removal: {e}"),
            ));
        }
    };
    if meta.is_dir() && !meta.file_type().is_symlink() {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "refusing to unlink directory via file removal helper",
        ));
    }
    if !meta.file_type().is_symlink() && meta.uid() != current_euid() {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "refusing to remove cache file not owned by current user",
        ));
    }
    fs::remove_file(&target).map_err(|e| {
        ApiError::new(
            ErrorCode::Internal,
            format!("failed to remove verified cache file: {e}"),
        )
    })?;
    Ok(true)
}

#[derive(Debug, Clone)]
struct CompilerBadFile {
    subdir: &'static str,
    filename: String,
    path: PathBuf,
    health: RustCacheEntryHealth,
}

#[derive(Debug, Clone)]
struct ScannedEntry {
    store: RustCacheStoreKind,
    entry_id: String,
    dir_name: String,
    project_id: Option<ProjectId>,
    trust_boundary: Option<TrustBoundaryId>,
    toolchain: Option<String>,
    schema_version: Option<u32>,
    health: RustCacheEntryHealth,
    health_detail: Option<String>,
    logical_bytes: u64,
    allocated_bytes: u64,
    last_used_unix_secs: u64,
    pinned: bool,
    ns_level_pinned: bool,
    pin_reasons: Vec<String>,
    is_incomplete_artifact: bool,
    valid_action_count: u32,
    live_action_keys: Vec<String>,
    orphan_blobs: Vec<(String, PathBuf)>,
    bad_compiler_files: Vec<CompilerBadFile>,
}

/// Unified storage governance manager across the dependency, compiler-cache, and warm-seed stores.
#[derive(Debug)]
pub struct RustCacheStoreManager {
    state_dir: PathBuf,
    meta_dir: PathBuf,
    leases_dir: PathBuf,
    reservations_dir: PathBuf,
    lru_dir: PathBuf,
    budgets: Mutex<RustCacheBudgetConfig>,
    follow_persisted_budgets: bool,
    expected_versions: StoreVersionsRecord,
}

fn load_persisted_budgets_strict(meta_dir: &Path) -> Result<RustCacheBudgetConfig, ApiError> {
    let budgets_path = meta_dir.join(BUDGETS_FILE);
    let meta = match fs::symlink_metadata(&budgets_path) {
        Ok(m) => m,
        Err(e) if e.kind() == ErrorKind::NotFound => return Ok(RustCacheBudgetConfig::default()),
        Err(e) => {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!(
                    "failed to stat persisted Rust cache budget policy; refusing to fall back to defaults: {e}"
                ),
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "persisted Rust cache budget policy is a symlink or non-regular file; refusing to fall back to defaults",
        ));
    }
    if meta.uid() != current_euid() {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "persisted Rust cache budget policy owner UID mismatch; refusing to fall back to defaults",
        ));
    }
    let bytes = read_regular_nofollow_small(&budgets_path, 256 * 1024).ok_or_else(|| {
        ApiError::new(
            ErrorCode::Conflict,
            "persisted Rust cache budget policy is unreadable; refusing to fall back to defaults",
        )
    })?;
    serde_json::from_slice::<RustCacheBudgetConfig>(&bytes).map_err(|e| {
        ApiError::new(
            ErrorCode::Conflict,
            format!(
                "persisted Rust cache budget policy is malformed; refusing to fall back to defaults: {e}"
            ),
        )
    })
}

impl RustCacheStoreManager {
    /// Open governance metadata under `<state_dir>/rust-cache-meta/` with explicit budgets.
    pub fn open(state_dir: &Path, budgets: RustCacheBudgetConfig) -> Result<Self, ApiError> {
        Self::open_with_versions(state_dir, budgets, StoreVersionsRecord::default())
    }

    /// Open governance metadata loading `<state_dir>/rust-cache-meta/budgets.json` if present.
    ///
    /// Fails closed if `budgets.json` exists but is unreadable, symlinked, foreign-owned, or
    /// malformed — never silently lifting configured limits or re-enabling disabled stores.
    pub fn open_with_persisted_budgets(state_dir: &Path) -> Result<Self, ApiError> {
        ensure_private_dir(state_dir)?;
        let meta_dir = state_dir.join(META_SUBDIR);
        if meta_dir.exists() {
            ensure_private_dir(&meta_dir)?;
        }
        let persisted = load_persisted_budgets_strict(&meta_dir)?;
        let mut mgr = Self::open(state_dir, persisted)?;
        mgr.follow_persisted_budgets = true;
        Ok(mgr)
    }

    /// Open governance metadata with explicit expected store versions (supports version-change
    /// testing and upgrades).
    pub fn open_with_versions(
        state_dir: &Path,
        budgets: RustCacheBudgetConfig,
        expected_versions: StoreVersionsRecord,
    ) -> Result<Self, ApiError> {
        ensure_private_dir(state_dir)?;
        let meta_dir = state_dir.join(META_SUBDIR);
        let leases_dir = meta_dir.join(LEASES_SUBDIR);
        let reservations_dir = meta_dir.join(RESERVATIONS_SUBDIR);
        let lru_dir = meta_dir.join(LRU_SUBDIR);
        for d in [&meta_dir, &leases_dir, &reservations_dir, &lru_dir] {
            ensure_private_dir(d)?;
        }

        let mgr = Self {
            state_dir: state_dir.to_path_buf(),
            meta_dir,
            leases_dir,
            reservations_dir,
            lru_dir,
            budgets: Mutex::new(budgets),
            follow_persisted_budgets: false,
            expected_versions,
        };
        let _ = mgr.write_versions_file();
        Ok(mgr)
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn budgets(&self) -> RustCacheBudgetConfig {
        self.effective_budgets()
            .unwrap_or_else(|_| self.budgets.lock().expect("cache budgets lock").clone())
    }

    /// Return the authoritative budget configuration, re-reading persisted `budgets.json` when
    /// opened via `open_with_persisted_budgets` and failing closed if the file is corrupt.
    pub fn effective_budgets(&self) -> Result<RustCacheBudgetConfig, ApiError> {
        if self.follow_persisted_budgets {
            let loaded = load_persisted_budgets_strict(&self.meta_dir)?;
            *self.budgets.lock().expect("cache budgets lock") = loaded.clone();
            Ok(loaded)
        } else {
            Ok(self.budgets.lock().expect("cache budgets lock").clone())
        }
    }

    pub fn set_budgets(&self, budgets: RustCacheBudgetConfig) -> Result<(), ApiError> {
        *self.budgets.lock().expect("cache budgets lock") = budgets.clone();
        self.save_budgets(&budgets)
    }

    pub fn save_budgets(&self, budgets: &RustCacheBudgetConfig) -> Result<(), ApiError> {
        let encoded = serde_json::to_vec_pretty(budgets)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("encode budgets: {e}")))?;
        write_file_atomic(&self.meta_dir.join(BUDGETS_FILE), &encoded, 0o600)
    }

    pub fn expected_version(&self, store: RustCacheStoreKind) -> u32 {
        match store {
            RustCacheStoreKind::Dependencies => self.expected_versions.dependencies,
            RustCacheStoreKind::CompilerCache => self.expected_versions.compiler_cache,
            RustCacheStoreKind::WarmSeeds => self.expected_versions.warm_seeds,
        }
    }

    fn write_versions_file(&self) -> Result<(), ApiError> {
        let encoded = serde_json::to_vec_pretty(&self.expected_versions)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("encode versions: {e}")))?;
        write_file_atomic(&self.meta_dir.join(VERSIONS_FILE), &encoded, 0o600)
    }

    fn acquire_governance_lock(&self) -> Result<File, ApiError> {
        let lock_path = self.meta_dir.join(GOVERNANCE_LOCK_FILE);
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to open cache governance lock: {e}"),
                )
            })?;
        flock_blocking(&file, true).map_err(|e| {
            ApiError::new(
                ErrorCode::Internal,
                format!("failed to acquire cache governance lock: {e}"),
            )
        })?;
        Ok(file)
    }

    /// Acquire a kernel-backed shared lease (`flock(LOCK_SH)`) protecting `(store, entry_id)` from
    /// eviction across threads and processes until the returned guard is dropped.
    ///
    /// For compiler cache action-scoped keys (`<ns_id>:<action_key>`), also acquires `flock(LOCK_SH)`
    /// on the parent namespace's `.actions.lock` so whole-namespace eviction cannot delete the
    /// namespace even if the lease is acquired after a cleanup scan completes.
    pub fn acquire_lease(
        &self,
        store: RustCacheStoreKind,
        entry_id: &str,
        holder_kind: LeaseHolderKind,
        owner_tag: impl Into<String>,
    ) -> Result<CacheLeaseGuard, ApiError> {
        ensure_private_dir(&self.leases_dir)?;
        let ns_actions_lock_file = if store == RustCacheStoreKind::CompilerCache {
            if let Some((ns_id, _)) = entry_id.split_once(':') {
                let ns_key = lease_key_filename(store, ns_id);
                let ns_actions_path = self.leases_dir.join(format!("{ns_key}.actions.lock"));
                Some(acquire_inode_verified_flock_sh(&ns_actions_path)?)
            } else {
                None
            }
        } else {
            None
        };
        let key = lease_key_filename(store, entry_id);
        let lock_path = self.leases_dir.join(format!("{key}.lock"));
        let entry_lock_file = acquire_inode_verified_flock_sh(&lock_path)?;

        let lease_id = next_unique_token();
        let meta_path = self.leases_dir.join(format!("{key}.{lease_id}.meta"));
        let mut meta_file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&meta_path)
            .map_err(|e| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to create cache lease metadata: {e}"),
                )
            })?;
        flock_blocking(&meta_file, true).map_err(|e| {
            let _ = fs::remove_file(&meta_path);
            ApiError::new(
                ErrorCode::Internal,
                format!("failed to lock cache lease metadata: {e}"),
            )
        })?;

        let pid = std::process::id();
        let rec = LeaseMetaRecord {
            lease_id,
            store,
            entry_id: entry_id.to_string(),
            holder_kind,
            owner_tag: owner_tag.into(),
            pid,
            proc_starttime: read_proc_starttime(pid),
            created_at_unix_secs: now_unix_secs(),
        };
        let bytes = serde_json::to_vec(&rec)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("encode lease meta: {e}")))?;
        meta_file
            .write_all(&bytes)
            .and_then(|_| meta_file.flush())
            .map_err(|e| {
                let _ = fs::remove_file(&meta_path);
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to write cache lease metadata: {e}"),
                )
            })?;

        Ok(CacheLeaseGuard {
            _ns_actions_lock_file: ns_actions_lock_file,
            _entry_lock_file: entry_lock_file,
            meta_file: Some(meta_file),
            meta_path,
        })
    }

    /// Record a recent access timestamp for LRU eviction ordering without modifying read-only
    /// store entries.
    pub fn touch_entry(&self, store: RustCacheStoreKind, entry_id: &str) {
        let _ = self.touch_entry_at(store, entry_id, now_unix_secs());
    }

    /// Record an explicit last-used UNIX timestamp (used for deterministic LRU ordering and tests).
    pub fn touch_entry_at(
        &self,
        store: RustCacheStoreKind,
        entry_id: &str,
        unix_secs: u64,
    ) -> Result<(), ApiError> {
        ensure_private_dir(&self.lru_dir)?;
        let key = lease_key_filename(store, entry_id);
        let path = self.lru_dir.join(format!("{key}.atime"));
        write_file_atomic(&path, unix_secs.to_string().as_bytes(), 0o600)
    }

    fn read_lru_secs(&self, store: RustCacheStoreKind, entry_id: &str, fallback_mtime: u64) -> u64 {
        let key = lease_key_filename(store, entry_id);
        let path = self.lru_dir.join(format!("{key}.atime"));
        read_regular_nofollow_small(&path, 64)
            .and_then(|b| String::from_utf8(b).ok())
            .and_then(|s| s.trim().parse::<u64>().ok())
            .unwrap_or(fallback_mtime)
    }

    fn remove_lru_file(&self, store: RustCacheStoreKind, entry_id: &str) {
        let key = lease_key_filename(store, entry_id);
        let _ = fs::remove_file(self.lru_dir.join(format!("{key}.atime")));
    }

    fn load_telemetry(&self) -> CacheGovernanceTelemetry {
        read_regular_nofollow_small(&self.meta_dir.join(TELEMETRY_FILE), 256 * 1024)
            .and_then(|b| serde_json::from_slice::<CacheGovernanceTelemetry>(&b).ok())
            .unwrap_or_default()
    }

    fn update_telemetry(&self, f: impl FnOnce(&mut CacheGovernanceTelemetry)) {
        let Ok(lock) = self.acquire_governance_lock() else {
            return;
        };
        self.update_telemetry_locked(&lock, f);
    }

    fn update_telemetry_locked(
        &self,
        _gov_lock: &File,
        f: impl FnOnce(&mut CacheGovernanceTelemetry),
    ) {
        let mut t = self.load_telemetry();
        f(&mut t);
        if let Ok(bytes) = serde_json::to_vec_pretty(&t) {
            let _ = write_file_atomic(&self.meta_dir.join(TELEMETRY_FILE), &bytes, 0o600);
        }
    }

    pub fn record_budget_refusal(&self, reason: &str) {
        self.update_telemetry(|t| {
            t.budget_refusals = t.budget_refusals.saturating_add(1);
            *t.fallback_reasons.entry(reason.to_string()).or_insert(0) += 1;
        });
    }

    fn record_budget_refusal_locked(&self, gov_lock: &File, reason: &str) {
        self.update_telemetry_locked(gov_lock, |t| {
            t.budget_refusals = t.budget_refusals.saturating_add(1);
            *t.fallback_reasons.entry(reason.to_string()).or_insert(0) += 1;
        });
    }

    pub fn record_budget_bypass(&self, reason: &str) {
        self.update_telemetry(|t| {
            t.budget_bypasses = t.budget_bypasses.saturating_add(1);
            *t.fallback_reasons.entry(reason.to_string()).or_insert(0) += 1;
        });
    }

    fn record_budget_bypass_locked(&self, gov_lock: &File, reason: &str) {
        self.update_telemetry_locked(gov_lock, |t| {
            t.budget_bypasses = t.budget_bypasses.saturating_add(1);
            *t.fallback_reasons.entry(reason.to_string()).or_insert(0) += 1;
        });
    }

    /// Inspect live kernel `flock` leases on `(store, entry_id)` and reap unlocked stale metadata.
    /// Returns `(is_locked, pin_reasons, cleaned_stale_meta)`.
    fn inspect_live_lease(
        &self,
        store: RustCacheStoreKind,
        entry_id: &str,
        reap_stale: bool,
    ) -> (bool, Vec<String>, u32) {
        let key = lease_key_filename(store, entry_id);
        let lock_path = self.leases_dir.join(format!("{key}.lock"));
        let mut cleaned_stale = 0u32;
        let is_locked = match OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&lock_path)
        {
            Ok(f) => match try_flock_nonblocking(&f, true) {
                Ok(true) => false,
                Ok(false) => true,
                Err(_) => true,
            },
            Err(e) if e.kind() == ErrorKind::NotFound => false,
            Err(_) => true,
        };

        let meta_prefix = format!("{key}.");
        let mut reasons = Vec::new();
        if let Ok(rd) = fs::read_dir(&self.leases_dir) {
            for ent in rd.flatten() {
                let fname = ent.file_name();
                let Some(name) = fname.to_str() else {
                    continue;
                };
                if !name.starts_with(&meta_prefix) || !name.ends_with(".meta") {
                    continue;
                }
                let p = ent.path();
                let meta_alive = match OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&p)
                {
                    Ok(mut mf) => match try_flock_nonblocking(&mf, true) {
                        Ok(true) => {
                            // Unlocked -> owning process exited or crashed.
                            if reap_stale {
                                drop(mf);
                                if fs::remove_file(&p).is_ok() {
                                    cleaned_stale += 1;
                                }
                            }
                            false
                        }
                        Ok(false) => {
                            let mut buf = Vec::new();
                            if mf.read_to_end(&mut buf).is_ok() {
                                if let Ok(rec) = serde_json::from_slice::<LeaseMetaRecord>(&buf) {
                                    let label = if rec.owner_tag.is_empty() {
                                        rec.holder_kind.as_str().to_string()
                                    } else {
                                        format!("{}:{}", rec.holder_kind.as_str(), rec.owner_tag)
                                    };
                                    if !reasons.contains(&label) {
                                        reasons.push(label);
                                    }
                                }
                            }
                            true
                        }
                        Err(_) => true,
                    },
                    Err(_) => false,
                };
                let _ = meta_alive;
            }
        }
        if is_locked && reasons.is_empty() {
            reasons.push("active_lease".to_string());
        }
        (is_locked, reasons, cleaned_stale)
    }

    /// Try to acquire non-blocking exclusive `flock(LOCK_EX | LOCK_NB)` on `(store, entry_id)` to
    /// prove zero live readers/writers/clones/prebuilt-output holders exist before evicting.
    ///
    /// For whole-namespace `CompilerCache` eviction (`!entry_id.contains(':')`), ALSO tests
    /// `<ns_key>.actions.lock` so an action-level lease acquired after scanning still blocks
    /// whole-namespace deletion. When `dry_run` is true, creates ZERO lock files on disk.
    fn try_acquire_eviction_lock(
        &self,
        store: RustCacheStoreKind,
        entry_id: &str,
        dry_run: bool,
    ) -> Result<Option<EvictionLockGuard>, ApiError> {
        ensure_private_dir(&self.leases_dir)?;
        let key = lease_key_filename(store, entry_id);
        let lock_path = self.leases_dir.join(format!("{key}.lock"));
        let primary = match try_acquire_inode_verified_flock_ex(&lock_path, dry_run) {
            Ok(opt) => opt,
            Err(e) if e.code == ErrorCode::Conflict => return Ok(None),
            Err(e) => return Err(e),
        };
        let secondary = if store == RustCacheStoreKind::CompilerCache && !entry_id.contains(':') {
            let ns_actions_path = self.leases_dir.join(format!("{key}.actions.lock"));
            match try_acquire_inode_verified_flock_ex(&ns_actions_path, dry_run) {
                Ok(opt) => opt,
                Err(e) if e.code == ErrorCode::Conflict => return Ok(None),
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        Ok(Some(EvictionLockGuard {
            _primary: primary,
            _secondary: secondary,
        }))
    }

    /// Acquire non-blocking exclusive `flock(LOCK_EX | LOCK_NB)` on ONLY the namespace-level lock
    /// (excluding `.actions.lock`) so unpinned sibling actions can still be evicted while another
    /// action in the same namespace holds an action-level lease.
    fn try_acquire_ns_only_eviction_lock(
        &self,
        ns_id: &str,
        dry_run: bool,
    ) -> Result<Option<EvictionLockGuard>, ApiError> {
        ensure_private_dir(&self.leases_dir)?;
        let key = lease_key_filename(RustCacheStoreKind::CompilerCache, ns_id);
        let lock_path = self.leases_dir.join(format!("{key}.lock"));
        match try_acquire_inode_verified_flock_ex(&lock_path, dry_run) {
            Ok(opt) => Ok(Some(EvictionLockGuard {
                _primary: opt,
                _secondary: None,
            })),
            Err(e) if e.code == ErrorCode::Conflict => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// Reconcile abandoned `.meta`, `.lock`, and `.atime` governance files independently of whether
    /// a matching store entry still exists. Must be called under `governance.lock`.
    ///
    /// Lock files are unlinked ONLY while holding an inode-verified `flock(LOCK_EX | LOCK_NB)` so
    /// concurrent `acquire_inode_verified_flock_sh` callers never split a live lock across inodes.
    fn reap_abandoned_governance_metadata(
        &self,
        _gov_lock: &File,
        live_lru_keys: Option<&BTreeSet<String>>,
    ) -> u32 {
        let mut cleaned_stale_meta = 0u32;

        if let Ok(rd) = fs::read_dir(&self.leases_dir) {
            let mut lock_candidates = Vec::new();
            for ent in rd.flatten() {
                let fname = ent.file_name();
                let Some(name) = fname.to_str() else {
                    continue;
                };
                let p = ent.path();
                if name.ends_with(".meta") {
                    if let Ok(mf) = OpenOptions::new()
                        .read(true)
                        .write(true)
                        .custom_flags(libc::O_NOFOLLOW)
                        .open(&p)
                    {
                        if matches!(try_flock_nonblocking(&mf, true), Ok(true)) {
                            drop(mf);
                            if fs::remove_file(&p).is_ok() {
                                cleaned_stale_meta += 1;
                            }
                        }
                    }
                } else if name.ends_with(".lock") {
                    lock_candidates.push(p);
                }
            }

            for lock_path in lock_candidates {
                if let Ok(f) = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&lock_path)
                {
                    if matches!(try_flock_nonblocking(&f, true), Ok(true)) {
                        if let (Ok(fd_meta), Ok(path_meta)) =
                            (f.metadata(), fs::symlink_metadata(&lock_path))
                        {
                            if !path_meta.file_type().is_symlink()
                                && fd_meta.dev() == path_meta.dev()
                                && fd_meta.ino() == path_meta.ino()
                            {
                                let _ = fs::remove_file(&lock_path);
                            }
                        }
                    }
                }
            }
        }

        if let Some(live_keys) = live_lru_keys {
            if let Ok(rd) = fs::read_dir(&self.lru_dir) {
                for ent in rd.flatten() {
                    let fname = ent.file_name();
                    let Some(name) = fname.to_str() else {
                        continue;
                    };
                    let Some(stem) = name.strip_suffix(".atime") else {
                        continue;
                    };
                    if !live_keys.contains(stem) {
                        let _ = fs::remove_file(ent.path());
                    }
                }
            }
        }

        cleaned_stale_meta
    }

    fn collect_live_lru_keys(entries: &[ScannedEntry]) -> BTreeSet<String> {
        let mut keys = BTreeSet::new();
        for e in entries {
            keys.insert(lease_key_filename(e.store, &e.entry_id));
            if e.store == RustCacheStoreKind::CompilerCache {
                for ak in &e.live_action_keys {
                    keys.insert(lease_key_filename(
                        RustCacheStoreKind::CompilerCache,
                        &format!("{}:{ak}", e.entry_id),
                    ));
                }
            }
        }
        keys
    }

    /// Infer project_id from active lease metadata for an in-progress staging directory so
    /// concurrent staging bytes are attributed to their owning project.
    fn inspect_staging_project_id(
        &self,
        store: RustCacheStoreKind,
        entry_id: &str,
    ) -> Option<ProjectId> {
        let key = lease_key_filename(store, entry_id);
        let meta_prefix = format!("{key}.");
        let rd = fs::read_dir(&self.leases_dir).ok()?;
        for ent in rd.flatten() {
            let fname = ent.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            if !name.starts_with(&meta_prefix) || !name.ends_with(".meta") {
                continue;
            }
            if let Ok(mut mf) = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(ent.path())
            {
                if matches!(try_flock_nonblocking(&mf, true), Ok(false)) {
                    let mut buf = Vec::new();
                    if mf.read_to_end(&mut buf).is_ok() {
                        if let Ok(rec) = serde_json::from_slice::<LeaseMetaRecord>(&buf) {
                            if let Ok(pid) = ProjectId::parse(&rec.owner_tag) {
                                return Some(pid);
                            }
                        }
                    }
                }
            }
        }
        None
    }

    /// Scan live reservations and reap any unlocked reservations from crashed processes.
    fn scan_reservations(&self, reap_stale: bool) -> (Vec<RustCacheReservationSummary>, u32) {
        let mut active = Vec::new();
        let mut cleaned = 0u32;
        let Ok(rd) = fs::read_dir(&self.reservations_dir) else {
            return (active, cleaned);
        };
        for ent in rd.flatten() {
            let fname = ent.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            if !name.ends_with(".res") {
                continue;
            }
            let p = ent.path();
            let Ok(mut f) = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&p)
            else {
                continue;
            };
            match try_flock_nonblocking(&f, true) {
                Ok(true) => {
                    // Unlocked => writer crashed or exited without removing reservation file.
                    if reap_stale {
                        drop(f);
                        if fs::remove_file(&p).is_ok() {
                            cleaned += 1;
                        }
                    }
                }
                Ok(false) => {
                    let mut buf = Vec::new();
                    if f.read_to_end(&mut buf).is_ok() {
                        if let Ok(rec) = serde_json::from_slice::<ReservationRecord>(&buf) {
                            active.push(RustCacheReservationSummary {
                                reservation_id: rec.reservation_id,
                                store: rec.store,
                                project_id: rec.project_id,
                                reserved_bytes: rec.reserved_bytes,
                                holder_kind: rec.holder_kind,
                            });
                        }
                    }
                }
                Err(_) => {}
            }
        }
        active.sort_by(|a, b| a.reservation_id.cmp(&b.reservation_id));
        (active, cleaned)
    }

    /// Discover durable environment pins from `<state_dir>/daemon/state.json` and
    /// `<state_dir>/envs/*/.mitibox-profile.json` (plus legacy `profile.marker.json`), merged with
    /// any caller-supplied live pins.
    ///
    /// Returns `(pins, ownership_state_uncertain)`. When durable daemon state or an environment
    /// profile/ownership marker exists on disk but is unreadable, symlinked, or malformed,
    /// `ownership_state_uncertain` is `true` so callers fail closed rather than treating unreadable
    /// state as proof that cache entries are unused.
    fn collect_environment_pins(
        &self,
        extra_pins: &[EnvironmentCachePin],
    ) -> (Vec<EnvironmentCachePin>, bool) {
        let mut by_env: BTreeMap<EnvironmentId, EnvironmentCachePin> = BTreeMap::new();
        let mut ownership_state_uncertain = false;

        // 1. Read persisted daemon state.json (non-destructively) so offline CLI cleanup respects
        //    all retained/running/uncertain environments even when mitiboxd is stopped or crashed.
        #[derive(Deserialize)]
        struct PartialDaemonState {
            #[serde(default)]
            environments: BTreeMap<EnvironmentId, PartialEnvRec>,
        }
        #[derive(Deserialize)]
        struct PartialEnvRec {
            #[serde(default)]
            profile: EnvironmentProfile,
            state: EnvironmentState,
            #[serde(default)]
            rust_config: Option<mitibox_protocol::RustEnvironmentConfig>,
            #[serde(default)]
            rust_status: Option<mitibox_protocol::RustEnvironmentStatus>,
        }
        match verify_non_symlink_owned_dir(&self.state_dir, &["daemon"]) {
            Err(_) => {
                ownership_state_uncertain = true;
            }
            Ok(Some(daemon_dir)) => {
                let daemon_state_path = daemon_dir.join("state.json");
                match fs::symlink_metadata(&daemon_state_path) {
                    Err(e) if e.kind() == ErrorKind::NotFound => {}
                    Err(_) => {
                        ownership_state_uncertain = true;
                    }
                    Ok(_) => {
                        if let Some(bytes) =
                            read_regular_nofollow_small(&daemon_state_path, 32 * 1024 * 1024)
                        {
                            if let Ok(parsed) = serde_json::from_slice::<PartialDaemonState>(&bytes)
                            {
                                for (env_id, rec) in parsed.environments {
                                    if rec.profile != EnvironmentProfile::RustShell {
                                        continue;
                                    }
                                    let (state_label, is_active) = env_state_pin_class(&rec.state);
                                    let dep_bundle_id = rec
                                        .rust_status
                                        .as_ref()
                                        .map(|s| s.dependency_reuse.bundle_id.to_string())
                                        .or_else(|| {
                                            rec.rust_config.as_ref().and_then(|c| {
                                                c.dep_bundle_id.as_ref().map(ToString::to_string)
                                            })
                                        });
                                    // If `rust_status` is absent (e.g., interrupted creation
                                    // recovered to Stopped), conservatively retain the configured
                                    // warm-seed pin rather than assuming it fell back.
                                    let warm_seed_id = retained_seed_pin(
                                        rec.rust_config.as_ref(), rec.rust_status.as_ref(), is_active,
                                    );
                                    let project_id = rec
                                        .rust_config
                                        .as_ref()
                                        .map(|c| c.project_id.clone())
                                        .or_else(|| {
                                            rec.rust_status
                                                .as_ref()
                                                .map(|s| s.dependency_reuse.project_id.clone())
                                        });
                                    let trust_boundary = rec
                                        .rust_config
                                        .as_ref()
                                        .map(|c| c.trust_boundary.clone())
                                        .or_else(|| {
                                            rec.rust_status
                                                .as_ref()
                                                .map(|s| s.dependency_reuse.trust_boundary.clone())
                                        });
                                    let toolchain = rec
                                        .rust_status
                                        .as_ref()
                                        .map(|s| s.dependency_reuse.toolchain.clone())
                                        .or_else(|| {
                                            rec.rust_config
                                                .as_ref()
                                                .and_then(|c| c.toolchain.clone())
                                        });
                                    let compiler_cache_enabled = rec
                                        .rust_config
                                        .as_ref()
                                        .is_some_and(|c| c.compiler_cache.is_enabled())
                                        || rec
                                            .rust_status
                                            .as_ref()
                                            .is_some_and(|s| s.compiler_cache.enabled);
                                    by_env.insert(
                                        env_id.clone(),
                                        EnvironmentCachePin {
                                            env_id,
                                            state_label,
                                            is_active,
                                            project_id,
                                            trust_boundary,
                                            toolchain,
                                            dep_bundle_id,
                                            warm_seed_id,
                                            compiler_cache_enabled,
                                            compiler_cache_namespace_id: None,
                                        },
                                    );
                                }
                            } else {
                                ownership_state_uncertain = true;
                            }
                        } else {
                            ownership_state_uncertain = true;
                        }
                    }
                }
            }
            Ok(None) => {}
        }

        // 2. Scan `<state_dir>/envs/*/.mitibox-profile.json` (real Podman profile marker, with
        //    fallback to legacy `profile.marker.json`) for ALL environments — merging into
        //    existing daemon records so interrupted creation or missing `rust_status` still
        //    recovers retained warm-seed and bundle pins from disk!
        #[derive(Deserialize)]
        struct PartialWarmSeedStorage {
            seed_id: mitibox_protocol::RustWarmSeedId,
        }
        #[derive(Deserialize)]
        struct PartialProfileMarker {
            profile: EnvironmentProfile,
            #[serde(default)]
            rust: Option<mitibox_protocol::RustEnvironmentConfig>,
            #[serde(default)]
            rust_status: Option<mitibox_protocol::RustEnvironmentStatus>,
            #[serde(default)]
            warm_seed_storage: Option<PartialWarmSeedStorage>,
        }
        match verify_non_symlink_owned_dir(&self.state_dir, &["envs"]) {
            Err(_) => {
                ownership_state_uncertain = true;
            }
            Ok(Some(envs_dir)) => match fs::read_dir(&envs_dir) {
                Err(_) => {
                    ownership_state_uncertain = true;
                }
                Ok(rd) => {
                    for ent in rd.flatten() {
                        let fname = ent.file_name();
                        let Some(name) = fname.to_str() else {
                            continue;
                        };
                        let Ok(env_id) = EnvironmentId::parse(name) else {
                            continue;
                        };
                        let env_path = ent.path();
                        let Ok(env_meta) = fs::symlink_metadata(&env_path) else {
                            ownership_state_uncertain = true;
                            continue;
                        };
                        if env_meta.file_type().is_symlink() || !env_meta.is_dir() {
                            ownership_state_uncertain = true;
                            continue;
                        }

                        let primary_marker = env_path.join(".mitibox-profile.json");
                        let legacy_marker = env_path.join("profile.marker.json");
                        let marker_path = if fs::symlink_metadata(&primary_marker).is_ok() {
                            Some(primary_marker)
                        } else if fs::symlink_metadata(&legacy_marker).is_ok() {
                            Some(legacy_marker)
                        } else {
                            None
                        };

                        let Some(marker_path) = marker_path else {
                            if !by_env.contains_key(&env_id)
                                && (env_path.join("backing/data/cargo-target").exists()
                                    || env_path.join("overlay").exists())
                            {
                                ownership_state_uncertain = true;
                            }
                            continue;
                        };

                        let Some(bytes) =
                            read_regular_nofollow_small(&marker_path, 4 * 1024 * 1024)
                        else {
                            ownership_state_uncertain = true;
                            continue;
                        };
                        let Ok(marker) = serde_json::from_slice::<PartialProfileMarker>(&bytes)
                        else {
                            ownership_state_uncertain = true;
                            continue;
                        };
                        if marker.profile != EnvironmentProfile::RustShell {
                            continue;
                        }
                        let dep_bundle_id = marker
                            .rust_status
                            .as_ref()
                            .map(|s| s.dependency_reuse.bundle_id.to_string())
                            .or_else(|| {
                                marker.rust.as_ref().and_then(|c| {
                                    c.dep_bundle_id.as_ref().map(ToString::to_string)
                                })
                            });
                        let warm_seed_id = marker
                            .warm_seed_storage
                            .as_ref()
                            .map(|w| w.seed_id.to_string())
                            .or_else(|| retained_seed_pin(
                                marker.rust.as_ref(), marker.rust_status.as_ref(), false,
                            ));
                        let project_id = marker.rust.as_ref().map(|c| c.project_id.clone());
                        let trust_boundary =
                            marker.rust.as_ref().map(|c| c.trust_boundary.clone());
                        let toolchain = marker
                            .rust_status
                            .as_ref()
                            .map(|s| s.dependency_reuse.toolchain.clone())
                            .or_else(|| marker.rust.as_ref().and_then(|c| c.toolchain.clone()));
                        let compiler_cache_enabled = marker
                            .rust
                            .as_ref()
                            .is_some_and(|c| c.compiler_cache.is_enabled())
                            || marker
                                .rust_status
                                .as_ref()
                                .is_some_and(|s| s.compiler_cache.enabled);
                        let disk_pin = EnvironmentCachePin {
                            env_id: env_id.clone(),
                            state_label: "retained_environment".to_string(),
                            is_active: false,
                            project_id,
                            trust_boundary,
                            toolchain,
                            dep_bundle_id,
                            warm_seed_id,
                            compiler_cache_enabled,
                            compiler_cache_namespace_id: None,
                        };
                        match by_env.get_mut(&env_id) {
                            Some(existing) => merge_env_pin_preserving_existing(existing, disk_pin),
                            None => {
                                by_env.insert(env_id, disk_pin);
                            }
                        }
                    }
                }
            },
            Ok(None) => {}
        }

        // 3. Merge live daemon pins (authoritative for active state & FakeRuntime, while
        //    preserving any warm_seed_id / bundle / toolchain recovered from `.mitibox-profile.json`
        //    when the live record lacks `rust_status`).
        for pin in extra_pins {
            match by_env.get_mut(&pin.env_id) {
                Some(existing) => {
                    existing.state_label = pin.state_label.clone();
                    existing.is_active = pin.is_active;
                    existing.compiler_cache_enabled =
                        existing.compiler_cache_enabled || pin.compiler_cache_enabled;
                    if pin.project_id.is_some() {
                        existing.project_id = pin.project_id.clone();
                    }
                    if pin.trust_boundary.is_some() {
                        existing.trust_boundary = pin.trust_boundary.clone();
                    }
                    if pin.toolchain.is_some() {
                        existing.toolchain = pin.toolchain.clone();
                    }
                    if pin.dep_bundle_id.is_some() {
                        existing.dep_bundle_id = pin.dep_bundle_id.clone();
                    }
                    if pin.warm_seed_id.is_some() {
                        existing.warm_seed_id = pin.warm_seed_id.clone();
                    }
                    if pin.compiler_cache_namespace_id.is_some() {
                        existing.compiler_cache_namespace_id =
                            pin.compiler_cache_namespace_id.clone();
                    }
                }
                None => {
                    by_env.insert(pin.env_id.clone(), pin.clone());
                }
            }
        }

        (by_env.into_values().collect(), ownership_state_uncertain)
    }

    fn scan_all_entries(
        &self,
        env_pins: &[EnvironmentCachePin],
        reap_stale_lease_meta: bool,
    ) -> (Vec<ScannedEntry>, u32, bool) {
        let mut entries = Vec::new();
        let mut cleaned_stale_meta = 0u32;
        let (all_env_pins, ownership_uncertain) = self.collect_environment_pins(env_pins);

        let mut dep_seen = BTreeSet::new();
        self.scan_dep_bundles(
            &all_env_pins,
            ownership_uncertain,
            reap_stale_lease_meta,
            &mut dep_seen,
            &mut entries,
            &mut cleaned_stale_meta,
        );

        let mut cc_seen = BTreeSet::new();
        self.scan_compiler_namespaces(
            &all_env_pins,
            ownership_uncertain,
            reap_stale_lease_meta,
            &mut cc_seen,
            &mut entries,
            &mut cleaned_stale_meta,
        );

        let mut ws_seen = BTreeSet::new();
        self.scan_warm_seeds(
            &all_env_pins,
            ownership_uncertain,
            reap_stale_lease_meta,
            &mut ws_seen,
            &mut entries,
            &mut cleaned_stale_meta,
        );

        (entries, cleaned_stale_meta, ownership_uncertain)
    }

    fn scan_dep_bundles(
        &self,
        env_pins: &[EnvironmentCachePin],
        ownership_uncertain: bool,
        reap_stale: bool,
        seen_inodes: &mut BTreeSet<(u64, u64)>,
        out: &mut Vec<ScannedEntry>,
        cleaned_stale_meta: &mut u32,
    ) {
        let Ok(Some(bundles_dir)) =
            verify_non_symlink_owned_dir(&self.state_dir, DEPS_BUNDLES_COMPONENTS)
        else {
            return;
        };
        let Ok(rd) = fs::read_dir(&bundles_dir) else {
            return;
        };
        let mut dir_entries: Vec<_> = rd.flatten().collect();
        dir_entries.sort_by_key(|e| e.file_name());

        let expected_ver = self.expected_version(RustCacheStoreKind::Dependencies);
        for ent in dir_entries {
            let fname = ent.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            let path = ent.path();
            if name.starts_with(".staging-")
                || name.starts_with(".stage-")
                || name.starts_with(".build-")
                || name.starts_with(".tmp-")
                || name.starts_with(".evicting-")
            {
                let (locked, reasons, stale) =
                    self.inspect_live_lease(RustCacheStoreKind::Dependencies, name, reap_stale);
                *cleaned_stale_meta += stale;
                let project_id = if locked {
                    self.inspect_staging_project_id(RustCacheStoreKind::Dependencies, name)
                } else {
                    None
                };
                let (logical, allocated, mtime) = measure_tree_dedup(&path, seen_inodes);
                out.push(ScannedEntry {
                    store: RustCacheStoreKind::Dependencies,
                    entry_id: name.to_string(),
                    dir_name: name.to_string(),
                    project_id,
                    trust_boundary: None,
                    toolchain: None,
                    schema_version: None,
                    health: RustCacheEntryHealth::Incomplete,
                    health_detail: Some(
                        "incomplete or interrupted dependency bundle write".to_string(),
                    ),
                    logical_bytes: logical,
                    allocated_bytes: allocated,
                    last_used_unix_secs: mtime,
                    pinned: locked,
                    ns_level_pinned: locked,
                    pin_reasons: reasons,
                    is_incomplete_artifact: true,
                    valid_action_count: 0,
                    live_action_keys: Vec::new(),
                    orphan_blobs: Vec::new(),
                    bad_compiler_files: Vec::new(),
                });
                continue;
            }
            if name.starts_with('.') {
                continue;
            }

            let (logical, allocated, mtime) = measure_tree_dedup(&path, seen_inodes);
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let (mut pinned, mut pin_reasons, stale) =
                self.inspect_live_lease(RustCacheStoreKind::Dependencies, name, reap_stale);
            *cleaned_stale_meta += stale;

            for ep in env_pins {
                if ep.dep_bundle_id.as_deref() == Some(name) {
                    pinned = true;
                    pin_reasons.push(format!("{}:{}", ep.state_label, ep.env_id));
                }
            }

            let (project_id, trust_boundary, schema_version, health, health_detail) =
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    (
                        None,
                        None,
                        None,
                        RustCacheEntryHealth::Corrupt,
                        Some("dependency bundle path is a symlink or non-directory".to_string()),
                    )
                } else {
                    let manifest_path = path.join("bundle.manifest.json");
                    match read_regular_nofollow_small(&manifest_path, 16 * 1024 * 1024) {
                        None => (
                            None,
                            None,
                            None,
                            RustCacheEntryHealth::Corrupt,
                            Some("bundle.manifest.json missing or unreadable".to_string()),
                        ),
                        Some(bytes) => match serde_json::from_slice::<RustDepBundleManifest>(&bytes)
                        {
                            Err(e) => (
                                None,
                                None,
                                None,
                                RustCacheEntryHealth::Corrupt,
                                Some(format!("malformed bundle manifest: {e}")),
                            ),
                            Ok(m) => {
                                if m.schema_version != expected_ver {
                                    (
                                        Some(m.project_id),
                                        Some(m.trust_boundary),
                                        Some(m.schema_version),
                                        RustCacheEntryHealth::VersionMismatch,
                                        Some(format!(
                                            "schema_version {} != expected {expected_ver}",
                                            m.schema_version
                                        )),
                                    )
                                } else if m.bundle_id.as_str() != name {
                                    (
                                        Some(m.project_id),
                                        Some(m.trust_boundary),
                                        Some(m.schema_version),
                                        RustCacheEntryHealth::Corrupt,
                                        Some("bundle_id mismatch".to_string()),
                                    )
                                } else if let Err(detail) =
                                    verify_dep_bundle_payload_integrity(&path, &m)
                                {
                                    (
                                        Some(m.project_id),
                                        Some(m.trust_boundary),
                                        Some(m.schema_version),
                                        RustCacheEntryHealth::Corrupt,
                                        Some(detail),
                                    )
                                } else {
                                    (
                                        Some(m.project_id),
                                        Some(m.trust_boundary),
                                        Some(m.schema_version),
                                        RustCacheEntryHealth::Valid,
                                        None,
                                    )
                                }
                            }
                        },
                    }
                };

            if ownership_uncertain && !meta.file_type().is_symlink() && meta.is_dir() {
                pinned = true;
                let reason = "unreadable_environment_ownership_state".to_string();
                if !pin_reasons.contains(&reason) {
                    pin_reasons.push(reason);
                }
            }

            let last_used = self.read_lru_secs(RustCacheStoreKind::Dependencies, name, mtime);
            out.push(ScannedEntry {
                store: RustCacheStoreKind::Dependencies,
                entry_id: name.to_string(),
                dir_name: name.to_string(),
                project_id,
                trust_boundary,
                toolchain: None,
                schema_version,
                health,
                health_detail,
                logical_bytes: logical,
                allocated_bytes: allocated,
                last_used_unix_secs: last_used,
                pinned,
                ns_level_pinned: pinned,
                pin_reasons,
                is_incomplete_artifact: false,
                valid_action_count: 0,
                live_action_keys: Vec::new(),
                orphan_blobs: Vec::new(),
                bad_compiler_files: Vec::new(),
            });
        }
    }

    fn scan_warm_seeds(
        &self,
        env_pins: &[EnvironmentCachePin],
        ownership_uncertain: bool,
        reap_stale: bool,
        seen_inodes: &mut BTreeSet<(u64, u64)>,
        out: &mut Vec<ScannedEntry>,
        cleaned_stale_meta: &mut u32,
    ) {
        let Ok(Some(seeds_dir)) =
            verify_non_symlink_owned_dir(&self.state_dir, WARM_SEEDS_COMPONENTS)
        else {
            return;
        };
        let Ok(rd) = fs::read_dir(&seeds_dir) else {
            return;
        };
        let mut dir_entries: Vec<_> = rd.flatten().collect();
        dir_entries.sort_by_key(|e| e.file_name());

        let expected_ver = self.expected_version(RustCacheStoreKind::WarmSeeds);
        for ent in dir_entries {
            let fname = ent.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            let path = ent.path();
            if is_incomplete_seed(name) {
                let (locked, reasons, stale) =
                    self.inspect_live_lease(RustCacheStoreKind::WarmSeeds, name, reap_stale);
                *cleaned_stale_meta += stale;
                let project_id = if locked {
                    self.inspect_staging_project_id(RustCacheStoreKind::WarmSeeds, name)
                } else {
                    None
                };
                let (logical, allocated, mtime) = measure_tree_dedup(&path, seen_inodes);
                out.push(ScannedEntry {
                    store: RustCacheStoreKind::WarmSeeds,
                    entry_id: name.to_string(),
                    dir_name: name.to_string(),
                    project_id,
                    trust_boundary: None,
                    toolchain: None,
                    schema_version: None,
                    health: RustCacheEntryHealth::Incomplete,
                    health_detail: Some("incomplete or interrupted warm seed build".to_string()),
                    logical_bytes: logical,
                    allocated_bytes: allocated,
                    last_used_unix_secs: mtime,
                    pinned: locked,
                    ns_level_pinned: locked,
                    pin_reasons: reasons,
                    is_incomplete_artifact: true,
                    valid_action_count: 0,
                    live_action_keys: Vec::new(),
                    orphan_blobs: Vec::new(),
                    bad_compiler_files: Vec::new(),
                });
                continue;
            }
            if name.starts_with('.') {
                continue;
            }

            let (logical, allocated, mtime) = measure_tree_dedup(&path, seen_inodes);
            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let (mut pinned, mut pin_reasons, stale) =
                self.inspect_live_lease(RustCacheStoreKind::WarmSeeds, name, reap_stale);
            *cleaned_stale_meta += stale;

            for ep in env_pins {
                if ep.warm_seed_id.as_deref() == Some(name) {
                    pinned = true;
                    pin_reasons.push(format!("{}:{}", ep.state_label, ep.env_id));
                }
            }

            let (project_id, trust_boundary, schema_version, health, health_detail) =
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    (
                        None,
                        None,
                        None,
                        RustCacheEntryHealth::Corrupt,
                        Some("warm seed path is a symlink or non-directory".to_string()),
                    )
                } else {
                    let manifest_path = path.join("seed.manifest.json");
                    match read_regular_nofollow_small(&manifest_path, 32 * 1024 * 1024) {
                        None => (
                            None,
                            None,
                            None,
                            RustCacheEntryHealth::Corrupt,
                            Some("seed.manifest.json missing or unreadable".to_string()),
                        ),
                        Some(bytes) => match serde_json::from_slice::<RustWarmSeedManifest>(&bytes)
                        {
                            Err(e) => (
                                None,
                                None,
                                None,
                                RustCacheEntryHealth::Corrupt,
                                Some(format!("malformed warm seed manifest: {e}")),
                            ),
                            Ok(m) => {
                                if m.schema_version != expected_ver {
                                    (
                                        Some(m.project_id),
                                        Some(m.trust_boundary),
                                        Some(m.schema_version),
                                        RustCacheEntryHealth::VersionMismatch,
                                        Some(format!(
                                            "schema_version {} != expected {expected_ver}",
                                            m.schema_version
                                        )),
                                    )
                                } else if m.seed_id.as_str() != name
                                    || (meta.mode() & 0o222 != 0)
                                    || !m.trusted_origin
                                    || !m.clean_environment
                                    || !m.build_succeeded
                                {
                                    (
                                        Some(m.project_id),
                                        Some(m.trust_boundary),
                                        Some(m.schema_version),
                                        RustCacheEntryHealth::Corrupt,
                                        Some(
                                            "warm seed failed immutability or trust checks"
                                                .to_string(),
                                        ),
                                    )
                                } else if let Err(detail) =
                                    verify_warm_seed_payload_integrity(&path, &m)
                                {
                                    (
                                        Some(m.project_id),
                                        Some(m.trust_boundary),
                                        Some(m.schema_version),
                                        RustCacheEntryHealth::Corrupt,
                                        Some(detail),
                                    )
                                } else {
                                    (
                                        Some(m.project_id),
                                        Some(m.trust_boundary),
                                        Some(m.schema_version),
                                        RustCacheEntryHealth::Valid,
                                        None,
                                    )
                                }
                            }
                        },
                    }
                };

            if ownership_uncertain && !meta.file_type().is_symlink() && meta.is_dir() {
                pinned = true;
                let reason = "unreadable_environment_ownership_state".to_string();
                if !pin_reasons.contains(&reason) {
                    pin_reasons.push(reason);
                }
            }

            let last_used = self.read_lru_secs(RustCacheStoreKind::WarmSeeds, name, mtime);
            out.push(ScannedEntry {
                store: RustCacheStoreKind::WarmSeeds,
                entry_id: name.to_string(),
                dir_name: name.to_string(),
                project_id,
                trust_boundary,
                toolchain: None,
                schema_version,
                health,
                health_detail,
                logical_bytes: logical,
                allocated_bytes: allocated,
                last_used_unix_secs: last_used,
                pinned,
                ns_level_pinned: pinned,
                pin_reasons,
                is_incomplete_artifact: false,
                valid_action_count: 0,
                live_action_keys: Vec::new(),
                orphan_blobs: Vec::new(),
                bad_compiler_files: Vec::new(),
            });
        }
    }

    fn load_compiler_auth_key(&self) -> Option<[u8; 32]> {
        let key_path = self.state_dir.join(COMPILER_CACHE_ROOT_REL).join("auth.key");
        let bytes = read_regular_nofollow_small(&key_path, 64)?;
        if bytes.len() != 32 {
            return None;
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes);
        Some(out)
    }

    fn scan_compiler_namespaces(
        &self,
        env_pins: &[EnvironmentCachePin],
        ownership_uncertain: bool,
        reap_stale: bool,
        seen_inodes: &mut BTreeSet<(u64, u64)>,
        out: &mut Vec<ScannedEntry>,
        cleaned_stale_meta: &mut u32,
    ) {
        let Ok(Some(namespaces_dir)) =
            verify_non_symlink_owned_dir(&self.state_dir, COMPILER_NAMESPACES_COMPONENTS)
        else {
            return;
        };
        let Ok(rd) = fs::read_dir(&namespaces_dir) else {
            return;
        };
        let mut dir_entries: Vec<_> = rd.flatten().collect();
        dir_entries.sort_by_key(|e| e.file_name());

        let expected_ver = self.expected_version(RustCacheStoreKind::CompilerCache);
        let auth_key = self.load_compiler_auth_key();

        for ent in dir_entries {
            let fname = ent.file_name();
            let Some(name) = fname.to_str() else {
                continue;
            };
            let path = ent.path();
            if name.starts_with(".staging-")
                || name.starts_with(".stage-")
                || name.starts_with(".build-")
                || name.starts_with(".tmp-")
                || name.starts_with(".evicting-")
            {
                let (locked, reasons, stale) =
                    self.inspect_live_lease(RustCacheStoreKind::CompilerCache, name, reap_stale);
                *cleaned_stale_meta += stale;
                let project_id = if locked {
                    self.inspect_staging_project_id(RustCacheStoreKind::CompilerCache, name)
                } else {
                    None
                };
                let (logical, allocated, mtime) = measure_tree_dedup(&path, seen_inodes);
                out.push(ScannedEntry {
                    store: RustCacheStoreKind::CompilerCache,
                    entry_id: name.to_string(),
                    dir_name: name.to_string(),
                    project_id,
                    trust_boundary: None,
                    toolchain: None,
                    schema_version: None,
                    health: RustCacheEntryHealth::Incomplete,
                    health_detail: Some("incomplete compiler cache namespace write".to_string()),
                    logical_bytes: logical,
                    allocated_bytes: allocated,
                    last_used_unix_secs: mtime,
                    pinned: locked,
                    ns_level_pinned: locked,
                    pin_reasons: reasons,
                    is_incomplete_artifact: true,
                    valid_action_count: 0,
                    live_action_keys: Vec::new(),
                    orphan_blobs: Vec::new(),
                    bad_compiler_files: Vec::new(),
                });
                continue;
            }
            if name.starts_with('.') {
                continue;
            }

            let meta = match fs::symlink_metadata(&path) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let (mut ns_level_pinned, mut pin_reasons, stale) =
                self.inspect_live_lease(RustCacheStoreKind::CompilerCache, name, reap_stale);
            *cleaned_stale_meta += stale;

            if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != current_euid() {
                out.push(ScannedEntry {
                    store: RustCacheStoreKind::CompilerCache,
                    entry_id: name.to_string(),
                    dir_name: name.to_string(),
                    project_id: None,
                    trust_boundary: None,
                    toolchain: None,
                    schema_version: None,
                    health: RustCacheEntryHealth::Corrupt,
                    health_detail: Some(
                        "compiler cache namespace is a symlink, non-directory, or foreign-owned"
                            .to_string(),
                    ),
                    logical_bytes: 0,
                    allocated_bytes: 0,
                    last_used_unix_secs: meta.mtime().max(0) as u64,
                    pinned: ns_level_pinned,
                    ns_level_pinned,
                    pin_reasons,
                    is_incomplete_artifact: false,
                    valid_action_count: 0,
                    live_action_keys: Vec::new(),
                    orphan_blobs: Vec::new(),
                    bad_compiler_files: Vec::new(),
                });
                continue;
            }

            // Verify every compiler cache subdirectory (`manifests`, `actions`, `blobs`) is NOT a
            // symlink before enumerating anything inside it! If any subdir is a symlink or
            // foreign-owned, mark the whole namespace Corrupt without traversing or listing files
            // inside the symlink target.
            let verified_manifests = verify_non_symlink_owned_dir(
                &self.state_dir,
                &["rust-cache", "namespaces", name, "manifests"],
            );
            let verified_actions = verify_non_symlink_owned_dir(
                &self.state_dir,
                &["rust-cache", "namespaces", name, "actions"],
            );
            let verified_blobs = verify_non_symlink_owned_dir(
                &self.state_dir,
                &["rust-cache", "namespaces", name, "blobs"],
            );

            if verified_manifests.is_err() || verified_actions.is_err() || verified_blobs.is_err() {
                let (logical, allocated, mtime) = measure_tree_dedup(&path, seen_inodes);
                out.push(ScannedEntry {
                    store: RustCacheStoreKind::CompilerCache,
                    entry_id: name.to_string(),
                    dir_name: name.to_string(),
                    project_id: None,
                    trust_boundary: None,
                    toolchain: None,
                    schema_version: None,
                    health: RustCacheEntryHealth::Corrupt,
                    health_detail: Some(
                        "compiler cache namespace subdirectory is a symlink or unverified directory"
                            .to_string(),
                    ),
                    logical_bytes: logical,
                    allocated_bytes: allocated,
                    last_used_unix_secs: mtime,
                    pinned: ns_level_pinned,
                    ns_level_pinned,
                    pin_reasons,
                    is_incomplete_artifact: false,
                    valid_action_count: 0,
                    live_action_keys: Vec::new(),
                    orphan_blobs: Vec::new(),
                    bad_compiler_files: Vec::new(),
                });
                continue;
            }

            let manifests_dir_opt = verified_manifests.unwrap_or(None);
            let actions_dir_opt = verified_actions.unwrap_or(None);
            let blobs_dir_opt = verified_blobs.unwrap_or(None);

            let mut action_pinned = false;
            let (logical, allocated, mtime) = measure_tree_dedup(&path, seen_inodes);

            // Inspect actions, manifests, and blobs inside verified subdirectories.
            // Derive namespace `(project_id, trust_boundary, toolchain)` ONLY from records
            // authenticated for `name` (`hmac_valid && namespace_id == name`). If authenticated
            // records ever disagree on scope, mark scope ambiguous (`None`) so project-filtered
            // cleanup refuses to delete the namespace or its actions.
            let mut project_id: Option<ProjectId> = None;
            let mut trust_boundary: Option<TrustBoundaryId> = None;
            let mut toolchain: Option<String> = None;
            let mut scope_ambiguous = false;
            let mut observed_schema: Option<u32> = None;
            let mut record_authenticated_scope =
                |pid_str: &str, tb_str: &str, tc_str: &str, schema_ver: u32| {
                    if observed_schema.is_none() {
                        observed_schema = Some(schema_ver);
                    }
                    if scope_ambiguous {
                        return;
                    }
                    let parsed_pid = ProjectId::parse(pid_str).ok();
                    let parsed_tb = TrustBoundaryId::parse(tb_str).ok();
                    let parsed_tc = (!tc_str.is_empty()).then(|| tc_str.to_string());
                    match (&project_id, &trust_boundary, &toolchain) {
                        (None, None, None) => {
                            project_id = parsed_pid;
                            trust_boundary = parsed_tb;
                            toolchain = parsed_tc;
                        }
                        _ => {
                            if project_id != parsed_pid
                                || trust_boundary != parsed_tb
                                || toolchain != parsed_tc
                            {
                                scope_ambiguous = true;
                                project_id = None;
                                trust_boundary = None;
                                toolchain = None;
                            }
                        }
                    }
                };
            let mut valid_actions = 0u32;
            let mut live_action_keys: Vec<String> = Vec::new();
            let mut version_mismatch_actions = 0u32;
            let mut corrupt_files = 0u32;
            let mut incomplete_files = 0u32;
            let mut referenced_blobs: BTreeSet<String> = BTreeSet::new();
            let mut bad_files: Vec<CompilerBadFile> = Vec::new();
            let mut orphan_blobs: Vec<(String, PathBuf)> = Vec::new();

            // Check manifests + actions + blobs for incomplete `.tmp-*` / `.evicting-*` files.
            for (sub, sub_dir_opt) in [
                ("manifests", manifests_dir_opt.as_ref()),
                ("actions", actions_dir_opt.as_ref()),
                ("blobs", blobs_dir_opt.as_ref()),
            ] {
                if let Some(sub_dir) = sub_dir_opt {
                    if let Ok(sub_rd) = fs::read_dir(sub_dir) {
                        for sub_ent in sub_rd.flatten() {
                            let sname = sub_ent.file_name();
                            let Some(s) = sname.to_str() else {
                                continue;
                            };
                            if s.starts_with(".tmp-") || s.starts_with(".evicting-") {
                                incomplete_files += 1;
                                bad_files.push(CompilerBadFile {
                                    subdir: sub,
                                    filename: s.to_string(),
                                    path: sub_ent.path(),
                                    health: RustCacheEntryHealth::Incomplete,
                                });
                            }
                        }
                    }
                }
            }

            if let Some(ref actions_dir) = actions_dir_opt {
                if let Ok(act_rd) = fs::read_dir(actions_dir) {
                    for act_ent in act_rd.flatten() {
                        let aname = act_ent.file_name();
                        let Some(aname_str) = aname.to_str() else {
                            continue;
                        };
                        if aname_str.starts_with('.') {
                            continue;
                        }
                        let apath = act_ent.path();
                        let Some(bytes) = read_regular_nofollow_small(&apath, 32 * 1024 * 1024)
                        else {
                            corrupt_files += 1;
                            bad_files.push(CompilerBadFile {
                                subdir: "actions",
                                filename: aname_str.to_string(),
                                path: apath,
                                health: RustCacheEntryHealth::Corrupt,
                            });
                            continue;
                        };
                        let Some(payload) = inspect_signed_action_bytes(auth_key.as_ref(), &bytes)
                        else {
                            corrupt_files += 1;
                            bad_files.push(CompilerBadFile {
                                subdir: "actions",
                                filename: aname_str.to_string(),
                                path: apath,
                                health: RustCacheEntryHealth::Corrupt,
                            });
                            continue;
                        };

                        // Check action-level pin as well!
                        let action_lease_id = format!("{name}:{}", payload.action_key);
                        let (act_locked, act_reasons, act_stale) = self.inspect_live_lease(
                            RustCacheStoreKind::CompilerCache,
                            &action_lease_id,
                            reap_stale,
                        );
                        *cleaned_stale_meta += act_stale;
                        if act_locked {
                            action_pinned = true;
                            for r in act_reasons {
                                if !pin_reasons.contains(&r) {
                                    pin_reasons.push(r);
                                }
                            }
                        }

                        // Authenticate HMAC and namespace binding BEFORE trusting scope fields!
                        if !payload.hmac_valid || payload.namespace_id != name {
                            corrupt_files += 1;
                            bad_files.push(CompilerBadFile {
                                subdir: "actions",
                                filename: aname_str.to_string(),
                                path: apath,
                                health: RustCacheEntryHealth::Corrupt,
                            });
                            continue;
                        }

                        record_authenticated_scope(
                            &payload.project_id,
                            &payload.trust_boundary,
                            &payload.toolchain,
                            payload.schema_version,
                        );

                        if payload.schema_version != expected_ver {
                            version_mismatch_actions += 1;
                            bad_files.push(CompilerBadFile {
                                subdir: "actions",
                                filename: aname_str.to_string(),
                                path: apath,
                                health: RustCacheEntryHealth::VersionMismatch,
                            });
                            continue;
                        }

                        let mut blobs_ok = blobs_dir_opt.is_some();
                        if let Some(ref blobs_dir) = blobs_dir_opt {
                            for (art_sha, art_size) in &payload.artifacts {
                                if !is_lower_hex_64(art_sha) {
                                    blobs_ok = false;
                                    break;
                                }
                                let bpath = blobs_dir.join(art_sha);
                                if !verify_regular_nofollow_sha256(&bpath, *art_size, art_sha) {
                                    blobs_ok = false;
                                    break;
                                }
                            }
                        }
                        if !blobs_ok {
                            corrupt_files += 1;
                            bad_files.push(CompilerBadFile {
                                subdir: "actions",
                                filename: aname_str.to_string(),
                                path: apath,
                                health: RustCacheEntryHealth::Corrupt,
                            });
                            continue;
                        }

                        valid_actions += 1;
                        live_action_keys.push(payload.action_key.clone());
                        for (art_sha, _) in &payload.artifacts {
                            referenced_blobs.insert(art_sha.clone());
                        }
                    }
                }
            }

            // Also inspect manifests for authenticated project_id/schema/corrupt JSON.
            if let Some(ref manifests_dir) = manifests_dir_opt {
                if let Ok(m_rd) = fs::read_dir(manifests_dir) {
                    for m_ent in m_rd.flatten() {
                        let mname = m_ent.file_name();
                        let Some(mname_str) = mname.to_str() else {
                            continue;
                        };
                        if mname_str.starts_with('.') {
                            continue;
                        }
                        let mpath = m_ent.path();
                        let Some(bytes) = read_regular_nofollow_small(&mpath, 16 * 1024 * 1024)
                        else {
                            corrupt_files += 1;
                            bad_files.push(CompilerBadFile {
                                subdir: "manifests",
                                filename: mname_str.to_string(),
                                path: mpath,
                                health: RustCacheEntryHealth::Corrupt,
                            });
                            continue;
                        };
                        let Some(payload) =
                            inspect_signed_manifest_bytes(auth_key.as_ref(), &bytes)
                        else {
                            corrupt_files += 1;
                            bad_files.push(CompilerBadFile {
                                subdir: "manifests",
                                filename: mname_str.to_string(),
                                path: mpath,
                                health: RustCacheEntryHealth::Corrupt,
                            });
                            continue;
                        };
                        if !payload.hmac_valid || payload.namespace_id != name {
                            corrupt_files += 1;
                            bad_files.push(CompilerBadFile {
                                subdir: "manifests",
                                filename: mname_str.to_string(),
                                path: mpath,
                                health: RustCacheEntryHealth::Corrupt,
                            });
                            continue;
                        }
                        record_authenticated_scope(
                            &payload.project_id,
                            &payload.trust_boundary,
                            &payload.toolchain,
                            payload.schema_version,
                        );
                        if payload.schema_version != expected_ver {
                            version_mismatch_actions += 1;
                            bad_files.push(CompilerBadFile {
                                subdir: "manifests",
                                filename: mname_str.to_string(),
                                path: mpath,
                                health: RustCacheEntryHealth::VersionMismatch,
                            });
                        }
                    }
                }
            }

            // Detect unreferenced orphan blobs inside the verified `blobs` directory.
            if let Some(ref blobs_dir) = blobs_dir_opt {
                if let Ok(b_rd) = fs::read_dir(blobs_dir) {
                    for b_ent in b_rd.flatten() {
                        let bname = b_ent.file_name();
                        let Some(bname_str) = bname.to_str() else {
                            continue;
                        };
                        if bname_str.starts_with('.') {
                            continue;
                        }
                        if !referenced_blobs.contains(bname_str) {
                            orphan_blobs.push((bname_str.to_string(), b_ent.path()));
                        }
                    }
                }
            }

            // Check active environment pins referencing this compiler cache namespace.
            for ep in env_pins {
                if env_pin_matches_compiler_namespace(
                    ep,
                    name,
                    project_id.as_ref(),
                    trust_boundary.as_ref(),
                    toolchain.as_deref(),
                ) {
                    ns_level_pinned = true;
                    let reason = format!("{}:{}", ep.state_label, ep.env_id);
                    if !pin_reasons.contains(&reason) {
                        pin_reasons.push(reason);
                    }
                }
            }
            if ownership_uncertain {
                ns_level_pinned = true;
                let reason = "unreadable_environment_ownership_state".to_string();
                if !pin_reasons.contains(&reason) {
                    pin_reasons.push(reason);
                }
            }
            let pinned = ns_level_pinned || action_pinned;

            let (health, health_detail) = classify_compiler_namespace_health(
                valid_actions,
                version_mismatch_actions,
                corrupt_files,
                incomplete_files,
                orphan_blobs.len(),
                expected_ver,
            );

            let last_used = self.read_lru_secs(RustCacheStoreKind::CompilerCache, name, mtime);
            out.push(ScannedEntry {
                store: RustCacheStoreKind::CompilerCache,
                entry_id: name.to_string(),
                dir_name: name.to_string(),
                project_id,
                trust_boundary,
                toolchain,
                schema_version: observed_schema,
                health,
                health_detail,
                logical_bytes: logical,
                allocated_bytes: allocated,
                last_used_unix_secs: last_used,
                pinned,
                ns_level_pinned,
                pin_reasons,
                is_incomplete_artifact: false,
                valid_action_count: valid_actions,
                live_action_keys,
                orphan_blobs,
                bad_compiler_files: bad_files,
            });
        }
    }

    /// Startup crash reconciliation: reap abandoned incomplete writes, crashed reservations,
    /// unlocked stale lease metadata & lock files, orphaned LRU files, and unpinned orphan
    /// compiler blobs without deleting any active/pinned entry, retained environment data, or
    /// private source.
    pub fn reconcile_on_startup(
        &self,
        env_pins: &[EnvironmentCachePin],
    ) -> Result<CacheReconciliationReport, ApiError> {
        let gov_lock = self.acquire_governance_lock()?;
        let mut report = CacheReconciliationReport::default();

        let (_active_res, stale_res) = self.scan_reservations(true);
        report.cleaned_stale_reservations = stale_res;

        let (entries, stale_meta_from_scan, ownership_uncertain) =
            self.scan_all_entries(env_pins, true);
        let live_lru_keys = Self::collect_live_lru_keys(&entries);
        let stale_meta_orphan =
            self.reap_abandoned_governance_metadata(&gov_lock, Some(&live_lru_keys));
        report.cleaned_stale_lease_meta = stale_meta_from_scan.saturating_add(stale_meta_orphan);

        if ownership_uncertain {
            report.warnings.push(
                "rust cache startup reconciliation detected unreadable or incomplete environment ownership state; valid cache entries remain conservatively pinned".to_string(),
            );
        }

        for e in entries {
            if e.is_incomplete_artifact {
                if !e.pinned {
                    if let Ok(Some(_ev_lock)) =
                        self.try_acquire_eviction_lock(e.store, &e.entry_id, false)
                    {
                        if safe_remove_store_child(
                            &self.state_dir,
                            store_root_components(e.store),
                            &e.dir_name,
                        )
                        .is_ok()
                        {
                            report.cleaned_incomplete_writes += 1;
                        }
                    }
                }
                continue;
            }
            if e.store == RustCacheStoreKind::CompilerCache && !e.pinned {
                if let Ok(Some(_ev_lock)) =
                    self.try_acquire_eviction_lock(e.store, &e.entry_id, false)
                {
                    for bf in &e.bad_compiler_files {
                        if bf.health == RustCacheEntryHealth::Incomplete
                            && matches!(
                                safe_remove_verified_file(
                                    &self.state_dir,
                                    &["rust-cache", "namespaces", &e.dir_name, bf.subdir],
                                    &bf.filename,
                                ),
                                Ok(true)
                            )
                        {
                            report.cleaned_incomplete_writes += 1;
                        }
                    }
                    for (blob_name, _) in &e.orphan_blobs {
                        if matches!(
                            safe_remove_verified_file(
                                &self.state_dir,
                                &["rust-cache", "namespaces", &e.dir_name, "blobs"],
                                blob_name,
                            ),
                            Ok(true)
                        ) {
                            report.cleaned_orphan_blobs += 1;
                        }
                    }
                }
            }
            match e.health {
                RustCacheEntryHealth::Corrupt => {
                    report.corrupt_entries += 1;
                    report.warnings.push(format!(
                        "rust cache store '{}' has corrupt entry '{}' (run `mitibox cache cleanup --mode corrupt-and-incomplete` to reclaim)",
                        e.store, e.entry_id
                    ));
                }
                RustCacheEntryHealth::VersionMismatch => {
                    report.version_mismatch_entries += 1;
                    report.warnings.push(format!(
                        "rust cache store '{}' has version-mismatched entry '{}' (run `mitibox cache cleanup --mode version-mismatch` to reclaim)",
                        e.store, e.entry_id
                    ));
                }
                _ => {}
            }
        }

        if report.cleaned_incomplete_writes > 0
            || report.cleaned_stale_reservations > 0
            || report.cleaned_orphan_blobs > 0
        {
            report.warnings.push(format!(
                "rust cache startup reconciliation cleaned {} incomplete write(s), {} stale reservation(s), and {} orphan blob(s)",
                report.cleaned_incomplete_writes,
                report.cleaned_stale_reservations,
                report.cleaned_orphan_blobs
            ));
        }
        Ok(report)
    }

    /// Reserve budget for an upcoming write to `(store, project_id)`.
    ///
    /// Automatically reaps crashed reservations and safely evicts unpinned inactive entries
    /// (incomplete -> corrupt -> version_mismatch -> LRU) when over global, per-store, or
    /// per-project budgets. If nothing is reclaimable within limits, returns an actionable
    /// `ErrorCode::ResourceLimitExceeded` explaining the refusal.
    pub fn reserve_budget(
        &self,
        store: RustCacheStoreKind,
        project_id: Option<&ProjectId>,
        estimated_bytes: u64,
        holder_kind: &str,
        env_pins: &[EnvironmentCachePin],
    ) -> Result<BudgetReservationGuard, ApiError> {
        self.reserve_budget_excluding(store, project_id, estimated_bytes, holder_kind, env_pins, None)
    }

    /// Variant of `reserve_budget` that excludes an in-progress staging directory entry already
    /// residing inside the store directory so its bytes are counted once via `estimated_bytes`.
    pub fn reserve_budget_excluding(
        &self,
        store: RustCacheStoreKind,
        project_id: Option<&ProjectId>,
        estimated_bytes: u64,
        holder_kind: &str,
        env_pins: &[EnvironmentCachePin],
        exclude_staging_entry: Option<&str>,
    ) -> Result<BudgetReservationGuard, ApiError> {
        let budgets = self.effective_budgets()?;
        if budgets.is_store_disabled(store) {
            self.record_budget_bypass("cache_store_disabled");
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("Rust cache store '{store}' is explicitly disabled by host configuration"),
            )
            .with_detail("reason", "cache_store_disabled")
            .with_detail("store", store.to_string()));
        }

        let gov_lock = self.acquire_governance_lock()?;
        // Re-check authoritative persisted budgets under `governance.lock`.
        let budgets = self.effective_budgets()?;
        if budgets.is_store_disabled(store) {
            self.record_budget_bypass_locked(&gov_lock, "cache_store_disabled");
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("Rust cache store '{store}' is explicitly disabled by host configuration"),
            )
            .with_detail("reason", "cache_store_disabled")
            .with_detail("store", store.to_string()));
        }

        // Check hard impossible single-item fits before even evicting useful entries.
        if let Some(g_max) = budgets.global_max_bytes {
            if estimated_bytes > g_max {
                return Err(self.make_budget_exceeded_err(
                    "global",
                    store,
                    project_id,
                    estimated_bytes,
                    0,
                    0,
                    g_max,
                    0,
                    0,
                    0,
                    "requested entry alone exceeds the configured global cache budget",
                ));
            }
        }
        if let Some(s_max) = budgets.store_budget_bytes(store) {
            if estimated_bytes > s_max {
                return Err(self.make_budget_exceeded_err(
                    "store",
                    store,
                    project_id,
                    estimated_bytes,
                    0,
                    0,
                    s_max,
                    0,
                    0,
                    0,
                    "requested entry alone exceeds the configured per-store cache budget",
                ));
            }
        }
        if let Some(pid) = project_id {
            if let Some(p_max) = budgets.project_budget_bytes(pid) {
                if estimated_bytes > p_max {
                    return Err(self.make_budget_exceeded_err(
                        "project",
                        store,
                        project_id,
                        estimated_bytes,
                        0,
                        0,
                        p_max,
                        0,
                        0,
                        0,
                        "requested entry alone exceeds the configured per-project cache budget",
                    ));
                }
            }
        }

        let (active_res, _) = self.scan_reservations(true);
        let (mut entries, _, _) = self.scan_all_entries(env_pins, true);
        if let Some(ex_name) = exclude_staging_entry {
            entries.retain(|e| !(e.store == store && e.entry_id == ex_name));
        }

        let reap_on_evict = |cur_entries: &[ScannedEntry]| {
            let mut live_keys = Self::collect_live_lru_keys(cur_entries);
            if let Some(ex_name) = exclude_staging_entry {
                live_keys.insert(lease_key_filename(store, ex_name));
            }
            let _ = self.reap_abandoned_governance_metadata(&gov_lock, Some(&live_keys));
        };

        // Enforce per-project budget first (only evicting entries belonging to that project).
        if let Some(pid) = project_id {
            if let Some(p_max) = budgets.project_budget_bytes(pid) {
                let res_proj: u64 = active_res
                    .iter()
                    .filter(|r| r.project_id.as_ref() == Some(pid))
                    .map(|r| r.reserved_bytes)
                    .sum();
                let used_proj: u64 = entries
                    .iter()
                    .filter(|e| e.project_id.as_ref() == Some(pid))
                    .map(|e| e.allocated_bytes)
                    .sum();
                let needed = used_proj
                    .saturating_add(res_proj)
                    .saturating_add(estimated_bytes)
                    .saturating_sub(p_max);
                if needed > 0 {
                    let _ = self.evict_to_free(
                        &mut entries,
                        needed,
                        |e| e.project_id.as_ref() == Some(pid),
                        false,
                    );
                    let used_after: u64 = entries
                        .iter()
                        .filter(|e| e.project_id.as_ref() == Some(pid))
                        .map(|e| e.allocated_bytes)
                        .sum();
                    if used_after
                        .saturating_add(res_proj)
                        .saturating_add(estimated_bytes)
                        > p_max
                    {
                        reap_on_evict(&entries);
                        let (pinned_bytes, pinned_count, reclaimable_bytes) =
                            summarize_scope(&entries, |e| e.project_id.as_ref() == Some(pid));
                        return Err(self.make_budget_exceeded_err(
                            "project",
                            store,
                            project_id,
                            estimated_bytes,
                            used_after,
                            res_proj,
                            p_max,
                            pinned_bytes,
                            pinned_count,
                            reclaimable_bytes,
                            "no reclaimable inactive entries remain in this project's budget; remaining entries are actively pinned or reserved",
                        ));
                    }
                }
            }
        }

        // Enforce per-store budget (only evicting entries in `store`).
        if let Some(s_max) = budgets.store_budget_bytes(store) {
            let res_store: u64 = active_res
                .iter()
                .filter(|r| r.store == store)
                .map(|r| r.reserved_bytes)
                .sum();
            let used_store: u64 = entries
                .iter()
                .filter(|e| e.store == store)
                .map(|e| e.allocated_bytes)
                .sum();
            let needed = used_store
                .saturating_add(res_store)
                .saturating_add(estimated_bytes)
                .saturating_sub(s_max);
            if needed > 0 {
                let _ = self.evict_to_free(&mut entries, needed, |e| e.store == store, false);
                let used_after: u64 = entries
                    .iter()
                    .filter(|e| e.store == store)
                    .map(|e| e.allocated_bytes)
                    .sum();
                if used_after
                    .saturating_add(res_store)
                    .saturating_add(estimated_bytes)
                    > s_max
                {
                    reap_on_evict(&entries);
                    let (pinned_bytes, pinned_count, reclaimable_bytes) =
                        summarize_scope(&entries, |e| e.store == store);
                    return Err(self.make_budget_exceeded_err(
                        "store",
                        store,
                        project_id,
                        estimated_bytes,
                        used_after,
                        res_store,
                        s_max,
                        pinned_bytes,
                        pinned_count,
                        reclaimable_bytes,
                        "no reclaimable inactive entries remain in this store's budget; remaining entries are actively pinned or reserved",
                    ));
                }
            }
        }

        // Enforce global budget across all three stores.
        if let Some(g_max) = budgets.global_max_bytes {
            let res_global: u64 = active_res.iter().map(|r| r.reserved_bytes).sum();
            let used_global: u64 = entries.iter().map(|e| e.allocated_bytes).sum();
            let needed = used_global
                .saturating_add(res_global)
                .saturating_add(estimated_bytes)
                .saturating_sub(g_max);
            if needed > 0 {
                let _ = self.evict_to_free(&mut entries, needed, |_| true, false);
                let used_after: u64 = entries.iter().map(|e| e.allocated_bytes).sum();
                if used_after
                    .saturating_add(res_global)
                    .saturating_add(estimated_bytes)
                    > g_max
                {
                    reap_on_evict(&entries);
                    let (pinned_bytes, pinned_count, reclaimable_bytes) =
                        summarize_scope(&entries, |_| true);
                    return Err(self.make_budget_exceeded_err(
                        "global",
                        store,
                        project_id,
                        estimated_bytes,
                        used_after,
                        res_global,
                        g_max,
                        pinned_bytes,
                        pinned_count,
                        reclaimable_bytes,
                        "no reclaimable inactive entries remain within the global Rust cache budget; remaining entries are actively pinned or reserved",
                    ));
                }
            }
        }

        // Reclaim abandoned unlocked lock/meta/LRU files during normal reservation and automatic
        // eviction so lease metadata stays bounded O(1) rather than growing with write count.
        reap_on_evict(&entries);

        // All budgets satisfied: create locked reservation record atomically under governance lock.
        self.create_reservation_record_locked(
            &gov_lock,
            store,
            project_id,
            estimated_bytes,
            holder_kind,
        )
    }

    /// Reserve between `min_bytes` and `desired_bytes` (capped strictly by available headroom
    /// across global, per-store, and per-project budgets after evicting unpinned inactive entries).
    ///
    /// Used by in-progress builders (e.g., warm seed builds under FUSE quota) so the build's
    /// writable ceiling is bounded by actual reserved shared headroom from the start.
    pub fn reserve_up_to_budget(
        &self,
        store: RustCacheStoreKind,
        project_id: Option<&ProjectId>,
        min_bytes: u64,
        desired_bytes: u64,
        holder_kind: &str,
        env_pins: &[EnvironmentCachePin],
    ) -> Result<BudgetReservationGuard, ApiError> {
        let desired = desired_bytes.max(min_bytes);
        let budgets = self.effective_budgets()?;
        if budgets.is_store_disabled(store) {
            self.record_budget_bypass("cache_store_disabled");
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("Rust cache store '{store}' is explicitly disabled by host configuration"),
            )
            .with_detail("reason", "cache_store_disabled")
            .with_detail("store", store.to_string()));
        }

        let gov_lock = self.acquire_governance_lock()?;
        let budgets = self.effective_budgets()?;
        if budgets.is_store_disabled(store) {
            self.record_budget_bypass_locked(&gov_lock, "cache_store_disabled");
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("Rust cache store '{store}' is explicitly disabled by host configuration"),
            )
            .with_detail("reason", "cache_store_disabled")
            .with_detail("store", store.to_string()));
        }

        // Check hard impossible minimum fits before evicting useful entries.
        if let Some(g_max) = budgets.global_max_bytes {
            if min_bytes > g_max {
                return Err(self.make_budget_exceeded_err(
                    "global",
                    store,
                    project_id,
                    min_bytes,
                    0,
                    0,
                    g_max,
                    0,
                    0,
                    0,
                    "minimum required build budget exceeds configured global cache budget",
                ));
            }
        }
        if let Some(s_max) = budgets.store_budget_bytes(store) {
            if min_bytes > s_max {
                return Err(self.make_budget_exceeded_err(
                    "store",
                    store,
                    project_id,
                    min_bytes,
                    0,
                    0,
                    s_max,
                    0,
                    0,
                    0,
                    "minimum required build budget exceeds configured per-store cache budget",
                ));
            }
        }
        if let Some(pid) = project_id {
            if let Some(p_max) = budgets.project_budget_bytes(pid) {
                if min_bytes > p_max {
                    return Err(self.make_budget_exceeded_err(
                        "project",
                        store,
                        project_id,
                        min_bytes,
                        0,
                        0,
                        p_max,
                        0,
                        0,
                        0,
                        "minimum required build budget exceeds configured per-project cache budget",
                    ));
                }
            }
        }

        let (active_res, _) = self.scan_reservations(true);
        let (mut entries, _, _) = self.scan_all_entries(env_pins, true);

        let res_p: u64 = project_id
            .map(|pid| {
                active_res
                    .iter()
                    .filter(|r| r.project_id.as_ref() == Some(pid))
                    .map(|r| r.reserved_bytes)
                    .sum()
            })
            .unwrap_or(0);
        let res_s: u64 = active_res
            .iter()
            .filter(|r| r.store == store)
            .map(|r| r.reserved_bytes)
            .sum();
        let res_g: u64 = active_res.iter().map(|r| r.reserved_bytes).sum();

        // Phase 1: Compute the exact cross-scope reservable `target` BEFORE deleting anything on
        // disk. First clamp `target` by every configured scope ceiling minus active reservations,
        // then simulate eviction in dry-run across project -> store -> global so:
        //   (a) a looser scope (e.g. global) never evicts entries to chase headroom that a tighter
        //       scope (e.g. per-project) cannot grant, and
        //   (b) if pinned entries make `min_bytes` unreachable in any scope, we fail cleanly
        //       without evicting unrelated entries.
        let mut target = desired;
        if let Some(pid) = project_id {
            if let Some(p_max) = budgets.project_budget_bytes(pid) {
                let ceil_p = p_max.saturating_sub(res_p);
                if ceil_p < min_bytes {
                    let used_p: u64 = entries
                        .iter()
                        .filter(|e| e.project_id.as_ref() == Some(pid))
                        .map(|e| e.allocated_bytes)
                        .sum();
                    let (pinned_bytes, pinned_count, reclaimable_bytes) =
                        summarize_scope(&entries, |e| e.project_id.as_ref() == Some(pid));
                    return Err(self.make_budget_exceeded_err(
                        "project",
                        store,
                        project_id,
                        min_bytes,
                        used_p,
                        res_p,
                        p_max,
                        pinned_bytes,
                        pinned_count,
                        reclaimable_bytes,
                        "insufficient remaining per-project cache headroom for build",
                    ));
                }
                target = target.min(ceil_p);
            }
        }
        if let Some(s_max) = budgets.store_budget_bytes(store) {
            let ceil_s = s_max.saturating_sub(res_s);
            if ceil_s < min_bytes {
                let used_s: u64 = entries
                    .iter()
                    .filter(|e| e.store == store)
                    .map(|e| e.allocated_bytes)
                    .sum();
                let (pinned_bytes, pinned_count, reclaimable_bytes) =
                    summarize_scope(&entries, |e| e.store == store);
                return Err(self.make_budget_exceeded_err(
                    "store",
                    store,
                    project_id,
                    min_bytes,
                    used_s,
                    res_s,
                    s_max,
                    pinned_bytes,
                    pinned_count,
                    reclaimable_bytes,
                    "insufficient remaining per-store cache headroom for build",
                ));
            }
            target = target.min(ceil_s);
        }
        if let Some(g_max) = budgets.global_max_bytes {
            let ceil_g = g_max.saturating_sub(res_g);
            if ceil_g < min_bytes {
                let used_g: u64 = entries.iter().map(|e| e.allocated_bytes).sum();
                let (pinned_bytes, pinned_count, reclaimable_bytes) =
                    summarize_scope(&entries, |_| true);
                return Err(self.make_budget_exceeded_err(
                    "global",
                    store,
                    project_id,
                    min_bytes,
                    used_g,
                    res_g,
                    g_max,
                    pinned_bytes,
                    pinned_count,
                    reclaimable_bytes,
                    "insufficient remaining global cache headroom for build",
                ));
            }
            target = target.min(ceil_g);
        }

        let mut sim_entries = entries.clone();
        let mut sim_planned = BTreeSet::new();
        if let Some(pid) = project_id {
            if let Some(p_max) = budgets.project_budget_bytes(pid) {
                let used_p: u64 = sim_entries
                    .iter()
                    .filter(|e| e.project_id.as_ref() == Some(pid))
                    .map(|e| e.allocated_bytes)
                    .sum();
                let needed = used_p
                    .saturating_add(res_p)
                    .saturating_add(target)
                    .saturating_sub(p_max);
                if needed > 0 {
                    let _ = self.evict_to_free_tracking(
                        &mut sim_entries,
                        needed,
                        |e| e.project_id.as_ref() == Some(pid),
                        true,
                        &mut sim_planned,
                    );
                }
                let used_p_after: u64 = sim_entries
                    .iter()
                    .filter(|e| e.project_id.as_ref() == Some(pid))
                    .map(|e| e.allocated_bytes)
                    .sum();
                let rem_p = p_max.saturating_sub(used_p_after.saturating_add(res_p));
                if rem_p < min_bytes {
                    let orig_used_p: u64 = entries
                        .iter()
                        .filter(|e| e.project_id.as_ref() == Some(pid))
                        .map(|e| e.allocated_bytes)
                        .sum();
                    let (pinned_bytes, pinned_count, reclaimable_bytes) =
                        summarize_scope(&entries, |e| e.project_id.as_ref() == Some(pid));
                    return Err(self.make_budget_exceeded_err(
                        "project",
                        store,
                        project_id,
                        min_bytes,
                        orig_used_p,
                        res_p,
                        p_max,
                        pinned_bytes,
                        pinned_count,
                        reclaimable_bytes,
                        "insufficient remaining per-project cache headroom for build",
                    ));
                }
                target = target.min(rem_p);
            }
        }
        if let Some(s_max) = budgets.store_budget_bytes(store) {
            let used_s: u64 = sim_entries
                .iter()
                .filter(|e| e.store == store)
                .map(|e| e.allocated_bytes)
                .sum();
            let needed = used_s
                .saturating_add(res_s)
                .saturating_add(target)
                .saturating_sub(s_max);
            if needed > 0 {
                let _ = self.evict_to_free_tracking(
                    &mut sim_entries,
                    needed,
                    |e| e.store == store,
                    true,
                    &mut sim_planned,
                );
            }
            let used_s_after: u64 = sim_entries
                .iter()
                .filter(|e| e.store == store)
                .map(|e| e.allocated_bytes)
                .sum();
            let rem_s = s_max.saturating_sub(used_s_after.saturating_add(res_s));
            if rem_s < min_bytes {
                let orig_used_s: u64 = entries
                    .iter()
                    .filter(|e| e.store == store)
                    .map(|e| e.allocated_bytes)
                    .sum();
                let (pinned_bytes, pinned_count, reclaimable_bytes) =
                    summarize_scope(&entries, |e| e.store == store);
                return Err(self.make_budget_exceeded_err(
                    "store",
                    store,
                    project_id,
                    min_bytes,
                    orig_used_s,
                    res_s,
                    s_max,
                    pinned_bytes,
                    pinned_count,
                    reclaimable_bytes,
                    "insufficient remaining per-store cache headroom for build",
                ));
            }
            target = target.min(rem_s);
        }
        if let Some(g_max) = budgets.global_max_bytes {
            let used_g: u64 = sim_entries.iter().map(|e| e.allocated_bytes).sum();
            let needed = used_g
                .saturating_add(res_g)
                .saturating_add(target)
                .saturating_sub(g_max);
            if needed > 0 {
                let _ = self.evict_to_free_tracking(
                    &mut sim_entries,
                    needed,
                    |_| true,
                    true,
                    &mut sim_planned,
                );
            }
            let used_g_after: u64 = sim_entries.iter().map(|e| e.allocated_bytes).sum();
            let rem_g = g_max.saturating_sub(used_g_after.saturating_add(res_g));
            if rem_g < min_bytes {
                let orig_used_g: u64 = entries.iter().map(|e| e.allocated_bytes).sum();
                let (pinned_bytes, pinned_count, reclaimable_bytes) =
                    summarize_scope(&entries, |_| true);
                return Err(self.make_budget_exceeded_err(
                    "global",
                    store,
                    project_id,
                    min_bytes,
                    orig_used_g,
                    res_g,
                    g_max,
                    pinned_bytes,
                    pinned_count,
                    reclaimable_bytes,
                    "insufficient remaining global cache headroom for build",
                ));
            }
            target = target.min(rem_g);
        }

        // Phase 2: Perform real eviction ONLY up to the cross-scope achievable `target`,
        // tightening `target` after each scope in case a concurrent entry lock reduced
        // actual reclamation.
        if let Some(pid) = project_id {
            if let Some(p_max) = budgets.project_budget_bytes(pid) {
                let used_p: u64 = entries
                    .iter()
                    .filter(|e| e.project_id.as_ref() == Some(pid))
                    .map(|e| e.allocated_bytes)
                    .sum();
                let needed = used_p
                    .saturating_add(res_p)
                    .saturating_add(target)
                    .saturating_sub(p_max);
                if needed > 0 {
                    let _ = self.evict_to_free(
                        &mut entries,
                        needed,
                        |e| e.project_id.as_ref() == Some(pid),
                        false,
                    );
                }
                let used_p_after: u64 = entries
                    .iter()
                    .filter(|e| e.project_id.as_ref() == Some(pid))
                    .map(|e| e.allocated_bytes)
                    .sum();
                target = target.min(p_max.saturating_sub(used_p_after.saturating_add(res_p)));
            }
        }
        if let Some(s_max) = budgets.store_budget_bytes(store) {
            let used_s: u64 = entries
                .iter()
                .filter(|e| e.store == store)
                .map(|e| e.allocated_bytes)
                .sum();
            let needed = used_s
                .saturating_add(res_s)
                .saturating_add(target)
                .saturating_sub(s_max);
            if needed > 0 {
                let _ = self.evict_to_free(&mut entries, needed, |e| e.store == store, false);
            }
            let used_s_after: u64 = entries
                .iter()
                .filter(|e| e.store == store)
                .map(|e| e.allocated_bytes)
                .sum();
            target = target.min(s_max.saturating_sub(used_s_after.saturating_add(res_s)));
        }
        if let Some(g_max) = budgets.global_max_bytes {
            let used_g: u64 = entries.iter().map(|e| e.allocated_bytes).sum();
            let needed = used_g
                .saturating_add(res_g)
                .saturating_add(target)
                .saturating_sub(g_max);
            if needed > 0 {
                let _ = self.evict_to_free(&mut entries, needed, |_| true, false);
            }
            let used_g_after: u64 = entries.iter().map(|e| e.allocated_bytes).sum();
            target = target.min(g_max.saturating_sub(used_g_after.saturating_add(res_g)));
        }

        let live_keys = Self::collect_live_lru_keys(&entries);
        let _ = self.reap_abandoned_governance_metadata(&gov_lock, Some(&live_keys));

        // Compute exact available headroom across all configured scopes.
        let mut avail = target;
        if let Some(pid) = project_id {
            if let Some(p_max) = budgets.project_budget_bytes(pid) {
                let used_p: u64 = entries
                    .iter()
                    .filter(|e| e.project_id.as_ref() == Some(pid))
                    .map(|e| e.allocated_bytes)
                    .sum();
                let rem = p_max.saturating_sub(used_p.saturating_add(res_p));
                if rem < min_bytes {
                    let (pinned_bytes, pinned_count, reclaimable_bytes) =
                        summarize_scope(&entries, |e| e.project_id.as_ref() == Some(pid));
                    return Err(self.make_budget_exceeded_err(
                        "project",
                        store,
                        project_id,
                        min_bytes,
                        used_p,
                        res_p,
                        p_max,
                        pinned_bytes,
                        pinned_count,
                        reclaimable_bytes,
                        "insufficient remaining per-project cache headroom for build",
                    ));
                }
                avail = avail.min(rem);
            }
        }
        if let Some(s_max) = budgets.store_budget_bytes(store) {
            let used_s: u64 = entries
                .iter()
                .filter(|e| e.store == store)
                .map(|e| e.allocated_bytes)
                .sum();
            let rem = s_max.saturating_sub(used_s.saturating_add(res_s));
            if rem < min_bytes {
                let (pinned_bytes, pinned_count, reclaimable_bytes) =
                    summarize_scope(&entries, |e| e.store == store);
                return Err(self.make_budget_exceeded_err(
                    "store",
                    store,
                    project_id,
                    min_bytes,
                    used_s,
                    res_s,
                    s_max,
                    pinned_bytes,
                    pinned_count,
                    reclaimable_bytes,
                    "insufficient remaining per-store cache headroom for build",
                ));
            }
            avail = avail.min(rem);
        }
        if let Some(g_max) = budgets.global_max_bytes {
            let used_g: u64 = entries.iter().map(|e| e.allocated_bytes).sum();
            let rem = g_max.saturating_sub(used_g.saturating_add(res_g));
            if rem < min_bytes {
                let (pinned_bytes, pinned_count, reclaimable_bytes) =
                    summarize_scope(&entries, |_| true);
                return Err(self.make_budget_exceeded_err(
                    "global",
                    store,
                    project_id,
                    min_bytes,
                    used_g,
                    res_g,
                    g_max,
                    pinned_bytes,
                    pinned_count,
                    reclaimable_bytes,
                    "insufficient remaining global cache headroom for build",
                ));
            }
            avail = avail.min(rem);
        }

        self.create_reservation_record_locked(&gov_lock, store, project_id, avail, holder_kind)
    }

    fn create_reservation_record_locked(
        &self,
        _gov_lock: &File,
        store: RustCacheStoreKind,
        project_id: Option<&ProjectId>,
        reserved_bytes: u64,
        holder_kind: &str,
    ) -> Result<BudgetReservationGuard, ApiError> {
        ensure_private_dir(&self.reservations_dir)?;
        let res_id = format!("res_{}", next_unique_token());
        let res_path = self.reservations_dir.join(format!("{res_id}.res"));
        let mut res_file = OpenOptions::new()
            .create_new(true)
            .read(true)
            .write(true)
            .mode(0o600)
            .open(&res_path)
            .map_err(|e| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to create cache budget reservation: {e}"),
                )
            })?;
        flock_blocking(&res_file, true).map_err(|e| {
            let _ = fs::remove_file(&res_path);
            ApiError::new(
                ErrorCode::Internal,
                format!("failed to lock cache budget reservation: {e}"),
            )
        })?;
        let record = ReservationRecord {
            reservation_id: res_id.clone(),
            store,
            project_id: project_id.cloned(),
            reserved_bytes,
            holder_kind: holder_kind.to_string(),
            pid: std::process::id(),
            created_at_unix_secs: now_unix_secs(),
        };
        let encoded = serde_json::to_vec(&record)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("encode reservation: {e}")))?;
        res_file
            .write_all(&encoded)
            .and_then(|_| res_file.flush())
            .map_err(|e| {
                let _ = fs::remove_file(&res_path);
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to write cache reservation: {e}"),
                )
            })?;

        Ok(BudgetReservationGuard {
            reservation_id: res_id,
            reserved_bytes,
            res_file: Some(res_file),
            res_path,
            committed: false,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn make_budget_exceeded_err(
        &self,
        scope: &str,
        store: RustCacheStoreKind,
        project_id: Option<&ProjectId>,
        requested_bytes: u64,
        current_allocated_bytes: u64,
        active_reserved_bytes: u64,
        budget_limit_bytes: u64,
        pinned_bytes: u64,
        pinned_count: u32,
        reclaimable_bytes: u64,
        explanation: &str,
    ) -> ApiError {
        let mut msg = format!(
            "Rust cache {scope} budget exceeded for store '{store}': requested {requested_bytes} B, allocated {current_allocated_bytes} B, reserved {active_reserved_bytes} B, limit {budget_limit_bytes} B ({pinned_count} pinned entry(ies) holding {pinned_bytes} B, {reclaimable_bytes} B reclaimable): {explanation}"
        );
        if let Some(pid) = project_id {
            msg.push_str(&format!(" [project={pid}]"));
        }
        let mut err = ApiError::new(ErrorCode::ResourceLimitExceeded, msg)
            .with_detail("reason", "cache_budget_exceeded")
            .with_detail("budget_scope", scope)
            .with_detail("store", store.to_string())
            .with_detail("requested_bytes", requested_bytes.to_string())
            .with_detail("current_allocated_bytes", current_allocated_bytes.to_string())
            .with_detail("active_reserved_bytes", active_reserved_bytes.to_string())
            .with_detail("budget_limit_bytes", budget_limit_bytes.to_string())
            .with_detail("pinned_bytes", pinned_bytes.to_string())
            .with_detail("pinned_count", pinned_count.to_string())
            .with_detail("reclaimable_bytes", reclaimable_bytes.to_string())
            .with_detail(
                "action",
                "stop/delete unused environments or release active leases, run `mitibox cache status` and `mitibox cache cleanup`, or raise the cache budget",
            );
        if let Some(pid) = project_id {
            err = err.with_detail("project_id", pid.as_str());
        }
        err
    }

    /// Evict unpinned entries matching `predicate` in deterministic priority order:
    /// 1. Incomplete writes & orphan blobs
    /// 2. Corrupt entries
    /// 3. Version-mismatched entries
    /// 4. Valid inactive entries oldest-first (LRU), tie-broken by `(store, entry_id)`
    ///
    /// Stops once `target_free_bytes` have been reclaimed (or when all eligible entries are tried).
    fn evict_to_free(
        &self,
        entries: &mut Vec<ScannedEntry>,
        target_free_bytes: u64,
        predicate: impl Fn(&ScannedEntry) -> bool,
        dry_run: bool,
    ) -> EvictionRunResult {
        let mut ignored = BTreeSet::new();
        self.evict_to_free_tracking(entries, target_free_bytes, predicate, dry_run, &mut ignored)
    }

    fn evict_to_free_tracking(
        &self,
        entries: &mut Vec<ScannedEntry>,
        target_free_bytes: u64,
        predicate: impl Fn(&ScannedEntry) -> bool,
        dry_run: bool,
        planned_actions: &mut BTreeSet<String>,
    ) -> EvictionRunResult {
        let mut res = EvictionRunResult::default();
        if target_free_bytes == 0 {
            return res;
        }

        // Collect candidate indices matching predicate.
        let mut indices: Vec<usize> = entries
            .iter()
            .enumerate()
            .filter(|(_, e)| predicate(e))
            .map(|(i, _)| i)
            .collect();

        // Sort by eviction priority: Incomplete(0) -> Corrupt(1) -> VersionMismatch(2) -> Valid(3),
        // then oldest last_used_unix_secs first, then (store, entry_id).
        indices.sort_by(|&a, &b| {
            let ea = &entries[a];
            let eb = &entries[b];
            eviction_priority(ea.health)
                .cmp(&eviction_priority(eb.health))
                .then_with(|| ea.last_used_unix_secs.cmp(&eb.last_used_unix_secs))
                .then_with(|| ea.store.cmp(&eb.store))
                .then_with(|| ea.entry_id.cmp(&eb.entry_id))
        });

        let mut removed_indices = BTreeSet::new();

        for idx in indices {
            if res.reclaimed_allocated_bytes >= target_free_bytes {
                break;
            }
            let remaining_need = target_free_bytes.saturating_sub(res.reclaimed_allocated_bytes);
            let e_store = entries[idx].store;
            let e_is_incomplete = entries[idx].is_incomplete_artifact;
            let e_ns_pinned = entries[idx].ns_level_pinned;
            let e_pinned = entries[idx].pinned;
            let e_alloc = entries[idx].allocated_bytes;
            let e_health = entries[idx].health;

            // For compiler cache namespaces that are NOT namespace-pinned AND are Valid, support
            // fine-grained action-level LRU eviction when either (a) individual actions inside the
            // namespace are pinned (so we still reclaim unpinned sibling actions + orphan blobs!),
            // or (b) partial eviction is enough to satisfy `remaining_need`. Corrupt namespaces
            // must NEVER enter fine-grained action eviction.
            if e_store == RustCacheStoreKind::CompilerCache
                && !e_is_incomplete
                && !e_ns_pinned
                && e_health == RustCacheEntryHealth::Valid
                && (e_pinned || remaining_need < e_alloc)
            {
                let (
                    act_reclaimed_log,
                    act_reclaimed_alloc,
                    act_reclaimed_list,
                    act_skipped_list,
                    ns_now_empty,
                ) = self.evict_unpinned_actions_in_namespace(
                    &entries[idx],
                    remaining_need,
                    dry_run,
                    planned_actions,
                );
                res.reclaimed_logical_bytes = res
                    .reclaimed_logical_bytes
                    .saturating_add(act_reclaimed_log);
                res.reclaimed_allocated_bytes = res
                    .reclaimed_allocated_bytes
                    .saturating_add(act_reclaimed_alloc);
                res.reclaimed.extend(act_reclaimed_list);
                res.skipped.extend(act_skipped_list);
                entries[idx].logical_bytes = entries[idx]
                    .logical_bytes
                    .saturating_sub(act_reclaimed_log);
                entries[idx].allocated_bytes = entries[idx]
                    .allocated_bytes
                    .saturating_sub(act_reclaimed_alloc);
                if ns_now_empty && !e_pinned {
                    // Require whole-namespace eviction lock (BOTH ns.lock AND ns.actions.lock)
                    // before removing the residual namespace directory!
                    if let Ok(Some(ev_lock)) = self.try_acquire_eviction_lock(
                        entries[idx].store,
                        &entries[idx].entry_id,
                        dry_run,
                    ) {
                        let residual_log = entries[idx].logical_bytes;
                        let residual_alloc = entries[idx].allocated_bytes;
                        let removed_ok = if dry_run {
                            true
                        } else {
                            safe_remove_store_child(
                                &self.state_dir,
                                store_root_components(entries[idx].store),
                                &entries[idx].dir_name,
                            )
                            .is_ok()
                        };
                        if removed_ok {
                            if !dry_run {
                                self.remove_lru_file(entries[idx].store, &entries[idx].entry_id);
                            }
                            res.reclaimed_logical_bytes =
                                res.reclaimed_logical_bytes.saturating_add(residual_log);
                            res.reclaimed_allocated_bytes =
                                res.reclaimed_allocated_bytes.saturating_add(residual_alloc);
                            entries[idx].logical_bytes = 0;
                            entries[idx].allocated_bytes = 0;
                            removed_indices.insert(idx);
                        }
                        drop(ev_lock);
                    }
                }
                continue;
            }

            let e = &entries[idx];
            if e.pinned {
                res.skipped.push(RustCacheSkippedEntry {
                    store: e.store,
                    entry_id: e.entry_id.clone(),
                    project_id: e.project_id.clone(),
                    allocated_bytes: e.allocated_bytes,
                    pin_reasons: e.pin_reasons.clone(),
                });
                continue;
            }
            // Re-verify live kernel flock before removing (including `.actions.lock` for compiler
            // cache namespaces so a newly acquired action pin blocks whole-namespace deletion!).
            let ev_lock = match self.try_acquire_eviction_lock(e.store, &e.entry_id, dry_run) {
                Ok(Some(lock)) => lock,
                Ok(None) => {
                    let (_, live_reasons, _) =
                        self.inspect_live_lease(e.store, &e.entry_id, false);
                    res.skipped.push(RustCacheSkippedEntry {
                        store: e.store,
                        entry_id: e.entry_id.clone(),
                        project_id: e.project_id.clone(),
                        allocated_bytes: e.allocated_bytes,
                        pin_reasons: if live_reasons.is_empty() {
                            vec!["active_lease".to_string()]
                        } else {
                            live_reasons
                        },
                    });
                    continue;
                }
                Err(_) => continue,
            };

            // A clone can start and publish its retained pin between the inventory
            // scan and this lock. Recheck durable ownership while new clones are
            // excluded, including for offline cleanup and budget-driven eviction.
            if e.store == RustCacheStoreKind::WarmSeeds && !e.is_incomplete_artifact {
                let (pins, uncertain) = self.collect_environment_pins(&[]);
                let mut reasons: Vec<_> = pins.iter()
                    .filter(|p| p.warm_seed_id.as_deref() == Some(e.entry_id.as_str()))
                    .map(|p| format!("{}:{}", p.state_label, p.env_id))
                    .collect();
                if uncertain {
                    reasons.push("unreadable_environment_ownership_state".to_string());
                }
                if !reasons.is_empty() {
                    res.skipped.push(RustCacheSkippedEntry {
                        store: e.store,
                        entry_id: e.entry_id.clone(),
                        project_id: e.project_id.clone(),
                        allocated_bytes: e.allocated_bytes,
                        pin_reasons: reasons,
                    });
                    continue;
                }
            }
            let reason = match e.health {
                RustCacheEntryHealth::Incomplete => "incomplete_write_reclaimed",
                RustCacheEntryHealth::Corrupt => "corrupt_entry_reclaimed",
                RustCacheEntryHealth::VersionMismatch => "version_mismatch_reclaimed",
                RustCacheEntryHealth::Valid => "lru_inactive_eviction",
            };

            if !dry_run {
                if safe_remove_store_child(
                    &self.state_dir,
                    store_root_components(e.store),
                    &e.dir_name,
                )
                .is_err()
                {
                    drop(ev_lock);
                    continue;
                }
                self.remove_lru_file(e.store, &e.entry_id);
                if e.store == RustCacheStoreKind::CompilerCache {
                    for ak in &e.live_action_keys {
                        self.remove_lru_file(
                            RustCacheStoreKind::CompilerCache,
                            &format!("{}:{ak}", e.entry_id),
                        );
                    }
                }
            }
            drop(ev_lock);

            if e.is_incomplete_artifact {
                res.reclaimed_incomplete_writes += 1;
            }
            res.reclaimed_logical_bytes = res
                .reclaimed_logical_bytes
                .saturating_add(e.logical_bytes);
            res.reclaimed_allocated_bytes = res
                .reclaimed_allocated_bytes
                .saturating_add(e.allocated_bytes);
            res.reclaimed.push(RustCacheReclaimedEntry {
                store: e.store,
                entry_id: e.entry_id.clone(),
                project_id: e.project_id.clone(),
                health: e.health,
                logical_bytes: e.logical_bytes,
                allocated_bytes: e.allocated_bytes,
                reason: reason.to_string(),
            });
            removed_indices.insert(idx);
        }

        if !removed_indices.is_empty() {
            let mut idx = 0usize;
            entries.retain(|_| {
                let keep = !removed_indices.contains(&idx);
                idx += 1;
                keep
            });
        }

        res
    }

    /// Evict oldest unpinned individual actions and newly unreferenced blobs inside a verified
    /// compiler cache namespace that has no namespace-level pin. Protects action-level pinned
    /// entries and their referenced blobs, validates every action via `inspect_signed_action_bytes`
    /// and every blob name via `is_lower_hex_64`, and never credits failed removals.
    #[allow(clippy::type_complexity)]
    fn evict_unpinned_actions_in_namespace(
        &self,
        ns_entry: &ScannedEntry,
        target_free_bytes: u64,
        dry_run: bool,
        planned_actions: &mut BTreeSet<String>,
    ) -> (
        u64,
        u64,
        Vec<RustCacheReclaimedEntry>,
        Vec<RustCacheSkippedEntry>,
        bool,
    ) {
        let mut reclaimed_log = 0u64;
        let mut reclaimed_alloc = 0u64;
        let mut reclaimed_list = Vec::new();
        let mut skipped_list = Vec::new();

        // Verify namespace, actions, and blobs directories are non-symlink owned dirs.
        let Ok(Some(actions_dir)) = verify_non_symlink_owned_dir(
            &self.state_dir,
            &["rust-cache", "namespaces", &ns_entry.dir_name, "actions"],
        ) else {
            return (0, 0, reclaimed_list, skipped_list, false);
        };
        let Ok(Some(blobs_dir)) = verify_non_symlink_owned_dir(
            &self.state_dir,
            &["rust-cache", "namespaces", &ns_entry.dir_name, "blobs"],
        ) else {
            return (0, 0, reclaimed_list, skipped_list, false);
        };

        // Acquire ONLY the namespace-level lock (not `.actions.lock`) so unpinned sibling actions
        // can still be reclaimed while another action holds an action-level lease.
        let Ok(Some(_ns_ev_lock)) =
            self.try_acquire_ns_only_eviction_lock(&ns_entry.entry_id, dry_run)
        else {
            let (_, live_reasons, _) =
                self.inspect_live_lease(RustCacheStoreKind::CompilerCache, &ns_entry.entry_id, false);
            skipped_list.push(RustCacheSkippedEntry {
                store: RustCacheStoreKind::CompilerCache,
                entry_id: ns_entry.entry_id.clone(),
                project_id: ns_entry.project_id.clone(),
                allocated_bytes: ns_entry.allocated_bytes,
                pin_reasons: if live_reasons.is_empty() {
                    vec!["active_lease".to_string()]
                } else {
                    live_reasons
                },
            });
            return (0, 0, reclaimed_list, skipped_list, false);
        };

        let auth_key = self.load_compiler_auth_key();
        let expected_ver = self.expected_version(RustCacheStoreKind::CompilerCache);
        let mut action_items: Vec<(String, String, u64, u64, u64, BTreeSet<String>)> = Vec::new();
        if let Ok(rd) = fs::read_dir(&actions_dir) {
            for ent in rd.flatten() {
                let fname = ent.file_name();
                let Some(name_str) = fname.to_str() else {
                    continue;
                };
                if name_str.starts_with('.') {
                    continue;
                }
                let Some(action_key) = name_str.strip_suffix(".json") else {
                    continue;
                };
                if !is_lower_hex_64(action_key) {
                    continue;
                }
                let lease_key = format!("{}:{action_key}", ns_entry.entry_id);
                if planned_actions.contains(&lease_key) {
                    continue;
                }
                let p = ent.path();
                let Ok(meta) = fs::symlink_metadata(&p) else {
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_file() {
                    continue;
                }
                let Some(bytes) = read_regular_nofollow_small(&p, 32 * 1024 * 1024) else {
                    continue;
                };
                let Some(payload) = inspect_signed_action_bytes(auth_key.as_ref(), &bytes) else {
                    continue;
                };
                if !payload.hmac_valid
                    || payload.namespace_id != ns_entry.entry_id
                    || payload.schema_version != expected_ver
                    || payload.action_key != action_key
                {
                    continue;
                }
                // Deduplicate artifact digests within an action so preview and execution count
                // each shared blob at most once!
                let blobs: BTreeSet<String> = payload
                    .artifacts
                    .into_iter()
                    .map(|(sha, _)| sha)
                    .filter(|sha| is_lower_hex_64(sha))
                    .collect();
                let mtime = meta.mtime().max(0) as u64;
                let lru = self.read_lru_secs(
                    RustCacheStoreKind::CompilerCache,
                    &lease_key,
                    mtime,
                );
                action_items.push((
                    action_key.to_string(),
                    name_str.to_string(),
                    lru,
                    meta.len(),
                    meta.blocks().saturating_mul(512),
                    blobs,
                ));
            }
        }
        // Sort oldest LRU first, deterministic tie-break on action_key.
        action_items.sort_by(|a, b| a.2.cmp(&b.2).then_with(|| a.0.cmp(&b.0)));

        let mut remaining_actions: Vec<usize> = (0..action_items.len()).collect();
        let mut total_remaining_count = action_items.len();

        for (idx, (action_key, action_filename, _lru, alog, aalloc, _blobs)) in
            action_items.iter().enumerate()
        {
            if reclaimed_alloc >= target_free_bytes {
                break;
            }
            let lease_id = format!("{}:{action_key}", ns_entry.entry_id);
            let Ok(Some(_act_lock)) =
                self.try_acquire_eviction_lock(RustCacheStoreKind::CompilerCache, &lease_id, dry_run)
            else {
                let (_, act_reasons, _) =
                    self.inspect_live_lease(RustCacheStoreKind::CompilerCache, &lease_id, false);
                skipped_list.push(RustCacheSkippedEntry {
                    store: RustCacheStoreKind::CompilerCache,
                    entry_id: lease_id,
                    project_id: ns_entry.project_id.clone(),
                    allocated_bytes: *aalloc,
                    pin_reasons: if act_reasons.is_empty() {
                        vec!["active_lease".to_string()]
                    } else {
                        act_reasons
                    },
                });
                continue;
            };

            if !dry_run {
                let removed = safe_remove_verified_file(
                    &self.state_dir,
                    &["rust-cache", "namespaces", &ns_entry.dir_name, "actions"],
                    action_filename,
                );
                if !matches!(removed, Ok(true)) {
                    continue;
                }
                self.remove_lru_file(RustCacheStoreKind::CompilerCache, &lease_id);
            }
            planned_actions.insert(lease_id.clone());
            total_remaining_count = total_remaining_count.saturating_sub(1);

            // Compute validated blobs newly unreferenced by remaining actions.
            remaining_actions.retain(|i| *i != idx);
            let mut still_referenced = BTreeSet::new();
            for &rem_i in &remaining_actions {
                for b in &action_items[rem_i].5 {
                    still_referenced.insert(b.as_str());
                }
            }

            let mut freed_log = *alog;
            let mut freed_alloc = *aalloc;
            for b in &action_items[idx].5 {
                if !is_lower_hex_64(b) || still_referenced.contains(b.as_str()) {
                    continue;
                }
                let bpath = blobs_dir.join(b);
                if let Ok(bm) = fs::symlink_metadata(&bpath) {
                    if bm.is_file() && !bm.file_type().is_symlink() {
                        let bl = bm.len();
                        let ba = bm.blocks().saturating_mul(512);
                        let blob_removed = dry_run
                            || matches!(
                                safe_remove_verified_file(
                                    &self.state_dir,
                                    &["rust-cache", "namespaces", &ns_entry.dir_name, "blobs"],
                                    b,
                                ),
                                Ok(true)
                            );
                        if blob_removed {
                            freed_log = freed_log.saturating_add(bl);
                            freed_alloc = freed_alloc.saturating_add(ba);
                        }
                    }
                }
            }

            reclaimed_log = reclaimed_log.saturating_add(freed_log);
            reclaimed_alloc = reclaimed_alloc.saturating_add(freed_alloc);
            reclaimed_list.push(RustCacheReclaimedEntry {
                store: RustCacheStoreKind::CompilerCache,
                entry_id: lease_id,
                project_id: ns_entry.project_id.clone(),
                health: RustCacheEntryHealth::Valid,
                logical_bytes: freed_log,
                allocated_bytes: freed_alloc,
                reason: "lru_inactive_action_eviction".to_string(),
            });
        }

        (
            reclaimed_log,
            reclaimed_alloc,
            reclaimed_list,
            skipped_list,
            total_remaining_count == 0,
        )
    }

    /// Compute full bounded cache status across all three stores (or filtered by store/project),
    /// with optional entry pagination and hard wire-size bounding so responses always fit inside
    /// `mitibox_protocol::MAX_FRAME_PAYLOAD_BYTES`.
    pub fn status(
        &self,
        req: &RustCacheStatusRequest,
        env_pins: &[EnvironmentCachePin],
        reuse_overlay: Option<RustCacheReuseSummary>,
    ) -> Result<RustCacheStatusReport, ApiError> {
        let budgets = self.effective_budgets()?;
        let fs_type = probe_filesystem_type(&self.state_dir)
            .unwrap_or_else(|_| "unknown".to_string());
        let (active_res, _) = self.scan_reservations(false);
        let (entries, _, _) = self.scan_all_entries(env_pins, false);
        let telemetry = self.load_telemetry();

        let mut reuse = reuse_overlay.unwrap_or_default();
        reuse.budget_refusals = reuse
            .budget_refusals
            .saturating_add(telemetry.budget_refusals);
        reuse.budget_bypasses = reuse
            .budget_bypasses
            .saturating_add(telemetry.budget_bypasses);
        for (k, v) in telemetry.fallback_reasons {
            *reuse.fallback_reasons.entry(k).or_insert(0) += v;
        }

        let offset = req.offset.unwrap_or(0) as usize;
        let max_per_store = req.max_entries_per_store.map(|m| m as usize);

        let mut stores = Vec::new();
        let mut total_logical = 0u64;
        let mut total_allocated = 0u64;
        let mut total_reserved = 0u64;
        let mut total_reclaimable = 0u64;
        let mut total_pinned = 0u64;

        let mut project_map: BTreeMap<ProjectId, RustCacheProjectUsage> = BTreeMap::new();

        for &store_kind in RustCacheStoreKind::ALL {
            if req.store.is_some_and(|s| s != store_kind) {
                continue;
            }
            let disabled = budgets.is_store_disabled(store_kind);
            let mut st = RustCacheStoreStatus {
                store: store_kind,
                schema_version: self.expected_version(store_kind),
                enabled: !disabled,
                disabled_reason: disabled
                    .then(|| format!("store '{store_kind}' disabled by host budget configuration")),
                trust_rule: store_trust_rule(store_kind).to_string(),
                invalidation_rules: store_invalidation_rules(store_kind),
                budget_bytes: budgets.store_budget_bytes(store_kind),
                logical_bytes: 0,
                allocated_bytes: 0,
                reserved_bytes: 0,
                reclaimable_allocated_bytes: 0,
                pinned_allocated_bytes: 0,
                entry_count: 0,
                pinned_entry_count: 0,
                corrupt_entry_count: 0,
                version_mismatch_count: 0,
                incomplete_write_count: 0,
                entries: Vec::new(),
                entries_truncated: false,
                omitted_entry_count: 0,
            };

            for r in &active_res {
                if r.store != store_kind {
                    continue;
                }
                if req.project_id.is_some() && r.project_id != req.project_id {
                    continue;
                }
                st.reserved_bytes = st.reserved_bytes.saturating_add(r.reserved_bytes);
                if let Some(ref pid) = r.project_id {
                    let pu = project_map
                        .entry(pid.clone())
                        .or_insert_with(|| RustCacheProjectUsage {
                            project_id: pid.clone(),
                            budget_bytes: budgets.project_budget_bytes(pid),
                            logical_bytes: 0,
                            allocated_bytes: 0,
                            reserved_bytes: 0,
                            reclaimable_allocated_bytes: 0,
                            pinned_allocated_bytes: 0,
                            entry_count: 0,
                        });
                    pu.reserved_bytes = pu.reserved_bytes.saturating_add(r.reserved_bytes);
                }
            }

            let mut all_store_entries = Vec::new();
            for e in &entries {
                if e.store != store_kind {
                    continue;
                }
                if req.project_id.is_some() && e.project_id != req.project_id {
                    continue;
                }
                st.entry_count += 1;
                st.logical_bytes = st.logical_bytes.saturating_add(e.logical_bytes);
                st.allocated_bytes = st.allocated_bytes.saturating_add(e.allocated_bytes);
                if e.pinned {
                    st.pinned_entry_count += 1;
                    st.pinned_allocated_bytes =
                        st.pinned_allocated_bytes.saturating_add(e.allocated_bytes);
                } else {
                    st.reclaimable_allocated_bytes = st
                        .reclaimable_allocated_bytes
                        .saturating_add(e.allocated_bytes);
                }
                match e.health {
                    RustCacheEntryHealth::Corrupt => st.corrupt_entry_count += 1,
                    RustCacheEntryHealth::VersionMismatch => st.version_mismatch_count += 1,
                    RustCacheEntryHealth::Incomplete => st.incomplete_write_count += 1,
                    RustCacheEntryHealth::Valid => {}
                }

                if let Some(ref pid) = e.project_id {
                    let pu = project_map
                        .entry(pid.clone())
                        .or_insert_with(|| RustCacheProjectUsage {
                            project_id: pid.clone(),
                            budget_bytes: budgets.project_budget_bytes(pid),
                            logical_bytes: 0,
                            allocated_bytes: 0,
                            reserved_bytes: 0,
                            reclaimable_allocated_bytes: 0,
                            pinned_allocated_bytes: 0,
                            entry_count: 0,
                        });
                    pu.entry_count += 1;
                    pu.logical_bytes = pu.logical_bytes.saturating_add(e.logical_bytes);
                    pu.allocated_bytes = pu.allocated_bytes.saturating_add(e.allocated_bytes);
                    if e.pinned {
                        pu.pinned_allocated_bytes =
                            pu.pinned_allocated_bytes.saturating_add(e.allocated_bytes);
                    } else {
                        pu.reclaimable_allocated_bytes = pu
                            .reclaimable_allocated_bytes
                            .saturating_add(e.allocated_bytes);
                    }
                }

                all_store_entries.push(RustCacheEntrySummary {
                    store: e.store,
                    entry_id: e.entry_id.clone(),
                    project_id: e.project_id.clone(),
                    trust_boundary: e.trust_boundary.clone(),
                    schema_version: e.schema_version,
                    health: e.health,
                    health_detail: e.health_detail.clone(),
                    logical_bytes: e.logical_bytes,
                    allocated_bytes: e.allocated_bytes,
                    last_used_unix_secs: e.last_used_unix_secs,
                    pinned: e.pinned,
                    pin_reasons: e.pin_reasons.clone(),
                    reclaimable: !e.pinned,
                });
            }

            let total_for_store = all_store_entries.len();
            let sliced: Vec<RustCacheEntrySummary> = if offset >= total_for_store {
                Vec::new()
            } else {
                let rest = all_store_entries.into_iter().skip(offset);
                match max_per_store {
                    Some(limit) => rest.take(limit).collect(),
                    None => rest.collect(),
                }
            };
            let omitted = total_for_store.saturating_sub(sliced.len());
            if omitted > 0 {
                st.entries_truncated = true;
                st.omitted_entry_count = omitted as u32;
            }
            st.entries = sliced;

            total_logical = total_logical.saturating_add(st.logical_bytes);
            total_allocated = total_allocated.saturating_add(st.allocated_bytes);
            total_reserved = total_reserved.saturating_add(st.reserved_bytes);
            total_reclaimable = total_reclaimable.saturating_add(st.reclaimable_allocated_bytes);
            total_pinned = total_pinned.saturating_add(st.pinned_allocated_bytes);
            stores.push(st);
        }

        let filtered_res: Vec<RustCacheReservationSummary> = active_res
            .into_iter()
            .filter(|r| {
                req.store.map_or(true, |s| r.store == s)
                    && req
                        .project_id
                        .as_ref()
                        .map_or(true, |p| r.project_id.as_ref() == Some(p))
            })
            .collect();

        let initial_truncated = stores.iter().any(|s| s.entries_truncated);
        let mut report = RustCacheStatusReport {
            governance_schema_version: RUST_CACHE_GOVERNANCE_SCHEMA_VERSION,
            backing_filesystem: fs_type.clone(),
            shared_block_accounting_model: shared_block_accounting_summary(&fs_type),
            limits: budgets,
            total_logical_bytes: total_logical,
            total_allocated_bytes: total_allocated,
            total_reserved_bytes: total_reserved,
            reclaimable_allocated_bytes: total_reclaimable,
            pinned_allocated_bytes: total_pinned,
            stores,
            projects: project_map.into_values().collect(),
            reuse_summary: reuse,
            supported_cleanup_modes: RustCacheCleanupMode::ALL.to_vec(),
            active_reservations: filtered_res,
            details_truncated: initial_truncated,
            omitted_project_count: 0,
            omitted_reservation_count: 0,
        };
        bound_status_report_wire_size(&mut report);
        Ok(report)
    }

    /// Execute a safe, bounded cache cleanup operation.
    ///
    /// Never removes pinned entries, private source, or retained environment data. Explains
    /// explicitly in `refusal_reason` whenever nothing is reclaimable or budget pressure remains
    /// due to active pins. Bounds detail lists to fit inside `MAX_FRAME_PAYLOAD_BYTES`.
    pub fn cleanup(
        &self,
        req: &RustCacheCleanupRequest,
        env_pins: &[EnvironmentCachePin],
    ) -> Result<RustCacheCleanupResponse, ApiError> {
        req.validate()?;
        let gov_lock = self.acquire_governance_lock()?;
        let budgets = self.effective_budgets()?;
        let (active_res, _) = self.scan_reservations(!req.dry_run);
        let (mut entries, _, ownership_uncertain) = self.scan_all_entries(env_pins, !req.dry_run);

        let matches_filter = |e: &ScannedEntry| -> bool {
            if let Some(s) = req.store {
                if e.store != s {
                    return false;
                }
            }
            if let Some(ref pid) = req.project_id {
                if e.project_id.as_ref() != Some(pid) {
                    return false;
                }
            }
            if let Some(ref eid) = req.entry_id {
                if &e.entry_id != eid {
                    return false;
                }
            }
            true
        };

        let mut reclaimed_entries = Vec::new();
        let mut skipped_pinned = Vec::new();
        let mut reclaimed_logical = 0u64;
        let mut reclaimed_allocated = 0u64;
        let mut reclaimed_incomplete = 0u32;
        let mut reclaimed_orphan_blobs = 0u32;

        // First handle fine-grained compiler cache orphan blobs & bad files inside mixed
        // unpinned namespaces that ALSO have valid actions (`valid_action_count > 0`). Recompute
        // namespace health afterward so preserved valid actions are NEVER wiped by whole-namespace
        // bad-entry eviction!
        if matches!(
            req.mode,
            RustCacheCleanupMode::CorruptAndIncomplete
                | RustCacheCleanupMode::VersionMismatch
                | RustCacheCleanupMode::InactiveOverBudget
        ) {
            let expected_ver = self.expected_version(RustCacheStoreKind::CompilerCache);
            for e in &mut entries {
                if e.store != RustCacheStoreKind::CompilerCache || !matches_filter(e) {
                    continue;
                }
                if e.is_incomplete_artifact || e.pinned || e.valid_action_count == 0 {
                    continue;
                }
                let has_bad = !e.bad_compiler_files.is_empty() || !e.orphan_blobs.is_empty();
                if !has_bad {
                    continue;
                }
                let Ok(Some(ev_lock)) =
                    self.try_acquire_eviction_lock(e.store, &e.entry_id, req.dry_run)
                else {
                    continue;
                };
                let mut remaining_bad = Vec::new();
                for bf in &e.bad_compiler_files {
                    let should_rm = match req.mode {
                        RustCacheCleanupMode::VersionMismatch => {
                            bf.health == RustCacheEntryHealth::VersionMismatch
                        }
                        _ => true,
                    };
                    if should_rm {
                        let (l, a) = fs::symlink_metadata(&bf.path)
                            .map(|m| (m.len(), m.blocks().saturating_mul(512)))
                            .unwrap_or((0, 0));
                        let removed = req.dry_run
                            || matches!(
                                safe_remove_verified_file(
                                    &self.state_dir,
                                    &["rust-cache", "namespaces", &e.dir_name, bf.subdir],
                                    &bf.filename,
                                ),
                                Ok(true)
                            );
                        if removed {
                            if bf.health == RustCacheEntryHealth::Incomplete {
                                reclaimed_incomplete += 1;
                            }
                            reclaimed_logical = reclaimed_logical.saturating_add(l);
                            reclaimed_allocated = reclaimed_allocated.saturating_add(a);
                            e.logical_bytes = e.logical_bytes.saturating_sub(l);
                            e.allocated_bytes = e.allocated_bytes.saturating_sub(a);
                        } else {
                            remaining_bad.push(bf.clone());
                        }
                    } else {
                        remaining_bad.push(bf.clone());
                    }
                }
                e.bad_compiler_files = remaining_bad;

                if req.mode != RustCacheCleanupMode::VersionMismatch {
                    let mut remaining_orphans = Vec::new();
                    for (bname, bpath) in &e.orphan_blobs {
                        let (l, a) = fs::symlink_metadata(bpath)
                            .map(|m| (m.len(), m.blocks().saturating_mul(512)))
                            .unwrap_or((0, 0));
                        let removed = req.dry_run
                            || matches!(
                                safe_remove_verified_file(
                                    &self.state_dir,
                                    &["rust-cache", "namespaces", &e.dir_name, "blobs"],
                                    bname,
                                ),
                                Ok(true)
                            );
                        if removed {
                            reclaimed_orphan_blobs += 1;
                            reclaimed_logical = reclaimed_logical.saturating_add(l);
                            reclaimed_allocated = reclaimed_allocated.saturating_add(a);
                            e.logical_bytes = e.logical_bytes.saturating_sub(l);
                            e.allocated_bytes = e.allocated_bytes.saturating_sub(a);
                        } else {
                            remaining_orphans.push((bname.clone(), bpath.clone()));
                        }
                    }
                    e.orphan_blobs = remaining_orphans;
                }
                drop(ev_lock);

                // Recompute namespace health from what ACTUALLY remains after sibling cleanup!
                let rem_vm = e
                    .bad_compiler_files
                    .iter()
                    .filter(|b| b.health == RustCacheEntryHealth::VersionMismatch)
                    .count() as u32;
                let rem_corrupt = e
                    .bad_compiler_files
                    .iter()
                    .filter(|b| b.health == RustCacheEntryHealth::Corrupt)
                    .count() as u32;
                let rem_inc = e
                    .bad_compiler_files
                    .iter()
                    .filter(|b| b.health == RustCacheEntryHealth::Incomplete)
                    .count() as u32;
                let (new_health, new_detail) = classify_compiler_namespace_health(
                    e.valid_action_count,
                    rem_vm,
                    rem_corrupt,
                    rem_inc,
                    e.orphan_blobs.len(),
                    expected_ver,
                );
                e.health = new_health;
                e.health_detail = new_detail;
            }
        }

        // Targeted compiler cache action-level eviction when entry_id has `<ns_id>:<action_key>`
        if req.mode == RustCacheCleanupMode::Targeted {
            if let Some(ref eid) = req.entry_id {
                if let Some((ns_id, action_key)) = eid.split_once(':') {
                    if req
                        .store
                        .map_or(true, |s| s == RustCacheStoreKind::CompilerCache)
                    {
                        let ns_idx = entries.iter().position(|e| {
                            e.store == RustCacheStoreKind::CompilerCache && e.entry_id == ns_id
                        });
                        // Apply `project_id` filter BEFORE performing any removal!
                        let project_matches = match (&req.project_id, ns_idx) {
                            (None, _) => true,
                            (Some(req_pid), Some(idx)) => {
                                entries[idx].project_id.as_ref() == Some(req_pid)
                            }
                            (Some(_), None) => false,
                        };
                        let ns_entry_ref = ns_idx.map(|i| &entries[i]);
                        let action_res = if project_matches {
                            self.evict_single_compiler_action(
                                ns_id,
                                action_key,
                                req.dry_run,
                                env_pins,
                                ns_entry_ref,
                                ownership_uncertain,
                            )?
                        } else {
                            SingleActionEvictionResult::default()
                        };

                        if let Some(reclaimed) = action_res.reclaimed {
                            reclaimed_logical =
                                reclaimed_logical.saturating_add(reclaimed.logical_bytes);
                            reclaimed_allocated =
                                reclaimed_allocated.saturating_add(reclaimed.allocated_bytes);
                            reclaimed_orphan_blobs += action_res.reclaimed_orphan_blobs;
                            if let Some(idx) = ns_idx {
                                if action_res.namespace_removed {
                                    entries.remove(idx);
                                } else {
                                    entries[idx].logical_bytes = entries[idx]
                                        .logical_bytes
                                        .saturating_sub(reclaimed.logical_bytes);
                                    entries[idx].allocated_bytes = entries[idx]
                                        .allocated_bytes
                                        .saturating_sub(reclaimed.allocated_bytes);
                                    entries[idx]
                                        .live_action_keys
                                        .retain(|k| k != action_key);
                                }
                            }
                            reclaimed_entries.push(reclaimed);
                        }
                        if let Some(skipped) = action_res.skipped {
                            skipped_pinned.push(skipped);
                        }

                        if !req.dry_run {
                            let live_keys = Self::collect_live_lru_keys(&entries);
                            let _ = self.reap_abandoned_governance_metadata(&gov_lock, Some(&live_keys));
                        }

                        let remaining: u64 = entries.iter().map(|e| e.allocated_bytes).sum();
                        let within_budget =
                            self.is_within_budgets(&entries, &active_res, &budgets, 0);
                        let refusal_reason = if !skipped_pinned.is_empty()
                            && reclaimed_entries.is_empty()
                        {
                            Some(format!(
                                "cannot evict targeted compiler cache action '{eid}': actively pinned ({})",
                                skipped_pinned[0].pin_reasons.join(", ")
                            ))
                        } else if reclaimed_entries.is_empty() {
                            if !project_matches {
                                Some(format!(
                                    "no matching compiler cache action '{eid}' found for requested project filter"
                                ))
                            } else {
                                Some(format!("no matching compiler cache action '{eid}' found"))
                            }
                        } else {
                            None
                        };
                        let mut resp = RustCacheCleanupResponse {
                            replayed: false,
                            dry_run: req.dry_run,
                            mode: req.mode,
                            reclaimed_entry_count: reclaimed_entries.len() as u32,
                            reclaimed_entries,
                            reclaimed_logical_bytes: reclaimed_logical,
                            reclaimed_allocated_bytes: reclaimed_allocated,
                            reclaimed_incomplete_writes: reclaimed_incomplete,
                            reclaimed_orphan_blobs,
                            skipped_pinned_count: skipped_pinned.len() as u32,
                            skipped_pinned_entries: skipped_pinned,
                            remaining_allocated_bytes: remaining,
                            within_budget,
                            refusal_reason,
                            details_truncated: false,
                        };
                        bound_cleanup_response_wire_size(&mut resp);
                        return Ok(resp);
                    }
                }
            }
        }

        let mut merge = |ev: EvictionRunResult| {
            reclaimed_entries.extend(ev.reclaimed);
            for s in ev.skipped {
                if !skipped_pinned
                    .iter()
                    .any(|x: &RustCacheSkippedEntry| x.store == s.store && x.entry_id == s.entry_id)
                {
                    skipped_pinned.push(s);
                }
            }
            reclaimed_logical = reclaimed_logical.saturating_add(ev.reclaimed_logical_bytes);
            reclaimed_allocated = reclaimed_allocated.saturating_add(ev.reclaimed_allocated_bytes);
            reclaimed_incomplete += ev.reclaimed_incomplete_writes;
        };

        let mut planned_actions = BTreeSet::new();

        match req.mode {
            RustCacheCleanupMode::CorruptAndIncomplete => {
                let ev = self.evict_to_free_tracking(
                    &mut entries,
                    u64::MAX,
                    |e| {
                        matches_filter(e)
                            && (e.store != RustCacheStoreKind::CompilerCache
                                || e.valid_action_count == 0)
                            && matches!(
                                e.health,
                                RustCacheEntryHealth::Incomplete
                                    | RustCacheEntryHealth::Corrupt
                                    | RustCacheEntryHealth::VersionMismatch
                            )
                    },
                    req.dry_run,
                    &mut planned_actions,
                );
                merge(ev);
            }
            RustCacheCleanupMode::VersionMismatch => {
                let ev = self.evict_to_free_tracking(
                    &mut entries,
                    u64::MAX,
                    |e| {
                        matches_filter(e)
                            && (e.store != RustCacheStoreKind::CompilerCache
                                || e.valid_action_count == 0)
                            && e.health == RustCacheEntryHealth::VersionMismatch
                    },
                    req.dry_run,
                    &mut planned_actions,
                );
                merge(ev);
            }
            RustCacheCleanupMode::Targeted | RustCacheCleanupMode::AllInactive => {
                let target = req.target_free_bytes.unwrap_or(u64::MAX);
                let ev = self.evict_to_free_tracking(
                    &mut entries,
                    target,
                    matches_filter,
                    req.dry_run,
                    &mut planned_actions,
                );
                merge(ev);
            }
            RustCacheCleanupMode::InactiveOverBudget => {
                if let Some(target) = req.target_free_bytes {
                    let ev = self.evict_to_free_tracking(
                        &mut entries,
                        target,
                        matches_filter,
                        req.dry_run,
                        &mut planned_actions,
                    );
                    merge(ev);
                } else {
                    // 1. Always clean unpinned incomplete/corrupt/version-mismatch entries in scope
                    //    (never whole-evicting a mixed compiler namespace with valid actions!).
                    let ev_bad = self.evict_to_free_tracking(
                        &mut entries,
                        u64::MAX,
                        |e| {
                            matches_filter(e)
                                && (e.store != RustCacheStoreKind::CompilerCache
                                    || e.valid_action_count == 0)
                                && matches!(
                                    e.health,
                                    RustCacheEntryHealth::Incomplete
                                        | RustCacheEntryHealth::Corrupt
                                        | RustCacheEntryHealth::VersionMismatch
                                )
                        },
                        req.dry_run,
                        &mut planned_actions,
                    );
                    merge(ev_bad);

                    // 2. Enforce per-project budgets.
                    let project_ids: BTreeSet<ProjectId> = entries
                        .iter()
                        .filter_map(|e| e.project_id.clone())
                        .collect();
                    for pid in project_ids {
                        if req.project_id.as_ref().is_some_and(|f| f != &pid) {
                            continue;
                        }
                        if let Some(p_max) = budgets.project_budget_bytes(&pid) {
                            let res_p: u64 = active_res
                                .iter()
                                .filter(|r| r.project_id.as_ref() == Some(&pid))
                                .map(|r| r.reserved_bytes)
                                .sum();
                            let used_p: u64 = entries
                                .iter()
                                .filter(|e| e.project_id.as_ref() == Some(&pid))
                                .map(|e| e.allocated_bytes)
                                .sum();
                            let over = used_p.saturating_add(res_p).saturating_sub(p_max);
                            if over > 0 {
                                let ev = self.evict_to_free_tracking(
                                    &mut entries,
                                    over,
                                    |e| matches_filter(e) && e.project_id.as_ref() == Some(&pid),
                                    req.dry_run,
                                    &mut planned_actions,
                                );
                                merge(ev);
                            }
                        }
                    }

                    // 3. Enforce per-store budgets.
                    for &sk in RustCacheStoreKind::ALL {
                        if req.store.is_some_and(|s| s != sk) {
                            continue;
                        }
                        if let Some(s_max) = budgets.store_budget_bytes(sk) {
                            let res_s: u64 = active_res
                                .iter()
                                .filter(|r| r.store == sk)
                                .map(|r| r.reserved_bytes)
                                .sum();
                            let used_s: u64 = entries
                                .iter()
                                .filter(|e| e.store == sk)
                                .map(|e| e.allocated_bytes)
                                .sum();
                            let over = used_s.saturating_add(res_s).saturating_sub(s_max);
                            if over > 0 {
                                let ev = self.evict_to_free_tracking(
                                    &mut entries,
                                    over,
                                    |e| matches_filter(e) && e.store == sk,
                                    req.dry_run,
                                    &mut planned_actions,
                                );
                                merge(ev);
                            }
                        }
                    }

                    // 4. Enforce global budget.
                    if let Some(g_max) = budgets.global_max_bytes {
                        let res_g: u64 = active_res.iter().map(|r| r.reserved_bytes).sum();
                        let used_g: u64 = entries.iter().map(|e| e.allocated_bytes).sum();
                        let over = used_g.saturating_add(res_g).saturating_sub(g_max);
                        if over > 0 {
                            let ev = self.evict_to_free_tracking(
                                &mut entries,
                                over,
                                matches_filter,
                                req.dry_run,
                                &mut planned_actions,
                            );
                            merge(ev);
                        }
                    }
                }
            }
        }

        if !req.dry_run {
            let live_keys = Self::collect_live_lru_keys(&entries);
            let _ = self.reap_abandoned_governance_metadata(&gov_lock, Some(&live_keys));
        }

        let remaining_allocated_bytes: u64 = entries.iter().map(|e| e.allocated_bytes).sum();
        let within_budget = self.is_within_budgets(&entries, &active_res, &budgets, 0);

        let refusal_reason = if !within_budget {
            let pinned_bytes: u64 = skipped_pinned.iter().map(|s| s.allocated_bytes).sum();
            let reason = format!(
                "cache remains over budget ({remaining_allocated_bytes} B allocated): nothing else is reclaimable because {} entry(ies) ({pinned_bytes} B) are actively pinned",
                skipped_pinned.len()
            );
            if !req.dry_run {
                self.record_budget_refusal_locked(&gov_lock, "cleanup_nothing_reclaimable");
            }
            Some(reason)
        } else if req.mode == RustCacheCleanupMode::Targeted
            && reclaimed_entries.is_empty()
            && !skipped_pinned.is_empty()
        {
            let first = &skipped_pinned[0];
            Some(format!(
                "targeted eviction refused for {} '{}': entry is actively pinned ({})",
                first.store,
                first.entry_id,
                first.pin_reasons.join(", ")
            ))
        } else if req.target_free_bytes.is_some_and(|t| reclaimed_allocated < t) {
            let pinned_bytes: u64 = skipped_pinned.iter().map(|s| s.allocated_bytes).sum();
            Some(format!(
                "reclaimed {reclaimed_allocated} B of requested {} B; no further inactive entries are reclaimable ({} pinned entry(ies) holding {pinned_bytes} B)",
                req.target_free_bytes.unwrap_or(0),
                skipped_pinned.len()
            ))
        } else {
            None
        };

        let mut resp = RustCacheCleanupResponse {
            replayed: false,
            dry_run: req.dry_run,
            mode: req.mode,
            reclaimed_entry_count: reclaimed_entries.len() as u32,
            reclaimed_entries,
            reclaimed_logical_bytes: reclaimed_logical,
            reclaimed_allocated_bytes: reclaimed_allocated,
            reclaimed_incomplete_writes: reclaimed_incomplete,
            reclaimed_orphan_blobs,
            skipped_pinned_count: skipped_pinned.len() as u32,
            skipped_pinned_entries: skipped_pinned,
            remaining_allocated_bytes,
            within_budget,
            refusal_reason,
            details_truncated: false,
        };
        bound_cleanup_response_wire_size(&mut resp);
        Ok(resp)
    }

    fn is_within_budgets(
        &self,
        entries: &[ScannedEntry],
        active_res: &[RustCacheReservationSummary],
        budgets: &RustCacheBudgetConfig,
        dry_run_reclaimed: u64,
    ) -> bool {
        if let Some(g_max) = budgets.global_max_bytes {
            let used: u64 = entries
                .iter()
                .map(|e| e.allocated_bytes)
                .sum::<u64>()
                .saturating_sub(dry_run_reclaimed);
            let res: u64 = active_res.iter().map(|r| r.reserved_bytes).sum();
            if used.saturating_add(res) > g_max {
                return false;
            }
        }
        for (&sk, &s_max) in &budgets.per_store_max_bytes {
            let used: u64 = entries
                .iter()
                .filter(|e| e.store == sk)
                .map(|e| e.allocated_bytes)
                .sum();
            let res: u64 = active_res
                .iter()
                .filter(|r| r.store == sk)
                .map(|r| r.reserved_bytes)
                .sum();
            if used.saturating_add(res) > s_max {
                return false;
            }
        }
        let pids: BTreeSet<ProjectId> = entries
            .iter()
            .filter_map(|e| e.project_id.clone())
            .collect();
        for pid in pids {
            if let Some(p_max) = budgets.project_budget_bytes(&pid) {
                let used: u64 = entries
                    .iter()
                    .filter(|e| e.project_id.as_ref() == Some(&pid))
                    .map(|e| e.allocated_bytes)
                    .sum();
                let res: u64 = active_res
                    .iter()
                    .filter(|r| r.project_id.as_ref() == Some(&pid))
                    .map(|r| r.reserved_bytes)
                    .sum();
                if used.saturating_add(res) > p_max {
                    return false;
                }
            }
        }
        true
    }

    fn evict_single_compiler_action(
        &self,
        ns_id: &str,
        action_key: &str,
        dry_run: bool,
        env_pins: &[EnvironmentCachePin],
        ns_entry: Option<&ScannedEntry>,
        ownership_uncertain: bool,
    ) -> Result<SingleActionEvictionResult, ApiError> {
        if !is_lower_hex_64(ns_id) || !is_lower_hex_64(action_key) {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "compiler cache action target must be <64-hex-namespace>:<64-hex-action>",
            ));
        }
        let Ok(Some(actions_dir)) = verify_non_symlink_owned_dir(
            &self.state_dir,
            &["rust-cache", "namespaces", ns_id, "actions"],
        ) else {
            return Ok(SingleActionEvictionResult::default());
        };
        let blobs_dir_opt = match verify_non_symlink_owned_dir(
            &self.state_dir,
            &["rust-cache", "namespaces", ns_id, "blobs"],
        ) {
            Ok(opt) => opt,
            Err(_) => return Ok(SingleActionEvictionResult::default()),
        };

        let action_filename = format!("{action_key}.json");
        let action_path = actions_dir.join(&action_filename);
        let Ok(ameta) = fs::symlink_metadata(&action_path) else {
            return Ok(SingleActionEvictionResult::default());
        };
        if ameta.file_type().is_symlink() || !ameta.is_file() {
            return Ok(SingleActionEvictionResult::default());
        }
        let entry_label = format!("{ns_id}:{action_key}");
        let auth_key = self.load_compiler_auth_key();

        // Derive namespace scope `(project_id, trust_boundary, toolchain)` strictly from records
        // authenticated for `ns_id` (`hmac_valid && namespace_id == ns_id`) so an unauthenticated
        // or misplaced sibling can never spoof project ownership!
        let mut scope_project = ns_entry.and_then(|e| e.project_id.clone());
        let mut scope_boundary = ns_entry.and_then(|e| e.trust_boundary.clone());
        let mut scope_toolchain = ns_entry.and_then(|e| e.toolchain.clone());
        if scope_project.is_none() || scope_boundary.is_none() || scope_toolchain.is_none() {
            if let Some(bytes) = read_regular_nofollow_small(&action_path, 32 * 1024 * 1024) {
                if let Some(payload) = inspect_signed_action_bytes(auth_key.as_ref(), &bytes) {
                    if payload.hmac_valid && payload.namespace_id == ns_id {
                        if scope_project.is_none() {
                            scope_project = ProjectId::parse(&payload.project_id).ok();
                        }
                        if scope_boundary.is_none() {
                            scope_boundary = TrustBoundaryId::parse(&payload.trust_boundary).ok();
                        }
                        if scope_toolchain.is_none() {
                            scope_toolchain = Some(payload.toolchain);
                        }
                    }
                }
            }
        }

        // Check namespace-level pin, action-level pin, and scope-matched environment pins!
        let (ns_locked, ns_reasons, _) =
            self.inspect_live_lease(RustCacheStoreKind::CompilerCache, ns_id, false);
        let (act_locked, act_reasons, _) =
            self.inspect_live_lease(RustCacheStoreKind::CompilerCache, &entry_label, false);
        let (all_env_pins, env_uncertain) = self.collect_environment_pins(env_pins);
        let mut env_pin_reasons = Vec::new();
        for ep in &all_env_pins {
            if env_pin_matches_compiler_namespace(
                ep,
                ns_id,
                scope_project.as_ref(),
                scope_boundary.as_ref(),
                scope_toolchain.as_deref(),
            ) {
                let r = format!("{}:{}", ep.state_label, ep.env_id);
                if !env_pin_reasons.contains(&r) {
                    env_pin_reasons.push(r);
                }
            }
        }
        if ownership_uncertain || env_uncertain {
            env_pin_reasons.push("unreadable_environment_ownership_state".to_string());
        }

        if ns_locked || act_locked || !env_pin_reasons.is_empty() {
            let mut reasons = ns_reasons;
            for r in act_reasons.into_iter().chain(env_pin_reasons) {
                if !reasons.contains(&r) {
                    reasons.push(r);
                }
            }
            if reasons.is_empty() {
                reasons.push("active_lease".to_string());
            }
            return Ok(SingleActionEvictionResult {
                reclaimed: None,
                skipped: Some(RustCacheSkippedEntry {
                    store: RustCacheStoreKind::CompilerCache,
                    entry_id: entry_label,
                    project_id: scope_project,
                    allocated_bytes: ameta.blocks().saturating_mul(512),
                    pin_reasons: reasons,
                }),
                reclaimed_orphan_blobs: 0,
                namespace_removed: false,
            });
        }

        // Acquire namespace-only lock (so sibling action pins don't block evicting this unpinned
        // action) PLUS this specific action's eviction lock!
        let Some(ns_ev_lock) = self.try_acquire_ns_only_eviction_lock(ns_id, dry_run)? else {
            return Ok(SingleActionEvictionResult {
                reclaimed: None,
                skipped: Some(RustCacheSkippedEntry {
                    store: RustCacheStoreKind::CompilerCache,
                    entry_id: entry_label,
                    project_id: scope_project,
                    allocated_bytes: ameta.blocks().saturating_mul(512),
                    pin_reasons: vec!["active_lease".to_string()],
                }),
                reclaimed_orphan_blobs: 0,
                namespace_removed: false,
            });
        };
        let Some(act_ev_lock) =
            self.try_acquire_eviction_lock(RustCacheStoreKind::CompilerCache, &entry_label, dry_run)?
        else {
            return Ok(SingleActionEvictionResult {
                reclaimed: None,
                skipped: Some(RustCacheSkippedEntry {
                    store: RustCacheStoreKind::CompilerCache,
                    entry_id: entry_label,
                    project_id: scope_project,
                    allocated_bytes: ameta.blocks().saturating_mul(512),
                    pin_reasons: vec!["active_lease".to_string()],
                }),
                reclaimed_orphan_blobs: 0,
                namespace_removed: false,
            });
        };

        // Use ONE accurate plan for BOTH dry_run and real cleanup: compute remaining actions and
        // still-referenced blobs from validated signed action records (excluding `action_filename`).
        let mut still_referenced: BTreeSet<String> = BTreeSet::new();
        let mut remaining_action_count = 0usize;
        if let Ok(rd) = fs::read_dir(&actions_dir) {
            for ent in rd.flatten() {
                let fname = ent.file_name();
                let Some(s) = fname.to_str() else {
                    continue;
                };
                if s.starts_with('.') || s == action_filename {
                    continue;
                }
                remaining_action_count += 1;
                if let Some(bytes) = read_regular_nofollow_small(&ent.path(), 32 * 1024 * 1024) {
                    if let Some(payload) = inspect_signed_action_bytes(auth_key.as_ref(), &bytes) {
                        for (sha, _) in payload.artifacts {
                            if is_lower_hex_64(&sha) {
                                still_referenced.insert(sha);
                            }
                        }
                    }
                }
            }
        }

        // Remove the action file first in real runs; never credit failed removals!
        if !dry_run {
            let removed = safe_remove_verified_file(
                &self.state_dir,
                &["rust-cache", "namespaces", ns_id, "actions"],
                &action_filename,
            )?;
            if !removed {
                return Ok(SingleActionEvictionResult::default());
            }
            self.remove_lru_file(RustCacheStoreKind::CompilerCache, &entry_label);
        }

        let mut logical = ameta.len();
        let mut allocated = ameta.blocks().saturating_mul(512);
        let mut orphan_count = 0u32;

        // Sweep newly unreferenced validated blobs in BOTH dry_run (preview) and real runs.
        if let Some(ref blobs_dir) = blobs_dir_opt {
            if let Ok(rd) = fs::read_dir(blobs_dir) {
                for ent in rd.flatten() {
                    let bname = ent.file_name();
                    let Some(s) = bname.to_str() else {
                        continue;
                    };
                    if s.starts_with('.') || !is_lower_hex_64(s) || still_referenced.contains(s) {
                        continue;
                    }
                    if let Ok(bm) = fs::symlink_metadata(ent.path()) {
                        if bm.is_file() && !bm.file_type().is_symlink() {
                            let bl = bm.len();
                            let ba = bm.blocks().saturating_mul(512);
                            let blob_removed = dry_run
                                || matches!(
                                    safe_remove_verified_file(
                                        &self.state_dir,
                                        &["rust-cache", "namespaces", ns_id, "blobs"],
                                        s,
                                    ),
                                    Ok(true)
                                );
                            if blob_removed {
                                logical = logical.saturating_add(bl);
                                allocated = allocated.saturating_add(ba);
                                orphan_count += 1;
                            }
                        }
                    }
                }
            }
        }

        drop(act_ev_lock);
        drop(ns_ev_lock);

        // If this was the LAST action in the namespace and no other action pins exist, clean up
        // the now-empty residual namespace (manifests + lockfile) and account for its exact bytes!
        let mut namespace_removed = false;
        if remaining_action_count == 0 {
            if let Ok(Some(whole_ns_lock)) =
                self.try_acquire_eviction_lock(RustCacheStoreKind::CompilerCache, ns_id, dry_run)
            {
                let residual_log = ns_entry
                    .map(|e| e.logical_bytes.saturating_sub(logical))
                    .unwrap_or(0);
                let residual_alloc = ns_entry
                    .map(|e| e.allocated_bytes.saturating_sub(allocated))
                    .unwrap_or(0);
                let ns_rm_ok = if dry_run {
                    true
                } else {
                    safe_remove_store_child(&self.state_dir, COMPILER_NAMESPACES_COMPONENTS, ns_id)
                        .is_ok()
                };
                if ns_rm_ok {
                    if !dry_run {
                        self.remove_lru_file(RustCacheStoreKind::CompilerCache, ns_id);
                    }
                    logical = logical.saturating_add(residual_log);
                    allocated = allocated.saturating_add(residual_alloc);
                    namespace_removed = true;
                }
                drop(whole_ns_lock);
            }
        }

        Ok(SingleActionEvictionResult {
            reclaimed: Some(RustCacheReclaimedEntry {
                store: RustCacheStoreKind::CompilerCache,
                entry_id: entry_label,
                project_id: scope_project,
                health: RustCacheEntryHealth::Valid,
                logical_bytes: logical,
                allocated_bytes: allocated,
                reason: "targeted_eviction".to_string(),
            }),
            skipped: None,
            reclaimed_orphan_blobs: orphan_count,
            namespace_removed,
        })
    }
}

#[derive(Default)]
struct EvictionRunResult {
    reclaimed: Vec<RustCacheReclaimedEntry>,
    skipped: Vec<RustCacheSkippedEntry>,
    reclaimed_logical_bytes: u64,
    reclaimed_allocated_bytes: u64,
    reclaimed_incomplete_writes: u32,
}

#[derive(Default)]
struct SingleActionEvictionResult {
    reclaimed: Option<RustCacheReclaimedEntry>,
    skipped: Option<RustCacheSkippedEntry>,
    reclaimed_orphan_blobs: u32,
    namespace_removed: bool,
}

fn merge_env_pin_preserving_existing(existing: &mut EnvironmentCachePin, disk: EnvironmentCachePin) {
    existing.compiler_cache_enabled =
        existing.compiler_cache_enabled || disk.compiler_cache_enabled;
    if existing.project_id.is_none() {
        existing.project_id = disk.project_id;
    }
    if existing.trust_boundary.is_none() {
        existing.trust_boundary = disk.trust_boundary;
    }
    if existing.toolchain.is_none() {
        existing.toolchain = disk.toolchain;
    }
    if existing.dep_bundle_id.is_none() {
        existing.dep_bundle_id = disk.dep_bundle_id;
    }
    if existing.warm_seed_id.is_none() {
        existing.warm_seed_id = disk.warm_seed_id;
    }
    if existing.compiler_cache_namespace_id.is_none() {
        existing.compiler_cache_namespace_id = disk.compiler_cache_namespace_id;
    }
}

fn env_pin_matches_compiler_namespace(
    ep: &EnvironmentCachePin,
    ns_id: &str,
    project_id: Option<&ProjectId>,
    trust_boundary: Option<&TrustBoundaryId>,
    toolchain: Option<&str>,
) -> bool {
    if !ep.is_active || !ep.compiler_cache_enabled {
        return false;
    }
    if ep.compiler_cache_namespace_id.as_deref() == Some(ns_id) {
        return true;
    }
    ep.compiler_cache_namespace_id.is_none()
        && ep.project_id.is_some()
        && ep.project_id.as_ref() == project_id
        && ep.trust_boundary.as_ref() == trust_boundary
        && (ep.toolchain.is_none() || ep.toolchain.as_deref() == toolchain)
}

fn classify_compiler_namespace_health(
    valid_actions: u32,
    version_mismatch_actions: u32,
    corrupt_files: u32,
    incomplete_files: u32,
    orphan_blob_count: usize,
    expected_ver: u32,
) -> (RustCacheEntryHealth, Option<String>) {
    if valid_actions == 0 && version_mismatch_actions > 0 {
        (
            RustCacheEntryHealth::VersionMismatch,
            Some(format!(
                "{version_mismatch_actions} record(s) have mismatched schema_version (expected {expected_ver})"
            )),
        )
    } else if valid_actions == 0 && corrupt_files > 0 {
        (
            RustCacheEntryHealth::Corrupt,
            Some(format!("{corrupt_files} corrupt compiler cache record(s)")),
        )
    } else if valid_actions == 0 && incomplete_files > 0 {
        (
            RustCacheEntryHealth::Incomplete,
            Some(format!("{incomplete_files} incomplete temp file(s)")),
        )
    } else if corrupt_files > 0 {
        (
            RustCacheEntryHealth::Corrupt,
            Some(format!(
                "{corrupt_files} corrupt record(s) alongside {valid_actions} valid action(s)"
            )),
        )
    } else if version_mismatch_actions > 0 {
        (
            RustCacheEntryHealth::VersionMismatch,
            Some(format!(
                "{version_mismatch_actions} version-mismatched record(s) alongside {valid_actions} valid action(s)"
            )),
        )
    } else if orphan_blob_count > 0 && valid_actions == 0 {
        (
            RustCacheEntryHealth::Corrupt,
            Some(format!("{orphan_blob_count} unreferenced orphan blob(s)")),
        )
    } else {
        (RustCacheEntryHealth::Valid, None)
    }
}

fn bound_status_report_wire_size(report: &mut RustCacheStatusReport) {
    let encoded_len = |r: &RustCacheStatusReport| serde_json::to_vec(r).map(|v| v.len()).unwrap_or(0);
    if encoded_len(report) <= MAX_CACHE_RESPONSE_WIRE_BYTES {
        return;
    }

    // First trim entry detail lists from the largest store until we fit cleanly inside the frame.
    while encoded_len(report) > MAX_CACHE_RESPONSE_WIRE_BYTES {
        let Some((best_idx, best_len)) = report
            .stores
            .iter()
            .enumerate()
            .map(|(i, s)| (i, s.entries.len()))
            .filter(|&(_, len)| len > 0)
            .max_by_key(|&(_, len)| len)
        else {
            break;
        };
        let drop_n = (best_len / 4).max(1);
        let st = &mut report.stores[best_idx];
        let new_len = st.entries.len().saturating_sub(drop_n);
        let dropped = st.entries.len().saturating_sub(new_len) as u32;
        st.entries.truncate(new_len);
        st.entries_truncated = true;
        st.omitted_entry_count = st.omitted_entry_count.saturating_add(dropped);
        report.details_truncated = true;
    }

    // If still oversized (e.g., thousands of reservations or projects), trim reservation details
    // and then project detail rows while keeping aggregate totals intact.
    while encoded_len(report) > MAX_CACHE_RESPONSE_WIRE_BYTES && !report.active_reservations.is_empty() {
        let drop_n = (report.active_reservations.len() / 4).max(1);
        let new_len = report.active_reservations.len().saturating_sub(drop_n);
        let dropped = report.active_reservations.len().saturating_sub(new_len) as u32;
        report.active_reservations.truncate(new_len);
        report.omitted_reservation_count = report.omitted_reservation_count.saturating_add(dropped);
        report.details_truncated = true;
    }
    while encoded_len(report) > MAX_CACHE_RESPONSE_WIRE_BYTES && !report.projects.is_empty() {
        let drop_n = (report.projects.len() / 4).max(1);
        let new_len = report.projects.len().saturating_sub(drop_n);
        let dropped = report.projects.len().saturating_sub(new_len) as u32;
        report.projects.truncate(new_len);
        report.omitted_project_count = report.omitted_project_count.saturating_add(dropped);
        report.details_truncated = true;
    }
}

fn bound_cleanup_response_wire_size(resp: &mut RustCacheCleanupResponse) {
    let encoded_len = |r: &RustCacheCleanupResponse| serde_json::to_vec(r).map(|v| v.len()).unwrap_or(0);
    while encoded_len(resp) > MAX_CACHE_RESPONSE_WIRE_BYTES {
        if resp.reclaimed_entries.len() >= resp.skipped_pinned_entries.len()
            && !resp.reclaimed_entries.is_empty()
        {
            let drop_n = (resp.reclaimed_entries.len() / 4).max(1);
            let new_len = resp.reclaimed_entries.len().saturating_sub(drop_n);
            resp.reclaimed_entries.truncate(new_len);
            resp.details_truncated = true;
        } else if !resp.skipped_pinned_entries.is_empty() {
            let drop_n = (resp.skipped_pinned_entries.len() / 4).max(1);
            let new_len = resp.skipped_pinned_entries.len().saturating_sub(drop_n);
            resp.skipped_pinned_entries.truncate(new_len);
            resp.details_truncated = true;
        } else {
            break;
        }
    }
}

mod preflight;

#[cfg(test)]
mod clone_handoff;

fn eviction_priority(health: RustCacheEntryHealth) -> u8 {
    match health {
        RustCacheEntryHealth::Incomplete => 0,
        RustCacheEntryHealth::Corrupt => 1,
        RustCacheEntryHealth::VersionMismatch => 2,
        RustCacheEntryHealth::Valid => 3,
    }
}

fn summarize_scope(
    entries: &[ScannedEntry],
    predicate: impl Fn(&ScannedEntry) -> bool,
) -> (u64, u32, u64) {
    let mut pinned_bytes = 0u64;
    let mut pinned_count = 0u32;
    let mut reclaimable_bytes = 0u64;
    for e in entries {
        if !predicate(e) {
            continue;
        }
        if e.pinned {
            pinned_bytes = pinned_bytes.saturating_add(e.allocated_bytes);
            pinned_count += 1;
        } else {
            reclaimable_bytes = reclaimable_bytes.saturating_add(e.allocated_bytes);
        }
    }
    (pinned_bytes, pinned_count, reclaimable_bytes)
}

fn env_state_pin_class(state: &EnvironmentState) -> (String, bool) {
    match state {
        EnvironmentState::Creating
        | EnvironmentState::Starting
        | EnvironmentState::Running
        | EnvironmentState::Stopping => ("running_environment".to_string(), true),
        EnvironmentState::Uncertain { .. } => ("uncertain_environment".to_string(), true),
        EnvironmentState::Stopped | EnvironmentState::Deleting | EnvironmentState::Failed { .. } => {
            ("retained_environment".to_string(), false)
        }
    }
}
