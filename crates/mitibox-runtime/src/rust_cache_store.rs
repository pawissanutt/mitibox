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
use crate::rust_cache_wire::{is_lower_hex_64, sha256_hex, RUST_CACHE_SCHEMA_VERSION};
use crate::rust_deps::{
    current_euid, remove_readonly_tree, write_file_atomic, RustDepBundleManifest,
    RUST_DEP_BUNDLE_SCHEMA_VERSION,
};
use crate::rust_warm_seed::{RustWarmSeedManifest, RUST_WARM_SEED_SCHEMA_VERSION};

pub const RUST_CACHE_GOVERNANCE_SCHEMA_VERSION: u32 = 1;

const META_SUBDIR: &str = "rust-cache-meta";
const LEASES_SUBDIR: &str = "leases";
const RESERVATIONS_SUBDIR: &str = "reservations";
const LRU_SUBDIR: &str = "lru";
const GOVERNANCE_LOCK_FILE: &str = "governance.lock";
const VERSIONS_FILE: &str = "store-versions.json";
const BUDGETS_FILE: &str = "budgets.json";
const TELEMETRY_FILE: &str = "telemetry.json";

const DEPS_BUNDLES_REL: &str = "rust-deps/bundles";
const COMPILER_CACHE_ROOT_REL: &str = "rust-cache";
const COMPILER_NAMESPACES_REL: &str = "rust-cache/namespaces";
const WARM_SEEDS_REL: &str = "rust-warm-seeds/seeds";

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
/// `EWOULDBLOCK` on `flock(LOCK_EX | LOCK_NB)` and skip the entry safely. If the owning process
/// crashes (`SIGKILL`), the OS kernel immediately releases the lock.
#[derive(Debug)]
pub struct CacheLeaseGuard {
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
            "host-trusted clean build publication only (trusted_origin && clean_environment && build_succeeded); outer 0500/0400 immutable payload cloned privately via CoW (never writable hard links); full tree_sha256 verified before clone/start"
        }
    }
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
            "tampered payload, writable outer dir, forbidden secret/special file, or tree_sha256 mismatch".to_string(),
        ],
    }
}

/// Concise explanation of how shared blocks are charged on the backing filesystem without
/// double-counting or hiding storage pressure.
pub fn shared_block_accounting_summary(fs_type: &str) -> String {
    match fs_type {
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
    }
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

/// Safely remove one direct child inside `parent_store_dir`.
///
/// Security invariants:
/// - Rejects path traversal or multi-component names.
/// - Never follows symlinks: if the child is a symlink, unlinks only the symlink itself so private
///   source trees or retained environment directories can never be deleted via symlink tricks.
/// - For real directories, atomically renames to `.evicting-...` inside `parent_store_dir` first
///   before removing recursively so crashes leave clean reclaimable tombstones.
fn safe_remove_store_child(parent_store_dir: &Path, child_name: &str) -> Result<(), ApiError> {
    if child_name.is_empty()
        || child_name == "."
        || child_name == ".."
        || child_name.contains('/')
        || child_name.contains('\\')
        || child_name.contains('\0')
    {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            format!("refusing unsafe cache child name '{child_name}'"),
        ));
    }
    let target = parent_store_dir.join(child_name);
    if target.parent() != Some(parent_store_dir) {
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
        // Make outer dir writable before rename if read-only (0500).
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

#[derive(Debug, Clone)]
struct ScannedEntry {
    store: RustCacheStoreKind,
    entry_id: String,
    dir_name: String,
    path: PathBuf,
    project_id: Option<ProjectId>,
    trust_boundary: Option<TrustBoundaryId>,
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
    orphan_blobs: Vec<PathBuf>,
    bad_compiler_files: Vec<(PathBuf, RustCacheEntryHealth, String)>,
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
    expected_versions: StoreVersionsRecord,
}

impl RustCacheStoreManager {
    /// Open governance metadata under `<state_dir>/rust-cache-meta/` with explicit budgets.
    pub fn open(state_dir: &Path, budgets: RustCacheBudgetConfig) -> Result<Self, ApiError> {
        Self::open_with_versions(state_dir, budgets, StoreVersionsRecord::default())
    }

    /// Open governance metadata loading `<state_dir>/rust-cache-meta/budgets.json` if present,
    /// falling back to `RustCacheBudgetConfig::default()`.
    pub fn open_with_persisted_budgets(state_dir: &Path) -> Result<Self, ApiError> {
        let meta_dir = state_dir.join(META_SUBDIR);
        let persisted = read_regular_nofollow_small(&meta_dir.join(BUDGETS_FILE), 256 * 1024)
            .and_then(|b| serde_json::from_slice::<RustCacheBudgetConfig>(&b).ok())
            .unwrap_or_default();
        Self::open(state_dir, persisted)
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
            expected_versions,
        };
        let _ = mgr.write_versions_file();
        Ok(mgr)
    }

    pub fn state_dir(&self) -> &Path {
        &self.state_dir
    }

    pub fn budgets(&self) -> RustCacheBudgetConfig {
        self.budgets.lock().expect("cache budgets lock").clone()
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
    pub fn acquire_lease(
        &self,
        store: RustCacheStoreKind,
        entry_id: &str,
        holder_kind: LeaseHolderKind,
        owner_tag: impl Into<String>,
    ) -> Result<CacheLeaseGuard, ApiError> {
        ensure_private_dir(&self.leases_dir)?;
        let key = lease_key_filename(store, entry_id);
        let lock_path = self.leases_dir.join(format!("{key}.lock"));
        let entry_lock_file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to open cache lease lock: {e}"),
                )
            })?;
        flock_blocking(&entry_lock_file, false).map_err(|e| {
            ApiError::new(
                ErrorCode::Internal,
                format!("failed to acquire shared cache lease: {e}"),
            )
        })?;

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

    /// Try to acquire a non-blocking exclusive `flock` on `(store, entry_id)` to prove zero live
    /// readers/writers/clones/prebuilt-output holders exist before evicting.
    fn try_acquire_eviction_lock(
        &self,
        store: RustCacheStoreKind,
        entry_id: &str,
    ) -> Result<Option<File>, ApiError> {
        ensure_private_dir(&self.leases_dir)?;
        let key = lease_key_filename(store, entry_id);
        let lock_path = self.leases_dir.join(format!("{key}.lock"));
        let f = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to open entry eviction lock: {e}"),
                )
            })?;
        match try_flock_nonblocking(&f, true) {
            Ok(true) => Ok(Some(f)),
            Ok(false) => Ok(None),
            Err(e) => Err(ApiError::new(
                ErrorCode::Internal,
                format!("failed to test entry eviction lock: {e}"),
            )),
        }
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
    /// `<state_dir>/envs/*/profile.marker.json`, merged with any caller-supplied live pins.
    fn collect_environment_pins(&self, extra_pins: &[EnvironmentCachePin]) -> Vec<EnvironmentCachePin> {
        let mut by_env: BTreeMap<EnvironmentId, EnvironmentCachePin> = BTreeMap::new();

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
        let daemon_state_path = self.state_dir.join("daemon/state.json");
        if let Some(bytes) = read_regular_nofollow_small(&daemon_state_path, 32 * 1024 * 1024) {
            if let Ok(parsed) = serde_json::from_slice::<PartialDaemonState>(&bytes) {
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
                            rec.rust_config
                                .as_ref()
                                .and_then(|c| c.dep_bundle_id.as_ref().map(ToString::to_string))
                        });
                    let warm_seed_id = rec
                        .rust_status
                        .as_ref()
                        .and_then(|s| s.warm_seed.as_ref())
                        .filter(|ws| ws.outcome == RustWarmSeedOutcome::Cloned)
                        .map(|ws| ws.seed_id.to_string())
                        .or_else(|| {
                            if is_active {
                                rec.rust_config
                                    .as_ref()
                                    .and_then(|c| c.warm_seed.as_ref())
                                    .map(|ws| ws.seed_id.to_string())
                            } else {
                                None
                            }
                        });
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
                        .or_else(|| rec.rust_config.as_ref().and_then(|c| c.toolchain.clone()));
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
            }
        }

        // 2. Also scan `<state_dir>/envs/*/profile.marker.json` in case an environment directory
        //    exists on disk during crash/recovery before daemon state was saved.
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
        let envs_dir = self.state_dir.join("envs");
        if let Ok(rd) = fs::read_dir(&envs_dir) {
            for ent in rd.flatten() {
                let fname = ent.file_name();
                let Some(name) = fname.to_str() else {
                    continue;
                };
                let Ok(env_id) = EnvironmentId::parse(name) else {
                    continue;
                };
                if by_env.contains_key(&env_id) {
                    continue;
                }
                let marker_path = ent.path().join("profile.marker.json");
                let Some(bytes) = read_regular_nofollow_small(&marker_path, 4 * 1024 * 1024) else {
                    continue;
                };
                let Ok(marker) = serde_json::from_slice::<PartialProfileMarker>(&bytes) else {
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
                        marker
                            .rust
                            .as_ref()
                            .and_then(|c| c.dep_bundle_id.as_ref().map(ToString::to_string))
                    });
                let warm_seed_id = marker
                    .warm_seed_storage
                    .as_ref()
                    .map(|w| w.seed_id.to_string())
                    .or_else(|| {
                        marker
                            .rust_status
                            .as_ref()
                            .and_then(|s| s.warm_seed.as_ref())
                            .filter(|ws| ws.outcome == RustWarmSeedOutcome::Cloned)
                            .map(|ws| ws.seed_id.to_string())
                    });
                let project_id = marker.rust.as_ref().map(|c| c.project_id.clone());
                let trust_boundary = marker.rust.as_ref().map(|c| c.trust_boundary.clone());
                let toolchain = marker
                    .rust_status
                    .as_ref()
                    .map(|s| s.dependency_reuse.toolchain.clone());
                let compiler_cache_enabled = marker
                    .rust
                    .as_ref()
                    .is_some_and(|c| c.compiler_cache.is_enabled());
                by_env.insert(
                    env_id.clone(),
                    EnvironmentCachePin {
                        env_id,
                        state_label: "retained_environment".to_string(),
                        is_active: false,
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
        }

        // 3. Overlay live daemon pins (authoritative for in-memory FakeRuntime & active state).
        for pin in extra_pins {
            by_env.insert(pin.env_id.clone(), pin.clone());
        }

        by_env.into_values().collect()
    }

    fn scan_all_entries(
        &self,
        env_pins: &[EnvironmentCachePin],
        reap_stale_lease_meta: bool,
    ) -> (Vec<ScannedEntry>, u32) {
        let mut entries = Vec::new();
        let mut cleaned_stale_meta = 0u32;
        let all_env_pins = self.collect_environment_pins(env_pins);

        let mut dep_seen = BTreeSet::new();
        self.scan_dep_bundles(
            &all_env_pins,
            reap_stale_lease_meta,
            &mut dep_seen,
            &mut entries,
            &mut cleaned_stale_meta,
        );

        let mut cc_seen = BTreeSet::new();
        self.scan_compiler_namespaces(
            &all_env_pins,
            reap_stale_lease_meta,
            &mut cc_seen,
            &mut entries,
            &mut cleaned_stale_meta,
        );

        let mut ws_seen = BTreeSet::new();
        self.scan_warm_seeds(
            &all_env_pins,
            reap_stale_lease_meta,
            &mut ws_seen,
            &mut entries,
            &mut cleaned_stale_meta,
        );

        (entries, cleaned_stale_meta)
    }

    fn scan_dep_bundles(
        &self,
        env_pins: &[EnvironmentCachePin],
        reap_stale: bool,
        seen_inodes: &mut BTreeSet<(u64, u64)>,
        out: &mut Vec<ScannedEntry>,
        cleaned_stale_meta: &mut u32,
    ) {
        let bundles_dir = self.state_dir.join(DEPS_BUNDLES_REL);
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
                let (logical, allocated, mtime) = measure_tree_dedup(&path, seen_inodes);
                out.push(ScannedEntry {
                    store: RustCacheStoreKind::Dependencies,
                    entry_id: name.to_string(),
                    dir_name: name.to_string(),
                    path,
                    project_id: None,
                    trust_boundary: None,
                    schema_version: None,
                    health: RustCacheEntryHealth::Incomplete,
                    health_detail: Some("incomplete or interrupted dependency bundle write".to_string()),
                    logical_bytes: logical,
                    allocated_bytes: allocated,
                    last_used_unix_secs: mtime,
                    pinned: locked,
                    ns_level_pinned: locked,
                    pin_reasons: reasons,
                    is_incomplete_artifact: true,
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
                                } else if m.bundle_id.as_str() != name
                                    || !path.join("readonly").is_dir()
                                {
                                    (
                                        Some(m.project_id),
                                        Some(m.trust_boundary),
                                        Some(m.schema_version),
                                        RustCacheEntryHealth::Corrupt,
                                        Some(
                                            "bundle_id mismatch or missing readonly payload"
                                                .to_string(),
                                        ),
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

            let last_used = self.read_lru_secs(RustCacheStoreKind::Dependencies, name, mtime);
            out.push(ScannedEntry {
                store: RustCacheStoreKind::Dependencies,
                entry_id: name.to_string(),
                dir_name: name.to_string(),
                path,
                project_id,
                trust_boundary,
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
                orphan_blobs: Vec::new(),
                bad_compiler_files: Vec::new(),
            });
        }
    }

    fn scan_warm_seeds(
        &self,
        env_pins: &[EnvironmentCachePin],
        reap_stale: bool,
        seen_inodes: &mut BTreeSet<(u64, u64)>,
        out: &mut Vec<ScannedEntry>,
        cleaned_stale_meta: &mut u32,
    ) {
        let seeds_dir = self.state_dir.join(WARM_SEEDS_REL);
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
            if name.starts_with(".staging-")
                || name.starts_with(".stage-")
                || name.starts_with(".build-")
                || name.starts_with(".tmp-")
                || name.starts_with(".evicting-")
            {
                let (locked, reasons, stale) =
                    self.inspect_live_lease(RustCacheStoreKind::WarmSeeds, name, reap_stale);
                *cleaned_stale_meta += stale;
                let (logical, allocated, mtime) = measure_tree_dedup(&path, seen_inodes);
                out.push(ScannedEntry {
                    store: RustCacheStoreKind::WarmSeeds,
                    entry_id: name.to_string(),
                    dir_name: name.to_string(),
                    path,
                    project_id: None,
                    trust_boundary: None,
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
                                    || !path.join("payload/project").is_dir()
                                    || !path.join("payload/data/cargo-target").is_dir()
                                {
                                    (
                                        Some(m.project_id),
                                        Some(m.trust_boundary),
                                        Some(m.schema_version),
                                        RustCacheEntryHealth::Corrupt,
                                        Some(
                                            "warm seed failed immutability, trust, or payload checks"
                                                .to_string(),
                                        ),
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

            let last_used = self.read_lru_secs(RustCacheStoreKind::WarmSeeds, name, mtime);
            out.push(ScannedEntry {
                store: RustCacheStoreKind::WarmSeeds,
                entry_id: name.to_string(),
                dir_name: name.to_string(),
                path,
                project_id,
                trust_boundary,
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
        reap_stale: bool,
        seen_inodes: &mut BTreeSet<(u64, u64)>,
        out: &mut Vec<ScannedEntry>,
        cleaned_stale_meta: &mut u32,
    ) {
        let namespaces_dir = self.state_dir.join(COMPILER_NAMESPACES_REL);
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
                let (logical, allocated, mtime) = measure_tree_dedup(&path, seen_inodes);
                out.push(ScannedEntry {
                    store: RustCacheStoreKind::CompilerCache,
                    entry_id: name.to_string(),
                    dir_name: name.to_string(),
                    path,
                    project_id: None,
                    trust_boundary: None,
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

            if meta.file_type().is_symlink() || !meta.is_dir() {
                out.push(ScannedEntry {
                    store: RustCacheStoreKind::CompilerCache,
                    entry_id: name.to_string(),
                    dir_name: name.to_string(),
                    path,
                    project_id: None,
                    trust_boundary: None,
                    schema_version: None,
                    health: RustCacheEntryHealth::Corrupt,
                    health_detail: Some("compiler cache namespace is a symlink or non-directory".to_string()),
                    logical_bytes: 0,
                    allocated_bytes: 0,
                    last_used_unix_secs: meta.mtime().max(0) as u64,
                    pinned: ns_level_pinned,
                    ns_level_pinned,
                    pin_reasons,
                    is_incomplete_artifact: false,
                    orphan_blobs: Vec::new(),
                    bad_compiler_files: Vec::new(),
                });
                continue;
            }
            let mut action_pinned = false;

            let (logical, allocated, mtime) = measure_tree_dedup(&path, seen_inodes);

            // Inspect actions, manifests, and blobs inside the namespace.
            let mut project_id: Option<ProjectId> = None;
            let mut trust_boundary: Option<TrustBoundaryId> = None;
            let mut toolchain: Option<String> = None;
            let mut observed_schema: Option<u32> = None;
            let mut valid_actions = 0u32;
            let mut version_mismatch_actions = 0u32;
            let mut corrupt_files = 0u32;
            let mut incomplete_files = 0u32;
            let mut referenced_blobs: BTreeSet<String> = BTreeSet::new();
            let mut bad_files: Vec<(PathBuf, RustCacheEntryHealth, String)> = Vec::new();
            let mut orphan_blobs: Vec<PathBuf> = Vec::new();

            // Check manifests + actions + blobs for incomplete `.tmp-*` / `.evicting-*` files.
            for sub in ["manifests", "actions", "blobs"] {
                let sub_dir = path.join(sub);
                if let Ok(sub_rd) = fs::read_dir(&sub_dir) {
                    for sub_ent in sub_rd.flatten() {
                        let sname = sub_ent.file_name();
                        let Some(s) = sname.to_str() else {
                            continue;
                        };
                        if s.starts_with(".tmp-") || s.starts_with(".evicting-") {
                            incomplete_files += 1;
                            bad_files.push((
                                sub_ent.path(),
                                RustCacheEntryHealth::Incomplete,
                                format!("incomplete compiler cache temp file in {sub}"),
                            ));
                        }
                    }
                }
            }

            let actions_dir = path.join("actions");
            let blobs_dir = path.join("blobs");
            if let Ok(act_rd) = fs::read_dir(&actions_dir) {
                for act_ent in act_rd.flatten() {
                    let aname = act_ent.file_name();
                    let Some(aname_str) = aname.to_str() else {
                        continue;
                    };
                    if aname_str.starts_with('.') {
                        continue;
                    }
                    let apath = act_ent.path();
                    let Some(bytes) = read_regular_nofollow_small(&apath, 32 * 1024 * 1024) else {
                        corrupt_files += 1;
                        bad_files.push((
                            apath,
                            RustCacheEntryHealth::Corrupt,
                            "unreadable or symlinked compiler action record".to_string(),
                        ));
                        continue;
                    };
                    let Some(payload) = inspect_signed_action_bytes(auth_key.as_ref(), &bytes)
                    else {
                        corrupt_files += 1;
                        bad_files.push((
                            apath,
                            RustCacheEntryHealth::Corrupt,
                            "malformed compiler action JSON".to_string(),
                        ));
                        continue;
                    };
                    if project_id.is_none() {
                        project_id = ProjectId::parse(&payload.project_id).ok();
                    }
                    if trust_boundary.is_none() {
                        trust_boundary = TrustBoundaryId::parse(&payload.trust_boundary).ok();
                    }
                    if toolchain.is_none() {
                        toolchain = Some(payload.toolchain.clone());
                    }
                    if observed_schema.is_none() {
                        observed_schema = Some(payload.schema_version);
                    }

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

                    if payload.schema_version != expected_ver {
                        version_mismatch_actions += 1;
                        bad_files.push((
                            apath,
                            RustCacheEntryHealth::VersionMismatch,
                            format!(
                                "action schema_version {} != expected {expected_ver}",
                                payload.schema_version
                            ),
                        ));
                        continue;
                    }

                    if !payload.hmac_valid || payload.namespace_id != name {
                        corrupt_files += 1;
                        bad_files.push((
                            apath,
                            RustCacheEntryHealth::Corrupt,
                            "compiler action failed HMAC or namespace authentication".to_string(),
                        ));
                        continue;
                    }

                    let mut blobs_ok = true;
                    for (art_sha, art_size) in &payload.artifacts {
                        if !is_lower_hex_64(art_sha) {
                            blobs_ok = false;
                            break;
                        }
                        let bpath = blobs_dir.join(art_sha);
                        match fs::symlink_metadata(&bpath) {
                            Ok(bm)
                                if bm.is_file()
                                    && !bm.file_type().is_symlink()
                                    && bm.len() == *art_size =>
                            {
                                if let Some(bdata) =
                                    read_regular_nofollow_small(&bpath, 64 * 1024 * 1024)
                                {
                                    if sha256_hex(&bdata) != *art_sha {
                                        blobs_ok = false;
                                        break;
                                    }
                                } else {
                                    blobs_ok = false;
                                    break;
                                }
                            }
                            _ => {
                                blobs_ok = false;
                                break;
                            }
                        }
                    }
                    if !blobs_ok {
                        corrupt_files += 1;
                        bad_files.push((
                            apath,
                            RustCacheEntryHealth::Corrupt,
                            "compiler action references missing or corrupt artifact blob"
                                .to_string(),
                        ));
                        continue;
                    }

                    valid_actions += 1;
                    for (art_sha, _) in &payload.artifacts {
                        referenced_blobs.insert(art_sha.clone());
                    }
                }
            }

            // Also inspect manifests for project_id/schema/corrupt JSON if no actions exist.
            let manifests_dir = path.join("manifests");
            if let Ok(m_rd) = fs::read_dir(&manifests_dir) {
                for m_ent in m_rd.flatten() {
                    let mname = m_ent.file_name();
                    let Some(mname_str) = mname.to_str() else {
                        continue;
                    };
                    if mname_str.starts_with('.') {
                        continue;
                    }
                    let mpath = m_ent.path();
                    let Some(bytes) = read_regular_nofollow_small(&mpath, 16 * 1024 * 1024) else {
                        corrupt_files += 1;
                        bad_files.push((
                            mpath,
                            RustCacheEntryHealth::Corrupt,
                            "unreadable or symlinked compiler manifest".to_string(),
                        ));
                        continue;
                    };
                    let Some(payload) = inspect_signed_manifest_bytes(auth_key.as_ref(), &bytes)
                    else {
                        corrupt_files += 1;
                        bad_files.push((
                            mpath,
                            RustCacheEntryHealth::Corrupt,
                            "malformed compiler manifest JSON".to_string(),
                        ));
                        continue;
                    };
                    if project_id.is_none() {
                        project_id = ProjectId::parse(&payload.project_id).ok();
                    }
                    if trust_boundary.is_none() {
                        trust_boundary = TrustBoundaryId::parse(&payload.trust_boundary).ok();
                    }
                    if toolchain.is_none() {
                        toolchain = Some(payload.toolchain.clone());
                    }
                    if observed_schema.is_none() {
                        observed_schema = Some(payload.schema_version);
                    }
                    if payload.schema_version != expected_ver {
                        version_mismatch_actions += 1;
                        bad_files.push((
                            mpath,
                            RustCacheEntryHealth::VersionMismatch,
                            format!(
                                "manifest schema_version {} != expected {expected_ver}",
                                payload.schema_version
                            ),
                        ));
                        continue;
                    }
                    if !payload.hmac_valid || payload.namespace_id != name {
                        corrupt_files += 1;
                        bad_files.push((
                            mpath,
                            RustCacheEntryHealth::Corrupt,
                            "compiler manifest failed HMAC or namespace authentication".to_string(),
                        ));
                    }
                }
            }

            // Detect unreferenced orphan blobs so they are counted and reclaimable.
            if let Ok(b_rd) = fs::read_dir(&blobs_dir) {
                for b_ent in b_rd.flatten() {
                    let bname = b_ent.file_name();
                    let Some(bname_str) = bname.to_str() else {
                        continue;
                    };
                    if bname_str.starts_with('.') {
                        continue;
                    }
                    if !referenced_blobs.contains(bname_str) {
                        orphan_blobs.push(b_ent.path());
                    }
                }
            }

            // Check active environment pins referencing this compiler cache namespace.
            for ep in env_pins {
                if !ep.is_active || !ep.compiler_cache_enabled {
                    continue;
                }
                let exact_match = ep.compiler_cache_namespace_id.as_deref() == Some(name);
                let scope_match = ep.compiler_cache_namespace_id.is_none()
                    && ep.project_id.is_some()
                    && ep.project_id == project_id
                    && ep.trust_boundary == trust_boundary
                    && (ep.toolchain.is_none() || ep.toolchain == toolchain);
                if exact_match || scope_match {
                    ns_level_pinned = true;
                    let reason = format!("{}:{}", ep.state_label, ep.env_id);
                    if !pin_reasons.contains(&reason) {
                        pin_reasons.push(reason);
                    }
                }
            }
            let pinned = ns_level_pinned || action_pinned;

            let (health, health_detail) = if valid_actions == 0 && version_mismatch_actions > 0 {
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
            } else if !orphan_blobs.is_empty() && valid_actions == 0 {
                (
                    RustCacheEntryHealth::Corrupt,
                    Some(format!("{} unreferenced orphan blob(s)", orphan_blobs.len())),
                )
            } else {
                (RustCacheEntryHealth::Valid, None)
            };

            let last_used = self.read_lru_secs(RustCacheStoreKind::CompilerCache, name, mtime);
            out.push(ScannedEntry {
                store: RustCacheStoreKind::CompilerCache,
                entry_id: name.to_string(),
                dir_name: name.to_string(),
                path,
                project_id,
                trust_boundary,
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
                orphan_blobs,
                bad_compiler_files: bad_files,
            });
        }
    }

    /// Startup crash reconciliation: reap abandoned incomplete writes, crashed reservations,
    /// unlocked stale lease metadata, and unpinned orphan compiler blobs without deleting any
    /// active/pinned entry, retained environment data, or private source.
    pub fn reconcile_on_startup(
        &self,
        env_pins: &[EnvironmentCachePin],
    ) -> Result<CacheReconciliationReport, ApiError> {
        let _gov_lock = self.acquire_governance_lock()?;
        let mut report = CacheReconciliationReport::default();

        let (_active_res, stale_res) = self.scan_reservations(true);
        report.cleaned_stale_reservations = stale_res;

        let (entries, stale_meta) = self.scan_all_entries(env_pins, true);
        report.cleaned_stale_lease_meta = stale_meta;

        for e in entries {
            if e.is_incomplete_artifact {
                if !e.pinned {
                    if let Ok(Some(_ev_lock)) = self.try_acquire_eviction_lock(e.store, &e.entry_id)
                    {
                        if let Some(parent) = e.path.parent() {
                            if safe_remove_store_child(parent, &e.dir_name).is_ok() {
                                report.cleaned_incomplete_writes += 1;
                            }
                        }
                    }
                }
                continue;
            }
            if e.store == RustCacheStoreKind::CompilerCache && !e.pinned {
                if let Ok(Some(_ev_lock)) = self.try_acquire_eviction_lock(e.store, &e.entry_id) {
                    for (bp, bhealth, _) in &e.bad_compiler_files {
                        if *bhealth == RustCacheEntryHealth::Incomplete && fs::remove_file(bp).is_ok()
                        {
                            report.cleaned_incomplete_writes += 1;
                        }
                    }
                    for orphan in &e.orphan_blobs {
                        if let Ok(m) = fs::symlink_metadata(orphan) {
                            if (m.is_file() || m.file_type().is_symlink())
                                && fs::remove_file(orphan).is_ok()
                            {
                                report.cleaned_orphan_blobs += 1;
                            }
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
        let budgets = self.budgets();
        if budgets.is_store_disabled(store) {
            self.record_budget_bypass("cache_store_disabled");
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("Rust cache store '{store}' is explicitly disabled by host configuration"),
            )
            .with_detail("reason", "cache_store_disabled")
            .with_detail("store", store.to_string()));
        }

        let _gov_lock = self.acquire_governance_lock()?;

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
        let (mut entries, _) = self.scan_all_entries(env_pins, true);
        if let Some(ex_name) = exclude_staging_entry {
            entries.retain(|e| !(e.store == store && e.entry_id == ex_name));
        }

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

        // All budgets satisfied: create locked reservation record atomically under governance lock.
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
            reserved_bytes: estimated_bytes,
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
            reserved_bytes: estimated_bytes,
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

            // For compiler cache namespaces that are NOT namespace-pinned, support fine-grained
            // action-level LRU eviction when either (a) individual actions inside the namespace
            // are pinned (so we still reclaim unpinned sibling actions + orphan blobs!), or
            // (b) partial eviction is enough to satisfy `remaining_need` for a valid namespace.
            if e_store == RustCacheStoreKind::CompilerCache
                && !e_is_incomplete
                && !e_ns_pinned
                && (e_pinned || (e_health == RustCacheEntryHealth::Valid && remaining_need < e_alloc))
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
                    if let Ok(Some(ev_lock)) =
                        self.try_acquire_eviction_lock(entries[idx].store, &entries[idx].entry_id)
                    {
                        if !dry_run {
                            if let Some(parent) = entries[idx].path.parent() {
                                let _ = safe_remove_store_child(parent, &entries[idx].dir_name);
                                self.remove_lru_file(entries[idx].store, &entries[idx].entry_id);
                            }
                        }
                        drop(ev_lock);
                        removed_indices.insert(idx);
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
            // Re-verify live kernel flock before removing.
            let ev_lock = match self.try_acquire_eviction_lock(e.store, &e.entry_id) {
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

            let reason = match e.health {
                RustCacheEntryHealth::Incomplete => "incomplete_write_reclaimed",
                RustCacheEntryHealth::Corrupt => "corrupt_entry_reclaimed",
                RustCacheEntryHealth::VersionMismatch => "version_mismatch_reclaimed",
                RustCacheEntryHealth::Valid => "lru_inactive_eviction",
            };

            if !dry_run {
                if let Some(parent) = e.path.parent() {
                    if safe_remove_store_child(parent, &e.dir_name).is_err() {
                        drop(ev_lock);
                        continue;
                    }
                    self.remove_lru_file(e.store, &e.entry_id);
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

    /// Evict oldest unpinned individual actions and newly unreferenced blobs inside a compiler
    /// cache namespace that has no namespace-level pin. Protects action-level pinned entries and
    /// their referenced blobs.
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

        let Ok(Some(_ns_ev_lock)) =
            self.try_acquire_eviction_lock(RustCacheStoreKind::CompilerCache, &ns_entry.entry_id)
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

        let actions_dir = ns_entry.path.join("actions");
        let blobs_dir = ns_entry.path.join("blobs");
        let mut action_items: Vec<(String, PathBuf, u64, u64, u64, Vec<String>)> = Vec::new();
        if let Ok(rd) = fs::read_dir(&actions_dir) {
            for ent in rd.flatten() {
                let fname = ent.file_name();
                let Some(name_str) = fname.to_str() else {
                    continue;
                };
                let Some(action_key) = name_str.strip_suffix(".json") else {
                    continue;
                };
                if name_str.starts_with('.') {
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
                let mut blobs = Vec::new();
                if let Some(bytes) = read_regular_nofollow_small(&p, 32 * 1024 * 1024) {
                    if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                        if let Some(arts) =
                            v.pointer("/payload/artifacts").and_then(|x| x.as_array())
                        {
                            for a in arts {
                                if let Some(h) = a.get("sha256").and_then(|x| x.as_str()) {
                                    blobs.push(h.to_string());
                                }
                            }
                        }
                    }
                }
                let mtime = meta.mtime().max(0) as u64;
                let lru = self.read_lru_secs(
                    RustCacheStoreKind::CompilerCache,
                    &format!("{}:{action_key}", ns_entry.entry_id),
                    mtime,
                );
                action_items.push((
                    action_key.to_string(),
                    p,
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
        let mut removed_action_indices = BTreeSet::new();
        let mut total_remaining_count = action_items.len();

        for (idx, (action_key, action_path, _lru, alog, aalloc, _blobs)) in
            action_items.iter().enumerate()
        {
            if reclaimed_alloc >= target_free_bytes {
                break;
            }
            let lease_id = format!("{}:{action_key}", ns_entry.entry_id);
            let Ok(Some(_act_lock)) =
                self.try_acquire_eviction_lock(RustCacheStoreKind::CompilerCache, &lease_id)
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
                let _ = fs::remove_file(action_path);
                self.remove_lru_file(RustCacheStoreKind::CompilerCache, &lease_id);
            }
            planned_actions.insert(lease_id.clone());
            removed_action_indices.insert(idx);
            total_remaining_count = total_remaining_count.saturating_sub(1);

            // Compute blobs newly unreferenced by remaining actions.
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
                if !still_referenced.contains(b.as_str()) {
                    let bpath = blobs_dir.join(b);
                    if let Ok(bm) = fs::symlink_metadata(&bpath) {
                        if bm.is_file() && !bm.file_type().is_symlink() {
                            let bl = bm.len();
                            let ba = bm.blocks().saturating_mul(512);
                            if dry_run || fs::remove_file(&bpath).is_ok() {
                                freed_log = freed_log.saturating_add(bl);
                                freed_alloc = freed_alloc.saturating_add(ba);
                            }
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

    /// Compute full bounded cache status across all three stores (or filtered by store/project).
    pub fn status(
        &self,
        req: &RustCacheStatusRequest,
        env_pins: &[EnvironmentCachePin],
        reuse_overlay: Option<RustCacheReuseSummary>,
    ) -> Result<RustCacheStatusReport, ApiError> {
        let budgets = self.budgets();
        let fs_type = probe_filesystem_type(&self.state_dir)
            .unwrap_or_else(|_| "unknown".to_string());
        let (active_res, _) = self.scan_reservations(false);
        let (entries, _) = self.scan_all_entries(env_pins, false);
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

                st.entries.push(RustCacheEntrySummary {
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

        Ok(RustCacheStatusReport {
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
        })
    }

    /// Execute a safe, bounded cache cleanup operation.
    ///
    /// Never removes pinned entries, private source, or retained environment data. Explains
    /// explicitly in `refusal_reason` whenever nothing is reclaimable or budget pressure remains
    /// due to active pins.
    pub fn cleanup(
        &self,
        req: &RustCacheCleanupRequest,
        env_pins: &[EnvironmentCachePin],
    ) -> Result<RustCacheCleanupResponse, ApiError> {
        req.validate()?;
        let _gov_lock = self.acquire_governance_lock()?;
        let budgets = self.budgets();
        let (active_res, _) = self.scan_reservations(!req.dry_run);
        let (mut entries, _) = self.scan_all_entries(env_pins, !req.dry_run);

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

        // First handle fine-grained compiler cache orphan blobs & bad files inside valid
        // unpinned namespaces for CorruptAndIncomplete / VersionMismatch / InactiveOverBudget.
        if matches!(
            req.mode,
            RustCacheCleanupMode::CorruptAndIncomplete
                | RustCacheCleanupMode::VersionMismatch
                | RustCacheCleanupMode::InactiveOverBudget
        ) {
            for e in &mut entries {
                if e.store != RustCacheStoreKind::CompilerCache || !matches_filter(e) {
                    continue;
                }
                if e.is_incomplete_artifact || e.pinned {
                    continue;
                }
                let has_bad = !e.bad_compiler_files.is_empty() || !e.orphan_blobs.is_empty();
                if !has_bad || e.health == RustCacheEntryHealth::Corrupt && e.allocated_bytes == 0 {
                    continue;
                }
                // Only clean individual bad files/orphan blobs here if the namespace also has
                // valid actions; completely bad namespaces are handled by whole-entry eviction.
                let all_bad = matches!(
                    e.health,
                    RustCacheEntryHealth::Corrupt
                        | RustCacheEntryHealth::VersionMismatch
                        | RustCacheEntryHealth::Incomplete
                ) && e
                    .health_detail
                    .as_deref()
                    .map_or(true, |d| !d.contains("alongside"));
                if all_bad {
                    continue;
                }
                let Ok(Some(ev_lock)) = self.try_acquire_eviction_lock(e.store, &e.entry_id) else {
                    continue;
                };
                for (bp, bhealth, _) in &e.bad_compiler_files {
                    let should_rm = match req.mode {
                        RustCacheCleanupMode::VersionMismatch => {
                            *bhealth == RustCacheEntryHealth::VersionMismatch
                        }
                        _ => true,
                    };
                    if should_rm {
                        let (l, a) = fs::symlink_metadata(bp)
                            .map(|m| (m.len(), m.blocks().saturating_mul(512)))
                            .unwrap_or((0, 0));
                        if req.dry_run || fs::remove_file(bp).is_ok() {
                            if *bhealth == RustCacheEntryHealth::Incomplete {
                                reclaimed_incomplete += 1;
                            }
                            reclaimed_logical = reclaimed_logical.saturating_add(l);
                            reclaimed_allocated = reclaimed_allocated.saturating_add(a);
                            e.allocated_bytes = e.allocated_bytes.saturating_sub(a);
                        }
                    }
                }
                if req.mode != RustCacheCleanupMode::VersionMismatch {
                    for ob in &e.orphan_blobs {
                        let (l, a) = fs::symlink_metadata(ob)
                            .map(|m| (m.len(), m.blocks().saturating_mul(512)))
                            .unwrap_or((0, 0));
                        if req.dry_run || fs::remove_file(ob).is_ok() {
                            reclaimed_orphan_blobs += 1;
                            reclaimed_logical = reclaimed_logical.saturating_add(l);
                            reclaimed_allocated = reclaimed_allocated.saturating_add(a);
                            e.allocated_bytes = e.allocated_bytes.saturating_sub(a);
                        }
                    }
                }
                drop(ev_lock);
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
                        let action_res = self.evict_single_compiler_action(
                            ns_id,
                            action_key,
                            req.dry_run,
                            env_pins,
                        )?;
                        if let Some(reclaimed) = action_res.reclaimed {
                            reclaimed_logical =
                                reclaimed_logical.saturating_add(reclaimed.logical_bytes);
                            reclaimed_allocated =
                                reclaimed_allocated.saturating_add(reclaimed.allocated_bytes);
                            reclaimed_orphan_blobs += action_res.reclaimed_orphan_blobs;
                            reclaimed_entries.push(reclaimed);
                        }
                        if let Some(skipped) = action_res.skipped {
                            skipped_pinned.push(skipped);
                        }
                        let remaining: u64 = entries
                            .iter()
                            .map(|e| e.allocated_bytes)
                            .sum::<u64>()
                            .saturating_sub(reclaimed_allocated);
                        let within_budget =
                            self.is_within_budgets(&entries, &active_res, &budgets, reclaimed_allocated);
                        let refusal_reason = if !skipped_pinned.is_empty() && reclaimed_entries.is_empty() {
                            Some(format!(
                                "cannot evict targeted compiler cache action '{eid}': actively pinned ({})",
                                skipped_pinned[0].pin_reasons.join(", ")
                            ))
                        } else if reclaimed_entries.is_empty() {
                            Some(format!("no matching compiler cache action '{eid}' found"))
                        } else {
                            None
                        };
                        return Ok(RustCacheCleanupResponse {
                            replayed: false,
                            dry_run: req.dry_run,
                            mode: req.mode,
                            reclaimed_entries,
                            reclaimed_logical_bytes: reclaimed_logical,
                            reclaimed_allocated_bytes: reclaimed_allocated,
                            reclaimed_incomplete_writes: reclaimed_incomplete,
                            reclaimed_orphan_blobs,
                            skipped_pinned_entries: skipped_pinned,
                            remaining_allocated_bytes: remaining,
                            within_budget,
                            refusal_reason,
                        });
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
                    |e| matches_filter(e) && e.health == RustCacheEntryHealth::VersionMismatch,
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
                    // 1. Always clean unpinned incomplete/corrupt/version-mismatch entries in scope.
                    let ev_bad = self.evict_to_free_tracking(
                        &mut entries,
                        u64::MAX,
                        |e| {
                            matches_filter(e)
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

        let remaining_allocated_bytes: u64 = entries.iter().map(|e| e.allocated_bytes).sum();
        let within_budget = self.is_within_budgets(&entries, &active_res, &budgets, 0);

        let refusal_reason = if !within_budget {
            let pinned_bytes: u64 = skipped_pinned.iter().map(|s| s.allocated_bytes).sum();
            let reason = format!(
                "cache remains over budget ({remaining_allocated_bytes} B allocated): nothing else is reclaimable because {} entry(ies) ({pinned_bytes} B) are actively pinned",
                skipped_pinned.len()
            );
            if !req.dry_run {
                self.record_budget_refusal_locked(&_gov_lock, "cleanup_nothing_reclaimable");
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

        Ok(RustCacheCleanupResponse {
            replayed: false,
            dry_run: req.dry_run,
            mode: req.mode,
            reclaimed_entries,
            reclaimed_logical_bytes: reclaimed_logical,
            reclaimed_allocated_bytes: reclaimed_allocated,
            reclaimed_incomplete_writes: reclaimed_incomplete,
            reclaimed_orphan_blobs,
            skipped_pinned_entries: skipped_pinned,
            remaining_allocated_bytes,
            within_budget,
            refusal_reason,
        })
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
    ) -> Result<SingleActionEvictionResult, ApiError> {
        if !is_lower_hex_64(ns_id) || !is_lower_hex_64(action_key) {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "compiler cache action target must be <64-hex-namespace>:<64-hex-action>",
            ));
        }
        let ns_dir = self.state_dir.join(COMPILER_NAMESPACES_REL).join(ns_id);
        let action_path = ns_dir.join("actions").join(format!("{action_key}.json"));
        let Ok(ameta) = fs::symlink_metadata(&action_path) else {
            return Ok(SingleActionEvictionResult::default());
        };
        let entry_label = format!("{ns_id}:{action_key}");

        // Check namespace-level pin and action-level pin.
        let (ns_locked, ns_reasons, _) =
            self.inspect_live_lease(RustCacheStoreKind::CompilerCache, ns_id, false);
        let (act_locked, act_reasons, _) =
            self.inspect_live_lease(RustCacheStoreKind::CompilerCache, &entry_label, false);
        let env_pinned = self
            .collect_environment_pins(env_pins)
            .into_iter()
            .any(|ep| {
                ep.is_active
                    && ep.compiler_cache_enabled
                    && ep.compiler_cache_namespace_id.as_deref() == Some(ns_id)
            });

        if ns_locked || act_locked || env_pinned {
            let mut reasons = ns_reasons;
            reasons.extend(act_reasons);
            if env_pinned {
                reasons.push("running_environment".to_string());
            }
            if reasons.is_empty() {
                reasons.push("active_lease".to_string());
            }
            return Ok(SingleActionEvictionResult {
                reclaimed: None,
                skipped: Some(RustCacheSkippedEntry {
                    store: RustCacheStoreKind::CompilerCache,
                    entry_id: entry_label,
                    project_id: None,
                    allocated_bytes: ameta.blocks().saturating_mul(512),
                    pin_reasons: reasons,
                }),
                reclaimed_orphan_blobs: 0,
            });
        }

        let Some(ns_ev_lock) =
            self.try_acquire_eviction_lock(RustCacheStoreKind::CompilerCache, ns_id)?
        else {
            return Ok(SingleActionEvictionResult {
                reclaimed: None,
                skipped: Some(RustCacheSkippedEntry {
                    store: RustCacheStoreKind::CompilerCache,
                    entry_id: entry_label,
                    project_id: None,
                    allocated_bytes: ameta.blocks().saturating_mul(512),
                    pin_reasons: vec!["active_lease".to_string()],
                }),
                reclaimed_orphan_blobs: 0,
            });
        };
        let Some(act_ev_lock) =
            self.try_acquire_eviction_lock(RustCacheStoreKind::CompilerCache, &entry_label)?
        else {
            return Ok(SingleActionEvictionResult {
                reclaimed: None,
                skipped: Some(RustCacheSkippedEntry {
                    store: RustCacheStoreKind::CompilerCache,
                    entry_id: entry_label,
                    project_id: None,
                    allocated_bytes: ameta.blocks().saturating_mul(512),
                    pin_reasons: vec!["active_lease".to_string()],
                }),
                reclaimed_orphan_blobs: 0,
            });
        };

        let mut logical = ameta.len();
        let mut allocated = ameta.blocks().saturating_mul(512);
        let mut orphan_count = 0u32;

        if !dry_run {
            let _ = fs::remove_file(&action_path);
            // Sweep blobs no longer referenced by any remaining action in this namespace.
            let mut still_referenced: BTreeSet<String> = BTreeSet::new();
            if let Ok(rd) = fs::read_dir(ns_dir.join("actions")) {
                for ent in rd.flatten() {
                    if let Some(bytes) = read_regular_nofollow_small(&ent.path(), 32 * 1024 * 1024)
                    {
                        if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&bytes) {
                            if let Some(arts) =
                                v.pointer("/payload/artifacts").and_then(|x| x.as_array())
                            {
                                for a in arts {
                                    if let Some(h) = a.get("sha256").and_then(|x| x.as_str()) {
                                        still_referenced.insert(h.to_string());
                                    }
                                }
                            }
                        }
                    }
                }
            }
            if let Ok(rd) = fs::read_dir(ns_dir.join("blobs")) {
                for ent in rd.flatten() {
                    let bname = ent.file_name();
                    let Some(s) = bname.to_str() else {
                        continue;
                    };
                    if s.starts_with('.') || still_referenced.contains(s) {
                        continue;
                    }
                    if let Ok(bm) = fs::symlink_metadata(ent.path()) {
                        let bl = bm.len();
                        let ba = bm.blocks().saturating_mul(512);
                        if fs::remove_file(ent.path()).is_ok() {
                            logical = logical.saturating_add(bl);
                            allocated = allocated.saturating_add(ba);
                            orphan_count += 1;
                        }
                    }
                }
            }
        }

        drop(act_ev_lock);
        drop(ns_ev_lock);

        Ok(SingleActionEvictionResult {
            reclaimed: Some(RustCacheReclaimedEntry {
                store: RustCacheStoreKind::CompilerCache,
                entry_id: entry_label,
                project_id: None,
                health: RustCacheEntryHealth::Valid,
                logical_bytes: logical,
                allocated_bytes: allocated,
                reason: "targeted_eviction".to_string(),
            }),
            skipped: None,
            reclaimed_orphan_blobs: orphan_count,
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
}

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
