//! Opt-in host-mediated Rust compiler result cache backend (`mediated_rustc_v1`).
//!
//! ## Evaluation of Direct `mbx` vs Host-Mediated Design
//! Direct host `mbx` (T-2236:3, T-921) does not fit MitiBox's container and trust constraints:
//! 1. It requires a directly writable shared `MBX_CACHE_DIR` inside build environments.
//! 2. It restores via hard links, which fail across `mitibox-quotafs` FUSE mount boundaries
//!    (`EXDEV`) and expose shared mutable inodes between environments if placed on one mount.
//! 3. It conflates producer and consumer write authority and provides no per-namespace HMAC
//!    authentication of restored compiler artifacts.
//! 4. It depends on an unbundled external binary (`mbx 1.29.2`) and version-specific lease file
//!    protocol.
//!
//! Instead, this module defines a narrow `CompilerCacheBackend` interface and implements one
//! opt-in backend (`MediatedRustcCacheBackend`):
//! - Host stores HMAC-SHA256-authenticated namespaces under `<state_dir>/rust-cache/` (never
//!   mounted into any container).
//! - Each opted-in container receives only a private socket directory bind-mounted `ro=true` at
//!   `/mitibox/rust/cache` containing `cache.sock`.
//! - Task containers bind to `MediatorRole::Consumer` (writes unconditionally denied).
//! - Only the separate trusted producer path (`seed_rust_compiler_cache_in_podman` /
//!   `mitibox rust seed-cache`) binds to `MediatorRole::TrustedProducer` to publish entries.
//! - `/usr/local/bin/mitibox-rustc-wrap` verifies SHA-256 digests locally and copies restored
//!   outputs into fresh private temp files (`nlink == 1`) inside the container's private
//!   `CARGO_TARGET_DIR`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mitibox_protocol::{
    ApiError, ErrorCode, ProjectId, RustCacheStoreKind, RustCompilerReuseReport, RustDepBundleId,
    RustEnvironmentConfig, TrustBoundaryId,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::podman::PinnedImageRef;
use crate::rust_cache_store::{CacheLeaseGuard, LeaseHolderKind, RustCacheStoreManager};
use crate::rust_cache_wire::{
    is_lower_hex_64, is_safe_single_filename, read_wire_frame, sha256_hex, write_wire_frame,
    ActionResp, FetchActionReq, LookupManifestReq, ManifestResp, ReportEventReq, StoreActionReq,
    WireActionStatus, WireArtifactPayload, WireEnvDep, WireEventKind, WireFileDep,
    WireFileDepKind, WireManifestCandidate, WireManifestStatus, MAX_ACTION_FRAME_BYTES,
    MAX_META_FRAME_BYTES, MSG_ACK_RESP, MSG_ACTION_RESP, MSG_ERROR_RESP, MSG_FETCH_ACTION_REQ,
    MSG_LOOKUP_MANIFEST_REQ, MSG_MANIFEST_RESP, MSG_REPORT_EVENT_REQ, MSG_STORE_ACTION_REQ,
    RUST_CACHE_BACKEND_NAME, RUST_CACHE_SCHEMA_VERSION,
};
use crate::rust_deps::{
    copy_sanitized_project, remove_readonly_tree, verify_rust_dep_bundle, RustDependencyPolicy,
    VerifiedImageToolchain, CONTAINER_RUSTUP_HOME, CONTAINER_RUST_CARGO_CONFIG_DIR,
    CONTAINER_RUST_CARGO_HOME, CONTAINER_RUST_DEPS_DIR, CONTAINER_RUST_TARGET_DIR,
    CONTAINER_RUST_WORKSPACE_DIR,
};

pub const CONTAINER_RUST_CACHE_DIR: &str = "/mitibox/rust/cache";
pub const CONTAINER_RUST_CACHE_SOCK: &str = "/mitibox/rust/cache/cache.sock";
pub const CONTAINER_RUSTC_WRAPPER_PATH: &str = "/usr/local/bin/mitibox-rustc-wrap";

const RUST_CACHE_SUBDIR: &str = "rust-cache";
const NAMESPACES_SUBDIR: &str = "namespaces";
const AUTH_KEY_FILE: &str = "auth.key";
const AUTH_KEY_LEN: usize = 32;
const MAX_MANIFEST_CANDIDATES: usize = 64;
const CACHE_SOCK_FILENAME: &str = "cache.sock";
const ACCEPT_POLL_INTERVAL: Duration = Duration::from_millis(10);
const CLIENT_IO_TIMEOUT: Duration = Duration::from_secs(30);

const HMAC_DOMAIN_MANIFEST: &[u8] = b"mitibox.rust-cache.hmac.manifest.v1\0";
const HMAC_DOMAIN_ACTION: &[u8] = b"mitibox.rust-cache.hmac.action.v1\0";

// ---------------------------------------------------------------------------
// Narrow backend interface & types
// ---------------------------------------------------------------------------

/// Typed rejection reasons returned when a cached entry fails authentication or integrity checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CacheRejectReason {
    InvalidAuthTag,
    ForeignNamespace,
    StaleEntry,
    CorruptEntry,
    CorruptArtifact,
    UnsafeArtifactPath,
    UnauthorizedProducer,
}

impl CacheRejectReason {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::InvalidAuthTag => "invalid_auth_tag",
            Self::ForeignNamespace => "foreign_namespace",
            Self::StaleEntry => "stale_entry",
            Self::CorruptEntry => "corrupt_entry",
            Self::CorruptArtifact => "corrupt_artifact",
            Self::UnsafeArtifactPath => "unsafe_artifact_path",
            Self::UnauthorizedProducer => "unauthorized_producer",
        }
    }
}

/// Host-enforced cache namespace scope preventing cross-project, cross-boundary, cross-image,
/// or cross-toolchain reuse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheNamespaceScope {
    pub schema_version: u32,
    pub trust_boundary: TrustBoundaryId,
    pub project_id: ProjectId,
    pub image_digest: String,
    pub toolchain: String,
}

impl CacheNamespaceScope {
    pub fn new(
        trust_boundary: TrustBoundaryId,
        project_id: ProjectId,
        image_digest: impl Into<String>,
        toolchain: impl Into<String>,
    ) -> Self {
        Self {
            schema_version: RUST_CACHE_SCHEMA_VERSION,
            trust_boundary,
            project_id,
            image_digest: image_digest.into(),
            toolchain: toolchain.into(),
        }
    }

    /// Deterministic 64-hex namespace ID derived from schema, boundary, project, image, toolchain.
    pub fn namespace_id(&self) -> String {
        let mut h = Sha256::new();
        h.update(b"mitibox.rust-cache.ns.v1\0");
        h.update(self.schema_version.to_le_bytes());
        for field in [
            self.trust_boundary.as_str(),
            self.project_id.as_str(),
            self.image_digest.as_str(),
            self.toolchain.as_str(),
        ] {
            h.update((field.len() as u64).to_le_bytes());
            h.update(field.as_bytes());
        }
        hex::encode(h.finalize())
    }
}

/// Host-constructed provenance attached only by trusted producer workflows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedProducerContext {
    pub producer_id: String,
    pub source_label: String,
    pub created_at_unix_secs: u64,
}

impl TrustedProducerContext {
    pub fn new(producer_id: impl Into<String>, source_label: impl Into<String>) -> Self {
        let created_at_unix_secs = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        Self {
            producer_id: producer_id.into(),
            source_label: source_label.into(),
            created_at_unix_secs,
        }
    }
}

/// Verified hit returned by `CompilerCacheBackend::fetch_action`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CachedActionHit {
    pub artifacts: Vec<WireArtifactPayload>,
    pub dep_info_filename: String,
    pub dep_info_template: String,
    pub stdout: Vec<u8>,
    pub stderr_template: Vec<u8>,
}

/// Input submitted by a trusted producer to `CompilerCacheBackend::store_action`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreActionInput {
    pub primary_key: String,
    pub action_key: String,
    pub file_deps: Vec<WireFileDep>,
    pub env_deps: Vec<WireEnvDep>,
    pub artifacts: Vec<WireArtifactPayload>,
    pub dep_info_filename: String,
    pub dep_info_template: String,
    pub stdout: Vec<u8>,
    pub stderr_template: Vec<u8>,
}

/// Lookup result distinguishing misses, rejected (stale/corrupt/foreign/tampered) entries,
/// and explicitly bypassed operations (disabled store, policy error, or unavailable lease).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FetchResult<T> {
    Hit(T),
    Miss,
    Rejected(CacheRejectReason),
    Bypassed(String),
}

/// Storage accounting for one namespace (logical bytes vs actual allocated filesystem blocks).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheNamespaceStats {
    pub namespace_id: String,
    pub backend: String,
    pub schema_version: u32,
    pub trust_boundary: TrustBoundaryId,
    pub project_id: ProjectId,
    pub image_digest: String,
    pub toolchain: String,
    pub manifest_count: u64,
    pub action_count: u64,
    pub blob_count: u64,
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
}

/// Narrow backend trait decoupling the host mediator from concrete cache storage.
pub trait CompilerCacheBackend: Send + Sync {
    fn backend_name(&self) -> &'static str;
    fn schema_version(&self) -> u32;
    fn lookup_manifest(
        &self,
        scope: &CacheNamespaceScope,
        primary_key: &str,
    ) -> FetchResult<Vec<WireManifestCandidate>>;
    fn fetch_action(
        &self,
        scope: &CacheNamespaceScope,
        primary_key: &str,
        action_key: &str,
    ) -> FetchResult<CachedActionHit>;
    fn store_action(
        &self,
        scope: &CacheNamespaceScope,
        producer: &TrustedProducerContext,
        input: StoreActionInput,
    ) -> Result<(), ApiError>;
    fn namespace_stats(&self, scope: &CacheNamespaceScope) -> Result<CacheNamespaceStats, ApiError>;
    /// Optional unified storage governance manager backing budget reservations and active leases.
    fn governance(&self) -> Option<Arc<RustCacheStoreManager>> {
        None
    }
}

// ---------------------------------------------------------------------------
// RFC 2104 HMAC-SHA256 & constant-time comparison
// ---------------------------------------------------------------------------

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    const BLOCK_SIZE: usize = 64;
    let mut k_pad = [0u8; BLOCK_SIZE];
    if key.len() > BLOCK_SIZE {
        let digest = Sha256::digest(key);
        k_pad[..32].copy_from_slice(&digest);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; BLOCK_SIZE];
    let mut opad = [0x5cu8; BLOCK_SIZE];
    for i in 0..BLOCK_SIZE {
        ipad[i] ^= k_pad[i];
        opad[i] ^= k_pad[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// Signed on-disk record schemas
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredFileDep {
    kind: u8,
    path: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredEnvDep {
    key: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredManifestCandidate {
    action_key: String,
    file_deps: Vec<StoredFileDep>,
    env_deps: Vec<StoredEnvDep>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestPayload {
    schema_version: u32,
    namespace_id: String,
    trust_boundary: String,
    project_id: String,
    image_digest: String,
    toolchain: String,
    primary_key: String,
    candidates: Vec<StoredManifestCandidate>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedManifestEnvelope {
    payload: ManifestPayload,
    hmac_sha256: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredArtifactMeta {
    filename: String,
    sha256: String,
    executable: bool,
    size: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActionPayload {
    schema_version: u32,
    namespace_id: String,
    trust_boundary: String,
    project_id: String,
    image_digest: String,
    toolchain: String,
    primary_key: String,
    action_key: String,
    producer: TrustedProducerContext,
    artifacts: Vec<StoredArtifactMeta>,
    dep_info_filename: String,
    dep_info_template: String,
    stdout_hex: String,
    stderr_template_hex: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedActionEnvelope {
    payload: ActionPayload,
    hmac_sha256: String,
}

pub(crate) struct InspectedActionRecord {
    pub schema_version: u32,
    pub namespace_id: String,
    pub trust_boundary: String,
    pub project_id: String,
    pub toolchain: String,
    pub action_key: String,
    pub artifacts: Vec<(String, u64)>,
    pub hmac_valid: bool,
}

pub(crate) struct InspectedManifestRecord {
    pub schema_version: u32,
    pub namespace_id: String,
    pub trust_boundary: String,
    pub project_id: String,
    pub toolchain: String,
    pub hmac_valid: bool,
}

pub(crate) fn inspect_signed_action_bytes(
    auth_key: Option<&[u8; AUTH_KEY_LEN]>,
    bytes: &[u8],
) -> Option<InspectedActionRecord> {
    let env: SignedActionEnvelope = serde_json::from_slice(bytes).ok()?;
    let hmac_valid = auth_key.is_some_and(|key| {
        let Ok(body) = serde_json::to_vec(&env.payload) else {
            return false;
        };
        let mut msg = Vec::with_capacity(HMAC_DOMAIN_ACTION.len() + body.len());
        msg.extend_from_slice(HMAC_DOMAIN_ACTION);
        msg.extend_from_slice(&body);
        let expected = hex::encode(hmac_sha256(key, &msg));
        constant_time_eq(expected.as_bytes(), env.hmac_sha256.as_bytes())
    });
    Some(InspectedActionRecord {
        schema_version: env.payload.schema_version,
        namespace_id: env.payload.namespace_id,
        trust_boundary: env.payload.trust_boundary,
        project_id: env.payload.project_id,
        toolchain: env.payload.toolchain,
        action_key: env.payload.action_key,
        artifacts: env
            .payload
            .artifacts
            .into_iter()
            .map(|a| (a.sha256, a.size))
            .collect(),
        hmac_valid,
    })
}

pub(crate) fn inspect_signed_manifest_bytes(
    auth_key: Option<&[u8; AUTH_KEY_LEN]>,
    bytes: &[u8],
) -> Option<InspectedManifestRecord> {
    let env: SignedManifestEnvelope = serde_json::from_slice(bytes).ok()?;
    let hmac_valid = auth_key.is_some_and(|key| {
        let Ok(body) = serde_json::to_vec(&env.payload) else {
            return false;
        };
        let mut msg = Vec::with_capacity(HMAC_DOMAIN_MANIFEST.len() + body.len());
        msg.extend_from_slice(HMAC_DOMAIN_MANIFEST);
        msg.extend_from_slice(&body);
        let expected = hex::encode(hmac_sha256(key, &msg));
        constant_time_eq(expected.as_bytes(), env.hmac_sha256.as_bytes())
    });
    Some(InspectedManifestRecord {
        schema_version: env.payload.schema_version,
        namespace_id: env.payload.namespace_id,
        trust_boundary: env.payload.trust_boundary,
        project_id: env.payload.project_id,
        toolchain: env.payload.toolchain,
        hmac_valid,
    })
}

// ---------------------------------------------------------------------------
// MediatedRustcCacheBackend
// ---------------------------------------------------------------------------

fn current_euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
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
                    format!("failed to create private cache dir: {e}"),
                )
            })?;
    }
    let meta = fs::symlink_metadata(path).map_err(|e| {
        ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!("failed to stat private cache dir: {e}"),
        )
    })?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "compiler cache path must be a real directory, not a symlink",
        ));
    }
    if meta.uid() != current_euid() {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "compiler cache directory owner UID mismatch",
        ));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!("compiler cache directory has insecure mode 0o{mode:04o} (must be 0700)"),
        ));
    }
    Ok(())
}

fn read_regular_nofollow(path: &Path) -> Result<Vec<u8>, CacheRejectReason> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| CacheRejectReason::CorruptEntry)?;
    let meta = file.metadata().map_err(|_| CacheRejectReason::CorruptEntry)?;
    if !meta.is_file() || meta.uid() != current_euid() {
        return Err(CacheRejectReason::CorruptEntry);
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)
        .map_err(|_| CacheRejectReason::CorruptEntry)?;
    Ok(buf)
}

fn write_atomic_readonly(path: &Path, bytes: &[u8]) -> Result<(), ApiError> {
    let parent = path
        .parent()
        .ok_or_else(|| ApiError::new(ErrorCode::Internal, "cache entry has no parent dir"))?;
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
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("cache temp open failed: {e}")))?;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(ApiError::new(
            ErrorCode::Internal,
            format!("cache temp write failed: {e}"),
        ));
    }
    drop(f);
    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o400)).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ApiError::new(
            ErrorCode::Internal,
            format!("cache chmod 0400 failed: {e}"),
        )
    })?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        ApiError::new(
            ErrorCode::Internal,
            format!("cache atomic rename failed: {e}"),
        )
    })?;
    Ok(())
}

fn load_or_create_auth_key(cache_root: &Path) -> Result<[u8; AUTH_KEY_LEN], ApiError> {
    let key_path = cache_root.join(AUTH_KEY_FILE);
    match fs::symlink_metadata(&key_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_file() {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    "compiler cache auth.key must be a regular file",
                ));
            }
            if meta.uid() != current_euid() {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    "compiler cache auth.key owner UID mismatch",
                ));
            }
            let mode = meta.mode() & 0o7777;
            if mode & 0o077 != 0 {
                return Err(ApiError::new(
                    ErrorCode::RuntimeUnavailable,
                    format!("compiler cache auth.key has insecure mode 0o{mode:04o} (must be 0400)"),
                ));
            }
            let bytes = read_regular_nofollow(&key_path).map_err(|_| {
                ApiError::new(
                    ErrorCode::RuntimeUnavailable,
                    "failed to read compiler cache auth.key",
                )
            })?;
            let key: [u8; AUTH_KEY_LEN] = bytes.try_into().map_err(|_| {
                ApiError::new(
                    ErrorCode::Conflict,
                    "compiler cache auth.key has unexpected length",
                )
            })?;
            Ok(key)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            let mut key = [0u8; AUTH_KEY_LEN];
            File::open("/dev/urandom")
                .and_then(|mut f| f.read_exact(&mut key))
                .map_err(|e| {
                    ApiError::new(
                        ErrorCode::RuntimeUnavailable,
                        format!("failed to generate compiler cache auth key: {e}"),
                    )
                })?;
            // Avoid clobbering a racing creator by using create_new then re-reading on AlreadyExists.
            let mut f = match OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&key_path)
            {
                Ok(f) => f,
                Err(ce) if ce.kind() == io::ErrorKind::AlreadyExists => {
                    return load_or_create_auth_key(cache_root);
                }
                Err(ce) => {
                    return Err(ApiError::new(
                        ErrorCode::RuntimeUnavailable,
                        format!("failed to create compiler cache auth.key: {ce}"),
                    ));
                }
            };
            if let Err(we) = f.write_all(&key).and_then(|_| f.sync_all()) {
                let _ = fs::remove_file(&key_path);
                return Err(ApiError::new(
                    ErrorCode::RuntimeUnavailable,
                    format!("failed to write compiler cache auth.key: {we}"),
                ));
            }
            drop(f);
            fs::set_permissions(&key_path, fs::Permissions::from_mode(0o400)).map_err(|e| {
                ApiError::new(
                    ErrorCode::RuntimeUnavailable,
                    format!("failed to chmod compiler cache auth.key: {e}"),
                )
            })?;
            Ok(key)
        }
        Err(e) => Err(ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!("failed to inspect compiler cache auth.key: {e}"),
        )),
    }
}

/// Host-side authenticated compiler cache backend stored under `<state_dir>/rust-cache/`.
#[derive(Debug, Clone)]
pub struct MediatedRustcCacheBackend {
    root: PathBuf,
    auth_key: [u8; AUTH_KEY_LEN],
    governance: Option<Arc<RustCacheStoreManager>>,
}

impl MediatedRustcCacheBackend {
    pub fn open(cache_root: &Path) -> Result<Self, ApiError> {
        ensure_private_dir(cache_root)?;
        ensure_private_dir(&cache_root.join(NAMESPACES_SUBDIR))?;
        let auth_key = load_or_create_auth_key(cache_root)?;
        Ok(Self {
            root: cache_root.to_path_buf(),
            auth_key,
            governance: None,
        })
    }

    pub fn open_for_state_dir(state_dir: &Path) -> Result<Self, ApiError> {
        let gov = Arc::new(RustCacheStoreManager::open_with_persisted_budgets(state_dir)?);
        Self::open_with_governance(state_dir, gov)
    }

    pub fn open_with_governance(
        state_dir: &Path,
        governance: Arc<RustCacheStoreManager>,
    ) -> Result<Self, ApiError> {
        let mut backend = Self::open(&state_dir.join(RUST_CACHE_SUBDIR))?;
        backend.governance = Some(governance);
        Ok(backend)
    }

    pub fn root_dir(&self) -> &Path {
        &self.root
    }

    pub fn namespace_dir(&self, scope: &CacheNamespaceScope) -> PathBuf {
        self.root
            .join(NAMESPACES_SUBDIR)
            .join(scope.namespace_id())
    }

    fn ensure_namespace_dirs(&self, scope: &CacheNamespaceScope) -> Result<PathBuf, ApiError> {
        let ns_dir = self.namespace_dir(scope);
        for sub in [
            ns_dir.clone(),
            ns_dir.join("manifests"),
            ns_dir.join("actions"),
            ns_dir.join("blobs"),
        ] {
            ensure_private_dir(&sub)?;
        }
        Ok(ns_dir)
    }

    fn sign_manifest(&self, payload: &ManifestPayload) -> Result<String, ApiError> {
        let body = serde_json::to_vec(payload)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("manifest encode failed: {e}")))?;
        let mut msg = Vec::with_capacity(HMAC_DOMAIN_MANIFEST.len() + body.len());
        msg.extend_from_slice(HMAC_DOMAIN_MANIFEST);
        msg.extend_from_slice(&body);
        Ok(hex::encode(hmac_sha256(&self.auth_key, &msg)))
    }

    fn sign_action(&self, payload: &ActionPayload) -> Result<String, ApiError> {
        let body = serde_json::to_vec(payload)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("action encode failed: {e}")))?;
        let mut msg = Vec::with_capacity(HMAC_DOMAIN_ACTION.len() + body.len());
        msg.extend_from_slice(HMAC_DOMAIN_ACTION);
        msg.extend_from_slice(&body);
        Ok(hex::encode(hmac_sha256(&self.auth_key, &msg)))
    }

    fn verify_scope_fields(
        expected: &CacheNamespaceScope,
        schema_version: u32,
        namespace_id: &str,
        trust_boundary: &str,
        project_id: &str,
        image_digest: &str,
        toolchain: &str,
    ) -> Result<(), CacheRejectReason> {
        if schema_version != RUST_CACHE_SCHEMA_VERSION {
            return Err(CacheRejectReason::StaleEntry);
        }
        if namespace_id != expected.namespace_id()
            || trust_boundary != expected.trust_boundary.as_str()
            || project_id != expected.project_id.as_str()
            || image_digest != expected.image_digest
            || toolchain != expected.toolchain
        {
            return Err(CacheRejectReason::ForeignNamespace);
        }
        Ok(())
    }

    fn acquire_ns_lock(ns_dir: &Path) -> Result<File, ApiError> {
        let lock_path = ns_dir.join(".write.lock");
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("lock open failed: {e}")))?;
        // SAFETY: valid file descriptor passed to flock.
        let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
        if rc != 0 {
            return Err(ApiError::new(
                ErrorCode::Internal,
                format!("flock failed: {}", io::Error::last_os_error()),
            ));
        }
        Ok(file)
    }

    fn count_dir_usage(dir: &Path) -> (u64, u64, u64) {
        let Ok(entries) = fs::read_dir(dir) else {
            return (0, 0, 0);
        };
        let mut count = 0u64;
        let mut logical = 0u64;
        let mut allocated = 0u64;
        for entry in entries.flatten() {
            let name = entry.file_name();
            if name.to_str().is_some_and(|s| s.starts_with('.')) {
                continue;
            }
            if let Ok(meta) = fs::symlink_metadata(entry.path()) {
                if meta.is_file() {
                    count += 1;
                    logical = logical.saturating_add(meta.len());
                    allocated = allocated.saturating_add(meta.blocks().saturating_mul(512));
                }
            }
        }
        (count, logical, allocated)
    }
}

impl CompilerCacheBackend for MediatedRustcCacheBackend {
    fn backend_name(&self) -> &'static str {
        RUST_CACHE_BACKEND_NAME
    }

    fn schema_version(&self) -> u32 {
        RUST_CACHE_SCHEMA_VERSION
    }

    fn lookup_manifest(
        &self,
        scope: &CacheNamespaceScope,
        primary_key: &str,
    ) -> FetchResult<Vec<WireManifestCandidate>> {
        if !is_lower_hex_64(primary_key) {
            return FetchResult::Rejected(CacheRejectReason::CorruptEntry);
        }
        let ns_id = scope.namespace_id();
        if let Some(ref gov) = self.governance {
            match gov.effective_budgets() {
                Ok(b) if b.is_store_disabled(RustCacheStoreKind::CompilerCache) => {
                    gov.record_budget_bypass("cache_store_disabled");
                    return FetchResult::Bypassed("cache_store_disabled".to_string());
                }
                Ok(_) => {}
                Err(_) => {
                    gov.record_budget_bypass("cache_policy_corrupt");
                    return FetchResult::Bypassed("cache_policy_corrupt".to_string());
                }
            }
        }
        let _reader_lease = match self.governance.as_ref() {
            Some(gov) => match gov.acquire_lease(
                RustCacheStoreKind::CompilerCache,
                &ns_id,
                LeaseHolderKind::ActiveReader,
                scope.project_id.as_str(),
            ) {
                Ok(guard) => Some(guard),
                Err(_) => {
                    gov.record_budget_bypass("cache_lease_unavailable");
                    return FetchResult::Bypassed("cache_lease_unavailable".to_string());
                }
            },
            None => None,
        };
        let path = self
            .namespace_dir(scope)
            .join("manifests")
            .join(format!("{primary_key}.json"));
        match fs::symlink_metadata(&path) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return FetchResult::Miss,
            Err(_) => return FetchResult::Rejected(CacheRejectReason::CorruptEntry),
        }
        let bytes = match read_regular_nofollow(&path) {
            Ok(b) => b,
            Err(r) => return FetchResult::Rejected(r),
        };
        let env: SignedManifestEnvelope = match serde_json::from_slice(&bytes) {
            Ok(e) => e,
            Err(_) => return FetchResult::Rejected(CacheRejectReason::CorruptEntry),
        };
        if let Err(r) = Self::verify_scope_fields(
            scope,
            env.payload.schema_version,
            &env.payload.namespace_id,
            &env.payload.trust_boundary,
            &env.payload.project_id,
            &env.payload.image_digest,
            &env.payload.toolchain,
        ) {
            return FetchResult::Rejected(r);
        }
        let expected_sig = match self.sign_manifest(&env.payload) {
            Ok(s) => s,
            Err(_) => return FetchResult::Rejected(CacheRejectReason::CorruptEntry),
        };
        if !constant_time_eq(expected_sig.as_bytes(), env.hmac_sha256.as_bytes()) {
            return FetchResult::Rejected(CacheRejectReason::InvalidAuthTag);
        }
        if env.payload.primary_key != primary_key {
            return FetchResult::Rejected(CacheRejectReason::ForeignNamespace);
        }

        let mut candidates = Vec::with_capacity(env.payload.candidates.len());
        for c in env.payload.candidates {
            if !is_lower_hex_64(&c.action_key) {
                return FetchResult::Rejected(CacheRejectReason::CorruptEntry);
            }
            let mut file_deps = Vec::with_capacity(c.file_deps.len());
            for fd in c.file_deps {
                let Ok(kind) = WireFileDepKind::from_u8(fd.kind) else {
                    return FetchResult::Rejected(CacheRejectReason::CorruptEntry);
                };
                file_deps.push(WireFileDep {
                    kind,
                    path: fd.path,
                });
            }
            let env_deps = c
                .env_deps
                .into_iter()
                .map(|ed| WireEnvDep {
                    key: ed.key,
                    value: ed.value,
                })
                .collect();
            candidates.push(WireManifestCandidate {
                action_key: c.action_key,
                file_deps,
                env_deps,
            });
        }
        if let Some(ref gov) = self.governance {
            gov.touch_entry(RustCacheStoreKind::CompilerCache, &ns_id);
        }
        FetchResult::Hit(candidates)
    }

    fn fetch_action(
        &self,
        scope: &CacheNamespaceScope,
        primary_key: &str,
        action_key: &str,
    ) -> FetchResult<CachedActionHit> {
        if !is_lower_hex_64(primary_key) || !is_lower_hex_64(action_key) {
            return FetchResult::Rejected(CacheRejectReason::CorruptEntry);
        }
        let ns_id = scope.namespace_id();
        if let Some(ref gov) = self.governance {
            match gov.effective_budgets() {
                Ok(b) if b.is_store_disabled(RustCacheStoreKind::CompilerCache) => {
                    gov.record_budget_bypass("cache_store_disabled");
                    return FetchResult::Bypassed("cache_store_disabled".to_string());
                }
                Ok(_) => {}
                Err(_) => {
                    gov.record_budget_bypass("cache_policy_corrupt");
                    return FetchResult::Bypassed("cache_policy_corrupt".to_string());
                }
            }
        }
        let _reader_lease = match self.governance.as_ref() {
            Some(gov) => match gov.acquire_lease(
                RustCacheStoreKind::CompilerCache,
                &ns_id,
                LeaseHolderKind::ActiveReader,
                scope.project_id.as_str(),
            ) {
                Ok(guard) => Some(guard),
                Err(_) => {
                    gov.record_budget_bypass("cache_lease_unavailable");
                    return FetchResult::Bypassed("cache_lease_unavailable".to_string());
                }
            },
            None => None,
        };
        let ns_dir = self.namespace_dir(scope);
        let action_path = ns_dir.join("actions").join(format!("{action_key}.json"));
        match fs::symlink_metadata(&action_path) {
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => return FetchResult::Miss,
            Err(_) => return FetchResult::Rejected(CacheRejectReason::CorruptEntry),
        }
        let bytes = match read_regular_nofollow(&action_path) {
            Ok(b) => b,
            Err(r) => return FetchResult::Rejected(r),
        };
        let env: SignedActionEnvelope = match serde_json::from_slice(&bytes) {
            Ok(e) => e,
            Err(_) => return FetchResult::Rejected(CacheRejectReason::CorruptEntry),
        };
        if let Err(r) = Self::verify_scope_fields(
            scope,
            env.payload.schema_version,
            &env.payload.namespace_id,
            &env.payload.trust_boundary,
            &env.payload.project_id,
            &env.payload.image_digest,
            &env.payload.toolchain,
        ) {
            return FetchResult::Rejected(r);
        }
        let expected_sig = match self.sign_action(&env.payload) {
            Ok(s) => s,
            Err(_) => return FetchResult::Rejected(CacheRejectReason::CorruptEntry),
        };
        if !constant_time_eq(expected_sig.as_bytes(), env.hmac_sha256.as_bytes()) {
            return FetchResult::Rejected(CacheRejectReason::InvalidAuthTag);
        }
        if env.payload.primary_key != primary_key || env.payload.action_key != action_key {
            return FetchResult::Rejected(CacheRejectReason::ForeignNamespace);
        }
        if !is_safe_single_filename(&env.payload.dep_info_filename) {
            return FetchResult::Rejected(CacheRejectReason::UnsafeArtifactPath);
        }
        let stdout = match hex::decode(&env.payload.stdout_hex) {
            Ok(b) => b,
            Err(_) => return FetchResult::Rejected(CacheRejectReason::CorruptEntry),
        };
        let stderr_template = match hex::decode(&env.payload.stderr_template_hex) {
            Ok(b) => b,
            Err(_) => return FetchResult::Rejected(CacheRejectReason::CorruptEntry),
        };

        let mut artifacts = Vec::with_capacity(env.payload.artifacts.len());
        for art in env.payload.artifacts {
            if !is_safe_single_filename(&art.filename) {
                return FetchResult::Rejected(CacheRejectReason::UnsafeArtifactPath);
            }
            if !is_lower_hex_64(&art.sha256) {
                return FetchResult::Rejected(CacheRejectReason::CorruptEntry);
            }
            let blob_path = ns_dir.join("blobs").join(&art.sha256);
            let blob_bytes = match read_regular_nofollow(&blob_path) {
                Ok(b) => b,
                Err(_) => return FetchResult::Rejected(CacheRejectReason::CorruptArtifact),
            };
            if blob_bytes.len() as u64 != art.size || sha256_hex(&blob_bytes) != art.sha256 {
                return FetchResult::Rejected(CacheRejectReason::CorruptArtifact);
            }
            artifacts.push(WireArtifactPayload {
                filename: art.filename,
                sha256: art.sha256,
                executable: art.executable,
                bytes: blob_bytes,
            });
        }

        if let Some(ref gov) = self.governance {
            gov.touch_entry(RustCacheStoreKind::CompilerCache, &ns_id);
            gov.touch_entry(
                RustCacheStoreKind::CompilerCache,
                &format!("{ns_id}:{action_key}"),
            );
        }
        FetchResult::Hit(CachedActionHit {
            artifacts,
            dep_info_filename: env.payload.dep_info_filename,
            dep_info_template: env.payload.dep_info_template,
            stdout,
            stderr_template,
        })
    }

    fn store_action(
        &self,
        scope: &CacheNamespaceScope,
        producer: &TrustedProducerContext,
        input: StoreActionInput,
    ) -> Result<(), ApiError> {
        if !is_lower_hex_64(&input.primary_key) || !is_lower_hex_64(&input.action_key) {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "cache primary/action keys must be 64 lowercase hex",
            ));
        }
        if !is_safe_single_filename(&input.dep_info_filename) {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "unsafe dep-info artifact filename",
            ));
        }
        for art in &input.artifacts {
            if !is_safe_single_filename(&art.filename) {
                return Err(ApiError::new(
                    ErrorCode::InvalidRequest,
                    format!("unsafe artifact filename '{}'", art.filename),
                ));
            }
            if !is_lower_hex_64(&art.sha256) || sha256_hex(&art.bytes) != art.sha256 {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    format!("artifact '{}' SHA-256 verification failed on store", art.filename),
                ));
            }
        }

        let ns_id = scope.namespace_id();
        let ns_dir = self.namespace_dir(scope);

        // Pre-build the signed action JSON so we reserve its EXACT block-rounded footprint rather
        // than a fixed guess!
        let stored_artifacts: Vec<StoredArtifactMeta> = input
            .artifacts
            .iter()
            .map(|art| StoredArtifactMeta {
                filename: art.filename.clone(),
                sha256: art.sha256.clone(),
                executable: art.executable,
                size: art.bytes.len() as u64,
            })
            .collect();
        let action_payload = ActionPayload {
            schema_version: RUST_CACHE_SCHEMA_VERSION,
            namespace_id: scope.namespace_id(),
            trust_boundary: scope.trust_boundary.to_string(),
            project_id: scope.project_id.to_string(),
            image_digest: scope.image_digest.clone(),
            toolchain: scope.toolchain.clone(),
            primary_key: input.primary_key.clone(),
            action_key: input.action_key.clone(),
            producer: producer.clone(),
            artifacts: stored_artifacts,
            dep_info_filename: input.dep_info_filename,
            dep_info_template: input.dep_info_template,
            stdout_hex: hex::encode(&input.stdout),
            stderr_template_hex: hex::encode(&input.stderr_template),
        };
        let action_hmac = self.sign_action(&action_payload)?;
        let action_env = SignedActionEnvelope {
            payload: action_payload,
            hmac_sha256: action_hmac,
        };
        let action_bytes = serde_json::to_vec(&action_env)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("action json encode: {e}")))?;

        let new_cand = StoredManifestCandidate {
            action_key: input.action_key.clone(),
            file_deps: input
                .file_deps
                .into_iter()
                .map(|fd| StoredFileDep {
                    kind: fd.kind as u8,
                    path: fd.path,
                })
                .collect(),
            env_deps: input
                .env_deps
                .into_iter()
                .map(|ed| StoredEnvDep {
                    key: ed.key,
                    value: ed.value,
                })
                .collect(),
        };

        let round_alloc = |byte_len: usize| -> u64 {
            let len = byte_len as u64;
            len.div_ceil(4096).max(1).saturating_mul(4096)
        };

        let build_merged_manifest = |mpath: &Path| -> Result<(Vec<u8>, u64), ApiError> {
            let old_alloc = fs::symlink_metadata(mpath)
                .ok()
                .filter(|m| m.is_file() && !m.file_type().is_symlink())
                .map(|m| m.blocks().saturating_mul(512))
                .unwrap_or(0);
            let mut candidates: Vec<StoredManifestCandidate> = match read_regular_nofollow(mpath) {
                Ok(existing) => serde_json::from_slice::<SignedManifestEnvelope>(&existing)
                    .ok()
                    .filter(|env| {
                        Self::verify_scope_fields(
                            scope,
                            env.payload.schema_version,
                            &env.payload.namespace_id,
                            &env.payload.trust_boundary,
                            &env.payload.project_id,
                            &env.payload.image_digest,
                            &env.payload.toolchain,
                        )
                        .is_ok()
                            && self.sign_manifest(&env.payload).is_ok_and(|s| {
                                constant_time_eq(s.as_bytes(), env.hmac_sha256.as_bytes())
                            })
                    })
                    .map(|env| env.payload.candidates)
                    .unwrap_or_default(),
                Err(_) => Vec::new(),
            };
            candidates.retain(|c| c.action_key != new_cand.action_key);
            candidates.insert(0, new_cand.clone());
            candidates.truncate(MAX_MANIFEST_CANDIDATES);

            let manifest_payload = ManifestPayload {
                schema_version: RUST_CACHE_SCHEMA_VERSION,
                namespace_id: scope.namespace_id(),
                trust_boundary: scope.trust_boundary.to_string(),
                project_id: scope.project_id.to_string(),
                image_digest: scope.image_digest.clone(),
                toolchain: scope.toolchain.clone(),
                primary_key: input.primary_key.clone(),
                candidates,
            };
            let manifest_hmac = self.sign_manifest(&manifest_payload)?;
            let manifest_env = SignedManifestEnvelope {
                payload: manifest_payload,
                hmac_sha256: manifest_hmac,
            };
            let bytes = serde_json::to_vec(&manifest_env).map_err(|e| {
                ApiError::new(ErrorCode::Internal, format!("manifest json encode: {e}"))
            })?;
            Ok((bytes, old_alloc))
        };

        let compute_needed_alloc = |ns_dir_cur: &Path, manifest_bytes: &[u8], old_manifest_alloc: u64| -> u64 {
            let action_path = ns_dir_cur
                .join("actions")
                .join(format!("{}.json", input.action_key));
            let old_action_alloc = fs::symlink_metadata(&action_path)
                .ok()
                .filter(|m| m.is_file() && !m.file_type().is_symlink())
                .map(|m| m.blocks().saturating_mul(512))
                .unwrap_or(0);
            let mut needed = round_alloc(action_bytes.len()).saturating_sub(old_action_alloc);
            needed = needed.saturating_add(
                round_alloc(manifest_bytes.len()).saturating_sub(old_manifest_alloc),
            );
            let mut seen_new_blobs = std::collections::BTreeSet::new();
            for art in &input.artifacts {
                if seen_new_blobs.insert(art.sha256.as_str())
                    && !ns_dir_cur.join("blobs").join(&art.sha256).exists()
                {
                    needed = needed.saturating_add(round_alloc(art.bytes.len()));
                }
            }
            needed
        };

        let manifest_path_pre = ns_dir
            .join("manifests")
            .join(format!("{}.json", input.primary_key));
        let (pre_manifest_bytes, pre_old_manifest_alloc) =
            build_merged_manifest(&manifest_path_pre)?;
        let initial_needed =
            compute_needed_alloc(&ns_dir, &pre_manifest_bytes, pre_old_manifest_alloc);

        // Phase 1 reservation (allows evicting unpinned older entries across all namespaces).
        let mut reservation = if let Some(ref gov) = self.governance {
            match gov.reserve_budget(
                RustCacheStoreKind::CompilerCache,
                Some(&scope.project_id),
                initial_needed,
                "compiler_cache_store",
                &[],
            ) {
                Ok(r) => Some(r),
                Err(err) => {
                    let reason = err
                        .details
                        .get("reason")
                        .map(String::as_str)
                        .unwrap_or("cache_budget_exceeded");
                    if reason != "cache_store_disabled" {
                        gov.record_budget_bypass(reason);
                    }
                    return Err(err);
                }
            }
        } else {
            None
        };

        // Acquire active writer lease (propagating error — NEVER proceeding unprotected!) so
        // nothing inside this namespace can be evicted while we re-check reused blobs and write.
        let _writer_lease = match self.governance.as_ref() {
            Some(gov) => Some(gov.acquire_lease(
                RustCacheStoreKind::CompilerCache,
                &ns_id,
                LeaseHolderKind::ActiveWriter,
                scope.project_id.as_str(),
            )?),
            None => None,
        };
        let ns_dir = self.ensure_namespace_dirs(scope)?;
        let _lock = Self::acquire_ns_lock(&ns_dir)?;

        // Recompute exact merged manifest & existing blobs NOW that the namespace is pinned and
        // write-locked! If Phase 1 evicted a blob or manifest that was previously credited as
        // existing, `exact_needed` reflects its full re-allocation and we MUST re-reserve BEFORE
        // writing a single byte so an over-budget write can never be committed.
        let manifest_path = ns_dir
            .join("manifests")
            .join(format!("{}.json", input.primary_key));
        let (manifest_bytes, old_manifest_alloc) = build_merged_manifest(&manifest_path)?;
        let exact_needed = compute_needed_alloc(&ns_dir, &manifest_bytes, old_manifest_alloc);

        if let Some(ref gov) = self.governance {
            let current_reserved = reservation.as_ref().map(|r| r.reserved_bytes()).unwrap_or(0);
            if exact_needed > current_reserved {
                drop(reservation.take());
                match gov.reserve_budget(
                    RustCacheStoreKind::CompilerCache,
                    Some(&scope.project_id),
                    exact_needed,
                    "compiler_cache_store_exact",
                    &[],
                ) {
                    Ok(r) => {
                        reservation = Some(r);
                    }
                    Err(err) => {
                        let reason = err
                            .details
                            .get("reason")
                            .map(String::as_str)
                            .unwrap_or("cache_budget_exceeded");
                        if reason != "cache_store_disabled" {
                            gov.record_budget_bypass(reason);
                        }
                        return Err(err);
                    }
                }
            }
        }

        // 1. Write content-addressed immutable blobs first.
        for art in &input.artifacts {
            let blob_path = ns_dir.join("blobs").join(&art.sha256);
            if !blob_path.exists() {
                write_atomic_readonly(&blob_path, &art.bytes)?;
            }
        }

        // 2. Write signed action record.
        let action_path = ns_dir
            .join("actions")
            .join(format!("{}.json", input.action_key));
        write_atomic_readonly(&action_path, &action_bytes)?;

        // 3. Write signed merged manifest.
        write_atomic_readonly(&manifest_path, &manifest_bytes)?;
        if let Some(ref gov) = self.governance {
            gov.touch_entry(RustCacheStoreKind::CompilerCache, &ns_id);
        }
        if let Some(res) = reservation {
            res.commit();
        }
        Ok(())
    }

    fn namespace_stats(&self, scope: &CacheNamespaceScope) -> Result<CacheNamespaceStats, ApiError> {
        let ns_dir = self.namespace_dir(scope);
        let (manifest_count, m_log, m_alloc) = Self::count_dir_usage(&ns_dir.join("manifests"));
        let (action_count, a_log, a_alloc) = Self::count_dir_usage(&ns_dir.join("actions"));
        let (blob_count, b_log, b_alloc) = Self::count_dir_usage(&ns_dir.join("blobs"));
        Ok(CacheNamespaceStats {
            namespace_id: scope.namespace_id(),
            backend: self.backend_name().to_string(),
            schema_version: self.schema_version(),
            trust_boundary: scope.trust_boundary.clone(),
            project_id: scope.project_id.clone(),
            image_digest: scope.image_digest.clone(),
            toolchain: scope.toolchain.clone(),
            manifest_count,
            action_count,
            blob_count,
            logical_bytes: m_log.saturating_add(a_log).saturating_add(b_log),
            allocated_bytes: m_alloc.saturating_add(a_alloc).saturating_add(b_alloc),
        })
    }

    fn governance(&self) -> Option<Arc<RustCacheStoreManager>> {
        self.governance.clone()
    }
}

// ---------------------------------------------------------------------------
// Per-environment Unix-socket mediator (Consumer vs TrustedProducer)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub enum MediatorRole {
    /// Read-only task consumer socket; `StoreAction` is unconditionally rejected.
    Consumer,
    /// Separate trusted host producer socket allowed to publish authenticated entries.
    TrustedProducer(TrustedProducerContext),
}

struct MediatorMetrics {
    report: RustCompilerReuseReport,
    producer_writes_denied: u32,
}

impl MediatorMetrics {
    fn new(backend_name: &str) -> Self {
        Self {
            report: RustCompilerReuseReport::enabled_empty(backend_name),
            producer_writes_denied: 0,
        }
    }
}

/// Host-side Unix-socket mediator scoped to one fixed namespace and role.
pub struct RustCacheMediator {
    sock_dir: PathBuf,
    sock_path: PathBuf,
    stop_flag: Arc<AtomicBool>,
    metrics: Arc<Mutex<MediatorMetrics>>,
    _consumer_lease: Option<CacheLeaseGuard>,
    thread: Option<JoinHandle<()>>,
}

impl RustCacheMediator {
    pub fn start(
        backend: Arc<dyn CompilerCacheBackend>,
        scope: CacheNamespaceScope,
        role: MediatorRole,
        sock_dir: &Path,
    ) -> Result<Self, ApiError> {
        ensure_private_dir(sock_dir)?;
        let sock_path = sock_dir.join(CACHE_SOCK_FILENAME);
        if let Ok(meta) = fs::symlink_metadata(&sock_path) {
            if meta.file_type().is_symlink() {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    "refusing to replace symlink at cache mediator socket path",
                ));
            }
            let _ = fs::remove_file(&sock_path);
        }

        let listener = UnixListener::bind(&sock_path).map_err(|e| {
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("failed to bind cache mediator socket: {e}"),
            )
        })?;
        fs::set_permissions(&sock_path, fs::Permissions::from_mode(0o600)).map_err(|e| {
            let _ = fs::remove_file(&sock_path);
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("failed to chmod cache mediator socket: {e}"),
            )
        })?;
        listener.set_nonblocking(true).map_err(|e| {
            let _ = fs::remove_file(&sock_path);
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("failed to set mediator socket non-blocking: {e}"),
            )
        })?;

        let consumer_lease = match (&role, backend.governance()) {
            (MediatorRole::Consumer, Some(gov)) => Some(gov.acquire_lease(
                RustCacheStoreKind::CompilerCache,
                &scope.namespace_id(),
                LeaseHolderKind::ActiveReader,
                format!("mediator:{}", scope.project_id),
            )?),
            _ => None,
        };

        let stop_flag = Arc::new(AtomicBool::new(false));
        let metrics = Arc::new(Mutex::new(MediatorMetrics::new(backend.backend_name())));
        let expected_uid = current_euid();

        let stop_t = stop_flag.clone();
        let metrics_t = metrics.clone();
        let thread = thread::spawn(move || {
            while !stop_t.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let backend_c = backend.clone();
                        let scope_c = scope.clone();
                        let role_c = role.clone();
                        let metrics_c = metrics_t.clone();
                        thread::spawn(move || {
                            handle_mediator_conn(
                                stream,
                                expected_uid,
                                backend_c,
                                scope_c,
                                role_c,
                                metrics_c,
                            );
                        });
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                        thread::sleep(ACCEPT_POLL_INTERVAL);
                    }
                    Err(_) => {
                        if stop_t.load(Ordering::Relaxed) {
                            break;
                        }
                        thread::sleep(ACCEPT_POLL_INTERVAL);
                    }
                }
            }
        });

        Ok(Self {
            sock_dir: sock_dir.to_path_buf(),
            sock_path,
            stop_flag,
            metrics,
            _consumer_lease: consumer_lease,
            thread: Some(thread),
        })
    }

    pub fn socket_dir(&self) -> &Path {
        &self.sock_dir
    }

    pub fn socket_path(&self) -> &Path {
        &self.sock_path
    }

    pub fn report(&self) -> RustCompilerReuseReport {
        self.metrics.lock().expect("mediator metrics lock").report.clone()
    }

    pub fn producer_writes_denied(&self) -> u32 {
        self.metrics
            .lock()
            .expect("mediator metrics lock")
            .producer_writes_denied
    }

    pub fn shutdown(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
        if let Ok(meta) = fs::symlink_metadata(&self.sock_path) {
            if !meta.file_type().is_symlink() {
                let _ = fs::remove_file(&self.sock_path);
            }
        }
    }
}

impl Drop for RustCacheMediator {
    fn drop(&mut self) {
        self.shutdown();
    }
}

fn verify_peer_uid(stream: &UnixStream, expected_uid: u32) -> bool {
    let mut cred = libc::ucred {
        pid: 0,
        uid: u32::MAX,
        gid: u32::MAX,
    };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: `getsockopt(SO_PEERCRED)` writes into our initialized `ucred` struct of size `len`.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    rc == 0 && len == std::mem::size_of::<libc::ucred>() as libc::socklen_t && cred.uid == expected_uid
}

fn handle_mediator_conn(
    mut stream: UnixStream,
    expected_uid: u32,
    backend: Arc<dyn CompilerCacheBackend>,
    scope: CacheNamespaceScope,
    role: MediatorRole,
    metrics: Arc<Mutex<MediatorMetrics>>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(CLIENT_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(CLIENT_IO_TIMEOUT));
    if !verify_peer_uid(&stream, expected_uid) {
        return;
    }

    let Ok(Some((msg_type, payload))) = read_wire_frame(&mut stream, MAX_ACTION_FRAME_BYTES) else {
        return;
    };

    match msg_type {
        MSG_LOOKUP_MANIFEST_REQ => {
            let Ok(req) = LookupManifestReq::decode(&payload) else {
                let _ = send_error(&mut stream, "malformed_request");
                return;
            };
            let resp = match backend.lookup_manifest(&scope, &req.primary_key) {
                FetchResult::Hit(candidates) => ManifestResp {
                    status: WireManifestStatus::Candidates,
                    candidates,
                    reject_reason: String::new(),
                },
                FetchResult::Miss => ManifestResp {
                    status: WireManifestStatus::Miss,
                    candidates: Vec::new(),
                    reject_reason: String::new(),
                },
                FetchResult::Rejected(reason) => {
                    let mut m = metrics.lock().expect("mediator metrics lock");
                    m.report.rejected_restores = m.report.rejected_restores.saturating_add(1);
                    ManifestResp {
                        status: WireManifestStatus::Rejected,
                        candidates: Vec::new(),
                        reject_reason: reason.as_str().to_string(),
                    }
                }
                FetchResult::Bypassed(reason) => {
                    let mut m = metrics.lock().expect("mediator metrics lock");
                    m.report.bypasses = m.report.bypasses.saturating_add(1);
                    *m.report.bypass_reasons.entry(reason.clone()).or_insert(0) += 1;
                    let _ = send_error(&mut stream, &reason);
                    return;
                }
            };
            let _ = write_wire_frame(&mut stream, MSG_MANIFEST_RESP, &resp.encode(), MAX_META_FRAME_BYTES);
        }
        MSG_FETCH_ACTION_REQ => {
            let Ok(req) = FetchActionReq::decode(&payload) else {
                let _ = send_error(&mut stream, "malformed_request");
                return;
            };
            let resp = match backend.fetch_action(&scope, &req.primary_key, &req.action_key) {
                FetchResult::Hit(hit) => ActionResp {
                    status: WireActionStatus::Hit,
                    reject_reason: String::new(),
                    artifacts: hit.artifacts,
                    dep_info_filename: hit.dep_info_filename,
                    dep_info_template: hit.dep_info_template,
                    stdout: hit.stdout,
                    stderr_template: hit.stderr_template,
                },
                FetchResult::Miss => ActionResp {
                    status: WireActionStatus::Miss,
                    reject_reason: String::new(),
                    artifacts: Vec::new(),
                    dep_info_filename: String::new(),
                    dep_info_template: String::new(),
                    stdout: Vec::new(),
                    stderr_template: Vec::new(),
                },
                FetchResult::Rejected(reason) => {
                    let mut m = metrics.lock().expect("mediator metrics lock");
                    m.report.rejected_restores = m.report.rejected_restores.saturating_add(1);
                    ActionResp {
                        status: WireActionStatus::Rejected,
                        reject_reason: reason.as_str().to_string(),
                        artifacts: Vec::new(),
                        dep_info_filename: String::new(),
                        dep_info_template: String::new(),
                        stdout: Vec::new(),
                        stderr_template: Vec::new(),
                    }
                }
                FetchResult::Bypassed(reason) => {
                    let mut m = metrics.lock().expect("mediator metrics lock");
                    m.report.bypasses = m.report.bypasses.saturating_add(1);
                    *m.report.bypass_reasons.entry(reason.clone()).or_insert(0) += 1;
                    let _ = send_error(&mut stream, &reason);
                    return;
                }
            };
            let _ = write_wire_frame(&mut stream, MSG_ACTION_RESP, &resp.encode(), MAX_ACTION_FRAME_BYTES);
        }
        MSG_STORE_ACTION_REQ => {
            let producer = match role {
                MediatorRole::Consumer => {
                    let mut m = metrics.lock().expect("mediator metrics lock");
                    m.producer_writes_denied = m.producer_writes_denied.saturating_add(1);
                    let _ = send_error(&mut stream, CacheRejectReason::UnauthorizedProducer.as_str());
                    return;
                }
                MediatorRole::TrustedProducer(ctx) => ctx,
            };
            let Ok(req) = StoreActionReq::decode(&payload) else {
                let _ = send_error(&mut stream, "malformed_request");
                return;
            };
            let input = StoreActionInput {
                primary_key: req.primary_key,
                action_key: req.action_key,
                file_deps: req.file_deps,
                env_deps: req.env_deps,
                artifacts: req.artifacts,
                dep_info_filename: req.dep_info_filename,
                dep_info_template: req.dep_info_template,
                stdout: req.stdout,
                stderr_template: req.stderr_template,
            };
            match backend.store_action(&scope, &producer, input) {
                Ok(()) => {
                    let _ = write_wire_frame(&mut stream, MSG_ACK_RESP, &[], MAX_META_FRAME_BYTES);
                }
                Err(err) => {
                    let reason = err
                        .details
                        .get("reason")
                        .map(String::as_str)
                        .unwrap_or("store_failed");
                    if matches!(reason, "cache_budget_exceeded" | "cache_store_disabled") {
                        let mut m = metrics.lock().expect("mediator metrics lock");
                        m.report.bypasses = m.report.bypasses.saturating_add(1);
                        *m.report.bypass_reasons.entry(reason.to_string()).or_insert(0) += 1;
                    }
                    let _ = send_error(&mut stream, reason);
                }
            }
        }
        MSG_REPORT_EVENT_REQ => {
            let Ok(req) = ReportEventReq::decode(&payload) else {
                let _ = send_error(&mut stream, "malformed_request");
                return;
            };
            {
                let mut m = metrics.lock().expect("mediator metrics lock");
                match req.kind {
                    WireEventKind::HitComplete => {
                        m.report.hits = m.report.hits.saturating_add(1);
                        m.report.restore_bytes =
                            m.report.restore_bytes.saturating_add(req.restore_bytes);
                        m.report.restore_duration_us =
                            m.report.restore_duration_us.saturating_add(req.restore_duration_us);
                    }
                    WireEventKind::Miss => {
                        m.report.misses = m.report.misses.saturating_add(1);
                    }
                    WireEventKind::Bypass => {
                        m.report.bypasses = m.report.bypasses.saturating_add(1);
                        let key = if req.reason.is_empty() {
                            "unspecified".to_string()
                        } else {
                            req.reason.chars().take(64).collect()
                        };
                        *m.report.bypass_reasons.entry(key).or_insert(0) += 1;
                    }
                    WireEventKind::CompileFailed => {
                        m.report.misses = m.report.misses.saturating_add(1);
                    }
                    WireEventKind::RestoreVerifyFailed => {
                        m.report.rejected_restores = m.report.rejected_restores.saturating_add(1);
                    }
                }
            }
            let _ = write_wire_frame(&mut stream, MSG_ACK_RESP, &[], MAX_META_FRAME_BYTES);
        }
        _ => {
            let _ = send_error(&mut stream, "unknown_message_type");
        }
    }
}

fn send_error(stream: &mut UnixStream, code: &str) -> io::Result<()> {
    let payload = crate::rust_cache_wire::encode_string_payload(code);
    write_wire_frame(stream, MSG_ERROR_RESP, &payload, MAX_META_FRAME_BYTES)
}

// ---------------------------------------------------------------------------
// Trusted host-side Podman producer seeding
// ---------------------------------------------------------------------------

/// Request to seed one project's compiler cache namespace in a clean, capped rootless Podman run.
#[derive(Debug, Clone)]
pub struct SeedRustCacheRequest {
    pub state_dir: PathBuf,
    pub source_dir: PathBuf,
    pub project_id: ProjectId,
    pub trust_boundary: TrustBoundaryId,
    pub dep_bundle_id: RustDepBundleId,
    pub image: PinnedImageRef,
    pub resolved_image_id: String,
    pub toolchain: VerifiedImageToolchain,
    pub policy: RustDependencyPolicy,
    pub podman_bin: PathBuf,
    /// Cargo subcommand arguments executed inside the clean container (defaults to `build --offline --locked`).
    pub cargo_args: Vec<String>,
    pub cpu_millicores: u32,
    pub memory_mib: u32,
    pub pids_max: u32,
    pub producer_label: String,
}

/// Summary returned after a trusted producer seeding run completes successfully.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SeedRustCacheReport {
    pub namespace_id: String,
    pub stats: CacheNamespaceStats,
    pub compiler_report: RustCompilerReuseReport,
    pub duration_ms: u64,
}

/// Probe `/usr/local/bin/mitibox-rustc-wrap --mitibox-self-check` offline inside the pinned image.
pub fn probe_rust_image_compiler_wrapper(
    podman_bin: &Path,
    image_id: &str,
) -> Result<(), ApiError> {
    let mut probe_args: Vec<String> = vec![
        "run".to_string(),
        "--rm".to_string(),
        "--pull=never".to_string(),
        "--network=none".to_string(),
        "--read-only".to_string(),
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
        CONTAINER_RUSTC_WRAPPER_PATH.to_string(),
        "--mitibox-self-check".to_string(),
    ]);
    let out = Command::new(podman_bin)
        .args(&probe_args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("failed to probe compiler cache wrapper inside Rust image: {e}"),
            )
        })?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    if !out.status.success() || stdout.trim() != "mitibox-rustc-wrap v1" {
        return Err(ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!(
                "Rust image does not provide compatible {CONTAINER_RUSTC_WRAPPER_PATH} (status={}, stdout={:?}, stderr={:?})",
                out.status,
                stdout.trim(),
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    Ok(())
}

/// Build a fresh private target inside an isolated, capped, offline rootless Podman container
/// wired to a disposable `MediatorRole::TrustedProducer` socket so only trusted builds can publish
/// reusable compiler results.
pub fn seed_rust_compiler_cache_in_podman(
    req: &SeedRustCacheRequest,
) -> Result<SeedRustCacheReport, ApiError> {
    let lock_path = req.source_dir.join("Cargo.lock");
    let lockfile = fs::read_to_string(&lock_path).map_err(|_| {
        ApiError::new(
            ErrorCode::InvalidRequest,
            "missing Cargo.lock in source directory; seeding requires a locked project",
        )
        .with_detail("reason", "missing_offline_rust_inputs")
    })?;
    // Hold an active reader lease on the dependency bundle across the ENTIRE trusted seed build
    // (verification + Podman container mount & Cargo execution) so concurrent reservations or
    // cleanup can never evict the bundle mid-build!
    let store_mgr = Arc::new(RustCacheStoreManager::open_with_persisted_budgets(
        &req.state_dir,
    )?);
    let _dep_bundle_lease = store_mgr.acquire_lease(
        RustCacheStoreKind::Dependencies,
        req.dep_bundle_id.as_str(),
        LeaseHolderKind::ActiveReader,
        format!("compiler_seed:{}", req.project_id),
    )?;

    let verified_bundle = verify_rust_dep_bundle(
        &req.state_dir,
        &req.policy,
        req.image.digest(),
        &req.toolchain,
        &RustEnvironmentConfig {
            project_id: req.project_id.clone(),
            trust_boundary: req.trust_boundary.clone(),
            dep_bundle_id: Some(req.dep_bundle_id.clone()),
            toolchain: None,
            target: None,
            backend: Default::default(),
            compiler_cache: mitibox_protocol::RustCompilerCacheMode::ReadOnly,
            warm_seed: None,
        },
        &lockfile,
    )?;

    probe_rust_image_compiler_wrapper(&req.podman_bin, &req.resolved_image_id)?;

    let backend = Arc::new(MediatedRustcCacheBackend::open_with_governance(
        &req.state_dir,
        store_mgr,
    )?);
    let scope = CacheNamespaceScope::new(
        req.trust_boundary.clone(),
        req.project_id.clone(),
        req.image.digest(),
        verified_bundle.manifest.toolchain.toolchain.clone(),
    );

    struct TempSeedDir(PathBuf);
    impl TempSeedDir {
        fn create() -> Result<Self, ApiError> {
            let base = std::env::temp_dir();
            let pid = std::process::id();
            for attempt in 0u64..16 {
                let nanos = SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                let p = base.join(format!("mitibox-rust-seed-{pid}-{nanos}-{attempt}"));
                match fs::DirBuilder::new().mode(0o700).create(&p) {
                    Ok(()) => return Ok(Self(p)),
                    Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                    Err(e) => {
                        return Err(ApiError::new(
                            ErrorCode::Internal,
                            format!("failed to create seed temp dir: {e}"),
                        ));
                    }
                }
            }
            Err(ApiError::new(
                ErrorCode::Internal,
                "failed to allocate unique seed temp dir",
            ))
        }
    }
    impl Drop for TempSeedDir {
        fn drop(&mut self) {
            let _ = remove_readonly_tree(&self.0);
        }
    }

    let seed_tmp = TempSeedDir::create()?;
    let project_dir = seed_tmp.0.join("project");
    let home_dir = seed_tmp.0.join("home");
    let cargo_home_dir = home_dir.join(".cargo");
    let data_dir = seed_tmp.0.join("data");
    let target_dir = data_dir.join("cargo-target");
    let sock_dir = seed_tmp.0.join("cache-mediator");
    for d in [
        &project_dir,
        &home_dir,
        &cargo_home_dir,
        &data_dir,
        &target_dir,
        &sock_dir,
    ] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(d)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("seed mkdir failed: {e}")))?;
    }
    copy_sanitized_project(&req.source_dir, &project_dir)?;

    let producer = TrustedProducerContext::new("mitibox-seed-podman", &req.producer_label);
    let mut mediator = RustCacheMediator::start(
        backend.clone(),
        scope.clone(),
        MediatorRole::TrustedProducer(producer),
        &sock_dir,
    )?;

    let cpu_quota = (req.cpu_millicores.clamp(100, 16_000) as u64) * 100;
    let mem_mib = req.memory_mib.clamp(64, 32_768);
    let pids = req.pids_max.clamp(16, 4_096);
    let cargo_args: Vec<String> = if req.cargo_args.is_empty() {
        vec![
            "build".to_string(),
            "--offline".to_string(),
            "--locked".to_string(),
        ]
    } else {
        req.cargo_args.clone()
    };

    let pid = std::process::id();
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let container_name = format!("mitibox-seed-cache-{pid}-{nanos}");

    struct SeedContainerGuard {
        podman_bin: PathBuf,
        container_name: Option<String>,
    }
    impl Drop for SeedContainerGuard {
        fn drop(&mut self) {
            if let Some(ref name) = self.container_name {
                let _ = Command::new(&self.podman_bin)
                    .args(["rm", "-f", name])
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .status();
            }
        }
    }
    let mut container_guard = SeedContainerGuard {
        podman_bin: req.podman_bin.clone(),
        container_name: Some(container_name.clone()),
    };

    let start = Instant::now();
    let mut cmd = Command::new(&req.podman_bin);
    let mut run_args: Vec<String> = vec![
        "run".to_string(),
        "--name".to_string(),
        container_name.clone(),
        "--label".to_string(),
        "mitibox.managed=true".to_string(),
        "--label".to_string(),
        "mitibox.producer=compiler_cache".to_string(),
        "--label".to_string(),
        format!("mitibox.project_id={}", req.project_id),
    ];
    run_args.extend(crate::podman::extra_bench_podman_args());
    run_args.extend([
        "--pull=never".to_string(),
        "--network=none".to_string(),
        "--pid=private".to_string(),
        "--ipc=private".to_string(),
        "--uts=private".to_string(),
        "--hostname=mitibox-seed".to_string(),
        "--init".to_string(),
        "--userns=keep-id:uid=1000,gid=1000".to_string(),
        "--user=1000:1000".to_string(),
        "--cap-drop=ALL".to_string(),
        "--security-opt=no-new-privileges:true".to_string(),
        "--read-only".to_string(),
        "--read-only-tmpfs=false".to_string(),
        "--tmpfs".to_string(),
        "/tmp:rw,nosuid,nodev,mode=1777,size=64m".to_string(),
        "--cpu-period=100000".to_string(),
        "--cpu-quota".to_string(),
        cpu_quota.to_string(),
        "--memory".to_string(),
        format!("{mem_mib}m"),
        "--memory-swap".to_string(),
        format!("{mem_mib}m"),
        "--pids-limit".to_string(),
        pids.to_string(),
        "--mount".to_string(),
        format!(
            "type=bind,src={},dst={CONTAINER_RUST_WORKSPACE_DIR},rw=true",
            project_dir.display()
        ),
        "--mount".to_string(),
        format!("type=bind,src={},dst=/home/mitibox,rw=true", home_dir.display()),
        "--mount".to_string(),
        format!("type=bind,src={},dst=/data,rw=true", data_dir.display()),
        "--mount".to_string(),
        format!(
            "type=bind,src={},dst={CONTAINER_RUST_DEPS_DIR},ro=true",
            verified_bundle.readonly_dir.display()
        ),
        "--mount".to_string(),
        format!(
            "type=bind,src={},dst={CONTAINER_RUST_CARGO_CONFIG_DIR},ro=true",
            verified_bundle.dot_cargo_dir.display()
        ),
        "--mount".to_string(),
        format!(
            "type=bind,src={},dst={CONTAINER_RUST_CACHE_DIR},ro=true",
            sock_dir.display()
        ),
        format!("--workdir={CONTAINER_RUST_WORKSPACE_DIR}"),
        "-e".to_string(),
        "HOME=/home/mitibox".to_string(),
        "-e".to_string(),
        "USER=mitibox".to_string(),
        "-e".to_string(),
        "LOGNAME=mitibox".to_string(),
        "-e".to_string(),
        "TMPDIR=/tmp".to_string(),
        "-e".to_string(),
        "PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
            .to_string(),
        "-e".to_string(),
        format!("RUSTUP_HOME={CONTAINER_RUSTUP_HOME}"),
        "-e".to_string(),
        format!("RUSTUP_TOOLCHAIN={}", verified_bundle.manifest.toolchain.toolchain),
        "-e".to_string(),
        format!("CARGO_HOME={CONTAINER_RUST_CARGO_HOME}"),
        "-e".to_string(),
        format!("CARGO_TARGET_DIR={CONTAINER_RUST_TARGET_DIR}"),
        "-e".to_string(),
        "CARGO_NET_OFFLINE=true".to_string(),
        "-e".to_string(),
        "CARGO_INCREMENTAL=0".to_string(),
        "-e".to_string(),
        format!("RUSTC_WRAPPER={CONTAINER_RUSTC_WRAPPER_PATH}"),
        "-e".to_string(),
        format!("MITIBOX_RUST_CACHE_SOCK={CONTAINER_RUST_CACHE_SOCK}"),
        "-e".to_string(),
        "MITIBOX_RUST_CACHE_ROLE=producer".to_string(),
        req.resolved_image_id.clone(),
        "cargo".to_string(),
    ]);
    cmd.args(&run_args)
        .args(&cargo_args)
        .stdin(Stdio::null());

    let out = cmd.output().map_err(|e| {
        mediator.shutdown();
        ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!("failed to execute Podman seed container: {e}"),
        )
    })?;
    let duration_ms = start.elapsed().as_millis() as u64;
    let compiler_report = mediator.report();
    mediator.shutdown();

    let rm_res = crate::podman::force_remove_container_checked(&req.podman_bin, &container_name);
    if rm_res.is_ok() {
        container_guard.container_name = None;
    }

    if !out.status.success() {
        let rm_note = match rm_res {
            Ok(()) => String::new(),
            Err(rm_err) => format!("; container cleanup also failed: {}", rm_err.message),
        };
        return Err(ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!(
                "trusted compiler cache seed build failed (status={}): {}{rm_note}",
                out.status,
                String::from_utf8_lossy(&out.stderr).trim()
            ),
        ));
    }
    rm_res?;

    let stats = backend.namespace_stats(&scope)?;
    Ok(SeedRustCacheReport {
        namespace_id: scope.namespace_id(),
        stats,
        compiler_report,
        duration_ms,
    })
}

// ---------------------------------------------------------------------------
// Unit tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use crate::rust_cache_wire::{
        classify_and_plan_rustc_call, hash_ar_bytes_deterministic, parse_and_template_dep_info,
        parse_and_template_stderr_artifacts, rewrite_and_validate_stderr_artifacts, rewrite_paths,
        sha256_bytes, to_hex, CachePlan,
    };

    #[test]
    fn sha256_matches_nist_vectors() {
        assert_eq!(
            to_hex(&sha256_bytes(b"")),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            to_hex(&sha256_bytes(b"abc")),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            to_hex(&sha256_bytes(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            )),
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc_4231_vectors() {
        // Test case 1: key = 0x0b * 20, data = "Hi There"
        let key1 = [0x0bu8; 20];
        assert_eq!(
            hex::encode(hmac_sha256(&key1, b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
        // Test case 2: key = "Jefe", data = "what do ya want for nothing?"
        assert_eq!(
            hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
        assert!(constant_time_eq(b"abcdef", b"abcdef"));
        assert!(!constant_time_eq(b"abcdef", b"abcdeg"));
        assert!(!constant_time_eq(b"abc", b"abcd"));
    }

    fn make_ar_archive(name: &str, mtime: &str, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(b"!<arch>\n");
        let name_field = format!("{name:<16}");
        let mtime_field = format!("{mtime:<12}");
        let uid_field = format!("{:<6}", "1000");
        let gid_field = format!("{:<6}", "1000");
        let mode_field = format!("{:<8}", "100644");
        let size_field = format!("{:<10}", payload.len());
        out.extend_from_slice(name_field.as_bytes());
        out.extend_from_slice(mtime_field.as_bytes());
        out.extend_from_slice(uid_field.as_bytes());
        out.extend_from_slice(gid_field.as_bytes());
        out.extend_from_slice(mode_field.as_bytes());
        out.extend_from_slice(size_field.as_bytes());
        out.extend_from_slice(b"`\n");
        out.extend_from_slice(payload);
        if payload.len() % 2 == 1 {
            out.push(b'\n');
        }
        out
    }

    #[test]
    fn deterministic_ar_hash_ignores_mtime_but_detects_content_change() {
        let a1 = make_ar_archive("math.o/", "1700000001", b"OBJDATA1");
        let a2 = make_ar_archive("math.o/", "1700009999", b"OBJDATA1");
        let a3 = make_ar_archive("math.o/", "1700000001", b"OBJDATA2");
        assert_ne!(sha256_hex(&a1), sha256_hex(&a2));
        assert_eq!(
            hash_ar_bytes_deterministic(&a1),
            hash_ar_bytes_deterministic(&a2)
        );
        assert_ne!(
            hash_ar_bytes_deterministic(&a1),
            hash_ar_bytes_deterministic(&a3)
        );
    }

    #[test]
    fn dep_info_and_stderr_artifact_template_and_rewrite_round_trip() {
        let raw_d = "\
/tmp/root_a/target/out/app.d: /tmp/root_a/src/main.rs /tmp/root_a/build-out/gen.rs /mitibox/rust/deps/vendor/x/lib.rs

/tmp/root_a/target/out/app: /tmp/root_a/src/main.rs /tmp/root_a/build-out/gen.rs

# env-dep:MY_FLAG=on
# env-dep:OPT_FLAG
";
        let parsed = parse_and_template_dep_info(
            raw_d,
            "/tmp/root_a/target/out",
            "/tmp/root_a",
            Some("/tmp/root_a/build-out"),
        )
        .unwrap();
        assert_eq!(parsed.file_deps.len(), 3);
        assert!(parsed.file_deps.contains(&WireFileDep {
            kind: WireFileDepKind::CwdRelative,
            path: "src/main.rs".to_string()
        }));
        assert!(parsed.file_deps.contains(&WireFileDep {
            kind: WireFileDepKind::BuildOutDirRelative,
            path: "gen.rs".to_string()
        }));
        assert!(parsed.file_deps.contains(&WireFileDep {
            kind: WireFileDepKind::Absolute,
            path: "/mitibox/rust/deps/vendor/x/lib.rs".to_string()
        }));
        assert_eq!(parsed.env_deps.len(), 2);

        let rewritten = rewrite_paths(
            &parsed.dep_info_template,
            "/tmp/root_b/target/out",
            "/tmp/root_b",
            Some("/tmp/root_b/build-out"),
        )
        .unwrap();
        assert!(rewritten.contains("/tmp/root_b/target/out/app.d:"));
        assert!(rewritten.contains("/tmp/root_b/src/main.rs"));
        assert!(rewritten.contains("/tmp/root_b/build-out/gen.rs"));
        assert!(!rewritten.contains("root_a"));

        let stderr = b"{\"$message_type\":\"artifact\",\"artifact\":\"/tmp/root_a/out/app.d\",\"emit\":\"dep-info\"}\n\
{\"$message_type\":\"artifact\",\"artifact\":\"/tmp/root_a/out/app\",\"emit\":\"link\"}\n";
        let p_err = parse_and_template_stderr_artifacts(stderr, "/tmp/root_a/out").unwrap();
        assert_eq!(p_err.dep_info_filename, "app.d");
        assert_eq!(p_err.artifact_filenames, vec!["app".to_string()]);
        let rw_err =
            rewrite_and_validate_stderr_artifacts(&p_err.stderr_template, "/tmp/root_b/out")
                .unwrap();
        let rw_str = String::from_utf8(rw_err).unwrap();
        assert!(rw_str.contains("/tmp/root_b/out/app.d"));
        assert!(rw_str.contains("/tmp/root_b/out/app"));
        assert!(!rw_str.contains("root_a"));
    }

    #[test]
    fn classifier_enforces_safe_bypasses() {
        let cwd = Path::new("/tmp");
        let empty_env = BTreeMap::new();
        assert_eq!(
            classify_and_plan_rustc_call("rustc", &["-vV".into()], &empty_env, cwd),
            CachePlan::Bypass("compiler_probe")
        );
        assert_eq!(
            classify_and_plan_rustc_call("gcc", &["main.c".into()], &empty_env, cwd),
            CachePlan::Bypass("unsupported_compiler")
        );
        assert_eq!(
            classify_and_plan_rustc_call(
                "rustc",
                &["-".into(), "--emit=dep-info,link".into(), "--json=artifacts".into(), "--out-dir".into(), "/tmp/o".into()],
                &empty_env,
                cwd
            ),
            CachePlan::Bypass("stdin_input")
        );
        assert_eq!(
            classify_and_plan_rustc_call(
                "rustc",
                &["src/main.rs".into(), "-Z".into(), "unstable-options".into()],
                &empty_env,
                cwd
            ),
            CachePlan::Bypass("unstable_flag")
        );
        assert_eq!(
            classify_and_plan_rustc_call(
                "rustc",
                &["src/main.rs".into(), "-C".into(), "incremental=/tmp/inc".into()],
                &empty_env,
                cwd
            ),
            CachePlan::Bypass("incremental_enabled")
        );
        assert_eq!(
            classify_and_plan_rustc_call(
                "rustc",
                &["@args.rsp".into()],
                &empty_env,
                cwd
            ),
            CachePlan::Bypass("response_file")
        );
        assert_eq!(
            classify_and_plan_rustc_call(
                "rustc",
                &["src/main.rs".into(), "--emit=link".into(), "--json=artifacts".into(), "--out-dir".into(), "/tmp/o".into()],
                &empty_env,
                cwd
            ),
            CachePlan::Bypass("unsupported_emit")
        );
        assert_eq!(
            classify_and_plan_rustc_call(
                "rustc",
                &["src/main.rs".into(), "--emit=dep-info,link".into(), "--out-dir".into(), "/tmp/o".into()],
                &empty_env,
                cwd
            ),
            CachePlan::Bypass("missing_artifact_json")
        );
        assert_eq!(
            classify_and_plan_rustc_call(
                "rustc",
                &["src/main.rs".into(), "--emit=dep-info,link".into(), "--json=artifacts".into(), "-o".into(), "/tmp/x".into()],
                &empty_env,
                cwd
            ),
            CachePlan::Bypass("unknown_output_location")
        );
        assert_eq!(
            classify_and_plan_rustc_call(
                "rustc",
                &["src/main.rs".into(), "-C".into(), "link-arg=-Tscript.ld".into()],
                &empty_env,
                cwd
            ),
            CachePlan::Bypass("untracked_linker_input")
        );
        let mut bypass_env = BTreeMap::new();
        bypass_env.insert("MITIBOX_RUST_CACHE_BYPASS".into(), "1".into());
        assert_eq!(
            classify_and_plan_rustc_call("rustc", &["src/main.rs".into()], &bypass_env, cwd),
            CachePlan::Bypass("cache_disabled_by_env")
        );
    }

    #[test]
    fn backend_verifies_hmac_namespace_schema_corruption_and_consumer_write_denial() {
        let tmp = tempfile::tempdir().unwrap();
        let cache_root = tmp.path().join("rust-cache");
        let backend = Arc::new(MediatedRustcCacheBackend::open(&cache_root).unwrap());
        let scope_a = CacheNamespaceScope::new(
            TrustBoundaryId::parse("local-trusted").unwrap(),
            ProjectId::parse("proj-a").unwrap(),
            format!("sha256:{}", "a".repeat(64)),
            "1.100.1-x86_64-unknown-linux-gnu",
        );
        let scope_b = CacheNamespaceScope::new(
            TrustBoundaryId::parse("local-trusted").unwrap(),
            ProjectId::parse("proj-b").unwrap(),
            format!("sha256:{}", "a".repeat(64)),
            "1.100.1-x86_64-unknown-linux-gnu",
        );

        let pk = sha256_hex(b"primary");
        let ak = sha256_hex(b"action");
        let art_bytes = b"ELF-TEST-BINARY".to_vec();
        let art_sha = sha256_hex(&art_bytes);

        let producer = TrustedProducerContext::new("unit-test", "fixture");
        backend
            .store_action(
                &scope_a,
                &producer,
                StoreActionInput {
                    primary_key: pk.clone(),
                    action_key: ak.clone(),
                    file_deps: vec![WireFileDep {
                        kind: WireFileDepKind::CwdRelative,
                        path: "src/main.rs".to_string(),
                    }],
                    env_deps: vec![],
                    artifacts: vec![WireArtifactPayload {
                        filename: "demo".to_string(),
                        sha256: art_sha.clone(),
                        executable: true,
                        bytes: art_bytes.clone(),
                    }],
                    dep_info_filename: "demo.d".to_string(),
                    dep_info_template: "__MITIBOX_OUT_DIR__/demo.d: src/main.rs\n".to_string(),
                    stdout: Vec::new(),
                    stderr_template: b"ok\n".to_vec(),
                },
            )
            .unwrap();

        // Scope A hits cleanly; Scope B misses cleanly.
        assert!(matches!(backend.lookup_manifest(&scope_a, &pk), FetchResult::Hit(_)));
        assert!(matches!(backend.lookup_manifest(&scope_b, &pk), FetchResult::Miss));
        assert!(matches!(backend.fetch_action(&scope_a, &pk, &ak), FetchResult::Hit(_)));

        // Consumer mediator denies StoreAction unconditionally.
        let sock_dir = tmp.path().join("sock");
        let mut consumer =
            RustCacheMediator::start(backend.clone(), scope_a.clone(), MediatorRole::Consumer, &sock_dir)
                .unwrap();
        let mut stream = UnixStream::connect(consumer.socket_path()).unwrap();
        let req = StoreActionReq {
            primary_key: pk.clone(),
            action_key: ak.clone(),
            file_deps: vec![],
            env_deps: vec![],
            artifacts: vec![],
            dep_info_filename: "demo.d".to_string(),
            dep_info_template: String::new(),
            stdout: vec![],
            stderr_template: vec![],
        };
        write_wire_frame(&mut stream, MSG_STORE_ACTION_REQ, &req.encode(), MAX_ACTION_FRAME_BYTES)
            .unwrap();
        let (resp_ty, resp_body) = read_wire_frame(&mut stream, MAX_META_FRAME_BYTES)
            .unwrap()
            .unwrap();
        assert_eq!(resp_ty, MSG_ERROR_RESP);
        assert_eq!(
            crate::rust_cache_wire::decode_string_payload(&resp_body).unwrap(),
            "unauthorized_producer"
        );
        assert_eq!(consumer.producer_writes_denied(), 1);
        consumer.shutdown();

        // Foreign namespace copy rejected.
        let ns_b_dir = backend.namespace_dir(&scope_b);
        fs::create_dir_all(ns_b_dir.join("actions")).unwrap();
        fs::create_dir_all(ns_b_dir.join("blobs")).unwrap();
        fs::copy(
            backend.namespace_dir(&scope_a).join("actions").join(format!("{ak}.json")),
            ns_b_dir.join("actions").join(format!("{ak}.json")),
        )
        .unwrap();
        fs::copy(
            backend.namespace_dir(&scope_a).join("blobs").join(&art_sha),
            ns_b_dir.join("blobs").join(&art_sha),
        )
        .unwrap();
        assert_eq!(
            backend.fetch_action(&scope_b, &pk, &ak),
            FetchResult::Rejected(CacheRejectReason::ForeignNamespace)
        );

        // Corrupt blob rejected.
        let blob_a = backend.namespace_dir(&scope_a).join("blobs").join(&art_sha);
        fs::set_permissions(&blob_a, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&blob_a, b"CORRUPTED-BYTES").unwrap();
        fs::set_permissions(&blob_a, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            backend.fetch_action(&scope_a, &pk, &ak),
            FetchResult::Rejected(CacheRejectReason::CorruptArtifact)
        );

        // Tampered HMAC tag rejected.
        let action_a = backend.namespace_dir(&scope_a).join("actions").join(format!("{ak}.json"));
        let mut env_json: SignedActionEnvelope =
            serde_json::from_slice(&fs::read(&action_a).unwrap()).unwrap();
        env_json.hmac_sha256 = "0".repeat(64);
        fs::set_permissions(&action_a, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&action_a, serde_json::to_vec(&env_json).unwrap()).unwrap();
        fs::set_permissions(&action_a, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            backend.fetch_action(&scope_a, &pk, &ak),
            FetchResult::Rejected(CacheRejectReason::InvalidAuthTag)
        );

        // Stale schema version rejected.
        env_json.payload.schema_version = RUST_CACHE_SCHEMA_VERSION + 99;
        fs::set_permissions(&action_a, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&action_a, serde_json::to_vec(&env_json).unwrap()).unwrap();
        fs::set_permissions(&action_a, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(
            backend.fetch_action(&scope_a, &pk, &ak),
            FetchResult::Rejected(CacheRejectReason::StaleEntry)
        );
    }
}
