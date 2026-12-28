//! Rootless Linux Podman `RuntimeAdapter` with private quota-enforced persistent storage.
//!
//! Security and isolation invariants:
//! - Preflights rootless local Podman, cgroup v2 (`cpu`, `memory`, `pids`), subordinate UID/GID
//!   mappings, private `0700` state directory, `/dev/fuse`, `mitibox-quotafs` probe inside
//!   `podman unshare`, and locally staged pinned `@sha256:` approved image.
//! - Never runs commands on the host as a fallback.
//! - Never pulls images silently (`--pull=never`).
//! - Never inherits host credentials, `$HOME`, Git checkouts, control sockets, privileged mode,
//!   host network, or shared writable caches.
//! - Never exposes container IDs, image digests, or host storage paths in protocol payloads.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mitibox_protocol::{
    ApiError, Capability, CapabilitySet, CowMechanism, DaemonLimits, DeclaredService,
    EnvironmentDetail, EnvironmentId, EnvironmentProfile, EnvironmentState, EnvironmentSummary,
    ErrorCode, NetworkMode, ResourceProfile, RunGeneration, RuntimeHealth, RustCacheBudgetConfig,
    RustCacheCleanupRequest, RustCacheCleanupResponse, RustCacheReuseSummary,
    RustCacheStatusReport, RustCacheStatusRequest, RustCacheStoreKind, RustCompilerReuseReport,
    RustEnvironmentConfig, RustEnvironmentStatus, RustWarmBuildSettings, RustWarmSeedId,
    RustWarmSeedMode, RustWarmSeedReport, ServiceInfo, ServiceStatus, ServiceStreamId, ShellId,
    ShellSignal, SnapshotDigest, SnapshotId, SnapshotMetadata, UnsupportedCapability,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::adapter::{
    ProvisionedStorage, RuntimeAdapter, RuntimeCreateEnv, RuntimeImportSnapshot, RuntimeInfo,
    RuntimeOpenServiceStream, RuntimeOpenShell, RuntimeServiceStreamHandle,
    RuntimeServiceTransport, RuntimeShellHandle, StartContainerError,
};
use crate::cow::{
    measure_env_private_delta_allocation, probe_filesystem_type, probe_reflink_support,
    reflink_clone_tree, CowCapabilities,
};
use crate::netns::{
    dial_container_loopback, inspect_process_netns, probe_loopback_listening_ports,
    ContainerNetnsTarget,
};
use crate::ownership::{
    generate_random_hex_16, ContainerRunState, ObservedContainer, RunOwnership, RuntimeInstanceId,
    StorageInspection, StorageOwnership, StorageToken,
};
use crate::pty::{PodmanPty, RuntimePty, RuntimeSpawnPty};
use crate::quotafs::{read_proc_starttime, OverlayMountSpec, QuotaFsMeta, ENTRY_OVERHEAD_BYTES};
use crate::rust_cache::{
    probe_rust_image_compiler_wrapper, CacheNamespaceScope, MediatedRustcCacheBackend,
    MediatorRole, RustCacheMediator, CONTAINER_RUSTC_WRAPPER_PATH, CONTAINER_RUST_CACHE_DIR,
    CONTAINER_RUST_CACHE_SOCK,
};
use crate::rust_cache_store::{
    CacheLeaseGuard, CacheReconciliationReport, EnvironmentCachePin, LeaseHolderKind,
    RustCacheStoreManager,
};
use crate::rust_deps::{
    initial_rust_environment_status, initial_rust_environment_status_with_cache,
    probe_rust_image_toolchain, remove_readonly_tree, verify_rust_dep_bundle, RustDependencyPolicy,
    VerifiedImageToolchain, CONTAINER_RUSTUP_HOME, CONTAINER_RUST_CARGO_CONFIG_DIR,
    CONTAINER_RUST_CARGO_HOME, CONTAINER_RUST_DEPS_DIR, CONTAINER_RUST_TARGET_DIR,
};
use crate::rust_warm_seed::{
    apply_snapshot_diff_to_workspace, cloned_warm_seed_report, fallback_warm_seed_report,
    read_overlay_file, verify_rust_warm_seed_for_clone,
    OverlayStagingPlan, WarmSeedValidationOutcome, WorkspaceDiffStats,
};
use crate::snapshot::{validate_ustar_snapshot, SnapshotEntryKind, SnapshotIndex};
use mitibox_protocol::{DevelopmentMode, DevelopmentReport, ProjectId};

mod enforcement;
mod verified_inputs;

const QUOTAFS_READY_TIMEOUT: Duration = Duration::from_secs(10);
const QUOTAFS_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
const SERVICE_DIAL_TIMEOUT: Duration = Duration::from_secs(5);
const OWNER_MARKER_FILE: &str = ".mitibox-owner.json";
const PROFILE_MARKER_FILE: &str = ".mitibox-profile.json";
const CACHE_MEDIATOR_DIR: &str = "cache-mediator";
const QUOTAFS_META_FILE: &str = "quotafs.meta.json";
const CPU_PERIOD_MICROS: u64 = 100_000;
const CONTAINER_HOME_DIR: &str = "/home/mitibox";
const CONTAINER_PROJECT_DIR: &str = "/workspace";
const CONTAINER_DATA_DIR: &str = "/data";
const CONTAINER_KEEPALIVE_CMD: &str =
    "trap 'exit 0' TERM INT; while :; do sleep 3600 & wait $!; done";

/// Validated digest-pinned OCI image reference (`<repository>@sha256:<64 lowercase hex>`).
///
/// Bare tags (such as `:latest`) and unpinned names are rejected.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PinnedImageRef {
    full: String,
    repository: String,
    digest: String,
}

impl PinnedImageRef {
    pub fn parse(raw: impl Into<String>) -> Result<Self, ApiError> {
        let s = raw.into();
        if s.is_empty() || s.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
            return Err(ApiError::new(
                ErrorCode::RuntimeUnavailable,
                "pinned image reference must be non-empty without whitespace or control characters",
            ));
        }
        let Some((repo, digest)) = s.split_once("@sha256:") else {
            return Err(ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!(
                    "image reference '{s}' must be pinned by digest (<repository>@sha256:<64 lowercase hex>)"
                ),
            ));
        };
        if repo.is_empty() || repo.contains('@') {
            return Err(ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("image reference '{s}' has an invalid repository name"),
            ));
        }
        if digest.len() != 64
            || !digest
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!(
                    "image reference '{s}' must carry exactly 64 lowercase hex digits after @sha256:"
                ),
            ));
        }
        let repository = repo.to_string();
        let digest = format!("sha256:{digest}");
        Ok(Self {
            full: s,
            repository,
            digest,
        })
    }

    pub fn as_str(&self) -> &str {
        &self.full
    }

    pub fn repository(&self) -> &str {
        &self.repository
    }

    pub fn digest(&self) -> &str {
        &self.digest
    }
}

/// Exact split of `ResourceProfile.writable_disk_mib` across persistent and ephemeral mounts.
///
/// Invariant: `persistent_mib + tmp_mib + run_mib + shm_mib == total_mib` (with `/` read-only).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WritableBudgetSplit {
    pub total_mib: u32,
    pub persistent_mib: u32,
    pub tmp_mib: u32,
    pub run_mib: u32,
    pub shm_mib: u32,
}

impl WritableBudgetSplit {
    pub fn from_total_mib(total_mib: u32) -> Result<Self, ApiError> {
        if !(ResourceProfile::MIN_WRITABLE_DISK_MIB..=ResourceProfile::MAX_WRITABLE_DISK_MIB)
            .contains(&total_mib)
        {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                format!(
                    "writable_disk_mib ({total_mib}) must be in {}..={}",
                    ResourceProfile::MIN_WRITABLE_DISK_MIB,
                    ResourceProfile::MAX_WRITABLE_DISK_MIB
                ),
            ));
        }
        let run_mib = 2u32;
        let shm_mib = (total_mib / 16).clamp(2, 64);
        let tmp_mib = (total_mib / 8).clamp(4, 256);
        let persistent_mib = total_mib
            .checked_sub(run_mib + shm_mib + tmp_mib)
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::InvalidRequest,
                    "writable_disk_mib is too small to split across persistent and tmpfs mounts",
                )
            })?;
        debug_assert_eq!(persistent_mib + tmp_mib + run_mib + shm_mib, total_mib);
        Ok(Self {
            total_mib,
            persistent_mib,
            tmp_mib,
            run_mib,
            shm_mib,
        })
    }

    pub fn persistent_bytes(self) -> u64 {
        (self.persistent_mib as u64) * 1024 * 1024
    }
}

/// Opt-in configuration enabling the offline Rust profile alongside the default Node profile.
#[derive(Debug, Clone)]
pub struct RustProfileConfig {
    pub image: PinnedImageRef,
    pub policy: RustDependencyPolicy,
    /// Opt-in host-mediated read-only compiler result cache (`Capability::RustCompilerCacheV1`).
    pub compiler_cache_enabled: bool,
}

/// Verified opt-in Rust profile metadata captured during `PodmanRuntime::preflight`.
#[derive(Debug, Clone)]
pub struct VerifiedRustProfile {
    pub image: PinnedImageRef,
    pub resolved_image_id: String,
    pub toolchain: VerifiedImageToolchain,
    pub policy: RustDependencyPolicy,
    pub compiler_cache_enabled: bool,
    pub cache_backend: Option<Arc<MediatedRustcCacheBackend>>,
    pub cache_manager: Arc<RustCacheStoreManager>,
}

/// Read-only mounts and validated build environment attached to a Rust-profile container.
#[derive(Debug, Clone)]
pub struct RustContainerMounts {
    pub readonly_deps_dir: PathBuf,
    pub dot_cargo_dir: PathBuf,
    pub toolchain: String,
    /// When `Some`, bind-mounted `ro=true` at `/mitibox/rust/cache` with `RUSTC_WRAPPER` enabled.
    pub compiler_cache_sock_dir: Option<PathBuf>,
    pub forge_dir: Option<PathBuf>,
    pub build_rustflags: Option<String>,
    pub build_env: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WarmSeedEnvStorage {
    seed_id: RustWarmSeedId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tree_sha256: Option<SnapshotDigest>,
    mechanism: CowMechanism,
    build_settings: RustWarmBuildSettings,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    overlay_spec_file: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct EnvProfileMarker {
    profile: EnvironmentProfile,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rust: Option<RustEnvironmentConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    rust_status: Option<RustEnvironmentStatus>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    warm_seed_storage: Option<WarmSeedEnvStorage>,
}

/// Configuration for `PodmanRuntime`.
#[derive(Debug, Clone)]
pub struct PodmanRuntimeConfig {
    pub podman_bin: PathBuf,
    pub state_dir: PathBuf,
    pub image: PinnedImageRef,
    /// Optional explicit allowlist of approved pinned images. When non-empty, `image` must appear
    /// in this list.
    pub approved_images: Vec<PinnedImageRef>,
    /// Explicit owner authorization for the trusted startup path. Empty by default.
    pub trusted_dev_projects: BTreeSet<ProjectId>,
    /// Optional opt-in offline Rust profile configuration. When `None`, `rust_offline_deps_v1`
    /// is explicitly reported unsupported and the Node/web profile is unchanged.
    pub rust_profile: Option<RustProfileConfig>,
    /// Bounded global, per-store, and per-project Rust cache storage budgets.
    pub cache_budgets: RustCacheBudgetConfig,
    /// Optional explicit path to the `mitibox-quotafs` binary.
    pub quotafs_bin: Option<PathBuf>,
    pub limits: DaemonLimits,
    /// Test-only override simulating unsupported CoW storage without requiring a separate filesystem.
    #[doc(hidden)]
    pub cow_override_for_tests: Option<CowCapabilities>,
}

impl PodmanRuntimeConfig {
    pub fn new(state_dir: impl Into<PathBuf>, image: PinnedImageRef) -> Self {
        Self {
            podman_bin: PathBuf::from("podman"),
            state_dir: state_dir.into(),
            image,
            approved_images: Vec::new(),
            trusted_dev_projects: BTreeSet::new(),
            rust_profile: None,
            cache_budgets: RustCacheBudgetConfig::default(),
            quotafs_bin: None,
            limits: DaemonLimits::default(),
            cow_override_for_tests: None,
        }
    }
}

/// Verified host prerequisites returned by `PodmanRuntime::preflight`.
#[derive(Debug, Clone)]
pub struct PreflightReport {
    pub podman_version: String,
    pub cgroup_version: String,
    pub cgroup_controllers: Vec<String>,
    pub resolved_image_id: String,
    pub quotafs_bin: PathBuf,
    pub cow_capabilities: CowCapabilities,
    pub rust_profile: Option<VerifiedRustProfile>,
}

/// Result of executing a command inside a running environment (adapter/integration-test helper).
#[derive(Debug, Clone)]
pub struct ExecOutput {
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Fault injection points for partial-start cleanup integration tests.
#[doc(hidden)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartFaultStage {
    AfterQuotaMount,
    AfterContainerCreate,
}

/// Parsed fields validated from `podman info --format json`.
#[derive(Debug, Clone)]
struct ValidatedPodmanInfo {
    podman_version: String,
    cgroup_version: String,
    cgroup_controllers: Vec<String>,
}

fn validate_podman_info_json(json_str: &str) -> Result<ValidatedPodmanInfo, ApiError> {
    let info: Value = serde_json::from_str(json_str).map_err(|e| {
        runtime_err(format!("failed to parse 'podman info --format json' output: {e}"))
    })?;
    let host = info
        .get("host")
        .ok_or_else(|| runtime_err("podman info output missing 'host' object"))?;

    let is_remote = host
        .get("serviceIsRemote")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if is_remote {
        return Err(runtime_err(
            "remote Podman service is not supported; MitiBox requires local rootless Podman",
        ));
    }

    let rootless = host
        .get("security")
        .and_then(|s| s.get("rootless"))
        .and_then(Value::as_bool)
        .unwrap_or(false);
    if !rootless {
        return Err(runtime_err(
            "Podman is running in rootful mode; MitiBox requires rootless Podman",
        ));
    }

    let cgroup_version = host
        .get("cgroupVersion")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if cgroup_version != "v2" {
        return Err(runtime_err(format!(
            "cgroup v2 is required for CPU/memory/PID enforcement (found '{cgroup_version}')"
        )));
    }

    let controllers: Vec<String> = host
        .get("cgroupControllers")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default();
    for required in ["cpu", "memory", "pids"] {
        if !controllers.iter().any(|c| c == required) {
            return Err(runtime_err(format!(
                "missing required cgroup v2 controller '{required}' (available: {controllers:?})"
            )));
        }
    }

    let has_subuid = has_subordinate_id_map(host, "uidmap");
    let has_subgid = has_subordinate_id_map(host, "gidmap");
    if !has_subuid || !has_subgid {
        return Err(runtime_err(
            "rootless Podman is missing subordinate /etc/subuid or /etc/subgid ranges (size > 1)",
        ));
    }

    let podman_version = info
        .get("version")
        .and_then(|v| v.get("Version"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();

    Ok(ValidatedPodmanInfo {
        podman_version,
        cgroup_version,
        cgroup_controllers: controllers,
    })
}

fn has_subordinate_id_map(host: &Value, key: &str) -> bool {
    host.get("idMappings")
        .and_then(|m| m.get(key))
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .any(|e| e.get("size").and_then(Value::as_u64).unwrap_or(0) > 1)
        })
        .unwrap_or(false)
}

fn runtime_err(msg: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::RuntimeUnavailable, msg)
}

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
            .map_err(|e| runtime_err(format!("failed to create private directory: {e}")))?;
    }
    let meta = fs::symlink_metadata(path)
        .map_err(|e| runtime_err(format!("failed to inspect private directory: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(runtime_err(
            "state directory path must be a real directory, not a symlink",
        ));
    }
    let euid = current_euid();
    if meta.uid() != euid {
        return Err(runtime_err(format!(
            "state directory is owned by uid {}, expected current uid {euid}",
            meta.uid()
        )));
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(runtime_err(format!(
            "state directory has insecure mode 0o{mode:04o} (must be 0700)"
        )));
    }
    Ok(())
}

pub fn locate_quotafs_bin(explicit: Option<&Path>) -> Result<PathBuf, ApiError> {
    if let Some(p) = explicit {
        return verify_executable(p);
    }
    if let Some(env_path) = std::env::var_os("MITIBOX_QUOTAFS_BIN").filter(|v| !v.is_empty()) {
        return verify_executable(Path::new(&env_path));
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let sibling = dir.join("mitibox-quotafs");
            if sibling.is_file() {
                return verify_executable(&sibling);
            }
            // Support cargo integration test binaries residing under target/<profile>/deps/.
            if let Some(parent) = dir.parent() {
                let candidate = parent.join("mitibox-quotafs");
                if candidate.is_file() {
                    return verify_executable(&candidate);
                }
            }
        }
    }
    Err(runtime_err(
        "mitibox-quotafs helper binary not found; build it or set --quotafs-bin / MITIBOX_QUOTAFS_BIN",
    ))
}

fn verify_executable(path: &Path) -> Result<PathBuf, ApiError> {
    let meta = fs::metadata(path).map_err(|e| {
        runtime_err(format!(
            "mitibox-quotafs binary '{}' is unavailable: {e}",
            path.display()
        ))
    })?;
    if !meta.is_file() || (meta.mode() & 0o111 == 0) {
        return Err(runtime_err(format!(
            "mitibox-quotafs path '{}' is not an executable file",
            path.display()
        )));
    }
    fs::canonicalize(path).map_err(|e| {
        runtime_err(format!(
            "failed to canonicalize mitibox-quotafs binary '{}': {e}",
            path.display()
        ))
    })
}

fn check_dev_fuse() -> Result<(), ApiError> {
    let path = c"/dev/fuse";
    // SAFETY: opening `/dev/fuse` read-write to verify kernel/permission availability.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fd < 0 {
        let err = std::io::Error::last_os_error();
        return Err(runtime_err(format!(
            "/dev/fuse is not accessible for quota-enforced persistent storage: {err}"
        )));
    }
    // SAFETY: valid open fd.
    unsafe {
        libc::close(fd);
    }
    Ok(())
}

fn run_command(bin: &Path, args: &[&str]) -> Result<std::process::Output, ApiError> {
    Command::new(bin)
        .args(args)
        .stdin(Stdio::null())
        .output()
        .map_err(|e| runtime_err(format!("failed to execute '{}': {e}", bin.display())))
}

pub fn resolve_local_pinned_image(podman_bin: &Path, image: &PinnedImageRef) -> Result<String, ApiError> {
    find_local_pinned_image(image, |args| run_command(podman_bin, args))?.ok_or_else(|| {
        runtime_err(format!(
            "approved pinned image '{}' is not present in local rootless Podman storage; \
             silent image pulls are disabled",
            image.as_str()
        ))
    })
}

/// Look up a pinned image in local Podman storage without ever pulling it.
///
/// `run` executes Podman with the given arguments, so the caller decides how long to wait.
/// `Ok(None)` means Podman answered and the image is absent; `Err` means Podman could not answer.
pub fn find_local_pinned_image(
    image: &PinnedImageRef,
    mut run: impl FnMut(&[&str]) -> Result<std::process::Output, ApiError>,
) -> Result<Option<String>, ApiError> {
    // Attempt direct inspect by full `@sha256:` reference first.
    let out = run(&["image", "inspect", "--format", "json", image.as_str()])?;
    if out.status.success() {
        if let Some(id) = match_inspected_image_id(&out.stdout, image) {
            return Ok(Some(id));
        }
    }

    // Fallback for locally built OCI images whose manifest digest is stored in `.Digest`
    // without a registry `RepoDigests` index entry. Never runs `podman pull`.
    let list_out = run(&["images", "--format", "json"])?;
    if !list_out.status.success() {
        return Err(runtime_err(format!(
            "failed to list local Podman images: {}",
            String::from_utf8_lossy(&list_out.stderr).trim()
        )));
    }
    let images: Vec<Value> = serde_json::from_slice(&list_out.stdout)
        .map_err(|e| runtime_err(format!("failed to parse 'podman images --format json': {e}")))?;
    let expected_repo = image.repository();
    for entry in images {
        let id = match entry.get("Id").and_then(Value::as_str) {
            Some(s) if !s.is_empty() => s,
            _ => continue,
        };
        let names_match = entry
            .get("Names")
            .and_then(Value::as_array)
            .map(|names| {
                names.iter().filter_map(Value::as_str).any(|n| {
                    n == expected_repo
                        || n.strip_prefix(expected_repo)
                            .is_some_and(|rest| rest.starts_with(':') || rest.starts_with('@'))
                })
            })
            .unwrap_or(false);
        let repo_match = entry
            .get("Repository")
            .and_then(Value::as_str)
            .is_some_and(|r| r == expected_repo);
        if !names_match && !repo_match {
            continue;
        }
        let inspect_out = run(&["image", "inspect", "--format", "json", id])?;
        if inspect_out.status.success() {
            if let Some(matched_id) = match_inspected_image_id(&inspect_out.stdout, image) {
                return Ok(Some(matched_id));
            }
        }
    }

    Ok(None)
}

fn match_inspected_image_id(stdout: &[u8], image: &PinnedImageRef) -> Option<String> {
    let arr: Vec<Value> = serde_json::from_slice(stdout).ok()?;
    let item = arr.first()?;
    let id = item.get("Id").and_then(Value::as_str)?.to_string();
    let digest_match = item
        .get("Digest")
        .and_then(Value::as_str)
        .is_some_and(|d| d == image.digest());
    let repo_digest_match = item
        .get("RepoDigests")
        .and_then(Value::as_array)
        .is_some_and(|rd| rd.iter().filter_map(Value::as_str).any(|d| d == image.as_str()));
    if digest_match || repo_digest_match {
        Some(id)
    } else {
        None
    }
}

/// Build the hardened `podman create` argument vector for one environment generation.
///
/// Pure function so unit tests can verify every isolation flag, all 6 ownership labels, and
/// confirm no host binds, port publishing, privileged flags, or inherited host environment flags
/// are present.
pub fn build_podman_create_args(
    ownership: &RunOwnership,
    resources: &ResourceProfile,
    split: WritableBudgetSplit,
    mnt_dir: &Path,
    resolved_image_id: &str,
) -> Vec<String> {
    build_podman_create_args_with_rust(
        ownership,
        resources,
        split,
        mnt_dir,
        resolved_image_id,
        None,
    )
}

/// Validate an optional systemd slice name passed via `MITIBOX_PODMAN_CGROUP_PARENT`.
fn validate_cgroup_parent_slice(raw: &str) -> Option<String> {
    if raw.is_empty()
        || raw.len() > 128
        || !raw.ends_with(".slice")
        || raw.starts_with('-')
        || raw.starts_with('.')
        || raw.contains("..")
    {
        return None;
    }
    if raw
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
    {
        Some(raw.to_string())
    } else {
        None
    }
}

/// Validate an optional invocation identifier passed via `MITIBOX_BENCH_RUN_ID`.
fn validate_bench_run_id(raw: &str) -> Option<String> {
    if !(8..=64).contains(&raw.len()) {
        return None;
    }
    if raw
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
    {
        Some(raw.to_string())
    } else {
        None
    }
}

/// Optional opt-in Podman args used by benchmark harnesses to place every container inside one
/// shared aggregate cgroup v2 slice and tag it with an invocation-specific ownership label.
/// Returns an empty vector whenever the opt-in environment variables are unset.
pub(crate) fn extra_bench_podman_args() -> Vec<String> {
    let mut extra = Vec::new();
    if let Ok(raw_slice) = std::env::var("MITIBOX_PODMAN_CGROUP_PARENT") {
        if let Some(slice) = validate_cgroup_parent_slice(raw_slice.trim()) {
            extra.push("--cgroup-parent".to_string());
            extra.push(slice);
        }
    }
    if let Ok(raw_id) = std::env::var("MITIBOX_BENCH_RUN_ID") {
        if let Some(run_id) = validate_bench_run_id(raw_id.trim()) {
            extra.push("--label".to_string());
            extra.push(format!("mitibox.bench_run_id={run_id}"));
        }
    }
    extra
}

/// Force-remove a named Podman container and fail closed if removal fails while the container
/// still exists in Podman storage.
pub(crate) fn force_remove_container_checked(
    podman_bin: &Path,
    container_name: &str,
) -> Result<(), ApiError> {
    let rm_out = Command::new(podman_bin)
        .args(["rm", "-f", container_name])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| {
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("failed to invoke podman rm -f for '{container_name}': {e}"),
            )
        })?;
    if rm_out.status.success() {
        return Ok(());
    }
    let chk = Command::new(podman_bin)
        .args([
            "ps",
            "-a",
            "--filter",
            &format!("name=^{container_name}$"),
            "--format",
            "{{.ID}}",
        ])
        .stdin(Stdio::null())
        .output();
    if let Ok(chk_out) = chk {
        if chk_out.status.success() && String::from_utf8_lossy(&chk_out.stdout).trim().is_empty() {
            return Ok(());
        }
    }
    Err(ApiError::new(
        ErrorCode::RuntimeUnavailable,
        format!(
            "failed to remove container '{container_name}' (status={}): {}",
            rm_out.status,
            String::from_utf8_lossy(&rm_out.stderr).trim()
        ),
    ))
}

/// Build hardened `podman create` args, optionally mounting immutable offline Rust dependencies
/// and `/.cargo/config.toml` read-only with private writable `CARGO_HOME` and `CARGO_TARGET_DIR`.
pub fn build_podman_create_args_with_rust(
    ownership: &RunOwnership,
    resources: &ResourceProfile,
    split: WritableBudgetSplit,
    mnt_dir: &Path,
    resolved_image_id: &str,
    rust_mounts: Option<&RustContainerMounts>,
) -> Vec<String> {
    let cpu_quota = (resources.cpu_millicores as u64) * 100;
    let project_mnt = mnt_dir.join("project");
    let home_mnt = mnt_dir.join("home");
    let data_mnt = mnt_dir.join("data");

    let mut args = vec![
        "create".to_string(),
        "--pull=never".to_string(),
        "--name".to_string(),
        ownership.container_name.clone(),
        "--label".to_string(),
        "mitibox.managed=true".to_string(),
        "--label".to_string(),
        format!("mitibox.instance_id={}", ownership.instance_id),
        "--label".to_string(),
        format!("mitibox.env_id={}", ownership.env_id),
        "--label".to_string(),
        format!("mitibox.generation={}", ownership.generation),
        "--label".to_string(),
        format!("mitibox.ownership_token={}", ownership.ownership_token),
        "--label".to_string(),
        format!("mitibox.owner_uid={}", ownership.owner_uid),
    ];
    args.extend(extra_bench_podman_args());
    args.extend([
        "--network=none".to_string(),
        "--pid=private".to_string(),
        "--ipc=private".to_string(),
        "--uts=private".to_string(),
        "--hostname=mitibox".to_string(),
        "--init".to_string(),
        "--userns=keep-id:uid=1000,gid=1000".to_string(),
        "--user=1000:1000".to_string(),
        "--passwd-entry=mitibox:x:1000:1000:MitiBox:/home/mitibox:/bin/sh".to_string(),
        "--cap-drop=ALL".to_string(),
        "--security-opt=no-new-privileges:true".to_string(),
        "--read-only".to_string(),
        "--read-only-tmpfs=false".to_string(),
        "--tmpfs".to_string(),
        format!("/tmp:rw,nosuid,nodev,mode=1777,size={}m", split.tmp_mib),
        "--tmpfs".to_string(),
        format!("/run:rw,nosuid,nodev,noexec,mode=0755,size={}m", split.run_mib),
        "--shm-size".to_string(),
        format!("{}m", split.shm_mib),
        format!("--cpu-period={CPU_PERIOD_MICROS}"),
        "--cpu-quota".to_string(),
        cpu_quota.to_string(),
        "--memory".to_string(),
        format!("{}m", resources.memory_mib),
        "--memory-swap".to_string(),
        format!("{}m", resources.memory_mib),
        "--pids-limit".to_string(),
        resources.pids_max.to_string(),
        "--mount".to_string(),
        format!(
            "type=bind,src={},dst={CONTAINER_PROJECT_DIR},rw=true",
            project_mnt.display()
        ),
        "--mount".to_string(),
        format!(
            "type=bind,src={},dst={CONTAINER_HOME_DIR},rw=true",
            home_mnt.display()
        ),
        "--mount".to_string(),
        format!(
            "type=bind,src={},dst={CONTAINER_DATA_DIR},rw=true",
            data_mnt.display()
        ),
    ]);

    if let Some(rust) = rust_mounts {
        args.push("--mount".to_string());
        args.push(format!(
            "type=bind,src={},dst={CONTAINER_RUST_DEPS_DIR},ro=true",
            rust.readonly_deps_dir.display()
        ));
        args.push("--mount".to_string());
        args.push(format!(
            "type=bind,src={},dst={CONTAINER_RUST_CARGO_CONFIG_DIR},ro=true",
            rust.dot_cargo_dir.display()
        ));
        if let Some(ref cache_sock_dir) = rust.compiler_cache_sock_dir {
            args.push("--mount".to_string());
            args.push(format!(
                "type=bind,src={},dst={CONTAINER_RUST_CACHE_DIR},ro=true",
                cache_sock_dir.display()
            ));
        }
    }

    args.extend([
        format!("--workdir={CONTAINER_PROJECT_DIR}"),
        "-e".to_string(),
        format!("HOME={CONTAINER_HOME_DIR}"),
        "-e".to_string(),
        "USER=mitibox".to_string(),
        "-e".to_string(),
        "LOGNAME=mitibox".to_string(),
        "-e".to_string(),
        "SHELL=/bin/sh".to_string(),
        "-e".to_string(),
        "TERM=xterm-256color".to_string(),
        "-e".to_string(),
        "TMPDIR=/tmp".to_string(),
        "-e".to_string(),
        format!("MITIBOX_PROJECT_DIR={CONTAINER_PROJECT_DIR}"),
        "-e".to_string(),
        format!("MITIBOX_DATA_DIR={CONTAINER_DATA_DIR}"),
        "-e".to_string(),
        format!("MITIBOX_HOME_DIR={CONTAINER_HOME_DIR}"),
        "-e".to_string(),
        format!("XDG_CACHE_HOME={CONTAINER_HOME_DIR}/.cache"),
        "-e".to_string(),
        format!("XDG_CONFIG_HOME={CONTAINER_HOME_DIR}/.config"),
        "-e".to_string(),
        format!("XDG_DATA_HOME={CONTAINER_HOME_DIR}/.local/share"),
        "-e".to_string(),
        format!("XDG_STATE_HOME={CONTAINER_HOME_DIR}/.local/state"),
    ]);

    if let Some(rust) = rust_mounts {
        if let Some(dir) = &rust.forge_dir {
            crate::rust_forge::add_guest_args(&mut args, dir);
        } else {
            args.extend([
                "-e".to_string(),
                "PATH=/usr/local/cargo/bin:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            ]);
        }
        args.extend([
            "-e".to_string(),
            format!("RUSTUP_HOME={CONTAINER_RUSTUP_HOME}"),
            "-e".to_string(),
            format!("RUSTUP_TOOLCHAIN={}", rust.toolchain),
            "-e".to_string(),
            format!("CARGO_HOME={CONTAINER_RUST_CARGO_HOME}"),
            "-e".to_string(),
            format!("CARGO_TARGET_DIR={CONTAINER_RUST_TARGET_DIR}"),
            "-e".to_string(),
            "CARGO_NET_OFFLINE=true".to_string(),
            "-e".to_string(),
            "MITIBOX_PROFILE=rust_shell".to_string(),
            "-e".to_string(),
            format!("MITIBOX_RUST_DEPS_DIR={CONTAINER_RUST_DEPS_DIR}"),
        ]);
        if rust.compiler_cache_sock_dir.is_some() {
            args.extend([
                "-e".to_string(),
                format!("RUSTC_WRAPPER={CONTAINER_RUSTC_WRAPPER_PATH}"),
                "-e".to_string(),
                format!("MITIBOX_RUST_CACHE_SOCK={CONTAINER_RUST_CACHE_SOCK}"),
                "-e".to_string(),
                "CARGO_INCREMENTAL=0".to_string(),
            ]);
        }
        if let Some(ref flags) = rust.build_rustflags {
            args.push("-e".to_string());
            args.push(format!("RUSTFLAGS={flags}"));
        }
        for (k, v) in &rust.build_env {
            args.push("-e".to_string());
            args.push(format!("{k}={v}"));
        }
    } else {
        args.extend([
            "-e".to_string(),
            "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
            "-e".to_string(),
            format!("NPM_CONFIG_CACHE={CONTAINER_HOME_DIR}/.npm"),
            "-e".to_string(),
            "NPM_CONFIG_OFFLINE=true".to_string(),
            "-e".to_string(),
            "NPM_CONFIG_AUDIT=false".to_string(),
            "-e".to_string(),
            "NPM_CONFIG_FUND=false".to_string(),
            "-e".to_string(),
            "NPM_CONFIG_UPDATE_NOTIFIER=false".to_string(),
            "-e".to_string(),
            "NODE_ENV=development".to_string(),
        ]);
    }

    args.extend([
        resolved_image_id.to_string(),
        "/bin/sh".to_string(),
        "-c".to_string(),
        CONTAINER_KEEPALIVE_CMD.to_string(),
    ]);
    args
}

fn normalize_container_name(raw: &str) -> String {
    raw.strip_prefix('/').unwrap_or(raw).to_string()
}

fn parse_container_state_str(raw: &str) -> ContainerRunState {
    match raw.to_ascii_lowercase().as_str() {
        "created" | "initialized" | "configured" => ContainerRunState::Created,
        "running" => ContainerRunState::Running,
        "exited" | "stopped" => ContainerRunState::Exited,
        "dead" | "removing" => ContainerRunState::Dead,
        _ => ContainerRunState::Other,
    }
}

fn extract_label(labels: Option<&serde_json::Map<String, Value>>, key: &str) -> Option<String> {
    labels
        .and_then(|m| m.get(key))
        .and_then(Value::as_str)
        .map(ToOwned::to_owned)
}

struct ObservedLabels {
    managed_label: bool,
    instance_id: Option<String>,
    env_id: Option<String>,
    generation: Option<RunGeneration>,
    ownership_token: Option<String>,
    owner_uid: Option<u32>,
}

fn parse_observed_labels(labels: Option<&serde_json::Map<String, Value>>) -> ObservedLabels {
    ObservedLabels {
        managed_label: extract_label(labels, "mitibox.managed").is_some_and(|v| v == "true"),
        instance_id: extract_label(labels, "mitibox.instance_id"),
        env_id: extract_label(labels, "mitibox.env_id"),
        generation: extract_label(labels, "mitibox.generation")
            .and_then(|s| s.parse::<u64>().ok())
            .map(RunGeneration::new),
        ownership_token: extract_label(labels, "mitibox.ownership_token"),
        owner_uid: extract_label(labels, "mitibox.owner_uid").and_then(|s| s.parse::<u32>().ok()),
    }
}

/// Parse `podman ps -a --no-trunc --format json` output into normalized `ObservedContainer` items.
pub fn parse_podman_ps_json(bytes: &[u8]) -> Result<Vec<ObservedContainer>, ApiError> {
    let trimmed = std::str::from_utf8(bytes)
        .map_err(|e| runtime_err(format!("podman ps JSON is not valid UTF-8: {e}")))?
        .trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    let items: Vec<Value> = serde_json::from_str(trimmed)
        .map_err(|e| runtime_err(format!("failed to parse 'podman ps --format json': {e}")))?;
    let mut out = Vec::with_capacity(items.len());
    for item in items {
        let Some(container_id) = item.get("Id").and_then(Value::as_str) else {
            continue;
        };
        let container_name = item
            .get("Names")
            .and_then(Value::as_array)
            .and_then(|arr| arr.first())
            .and_then(Value::as_str)
            .or_else(|| item.get("Names").and_then(Value::as_str))
            .map(normalize_container_name)
            .unwrap_or_default();
        let state_str = item
            .get("State")
            .and_then(Value::as_str)
            .or_else(|| {
                item.get("State")
                    .and_then(|s| s.get("Status"))
                    .and_then(Value::as_str)
            })
            .unwrap_or("other");
        let labels = item.get("Labels").and_then(Value::as_object);
        let parsed = parse_observed_labels(labels);
        out.push(ObservedContainer {
            container_id: container_id.to_string(),
            container_name,
            state: parse_container_state_str(state_str),
            managed_label: parsed.managed_label,
            instance_id: parsed.instance_id,
            env_id: parsed.env_id,
            generation: parsed.generation,
            ownership_token: parsed.ownership_token,
            owner_uid: parsed.owner_uid,
        });
    }
    Ok(out)
}

/// Parse `podman inspect --format json <target>` output into one normalized `ObservedContainer`.
pub fn parse_podman_inspect_json(bytes: &[u8]) -> Result<ObservedContainer, ApiError> {
    let items: Vec<Value> = serde_json::from_slice(bytes)
        .map_err(|e| runtime_err(format!("failed to parse 'podman inspect --format json': {e}")))?;
    let item = items
        .into_iter()
        .next()
        .ok_or_else(|| ApiError::new(ErrorCode::NotFound, "container not found in inspect output"))?;
    let container_id = item
        .get("Id")
        .and_then(Value::as_str)
        .ok_or_else(|| runtime_err("container inspect missing Id"))?
        .to_string();
    let container_name = item
        .get("Name")
        .and_then(Value::as_str)
        .map(normalize_container_name)
        .unwrap_or_default();
    let state_obj = item.get("State");
    let state = if state_obj
        .and_then(|s| s.get("Running"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        ContainerRunState::Running
    } else if let Some(status) = state_obj.and_then(|s| s.get("Status")).and_then(Value::as_str) {
        parse_container_state_str(status)
    } else {
        ContainerRunState::Other
    };
    let labels = item
        .get("Config")
        .and_then(|c| c.get("Labels"))
        .and_then(Value::as_object)
        .or_else(|| item.get("Labels").and_then(Value::as_object));
    let parsed = parse_observed_labels(labels);
    Ok(ObservedContainer {
        container_id,
        container_name,
        state,
        managed_label: parsed.managed_label,
        instance_id: parsed.instance_id,
        env_id: parsed.env_id,
        generation: parsed.generation,
        ownership_token: parsed.ownership_token,
        owner_uid: parsed.owner_uid,
    })
}

pub(crate) fn spawn_quotafs_persistent(
    podman_bin: &Path,
    quotafs_bin: &Path,
    backing_dir: &Path,
    mountpoint: &Path,
    pid_file: &Path,
    budget_bytes: u64,
    overlay_spec: Option<&Path>,
) -> Result<(), ApiError> {
    let mut cmd = Command::new(podman_bin);
    cmd.args([
        "unshare",
        quotafs_bin
            .to_str()
            .ok_or_else(|| runtime_err("quotafs path is not valid UTF-8"))?,
        "--backing",
        backing_dir
            .to_str()
            .ok_or_else(|| runtime_err("backing path is not valid UTF-8"))?,
        "--mountpoint",
        mountpoint
            .to_str()
            .ok_or_else(|| runtime_err("mountpoint path is not valid UTF-8"))?,
        "--budget-bytes",
        &budget_bytes.to_string(),
        "--persist",
        "--pid-file",
        pid_file
            .to_str()
            .ok_or_else(|| runtime_err("pid-file path is not valid UTF-8"))?,
    ]);
    if let Some(spec) = overlay_spec {
        cmd.args([
            "--overlay-spec",
            spec.to_str()
                .ok_or_else(|| runtime_err("overlay spec path is not valid UTF-8"))?,
        ]);
    }
    cmd.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    // SAFETY: `setsid` is async-signal-safe and detaches the helper from daemon signals/tty so
    // persistent quota mounts survive daemon shutdown/crash/restart.
    unsafe {
        cmd.pre_exec(|| {
            if libc::setsid() == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let mut child = cmd
        .spawn()
        .map_err(|e| runtime_err(format!("failed to start quota filesystem helper: {e}")))?;

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| runtime_err("quota filesystem helper missing stdout pipe"))?;
    let stderr = child.stderr.take();

    let (tx, rx) = mpsc::channel::<Result<String, std::io::Error>>();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let res = reader.read_line(&mut line).map(|_| line);
        let _ = tx.send(res);
    });

    match rx.recv_timeout(QUOTAFS_READY_TIMEOUT) {
        Ok(Ok(line)) if line.trim() == "READY" => {
            // Reap the detached helper process once it eventually exits so no zombie lingers.
            thread::spawn(move || {
                let _ = child.wait();
            });
            Ok(())
        }
        Ok(Ok(other)) => {
            let _ = child.kill();
            let _ = child.wait();
            let err_msg = read_stderr(stderr);
            force_unmount(podman_bin, mountpoint);
            let _ = fs::remove_file(pid_file);
            Err(runtime_err(format!(
                "quota filesystem failed to start (output={:?}): {}",
                other.trim(),
                err_msg.trim()
            )))
        }
        Ok(Err(e)) => {
            let _ = child.kill();
            let _ = child.wait();
            let err_msg = read_stderr(stderr);
            force_unmount(podman_bin, mountpoint);
            let _ = fs::remove_file(pid_file);
            Err(runtime_err(format!(
                "quota filesystem readiness read failed: {e}: {}",
                err_msg.trim()
            )))
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            let err_msg = read_stderr(stderr);
            force_unmount(podman_bin, mountpoint);
            let _ = fs::remove_file(pid_file);
            Err(runtime_err(format!(
                "timed out waiting for quota filesystem readiness: {}",
                err_msg.trim()
            )))
        }
    }
}

fn read_file_nofollow(path: &Path) -> Result<Vec<u8>, std::io::Error> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "path is not a regular file",
        ));
    }
    let mut buf = Vec::new();
    file.read_to_end(&mut buf)?;
    Ok(buf)
}

fn mountinfo_path(path: &str) -> String {
    path.replace('\\', "\\134")
        .replace(' ', "\\040")
        .replace('\t', "\\011")
        .replace('\n', "\\012")
}

fn is_mountpoint_mounted(podman_bin: &Path, mountpoint: &Path) -> Result<bool, String> {
    let Some(target) = mountpoint.to_str() else {
        return Err("mountpoint path is not valid UTF-8".to_string());
    };
    let out = Command::new(podman_bin)
        .args(["unshare", "cat", "/proc/self/mountinfo"])
        .stdin(Stdio::null())
        .output()
        .map_err(|e| format!("failed to inspect podman unshare mountinfo: {e}"))?;
    if !out.status.success() {
        return Err(format!(
            "podman unshare mountinfo failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        ));
    }
    let info = String::from_utf8_lossy(&out.stdout);
    let escaped = mountinfo_path(target);
    Ok(info
        .lines()
        .any(|line| line.split_ascii_whitespace().nth(4) == Some(escaped.as_str())))
}

fn process_matches_quotafs(meta: &QuotaFsMeta) -> bool {
    if read_proc_starttime(meta.pid) != Some(meta.start_time_ticks) {
        return false;
    }
    let Ok(cmdline) = fs::read(format!("/proc/{}/cmdline", meta.pid)) else {
        return false;
    };
    let text = String::from_utf8_lossy(&cmdline);
    text.contains("mitibox-quotafs") && text.contains(&meta.mountpoint)
}

pub(crate) fn shutdown_quotafs_for_env(podman_bin: &Path, env_dir: &Path) -> Result<(), String> {
    // mountinfo uses resolved ancestors. Resolve only the private directory, not a
    // disconnected FUSE mount or a guest-writable path underneath it.
    if !fs::symlink_metadata(env_dir).is_ok_and(|meta| meta.is_dir()) {
        return Err("cannot verify the private quota directory".to_string());
    }
    let env_dir = fs::canonicalize(env_dir)
        .map_err(|e| format!("cannot resolve the private quota directory: {e}"))?;
    let pid_file = env_dir.join(QUOTAFS_META_FILE);
    let mnt_dir = env_dir.join("mnt");
    let mut extra_mountpoints: Vec<PathBuf> = Vec::new();

    if let Ok(meta_info) = fs::symlink_metadata(&pid_file) {
        if !meta_info.file_type().is_symlink() && meta_info.is_file() {
            if let Ok(bytes) = read_file_nofollow(&pid_file) {
                if let Ok(meta) = serde_json::from_slice::<QuotaFsMeta>(&bytes) {
                    extra_mountpoints = meta.extra_mountpoints.iter().map(PathBuf::from).collect();
                    if process_matches_quotafs(&meta) {
                        // SAFETY: verified exact PID + starttime ticks + cmdline match before SIGTERM.
                        unsafe {
                            libc::kill(meta.pid as libc::pid_t, libc::SIGTERM);
                        }
                        let deadline = Instant::now() + QUOTAFS_SHUTDOWN_TIMEOUT;
                        while Instant::now() < deadline {
                            if read_proc_starttime(meta.pid) != Some(meta.start_time_ticks) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(25));
                        }
                        if process_matches_quotafs(&meta) {
                            // SAFETY: re-verified starttime ticks + cmdline match before SIGKILL.
                            unsafe {
                                libc::kill(meta.pid as libc::pid_t, libc::SIGKILL);
                            }
                            let kill_deadline = Instant::now() + Duration::from_millis(500);
                            while Instant::now() < kill_deadline {
                                if read_proc_starttime(meta.pid) != Some(meta.start_time_ticks) {
                                    break;
                                }
                                thread::sleep(Duration::from_millis(25));
                            }
                        }
                    }
                }
            }
        }
    }

    if is_mountpoint_mounted(podman_bin, &mnt_dir)? {
        force_unmount(podman_bin, &mnt_dir);
        let unmount_deadline = Instant::now() + Duration::from_millis(1000);
        while Instant::now() < unmount_deadline {
            if !is_mountpoint_mounted(podman_bin, &mnt_dir)? {
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        if is_mountpoint_mounted(podman_bin, &mnt_dir)? {
            return Err("quota mount remained active after unmount attempt".to_string());
        }
    }

    // Also unmount any kernel overlayfs mounts composed under `backing/` in reverse order.
    let mut overlay_targets = extra_mountpoints;
    for fallback_rel in ["backing/data/cargo-target", "backing/project"] {
        let p = env_dir.join(fallback_rel);
        if !overlay_targets.contains(&p) {
            overlay_targets.push(p);
        }
    }
    for mp in overlay_targets.into_iter().rev() {
        if is_mountpoint_mounted(podman_bin, &mp)? {
            force_unmount(podman_bin, &mp);
            let unmount_deadline = Instant::now() + Duration::from_millis(1000);
            while Instant::now() < unmount_deadline {
                if !is_mountpoint_mounted(podman_bin, &mp)? {
                    break;
                }
                thread::sleep(Duration::from_millis(25));
            }
            if is_mountpoint_mounted(podman_bin, &mp)? {
                return Err(format!(
                    "overlay mount '{}' remained active after unmount attempt",
                    mp.display()
                ));
            }
        }
    }

    if fs::symlink_metadata(&pid_file).is_ok() {
        let _ = fs::remove_file(&pid_file);
    }
    Ok(())
}

fn read_stderr(stderr: Option<std::process::ChildStderr>) -> String {
    let mut s = String::new();
    if let Some(mut pipe) = stderr {
        let _ = pipe.read_to_string(&mut s);
    }
    s
}

fn force_unmount(podman_bin: &Path, mountpoint: &Path) {
    if let Some(mnt) = mountpoint.to_str() {
        let _ = Command::new(podman_bin)
            .args(["unshare", "umount", "-l", mnt])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

struct ActiveContainer {
    container_id: String,
    _container_name: String,
    generation: RunGeneration,
    netns_target: ContainerNetnsTarget,
    cache_mediator: Option<RustCacheMediator>,
    _cache_leases: Vec<CacheLeaseGuard>,
}

struct StandaloneEnvRecord {
    env_id: EnvironmentId,
    name: Option<String>,
    profile: EnvironmentProfile,
    snapshot_id: SnapshotId,
    snapshot_digest: SnapshotDigest,
    state: EnvironmentState,
    run_generation: RunGeneration,
    resources: ResourceProfile,
    declared_services: Vec<DeclaredService>,
    rust_status: Option<RustEnvironmentStatus>,
    storage_ownership: StorageOwnership,
    active_run: Option<RunOwnership>,
}

impl StandaloneEnvRecord {
    fn to_summary(&self) -> EnvironmentSummary {
        EnvironmentSummary {
            env_id: self.env_id.clone(),
            name: self.name.clone(),
            profile: self.profile,
            snapshot_id: self.snapshot_id.clone(),
            state: self.state.clone(),
            run_generation: self.run_generation,
        }
    }

    fn to_detail(&self) -> EnvironmentDetail {
        EnvironmentDetail {
            env_id: self.env_id.clone(),
            name: self.name.clone(),
            profile: self.profile,
            snapshot_id: self.snapshot_id.clone(),
            snapshot_digest: self.snapshot_digest.clone(),
            state: self.state.clone(),
            run_generation: self.run_generation,
            resources: self.resources.clone(),
            declared_services: self.declared_services.clone(),
            active_shells: 0,
            active_service_streams: 0,
            rust: self.rust_status.clone().map(Box::new),
            development: None,
        }
    }
}

struct PodmanState {
    next_seq: u64,
    snapshots: BTreeMap<SnapshotId, SnapshotMetadata>,
    snapshots_by_digest: BTreeMap<SnapshotDigest, SnapshotId>,
    active_containers: BTreeMap<EnvironmentId, ActiveContainer>,
    retained_cache_reports: BTreeMap<EnvironmentId, RustCompilerReuseReport>,
    standalone_envs: BTreeMap<EnvironmentId, StandaloneEnvRecord>,
    start_fault: Option<StartFaultStage>,
}

/// Production rootless Linux Podman runtime adapter.
///
/// Intentionally does **not** terminate running containers on `Drop` so environments survive
/// daemon shutdown, crash, and restart.
pub struct PodmanRuntime {
    config: PodmanRuntimeConfig,
    preflight: PreflightReport,
    standalone_instance_id: RuntimeInstanceId,
    state: Mutex<PodmanState>,
    snapshot_index: SnapshotIndex,
    verified_inputs: Mutex<Option<verified_inputs::Receipt>>,
}

fn load_persisted_snapshots(
    state_dir: &Path,
) -> (
    BTreeMap<SnapshotId, SnapshotMetadata>,
    BTreeMap<SnapshotDigest, SnapshotId>,
) {
    let mut snapshots = BTreeMap::new();
    let mut by_digest = BTreeMap::new();
    let snaps_dir = state_dir.join("snapshots");
    let Ok(entries) = fs::read_dir(&snaps_dir) else {
        return (snapshots, by_digest);
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name();
        let Some(name_str) = file_name.to_str() else {
            continue;
        };
        if name_str.starts_with('.') || !name_str.ends_with(".meta.json") {
            continue;
        }
        let meta_path = entry.path();
        let Ok(meta_stat) = fs::symlink_metadata(&meta_path) else {
            continue;
        };
        if meta_stat.file_type().is_symlink() || !meta_stat.is_file() {
            continue;
        }
        let Ok(bytes) = read_file_nofollow(&meta_path) else {
            continue;
        };
        let Ok(meta) = serde_json::from_slice::<SnapshotMetadata>(&bytes) else {
            continue;
        };
        let archive_path = snaps_dir.join(format!("{}.ustar", meta.snapshot_id));
        let Ok(archive_stat) = fs::symlink_metadata(&archive_path) else {
            continue;
        };
        if archive_stat.file_type().is_symlink() || !archive_stat.is_file() {
            continue;
        }
        by_digest.insert(meta.digest.clone(), meta.snapshot_id.clone());
        snapshots.insert(meta.snapshot_id.clone(), meta);
    }
    (snapshots, by_digest)
}

impl PodmanRuntime {
    /// Run strict host preflight checks and initialize a rootless Podman runtime.
    ///
    /// Fails with `ErrorCode::RuntimeUnavailable` if any requirement is missing; never falls back
    /// to running workloads on the host and never pulls images silently.
    pub fn new(config: PodmanRuntimeConfig) -> Result<Self, ApiError> {
        let preflight = Self::preflight(&config)?;
        let (snapshots, snapshots_by_digest) = load_persisted_snapshots(&config.state_dir);
        Ok(Self {
            config,
            preflight,
            standalone_instance_id: RuntimeInstanceId::generate(),
            snapshot_index: SnapshotIndex::default(),
            verified_inputs: Mutex::new(None),
            state: Mutex::new(PodmanState {
                next_seq: 0,
                snapshots,
                snapshots_by_digest,
                active_containers: BTreeMap::new(),
                retained_cache_reports: BTreeMap::new(),
                standalone_envs: BTreeMap::new(),
                start_fault: None,
            }),
        })
    }

    /// Inspect local rootless Podman, cgroup v2 controllers, subordinate IDs, state directory
    /// permissions, `/dev/fuse`, `mitibox-quotafs` probe, and pinned local image presence.
    pub fn preflight(config: &PodmanRuntimeConfig) -> Result<PreflightReport, ApiError> {
        if !cfg!(target_os = "linux") {
            return Err(runtime_err(
                "rootless Podman runtime is supported on Linux only",
            ));
        }
        if !config.approved_images.is_empty() && !config.approved_images.contains(&config.image) {
            return Err(runtime_err(format!(
                "image '{}' is not in the configured approved image allowlist",
                config.image.as_str()
            )));
        }

        ensure_private_dir(&config.state_dir)?;
        ensure_private_dir(&config.state_dir.join("snapshots"))?;
        ensure_private_dir(&config.state_dir.join("envs"))?;

        let quotafs_bin = locate_quotafs_bin(config.quotafs_bin.as_deref())?;
        check_dev_fuse()?;

        let info_out = run_command(&config.podman_bin, &["info", "--format", "json"])?;
        if !info_out.status.success() {
            return Err(runtime_err(format!(
                "rootless Podman preflight failed: {}",
                String::from_utf8_lossy(&info_out.stderr).trim()
            )));
        }
        let info_json = String::from_utf8_lossy(&info_out.stdout);
        let validated_info = validate_podman_info_json(&info_json)?;

        let resolved_image_id = resolve_local_pinned_image(&config.podman_bin, &config.image)?;

        let rust_profile = if let Some(ref rust_cfg) = config.rust_profile {
            if !config.approved_images.is_empty()
                && !config.approved_images.contains(&rust_cfg.image)
            {
                return Err(runtime_err(format!(
                    "Rust profile image '{}' is not in the configured approved image allowlist",
                    rust_cfg.image.as_str()
                )));
            }
            ensure_private_dir(&config.state_dir.join("rust-deps"))?;
            ensure_private_dir(&config.state_dir.join("rust-deps").join("bundles"))?;
            ensure_private_dir(&config.state_dir.join("rust-warm-seeds"))?;
            ensure_private_dir(&config.state_dir.join("rust-warm-seeds").join("seeds"))?;
            let rust_image_id = resolve_local_pinned_image(&config.podman_bin, &rust_cfg.image)?;
            let toolchain = probe_rust_image_toolchain(&config.podman_bin, &rust_image_id)?;
            let cache_manager = Arc::new(RustCacheStoreManager::open(
                &config.state_dir,
                config.cache_budgets.clone(),
            )?);
            let cache_backend = if rust_cfg.compiler_cache_enabled {
                probe_rust_image_compiler_wrapper(&config.podman_bin, &rust_image_id)?;
                Some(Arc::new(MediatedRustcCacheBackend::open_with_governance(
                    &config.state_dir,
                    cache_manager.clone(),
                )?))
            } else {
                None
            };
            Some(VerifiedRustProfile {
                image: rust_cfg.image.clone(),
                resolved_image_id: rust_image_id,
                toolchain,
                policy: rust_cfg.policy.clone(),
                compiler_cache_enabled: rust_cfg.compiler_cache_enabled,
                cache_backend,
                cache_manager,
            })
        } else {
            None
        };

        // Probe real unprivileged FUSE mount inside `podman unshare`.
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let probe_dir = config
            .state_dir
            .join(format!(".preflight-probe-{}-{nanos}", std::process::id()));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&probe_dir)
            .map_err(|e| runtime_err(format!("failed to create preflight probe dir: {e}")))?;

        let probe_res = run_command(
            &config.podman_bin,
            &[
                "unshare",
                quotafs_bin
                    .to_str()
                    .ok_or_else(|| runtime_err("quotafs path is not valid UTF-8"))?,
                "--probe",
                "--probe-dir",
                probe_dir
                    .to_str()
                    .ok_or_else(|| runtime_err("probe dir path is not valid UTF-8"))?,
            ],
        );
        let _ = fs::remove_dir(&probe_dir);
        let probe_out = probe_res?;
        if !probe_out.status.success() {
            return Err(runtime_err(format!(
                "quota storage preflight probe failed: {}",
                String::from_utf8_lossy(&probe_out.stderr).trim()
            )));
        }

        // Probe copy-on-write mechanisms honestly (FICLONE reflink first, else kernel overlayfs).
        let cow_capabilities = if let Some(ref forced) = config.cow_override_for_tests {
            forced.clone()
        } else {
            let fs_type = probe_filesystem_type(&config.state_dir)?;
            let (reflink_ok, reflink_reason) = probe_reflink_support(&config.state_dir);
            let ovl_probe_dir = config
                .state_dir
                .join(format!(".ovl-probe-{}-{nanos}", std::process::id()));
            let (ovl_ok, ovl_reason) = match fs::DirBuilder::new().mode(0o700).create(&ovl_probe_dir) {
                Ok(()) => {
                    let out = run_command(
                        &config.podman_bin,
                        &[
                            "unshare",
                            quotafs_bin
                                .to_str()
                                .ok_or_else(|| runtime_err("quotafs path is not valid UTF-8"))?,
                            "--probe-overlay",
                            "--probe-dir",
                            ovl_probe_dir
                                .to_str()
                                .ok_or_else(|| runtime_err("ovl probe dir path is not valid UTF-8"))?,
                        ],
                    );
                    let _ = remove_readonly_tree(&ovl_probe_dir);
                    match out {
                        Ok(o) if o.status.success() => (true, None),
                        Ok(o) => (
                            false,
                            Some(String::from_utf8_lossy(&o.stderr).trim().to_string()),
                        ),
                        Err(e) => (false, Some(e.message)),
                    }
                }
                Err(e) => (false, Some(format!("failed to create overlay probe dir: {e}"))),
            };
            CowCapabilities::select_preferred(fs_type, reflink_ok, reflink_reason, ovl_ok, ovl_reason)
        };

        Ok(PreflightReport {
            podman_version: validated_info.podman_version,
            cgroup_version: validated_info.cgroup_version,
            cgroup_controllers: validated_info.cgroup_controllers,
            resolved_image_id,
            quotafs_bin,
            cow_capabilities,
            rust_profile,
        })
    }

    pub fn preflight_report(&self) -> &PreflightReport {
        &self.preflight
    }

    fn supported_capabilities(&self) -> BTreeSet<Capability> {
        let mut set = BTreeSet::new();
        set.insert(Capability::LifecycleV1);
        set.insert(Capability::SnapshotImportV1);
        set.insert(Capability::ServiceStreamV1);
        set.insert(Capability::ShellAttachV1);
        set.insert(Capability::StreamCancellationV1);
        if !self.config.trusted_dev_projects.is_empty() {
            set.insert(Capability::TrustedDevelopmentV1);
        }
        if let Some(ref rp) = self.preflight.rust_profile {
            set.insert(Capability::RustOfflineDepsV1);
            set.insert(Capability::RustBuildBackendV1);
            set.insert(Capability::RustCacheManagementV1);
            if rp.compiler_cache_enabled {
                set.insert(Capability::RustCompilerCacheV1);
            }
            if self.preflight.cow_capabilities.selected.is_some() {
                set.insert(Capability::RustWarmSeedV1);
            }
        }
        set
    }

    fn capability_set(&self) -> CapabilitySet {
        let supported = self.supported_capabilities();
        let mut unsupported = Vec::new();
        let warm_reason = if self.preflight.rust_profile.is_none() {
            "warm Cargo seeds require --rust-image <repo>@sha256:<digest>".to_string()
        } else {
            self.preflight.cow_capabilities.unsupported_summary(None)
        };
        for &cap in Capability::ALL {
            if !supported.contains(&cap) {
                let reason = match cap {
                    Capability::ShellAttachV1 => {
                        "interactive PTY attach is not enabled in this runtime build"
                    }
                    Capability::ServiceStreamV1 => {
                        "internal loopback service stream forwarding is not enabled in this runtime build"
                    }
                    Capability::RustOfflineDepsV1 | Capability::RustBuildBackendV1 => {
                        "offline Rust profile is opt-in; configure --rust-image <repo>@sha256:<digest>"
                    }
                    Capability::RustCompilerCacheV1 => {
                        "opt-in mediated Rust compiler cache is disabled; configure --rust-image and --rust-compiler-cache"
                    }
                    Capability::RustWarmSeedV1 => warm_reason.as_str(),
                    Capability::RustCacheManagementV1 => {
                        "bounded Rust cache storage management requires --rust-image <repo>@sha256:<digest>"
                    }
                    Capability::TrustedDevelopmentV1 => "start mitiboxd with --trusted-dev-project ID",
                    Capability::LifecycleV1 => "lifecycle disabled",
                    Capability::SnapshotImportV1 => "snapshot import disabled",
                    Capability::StreamCancellationV1 => "stream cancellation disabled",
                };
                unsupported.push(UnsupportedCapability {
                    capability: cap,
                    reason: reason.to_string(),
                });
            }
        }
        CapabilitySet {
            supported,
            unsupported,
        }
    }

    fn require_capability(&self, cap: Capability) -> Result<(), ApiError> {
        let caps = self.capability_set();
        if caps.supports(cap) {
            Ok(())
        } else {
            let reason = caps
                .unsupported_reason(cap)
                .unwrap_or("not supported by Podman runtime");
            Err(ApiError::unsupported_capability(cap, reason))
        }
    }

    fn authorize_development(
        &self,
        report: Option<&DevelopmentReport>,
        rust: Option<&RustEnvironmentConfig>,
    ) -> Result<bool, ApiError> {
        let Some(report) = report.filter(|r| r.effective == DevelopmentMode::Trusted) else {
            return Ok(false);
        };
        if report.requested == DevelopmentMode::Trusted && report.project_id.as_ref().is_some_and(|id| {
            self.trusted_development_allowed(id) && rust.map_or(true, |cfg| cfg.project_id == *id)
        }) {
            Ok(true)
        } else {
            Err(ApiError::new(ErrorCode::Conflict, "project is not authorized for trusted development"))
        }
    }

    fn snapshot_archive_path(&self, snapshot_id: &SnapshotId) -> PathBuf {
        self.config
            .state_dir
            .join("snapshots")
            .join(format!("{snapshot_id}.ustar"))
    }

    fn snapshot_meta_path(&self, snapshot_id: &SnapshotId) -> PathBuf {
        self.config
            .state_dir
            .join("snapshots")
            .join(format!("{snapshot_id}.meta.json"))
    }

    fn env_dir_path(&self, env_id: &EnvironmentId) -> PathBuf {
        self.config.state_dir.join("envs").join(env_id.as_str())
    }

    fn staging_dir_path(&self, env_id: &EnvironmentId) -> PathBuf {
        self.config
            .state_dir
            .join("envs")
            .join(format!(".staging-{env_id}"))
    }

    fn inspect_container_exact(
        &self,
        target: &str,
        expected_id: Option<&str>,
        expected_name: Option<&str>,
    ) -> Result<Option<ObservedContainer>, ApiError> {
        self.inspect_with_details(target, expected_id, expected_name)
            .map(|(observed, _)| observed)
    }

    fn inspect_with_details(
        &self,
        target: &str,
        expected_id: Option<&str>,
        expected_name: Option<&str>,
    ) -> Result<(Option<ObservedContainer>, Option<Vec<u8>>), ApiError> {
        let out = run_command(
            &self.config.podman_bin,
            &["inspect", "--format", "json", target],
        )?;
        if out.status.success() {
            let observed = parse_podman_inspect_json(&out.stdout)?;
            return Ok((Some(observed), Some(out.stdout)));
        }
        // Distinguish genuinely absent container from Podman backend errors by cross-checking
        // `podman ps -a --no-trunc --format json`.
        let all = self.observe_containers()?;
        let found = all.into_iter().find(|c| {
            expected_id.is_some_and(|cid| c.container_id == cid)
                || expected_name.is_some_and(|name| c.container_name == name)
                || c.container_id == target
                || c.container_name == target
        });
        Ok((found, None))
    }

    fn verify_env_dir_for_run(&self, ownership: &RunOwnership) -> Result<PathBuf, ApiError> {
        let envs_root = self.config.state_dir.join("envs");
        ensure_private_dir(&envs_root)?;
        let env_dir = self.env_dir_path(&ownership.env_id);
        let meta = fs::symlink_metadata(&env_dir).map_err(|e| {
            runtime_err(format!(
                "environment storage unavailable for '{}': {e}",
                ownership.env_id
            ))
        })?;
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "environment storage path is not a regular directory",
            )
            .with_detail("ownership_status", "ambiguous"));
        }
        if meta.uid() != ownership.owner_uid {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "environment storage directory UID does not match owner",
            )
            .with_detail("ownership_status", "ambiguous"));
        }
        let marker_path = env_dir.join(OWNER_MARKER_FILE);
        let marker_bytes = read_file_nofollow(&marker_path).map_err(|_| {
            ApiError::new(
                ErrorCode::Conflict,
                "environment storage ownership marker is missing or unreadable",
            )
            .with_detail("ownership_status", "ambiguous")
        })?;
        let stored: StorageOwnership = serde_json::from_slice(&marker_bytes).map_err(|_| {
            ApiError::new(
                ErrorCode::Conflict,
                "environment storage ownership marker is malformed",
            )
            .with_detail("ownership_status", "ambiguous")
        })?;
        if stored.instance_id != ownership.instance_id
            || stored.env_id != ownership.env_id
            || stored.owner_uid != ownership.owner_uid
        {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "environment storage ownership marker does not match this runtime instance",
            )
            .with_detail("ownership_status", "ambiguous"));
        }
        Ok(env_dir)
    }

    fn verify_and_remove_container(&self, ownership: &RunOwnership) -> Result<(), String> {
        let target = ownership
            .container_id
            .as_deref()
            .unwrap_or(ownership.container_name.as_str());
        let observed = self
            .inspect_container_exact(
                target,
                ownership.container_id.as_deref(),
                Some(ownership.container_name.as_str()),
            )
            .map_err(|e| format!("failed to inspect container during cleanup: {}", e.message))?;
        if let Some(obs) = observed {
            if !ownership.matches(&obs) {
                return Err(
                    "refusing to remove container whose ownership labels do not match".to_string(),
                );
            }
            if obs.state == ContainerRunState::Running {
                let _ = run_command(
                    &self.config.podman_bin,
                    &["stop", "-t", "3", &obs.container_id],
                );
                if let Ok(Some(after_stop)) = self.inspect_container_exact(
                    &obs.container_id,
                    Some(&obs.container_id),
                    Some(obs.container_name.as_str()),
                ) {
                    if after_stop.state == ContainerRunState::Running {
                        let _ =
                            run_command(&self.config.podman_bin, &["kill", &obs.container_id]);
                    }
                }
            }
            let _ = run_command(
                &self.config.podman_bin,
                &["rm", "-f", "--ignore", &obs.container_id],
            );
            let still_there = self
                .inspect_container_exact(
                    &obs.container_id,
                    Some(&obs.container_id),
                    Some(obs.container_name.as_str()),
                )
                .map_err(|e| format!("failed to verify container removal: {}", e.message))?;
            if still_there.is_some() {
                return Err("container remained present after removal attempt".to_string());
            }
        }
        Ok(())
    }

    fn rollback_failed_start(
        &self,
        ownership: &RunOwnership,
        env_dir: &Path,
        err: ApiError,
    ) -> StartContainerError {
        let mut issues = Vec::new();
        if let Err(e) = self.verify_and_remove_container(ownership) {
            issues.push(e);
        }
        if let Err(e) = shutdown_quotafs_for_env(&self.config.podman_bin, env_dir) {
            issues.push(e);
        }
        if issues.is_empty() {
            StartContainerError::FailedCleanedUp(err)
        } else {
            let reason = format!(
                "start failed and cleanup could not be fully verified: {}",
                issues.join("; ")
            );
            StartContainerError::Uncertain { reason, error: err }
        }
    }

    fn resolve_container_netns_target(
        &self,
        container_id: &str,
    ) -> Result<ContainerNetnsTarget, ApiError> {
        let out = run_command(
            &self.config.podman_bin,
            &["inspect", "--format", "json", container_id],
        )?;
        if !out.status.success() {
            return Err(ApiError::new(
                ErrorCode::ServiceUnavailable,
                format!(
                    "failed to inspect container network namespace: {}",
                    String::from_utf8_lossy(&out.stderr).trim()
                ),
            ));
        }
        Self::netns_from_inspection(&out.stdout)
    }

    fn netns_from_inspection(bytes: &[u8]) -> Result<ContainerNetnsTarget, ApiError> {
        let items: Vec<Value> = serde_json::from_slice(bytes).map_err(|e| {
            ApiError::new(
                ErrorCode::ServiceUnavailable,
                format!("invalid container inspect JSON: {e}"),
            )
        })?;
        let item = items.first().ok_or_else(|| {
            ApiError::new(
                ErrorCode::ServiceUnavailable,
                "container not found during network namespace inspection",
            )
        })?;
        let running = item
            .get("State")
            .and_then(|s| s.get("Running"))
            .and_then(Value::as_bool)
            == Some(true);
        if !running {
            return Err(ApiError::new(
                ErrorCode::ServiceUnavailable,
                "container is not running",
            ));
        }
        let network_mode = item
            .get("HostConfig")
            .and_then(|h| h.get("NetworkMode"))
            .and_then(Value::as_str)
            .unwrap_or("");
        if network_mode != "none" {
            return Err(ApiError::new(
                ErrorCode::ServiceUnavailable,
                format!(
                    "refusing service stream for container with unsupported network mode '{network_mode}'"
                ),
            ));
        }
        let pid = item
            .get("State")
            .and_then(|s| s.get("Pid"))
            .and_then(Value::as_u64)
            .and_then(|p| u32::try_from(p).ok())
            .filter(|&p| p > 0)
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::ServiceUnavailable,
                    "container has no active init PID",
                )
            })?;
        inspect_process_netns(pid)
    }

    fn lookup_active_netns(
        &self,
        env_id: &EnvironmentId,
        expected_generation: RunGeneration,
    ) -> Result<ContainerNetnsTarget, ApiError> {
        let state = self.state.lock().expect("podman state lock");
        let Some(active) = state.active_containers.get(env_id) else {
            return Err(ApiError::new(
                ErrorCode::ServiceUnavailable,
                format!("environment '{env_id}' is not running"),
            ));
        };
        if active.generation != expected_generation {
            return Err(ApiError::new(
                ErrorCode::StaleGeneration,
                format!(
                    "stale run generation for '{env_id}': expected {expected_generation}, current {}",
                    active.generation
                ),
            )
            .with_detail("expected_generation", expected_generation.to_string())
            .with_detail("current_generation", active.generation.to_string()));
        }
        Ok(active.netns_target)
    }

    /// Execute a command inside a running environment (helper for integration verification).
    pub fn exec_in_environment(
        &self,
        env_id: &EnvironmentId,
        argv: &[&str],
    ) -> Result<ExecOutput, ApiError> {
        let container_target = {
            let state = self.state.lock().expect("podman state lock");
            let Some(active) = state.active_containers.get(env_id) else {
                return Err(ApiError::new(
                    ErrorCode::InvalidStateTransition,
                    format!("environment '{env_id}' is not running"),
                ));
            };
            active.container_id.clone()
        };
        let mut args = vec!["exec", container_target.as_str()];
        args.extend_from_slice(argv);
        let out = run_command(&self.config.podman_bin, &args)?;
        Ok(ExecOutput {
            exit_code: out.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    /// Inspect raw Podman container JSON for white-box isolation assertions in integration tests.
    pub fn inspect_private_container_json(&self, env_id: &EnvironmentId) -> Result<Value, ApiError> {
        let container_target = {
            let state = self.state.lock().expect("podman state lock");
            let Some(active) = state.active_containers.get(env_id) else {
                return Err(ApiError::new(
                    ErrorCode::InvalidStateTransition,
                    format!("environment '{env_id}' is not running"),
                ));
            };
            active.container_id.clone()
        };
        let out = run_command(
            &self.config.podman_bin,
            &["inspect", "--format", "json", &container_target],
        )?;
        if !out.status.success() {
            return Err(runtime_err(format!(
                "failed to inspect container: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        let arr: Vec<Value> = serde_json::from_slice(&out.stdout)
            .map_err(|e| runtime_err(format!("invalid container inspect JSON: {e}")))?;
        arr.into_iter()
            .next()
            .ok_or_else(|| runtime_err("container inspect returned empty list"))
    }

    fn maybe_start_consumer_mediator_for_adoption(
        &self,
        env_id: &EnvironmentId,
    ) -> Result<Option<RustCacheMediator>, ApiError> {
        let env_dir = self.env_dir_path(env_id);
        let profile_marker_path = env_dir.join(PROFILE_MARKER_FILE);
        let Ok(meta) = fs::symlink_metadata(&profile_marker_path) else {
            return Ok(None);
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "environment profile marker is invalid during adoption",
            )
            .with_detail("ownership_status", "ambiguous"));
        }
        let bytes = read_file_nofollow(&profile_marker_path)
            .map_err(|e| runtime_err(format!("failed to read profile marker: {e}")))?;
        let marker: EnvProfileMarker = serde_json::from_slice(&bytes)
            .map_err(|e| runtime_err(format!("malformed profile marker: {e}")))?;
        if marker.profile != EnvironmentProfile::RustShell {
            return Ok(None);
        }
        let Some(ref rust_cfg) = marker.rust else {
            return Ok(None);
        };
        if !rust_cfg.compiler_cache.is_enabled() {
            return Ok(None);
        }
        let Some(ref rp) = self.preflight.rust_profile else {
            return Err(ApiError::unsupported_capability(
                Capability::RustCompilerCacheV1,
                "running container uses mediated compiler cache, but --rust-image is not configured",
            ));
        };
        let Some(ref backend) = rp.cache_backend else {
            return Err(ApiError::unsupported_capability(
                Capability::RustCompilerCacheV1,
                "running container uses mediated compiler cache, but --rust-compiler-cache is disabled",
            ));
        };
        let sock_dir = env_dir.join(CACHE_MEDIATOR_DIR);
        ensure_private_dir(&sock_dir)?;
        let scope = CacheNamespaceScope::new(
            rust_cfg.trust_boundary.clone(),
            rust_cfg.project_id.clone(),
            rp.image.digest(),
            rp.toolchain.toolchain.clone(),
        );
        let med = RustCacheMediator::start(backend.clone(), scope, MediatorRole::Consumer, &sock_dir)?;
        Ok(Some(med))
    }

    #[doc(hidden)]
    pub fn set_start_fault_for_tests(&self, stage: Option<StartFaultStage>) {
        self.state.lock().expect("podman state lock").start_fault = stage;
    }

    #[doc(hidden)]
    pub fn private_env_dir_for_tests(&self, env_id: &EnvironmentId) -> Option<PathBuf> {
        let p = self.env_dir_path(env_id);
        if fs::symlink_metadata(&p).is_ok() {
            Some(p)
        } else {
            None
        }
    }
}

fn write_atomic_private(path: &Path, bytes: &[u8]) -> Result<(), ApiError> {
    let parent = path
        .parent()
        .ok_or_else(|| runtime_err("snapshot path has no parent directory"))?;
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
        .map_err(|e| runtime_err(format!("failed to create temp snapshot file: {e}")))?;
    if let Err(e) = f.write_all(bytes).and_then(|_| f.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(runtime_err(format!("failed to write snapshot file: {e}")));
    }
    drop(f);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(runtime_err(format!("failed to commit snapshot file: {e}")));
    }
    Ok(())
}

fn derive_opaque_env_id(seq: u64) -> EnvironmentId {
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let hash = Sha256::digest(
        format!("mitibox-podman-env-{}-{nanos}-{seq}", std::process::id()).as_bytes(),
    );
    let hex_str = hex::encode(&hash[..16]);
    EnvironmentId::parse(format!("env_{hex_str}")).expect("derived env id is valid")
}

fn derive_opaque_snapshot_id(digest: &SnapshotDigest) -> SnapshotId {
    let hex_part = digest
        .as_str()
        .strip_prefix("sha256:")
        .expect("SnapshotDigest always has sha256: prefix");
    SnapshotId::parse(format!("snap_{}", &hex_part[..32])).expect("derived snapshot id is valid")
}

impl RuntimeAdapter for PodmanRuntime {
    fn info(&self) -> RuntimeInfo {
        let state = self.state.lock().expect("podman state lock");
        RuntimeInfo {
            health: RuntimeHealth {
                ready: true,
                summary: "rootless Linux Podman runtime ready (cgroup v2 + quota storage)"
                    .to_string(),
                is_test_runtime: false,
            },
            capabilities: self.capability_set(),
            limits: self.config.limits.clone(),
            snapshot_count: state.snapshots.len() as u32,
        }
    }

    fn state_dir(&self) -> Option<&Path> {
        Some(&self.config.state_dir)
    }

    fn import_snapshot(&self, req: RuntimeImportSnapshot) -> Result<SnapshotMetadata, ApiError> {
        self.require_capability(Capability::SnapshotImportV1)?;
        let validated = validate_ustar_snapshot(
            &req.archive_bytes,
            Some(&req.declared_digest),
            &self.config.limits.snapshot,
        )?;

        let snapshot_id = derive_opaque_snapshot_id(&validated.digest);
        let validated = Arc::new(validated);
        if !self.config.trusted_dev_projects.is_empty() {
            self.snapshot_index.remember(&self.config.limits.snapshot, validated.clone());
        }
        {
            let state = self.state.lock().expect("podman state lock");
            if let Some(existing_id) = state.snapshots_by_digest.get(&validated.digest) {
                return Ok(state.snapshots[existing_id].clone());
            }
        }

        let meta = validated.to_metadata(snapshot_id.clone());
        let meta_bytes = serde_json::to_vec(&meta)
            .map_err(|e| ApiError::new(ErrorCode::Internal, format!("metadata encode failed: {e}")))?;

        write_atomic_private(&self.snapshot_archive_path(&snapshot_id), &req.archive_bytes)?;
        write_atomic_private(&self.snapshot_meta_path(&snapshot_id), &meta_bytes)?;

        let mut state = self.state.lock().expect("podman state lock");
        state
            .snapshots_by_digest
            .insert(validated.digest.clone(), snapshot_id.clone());
        state.snapshots.insert(snapshot_id, meta.clone());
        Ok(meta)
    }

    fn list_snapshots(&self) -> Result<Vec<SnapshotMetadata>, ApiError> {
        let state = self.state.lock().expect("podman state lock");
        Ok(state.snapshots.values().cloned().collect())
    }

    fn trusted_development_allowed(&self, project: &ProjectId) -> bool {
        self.config.trusted_dev_projects.contains(project)
    }

    fn forge_store_allowed(&self, config: &RustEnvironmentConfig) -> bool {
        self.trusted_development_allowed(&config.project_id)
            && self.preflight.rust_profile.as_ref().is_some_and(|profile| {
                profile.policy.authorize(&config.project_id, &config.trust_boundary).is_ok()
            })
    }

    fn provision_environment_storage(
        &self,
        ownership: &StorageOwnership,
        req: &RuntimeCreateEnv,
    ) -> Result<ProvisionedStorage, ApiError> {
        self.provision_profiled_storage(ownership, req, None)
    }

    fn provision_profiled_storage(
        &self,
        ownership: &StorageOwnership,
        req: &RuntimeCreateEnv,
        report: Option<&mut DevelopmentReport>,
    ) -> Result<ProvisionedStorage, ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        let trusted = self.authorize_development(report.as_deref(), req.rust.as_ref())?;
        req.resources.validate()?;
        if req.resources.network != NetworkMode::Offline {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "only offline network mode is supported",
            ));
        }
        match req.profile {
            EnvironmentProfile::NodeShell => {
                if req.rust.is_some() {
                    return Err(ApiError::new(
                        ErrorCode::InvalidRequest,
                        "rust configuration is only valid for profile 'rust_shell'",
                    ));
                }
            }
            EnvironmentProfile::RustShell => {
                self.require_capability(Capability::RustOfflineDepsV1)?;
                let Some(ref rust_cfg) = req.rust else {
                    return Err(ApiError::new(
                        ErrorCode::InvalidRequest,
                        "rust configuration is required for profile 'rust_shell'",
                    ));
                };
                rust_cfg.validate()?;
                if !rust_cfg.backend.is_cargo() && rust_cfg.warm_seed.is_some() && !trusted {
                    return Err(ApiError::new(ErrorCode::Conflict,
                        "Forge seeds require an approved trusted development project")
                        .with_detail("reason", "trusted_project_required"));
                }
                if rust_cfg.compiler_cache.is_enabled() {
                    self.require_capability(Capability::RustCompilerCacheV1)?;
                }
            }
        }

        let split = WritableBudgetSplit::from_total_mib(req.resources.writable_disk_mib)?;
        let snapshot = {
            let state = self.state.lock().expect("podman state lock");
            state.snapshots.get(&req.snapshot_id).cloned().ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    format!("snapshot '{}' was not found", req.snapshot_id),
                )
            })?
        };

        let estimated_usage = snapshot
            .total_file_bytes
            .saturating_add((snapshot.entry_count as u64).saturating_mul(ENTRY_OVERHEAD_BYTES));
        if estimated_usage > split.persistent_bytes() {
            return Err(ApiError::new(
                ErrorCode::ResourceLimitExceeded,
                format!(
                    "snapshot requires approximately {estimated_usage} bytes, exceeding persistent budget {} bytes",
                    split.persistent_bytes()
                ),
            ));
        }

        let envs_root = self.config.state_dir.join("envs");
        ensure_private_dir(&envs_root)?;
        let staging_dir = self.staging_dir_path(&ownership.env_id);
        let final_dir = self.env_dir_path(&ownership.env_id);

        if fs::symlink_metadata(&final_dir).is_ok() {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "environment storage directory already exists",
            )
            .with_detail("ownership_status", "ambiguous"));
        }

        let create_dir_mode = |p: &Path, mode: u32| -> Result<(), ApiError> {
            fs::DirBuilder::new()
                .mode(mode)
                .create(p)
                .map_err(|e| runtime_err(format!("failed to create environment storage: {e}")))?;
            fs::set_permissions(p, fs::Permissions::from_mode(mode))
                .map_err(|e| runtime_err(format!("failed to set storage permissions: {e}")))
        };

        let mut rust_status: Option<RustEnvironmentStatus> = None;
        let stage_res = (|| -> Result<(), ApiError> {
            create_dir_mode(&staging_dir, 0o700)?;
            let backing = staging_dir.join("backing");
            create_dir_mode(&backing, 0o700)?;
            create_dir_mode(&backing.join("project"), 0o755)?;
            create_dir_mode(&backing.join("home"), 0o700)?;
            create_dir_mode(&backing.join("data"), 0o700)?;
            create_dir_mode(&staging_dir.join("mnt"), 0o700)?;

            let snapshot_archive_path = self.snapshot_archive_path(&snapshot.snapshot_id);
            let archive_bytes = read_file_nofollow(&snapshot_archive_path)
                .map_err(|e| runtime_err(format!("failed to read stored snapshot archive: {e}")))?;

            let validating = Instant::now();
            let checked = self.snapshot_index.check(
                &archive_bytes, &snapshot.digest, &self.config.limits.snapshot, trusted,
            )?;
            let validated_snap = &*checked.metadata;
            if validated_snap.to_metadata(snapshot.snapshot_id.clone()) != snapshot {
                return Err(ApiError::new(ErrorCode::SnapshotInvalid, "snapshot metadata mismatch"));
            }
            if let Some(report) = report {
                report.timings.snapshot_validation_us = Some(validating.elapsed().as_micros() as u64);
                report.timings.snapshot_index_reused = checked.reused;
            }
            if req.profile == EnvironmentProfile::RustShell {
                let rust_profile = self.preflight.rust_profile.as_ref().ok_or_else(|| {
                    ApiError::unsupported_capability(
                        Capability::RustOfflineDepsV1,
                        "offline Rust profile is not configured",
                    )
                })?;
                let rust_cfg = req.rust.as_ref().expect("validated rust config");
                let lock_bytes_opt = validated_snap.entries.iter().find_map(|entry| {
                    if entry.path == "Cargo.lock" {
                        if let SnapshotEntryKind::File { size } = entry.kind {
                            let end = entry.data_offset.checked_add(usize::try_from(size).ok()?)?;
                            return archive_bytes.get(entry.data_offset..end);
                        }
                    }
                    None
                });
                let lock_bytes = lock_bytes_opt.ok_or_else(|| {
                    ApiError::new(
                        ErrorCode::InvalidRequest,
                        "project snapshot is missing Cargo.lock; offline Rust builds require a locked dependency graph",
                    )
                    .with_detail("reason", "missing_offline_rust_inputs")
                    .with_detail("network_mode", "offline")
                })?;
                let lock_str = std::str::from_utf8(lock_bytes).map_err(|_| {
                    ApiError::new(ErrorCode::InvalidRequest, "Cargo.lock is not valid UTF-8")
                })?;

                let _dep_provision_lease = match rust_cfg.dep_bundle_id.as_ref() {
                    Some(bid) => Some(rust_profile.cache_manager.acquire_lease(
                        RustCacheStoreKind::Dependencies,
                        bid.as_str(),
                        LeaseHolderKind::ActiveReader,
                        ownership.env_id.as_str(),
                    )?),
                    None => None,
                };
                let _seed_provision_lease = match rust_cfg.warm_seed.as_ref() {
                    Some(ws) => Some(rust_profile.cache_manager.acquire_lease(
                        RustCacheStoreKind::WarmSeeds,
                        ws.seed_id.as_str(),
                        LeaseHolderKind::ActiveClone,
                        ownership.env_id.as_str(),
                    )?),
                    None => None,
                };
                let inputs = if trusted {
                    rust_profile.policy.authorize(&rust_cfg.project_id, &rust_cfg.trust_boundary)?;
                    verified_inputs::Inputs::begin(&self.config.state_dir, rust_cfg,
                        &self.preflight.cow_capabilities.filesystem_type)
                } else {
                    None
                };
                let verified = verify_rust_dep_bundle(
                    &self.config.state_dir,
                    &rust_profile.policy,
                    rust_profile.image.digest(),
                    &rust_profile.toolchain,
                    rust_cfg,
                    lock_str,
                )?;
                let mut status = if rust_cfg.compiler_cache.is_enabled() {
                    create_dir_mode(&staging_dir.join(CACHE_MEDIATOR_DIR), 0o700)?;
                    initial_rust_environment_status_with_cache(verified.reuse_report)
                } else {
                    initial_rust_environment_status(verified.reuse_report)
                };
                let tc = rust_profile.toolchain.to_record(Some(&verified.manifest.toolchain.target))?;
                let (backend, tools) = crate::rust_forge::resolve(
                    &self.config.state_dir, rust_cfg.backend, &tc,
                )?;
                if let Some(dir) = tools {
                    crate::rust_forge::probe(
                        &self.config.podman_bin, &rust_profile.resolved_image_id, &dir,
                    )?;
                }
                status.backend = Some(backend);
                create_dir_mode(&backing.join("home").join(".cargo"), 0o700)?;
                create_dir_mode(&backing.join("data").join("cargo-target"), 0o700)?;

                let mut warm_seed_storage: Option<WarmSeedEnvStorage> = None;
                if let Some(ref ws_cfg) = rust_cfg.warm_seed {
                    let restoring = Instant::now();
                    // Without a target override the dependency bundle selects the target.
                    let mut selected = rust_cfg.clone();
                    selected.target = Some(tc.target.clone());
                    match verify_rust_warm_seed_for_clone(
                        &self.config.state_dir,
                        &rust_profile.policy,
                        rust_profile.image.digest(),
                        &rust_profile.toolchain,
                        &self.preflight.cow_capabilities,
                        &selected,
                        validated_snap,
                        &archive_bytes,
                        lock_str,
                    )? {
                        WarmSeedValidationOutcome::ForgeStore { store, manifest } => {
                            checked.extract(&backing.join("project"))?;
                            let filesystem = &self.preflight.cow_capabilities.filesystem_type;
                            let result = crate::rust_forge::restore(
                                &backing, &store, &manifest, ws_cfg.mode, filesystem, split.persistent_bytes(),
                            );
                            status.warm_seed = Some(match result {
                                Ok(report) => {
                                    rust_profile.cache_manager.touch_entry(
                                        RustCacheStoreKind::WarmSeeds, ws_cfg.seed_id.as_str(),
                                    );
                                    report
                                }
                                Err(e) if e.code == ErrorCode::ResourceLimitExceeded
                                    && ws_cfg.mode != RustWarmSeedMode::Require => {
                                    fallback_warm_seed_report(
                                        &ws_cfg.seed_id, ws_cfg.mode, filesystem,
                                        "forge_store_too_large".into(), e.message,
                                    )
                                }
                                Err(e) => return Err(e),
                            });
                        }
                        WarmSeedValidationOutcome::Compatible(verified_seed) => {
                            let (diff_stats, alloc_bytes, overlay_spec_file) = match verified_seed.cow_mechanism {
                                CowMechanism::KernelOverlay => {
                                    let ovl_root = staging_dir.join("ovl");
                                    let upper_root = ovl_root.join("upper");
                                    let work_root = ovl_root.join("work");
                                    let upper_proj = upper_root.join("project");
                                    let work_proj = work_root.join("project");
                                    let upper_tgt = upper_root.join("cargo-target");
                                    let work_tgt = work_root.join("cargo-target");
                                    for d in [
                                        &ovl_root,
                                        &upper_root,
                                        &work_root,
                                        &upper_proj,
                                        &work_proj,
                                        &upper_tgt,
                                        &work_tgt,
                                    ] {
                                        create_dir_mode(d, 0o700)?;
                                    }

                                    let plan_path = staging_dir.join(".staging-diff-plan.json");
                                    let plan = OverlayStagingPlan {
                                        lower_project_dir: verified_seed.project_payload_dir.clone(),
                                        upper_project_dir: upper_proj.clone(),
                                        work_project_dir: work_proj.clone(),
                                        merged_project_dir: backing.join("project"),
                                        snapshot_archive_path: snapshot_archive_path.clone(),
                                        expected_snapshot_digest: snapshot.digest.clone(),
                                        snapshot_limits: self.config.limits.snapshot.clone(),
                                        seed_manifest_path: verified_seed.seed_dir.join("seed.manifest.json"),
                                        expected_manifest_digest: verified_seed.manifest.digest(),
                                    };
                                    let plan_bytes = serde_json::to_vec(&plan).map_err(|e| {
                                        ApiError::new(
                                            ErrorCode::Internal,
                                            format!("failed to encode overlay staging plan: {e}"),
                                        )
                                    })?;
                                    write_atomic_private(&plan_path, &plan_bytes)?;

                                    let stage_out = run_command(
                                        &self.config.podman_bin,
                                        &[
                                            "unshare",
                                            self.preflight
                                                .quotafs_bin
                                                .to_str()
                                                .ok_or_else(|| runtime_err("quotafs path not UTF-8"))?,
                                            "--stage-overlay-diff",
                                            plan_path
                                                .to_str()
                                                .ok_or_else(|| runtime_err("plan path not UTF-8"))?,
                                        ],
                                    );
                                    let _ = fs::remove_file(&plan_path);
                                    let stage_out = stage_out?;
                                    if !stage_out.status.success() {
                                        return Err(runtime_err(format!(
                                            "failed to stage warm seed overlay diff: {}",
                                            String::from_utf8_lossy(&stage_out.stderr).trim()
                                        )));
                                    }
                                    let diff: WorkspaceDiffStats =
                                        serde_json::from_slice(&stage_out.stdout).map_err(|e| {
                                            runtime_err(format!(
                                                "invalid overlay staging diff output: {e}"
                                            ))
                                        })?;

                                    // Persist overlay specs pointing at the final env_dir paths.
                                    let final_ovl = final_dir.join("ovl");
                                    let specs = vec![
                                        OverlayMountSpec {
                                            rel_subdir: "project".to_string(),
                                            lower_dir: verified_seed.project_payload_dir.clone(),
                                            upper_dir: final_ovl.join("upper/project"),
                                            work_dir: final_ovl.join("work/project"),
                                        },
                                        OverlayMountSpec {
                                            rel_subdir: "data/cargo-target".to_string(),
                                            lower_dir: verified_seed.target_payload_dir.clone(),
                                            upper_dir: final_ovl.join("upper/cargo-target"),
                                            work_dir: final_ovl.join("work/cargo-target"),
                                        },
                                    ];
                                    let spec_file_name = "overlay-mounts.json".to_string();
                                    let spec_bytes = serde_json::to_vec(&specs).map_err(|e| {
                                        ApiError::new(
                                            ErrorCode::Internal,
                                            format!("failed to encode overlay spec: {e}"),
                                        )
                                    })?;
                                    write_atomic_private(&staging_dir.join(&spec_file_name), &spec_bytes)?;

                                    let delta = measure_env_private_delta_allocation(&staging_dir, true)?;
                                    (diff, delta.allocated_bytes, Some(spec_file_name))
                                }
                                CowMechanism::Reflink => {
                                    reflink_clone_tree(
                                        &verified_seed.project_payload_dir,
                                        &backing.join("project"),
                                    )?;
                                    reflink_clone_tree(
                                        &verified_seed.target_payload_dir,
                                        &backing.join("data/cargo-target"),
                                    )?;
                                    let diff = apply_snapshot_diff_to_workspace(
                                        &backing.join("project"),
                                        &verified_seed.manifest,
                                        validated_snap,
                                        &archive_bytes,
                                    )?;
                                    let delta = measure_env_private_delta_allocation(&staging_dir, false)?;
                                    (diff, delta.allocated_bytes, None)
                                }
                            };

                            if alloc_bytes > split.persistent_bytes() {
                                return Err(ApiError::new(
                                    ErrorCode::ResourceLimitExceeded,
                                    format!(
                                        "warm seed clone private delta ({alloc_bytes} bytes) exceeds persistent budget {} bytes",
                                        split.persistent_bytes()
                                    ),
                                ));
                            }
                            let report: RustWarmSeedReport = cloned_warm_seed_report(
                                &verified_seed,
                                ws_cfg.mode,
                                &diff_stats,
                                alloc_bytes,
                            );
                            status.warm_seed = Some(report);
                            warm_seed_storage = Some(WarmSeedEnvStorage {
                                seed_id: verified_seed.manifest.seed_id,
                                tree_sha256: Some(verified_seed.manifest.tree_sha256),
                                mechanism: verified_seed.cow_mechanism,
                                build_settings: verified_seed.manifest.build_settings,
                                overlay_spec_file,
                            });
                        }
                        WarmSeedValidationOutcome::Incompatible { reason, detail } => {
                            if ws_cfg.mode == RustWarmSeedMode::Require {
                                return Err(ApiError::new(ErrorCode::Conflict, detail)
                                    .with_detail("reason", reason)
                                    .with_detail("warm_seed_mode", "require")
                                    .with_detail(
                                        "backing_filesystem",
                                        self.preflight.cow_capabilities.filesystem_type.clone(),
                                    ));
                            }
                            checked.extract(&backing.join("project"))?;
                            status.warm_seed = Some(fallback_warm_seed_report(
                                &ws_cfg.seed_id,
                                ws_cfg.mode,
                                &self.preflight.cow_capabilities.filesystem_type,
                                reason,
                                detail,
                            ));
                        }
                    }
                    if let Some(report) = &mut status.warm_seed {
                        report.restore_us = Some(restoring.elapsed().as_micros() as u64);
                        report.incremental = if rust_cfg.compiler_cache.is_enabled() {
                            Some(false)
                        } else {
                            ws_cfg.build_settings.as_ref().and_then(|s| s.incremental)
                        };
                    }
                } else {
                    checked.extract(&backing.join("project"))?;
                }

                let profile_marker = EnvProfileMarker {
                    profile: EnvironmentProfile::RustShell,
                    rust: Some(rust_cfg.clone()),
                    rust_status: Some(status.clone()),
                    warm_seed_storage,
                };
                let profile_bytes = serde_json::to_vec(&profile_marker).map_err(|e| {
                    ApiError::new(
                        ErrorCode::Internal,
                        format!("failed to encode environment profile marker: {e}"),
                    )
                })?;
                write_atomic_private(&staging_dir.join(PROFILE_MARKER_FILE), &profile_bytes)?;
                if let Some(inputs) = inputs.filter(|_| profile_marker.warm_seed_storage.is_some()) {
                    *self.verified_inputs.lock().expect("verified inputs") = Some(verified_inputs::Receipt {
                        env: ownership.env_id.clone(),
                        marker: SnapshotDigest::from_bytes(&profile_bytes),
                        inputs,
                    });
                }
                rust_status = Some(status);
            } else {
                checked.extract(&backing.join("project"))?;
            }

            let marker_bytes = serde_json::to_vec(ownership).map_err(|e| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("failed to encode storage ownership marker: {e}"),
                )
            })?;
            write_atomic_private(&staging_dir.join(OWNER_MARKER_FILE), &marker_bytes)?;

            fs::rename(&staging_dir, &final_dir)
                .map_err(|e| runtime_err(format!("failed to finalize environment storage: {e}")))?;
            if let Ok(dir) = fs::File::open(&envs_root) {
                let _ = dir.sync_all();
            }
            Ok(())
        })();

        if let Err(err) = stage_res {
            let _ = self.cleanup_staging_storage(&ownership.env_id);
            return Err(err);
        }

        Ok(ProvisionedStorage {
            snapshot,
            rust_status,
        })
    }

    fn inspect_environment_storage(
        &self,
        ownership: &StorageOwnership,
    ) -> Result<StorageInspection, ApiError> {
        let envs_root = self.config.state_dir.join("envs");
        ensure_private_dir(&envs_root)?;
        let env_dir = self.env_dir_path(&ownership.env_id);
        match fs::symlink_metadata(&env_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Ok(StorageInspection::Ambiguous {
                        reason: "environment storage path is a symlink".to_string(),
                    });
                }
                if !meta.is_dir() {
                    return Ok(StorageInspection::Ambiguous {
                        reason: "environment storage path is not a directory".to_string(),
                    });
                }
                if meta.uid() != ownership.owner_uid {
                    return Ok(StorageInspection::Ambiguous {
                        reason: "environment storage directory owner UID mismatch".to_string(),
                    });
                }
                let marker_path = env_dir.join(OWNER_MARKER_FILE);
                let marker_meta = match fs::symlink_metadata(&marker_path) {
                    Ok(m) => m,
                    Err(_) => {
                        return Ok(StorageInspection::Ambiguous {
                            reason: "storage ownership marker is missing".to_string(),
                        });
                    }
                };
                if marker_meta.file_type().is_symlink() || !marker_meta.is_file() {
                    return Ok(StorageInspection::Ambiguous {
                        reason: "storage ownership marker is not a regular file".to_string(),
                    });
                }
                if marker_meta.uid() != ownership.owner_uid {
                    return Ok(StorageInspection::Ambiguous {
                        reason: "storage ownership marker owner UID mismatch".to_string(),
                    });
                }
                let bytes = match read_file_nofollow(&marker_path) {
                    Ok(b) => b,
                    Err(_) => {
                        return Ok(StorageInspection::Ambiguous {
                            reason: "storage ownership marker could not be read safely".to_string(),
                        });
                    }
                };
                let parsed: StorageOwnership = match serde_json::from_slice(&bytes) {
                    Ok(p) => p,
                    Err(_) => {
                        return Ok(StorageInspection::Ambiguous {
                            reason: "storage ownership marker is corrupted".to_string(),
                        });
                    }
                };
                if parsed == *ownership {
                    Ok(StorageInspection::VerifiedOwned)
                } else {
                    Ok(StorageInspection::Ambiguous {
                        reason: "storage ownership marker does not match expected record"
                            .to_string(),
                    })
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let staging_dir = self.staging_dir_path(&ownership.env_id);
                match fs::symlink_metadata(&staging_dir) {
                    Ok(sm) => {
                        if sm.file_type().is_symlink()
                            || !sm.is_dir()
                            || sm.uid() != ownership.owner_uid
                        {
                            Ok(StorageInspection::Ambiguous {
                                reason: "environment staging path has unexpected type or owner"
                                    .to_string(),
                            })
                        } else {
                            Ok(StorageInspection::StagingOnly)
                        }
                    }
                    Err(se) if se.kind() == std::io::ErrorKind::NotFound => {
                        Ok(StorageInspection::Absent)
                    }
                    Err(se) => Err(runtime_err(format!(
                        "failed to inspect environment staging directory: {se}"
                    ))),
                }
            }
            Err(e) => Err(runtime_err(format!(
                "failed to inspect environment storage directory: {e}"
            ))),
        }
    }

    fn recover_rust_status(
        &self,
        ownership: &StorageOwnership,
        config: &RustEnvironmentConfig,
    ) -> Result<RustEnvironmentStatus, ApiError> {
        let path = self.env_dir_path(&ownership.env_id).join(PROFILE_MARKER_FILE);
        let invalid = || ApiError::new(ErrorCode::Conflict, "invalid Rust profile marker");
        let meta = fs::symlink_metadata(&path).map_err(|_| invalid())?;
        if !meta.is_file() || meta.uid() != ownership.owner_uid {
            return Err(invalid());
        }
        let bytes = read_file_nofollow(&path).map_err(|_| invalid())?;
        let marker: EnvProfileMarker = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
        if marker.profile != EnvironmentProfile::RustShell || marker.rust.as_ref() != Some(config) {
            return Err(invalid());
        }
        marker.rust_status.ok_or_else(invalid)
    }

    fn cleanup_staging_storage(&self, env_id: &EnvironmentId) -> Result<(), ApiError> {
        let envs_root = self.config.state_dir.join("envs");
        ensure_private_dir(&envs_root)?;
        let staging_dir = self.staging_dir_path(env_id);
        match fs::symlink_metadata(&staging_dir) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != current_euid() {
                    return Err(ApiError::new(
                        ErrorCode::Conflict,
                        "refusing to remove staging path with unexpected type or owner",
                    )
                    .with_detail("ownership_status", "ambiguous"));
                }
                remove_readonly_tree(&staging_dir).map_err(|e| {
                    runtime_err(format!("failed to remove environment staging storage: {e}"))
                })
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(runtime_err(format!(
                "failed to inspect environment staging directory: {e}"
            ))),
        }
    }

    fn remove_environment_storage(&self, ownership: &StorageOwnership) -> Result<(), ApiError> {
        match self.inspect_environment_storage(ownership)? {
            StorageInspection::VerifiedOwned => {}
            StorageInspection::Absent => return Ok(()),
            StorageInspection::StagingOnly => {
                return self.cleanup_staging_storage(&ownership.env_id);
            }
            StorageInspection::Ambiguous { reason } => {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    format!(
                        "refusing to delete environment storage with ambiguous ownership: {reason}"
                    ),
                )
                .with_detail("ownership_status", "ambiguous")
                .with_detail(
                    "recovery",
                    "verify environment storage ownership manually before retrying deletion",
                ));
            }
        }
        let env_dir = self.env_dir_path(&ownership.env_id);
        if let Err(e) = shutdown_quotafs_for_env(&self.config.podman_bin, &env_dir) {
            return Err(runtime_err(format!(
                "refusing to remove storage while quota mount cleanup failed: {e}"
            )));
        }
        let removed = self
            .state
            .lock()
            .expect("podman state lock")
            .active_containers
            .remove(&ownership.env_id);
        if let Some(mut active) = removed {
            if let Some(mut med) = active.cache_mediator.take() {
                med.shutdown();
            }
        }
        self.state
            .lock()
            .expect("podman state lock")
            .retained_cache_reports
            .remove(&ownership.env_id);
        remove_readonly_tree(&env_dir)
            .map_err(|e| runtime_err(format!("failed to remove environment private storage: {e}")))
    }

    fn start_owned_container(
        &self,
        ownership: &RunOwnership,
        resources: &ResourceProfile,
    ) -> Result<String, StartContainerError> {
        self.start_profiled_container(ownership, resources, None, None)
    }

    fn start_profiled_container(
        &self,
        ownership: &RunOwnership,
        resources: &ResourceProfile,
        expected_rust: Option<&RustEnvironmentConfig>,
        mut report: Option<&mut DevelopmentReport>,
    ) -> Result<String, StartContainerError> {
        let validating = Instant::now();
        let trusted = self.authorize_development(report.as_deref(), expected_rust)
            .map_err(StartContainerError::FailedCleanedUp)?;
        let requested = report.as_ref().is_some_and(|r| r.requested == DevelopmentMode::Trusted);
        if let Err(e) = self.require_capability(Capability::LifecycleV1) {
            return Err(StartContainerError::FailedCleanedUp(e));
        }
        let env_dir = match self.verify_env_dir_for_run(ownership) {
            Ok(d) => d,
            Err(e) => return Err(StartContainerError::FailedCleanedUp(e)),
        };
        let fault = self.state.lock().expect("podman state lock").start_fault;
        let split = match WritableBudgetSplit::from_total_mib(resources.writable_disk_mib) {
            Ok(s) => s,
            Err(e) => return Err(StartContainerError::FailedCleanedUp(e)),
        };

        let backing_dir = env_dir.join("backing");
        let mnt_dir = env_dir.join("mnt");
        let pid_file = env_dir.join(QUOTAFS_META_FILE);

        // Read optional private profile marker (outside `backing/`, unreadable by container).
        let profile_marker_path = env_dir.join(PROFILE_MARKER_FILE);
        let mut cache_mediator: Option<RustCacheMediator> = None;
        let mut active_cache_leases: Vec<CacheLeaseGuard> = Vec::new();
        let (target_image_id, rust_mounts, overlay_spec_path) = match fs::symlink_metadata(&profile_marker_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return Err(StartContainerError::FailedCleanedUp(
                        ApiError::new(
                            ErrorCode::Conflict,
                            "environment profile marker is invalid",
                        )
                        .with_detail("ownership_status", "ambiguous"),
                    ));
                }
                let bytes = match read_file_nofollow(&profile_marker_path) {
                    Ok(b) => b,
                    Err(e) => {
                        return Err(StartContainerError::FailedCleanedUp(runtime_err(format!(
                            "failed to read environment profile marker: {e}"
                        ))));
                    }
                };
                let marker: EnvProfileMarker = match serde_json::from_slice(&bytes) {
                    Ok(m) => m,
                    Err(e) => {
                        return Err(StartContainerError::FailedCleanedUp(ApiError::new(
                            ErrorCode::Conflict,
                            format!("environment profile marker is malformed: {e}"),
                        )));
                    }
                };
                if (requested || expected_rust.is_some()) && (marker.profile != EnvironmentProfile::RustShell
                    || marker.rust.as_ref() != expected_rust)
                {
                    return Err(StartContainerError::FailedCleanedUp(ApiError::new(
                        ErrorCode::Conflict, "environment profile changed since creation",
                    )));
                }
                if marker.profile == EnvironmentProfile::RustShell {
                    let rust_profile = match self.preflight.rust_profile.as_ref() {
                        Some(rp) => rp,
                        None => {
                            return Err(StartContainerError::FailedCleanedUp(
                                ApiError::unsupported_capability(
                                    Capability::RustOfflineDepsV1,
                                    "offline Rust profile is not configured on this runtime",
                                ),
                            ));
                        }
                    };
                    let rust_cfg = match marker.rust.as_ref() {
                        Some(c) => c,
                        None => {
                            return Err(StartContainerError::FailedCleanedUp(ApiError::new(
                                ErrorCode::Conflict,
                                "Rust environment profile marker is missing rust config",
                            )));
                        }
                    };
                    rust_cfg.validate().map_err(|e| StartContainerError::FailedCleanedUp(e.into()))?;
                    if !rust_cfg.backend.is_cargo() && rust_cfg.warm_seed.is_some() && !trusted {
                        return Err(StartContainerError::FailedCleanedUp(ApiError::new(
                            ErrorCode::Conflict, "Forge seeds require an approved trusted development project",
                        )));
                    }
                    let unchanged = trusted && self.take_receipt(ownership, &bytes);
                    let saved = marker.rust_status.as_ref();
                    if saved.and_then(|s| s.warm_seed.as_ref()).and_then(|s| s.cow_mechanism)
                        != marker.warm_seed_storage.as_ref().map(|ws| ws.mechanism)
                    {
                        return Err(StartContainerError::FailedCleanedUp(ApiError::new(
                            ErrorCode::Conflict, "warm target storage changed since creation",
                        )));
                    }
                    let (build_rustflags, build_env, overlay_spec_opt, lock_bytes_res) =
                        if let Some(ref ws) = marker.warm_seed_storage {
                            let (seed_dir, seed_manifest) =
                                match crate::rust_warm_seed::check_seed(
                                    &self.config.state_dir, &ws.seed_id, unchanged,
                                ) {
                                    Ok(v) => v,
                                    Err(e) => return Err(StartContainerError::FailedCleanedUp(e)),
                                };
                            if let Err(e) = rust_profile
                                .policy
                                .authorize(&rust_cfg.project_id, &rust_cfg.trust_boundary)
                            {
                                return Err(StartContainerError::FailedCleanedUp(e));
                            }
                            if seed_manifest.forge.is_some()
                                || seed_manifest.forge_target.is_none() != rust_cfg.backend.is_cargo()
                                || seed_manifest.forge_target.as_deref().is_some_and(|pins| {
                                    Some(pins) != saved.and_then(|s| s.backend.as_deref())
                                })
                            {
                                return Err(StartContainerError::FailedCleanedUp(
                                    ApiError::new(ErrorCode::Conflict, "warm seed backend changed since creation")
                                        .with_detail("reason", "seed_backend_mismatch"),
                                ));
                            }
                            if seed_manifest.project_id != rust_cfg.project_id
                                || seed_manifest.trust_boundary != rust_cfg.trust_boundary
                            {
                                return Err(StartContainerError::FailedCleanedUp(
                                    ApiError::new(
                                        ErrorCode::Conflict,
                                        "warm seed is not authorized for this project or trust boundary",
                                    )
                                    .with_detail("reason", "project_or_trust_boundary_denied"),
                                ));
                            }
                            if seed_manifest.image_digest != rust_profile.image.digest()
                                || rust_profile.toolchain.to_record(Some(&seed_manifest.toolchain.target)).as_ref().ok() != Some(&seed_manifest.toolchain)
                                || Some(&seed_manifest.dep_bundle_id) != rust_cfg.dep_bundle_id.as_ref()
                                || ws.tree_sha256.as_ref().is_some_and(|digest| *digest != seed_manifest.tree_sha256)
                                || seed_manifest.build_settings != ws.build_settings
                                || rust_cfg.warm_seed.as_ref().map(|s| &s.seed_id) != Some(&ws.seed_id)
                            {
                                return Err(StartContainerError::FailedCleanedUp(ApiError::new(
                                    ErrorCode::Conflict, "warm seed inputs changed since creation",
                                )));
                            }
                            let (spec_path, lock_res) = if ws.mechanism == CowMechanism::KernelOverlay {
                                let spec_name = ws
                                    .overlay_spec_file
                                    .as_deref()
                                    .unwrap_or("overlay-mounts.json");
                                let sp = env_dir.join(spec_name);
                                let lr = read_overlay_file(
                                    &env_dir.join("ovl/upper/project"),
                                    &seed_dir.join("payload/project"),
                                    "Cargo.lock",
                                );
                                (Some(sp), lr)
                            } else {
                                (None, read_file_nofollow(&backing_dir.join("project").join("Cargo.lock")))
                            };
                            (
                                ws.build_settings.rustflags.clone(),
                                crate::rust_warm_seed::build_env(&ws.build_settings),
                                spec_path,
                                lock_res,
                            )
                        } else {
                            // A cold fallback changes storage, not compiler flags or incremental mode.
                            // Do not import a rejected seed's build environment.
                            let settings = rust_cfg.warm_seed.as_ref().and_then(|ws| ws.build_settings.as_ref());
                            let mut env = BTreeMap::new();
                            if let Some(enabled) = settings.and_then(|s| s.incremental) {
                                env.insert("CARGO_INCREMENTAL".into(), u8::from(enabled).to_string());
                            }
                            (
                                settings.and_then(|s| s.rustflags.clone()),
                                env,
                                None,
                                read_file_nofollow(&backing_dir.join("project").join("Cargo.lock")),
                            )
                        };
                    let lock_bytes = match lock_bytes_res {
                        Ok(b) => b,
                        Err(_) => {
                            return Err(StartContainerError::FailedCleanedUp(
                                ApiError::new(
                                    ErrorCode::InvalidRequest,
                                    "environment is missing Cargo.lock; offline Rust builds require a locked dependency graph",
                                )
                                .with_detail("reason", "missing_offline_rust_inputs")
                                .with_detail("network_mode", "offline"),
                            ));
                        }
                    };
                    let lock_str = match std::str::from_utf8(&lock_bytes) {
                        Ok(s) => s,
                        Err(_) => {
                            return Err(StartContainerError::FailedCleanedUp(ApiError::new(
                                ErrorCode::InvalidRequest,
                                "Cargo.lock is not valid UTF-8",
                            )));
                        }
                    };
                    let verified = match crate::rust_deps::check_rust_dep_bundle(
                        &self.config.state_dir,
                        &rust_profile.policy,
                        rust_profile.image.digest(),
                        &rust_profile.toolchain,
                        rust_cfg,
                        lock_str,
                        unchanged,
                    ) {
                        Ok(v) => v,
                        Err(e) => return Err(StartContainerError::FailedCleanedUp(e)),
                    };
                    match rust_profile.cache_manager.acquire_lease(
                        RustCacheStoreKind::Dependencies,
                        verified.manifest.bundle_id.as_str(),
                        LeaseHolderKind::RunningEnvironment,
                        ownership.env_id.as_str(),
                    ) {
                        Ok(lease) => active_cache_leases.push(lease),
                        Err(e) => return Err(StartContainerError::FailedCleanedUp(e)),
                    }
                    if let Some(ref ws) = marker.warm_seed_storage {
                        match rust_profile.cache_manager.acquire_lease(
                            RustCacheStoreKind::WarmSeeds,
                            ws.seed_id.as_str(),
                            LeaseHolderKind::RunningEnvironment,
                            ownership.env_id.as_str(),
                        ) {
                            Ok(lease) => active_cache_leases.push(lease),
                            Err(e) => return Err(StartContainerError::FailedCleanedUp(e)),
                        }
                    }
                    let tc = rust_profile.toolchain.to_record(Some(&verified.manifest.toolchain.target))
                        .map_err(StartContainerError::FailedCleanedUp)?;
                    let backend = saved.and_then(|s| s.backend.as_deref());
                    let forge_dir = if unchanged && !rust_cfg.backend.is_cargo()
                        && backend == Some(&crate::rust_forge::pinned_report())
                    {
                        Some(self.config.state_dir.join("rust-forge"))
                    } else {
                        crate::rust_forge::resume(&self.config.state_dir, rust_cfg.backend, &tc, backend)
                            .map_err(StartContainerError::FailedCleanedUp)?
                    };
                    let cache_sock_dir = if rust_cfg.compiler_cache.is_enabled() {
                        let backend = match rust_profile.cache_backend.as_ref() {
                            Some(b) if rust_profile.compiler_cache_enabled => b.clone(),
                            _ => {
                                return Err(StartContainerError::FailedCleanedUp(
                                    ApiError::unsupported_capability(
                                        Capability::RustCompilerCacheV1,
                                        "opt-in mediated Rust compiler cache is disabled on this runtime",
                                    ),
                                ));
                            }
                        };
                        let sock_dir = env_dir.join(CACHE_MEDIATOR_DIR);
                        if let Err(e) = ensure_private_dir(&sock_dir) {
                            return Err(StartContainerError::FailedCleanedUp(e));
                        }
                        let scope = CacheNamespaceScope::new(
                            rust_cfg.trust_boundary.clone(),
                            rust_cfg.project_id.clone(),
                            rust_profile.image.digest(),
                            verified.manifest.toolchain.toolchain.clone(),
                        );
                        match RustCacheMediator::start(
                            backend,
                            scope,
                            MediatorRole::Consumer,
                            &sock_dir,
                        ) {
                            Ok(med) => {
                                cache_mediator = Some(med);
                                Some(sock_dir)
                            }
                            Err(e) => return Err(StartContainerError::FailedCleanedUp(e)),
                        }
                    } else {
                        None
                    };
                    (
                        rust_profile.resolved_image_id.as_str(),
                        Some(RustContainerMounts {
                            readonly_deps_dir: verified.readonly_dir,
                            dot_cargo_dir: verified.dot_cargo_dir,
                            toolchain: verified.manifest.toolchain.toolchain,
                            compiler_cache_sock_dir: cache_sock_dir,
                            forge_dir,
                            build_rustflags,
                            build_env,
                        }),
                        overlay_spec_opt,
                    )
                } else {
                    (self.preflight.resolved_image_id.as_str(), None, None)
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if expected_rust.is_some() {
                    return Err(StartContainerError::FailedCleanedUp(ApiError::new(
                        ErrorCode::Conflict, "Rust environment profile marker is missing",
                    )));
                }
                (self.preflight.resolved_image_id.as_str(), None, None)
            }
            Err(e) => {
                return Err(StartContainerError::FailedCleanedUp(runtime_err(format!(
                    "failed to inspect environment profile marker: {e}"
                ))));
            }
        };

        if let Some(r) = report.as_deref_mut() {
            r.timings.start_validation_us = Some(validating.elapsed().as_micros() as u64);
        }
        let mounting = Instant::now();
        if let Err(e) = spawn_quotafs_persistent(
            &self.config.podman_bin,
            &self.preflight.quotafs_bin,
            &backing_dir,
            &mnt_dir,
            &pid_file,
            split.persistent_bytes(),
            overlay_spec_path.as_deref(),
        ) {
            return Err(self.rollback_failed_start(ownership, &env_dir, e));
        }

        if let Some(r) = report.as_deref_mut() {
            r.timings.quota_mount_us = Some(mounting.elapsed().as_micros() as u64);
        }
        if fault == Some(StartFaultStage::AfterQuotaMount) {
            return Err(self.rollback_failed_start(
                ownership,
                &env_dir,
                runtime_err("injected partial start failure after quota mount"),
            ));
        }

        let mut create_args = build_podman_create_args_with_rust(
            ownership,
            resources,
            split,
            &mnt_dir,
            target_image_id,
            rust_mounts.as_ref(),
        );
        if requested {
            // A VOLUME in the image must not create unbudgeted writable storage.
            create_args.insert(1, "--image-volume=ignore".to_string());
        }
        let create_out = match Command::new(&self.config.podman_bin)
            .args(&create_args)
            .stdin(Stdio::null())
            .output()
        {
            Ok(o) => o,
            Err(e) => {
                return Err(self.rollback_failed_start(
                    ownership,
                    &env_dir,
                    runtime_err(format!("failed to invoke Podman create: {e}")),
                ));
            }
        };
        if !create_out.status.success() {
            return Err(self.rollback_failed_start(
                ownership,
                &env_dir,
                runtime_err(format!(
                    "container creation failed: {}",
                    String::from_utf8_lossy(&create_out.stderr).trim()
                )),
            ));
        }

        let created_id = String::from_utf8_lossy(&create_out.stdout)
            .trim()
            .to_string();
        let mut owned_with_id = ownership.clone();
        if !created_id.is_empty() {
            owned_with_id.container_id = Some(created_id.clone());
        }

        if fault == Some(StartFaultStage::AfterContainerCreate) {
            return Err(self.rollback_failed_start(
                &owned_with_id,
                &env_dir,
                runtime_err("injected partial start failure after container create"),
            ));
        }

        let target = owned_with_id
            .container_id
            .as_deref()
            .unwrap_or(owned_with_id.container_name.as_str());
        let start_out = run_command(&self.config.podman_bin, &["start", target]);
        let start_ok = start_out.as_ref().is_ok_and(|o| o.status.success());
        if !start_ok {
            let msg = match start_out {
                Ok(o) => String::from_utf8_lossy(&o.stderr).trim().to_string(),
                Err(e) => e.message,
            };
            return Err(self.rollback_failed_start(
                &owned_with_id,
                &env_dir,
                runtime_err(format!("container start failed: {msg}")),
            ));
        }

        let mut inspections = 1;
        let (observed, details) = match self.inspect_with_details(
            target,
            owned_with_id.container_id.as_deref(),
            Some(owned_with_id.container_name.as_str()),
        ) {
            Ok((Some(obs), details)) => (obs, details),
            Ok((None, _)) => {
                return Err(self.rollback_failed_start(
                    &owned_with_id,
                    &env_dir,
                    runtime_err("container disappeared immediately after start"),
                ));
            }
            Err(e) => {
                return Err(StartContainerError::Uncertain {
                    reason: "could not verify container state after start".to_string(),
                    error: e,
                });
            }
        };

        if !owned_with_id.matches(&observed) || observed.state != ContainerRunState::Running {
            return Err(self.rollback_failed_start(
                &owned_with_id,
                &env_dir,
                runtime_err("container exited immediately or failed ownership check after start"),
            ));
        }

        // Only reuse the exact inspect response whose run labels we just verified. A ps
        // fallback has no namespace details and must still perform a fresh inspection.
        let netns = match details.filter(|_| trusted) {
            Some(bytes) => Self::netns_from_inspection(&bytes),
            None => {
                inspections += 1;
                self.resolve_container_netns_target(&observed.container_id)
            }
        };
        let netns_target = netns.map_err(|e| self.rollback_failed_start(&owned_with_id, &env_dir, e))?;
        if let Some(r) = report {
            r.timings.container_inspections = inspections;
            match enforcement::measure(&netns_target, &env_dir, resources, split) {
                Ok(limits) => r.enforcement = Some(limits),
                Err(e) if requested => return Err(self.rollback_failed_start(&owned_with_id, &env_dir, e)),
                Err(_) => r.enforcement = None,
            }
        }

        {
            let mut state = self.state.lock().expect("podman state lock");
            state.retained_cache_reports.remove(&ownership.env_id);
            state.active_containers.insert(
                ownership.env_id.clone(),
                ActiveContainer {
                    container_id: observed.container_id.clone(),
                    _container_name: observed.container_name,
                    generation: ownership.generation,
                    netns_target,
                    cache_mediator,
                    _cache_leases: active_cache_leases,
                },
            );
        }
        Ok(observed.container_id)
    }

    fn adopt_running_container(&self, ownership: &RunOwnership) -> Result<(), ApiError> {
        self.adopt_profiled_container(ownership, None)
    }

    fn adopt_profiled_container(
        &self,
        ownership: &RunOwnership,
        profile: Option<(&ResourceProfile, &mut DevelopmentReport)>,
    ) -> Result<(), ApiError> {
        let target = ownership
            .container_id
            .as_deref()
            .unwrap_or(ownership.container_name.as_str());
        let observed = self
            .inspect_container_exact(
                target,
                ownership.container_id.as_deref(),
                Some(ownership.container_name.as_str()),
            )?
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    "running container could not be found during adoption",
                )
            })?;
        if !ownership.matches(&observed) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "refusing to adopt container with mismatched ownership labels",
            )
            .with_detail("ownership_status", "ambiguous"));
        }
        if observed.state != ContainerRunState::Running {
            return Err(ApiError::new(
                ErrorCode::InvalidStateTransition,
                "container is not running and cannot be adopted",
            ));
        }
        let netns_target = self.resolve_container_netns_target(&observed.container_id)?;
        if let Some((resources, report)) = profile {
            let split = WritableBudgetSplit::from_total_mib(resources.writable_disk_mib)?;
            let env_dir = self.env_dir_path(&ownership.env_id);
            let measured = enforcement::measure(&netns_target, &env_dir, resources, split);
            report.enforcement = if report.requested == DevelopmentMode::Trusted {
                Some(measured.map_err(|e| e.with_detail("reason", "enforcement_unverified"))?)
            } else {
                measured.ok()
            };
        }
        let cache_mediator = self.maybe_start_consumer_mediator_for_adoption(&ownership.env_id)?;
        let adopted_leases = self.acquire_running_cache_leases_for_adoption(&ownership.env_id);
        self.state.lock().expect("podman state lock").active_containers.insert(
            ownership.env_id.clone(),
            ActiveContainer {
                container_id: observed.container_id,
                _container_name: observed.container_name,
                generation: ownership.generation,
                netns_target,
                cache_mediator,
                _cache_leases: adopted_leases,
            },
        );
        Ok(())
    }

    fn stop_and_verify_owned_container(&self, ownership: &RunOwnership) -> Result<(), ApiError> {
        let target = ownership
            .container_id
            .as_deref()
            .unwrap_or(ownership.container_name.as_str());
        let observed = self
            .inspect_container_exact(
                target,
                ownership.container_id.as_deref(),
                Some(ownership.container_name.as_str()),
            )?
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    "owned container was not found when attempting stop",
                )
            })?;
        if !ownership.matches(&observed) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "refusing to stop container with mismatched ownership labels",
            )
            .with_detail("ownership_status", "ambiguous")
            .with_detail(
                "recovery",
                "inspect and resolve the conflicting container manually without removing unrelated workloads",
            ));
        }

        if observed.state == ContainerRunState::Running {
            let _ = run_command(
                &self.config.podman_bin,
                &["stop", "-t", "3", &observed.container_id],
            );
            let after_stop = self
                .inspect_container_exact(
                    &observed.container_id,
                    Some(&observed.container_id),
                    Some(observed.container_name.as_str()),
                )?
                .ok_or_else(|| {
                    runtime_err("container disappeared before exit could be verified")
                })?;
            if after_stop.state == ContainerRunState::Running {
                let _ = run_command(&self.config.podman_bin, &["kill", &observed.container_id]);
                let after_kill = self
                    .inspect_container_exact(
                        &observed.container_id,
                        Some(&observed.container_id),
                        Some(observed.container_name.as_str()),
                    )?
                    .ok_or_else(|| {
                        runtime_err("container disappeared before kill exit could be verified")
                    })?;
                if after_kill.state == ContainerRunState::Running {
                    return Err(runtime_err(
                        "container remained running after stop and kill attempts",
                    ));
                }
            }
        }

        let _ = run_command(
            &self.config.podman_bin,
            &["rm", "--ignore", &observed.container_id],
        );
        if self
            .inspect_container_exact(
                &observed.container_id,
                Some(&observed.container_id),
                Some(observed.container_name.as_str()),
            )?
            .is_some()
        {
            return Err(runtime_err(
                "container remained present after removal; cannot confirm cleanup",
            ));
        }

        let env_dir = self.env_dir_path(&ownership.env_id);
        shutdown_quotafs_for_env(&self.config.podman_bin, &env_dir)
            .map_err(|e| runtime_err(format!("quota mount cleanup failed after stop: {e}")))?;
        let removed = self
            .state
            .lock()
            .expect("podman state lock")
            .active_containers
            .remove(&ownership.env_id);
        if let Some(mut active) = removed {
            if let Some(mut med) = active.cache_mediator.take() {
                let final_report = med.report();
                med.shutdown();
                self.state
                    .lock()
                    .expect("podman state lock")
                    .retained_cache_reports
                    .insert(ownership.env_id.clone(), final_report);
            }
        }
        Ok(())
    }

    fn cleanup_exited_owned_container(&self, ownership: &RunOwnership) -> Result<(), ApiError> {
        let target = ownership
            .container_id
            .as_deref()
            .unwrap_or(ownership.container_name.as_str());
        let Some(observed) = self.inspect_container_exact(
            target,
            ownership.container_id.as_deref(),
            Some(ownership.container_name.as_str()),
        )?
        else {
            return self.cleanup_environment_mount(&ownership.env_id);
        };
        if !ownership.matches(&observed) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "refusing to clean up container with mismatched ownership labels",
            )
            .with_detail("ownership_status", "ambiguous"));
        }
        if observed.state == ContainerRunState::Running {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "refusing to remove running container via exited-container cleanup",
            ));
        }
        let _ = run_command(
            &self.config.podman_bin,
            &["rm", "--ignore", &observed.container_id],
        );
        if self
            .inspect_container_exact(
                &observed.container_id,
                Some(&observed.container_id),
                Some(observed.container_name.as_str()),
            )?
            .is_some()
        {
            return Err(runtime_err("exited container remained present after removal"));
        }
        self.cleanup_environment_mount(&ownership.env_id)?;
        let removed = self
            .state
            .lock()
            .expect("podman state lock")
            .active_containers
            .remove(&ownership.env_id);
        if let Some(mut active) = removed {
            if let Some(mut med) = active.cache_mediator.take() {
                let final_report = med.report();
                med.shutdown();
                self.state
                    .lock()
                    .expect("podman state lock")
                    .retained_cache_reports
                    .insert(ownership.env_id.clone(), final_report);
            }
        }
        Ok(())
    }

    fn cleanup_environment_mount(&self, env_id: &EnvironmentId) -> Result<(), ApiError> {
        let env_dir = self.env_dir_path(env_id);
        if fs::symlink_metadata(&env_dir).is_ok() {
            shutdown_quotafs_for_env(&self.config.podman_bin, &env_dir)
                .map_err(|e| runtime_err(format!("quota mount cleanup failed: {e}")))?;
        }
        Ok(())
    }

    fn observe_containers(&self) -> Result<Vec<ObservedContainer>, ApiError> {
        let out = run_command(
            &self.config.podman_bin,
            &["ps", "-a", "--no-trunc", "--format", "json"],
        )?;
        if !out.status.success() {
            return Err(runtime_err(format!(
                "failed to list Podman containers: {}",
                String::from_utf8_lossy(&out.stderr).trim()
            )));
        }
        parse_podman_ps_json(&out.stdout)
    }

    fn create_environment(&self, req: RuntimeCreateEnv) -> Result<EnvironmentDetail, ApiError> {
        let seq = {
            let mut state = self.state.lock().expect("podman state lock");
            if state.standalone_envs.len() as u32 >= self.config.limits.max_environments {
                return Err(ApiError::new(
                    ErrorCode::ResourceLimitExceeded,
                    format!(
                        "maximum environment limit ({}) reached",
                        self.config.limits.max_environments
                    ),
                ));
            }
            state.next_seq += 1;
            state.next_seq
        };
        let env_id = derive_opaque_env_id(seq);
        let storage_ownership = StorageOwnership {
            instance_id: self.standalone_instance_id.clone(),
            env_id: env_id.clone(),
            storage_token: StorageToken::generate(),
            owner_uid: current_euid(),
        };
        let provisioned = self.provision_environment_storage(&storage_ownership, &req)?;
        let record = StandaloneEnvRecord {
            env_id: env_id.clone(),
            name: req.name,
            profile: req.profile,
            snapshot_id: provisioned.snapshot.snapshot_id,
            snapshot_digest: provisioned.snapshot.digest,
            state: EnvironmentState::Stopped,
            run_generation: RunGeneration::NEVER_STARTED,
            resources: req.resources,
            declared_services: req.declared_services,
            rust_status: provisioned.rust_status,
            storage_ownership,
            active_run: None,
        };
        let detail = record.to_detail();
        self.state
            .lock()
            .expect("podman state lock")
            .standalone_envs
            .insert(env_id, record);
        Ok(detail)
    }

    fn list_environments(&self) -> Result<Vec<EnvironmentSummary>, ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        let state = self.state.lock().expect("podman state lock");
        Ok(state
            .standalone_envs
            .values()
            .map(StandaloneEnvRecord::to_summary)
            .collect())
    }

    fn inspect_environment(&self, env_id: &EnvironmentId) -> Result<EnvironmentDetail, ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        let state = self.state.lock().expect("podman state lock");
        state
            .standalone_envs
            .get(env_id)
            .map(StandaloneEnvRecord::to_detail)
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    format!("environment '{env_id}' was not found"),
                )
            })
    }

    fn start_environment(&self, env_id: &EnvironmentId) -> Result<EnvironmentDetail, ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        let (ownership, resources) = {
            let mut state = self.state.lock().expect("podman state lock");
            let rec = state.standalone_envs.get_mut(env_id).ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    format!("environment '{env_id}' was not found"),
                )
            })?;
            match rec.state {
                EnvironmentState::Stopped => {
                    let next_gen = rec.run_generation.next()?;
                    rec.state = EnvironmentState::Starting;
                    let own = RunOwnership::new(
                        self.standalone_instance_id.clone(),
                        env_id.clone(),
                        next_gen,
                        current_euid(),
                    );
                    (own, rec.resources.clone())
                }
                EnvironmentState::Running => {
                    return Err(ApiError::new(
                        ErrorCode::InvalidStateTransition,
                        format!(
                            "environment '{env_id}' is already running at generation {}",
                            rec.run_generation
                        ),
                    ));
                }
                _ => {
                    return Err(ApiError::new(
                        ErrorCode::InvalidStateTransition,
                        format!(
                            "environment '{env_id}' cannot be started from {:?}",
                            rec.state
                        ),
                    ));
                }
            }
        };

        let res = self.start_owned_container(&ownership, &resources);
        let mut state = self.state.lock().expect("podman state lock");
        let rec = state
            .standalone_envs
            .get_mut(env_id)
            .expect("environment exists during start");
        match res {
            Ok(cid) => {
                let mut finalized = ownership;
                finalized.container_id = Some(cid);
                rec.run_generation = finalized.generation;
                rec.state = EnvironmentState::Running;
                rec.active_run = Some(finalized);
                Ok(rec.to_detail())
            }
            Err(StartContainerError::FailedCleanedUp(e)) => {
                rec.state = EnvironmentState::Stopped;
                rec.active_run = None;
                Err(e)
            }
            Err(StartContainerError::Uncertain { reason, error }) => {
                rec.state = EnvironmentState::Uncertain { reason };
                Err(error)
            }
        }
    }

    fn stop_environment(
        &self,
        env_id: &EnvironmentId,
        expected_generation: Option<RunGeneration>,
    ) -> Result<EnvironmentDetail, ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        let active_run = {
            let mut state = self.state.lock().expect("podman state lock");
            let rec = state.standalone_envs.get_mut(env_id).ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    format!("environment '{env_id}' was not found"),
                )
            })?;
            if let Some(expected) = expected_generation {
                if expected != rec.run_generation {
                    return Err(ApiError::new(
                        ErrorCode::StaleGeneration,
                        format!(
                            "stale run generation for '{env_id}': expected {expected}, current {}",
                            rec.run_generation
                        ),
                    )
                    .with_detail("expected_generation", expected.to_string())
                    .with_detail("current_generation", rec.run_generation.to_string()));
                }
            }
            match rec.state {
                EnvironmentState::Running => {
                    rec.state = EnvironmentState::Stopping;
                    rec.active_run.clone()
                }
                EnvironmentState::Stopped => {
                    return Err(ApiError::new(
                        ErrorCode::InvalidStateTransition,
                        format!("environment '{env_id}' is already stopped"),
                    ));
                }
                _ => {
                    return Err(ApiError::new(
                        ErrorCode::InvalidStateTransition,
                        format!(
                            "environment '{env_id}' cannot be stopped from {:?}",
                            rec.state
                        ),
                    ));
                }
            }
        };

        let stop_res = match active_run {
            Some(ref run) => self.stop_and_verify_owned_container(run),
            None => Ok(()),
        };

        let mut state = self.state.lock().expect("podman state lock");
        let rec = state
            .standalone_envs
            .get_mut(env_id)
            .expect("environment exists during stop");
        match stop_res {
            Ok(()) => {
                rec.state = EnvironmentState::Stopped;
                rec.active_run = None;
                Ok(rec.to_detail())
            }
            Err(e) => {
                rec.state = EnvironmentState::Uncertain {
                    reason: format!("stop did not complete cleanly: {}", e.message),
                };
                Err(e)
            }
        }
    }

    fn delete_environment(
        &self,
        env_id: &EnvironmentId,
        expected_generation: Option<RunGeneration>,
    ) -> Result<(), ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        let storage_ownership = {
            let mut state = self.state.lock().expect("podman state lock");
            let rec = state.standalone_envs.get_mut(env_id).ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    format!("environment '{env_id}' was not found"),
                )
            })?;
            if let Some(expected) = expected_generation {
                if expected != rec.run_generation {
                    return Err(ApiError::new(
                        ErrorCode::StaleGeneration,
                        format!(
                            "stale run generation for '{env_id}': expected {expected}, current {}",
                            rec.run_generation
                        ),
                    )
                    .with_detail("expected_generation", expected.to_string())
                    .with_detail("current_generation", rec.run_generation.to_string()));
                }
            }
            if rec.state != EnvironmentState::Stopped {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    format!(
                        "environment '{env_id}' must be stopped before deletion (current state: {:?})",
                        rec.state
                    ),
                ));
            }
            rec.state = EnvironmentState::Deleting;
            rec.storage_ownership.clone()
        };

        let rm_res = self.remove_environment_storage(&storage_ownership);
        let mut state = self.state.lock().expect("podman state lock");
        match rm_res {
            Ok(()) => {
                state.standalone_envs.remove(env_id);
                Ok(())
            }
            Err(e) => {
                if let Some(rec) = state.standalone_envs.get_mut(env_id) {
                    rec.state = EnvironmentState::Stopped;
                }
                Err(e)
            }
        }
    }

    fn open_shell(&self, _req: RuntimeOpenShell) -> Result<RuntimeShellHandle, ApiError> {
        Err(ApiError::new(
            ErrorCode::UnsupportedCapability,
            "use RuntimeAdapter::spawn_pty via daemon ShellManager",
        ))
    }

    fn spawn_pty(&self, req: RuntimeSpawnPty) -> Result<Arc<dyn RuntimePty>, ApiError> {
        self.require_capability(Capability::ShellAttachV1)?;
        let target = req
            .ownership
            .container_id
            .as_deref()
            .unwrap_or(req.ownership.container_name.as_str());
        let observed = self
            .inspect_container_exact(
                target,
                req.ownership.container_id.as_deref(),
                Some(req.ownership.container_name.as_str()),
            )?
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::ShellUnavailable,
                    "running container was not found for shell attach",
                )
            })?;
        if !req.ownership.matches(&observed) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                "refusing to attach shell to container with mismatched ownership",
            )
            .with_detail("ownership_status", "ambiguous"));
        }
        if observed.state != ContainerRunState::Running {
            return Err(ApiError::new(
                ErrorCode::ShellUnavailable,
                "container is not running",
            ));
        }
        let pty = PodmanPty::spawn(
            &self.config.podman_bin,
            &observed.container_id,
            req.cols,
            req.rows,
        )?;
        Ok(Arc::new(pty))
    }

    fn resize_shell(
        &self,
        _env_id: &EnvironmentId,
        _expected_generation: RunGeneration,
        _shell_id: &ShellId,
        _cols: u16,
        _rows: u16,
    ) -> Result<(), ApiError> {
        self.require_capability(Capability::ShellAttachV1)?;
        unreachable!("shell_attach_v1 is unsupported in T-2743")
    }

    fn signal_shell(
        &self,
        _env_id: &EnvironmentId,
        _expected_generation: RunGeneration,
        _shell_id: &ShellId,
        _signal: ShellSignal,
    ) -> Result<(), ApiError> {
        self.require_capability(Capability::ShellAttachV1)?;
        unreachable!("shell_attach_v1 is unsupported in T-2743")
    }

    fn detach_shell(
        &self,
        _env_id: &EnvironmentId,
        _expected_generation: RunGeneration,
        _shell_id: &ShellId,
    ) -> Result<(), ApiError> {
        self.require_capability(Capability::ShellAttachV1)?;
        unreachable!("shell_attach_v1 is unsupported in T-2743")
    }

    fn close_shell(
        &self,
        _env_id: &EnvironmentId,
        _expected_generation: RunGeneration,
        _shell_id: &ShellId,
    ) -> Result<(), ApiError> {
        self.require_capability(Capability::ShellAttachV1)?;
        unreachable!("shell_attach_v1 is unsupported in T-2743")
    }

    fn list_services(
        &self,
        env_id: &EnvironmentId,
        expected_generation: RunGeneration,
    ) -> Result<Vec<ServiceInfo>, ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        let (is_running, declared) = {
            let state = self.state.lock().expect("podman state lock");
            let rec = state.standalone_envs.get(env_id).ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    format!("environment '{env_id}' was not found"),
                )
            })?;
            if expected_generation != rec.run_generation {
                return Err(ApiError::new(
                    ErrorCode::StaleGeneration,
                    format!(
                        "stale run generation for '{env_id}': expected {expected_generation}, current {}",
                        rec.run_generation
                    ),
                )
                .with_detail("expected_generation", expected_generation.to_string())
                .with_detail("current_generation", rec.run_generation.to_string()));
            }
            (
                rec.state == EnvironmentState::Running,
                rec.declared_services.clone(),
            )
        };
        if !is_running {
            return Ok(declared
                .into_iter()
                .map(|svc| ServiceInfo {
                    name: svc.name,
                    internal_port: svc.internal_port,
                    status: ServiceStatus::Unavailable,
                })
                .collect());
        }
        let ports: Vec<u16> = declared.iter().map(|s| s.internal_port).collect();
        let probed = if ports.is_empty() {
            BTreeMap::new()
        } else {
            self.probe_service_ports(env_id, expected_generation, &ports)
                .unwrap_or_default()
        };
        Ok(declared
            .into_iter()
            .map(|svc| {
                let status = probed
                    .get(&svc.internal_port)
                    .copied()
                    .unwrap_or(ServiceStatus::Unavailable);
                ServiceInfo {
                    name: svc.name,
                    internal_port: svc.internal_port,
                    status,
                }
            })
            .collect())
    }

    fn probe_service_ports(
        &self,
        env_id: &EnvironmentId,
        expected_generation: RunGeneration,
        ports: &[u16],
    ) -> Result<BTreeMap<u16, ServiceStatus>, ApiError> {
        self.require_capability(Capability::ServiceStreamV1)?;
        let netns_target = self.lookup_active_netns(env_id, expected_generation)?;
        probe_loopback_listening_ports(&netns_target, ports)
    }

    fn open_service_stream(
        &self,
        req: RuntimeOpenServiceStream,
    ) -> Result<RuntimeServiceStreamHandle, ApiError> {
        self.require_capability(Capability::ServiceStreamV1)?;
        if !req.expected_generation.is_started() {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "expected_generation must be >= 1 for a running environment",
            ));
        }
        if req.internal_port == 0 {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "internal_port must be in 1..=65535",
            ));
        }
        let netns_target = self.lookup_active_netns(&req.env_id, req.expected_generation)?;
        let tcp = dial_container_loopback(&netns_target, req.internal_port, SERVICE_DIAL_TIMEOUT)?;
        let service_stream_id =
            ServiceStreamId::parse(format!("svc_{}", generate_random_hex_16()))
                .expect("generated ServiceStreamId is valid");
        Ok(RuntimeServiceStreamHandle {
            service_stream_id,
            run_generation: req.expected_generation,
            internal_port: req.internal_port,
            transport: RuntimeServiceTransport::Tcp(tcp),
        })
    }

    fn rust_compiler_cache_report(
        &self,
        env_id: &EnvironmentId,
    ) -> Option<RustCompilerReuseReport> {
        let state = self.state.lock().expect("podman state lock");
        if let Some(active) = state.active_containers.get(env_id) {
            if let Some(ref med) = active.cache_mediator {
                return Some(med.report());
            }
        }
        state.retained_cache_reports.get(env_id).cloned()
    }

    fn rust_cache_status(
        &self,
        req: &RustCacheStatusRequest,
        env_pins: &[EnvironmentCachePin],
        reuse_overlay: Option<RustCacheReuseSummary>,
    ) -> Result<RustCacheStatusReport, ApiError> {
        let Some(ref rp) = self.preflight.rust_profile else {
            return Err(ApiError::unsupported_capability(
                Capability::RustCacheManagementV1,
                "bounded Rust cache storage management requires --rust-image <repo>@sha256:<digest>",
            ));
        };
        rp.cache_manager.status(req, env_pins, reuse_overlay)
    }

    fn rust_cache_cleanup(
        &self,
        req: &RustCacheCleanupRequest,
        env_pins: &[EnvironmentCachePin],
    ) -> Result<RustCacheCleanupResponse, ApiError> {
        let Some(ref rp) = self.preflight.rust_profile else {
            return Err(ApiError::unsupported_capability(
                Capability::RustCacheManagementV1,
                "bounded Rust cache storage management requires --rust-image <repo>@sha256:<digest>",
            ));
        };
        rp.cache_manager.cleanup(req, env_pins)
    }

    fn reconcile_rust_cache_stores(
        &self,
        env_pins: &[EnvironmentCachePin],
    ) -> Result<CacheReconciliationReport, ApiError> {
        let Some(ref rp) = self.preflight.rust_profile else {
            return Ok(CacheReconciliationReport::default());
        };
        // Persist authoritative budgets ONLY after `daemon.lock` and `<socket>.lock` are held!
        rp.cache_manager.save_budgets(&self.config.cache_budgets)?;
        rp.cache_manager.reconcile_on_startup(env_pins)
    }
}

impl PodmanRuntime {
    fn acquire_running_cache_leases_for_adoption(
        &self,
        env_id: &EnvironmentId,
    ) -> Vec<CacheLeaseGuard> {
        let mut leases = Vec::new();
        let Some(ref rp) = self.preflight.rust_profile else {
            return leases;
        };
        let marker_path = self.env_dir_path(env_id).join(PROFILE_MARKER_FILE);
        let Ok(bytes) = read_file_nofollow(&marker_path) else {
            return leases;
        };
        let Ok(marker) = serde_json::from_slice::<EnvProfileMarker>(&bytes) else {
            return leases;
        };
        if marker.profile != EnvironmentProfile::RustShell {
            return leases;
        }
        if let Some(ref rust_status) = marker.rust_status {
            if let Ok(l) = rp.cache_manager.acquire_lease(
                RustCacheStoreKind::Dependencies,
                rust_status.dependency_reuse.bundle_id.as_str(),
                LeaseHolderKind::RunningEnvironment,
                env_id.as_str(),
            ) {
                leases.push(l);
            }
        }
        if let Some(ref ws) = marker.warm_seed_storage {
            if let Ok(l) = rp.cache_manager.acquire_lease(
                RustCacheStoreKind::WarmSeeds,
                ws.seed_id.as_str(),
                LeaseHolderKind::RunningEnvironment,
                env_id.as_str(),
            ) {
                leases.push(l);
            }
        }
        leases
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_info_json() -> String {
        serde_json::json!({
            "version": { "Version": "5.7.0" },
            "host": {
                "serviceIsRemote": false,
                "cgroupVersion": "v2",
                "cgroupControllers": ["cpu", "memory", "pids"],
                "security": { "rootless": true },
                "idMappings": {
                    "uidmap": [
                        { "container_id": 0, "host_id": 1000, "size": 1 },
                        { "container_id": 1, "host_id": 100000, "size": 65536 }
                    ],
                    "gidmap": [
                        { "container_id": 0, "host_id": 1000, "size": 1 },
                        { "container_id": 1, "host_id": 100000, "size": 65536 }
                    ]
                }
            }
        })
        .to_string()
    }

    #[test]
    fn pinned_image_ref_validates_strict_sha256_digest() {
        let valid = format!("localhost/mitibox-node-shell@sha256:{}", "a".repeat(64));
        let parsed = PinnedImageRef::parse(&valid).unwrap();
        assert_eq!(parsed.repository(), "localhost/mitibox-node-shell");
        assert_eq!(parsed.digest(), format!("sha256:{}", "a".repeat(64)));

        for bad in [
            "",
            "localhost/mitibox-node-shell:v1",
            "docker.io/library/node:latest",
            "localhost/app@sha256:deadbeef",
            &format!("localhost/app@sha256:{}", "A".repeat(64)),
            &format!("@sha256:{}", "a".repeat(64)),
            &format!("localhost/app @sha256:{}", "a".repeat(64)),
        ] {
            assert!(
                PinnedImageRef::parse(bad).is_err(),
                "expected '{bad}' to be rejected"
            );
        }
    }

    #[test]
    fn podman_info_validation_rejects_unsupported_configurations() {
        assert!(validate_podman_info_json(&valid_info_json()).is_ok());

        let cases = [
            ("rootful", "\"rootless\":true", "\"rootless\":false"),
            (
                "remote",
                "\"serviceIsRemote\":false",
                "\"serviceIsRemote\":true",
            ),
            ("cgroup_v1", "\"cgroupVersion\":\"v2\"", "\"cgroupVersion\":\"v1\""),
            (
                "missing_cpu",
                "[\"cpu\",\"memory\",\"pids\"]",
                "[\"memory\",\"pids\"]",
            ),
            (
                "missing_memory",
                "[\"cpu\",\"memory\",\"pids\"]",
                "[\"cpu\",\"pids\"]",
            ),
            (
                "missing_pids",
                "[\"cpu\",\"memory\",\"pids\"]",
                "[\"cpu\",\"memory\"]",
            ),
            ("missing_subuid", "\"size\":65536", "\"size\":1"),
        ];
        for (label, from, to) in cases {
            let mutated = valid_info_json().replace(from, to);
            assert!(
                validate_podman_info_json(&mutated).is_err(),
                "case {label} should be rejected"
            );
        }
    }

    #[test]
    fn writable_budget_split_sums_exactly_to_total() {
        for total in [64, 128, 512, 2048, 65_536] {
            let s = WritableBudgetSplit::from_total_mib(total).unwrap();
            assert_eq!(s.persistent_mib + s.tmp_mib + s.run_mib + s.shm_mib, total);
            assert!(s.persistent_mib > 0);
        }
        assert!(WritableBudgetSplit::from_total_mib(32).is_err());
    }

    #[test]
    fn build_podman_create_args_enforces_hardening_and_forbids_leaks() {
        let env_id = EnvironmentId::parse("env_0123456789abcdef").unwrap();
        let inst_id = RuntimeInstanceId::generate();
        let ownership = RunOwnership::new(inst_id.clone(), env_id.clone(), RunGeneration::new(1), 1000);
        let resources = ResourceProfile {
            cpu_millicores: 250,
            memory_mib: 128,
            pids_max: 48,
            writable_disk_mib: 128,
            ..ResourceProfile::default()
        };
        let split = WritableBudgetSplit::from_total_mib(128).unwrap();
        let mnt = Path::new("/run/user/1000/mitibox/envs/env_0123456789abcdef/mnt");
        let args = build_podman_create_args(&ownership, &resources, split, mnt, "imgid123");

        for required in [
            "--pull=never",
            "--network=none",
            "--pid=private",
            "--ipc=private",
            "--uts=private",
            "--init",
            "--userns=keep-id:uid=1000,gid=1000",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--read-only",
            "--read-only-tmpfs=false",
            "--cpu-period=100000",
            "25000",
            "128m",
            "48",
            "NPM_CONFIG_OFFLINE=true",
            "HOME=/home/mitibox",
            "mitibox.managed=true",
        ] {
            assert!(
                args.iter().any(|a| a == required),
                "missing required flag/arg '{required}' in {args:?}"
            );
        }

        for expected_label in [
            format!("mitibox.instance_id={inst_id}"),
            format!("mitibox.env_id={env_id}"),
            "mitibox.generation=1".to_string(),
            format!("mitibox.ownership_token={}", ownership.ownership_token),
            "mitibox.owner_uid=1000".to_string(),
        ] {
            assert!(
                args.iter().any(|a| a == &expected_label),
                "missing ownership label '{expected_label}' in {args:?}"
            );
        }

        for forbidden in [
            "--privileged",
            "--publish",
            "-p",
            "--publish-all",
            "--env-host",
            "--network=host",
            "--pid=host",
        ] {
            assert!(
                !args
                    .iter()
                    .any(|a| a == forbidden || a.starts_with(&format!("{forbidden}="))),
                "found forbidden flag/arg '{forbidden}' in {args:?}"
            );
        }
        for forbidden_substr in ["podman.sock", "SSH_AUTH_SOCK"] {
            assert!(
                !args.iter().any(|a| a.contains(forbidden_substr)),
                "found forbidden token '{forbidden_substr}' in {args:?}"
            );
        }
    }

    #[test]
    fn build_podman_create_args_with_rust_mounts_deps_ro_and_preserves_isolation() {
        let env_id = EnvironmentId::parse("env_0123456789abcdef").unwrap();
        let inst_id = RuntimeInstanceId::generate();
        let ownership =
            RunOwnership::new(inst_id, env_id, RunGeneration::new(1), 1000);
        let resources = ResourceProfile {
            cpu_millicores: 500,
            memory_mib: 256,
            pids_max: 64,
            writable_disk_mib: 256,
            ..ResourceProfile::default()
        };
        let split = WritableBudgetSplit::from_total_mib(256).unwrap();
        let mnt = Path::new("/state/envs/env_0123456789abcdef/mnt");
        let rust_mounts = RustContainerMounts {
            readonly_deps_dir: PathBuf::from("/state/rust-deps/bundles/rdep_0123/readonly"),
            dot_cargo_dir: PathBuf::from("/state/rust-deps/bundles/rdep_0123/readonly/dot-cargo"),
            toolchain: "1.100.1-x86_64-unknown-linux-gnu".to_string(),
            compiler_cache_sock_dir: None,
            forge_dir: None,
            build_rustflags: None,
            build_env: BTreeMap::new(),
        };
        let args = build_podman_create_args_with_rust(
            &ownership,
            &resources,
            split,
            mnt,
            "rustimg123",
            Some(&rust_mounts),
        );

        for required in [
            "--pull=never",
            "--network=none",
            "--read-only",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "type=bind,src=/state/rust-deps/bundles/rdep_0123/readonly,dst=/mitibox/rust/deps,ro=true",
            "type=bind,src=/state/rust-deps/bundles/rdep_0123/readonly/dot-cargo,dst=/.cargo,ro=true",
            "RUSTUP_HOME=/usr/local/rustup",
            "RUSTUP_TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu",
            "CARGO_HOME=/home/mitibox/.cargo",
            "CARGO_TARGET_DIR=/data/cargo-target",
            "CARGO_NET_OFFLINE=true",
            "MITIBOX_PROFILE=rust_shell",
        ] {
            assert!(
                args.iter().any(|a| a == required),
                "missing '{required}' in {args:?}"
            );
        }
        for forbidden in [
            "NPM_CONFIG_OFFLINE=true",
            "NODE_ENV=development",
            "--privileged",
            "RUSTC_WRAPPER=/usr/local/bin/mitibox-rustc-wrap",
            "MITIBOX_RUST_CACHE_SOCK=/mitibox/rust/cache/cache.sock",
        ] {
            assert!(
                !args.iter().any(|a| a == forbidden),
                "unexpected '{forbidden}' in rust args {args:?}"
            );
        }

        assert!(!args.iter().any(|a| a.contains("forge") || a.contains("FORGE_")));
        let mut forge = rust_mounts.clone();
        forge.forge_dir = Some("/state/rust-forge".into());
        let args = build_podman_create_args_with_rust(
            &ownership, &resources, split, mnt, "rustimg123", Some(&forge),
        );
        for required in [
            "type=bind,src=/state/rust-forge,dst=/mitibox/rust/forge,ro=true",
            "FORGE_BACKEND=/mitibox/rust/forge/librustc_codegen_forge.so",
            "FORGE_OFFLINE=1", "FORGE_NO_LLVM_FALLBACK=1", "FORGE_HOME=/data/forge",
            "FORGE_STORE=/data/forge/store", "CARGO_TARGET_DIR=/data/cargo-target",
        ] {
            assert!(args.iter().any(|a| a == required), "missing {required}");
        }
        assert!(!args.iter().any(|a| a.contains("RUSTC_WRAPPER") || a.contains(".forge/")));

        // Opt-in compiler cache adds ONLY the read-only per-env socket mount and wrapper env.
        let mut cached_mounts = rust_mounts;
        cached_mounts.compiler_cache_sock_dir =
            Some(PathBuf::from("/state/envs/env_0123456789abcdef/cache-mediator"));
        let cached_args = build_podman_create_args_with_rust(
            &ownership,
            &resources,
            split,
            mnt,
            "rustimg123",
            Some(&cached_mounts),
        );
        for required in [
            "type=bind,src=/state/envs/env_0123456789abcdef/cache-mediator,dst=/mitibox/rust/cache,ro=true",
            "RUSTC_WRAPPER=/usr/local/bin/mitibox-rustc-wrap",
            "MITIBOX_RUST_CACHE_SOCK=/mitibox/rust/cache/cache.sock",
            "CARGO_INCREMENTAL=0",
        ] {
            assert!(
                cached_args.iter().any(|a| a == required),
                "missing '{required}' in cached args {cached_args:?}"
            );
        }
        assert!(
            !cached_args
                .iter()
                .any(|a| a.contains("rust-cache") || a.contains("rw=true,dst=/mitibox/rust/cache")),
            "host cache store must never be mounted into container: {cached_args:?}"
        );
    }

    #[test]
    fn parse_podman_ps_and_inspect_json_normalizes_names_and_labels() {
        let ps_json = serde_json::json!([
            {
                "Id": "a".repeat(64),
                "Names": ["/mitibox-env_0123456789abcdef-g2-deadbeef"],
                "State": "running",
                "Labels": {
                    "mitibox.managed": "true",
                    "mitibox.instance_id": "inst_0123456789abcdef",
                    "mitibox.env_id": "env_0123456789abcdef",
                    "mitibox.generation": "2",
                    "mitibox.ownership_token": "own_0123456789abcdef",
                    "mitibox.owner_uid": "1000"
                }
            },
            {
                "Id": "b".repeat(64),
                "Names": ["unrelated-app"],
                "State": "exited",
                "Labels": null
            }
        ]);
        let parsed = parse_podman_ps_json(&serde_json::to_vec(&ps_json).unwrap()).unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(
            parsed[0].container_name,
            "mitibox-env_0123456789abcdef-g2-deadbeef"
        );
        assert_eq!(parsed[0].state, ContainerRunState::Running);
        assert!(parsed[0].managed_label);
        assert_eq!(parsed[0].generation, Some(RunGeneration::new(2)));
        assert_eq!(parsed[0].owner_uid, Some(1000));
        assert_eq!(parsed[1].container_name, "unrelated-app");
        assert_eq!(parsed[1].state, ContainerRunState::Exited);
        assert!(!parsed[1].managed_label);

        let inspect_json = serde_json::json!([
            {
                "Id": "a".repeat(64),
                "Name": "/mitibox-env_0123456789abcdef-g2-deadbeef",
                "State": { "Running": true, "Status": "running" },
                "Config": {
                    "Labels": {
                        "mitibox.managed": "true",
                        "mitibox.instance_id": "inst_0123456789abcdef",
                        "mitibox.env_id": "env_0123456789abcdef",
                        "mitibox.generation": "2",
                        "mitibox.ownership_token": "own_0123456789abcdef",
                        "mitibox.owner_uid": "1000"
                    }
                }
            }
        ]);
        let insp = parse_podman_inspect_json(&serde_json::to_vec(&inspect_json).unwrap()).unwrap();
        assert_eq!(insp, parsed[0]);
    }

    #[test]
    fn bench_podman_env_validators_and_checked_rm_fail_closed() {
        assert_eq!(
            validate_cgroup_parent_slice("mitibox_bench_1234_abcd.slice").as_deref(),
            Some("mitibox_bench_1234_abcd.slice")
        );
        assert!(validate_cgroup_parent_slice("../bad.slice").is_none());
        assert!(validate_cgroup_parent_slice("-bad.slice").is_none());
        assert!(validate_cgroup_parent_slice("not-a-slice").is_none());
        assert_eq!(
            validate_bench_run_id("mbxbench_1234_abcdef").as_deref(),
            Some("mbxbench_1234_abcdef")
        );
        assert!(validate_bench_run_id("short").is_none());
        assert!(validate_bench_run_id("bad id with spaces").is_none());

        // Mock podman returning rc=125 on `rm -f` while `ps -a` still lists the container.
        let td = std::env::temp_dir().join(format!(
            "mitibox-checked-rm-test-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        fs::create_dir_all(&td).unwrap();
        let fake_podman = td.join("fake-podman");
        fs::write(
            &fake_podman,
            "#!/bin/sh\nif [ \"$1\" = \"rm\" ]; then echo 'rm denied' >&2; exit 125; fi\necho 'deadbeef'\nexit 0\n",
        )
        .unwrap();
        fs::set_permissions(&fake_podman, fs::Permissions::from_mode(0o755)).unwrap();

        let err = force_remove_container_checked(&fake_podman, "mitibox-seed-build-1")
            .expect_err("failed rm while container still exists must fail closed");
        assert!(err.message.contains("mitibox-seed-build-1"));
        let _ = fs::remove_dir_all(&td);
    }
}
