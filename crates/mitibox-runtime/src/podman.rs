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
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, Command, Stdio};
use std::sync::mpsc;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use mitibox_protocol::{
    ApiError, Capability, CapabilitySet, DaemonLimits, DeclaredService, EnvironmentDetail,
    EnvironmentId, EnvironmentState, EnvironmentSummary, ErrorCode, NetworkMode, ResourceProfile,
    RunGeneration, RuntimeHealth, ServiceInfo, ServiceStatus, ShellId, ShellSignal, SnapshotDigest,
    SnapshotId, SnapshotMetadata, UnsupportedCapability,
};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::adapter::{
    RuntimeAdapter, RuntimeCreateEnv, RuntimeImportSnapshot, RuntimeInfo, RuntimeOpenServiceStream,
    RuntimeOpenShell, RuntimeServiceStreamHandle, RuntimeShellHandle,
};
use crate::quotafs::ENTRY_OVERHEAD_BYTES;
use crate::snapshot::{extract_validated_ustar_snapshot, validate_ustar_snapshot};

const QUOTAFS_READY_TIMEOUT: Duration = Duration::from_secs(10);
const QUOTAFS_SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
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

/// Configuration for `PodmanRuntime`.
#[derive(Debug, Clone)]
pub struct PodmanRuntimeConfig {
    pub podman_bin: PathBuf,
    pub state_dir: PathBuf,
    pub image: PinnedImageRef,
    /// Optional explicit allowlist of approved pinned images. When non-empty, `image` must appear
    /// in this list.
    pub approved_images: Vec<PinnedImageRef>,
    /// Optional explicit path to the `mitibox-quotafs` binary.
    pub quotafs_bin: Option<PathBuf>,
    pub limits: DaemonLimits,
}

impl PodmanRuntimeConfig {
    pub fn new(state_dir: impl Into<PathBuf>, image: PinnedImageRef) -> Self {
        Self {
            podman_bin: PathBuf::from("podman"),
            state_dir: state_dir.into(),
            image,
            approved_images: Vec::new(),
            quotafs_bin: None,
            limits: DaemonLimits::default(),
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

fn locate_quotafs_bin(explicit: Option<&Path>) -> Result<PathBuf, ApiError> {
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

fn resolve_local_pinned_image(podman_bin: &Path, image: &PinnedImageRef) -> Result<String, ApiError> {
    // Attempt direct inspect by full `@sha256:` reference first.
    let out = run_command(podman_bin, &["image", "inspect", "--format", "json", image.as_str()])?;
    if out.status.success() {
        if let Some(id) = match_inspected_image_id(&out.stdout, image) {
            return Ok(id);
        }
    }

    // Fallback for locally built OCI images whose manifest digest is stored in `.Digest`
    // without a registry `RepoDigests` index entry. Never runs `podman pull`.
    let list_out = run_command(podman_bin, &["images", "--format", "json"])?;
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
        let inspect_out = run_command(podman_bin, &["image", "inspect", "--format", "json", id])?;
        if inspect_out.status.success() {
            if let Some(matched_id) = match_inspected_image_id(&inspect_out.stdout, image) {
                return Ok(matched_id);
            }
        }
    }

    Err(runtime_err(format!(
        "approved pinned image '{}' is not present in local rootless Podman storage; \
         silent image pulls are disabled",
        image.as_str()
    )))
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
/// Pure function so unit tests can verify every isolation flag and confirm no host binds,
/// port publishing, privileged flags, or inherited host environment flags are present.
pub fn build_podman_create_args(
    container_name: &str,
    env_id: &EnvironmentId,
    generation: RunGeneration,
    resources: &ResourceProfile,
    split: WritableBudgetSplit,
    mnt_dir: &Path,
    resolved_image_id: &str,
) -> Vec<String> {
    let cpu_quota = (resources.cpu_millicores as u64) * 100;
    let project_mnt = mnt_dir.join("project");
    let home_mnt = mnt_dir.join("home");
    let data_mnt = mnt_dir.join("data");

    vec![
        "create".to_string(),
        "--pull=never".to_string(),
        "--name".to_string(),
        container_name.to_string(),
        "--label".to_string(),
        "mitibox.managed=true".to_string(),
        "--label".to_string(),
        format!("mitibox.env_id={env_id}"),
        "--label".to_string(),
        format!("mitibox.generation={generation}"),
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
        "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".to_string(),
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
        format!("XDG_CACHE_HOME={CONTAINER_HOME_DIR}/.cache"),
        "-e".to_string(),
        format!("XDG_CONFIG_HOME={CONTAINER_HOME_DIR}/.config"),
        "-e".to_string(),
        format!("XDG_DATA_HOME={CONTAINER_HOME_DIR}/.local/share"),
        "-e".to_string(),
        format!("XDG_STATE_HOME={CONTAINER_HOME_DIR}/.local/state"),
        "-e".to_string(),
        "NODE_ENV=development".to_string(),
        resolved_image_id.to_string(),
        "/bin/sh".to_string(),
        "-c".to_string(),
        CONTAINER_KEEPALIVE_CMD.to_string(),
    ]
}

struct QuotaFsGuard {
    podman_bin: PathBuf,
    mountpoint: PathBuf,
    stdin: Option<ChildStdin>,
    child: Option<Child>,
}

impl QuotaFsGuard {
    fn spawn(
        podman_bin: &Path,
        quotafs_bin: &Path,
        backing_dir: &Path,
        mountpoint: &Path,
        budget_bytes: u64,
    ) -> Result<Self, ApiError> {
        let mut child = Command::new(podman_bin)
            .args([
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
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|e| runtime_err(format!("failed to start quota filesystem helper: {e}")))?;

        let stdin = child.stdin.take();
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
            Ok(Ok(line)) if line.trim() == "READY" => Ok(Self {
                podman_bin: podman_bin.to_path_buf(),
                mountpoint: mountpoint.to_path_buf(),
                stdin,
                child: Some(child),
            }),
            Ok(Ok(other)) => {
                let _ = child.kill();
                let _ = child.wait();
                let err_msg = read_stderr(stderr);
                force_unmount(podman_bin, mountpoint);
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
                Err(runtime_err(format!(
                    "timed out waiting for quota filesystem readiness: {}",
                    err_msg.trim()
                )))
            }
        }
    }

    fn shutdown(mut self) {
        self.shutdown_inner();
    }

    fn shutdown_inner(&mut self) {
        // Closing stdin signals `mitibox-quotafs` poll loop to exit cleanly and unmount.
        self.stdin.take();
        let mut exited_cleanly = false;
        if let Some(mut child) = self.child.take() {
            let deadline = Instant::now() + QUOTAFS_SHUTDOWN_TIMEOUT;
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        exited_cleanly = status.success();
                        break;
                    }
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    _ => {
                        let _ = child.kill();
                        let _ = child.wait();
                        break;
                    }
                }
            }
        }
        if !exited_cleanly {
            force_unmount(&self.podman_bin, &self.mountpoint);
        }
    }
}

impl Drop for QuotaFsGuard {
    fn drop(&mut self) {
        if self.child.is_some() || self.stdin.is_some() {
            self.shutdown_inner();
        }
    }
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

struct ActiveRun {
    container_name: String,
    quotafs: QuotaFsGuard,
}

struct PodmanEnvRecord {
    env_id: EnvironmentId,
    name: Option<String>,
    snapshot_id: SnapshotId,
    snapshot_digest: SnapshotDigest,
    state: EnvironmentState,
    run_generation: RunGeneration,
    resources: ResourceProfile,
    declared_services: Vec<DeclaredService>,
    env_dir: PathBuf,
    active: Option<ActiveRun>,
}

impl PodmanEnvRecord {
    fn to_summary(&self) -> EnvironmentSummary {
        EnvironmentSummary {
            env_id: self.env_id.clone(),
            name: self.name.clone(),
            snapshot_id: self.snapshot_id.clone(),
            state: self.state.clone(),
            run_generation: self.run_generation,
        }
    }

    fn to_detail(&self) -> EnvironmentDetail {
        EnvironmentDetail {
            env_id: self.env_id.clone(),
            name: self.name.clone(),
            snapshot_id: self.snapshot_id.clone(),
            snapshot_digest: self.snapshot_digest.clone(),
            state: self.state.clone(),
            run_generation: self.run_generation,
            resources: self.resources.clone(),
            declared_services: self.declared_services.clone(),
            active_shells: 0,
            active_service_streams: 0,
        }
    }
}

struct PodmanState {
    next_seq: u64,
    snapshots: BTreeMap<SnapshotId, SnapshotMetadata>,
    snapshots_by_digest: BTreeMap<SnapshotDigest, SnapshotId>,
    environments: BTreeMap<EnvironmentId, PodmanEnvRecord>,
    start_fault: Option<StartFaultStage>,
}

/// Production rootless Linux Podman runtime adapter.
pub struct PodmanRuntime {
    config: PodmanRuntimeConfig,
    preflight: PreflightReport,
    state: Mutex<PodmanState>,
}

impl PodmanRuntime {
    /// Run strict host preflight checks and initialize a rootless Podman runtime.
    ///
    /// Fails with `ErrorCode::RuntimeUnavailable` if any requirement is missing; never falls back
    /// to running workloads on the host and never pulls images silently.
    pub fn new(config: PodmanRuntimeConfig) -> Result<Self, ApiError> {
        let preflight = Self::preflight(&config)?;
        Ok(Self {
            config,
            preflight,
            state: Mutex::new(PodmanState {
                next_seq: 0,
                snapshots: BTreeMap::new(),
                snapshots_by_digest: BTreeMap::new(),
                environments: BTreeMap::new(),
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

        Ok(PreflightReport {
            podman_version: validated_info.podman_version,
            cgroup_version: validated_info.cgroup_version,
            cgroup_controllers: validated_info.cgroup_controllers,
            resolved_image_id,
            quotafs_bin,
        })
    }

    pub fn preflight_report(&self) -> &PreflightReport {
        &self.preflight
    }

    fn supported_capabilities() -> BTreeSet<Capability> {
        let mut set = BTreeSet::new();
        set.insert(Capability::LifecycleV1);
        set.insert(Capability::SnapshotImportV1);
        set.insert(Capability::StreamCancellationV1);
        set
    }

    fn capability_set(&self) -> CapabilitySet {
        let supported = Self::supported_capabilities();
        let mut unsupported = Vec::new();
        for &cap in Capability::ALL {
            if !supported.contains(&cap) {
                let reason = match cap {
                    Capability::ShellAttachV1 => {
                        "interactive PTY attach is not enabled in this runtime build"
                    }
                    Capability::ServiceStreamV1 => {
                        "internal loopback service stream forwarding is not enabled in this runtime build"
                    }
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

    fn remove_container_ignore(&self, container_name: &str) {
        let _ = Command::new(&self.config.podman_bin)
            .args(["rm", "-f", "--ignore", container_name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    fn stop_container(&self, container_name: &str) {
        let _ = Command::new(&self.config.podman_bin)
            .args(["stop", "-t", "3", container_name])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }

    /// Execute a command inside a running environment (helper for integration verification).
    pub fn exec_in_environment(
        &self,
        env_id: &EnvironmentId,
        argv: &[&str],
    ) -> Result<ExecOutput, ApiError> {
        let container_name = {
            let state = self.state.lock().expect("podman state lock");
            let rec = state.environments.get(env_id).ok_or_else(|| {
                ApiError::new(ErrorCode::NotFound, format!("environment '{env_id}' not found"))
            })?;
            let Some(ref active) = rec.active else {
                return Err(ApiError::new(
                    ErrorCode::InvalidStateTransition,
                    format!("environment '{env_id}' is not running"),
                ));
            };
            active.container_name.clone()
        };
        let mut args = vec!["exec", container_name.as_str()];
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
        let container_name = {
            let state = self.state.lock().expect("podman state lock");
            let rec = state.environments.get(env_id).ok_or_else(|| {
                ApiError::new(ErrorCode::NotFound, format!("environment '{env_id}' not found"))
            })?;
            let Some(ref active) = rec.active else {
                return Err(ApiError::new(
                    ErrorCode::InvalidStateTransition,
                    format!("environment '{env_id}' is not running"),
                ));
            };
            active.container_name.clone()
        };
        let out = run_command(
            &self.config.podman_bin,
            &["inspect", "--format", "json", &container_name],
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

    #[doc(hidden)]
    pub fn set_start_fault_for_tests(&self, stage: Option<StartFaultStage>) {
        self.state.lock().expect("podman state lock").start_fault = stage;
    }

    #[doc(hidden)]
    pub fn private_env_dir_for_tests(&self, env_id: &EnvironmentId) -> Option<PathBuf> {
        self.state
            .lock()
            .expect("podman state lock")
            .environments
            .get(env_id)
            .map(|r| r.env_dir.clone())
    }
}

impl Drop for PodmanRuntime {
    fn drop(&mut self) {
        let active_runs: Vec<ActiveRun> = {
            let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
            state
                .environments
                .values_mut()
                .filter_map(|rec| rec.active.take())
                .collect()
        };
        for run in active_runs {
            self.stop_container(&run.container_name);
            self.remove_container_ignore(&run.container_name);
            run.quotafs.shutdown();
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

    fn import_snapshot(&self, req: RuntimeImportSnapshot) -> Result<SnapshotMetadata, ApiError> {
        self.require_capability(Capability::SnapshotImportV1)?;
        let validated = validate_ustar_snapshot(
            &req.archive_bytes,
            Some(&req.declared_digest),
            &self.config.limits.snapshot,
        )?;

        let snapshot_id = derive_opaque_snapshot_id(&validated.digest);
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

    fn create_environment(&self, req: RuntimeCreateEnv) -> Result<EnvironmentDetail, ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        req.resources.validate()?;
        if req.resources.network != NetworkMode::Offline {
            return Err(ApiError::new(
                ErrorCode::InvalidRequest,
                "only offline network mode is supported",
            ));
        }

        let split = WritableBudgetSplit::from_total_mib(req.resources.writable_disk_mib)?;
        let (snapshot, seq) = {
            let mut state = self.state.lock().expect("podman state lock");
            if state.environments.len() as u32 >= self.config.limits.max_environments {
                return Err(ApiError::new(
                    ErrorCode::ResourceLimitExceeded,
                    format!(
                        "maximum environment limit ({}) reached",
                        self.config.limits.max_environments
                    ),
                ));
            }
            let snap = state.snapshots.get(&req.snapshot_id).cloned().ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    format!("snapshot '{}' was not found", req.snapshot_id),
                )
            })?;
            state.next_seq += 1;
            (snap, state.next_seq)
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

        let env_id = derive_opaque_env_id(seq);
        let envs_root = self.config.state_dir.join("envs");
        let staging_dir = envs_root.join(format!(".staging-{env_id}"));
        let final_dir = envs_root.join(env_id.as_str());

        let create_dir_mode = |p: &Path, mode: u32| -> Result<(), ApiError> {
            fs::DirBuilder::new()
                .mode(mode)
                .create(p)
                .map_err(|e| runtime_err(format!("failed to create environment storage: {e}")))?;
            fs::set_permissions(p, fs::Permissions::from_mode(mode))
                .map_err(|e| runtime_err(format!("failed to set storage permissions: {e}")))
        };

        let stage_res = (|| -> Result<(), ApiError> {
            create_dir_mode(&staging_dir, 0o700)?;
            let backing = staging_dir.join("backing");
            create_dir_mode(&backing, 0o700)?;
            create_dir_mode(&backing.join("project"), 0o755)?;
            create_dir_mode(&backing.join("home"), 0o700)?;
            create_dir_mode(&backing.join("data"), 0o700)?;
            create_dir_mode(&staging_dir.join("mnt"), 0o700)?;

            let archive_bytes = fs::read(self.snapshot_archive_path(&snapshot.snapshot_id))
                .map_err(|e| runtime_err(format!("failed to read stored snapshot archive: {e}")))?;
            extract_validated_ustar_snapshot(
                &archive_bytes,
                &snapshot.digest,
                &self.config.limits.snapshot,
                &backing.join("project"),
            )?;

            fs::rename(&staging_dir, &final_dir)
                .map_err(|e| runtime_err(format!("failed to finalize environment storage: {e}")))?;
            Ok(())
        })();

        if let Err(err) = stage_res {
            let _ = fs::remove_dir_all(&staging_dir);
            return Err(err);
        }

        let record = PodmanEnvRecord {
            env_id: env_id.clone(),
            name: req.name,
            snapshot_id: snapshot.snapshot_id,
            snapshot_digest: snapshot.digest,
            state: EnvironmentState::Stopped,
            run_generation: RunGeneration::NEVER_STARTED,
            resources: req.resources,
            declared_services: req.declared_services,
            env_dir: final_dir,
            active: None,
        };
        let detail = record.to_detail();
        self.state
            .lock()
            .expect("podman state lock")
            .environments
            .insert(env_id, record);
        Ok(detail)
    }

    fn list_environments(&self) -> Result<Vec<EnvironmentSummary>, ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        let state = self.state.lock().expect("podman state lock");
        Ok(state
            .environments
            .values()
            .map(PodmanEnvRecord::to_summary)
            .collect())
    }

    fn inspect_environment(&self, env_id: &EnvironmentId) -> Result<EnvironmentDetail, ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        let state = self.state.lock().expect("podman state lock");
        state
            .environments
            .get(env_id)
            .map(PodmanEnvRecord::to_detail)
            .ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    format!("environment '{env_id}' was not found"),
                )
            })
    }

    fn start_environment(&self, env_id: &EnvironmentId) -> Result<EnvironmentDetail, ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        let (env_dir, resources, next_gen, fault) = {
            let mut state = self.state.lock().expect("podman state lock");
            let fault = state.start_fault;
            let rec = state.environments.get_mut(env_id).ok_or_else(|| {
                ApiError::new(
                    ErrorCode::NotFound,
                    format!("environment '{env_id}' was not found"),
                )
            })?;
            match rec.state {
                EnvironmentState::Stopped => {
                    let next_gen = rec.run_generation.next()?;
                    rec.state = EnvironmentState::Starting;
                    (rec.env_dir.clone(), rec.resources.clone(), next_gen, fault)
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

        let container_name = format!(
            "mitibox-{}-{}-g{}",
            env_id.as_str(),
            std::process::id(),
            next_gen.value()
        );
        let backing_dir = env_dir.join("backing");
        let mnt_dir = env_dir.join("mnt");

        let start_result: Result<ActiveRun, ApiError> = (|| {
            let split = WritableBudgetSplit::from_total_mib(resources.writable_disk_mib)?;
            let quotafs = QuotaFsGuard::spawn(
                &self.config.podman_bin,
                &self.preflight.quotafs_bin,
                &backing_dir,
                &mnt_dir,
                split.persistent_bytes(),
            )?;

            if fault == Some(StartFaultStage::AfterQuotaMount) {
                quotafs.shutdown();
                return Err(runtime_err("injected partial start failure after quota mount"));
            }

            let create_args = build_podman_create_args(
                &container_name,
                env_id,
                next_gen,
                &resources,
                split,
                &mnt_dir,
                &self.preflight.resolved_image_id,
            );
            let create_out = match Command::new(&self.config.podman_bin)
                .args(&create_args)
                .stdin(Stdio::null())
                .output()
            {
                Ok(o) => o,
                Err(e) => {
                    quotafs.shutdown();
                    return Err(runtime_err(format!("failed to invoke Podman create: {e}")));
                }
            };
            if !create_out.status.success() {
                self.remove_container_ignore(&container_name);
                quotafs.shutdown();
                return Err(runtime_err(format!(
                    "container creation failed: {}",
                    String::from_utf8_lossy(&create_out.stderr).trim()
                )));
            }

            if fault == Some(StartFaultStage::AfterContainerCreate) {
                self.remove_container_ignore(&container_name);
                quotafs.shutdown();
                return Err(runtime_err(
                    "injected partial start failure after container create",
                ));
            }

            let start_out = run_command(&self.config.podman_bin, &["start", &container_name]);
            let start_ok = match &start_out {
                Ok(o) => o.status.success(),
                Err(_) => false,
            };
            if !start_ok {
                let msg = match start_out {
                    Ok(o) => String::from_utf8_lossy(&o.stderr).trim().to_string(),
                    Err(e) => e.message,
                };
                self.remove_container_ignore(&container_name);
                quotafs.shutdown();
                return Err(runtime_err(format!("container start failed: {msg}")));
            }

            let running_out = run_command(
                &self.config.podman_bin,
                &["inspect", "--format", "{{.State.Running}}", &container_name],
            );
            let is_running = running_out
                .ok()
                .is_some_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true");
            if !is_running {
                self.stop_container(&container_name);
                self.remove_container_ignore(&container_name);
                quotafs.shutdown();
                return Err(runtime_err(
                    "container exited immediately after start and was cleaned up",
                ));
            }

            Ok(ActiveRun {
                container_name,
                quotafs,
            })
        })();

        let mut state = self.state.lock().expect("podman state lock");
        let rec = state
            .environments
            .get_mut(env_id)
            .expect("environment exists during start");
        match start_result {
            Ok(active) => {
                rec.run_generation = next_gen;
                rec.state = EnvironmentState::Running;
                rec.active = Some(active);
                Ok(rec.to_detail())
            }
            Err(err) => {
                rec.state = EnvironmentState::Stopped;
                rec.active = None;
                Err(err)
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
            let rec = state.environments.get_mut(env_id).ok_or_else(|| {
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
                    rec.active.take()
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

        if let Some(run) = active_run {
            self.stop_container(&run.container_name);
            self.remove_container_ignore(&run.container_name);
            run.quotafs.shutdown();
        }

        let mut state = self.state.lock().expect("podman state lock");
        let rec = state
            .environments
            .get_mut(env_id)
            .expect("environment exists during stop");
        rec.state = EnvironmentState::Stopped;
        Ok(rec.to_detail())
    }

    fn delete_environment(
        &self,
        env_id: &EnvironmentId,
        expected_generation: Option<RunGeneration>,
    ) -> Result<(), ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        let env_dir = {
            let mut state = self.state.lock().expect("podman state lock");
            let rec = state.environments.get_mut(env_id).ok_or_else(|| {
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
            rec.env_dir.clone()
        };

        force_unmount(&self.config.podman_bin, &env_dir.join("mnt"));
        let rm_res = fs::remove_dir_all(&env_dir);
        let mut state = self.state.lock().expect("podman state lock");
        match rm_res {
            Ok(()) => {
                state.environments.remove(env_id);
                Ok(())
            }
            Err(e) => {
                if let Some(rec) = state.environments.get_mut(env_id) {
                    rec.state = EnvironmentState::Stopped;
                }
                Err(runtime_err(format!(
                    "failed to remove environment private storage: {e}"
                )))
            }
        }
    }

    fn open_shell(&self, _req: RuntimeOpenShell) -> Result<RuntimeShellHandle, ApiError> {
        self.require_capability(Capability::ShellAttachV1)?;
        unreachable!("shell_attach_v1 is unsupported in T-2742")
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
        unreachable!("shell_attach_v1 is unsupported in T-2742")
    }

    fn signal_shell(
        &self,
        _env_id: &EnvironmentId,
        _expected_generation: RunGeneration,
        _shell_id: &ShellId,
        _signal: ShellSignal,
    ) -> Result<(), ApiError> {
        self.require_capability(Capability::ShellAttachV1)?;
        unreachable!("shell_attach_v1 is unsupported in T-2742")
    }

    fn detach_shell(
        &self,
        _env_id: &EnvironmentId,
        _expected_generation: RunGeneration,
        _shell_id: &ShellId,
    ) -> Result<(), ApiError> {
        self.require_capability(Capability::ShellAttachV1)?;
        unreachable!("shell_attach_v1 is unsupported in T-2742")
    }

    fn close_shell(
        &self,
        _env_id: &EnvironmentId,
        _expected_generation: RunGeneration,
        _shell_id: &ShellId,
    ) -> Result<(), ApiError> {
        self.require_capability(Capability::ShellAttachV1)?;
        unreachable!("shell_attach_v1 is unsupported in T-2742")
    }

    fn list_services(
        &self,
        env_id: &EnvironmentId,
        expected_generation: RunGeneration,
    ) -> Result<Vec<ServiceInfo>, ApiError> {
        self.require_capability(Capability::LifecycleV1)?;
        let state = self.state.lock().expect("podman state lock");
        let rec = state.environments.get(env_id).ok_or_else(|| {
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
            ));
        }
        let status = if rec.state == EnvironmentState::Running {
            ServiceStatus::Declared
        } else {
            ServiceStatus::Unavailable
        };
        Ok(rec
            .declared_services
            .iter()
            .map(|svc| ServiceInfo {
                name: svc.name.clone(),
                internal_port: svc.internal_port,
                status,
            })
            .collect())
    }

    fn open_service_stream(
        &self,
        _req: RuntimeOpenServiceStream,
    ) -> Result<RuntimeServiceStreamHandle, ApiError> {
        self.require_capability(Capability::ServiceStreamV1)?;
        unreachable!("service_stream_v1 is unsupported in T-2742")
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
        let resources = ResourceProfile {
            cpu_millicores: 250,
            memory_mib: 128,
            pids_max: 48,
            writable_disk_mib: 128,
            ..ResourceProfile::default()
        };
        let split = WritableBudgetSplit::from_total_mib(128).unwrap();
        let mnt = Path::new("/run/user/1000/mitibox/envs/env_0123456789abcdef/mnt");
        let args = build_podman_create_args(
            "mitibox-test-g1",
            &env_id,
            RunGeneration::new(1),
            &resources,
            split,
            mnt,
            "imgid123",
        );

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
        ] {
            assert!(
                args.iter().any(|a| a == required),
                "missing required flag/arg '{required}' in {args:?}"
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
}
