//! Read-only host probes. Nothing here creates, repairs, loads or starts anything.
//!
//! Podman is only run once this user already has Podman storage, because it creates storage on
//! first use. Even then it takes its own locks and may refresh its cache in `$XDG_RUNTIME_DIR`.

use std::collections::BTreeSet;
use std::ffi::{CString, OsStr};
use std::fs::{self, File};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use mitibox_client::{ClientError, MitiBoxClient};
use mitibox_protocol::{ApiError, ErrorCode, PROTOCOL_VERSION};
use mitibox_runtime::{find_local_pinned_image, probe_filesystem_type, PinnedImageRef};
use serde_json::Value;
use sha2::{Digest, Sha256};
use tokio::net::UnixStream;

use super::facts::*;
use super::DoctorArgs;

const VERSION_TIMEOUT: Duration = Duration::from_secs(5);
/// For each of `podman info`, all image lookups together, and the mount test.
const PODMAN_TIMEOUT: Duration = Duration::from_secs(15);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

pub async fn collect(
    args: &DoctorArgs,
    socket_path: Option<PathBuf>,
    state_dir: Option<PathBuf>,
) -> Result<Facts, String> {
    let exe = std::env::current_exe()
        .and_then(fs::canonicalize)
        .map_err(|e| format!("cannot locate the running mitibox binary: {e}"))?;
    let bin_dir = exe.parent().unwrap_or(Path::new("/")).to_path_buf();
    let bundle_root = bin_dir.parent().unwrap_or(Path::new("/")).to_path_buf();

    let manifest = read_manifest(&bundle_root.join("bundle.json"));
    let binaries = probe_binaries(&bin_dir, &manifest);
    let fuse = probe_fuse();
    let podman = probe_podman(&args.podman_bin);
    let images = probe_images(args, &manifest, &bundle_root, &podman);

    // After a failed lookup, another Podman command would most likely stall or fail as well.
    let podman_ready = matches!(&podman.state, PodmanState::Answered(i) if i.rootless && !i.remote)
        && !images
            .iter()
            .any(|i| matches!(i.state, ImageState::LookupFailed(_)));
    let quota_probe = match (&podman.path, trusted_quotafs(&binaries, &manifest)) {
        (Some(podman), Some(quotafs))
            if podman_ready && matches!(fuse, FuseFacts::Accessible) =>
        {
            probe_quota_mount(podman, quotafs)
        }
        _ => QuotaProbe::NotRun,
    };
    let socket = match &socket_path {
        Some(path) => probe_socket(path).await,
        None => SocketState::Unresolved,
    };
    Ok(Facts {
        cli_version: env!("CARGO_PKG_VERSION").to_string(),
        protocol: PROTOCOL_VERSION,
        arch: std::env::consts::ARCH.to_string(),
        others_on_path: other_installations(&bin_dir),
        bin_dir,
        manifest,
        binaries,
        podman,
        cgroup: probe_cgroup(),
        fuse,
        storage: probe_storage(state_dir, quota_probe),
        images,
        socket_path,
        socket,
    })
}

pub(crate) fn euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and cannot fail.
    unsafe { libc::geteuid() }
}

fn is_executable_file(path: &Path) -> bool {
    fs::metadata(path).is_ok_and(|m| m.is_file() && m.mode() & 0o111 != 0)
}

/// Resolve a program the way `mitiboxd` will when it runs it.
pub(crate) fn find_program(name: &Path) -> Option<PathBuf> {
    if name.components().count() > 1 {
        return is_executable_file(name).then(|| name.to_path_buf());
    }
    let path = std::env::var_os("PATH").unwrap_or_default();
    std::env::split_paths(&path)
        .map(|dir| dir.join(name))
        .find(|p| is_executable_file(p))
}

/// Podman also looks for its helpers in system directories that `PATH` may leave out.
fn find_helper(name: &str) -> Option<PathBuf> {
    find_program(Path::new(name)).or_else(|| {
        ["/usr/bin", "/usr/local/bin", "/usr/sbin", "/sbin", "/bin"]
            .into_iter()
            .map(|dir| Path::new(dir).join(name))
            .find(|p| is_executable_file(p))
    })
}

fn read_manifest(path: &Path) -> ManifestFacts {
    let raw = match fs::read(path) {
        Ok(raw) => raw,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return ManifestFacts::Absent,
        Err(e) => return ManifestFacts::Invalid(e.to_string()),
    };
    let value: Value = match serde_json::from_slice(&raw) {
        Ok(value) => value,
        Err(e) => return ManifestFacts::Invalid(e.to_string()),
    };
    match value.get("schema").and_then(Value::as_str) {
        Some(BUNDLE_SCHEMA) => {}
        Some(other) => return ManifestFacts::UnsupportedSchema(other.to_string()),
        None => return ManifestFacts::Invalid("no schema field".to_string()),
    }
    match serde_json::from_value(value) {
        Ok(manifest) => ManifestFacts::Loaded(manifest),
        Err(e) => ManifestFacts::Invalid(e.to_string()),
    }
}

fn probe_binaries(bin_dir: &Path, manifest: &ManifestFacts) -> Vec<BinaryFacts> {
    BINARY_NAMES
        .into_iter()
        .map(|name| {
            // mitiboxd honours the same override.
            let path = match std::env::var_os("MITIBOX_QUOTAFS_BIN").filter(|v| !v.is_empty()) {
                Some(path) if name == "mitibox-quotafs" => PathBuf::from(path),
                _ => bin_dir.join(name),
            };
            let state = match fs::metadata(&path) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => BinaryState::Missing,
                Err(_) => BinaryState::Unreadable,
                Ok(m) if !m.is_file() || m.mode() & 0o111 == 0 => BinaryState::NotExecutable,
                Ok(_) => match sha256_file(&path) {
                    Ok(sha256) => BinaryState::Present {
                        sha256,
                        version: match manifest {
                            ManifestFacts::Absent => reported_version(&path, name),
                            _ => None,
                        },
                    },
                    Err(_) => BinaryState::Unreadable,
                },
            };
            BinaryFacts { name, path, state }
        })
        .collect()
}

fn sha256_file(path: &Path) -> io::Result<String> {
    sha256_reader(File::open(path)?)
}

pub(crate) fn sha256_reader(mut file: impl Read) -> io::Result<String> {
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            return Ok(hex::encode(hasher.finalize()));
        }
        hasher.update(&buf[..n]);
    }
}

fn reported_version(path: &Path, name: &str) -> Option<String> {
    let stdout = run(path, &["--version"], VERSION_TIMEOUT).ok()?;
    let line = String::from_utf8(stdout).ok()?;
    let (reported, version) = line.trim().split_once(' ')?;
    (reported == name).then(|| version.to_string())
}

/// The helper to execute for the mount test, if it is the one that belongs to this installation.
fn trusted_quotafs<'a>(binaries: &'a [BinaryFacts], manifest: &ManifestFacts) -> Option<&'a Path> {
    let quotafs = binaries.iter().find(|b| b.name == "mitibox-quotafs")?;
    let BinaryState::Present { sha256, version } = &quotafs.state else {
        return None;
    };
    let trusted = match manifest {
        ManifestFacts::Loaded(m) => m
            .binaries
            .iter()
            .any(|b| b.name == quotafs.name && b.sha256 == *sha256),
        ManifestFacts::Absent => version.as_deref() == Some(env!("CARGO_PKG_VERSION")),
        _ => false,
    };
    trusted.then_some(quotafs.path.as_path())
}

fn other_installations(bin_dir: &Path) -> Vec<PathBuf> {
    let path = std::env::var_os("PATH").unwrap_or_default();
    let found: BTreeSet<PathBuf> = std::env::split_paths(&path)
        .flat_map(|dir| [dir.join("mitibox"), dir.join("mitiboxd")])
        .filter(|p| is_executable_file(p))
        .filter_map(|p| fs::canonicalize(p).ok())
        .filter(|p| p.parent() != Some(bin_dir))
        .collect();
    found.into_iter().collect()
}

/// Run a program without a terminal. At the deadline, kills it and everything it started.
pub(crate) fn run_until(program: &Path, args: &[&str], deadline: Instant) -> Result<Output, String> {
    let mut command = Command::new(program);
    command.args(args).stdin(Stdio::null());
    run_command_until(command, deadline)
}

/// As `run_until`, but accepts a command with an explicitly configured stdin and environment.
pub(crate) fn run_command_until(mut command: Command, deadline: Instant) -> Result<Output, String> {
    let late = || "it did not answer in time".to_string();
    if Instant::now() >= deadline {
        return Err(late());
    }
    let mut child = command
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|e| e.to_string())?;
    let drain = |mut pipe: Box<dyn Read + Send>| {
        let (tx, rx) = mpsc::channel();
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            let _ = tx.send(buf);
        });
        rx
    };
    let stdout = drain(Box::new(child.stdout.take().expect("stdout is piped")));
    let stderr = drain(Box::new(child.stderr.take().expect("stderr is piped")));
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                // SAFETY: the unreaped child still owns its process group, so the ID is not reused.
                unsafe { libc::kill(-(child.id() as libc::pid_t), libc::SIGKILL) };
                // Even a killed process does not exit while it is stuck on a dead disk.
                std::thread::spawn(move || child.wait());
                return Err(late());
            }
            Err(e) => return Err(e.to_string()),
        }
    };
    // A leftover grandchild may keep a pipe open; do not wait for it forever.
    let collect =
        |rx: mpsc::Receiver<Vec<u8>>| rx.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    Ok(Output {
        status,
        stdout: collect(stdout),
        stderr: collect(stderr),
    })
}

/// The stdout of a successful run, or the last line of its error output.
fn run(program: &Path, args: &[&str], timeout: Duration) -> Result<Vec<u8>, String> {
    let output = run_until(program, args, Instant::now() + timeout)?;
    if output.status.success() {
        return Ok(output.stdout);
    }
    let stderr = String::from_utf8_lossy(&output.stderr);
    Err(match stderr.trim().lines().last() {
        Some(last) => last.to_string(),
        None => output.status.to_string(),
    })
}

/// Setting either of these turns on Podman's remote mode.
const REMOTE_VARIABLES: [&str; 2] = ["CONTAINER_HOST", "CONTAINER_CONNECTION"];

pub(crate) fn require_local_podman(requested: &Path) -> Result<(), String> {
    let path = find_program(requested).unwrap_or_else(|| requested.to_path_buf());
    if let Some(source) = remote_podman(&path)? {
        return Err(format!("Use local Podman. Remote mode is configured by {source}."));
    }
    Ok(())
}

/// Why Podman would use a remote service, if it is configured to. Running it could contact that
/// service, and loading an image would store it there.
pub(crate) fn remote_podman(podman: &Path) -> Result<Option<String>, String> {
    // Podman checks only that these are set, not that they have a value.
    if let Some(name) = REMOTE_VARIABLES
        .into_iter()
        .find(|name| std::env::var_os(name).is_some())
    {
        return Ok(Some(name.to_string()));
    }
    if let Ok(program) = fs::canonicalize(podman) {
        if program.file_name() == Some(OsStr::new("podman-remote")) {
            return Ok(Some(program.display().to_string()));
        }
    }
    remote_in_conf(&containers_conf_files())
}

/// Which of these `containers.conf` files makes Podman remote. Later files override earlier ones.
fn remote_in_conf(files: &[PathBuf]) -> Result<Option<String>, String> {
    let mut flag = None;
    let mut env: Vec<(String, String)> = Vec::new();
    let mut append = false;
    for file in files {
        let shown = file.display().to_string();
        let Some(conf) = read_toml(file)? else {
            continue;
        };
        let in_file = |e| format!("{shown}: {e}");
        let Some(engine) = field(&conf, "engine").map_err(in_file)? else {
            continue;
        };
        match field(engine, "remote").map_err(in_file)? {
            None => {}
            Some(Value::Bool(remote)) => flag = remote.then(|| shown.clone()),
            Some(_) => return Err(format!("{shown}: engine.remote must be true or false")),
        }
        // Podman sets these variables for itself. A list replaces the one from earlier files
        // unless it contains `{append = true}`, which also applies to later files.
        let entries = field(engine, "env").map_err(in_file)?;
        if let Some(entries) = entries.and_then(Value::as_array) {
            append = entries
                .iter()
                .rev()
                .find_map(|e| e.get("append")?.as_bool())
                .unwrap_or(append);
            if !append {
                env.clear();
            }
            env.extend(
                entries
                    .iter()
                    .filter_map(|e| Some((e.as_str()?.split_once('=')?.0.to_string(), shown.clone()))),
            );
        }
    }
    Ok(flag.or_else(|| {
        env.into_iter()
            .find(|(name, _)| REMOTE_VARIABLES.contains(&name.as_str()))
            .map(|(name, file)| format!("{file} ({name} in engine.env)"))
    }))
}

/// `Ok(None)` when the file does not exist. Podman does not run with a file it cannot parse.
fn read_toml(file: &Path) -> Result<Option<Value>, String> {
    match fs::read_to_string(file) {
        Ok(text) => toml::from_str(&text)
            .map(Some)
            .map_err(|e| format!("{}: {e}", file.display())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", file.display())),
    }
}

/// Podman matches configuration keys without regard to case. Spelling one key in two ways is an
/// error here, because it is not defined which one Podman uses.
fn field<'a>(table: &'a Value, key: &str) -> Result<Option<&'a Value>, String> {
    let mut found = table
        .as_object()
        .into_iter()
        .flatten()
        .filter(|(name, _)| name.eq_ignore_ascii_case(key))
        .map(|(_, value)| value);
    match (found.next(), found.next()) {
        (_, Some(_)) => Err(format!("'{key}' is set more than once")),
        (value, None) => Ok(value),
    }
}

fn containers_conf_files() -> Vec<PathBuf> {
    let mut files = Vec::new();
    let drop_ins = |files: &mut Vec<PathBuf>, dir: PathBuf| {
        let mut found: Vec<PathBuf> = fs::read_dir(dir)
            .into_iter()
            .flatten()
            .flatten()
            .map(|entry| entry.path())
            .filter(|path| path.extension() == Some(OsStr::new("conf")))
            .collect();
        found.sort();
        files.extend(found);
    };
    if let Some(only) = env_path("CONTAINERS_CONF") {
        files.push(only);
    } else {
        // The order in containers.conf(5) for a user without root rights.
        let system = Path::new("/etc/containers");
        files.push("/usr/share/containers/containers.conf".into());
        files.push(system.join("containers.conf"));
        drop_ins(&mut files, system.join("containers.conf.d"));
        files.push(system.join("containers.rootless.conf"));
        drop_ins(&mut files, system.join("containers.rootless.d"));
        drop_ins(
            &mut files,
            system.join("containers.rootless.d").join(euid().to_string()),
        );
        if let Some(user) = user_config_dir().map(|dir| dir.join("containers")) {
            files.push(user.join("containers.conf"));
            drop_ins(&mut files, user.join("containers.conf.d"));
        }
    }
    files.extend(env_path("CONTAINERS_CONF_OVERRIDE"));
    files
}

fn env_path(name: &str) -> Option<PathBuf> {
    std::env::var_os(name)
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

fn user_config_dir() -> Option<PathBuf> {
    env_path("XDG_CONFIG_HOME").or_else(|| env_path("HOME").map(|home| home.join(".config")))
}

fn probe_podman(requested: &Path) -> PodmanFacts {
    let path = find_program(requested);
    let running_as_root = euid() == 0;
    let remote = path.as_deref().map_or(Ok(None), remote_podman);
    let state = match (&path, remote) {
        (_, Err(e)) => PodmanState::Failed(e),
        (_, Ok(Some(source))) => PodmanState::RemoteConfigured(source),
        (Some(podman), Ok(None)) if !running_as_root && podman_storage_exists() => {
            match run(podman, &["info", "--format", "json"], PODMAN_TIMEOUT) {
                Ok(stdout) => match serde_json::from_slice(&stdout) {
                    Ok(info) => PodmanState::Answered(parse_podman_info(&info)),
                    Err(e) => PodmanState::Failed(format!("unreadable 'podman info' output: {e}")),
                },
                Err(e) => PodmanState::Failed(e),
            }
        }
        _ => PodmanState::NeverUsed,
    };
    PodmanFacts {
        requested: requested.display().to_string(),
        path,
        crun: find_helper("crun"),
        newuidmap: find_helper("newuidmap").is_some() && find_helper("newgidmap").is_some(),
        subuid_file: has_subordinate_range(Path::new("/etc/subuid")),
        subgid_file: has_subordinate_range(Path::new("/etc/subgid")),
        running_as_root,
        state,
    }
}

fn parse_podman_info(info: &Value) -> PodmanInfo {
    let host = &info["host"];
    let text = |v: &Value| v.as_str().unwrap_or_default().to_string();
    let has_range = |key: &str| {
        host["idMappings"][key]
            .as_array()
            .is_some_and(|m| m.iter().any(|e| e["size"].as_u64().unwrap_or(0) > 1))
    };
    PodmanInfo {
        version: text(&info["version"]["Version"]),
        remote: host["serviceIsRemote"].as_bool().unwrap_or(false),
        rootless: host["security"]["rootless"].as_bool().unwrap_or(false),
        oci_runtime: text(&host["ociRuntime"]["name"]),
        cgroup_version: text(&host["cgroupVersion"]),
        cgroup_controllers: host["cgroupControllers"]
            .as_array()
            .map(|c| c.iter().map(text).collect())
            .unwrap_or_default(),
        subordinate_uids: has_range("uidmap"),
        subordinate_gids: has_range("gidmap"),
    }
}

/// Even `podman info` creates storage on first use, so look for it before running Podman.
pub(crate) fn podman_storage_exists() -> bool {
    podman_graph_root()
        .is_some_and(|root| root.join("libpod").is_dir() || root.join("storage.lock").is_file())
}

fn podman_graph_root() -> Option<PathBuf> {
    let home = env_path("HOME");
    let under_home = |dir: &str| home.as_ref().map(|h| h.join(dir));
    let from = |file: PathBuf, key: &str| -> Option<PathBuf> {
        let conf = read_toml(&file).ok()??;
        let value = field(field(&conf, "storage").ok()??, key).ok()??.as_str()?;
        if value.is_empty() {
            return None;
        }
        let user = std::env::var("USER").unwrap_or_default();
        Some(PathBuf::from(
            value
                .replace("$HOME", &home.as_deref()?.to_string_lossy())
                .replace("$UID", &euid().to_string())
                .replace("$USER", &user),
        ))
    };
    let user_conf = env_path("CONTAINERS_STORAGE_CONF")
        .or_else(|| user_config_dir().map(|dir| dir.join("containers/storage.conf")));
    user_conf
        .and_then(|file| from(file, "graphroot"))
        .or_else(|| from("/etc/containers/storage.conf".into(), "rootless_storage_path"))
        .or_else(|| {
            from(
                "/usr/share/containers/storage.conf".into(),
                "rootless_storage_path",
            )
        })
        .or_else(|| {
            env_path("XDG_DATA_HOME")
                .or_else(|| under_home(".local/share"))
                .map(|dir| dir.join("containers/storage"))
        })
}

fn has_subordinate_range(file: &Path) -> bool {
    let uid = euid().to_string();
    let passwd = fs::read_to_string("/etc/passwd").unwrap_or_default();
    let user = passwd
        .lines()
        .find(|l| l.split(':').nth(2) == Some(uid.as_str()))
        .and_then(|l| l.split(':').next())
        .map(str::to_string)
        .or_else(|| std::env::var("USER").ok())
        .unwrap_or_default();
    fs::read_to_string(file).is_ok_and(|s| subordinate_range_for(&s, &uid, &user))
}

fn subordinate_range_for(contents: &str, uid: &str, user: &str) -> bool {
    contents.lines().any(|line| {
        let mut fields = line.trim().split(':');
        let owner = fields.next().unwrap_or_default();
        let count: u64 = fields.nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
        !owner.is_empty() && (owner == uid || owner == user) && count > 1
    })
}

fn probe_images(
    args: &DoctorArgs,
    manifest: &ManifestFacts,
    bundle_root: &Path,
    podman: &PodmanFacts,
) -> Vec<ImageFacts> {
    let bundled = match manifest {
        ManifestFacts::Loaded(m) => m.images.as_slice(),
        _ => &[],
    };
    let deadline = Instant::now() + PODMAN_TIMEOUT;
    let mut images: Vec<ImageFacts> = Profile::ALL
        .into_iter()
        .filter_map(|profile| {
            let explicit = match profile {
                Profile::NodeShell => args.image.clone(),
                Profile::RustShell => args.rust_image.clone(),
            };
            let from_bundle = bundled.iter().find(|i| i.profile == profile.name());
            let requested = explicit.is_some();
            let reference = explicit.or_else(|| from_bundle.map(|i| i.reference.clone()))?;
            let state = image_state(&reference, podman, deadline);
            Some(ImageFacts {
                profile,
                requested,
                reference,
                archive: None,
                state,
            })
        })
        .collect();
    // Archives can be gigabytes, so read one only when loading it would be the next step, and only
    // after the lookups, which share a deadline.
    for image in &mut images {
        if matches!(image.state, ImageState::Missing) {
            image.archive = bundled
                .iter()
                .find(|i| i.profile == image.profile.name() && i.reference == image.reference)
                .and_then(|i| i.archive.as_ref())
                .map(|archive| archive_facts(bundle_root, archive));
        }
    }
    images
}

fn image_state(reference: &str, podman: &PodmanFacts, deadline: Instant) -> ImageState {
    let pinned = match PinnedImageRef::parse(reference.to_string()) {
        Ok(pinned) => pinned,
        Err(e) => return ImageState::InvalidReference(e.message),
    };
    let Some(program) = podman.path.as_deref().filter(|_| !podman.running_as_root) else {
        return ImageState::NotChecked;
    };
    match &podman.state {
        PodmanState::NeverUsed => ImageState::Missing,
        PodmanState::Answered(info) if !info.remote => {
            let lookup = find_local_pinned_image(&pinned, |args| {
                run_until(program, args, deadline)
                    .map_err(|e| ApiError::new(ErrorCode::RuntimeUnavailable, e))
            });
            match lookup {
                Ok(Some(_)) => ImageState::Present,
                Ok(None) => ImageState::Missing,
                Err(e) => ImageState::LookupFailed(e.message),
            }
        }
        _ => ImageState::NotChecked,
    }
}

/// Loading a damaged archive fails, so compare it with the manifest before recommending that.
fn archive_facts(bundle_root: &Path, archive: &BundleArchive) -> ArchiveFacts {
    let path = bundle_root.join(&archive.path);
    let intact = fs::metadata(&path).is_ok_and(|m| m.is_file() && m.len() == archive.size)
        && sha256_file(&path).is_ok_and(|sha256| sha256 == archive.sha256);
    if intact {
        ArchiveFacts::Intact(path)
    } else {
        ArchiveFacts::Damaged(path)
    }
}

fn probe_fuse() -> FuseFacts {
    match File::options().read(true).write(true).open("/dev/fuse") {
        Ok(_) => FuseFacts::Accessible,
        // ENODEV / ENXIO: the device node exists, but the kernel module is not loaded.
        Err(e)
            if e.kind() == io::ErrorKind::NotFound
                || matches!(e.raw_os_error(), Some(libc::ENODEV | libc::ENXIO)) =>
        {
            FuseFacts::Missing
        }
        Err(e) => FuseFacts::Inaccessible(e.to_string()),
    }
}

/// Controllers available to this process's own cgroup, which is also what Podman reports.
fn probe_cgroup() -> CgroupFacts {
    let root = Path::new("/sys/fs/cgroup");
    let own = fs::read_to_string("/proc/self/cgroup")
        .unwrap_or_default()
        .lines()
        .find_map(|l| l.strip_prefix("0::/").map(str::to_string))
        .unwrap_or_default();
    let controllers = fs::read_to_string(root.join(own).join("cgroup.controllers"))
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_string)
        .collect();
    CgroupFacts {
        v2: root.join("cgroup.controllers").exists(),
        controllers,
    }
}

fn check_access(path: &Path, mode: libc::c_int) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes())?;
    // SAFETY: `path` is a valid NUL-terminated string.
    match unsafe { libc::access(path.as_ptr(), mode) } {
        0 => Ok(()),
        _ => Err(io::Error::last_os_error()),
    }
}

/// Whether a missing directory could be created: its closest existing parent must be writable.
fn check_creatable(dir: &Path) -> io::Result<()> {
    check_access(closest_existing(dir).as_path(), libc::W_OK | libc::X_OK)
}

fn closest_existing(path: &Path) -> PathBuf {
    let absolute = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    absolute
        .ancestors()
        .find(|p| p.exists())
        .unwrap_or(Path::new("/"))
        .to_path_buf()
}

pub(crate) fn scratch_available_bytes(path: &Path) -> Option<u64> {
    if !path.is_dir() || check_access(path, libc::W_OK | libc::X_OK).is_err() {
        return None;
    }
    available_bytes(path)
}

fn available_bytes(path: &Path) -> Option<u64> {
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: `path` is NUL-terminated and `stat` is writable; it is read only after success.
    let stat = unsafe {
        if libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) != 0 {
            return None;
        }
        stat.assume_init()
    };
    Some(stat.f_bavail.saturating_mul(stat.f_frsize))
}

fn private_dir_state(path: &Path) -> StateDir {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => StateDir::Absent {
            writable: check_creatable(path).is_ok(),
        },
        Err(e) => StateDir::Unusable(e.to_string()),
        Ok(m) if !m.is_dir() => StateDir::NotADirectory,
        Ok(m) if m.uid() != euid() => StateDir::WrongOwner(m.uid()),
        Ok(m) if m.mode() & 0o077 != 0 => StateDir::InsecureMode(m.mode() & 0o7777),
        Ok(_) => match check_access(path, libc::R_OK | libc::W_OK | libc::X_OK) {
            Ok(()) => StateDir::Private,
            Err(e) => StateDir::Unusable(e.to_string()),
        },
    }
}

fn probe_storage(path: Option<PathBuf>, quota_probe: QuotaProbe) -> StorageFacts {
    let Some(path) = path else {
        return StorageFacts {
            path: None,
            state: StateDir::Unresolved,
            problem_path: None,
            filesystem: None,
            available_bytes: None,
            quota_probe,
        };
    };
    let mut state = private_dir_state(&path);
    let mut problem_path = None;
    if matches!(state, StateDir::Private) {
        // `mitiboxd` applies the same rules to the directories it keeps inside.
        for name in ["snapshots", "envs", "daemon"] {
            let child = path.join(name);
            let child_state = private_dir_state(&child);
            if !matches!(child_state, StateDir::Private | StateDir::Absent { .. }) {
                state = child_state;
                problem_path = Some(child);
                break;
            }
        }
    }
    let existing = closest_existing(&path);
    StorageFacts {
        filesystem: probe_filesystem_type(&existing).ok(),
        available_bytes: available_bytes(&existing),
        path: Some(path),
        state,
        problem_path,
        quota_probe,
    }
}

/// Mount and immediately unmount an empty quota filesystem inside Podman's user namespace, as
/// `mitiboxd` does at startup. The helper does this in its own mount namespace, so nothing is
/// written and no other process can see it.
fn probe_quota_mount(podman: &Path, quotafs: &Path) -> QuotaProbe {
    let Some(quotafs) = quotafs.to_str() else {
        return QuotaProbe::NotRun;
    };
    match run(podman, &["unshare", quotafs, "--probe-private"], PODMAN_TIMEOUT) {
        Ok(_) => QuotaProbe::Passed,
        Err(e) => QuotaProbe::Failed(e),
    }
}

/// The process that holds `mitiboxd`'s lock on this file. Read from the kernel's table, because
/// trying to take the lock could make a daemon that is just starting fail.
pub(crate) fn lock_holder(lock: &Path) -> Option<u32> {
    let meta = fs::metadata(lock).ok()?;
    let device = format!("{:02x}:{:02x}", libc::major(meta.dev()), libc::minor(meta.dev()));
    let same_file = |pid: u32, found_device: &str| {
        // Some filesystems, such as Btrfs, show another device number in the table. Then the file
        // must be one that the process has open.
        found_device == device
            || fs::read_dir(format!("/proc/{pid}/fd"))
                .into_iter()
                .flatten()
                .flatten()
                .filter_map(|fd| fs::metadata(fd.path()).ok())
                .any(|m| (m.dev(), m.ino()) == (meta.dev(), meta.ino()))
    };
    flocks_on_inode(&fs::read_to_string("/proc/locks").ok()?, meta.ino())
        .find(|(pid, found_device)| same_file(*pid, found_device))
        .map(|(pid, _)| pid)
}

/// Process and device of every held `flock` on this inode number, on any filesystem.
fn flocks_on_inode(table: &str, inode: u64) -> impl Iterator<Item = (u32, &str)> {
    table.lines().filter_map(move |line| {
        // `1: FLOCK  ADVISORY  WRITE 4242 00:2f:5678 0 EOF`; waiting processes have an extra `->`.
        let fields: Vec<&str> = line.split_whitespace().collect();
        let (device, found) = fields.get(5)?.rsplit_once(':')?;
        (fields[1] == "FLOCK" && found.parse() == Ok(inode))
            .then(|| (fields[4].parse().unwrap_or(0), device))
    })
}

async fn probe_socket(path: &Path) -> SocketState {
    // The same rules `mitiboxd` applies before it listens.
    let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) else {
        return SocketState::Inaccessible("the path names no directory".to_string());
    };
    if path.as_os_str().len() > MAX_SOCKET_PATH_BYTES {
        return SocketState::PathTooLong;
    }
    let absent = |creatable: io::Result<()>| match creatable {
        Ok(()) => SocketState::Absent,
        Err(e) => SocketState::Inaccessible(e.to_string()),
    };
    match fs::metadata(dir) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return absent(check_creatable(dir)),
        Err(e) => return SocketState::Inaccessible(e.to_string()),
        Ok(m) if !m.is_dir() => return SocketState::Occupied,
        Ok(m) if m.uid() != euid() => return SocketState::WrongOwner(m.uid()),
        Ok(m) if m.mode() & 0o077 != 0 => {
            return SocketState::InsecureDirectory(m.mode() & 0o7777)
        }
        Ok(_) => {}
    }
    let mut lock = path.as_os_str().to_os_string();
    lock.push(".lock");
    let lock = PathBuf::from(lock);
    // Why `mitiboxd` could not take its lock, for the cases where no daemon answers.
    let lock_problem = || match fs::symlink_metadata(&lock) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Ok(m)
            if m.is_file()
                && m.uid() == euid()
                && check_access(&lock, libc::R_OK | libc::W_OK).is_ok() =>
        {
            lock_holder(&lock).map(SocketState::Locked)
        }
        _ => Some(SocketState::Inaccessible(format!(
            "{} is not a lock file you can use",
            lock.display()
        ))),
    };
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            return lock_problem()
                .unwrap_or_else(|| absent(check_access(dir, libc::W_OK | libc::X_OK)))
        }
        Err(e) => return SocketState::Inaccessible(e.to_string()),
        Ok(m) if !m.file_type().is_socket() => return SocketState::Occupied,
        Ok(m) if m.uid() != euid() => return SocketState::WrongOwner(m.uid()),
        Ok(_) => {}
    }
    let pid = match UnixStream::connect(path).await {
        Ok(stream) => stream.peer_cred().ok().and_then(|cred| cred.pid()),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
            return lock_problem().unwrap_or(SocketState::Stale)
        }
        // Its queue is full, so the program behind the socket has stopped accepting connections.
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
            return SocketState::Connected(DaemonFacts {
                pid: lock_holder(&lock),
                executable: None,
                answer: DaemonAnswer::Unresponsive("it accepts no connections".to_string()),
            })
        }
        Err(e) => return SocketState::Inaccessible(e.to_string()),
    };
    let pid = pid.and_then(|pid| u32::try_from(pid).ok()).filter(|pid| *pid > 0);
    let executable = pid
        .and_then(|pid| fs::read_link(format!("/proc/{pid}/exe")).ok())
        .map(without_deleted_suffix);
    let answer = match tokio::time::timeout(HANDSHAKE_TIMEOUT, MitiBoxClient::connect(path)).await {
        Ok(Ok(client)) => {
            let hello = client.server_hello();
            DaemonAnswer::Compatible {
                version: hello.daemon_version.clone(),
                protocol: hello.server_version,
                runtime_ready: hello.runtime.ready,
                test_runtime: hello.runtime.is_test_runtime,
                runtime_summary: hello.runtime.summary.clone(),
            }
        }
        Ok(Err(ClientError::Api(e))) if e.code == ErrorCode::ProtocolVersionMismatch => {
            DaemonAnswer::Incompatible(e.message)
        }
        Ok(Err(e)) => DaemonAnswer::Unresponsive(e.to_string()),
        Err(_) => DaemonAnswer::Unresponsive(format!("no answer within {HANDSHAKE_TIMEOUT:?}")),
    };
    SocketState::Connected(DaemonFacts {
        pid,
        executable,
        answer,
    })
}

/// The kernel marks the path of a running program whose file was replaced or removed.
fn without_deleted_suffix(path: PathBuf) -> PathBuf {
    match path.as_os_str().as_bytes().strip_suffix(b" (deleted)") {
        Some(bytes) => PathBuf::from(OsStr::from_bytes(bytes)),
        None => path,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn remote_mode_is_found_however_podman_accepts_it() {
        let dir = tempfile::tempdir().unwrap();
        let files = |texts: &[&str]| -> Vec<PathBuf> {
            let write = |(i, text): (usize, &&str)| {
                let path = dir.path().join(format!("{i}.conf"));
                fs::write(&path, text).unwrap();
                path
            };
            texts.iter().enumerate().map(write).collect()
        };
        let host = "[engine]\nenv = [\n  \"A=b\", # first\n  \"CONTAINER_HOST=ssh://x\",\n]";
        for remote in [
            &["[engine]\nremote = true"][..],
            &["engine = { remote = true }"],
            &["engine.remote = true"],
            &["[ \"engine\" ]\n'remote' = true # why"],
            &["[Engine]\nRemote = true"],
            &["engine = { remote = false }", "engine = { remote = true }"],
            &[host],
            &[host, "engine = { env = [\"C=d\", {append = true}] }"],
            &[host, "engine = { env = [{append = false}, {append = true}] }"],
            &["made = 2026-07-24\nengine = { remote = true }"],
        ] {
            assert!(remote_in_conf(&files(remote)).unwrap().is_some(), "{remote:?}");
        }
        for local in [
            &[""][..],
            &["# engine = { remote = true }"],
            &["[network]\nremote = true"],
            &["engine = { remote = true }", "engine = { remote = false }"],
            &["[engine]\nactive_service = \"x\""],
            &[host, "engine = { env = [\"C=d\"] }"],
        ] {
            assert_eq!(remote_in_conf(&files(local)), Ok(None), "{local:?}");
        }
        for invalid in [
            "[engine\nremote = true",
            "engine = { remote = \"true\" }",
            "[engine]\nremote = false\nRemote = true",
        ] {
            let error = remote_in_conf(&files(&[invalid])).unwrap_err();
            assert!(error.contains("0.conf"), "{error}");
        }
    }

    #[test]
    fn subordinate_ranges_match_by_name_or_uid_and_need_more_than_one_id() {
        let file = "alice:100000:65536\n1002:165536:65536\nbob:1:1\n";
        assert!(subordinate_range_for(file, "1001", "alice"));
        assert!(subordinate_range_for(file, "1002", "carol"));
        assert!(!subordinate_range_for(file, "1003", "bob"));
        assert!(!subordinate_range_for(file, "1004", ""));
    }

    #[test]
    fn only_held_flocks_on_the_same_inode_count() {
        let table = "1: POSIX  ADVISORY  WRITE 10 00:2f:77 0 EOF\n\
                     2: FLOCK  ADVISORY  WRITE 11 00:30:77 0 EOF\n\
                     3: FLOCK  ADVISORY  WRITE 12 00:2f:77 0 EOF\n\
                     3: -> FLOCK  ADVISORY  WRITE 13 00:2f:78 0 EOF\n";
        let held = |inode| flocks_on_inode(table, inode).collect::<Vec<_>>();
        assert_eq!(held(77), [(11, "00:30"), (12, "00:2f")]);
        assert_eq!(held(78), []);
    }

    #[test]
    fn programs_that_never_exit_are_stopped_at_the_deadline() {
        let err = run(Path::new("sleep"), &["60"], Duration::from_millis(50)).unwrap_err();
        assert!(err.contains("in time"), "{err}");
    }
}
