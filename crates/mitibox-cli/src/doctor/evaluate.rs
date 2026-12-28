//! Pure verdict: turns observed facts into the versioned report.

use std::path::Path;

use serde_json::{json, Map, Value};

use super::facts::*;
use super::report::*;

const REQUIRED_CONTROLLERS: [&str; 3] = ["cpu", "memory", "pids"];
const DAEMON: &str = "daemon";

pub fn evaluate(facts: &Facts) -> Report {
    let mut checks = vec![
        bundle(facts),
        binaries(facts),
        podman(&facts.podman),
        crun(&facts.podman),
        subordinate_ids(&facts.podman),
        cgroup(facts),
        fuse(&facts.fuse),
        storage(&facts.storage),
    ];
    checks.extend(images(facts));
    checks.push(daemon(facts));

    // A daemon that already serves this user makes local startup problems non-blocking.
    let serving = matches!(
        &facts.socket,
        SocketState::Connected(DaemonFacts {
            answer: DaemonAnswer::Compatible {
                runtime_ready: true,
                test_runtime: false,
                ..
            },
            ..
        })
    );
    let (status, next_step) = if serving {
        for check in &mut checks {
            check.blocking = false;
        }
        (OverallStatus::Ready, None)
    } else if let Some(check) = checks.iter().find(|c| c.blocking) {
        (OverallStatus::ActionRequired, check.steps.first().cloned())
    } else {
        let start = start_daemon(facts);
        if let Some(check) = checks.iter_mut().find(|c| c.id == DAEMON) {
            check.steps.push(start.clone());
        }
        (OverallStatus::ReadyToStart, Some(start))
    };

    let manifest = loaded_manifest(facts);
    Report {
        schema: REPORT_SCHEMA,
        status,
        cli_version: facts.cli_version.clone(),
        protocol_version: facts.protocol,
        installation: Installation {
            kind: match facts.manifest {
                ManifestFacts::Absent => "unpackaged",
                _ => "bundle",
            },
            bin_dir: show(&facts.bin_dir),
            bundle_version: manifest.map(|m| m.version.clone()),
            source_revision: manifest.map(|m| m.source_revision.clone()),
            others_on_path: facts.others_on_path.iter().map(|p| show(p)).collect(),
        },
        socket_path: facts.socket_path.as_deref().map(show),
        state_dir: facts.storage.path.as_deref().map(show),
        checks,
        next_step,
    }
}

fn show(path: &Path) -> String {
    path.display().to_string()
}

fn loaded_manifest(facts: &Facts) -> Option<&BundleManifest> {
    match &facts.manifest {
        ManifestFacts::Loaded(m) => Some(m),
        _ => None,
    }
}

fn install_bundle() -> Step {
    Step::new(
        "install_matching_bundle",
        "Unpack a complete MitiBox bundle for this machine and run its install.sh",
    )
}

fn bundle(facts: &Facts) -> Check {
    const ID: &str = "bundle";
    let incompatible = |reason: &str, expected: String, found: &str| {
        Check::failed(
            ID,
            "bundle_incompatible",
            format!("The bundle {reason} is {found}, but this mitibox needs {expected}"),
        )
        .detail("reason", reason)
        .detail("expected", expected)
        .detail("found", found)
        .step(install_bundle())
    };
    let manifest = match &facts.manifest {
        ManifestFacts::Absent => {
            return Check::warning(
                ID,
                "bundle_manifest_absent",
                "These binaries were not installed from a bundle, so only their versions can be compared",
            )
        }
        ManifestFacts::Invalid(err) => {
            return Check::failed(
                ID,
                "bundle_manifest_invalid",
                format!("bundle.json cannot be read: {err}"),
            )
            .step(install_bundle())
        }
        ManifestFacts::UnsupportedSchema(schema) => {
            return incompatible("schema", BUNDLE_SCHEMA.to_string(), schema)
        }
        ManifestFacts::Loaded(m) => m,
    };
    let protocol = &manifest.protocol_version;
    if manifest.target.split('-').next() != Some(facts.arch.as_str())
        || !manifest.target.contains("-linux")
    {
        incompatible(
            "target",
            format!("{}-unknown-linux-gnu", facts.arch),
            &manifest.target,
        )
    } else if protocol.major != facts.protocol.major {
        incompatible(
            "protocol",
            facts.protocol.to_string(),
            &format!("{}.{}", protocol.major, protocol.minor),
        )
    } else if manifest.version != facts.cli_version {
        incompatible("version", facts.cli_version.clone(), &manifest.version)
    } else {
        Check::ok(
            ID,
            "bundle_compatible",
            format!("Bundle {} matches this mitibox", manifest.version),
        )
        .detail("target", manifest.target.as_str())
    }
}

fn binaries(facts: &Facts) -> Check {
    const ID: &str = "binaries";
    let manifest = loaded_manifest(facts);
    let mut missing = Vec::new();
    let mut not_executable = Vec::new();
    let mut mismatched = Vec::new();
    for binary in &facts.binaries {
        match &binary.state {
            BinaryState::Missing => missing.push(binary.name),
            BinaryState::NotExecutable => not_executable.push(binary.name),
            BinaryState::Unreadable => mismatched.push(binary.name),
            BinaryState::Present { sha256, version } => {
                let matches = match manifest {
                    Some(m) => m
                        .binaries
                        .iter()
                        .any(|b| b.name == binary.name && b.sha256 == *sha256),
                    None => version.as_deref() == Some(facts.cli_version.as_str()),
                };
                if !matches {
                    mismatched.push(binary.name);
                }
            }
        }
    }
    let paths: Map<String, Value> = facts
        .binaries
        .iter()
        .map(|b| (b.name.to_string(), json!(show(&b.path))))
        .collect();
    let (code, message) = if !missing.is_empty() {
        (
            "binaries_missing",
            format!("Missing from the installation: {}", missing.join(", ")),
        )
    } else if !not_executable.is_empty() {
        (
            "binaries_not_executable",
            format!("Not executable: {}", not_executable.join(", ")),
        )
    } else if !mismatched.is_empty() {
        (
            "binaries_mismatched",
            format!(
                "Not the build that belongs with this mitibox: {}",
                mismatched.join(", ")
            ),
        )
    } else {
        return Check::ok(
            ID,
            "binaries_match",
            "mitibox, mitiboxd and mitibox-quotafs belong together",
        )
        .detail(
            "verified_by",
            if manifest.is_some() { "sha256" } else { "version" },
        )
        .detail("paths", paths);
    };
    Check::failed(ID, code, message)
        .detail("missing", missing)
        .detail("not_executable", not_executable)
        .detail("mismatched", mismatched)
        .detail("paths", paths)
        .step(install_bundle())
}

fn podman_program(podman: &PodmanFacts) -> String {
    podman
        .path
        .as_deref()
        .map_or_else(|| podman.requested.clone(), show)
}

fn inspect_podman(podman: &PodmanFacts) -> Step {
    Step::new(
        "inspect_podman",
        "Run 'podman info' and fix the error it reports",
    )
    .argv([podman_program(podman), "info".into()])
}

fn podman(podman: &PodmanFacts) -> Check {
    const ID: &str = "podman";
    let Some(path) = &podman.path else {
        return Check::failed(
            ID,
            "podman_missing",
            format!("'{}' was not found", podman.requested),
        )
        .step(
            Step::new(
                "install_podman",
                "Install Podman, crun and the newuidmap tools with your distribution's package manager",
            )
            .admin()
            .param("programs", json!(["podman", "crun", "newuidmap", "newgidmap"])),
        );
    };
    let rootful = || {
        Check::failed(
            ID,
            "podman_rootful",
            "MitiBox needs rootless Podman and does not run as root",
        )
        .step(Step::new(
            "run_as_regular_user",
            "Run MitiBox from a regular user account",
        ))
    };
    let remote = |source: Option<&str>| {
        let summary = match source {
            Some(source) => format!("Turn off the remote setting in {source}, so that Podman works locally"),
            None => "Turn off Podman's remote setting, or pass --podman-bin with a local Podman".into(),
        };
        Check::failed(
            ID,
            "podman_remote",
            "Podman is set to use a remote service; MitiBox needs local rootless Podman",
        )
        .detail("source", source)
        .step(Step::new("use_local_podman", summary).param("source", source))
    };
    let check = match &podman.state {
        _ if podman.running_as_root => rootful(),
        PodmanState::RemoteConfigured(source) => remote(Some(source)),
        PodmanState::NeverUsed => Check::ok(
            ID,
            "podman_never_used",
            "Podman is installed; it was not run because it has no storage for this user yet",
        ),
        PodmanState::Failed(err) => Check::failed(
            ID,
            "podman_unusable",
            format!("Podman could not report its configuration: {err}"),
        )
        .step(inspect_podman(podman)),
        PodmanState::Answered(info) if info.remote => remote(None),
        PodmanState::Answered(info) if !info.rootless => rootful(),
        PodmanState::Answered(info) => Check::ok(
            ID,
            "podman_rootless",
            format!("Rootless Podman {} is available", info.version),
        )
        .detail("version", info.version.as_str()),
    };
    check.detail("path", show(path))
}

fn crun(podman: &PodmanFacts) -> Check {
    const ID: &str = "crun";
    let selected = match &podman.state {
        PodmanState::Answered(info) => Some(info.oci_runtime.as_str()),
        _ => None,
    };
    match (selected, &podman.crun) {
        (Some("crun"), _) | (None, Some(_)) => {
            Check::ok(ID, "crun_available", "crun is available")
        }
        (_, None) => {
            Check::failed(ID, "crun_missing", "The crun container runtime was not found").step(
                Step::new(
                    "install_crun",
                    "Install crun with your distribution's package manager",
                )
                .admin()
                .param("programs", json!(["crun"])),
            )
        }
        (Some(other), Some(_)) => Check::failed(
            ID,
            "crun_not_selected",
            format!("crun is installed, but Podman uses '{other}'"),
        )
        .detail("oci_runtime", other)
        .step(
            Step::new(
                "select_crun",
                "Set runtime = \"crun\" under [engine] in ~/.config/containers/containers.conf",
            )
            .param("file", "~/.config/containers/containers.conf")
            .param("section", "engine")
            .param("setting", "runtime")
            .param("value", "crun"),
        ),
    }
}

fn subordinate_ids(podman: &PodmanFacts) -> Check {
    const ID: &str = "subordinate_ids";
    if podman.path.is_none() || podman.running_as_root {
        return Check::skipped(ID, "podman_not_usable", "Not checked until Podman is usable");
    }
    if !podman.newuidmap {
        return Check::failed(
            ID,
            "newuidmap_missing",
            "newuidmap or newgidmap was not found; rootless Podman needs both",
        )
        .step(
            Step::new(
                "install_newuidmap",
                "Install newuidmap and newgidmap (package uidmap or shadow-utils)",
            )
            .admin()
            .param("programs", json!(["newuidmap", "newgidmap"])),
        );
    }
    let (uids, gids) = match &podman.state {
        PodmanState::Answered(info) => (info.subordinate_uids, info.subordinate_gids),
        _ => (podman.subuid_file, podman.subgid_file),
    };
    if uids && gids {
        return Check::ok(
            ID,
            "subordinate_ids_configured",
            "Subordinate UID and GID ranges are configured",
        );
    }
    Check::failed(
        ID,
        "subordinate_ids_missing",
        "Your user has no subordinate UID or GID range for rootless containers",
    )
    .detail("subuid", uids)
    .detail("subgid", gids)
    .step(
        Step::new(
            "configure_subordinate_ids",
            "Add a free range of 65536 IDs for your user to /etc/subuid and /etc/subgid, then run 'podman system migrate'",
        )
        .admin()
        .param("files", json!(["/etc/subuid", "/etc/subgid"]))
        .param("count", 65536),
    )
}

fn cgroup(facts: &Facts) -> Check {
    const ID: &str = "cgroup";
    let (v2, controllers) = match &facts.podman.state {
        PodmanState::Answered(info) => (info.cgroup_version == "v2", &info.cgroup_controllers),
        _ => (facts.cgroup.v2, &facts.cgroup.controllers),
    };
    if !v2 {
        return Check::failed(ID, "cgroup_v2_missing", "This host does not use cgroup v2").step(
            Step::new(
                "enable_cgroup_v2",
                "Boot with the unified cgroup hierarchy (systemd.unified_cgroup_hierarchy=1)",
            )
            .admin()
            .param("kernel_argument", "systemd.unified_cgroup_hierarchy=1"),
        );
    }
    let missing: Vec<&str> = REQUIRED_CONTROLLERS
        .into_iter()
        .filter(|required| !controllers.iter().any(|c| c == required))
        .collect();
    let check = if missing.is_empty() {
        Check::ok(
            ID,
            "cgroup_delegated",
            "The cpu, memory and pids controllers are delegated",
        )
    } else {
        Check::failed(
            ID,
            "cgroup_not_delegated",
            format!("cgroup controllers not delegated to you: {}", missing.join(", ")),
        )
        .detail("missing", missing)
        .step(
            Step::new(
                "delegate_cgroup_controllers",
                "Set Delegate=cpu cpuset io memory pids for user@.service, run 'systemctl daemon-reload', then log out and back in",
            )
            .admin()
            .param("file", "/etc/systemd/system/user@.service.d/delegate.conf")
            .param("content", "[Service]\nDelegate=cpu cpuset io memory pids\n"),
        )
    };
    check.detail("controllers", controllers.clone())
}

fn fuse(fuse: &FuseFacts) -> Check {
    const ID: &str = "fuse";
    match fuse {
        FuseFacts::Accessible => Check::ok(ID, "fuse_available", "/dev/fuse can be opened"),
        FuseFacts::Missing => Check::failed(ID, "fuse_missing", "/dev/fuse does not exist").step(
            Step::new("enable_fuse", "Load the fuse kernel module")
                .argv(["modprobe", "fuse"])
                .admin(),
        ),
        FuseFacts::Inaccessible(err) => Check::failed(
            ID,
            "fuse_inaccessible",
            format!("/dev/fuse cannot be opened for reading and writing: {err}"),
        )
        .step(
            Step::new(
                "allow_fuse_access",
                "Give your user read and write access to /dev/fuse",
            )
            .admin()
            .param("device", "/dev/fuse"),
        ),
    }
}

fn storage(storage: &StorageFacts) -> Check {
    const ID: &str = "storage";
    let path = storage.problem_path.as_deref().or(storage.path.as_deref());
    let path = path.map(show).unwrap_or_default();
    let unusable = |code, message: String| {
        Check::failed(ID, code, message).step(
            Step::new(
                "choose_state_dir",
                "Pass --state-dir (or set MITIBOX_STATE_DIR) with a private directory you own",
            )
            .param("option", "--state-dir")
            .param("environment", "MITIBOX_STATE_DIR"),
        )
    };
    let check = match (&storage.state, &storage.quota_probe) {
        (StateDir::Unresolved, _) => unusable(
            "state_dir_unresolved",
            "Neither XDG_DATA_HOME nor HOME is set, so there is no state directory".into(),
        ),
        (StateDir::Absent { writable: false }, _) => unusable(
            "state_dir_unwritable",
            format!("{path} does not exist and cannot be created"),
        ),
        (StateDir::Unusable(err), _) => unusable(
            "state_dir_unwritable",
            format!("{path} cannot be used: {err}"),
        ),
        (StateDir::NotADirectory, _) => unusable(
            "state_dir_not_a_directory",
            format!("{path} is a symlink or not a directory"),
        ),
        (StateDir::WrongOwner(uid), _) => unusable(
            "state_dir_wrong_owner",
            format!("{path} belongs to user ID {uid}"),
        )
        .detail("owner_uid", *uid),
        (StateDir::InsecureMode(mode), _) => Check::failed(
            ID,
            "state_dir_insecure",
            format!("{path} is accessible by other users (mode {mode:04o})"),
        )
        .detail("mode", format!("{mode:04o}"))
        .step(
            Step::new(
                "secure_state_dir",
                "Make this directory private to your user",
            )
            .argv(["chmod", "700", path.as_str()]),
        ),
        (_, QuotaProbe::Passed) => Check::ok(
            ID,
            "storage_supported",
            "Quota-enforced storage can be mounted",
        ),
        (_, QuotaProbe::NotRun) => Check::warning(
            ID,
            "storage_unverified",
            "The state directory is usable; the quota mount was not tested because Podman, FUSE or mitibox-quotafs is not ready",
        ),
        (_, QuotaProbe::Failed(err)) => Check::failed(
            ID,
            "storage_unsupported",
            format!("The quota-enforced FUSE mount failed: {err}"),
        )
        .step(
            Step::new(
                "allow_user_namespace_fuse",
                "Allow FUSE mounts in unprivileged user namespaces (Linux 4.18 or later, not blocked by a security policy)",
            )
            .admin()
            .param("minimum_kernel", "4.18"),
        ),
    };
    let exists = !matches!(
        storage.state,
        StateDir::Absent { .. } | StateDir::Unresolved
    );
    check
        .detail("filesystem", storage.filesystem.clone())
        .detail("available_bytes", storage.available_bytes)
        .detail("state_dir_exists", exists)
}

fn image_check_id(profile: Profile) -> &'static str {
    match profile {
        Profile::NodeShell => "image.node-shell",
        Profile::RustShell => "image.rust-shell",
    }
}

fn configure_image(profile: Profile) -> Step {
    Step::new(
        "configure_image",
        format!(
            "Install a bundle, which names its images, or pass {} <repository>@sha256:<digest>",
            profile.option()
        ),
    )
    .param("option", profile.option())
    .param("environment", profile.environment())
}

fn images(facts: &Facts) -> Vec<Check> {
    Profile::ALL
        .into_iter()
        .filter_map(|profile| {
            match facts.images.iter().find(|i| i.profile == profile) {
                Some(found) => Some(image(&facts.podman, found)),
                // The Rust profile is opt-in, so its absence is not worth reporting.
                None if profile == Profile::RustShell => None,
                None => Some(
                    Check::failed(
                        image_check_id(profile),
                        "image_not_configured",
                        "No pinned profile image is configured",
                    )
                    .step(configure_image(profile)),
                ),
            }
        })
        .collect()
}

fn image(podman: &PodmanFacts, image: &ImageFacts) -> Check {
    let id = image_check_id(image.profile);
    let name = image.profile.name();
    let required = image.profile == Profile::NodeShell || image.requested;
    let problem = |code, message| {
        if required {
            Check::failed(id, code, message)
        } else {
            Check::warning(id, code, message)
        }
    };
    let check = match (&image.state, &image.archive) {
        (ImageState::Present, _) => Check::ok(
            id,
            "image_present",
            format!("The {name} image is in local Podman storage"),
        ),
        (ImageState::Missing, Some(ArchiveFacts::Damaged(archive))) => problem(
            "image_archive_damaged",
            format!("The {name} image is not in local Podman storage, and the installed copy is missing or damaged"),
        )
        .detail("archive", show(archive))
        .step(install_bundle()),
        (ImageState::Missing, archive) => {
            let step = match archive {
                Some(ArchiveFacts::Intact(archive)) => Step::new(
                    "load_image",
                    format!("Load the {name} image that came with the bundle"),
                )
                .argv([
                    podman_program(podman),
                    "load".into(),
                    "-i".into(),
                    show(archive),
                ])
                .param("archive", show(archive)),
                _ => Step::new(
                    "provide_image",
                    format!("Install a bundle that includes the {name} image, or import that exact image into Podman"),
                ),
            };
            problem(
                "image_missing",
                format!("The {name} image is not in local Podman storage"),
            )
            .step(step.param("reference", image.reference.as_str()))
        }
        (ImageState::InvalidReference(err), _) => {
            problem("image_reference_invalid", err.clone()).step(configure_image(image.profile))
        }
        (ImageState::LookupFailed(err), _) => problem(
            "image_lookup_failed",
            format!("Podman could not look up the {name} image: {err}"),
        )
        .step(inspect_podman(podman)),
        (ImageState::NotChecked, _) => Check::skipped(
            id,
            "image_not_checked",
            "Not checked until Podman is usable",
        ),
    };
    check
        .detail("reference", image.reference.as_str())
        .detail("required", required)
}

fn daemon(facts: &Facts) -> Check {
    let path = facts.socket_path.as_deref().map(show).unwrap_or_default();
    let unusable = |code, message: String| {
        Check::failed(DAEMON, code, message).step(
            Step::new(
                "choose_socket_path",
                "Pass --socket (or set MITIBOX_SOCKET) with a path in a private directory you own",
            )
            .param("option", "--socket")
            .param("environment", "MITIBOX_SOCKET"),
        )
    };
    match &facts.socket {
        SocketState::Unresolved => unusable(
            "socket_path_unresolved",
            "XDG_RUNTIME_DIR is not set, so there is no default socket path".into(),
        ),
        SocketState::PathTooLong => unusable(
            "socket_path_too_long",
            format!("{path} is longer than the {MAX_SOCKET_PATH_BYTES} bytes a socket path can have"),
        )
        .detail("max_bytes", MAX_SOCKET_PATH_BYTES),
        SocketState::Locked(pid) => {
            let pid = Some(*pid).filter(|pid| *pid > 0);
            unusable(
                "socket_locked",
                format!("Another daemon holds the lock for {path} but does not answer; it may still be starting"),
            )
            .detail("pid", pid)
            .step(
                Step::new(
                    "replace_daemon",
                    "Or stop the process that holds the lock, then run this check again",
                )
                .param("pid", pid)
                .param("socket", path.as_str()),
            )
        }
        SocketState::Absent => {
            Check::skipped(DAEMON, "daemon_not_running", "No daemon is running")
        }
        SocketState::Stale => Check::skipped(
            DAEMON,
            "daemon_not_running",
            "No daemon is running; mitiboxd replaces the socket left by the previous one",
        )
        .detail("stale_socket", true),
        SocketState::InsecureDirectory(mode) => unusable(
            "socket_dir_insecure",
            format!("The directory of {path} is accessible by other users (mode {mode:04o})"),
        )
        .detail("mode", format!("{mode:04o}")),
        SocketState::Occupied => unusable(
            "socket_path_occupied",
            format!("{path} exists but is not a socket"),
        ),
        SocketState::WrongOwner(uid) => unusable(
            "socket_wrong_owner",
            format!("{path} or its directory belongs to user ID {uid}"),
        )
        .detail("owner_uid", *uid),
        SocketState::Inaccessible(err) => unusable(
            "socket_inaccessible",
            format!("{path} cannot be reached: {err}"),
        ),
        SocketState::Connected(running) => running_daemon(facts, running),
    }
}

fn running_daemon(facts: &Facts, daemon: &DaemonFacts) -> Check {
    let own = facts.binaries.iter().find(|b| b.name == "mitiboxd");
    let origin = match (&daemon.executable, own) {
        (Some(exe), Some(own)) if *exe == own.path => "this_installation",
        (Some(_), _) => "external",
        (None, _) => "unknown",
    };
    let failed = |code, message: String, summary: &str| {
        Check::failed(DAEMON, code, message).step(
            Step::new("replace_daemon", summary)
                .param("pid", daemon.pid)
                .param("socket", facts.socket_path.as_deref().map(show)),
        )
    };
    let check = match &daemon.answer {
        DaemonAnswer::Incompatible(err) => failed(
            "daemon_incompatible",
            format!("The running daemon is not compatible with this mitibox: {err}"),
            "Stop the running daemon and start the mitiboxd from this installation, or use another --socket",
        ),
        DaemonAnswer::Unresponsive(err) => failed(
            "daemon_unresponsive",
            format!("The program on the socket did not complete the handshake: {err}"),
            "Restart the daemon that owns the socket, or use another --socket",
        ),
        DaemonAnswer::Compatible {
            version,
            protocol,
            runtime_ready,
            test_runtime,
            runtime_summary,
        } => {
            let check = if *test_runtime {
                failed(
                    "daemon_test_runtime",
                    "The running daemon uses the fake test runtime and cannot run containers"
                        .into(),
                    "Stop the test daemon and start mitiboxd without --fake-runtime, or use another --socket",
                )
            } else if !runtime_ready {
                failed(
                    "daemon_runtime_unavailable",
                    format!("The running daemon cannot run containers: {runtime_summary}"),
                    "Fix the reported problem, then restart the daemon",
                )
            } else if origin == "external" {
                Check::ok(
                    DAEMON,
                    "compatible_external_daemon",
                    "A compatible daemon from another installation is running and can be used as it is",
                )
            } else {
                Check::ok(DAEMON, "daemon_running", "A compatible daemon is running")
            };
            check
                .detail("version", version.as_str())
                .detail("version_matches_cli", *version == facts.cli_version)
                .detail("protocol_version", protocol.to_string())
        }
    };
    check
        .detail("origin", origin)
        .detail("pid", daemon.pid)
        .detail("executable", daemon.executable.as_deref().map(show))
}

/// The foreground command that starts the daemon this report describes.
fn start_daemon(facts: &Facts) -> Step {
    let daemon = facts.binaries.iter().find(|b| b.name == "mitiboxd");
    let mut argv = vec![daemon.map_or_else(|| "mitiboxd".into(), |b| show(&b.path))];
    for image in &facts.images {
        if matches!(image.state, ImageState::Present) {
            argv.extend([image.profile.option().into(), image.reference.clone()]);
        }
    }
    if facts.podman.requested != "podman" {
        argv.extend(["--podman-bin".into(), facts.podman.requested.clone()]);
    }
    for (option, path) in [
        ("--state-dir", &facts.storage.path),
        ("--socket", &facts.socket_path),
    ] {
        if let Some(path) = path {
            argv.extend([option.into(), show(path)]);
        }
    }
    Step::new(
        "start_daemon",
        "Start mitiboxd; it runs in the foreground until stopped",
    )
    .argv(argv)
    .param("foreground", true)
}
