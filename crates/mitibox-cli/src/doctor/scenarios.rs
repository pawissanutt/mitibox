//! Every documented setup problem, checked against the golden reports in `fixtures/doctor/v1/`.
//!
//! After an intended contract change, regenerate them with
//! `MITIBOX_UPDATE_FIXTURES=1 cargo test -p mitibox-cli doctor`.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use mitibox_protocol::ProtocolVersion;
use serde_json::Value;

use super::evaluate::evaluate;
use super::facts::*;

const ROOT: &str = "/home/user/.local/lib/mitibox/versions/0.1.0-0123456789ab";
const NODE_IMAGE: &str = "localhost/mitibox-node-shell@sha256:1111111111111111111111111111111111111111111111111111111111111111";
const RUST_IMAGE: &str = "localhost/mitibox-rust-shell@sha256:2222222222222222222222222222222222222222222222222222222222222222";

fn bundle_manifest() -> BundleManifest {
    BundleManifest {
        version: "0.1.0".into(),
        target: "x86_64-unknown-linux-gnu".into(),
        source_revision: "0123456789abcdef0123456789abcdef01234567".into(),
        protocol_version: BundleProtocol { major: 1, minor: 0 },
        binaries: BINARY_NAMES
            .map(|name| BundleBinary {
                name: name.into(),
                sha256: format!("sha-of-{name}"),
            })
            .into(),
        images: Vec::new(),
    }
}

/// A complete installation on a prepared host with both images loaded and no daemon running.
fn prepared() -> Facts {
    let root = PathBuf::from(ROOT);
    let controllers: Vec<String> = ["cpu", "memory", "pids"].map(String::from).into();
    Facts {
        cli_version: "0.1.0".into(),
        protocol: ProtocolVersion::new(1, 0),
        arch: "x86_64".into(),
        bin_dir: root.join("bin"),
        manifest: ManifestFacts::Loaded(bundle_manifest()),
        binaries: BINARY_NAMES
            .map(|name| BinaryFacts {
                name,
                path: root.join("bin").join(name),
                state: BinaryState::Present {
                    sha256: format!("sha-of-{name}"),
                    version: None,
                },
            })
            .into(),
        others_on_path: Vec::new(),
        podman: PodmanFacts {
            requested: "podman".into(),
            path: Some("/usr/bin/podman".into()),
            crun: Some("/usr/bin/crun".into()),
            newuidmap: true,
            subuid_file: true,
            subgid_file: true,
            running_as_root: false,
            state: PodmanState::Answered(PodmanInfo {
                version: "5.7.0".into(),
                remote: false,
                rootless: true,
                oci_runtime: "crun".into(),
                cgroup_version: "v2".into(),
                cgroup_controllers: controllers.clone(),
                subordinate_uids: true,
                subordinate_gids: true,
            }),
        },
        cgroup: CgroupFacts {
            v2: true,
            controllers,
        },
        fuse: FuseFacts::Accessible,
        storage: StorageFacts {
            path: Some("/home/user/.local/share/mitibox".into()),
            state: StateDir::Private,
            problem_path: None,
            filesystem: Some("ext4".into()),
            available_bytes: Some(107_374_182_400),
            quota_probe: QuotaProbe::Passed,
        },
        images: vec![
            ImageFacts {
                profile: Profile::NodeShell,
                requested: false,
                reference: NODE_IMAGE.into(),
                archive: Some(ArchiveFacts::Intact(root.join("images/node-shell.tar"))),
                state: ImageState::Present,
            },
            ImageFacts {
                profile: Profile::RustShell,
                requested: false,
                reference: RUST_IMAGE.into(),
                archive: None,
                state: ImageState::Present,
            },
        ],
        socket_path: Some("/run/user/1000/mitibox/mitiboxd.sock".into()),
        socket: SocketState::Absent,
    }
}

fn podman_info(facts: &mut Facts) -> &mut PodmanInfo {
    match &mut facts.podman.state {
        PodmanState::Answered(info) => info,
        other => panic!("scenario needs a Podman answer, has {other:?}"),
    }
}

fn running(executable: PathBuf) -> DaemonFacts {
    DaemonFacts {
        pid: Some(4242),
        executable: Some(executable),
        answer: DaemonAnswer::Compatible {
            version: "0.1.0".into(),
            protocol: ProtocolVersion::new(1, 0),
            runtime_ready: true,
            test_runtime: false,
            runtime_summary: "rootless Linux Podman runtime ready (cgroup v2 + quota storage)"
                .into(),
        },
    }
}

struct Scenario {
    name: &'static str,
    status: &'static str,
    /// The check and code the scenario is about.
    check: &'static str,
    code: &'static str,
    next_step: Option<&'static str>,
    facts: Facts,
}

fn scenario(
    name: &'static str,
    (check, code): (&'static str, &'static str),
    next_step: &'static str,
    change: impl FnOnce(&mut Facts),
) -> Scenario {
    let mut facts = prepared();
    change(&mut facts);
    Scenario {
        name,
        status: "action_required",
        check,
        code,
        next_step: Some(next_step),
        facts,
    }
}

fn scenarios() -> Vec<Scenario> {
    let mut all = vec![
        Scenario {
            status: "ready_to_start",
            ..scenario(
                "ready_to_start",
                ("daemon", "daemon_not_running"),
                "start_daemon",
                |_| {},
            )
        },
        Scenario {
            status: "ready",
            next_step: None,
            ..scenario("ready", ("daemon", "daemon_running"), "", |f| {
                f.socket = SocketState::Connected(running(f.binaries[1].path.clone()));
            })
        },
        Scenario {
            status: "ready",
            next_step: None,
            ..scenario(
                "compatible_external_daemon",
                ("daemon", "compatible_external_daemon"),
                "",
                |f| {
                    // Local gaps do not matter while another installation serves this user.
                    f.images[0].state = ImageState::Missing;
                    f.others_on_path = vec!["/opt/mitibox/bin/mitiboxd".into()];
                    f.socket =
                        SocketState::Connected(running("/opt/mitibox/bin/mitiboxd".into()));
                },
            )
        },
        scenario(
            "clean_home",
            ("image.node-shell", "image_missing"),
            "load_image",
            |f| {
                f.podman.state = PodmanState::NeverUsed;
                f.storage.state = StateDir::Absent { writable: true };
                f.storage.quota_probe = QuotaProbe::NotRun;
                for image in &mut f.images {
                    image.state = ImageState::Missing;
                }
            },
        ),
    ];
    all.extend(installation_scenarios());
    all.extend(host_scenarios());
    all.extend(daemon_scenarios());
    all
}

fn installation_scenarios() -> Vec<Scenario> {
    const STEP: &str = "install_matching_bundle";
    let incompatible = ("bundle", "bundle_incompatible");
    vec![
        scenario(
            "binaries_missing",
            ("binaries", "binaries_missing"),
            STEP,
            |f| {
                f.binaries[2].state = BinaryState::Missing;
                f.storage.quota_probe = QuotaProbe::NotRun;
            },
        ),
        scenario(
            "binaries_mismatched",
            ("binaries", "binaries_mismatched"),
            STEP,
            |f| {
                f.binaries[1].state = BinaryState::Present {
                    sha256: "another-build".into(),
                    version: None,
                };
            },
        ),
        scenario("bundle_wrong_target", incompatible, STEP, |f| {
            let mut manifest = bundle_manifest();
            manifest.target = "aarch64-unknown-linux-gnu".into();
            f.manifest = ManifestFacts::Loaded(manifest);
        }),
        scenario("bundle_wrong_version", incompatible, STEP, |f| {
            let mut manifest = bundle_manifest();
            manifest.version = "0.2.0".into();
            f.manifest = ManifestFacts::Loaded(manifest);
        }),
        scenario("bundle_wrong_protocol", incompatible, STEP, |f| {
            let mut manifest = bundle_manifest();
            manifest.protocol_version.major = 2;
            f.manifest = ManifestFacts::Loaded(manifest);
        }),
        scenario("bundle_unknown_schema", incompatible, STEP, |f| {
            f.manifest = ManifestFacts::UnsupportedSchema("mitibox.bundle.v2".into());
        }),
    ]
}

fn host_scenarios() -> Vec<Scenario> {
    vec![
        scenario(
            "podman_missing",
            ("podman", "podman_missing"),
            "install_podman",
            |f| {
                f.podman.path = None;
                f.podman.crun = None;
                f.podman.state = PodmanState::NeverUsed;
                f.storage.quota_probe = QuotaProbe::NotRun;
                for image in &mut f.images {
                    image.state = ImageState::NotChecked;
                }
            },
        ),
        scenario(
            "podman_rootful",
            ("podman", "podman_rootful"),
            "run_as_regular_user",
            |f| {
                podman_info(f).rootless = false;
                f.storage.quota_probe = QuotaProbe::NotRun;
            },
        ),
        scenario(
            "podman_remote",
            ("podman", "podman_remote"),
            "use_local_podman",
            |f| {
                f.podman.state = PodmanState::RemoteConfigured("CONTAINER_HOST".into());
                f.storage.quota_probe = QuotaProbe::NotRun;
                for image in &mut f.images {
                    image.state = ImageState::NotChecked;
                }
            },
        ),
        scenario("crun_missing", ("crun", "crun_missing"), "install_crun", |f| {
            f.podman.crun = None;
            podman_info(f).oci_runtime = "runc".into();
        }),
        scenario(
            "subordinate_ids_missing",
            ("subordinate_ids", "subordinate_ids_missing"),
            "configure_subordinate_ids",
            |f| {
                podman_info(f).subordinate_uids = false;
                podman_info(f).subordinate_gids = false;
            },
        ),
        scenario(
            "cgroup_not_delegated",
            ("cgroup", "cgroup_not_delegated"),
            "delegate_cgroup_controllers",
            |f| podman_info(f).cgroup_controllers = vec!["memory".into(), "pids".into()],
        ),
        scenario("fuse_missing", ("fuse", "fuse_missing"), "enable_fuse", |f| {
            f.fuse = FuseFacts::Missing;
            f.storage.quota_probe = QuotaProbe::NotRun;
        }),
        scenario(
            "fuse_inaccessible",
            ("fuse", "fuse_inaccessible"),
            "allow_fuse_access",
            |f| {
                f.fuse = FuseFacts::Inaccessible("Permission denied (os error 13)".into());
                f.storage.quota_probe = QuotaProbe::NotRun;
            },
        ),
        scenario(
            "storage_unsupported",
            ("storage", "storage_unsupported"),
            "allow_user_namespace_fuse",
            |f| {
                f.storage.quota_probe =
                    QuotaProbe::Failed("Operation not permitted (os error 1)".into());
            },
        ),
        scenario(
            "state_dir_insecure",
            ("storage", "state_dir_insecure"),
            "secure_state_dir",
            |f| f.storage.state = StateDir::InsecureMode(0o755),
        ),
        scenario(
            "image_missing",
            ("image.node-shell", "image_missing"),
            "load_image",
            |f| f.images[0].state = ImageState::Missing,
        ),
        scenario(
            "image_archive_damaged",
            ("image.node-shell", "image_archive_damaged"),
            "install_matching_bundle",
            |f| {
                let archive = PathBuf::from(ROOT).join("images/node-shell.tar");
                f.images[0].state = ImageState::Missing;
                f.images[0].archive = Some(ArchiveFacts::Damaged(archive));
            },
        ),
        scenario(
            "image_lookup_failed",
            ("image.node-shell", "image_lookup_failed"),
            "inspect_podman",
            |f| {
                f.images[0].state = ImageState::LookupFailed("it did not answer in time".into());
                f.storage.quota_probe = QuotaProbe::NotRun;
            },
        ),
        Scenario {
            status: "ready_to_start",
            ..scenario(
                "optional_image_missing",
                ("image.rust-shell", "image_missing"),
                "start_daemon",
                |f| f.images[1].state = ImageState::Missing,
            )
        },
    ]
}

fn daemon_scenarios() -> Vec<Scenario> {
    vec![
        scenario(
            "socket_inaccessible",
            ("daemon", "socket_inaccessible"),
            "choose_socket_path",
            |f| f.socket = SocketState::Inaccessible("Permission denied (os error 13)".into()),
        ),
        scenario(
            "socket_path_too_long",
            ("daemon", "socket_path_too_long"),
            "choose_socket_path",
            |f| {
                f.socket_path = Some(format!("/run/user/1000/{}.sock", "s".repeat(100)).into());
                f.socket = SocketState::PathTooLong;
            },
        ),
        scenario(
            "socket_locked",
            ("daemon", "socket_locked"),
            "choose_socket_path",
            |f| f.socket = SocketState::Locked(4242),
        ),
        scenario(
            "daemon_incompatible",
            ("daemon", "daemon_incompatible"),
            "replace_daemon",
            |f| {
                let mut daemon = running("/opt/mitibox/bin/mitiboxd".into());
                daemon.answer = DaemonAnswer::Incompatible(
                    "incompatible protocol major version: client=1.0, server supports 2.0-0".into(),
                );
                f.socket = SocketState::Connected(daemon);
            },
        ),
    ]
}

fn fixture_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/doctor/v1")
}

#[test]
fn golden_reports_cover_every_documented_scenario() {
    let update = std::env::var_os("MITIBOX_UPDATE_FIXTURES").is_some();
    let mut expected_files = BTreeSet::new();
    for s in scenarios() {
        let text = serde_json::to_string_pretty(&evaluate(&s.facts)).unwrap();
        let report: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(report["status"], s.status, "{}", s.name);
        let check = report["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["id"] == s.check)
            .unwrap_or_else(|| panic!("{}: no check {}", s.name, s.check));
        assert_eq!(check["code"], s.code, "{}", s.name);
        assert_eq!(report["next_step"]["id"].as_str(), s.next_step, "{}", s.name);

        let file = format!("{}.json", s.name);
        let path = fixture_dir().join(&file);
        if update {
            std::fs::create_dir_all(fixture_dir()).unwrap();
            std::fs::write(&path, text + "\n").unwrap();
        }
        let golden: Value = serde_json::from_slice(
            &std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display())),
        )
        .unwrap();
        assert_eq!(report, golden, "{file} differs; see the module comment");
        expected_files.insert(file);
    }
    let actual: BTreeSet<String> = std::fs::read_dir(fixture_dir())
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    assert_eq!(actual, expected_files);
}

/// A front end shows one step per problem, so a blocking check without one would be a dead end.
#[test]
fn every_blocking_check_names_a_step() {
    for s in scenarios() {
        for check in evaluate(&s.facts).checks {
            assert!(
                !check.blocking || !check.steps.is_empty(),
                "{}: {} has no step",
                s.name,
                check.code
            );
        }
    }
}

#[test]
fn the_start_command_carries_every_choice_the_check_was_run_with() {
    let mut facts = prepared();
    facts.podman.requested = "/opt/podman".into();
    let step = evaluate(&facts).next_step.unwrap();
    let daemon = format!("{ROOT}/bin/mitiboxd");
    assert_eq!(
        step.argv.unwrap(),
        [
            daemon.as_str(),
            "--image",
            NODE_IMAGE,
            "--rust-image",
            RUST_IMAGE,
            "--podman-bin",
            "/opt/podman",
            "--state-dir",
            "/home/user/.local/share/mitibox",
            "--socket",
            "/run/user/1000/mitibox/mitiboxd.sock",
        ]
    );
}

/// `mitiboxd` reads the same variable and refuses to start without the image it names.
#[test]
fn a_requested_rust_image_is_no_longer_optional() {
    let mut facts = prepared();
    facts.images[1].requested = true;
    facts.images[1].state = ImageState::Missing;
    let report = serde_json::to_value(evaluate(&facts)).unwrap();
    assert_eq!(report["status"], "action_required");
    assert_eq!(report["next_step"]["id"], "provide_image");
}

/// The fake runtime answers like a real daemon but cannot run anything.
#[test]
fn a_test_daemon_is_not_a_working_installation() {
    let mut facts = prepared();
    let mut daemon = running(facts.binaries[1].path.clone());
    if let DaemonAnswer::Compatible { test_runtime, .. } = &mut daemon.answer {
        *test_runtime = true;
    }
    facts.socket = SocketState::Connected(daemon);
    let report = serde_json::to_value(evaluate(&facts)).unwrap();
    assert_eq!(report["status"], "action_required");
    assert_eq!(report["next_step"]["id"], "replace_daemon");
}
