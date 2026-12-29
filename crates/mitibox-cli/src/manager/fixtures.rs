//! Launcher examples. Regenerate with MITIBOX_UPDATE_FIXTURES=1 cargo test -p mitibox-cli manager::fixtures.
use std::{fs, path::Path};

use super::probe::{Observation, State};
use super::report::{Plan, Report};
use super::rust::RustAccess;
use super::store::Release;
use super::{Action, Mode};

fn compare(name: &str, report: &Report) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/daemon/v1");
    let file = dir.join(format!("{name}.json"));
    let text = serde_json::to_string_pretty(report).unwrap() + "\n";
    if std::env::var_os("MITIBOX_UPDATE_FIXTURES").is_some() {
        fs::create_dir_all(dir).unwrap();
        fs::write(&file, &text).unwrap();
    }
    assert_eq!(text, fs::read_to_string(file).unwrap(), "{name}");
}

fn release(hex: &str) -> Release {
    Release {
        version: "0.1.0".into(),
        build: format!("0.1.0-{}", hex.repeat(12)),
        image: format!("localhost/mitibox-node-shell@sha256:{}", hex.repeat(64)),
        digest: hex.repeat(64),
    }
}

fn plan() -> Plan {
    Plan {
        prefix: "/home/user/.local".into(),
        state_dir: "/home/user/.local/share/mitibox".into(),
        socket: "/run/user/1000/mitibox/mitiboxd.sock".into(),
        unit: None,
        mode: Mode::Manual,
        enable_at_login: false,
        downloads: vec![],
        bundle: None,
        archive: None,
        installed: Some(release("a")),
        target: None,
        install: false,
        start: false,
        stop: false,
        disconnect_sessions: false,
        recover_update: false,
        rust: None,
        target_rust: None,
    }
}

fn observed(state: State, detail: Option<&str>) -> Observation {
    let ready = matches!(state, State::Healthy | State::External);
    Observation {
        state,
        pid: matches!(state, State::Healthy | State::External | State::Starting).then_some(1234),
        runtime_ready: ready,
        running_environments: ready.then_some(2),
        detail: detail.map(String::from),
    }
}

#[test]
fn launcher_status_states() {
    for (name, state, detail) in [
        ("healthy", State::Healthy, None),
        ("stopped", State::Stopped, Some("No daemon is listening")),
        (
            "starting",
            State::Starting,
            Some("Waiting for runtime preflight"),
        ),
        (
            "incompatible",
            State::Incompatible,
            Some("incompatible protocol major version"),
        ),
        (
            "external",
            State::External,
            Some("Another daemon is listening. Manage it from its own installation."),
        ),
        (
            "conflict",
            State::Conflict,
            Some("Another file occupies the socket path"),
        ),
    ] {
        let mut report = Report::new(Action::Status);
        let mut p = plan();
        if state == State::External {
            p.installed = None;
        }
        report.plan = Some(p);
        report.observation = observed(state, detail);
        compare(name, &report);
    }
}

#[test]
fn launcher_previews_and_recovery() {
    let mut setup = Report::new(Action::Setup);
    setup.observation = observed(State::Stopped, Some("No daemon is listening"));
    setup.plan = Some(Plan {
        installed: None,
        target: Some(release("a")),
        mode: Mode::Systemd,
        unit: Some("/home/user/.config/systemd/user/mitibox.service".into()),
        enable_at_login: true,
        bundle: Some("/home/user/bundle".into()),
        archive: Some("/home/user/bundle/images/node-shell.tar".into()),
        install: true,
        start: true,
        ..plan()
    });
    setup.preview(&"0".repeat(32)).unwrap();
    compare("setup_preview", &setup);
    let mut rust = Report::new(Action::Rust);
    rust.observation = observed(State::Healthy, None);
    rust.plan = Some(Plan {
        target: Some(release("a")),
        start: true,
        stop: true,
        disconnect_sessions: true,
        target_rust: Some(RustAccess {
            image: format!("localhost/mitibox-rust-shell@sha256:{}", "c".repeat(64)),
            projects: ["demo-app".into()].into(),
            forge_projects: ["demo-app".into()].into(),
            cache_limits: [("demo-app".into(), 8 << 30)].into(),
        }),
        ..plan()
    });
    rust.preview(&"2".repeat(32)).unwrap();
    compare("rust_preview", &rust);
    let mut update = Report::new(Action::Update);
    update.observation = observed(State::Healthy, None);
    update.plan = Some(Plan {
        target: Some(release("b")),
        bundle: Some("/home/user/update".into()),
        install: true,
        start: true,
        stop: true,
        disconnect_sessions: true,
        ..plan()
    });
    update.preview(&"1".repeat(32)).unwrap();
    compare("update_preview", &update);
    update.approval = None;
    update.outcome = "rolled_back";
    update.observation.pid = Some(5678);
    update.error = Some("Daemon did not become ready: wrong process".into());
    compare("rolled_back", &update);
}
