use std::process::Command;
use std::sync::Arc;

use mitibox_daemon::{DaemonConfig, MitiBoxDaemon};
use mitibox_runtime::FakeRuntime;
use serde_json::Value;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_exercises_status_snapshot_and_lifecycle_against_fake_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("private/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::default_fake());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), runtime)
        .await
        .unwrap();

    let bin = env!("CARGO_BIN_EXE_mitibox");
    let sock_str = daemon.socket_path().to_str().unwrap().to_string();

    // 1. status --json
    let out = Command::new(bin)
        .args(["--socket", &sock_str, "--json", "status"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "status failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let status_json: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(status_json["runtime"]["ready"], true);
    assert_eq!(status_json["runtime"]["is_test_runtime"], true);
    assert_eq!(status_json["protocol_version"]["major"], 1);

    // 2. snapshot import --from-dir
    let project_dir = tempfile::tempdir().unwrap();
    std::fs::write(
        project_dir.path().join("server.js"),
        b"console.log('port 3000');\n",
    )
    .unwrap();
    let snap_out = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "snapshot",
            "import",
            project_dir.path().to_str().unwrap(),
            "--from-dir",
            "--op-id",
            "op_cli_snap_1",
        ])
        .output()
        .unwrap();
    assert!(
        snap_out.status.success(),
        "snapshot import failed: {}",
        String::from_utf8_lossy(&snap_out.stderr)
    );
    let snap_json: Value = serde_json::from_slice(&snap_out.stdout).unwrap();
    let snap_id = snap_json["snapshot"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(snap_id.starts_with("snap_"));

    // 3. env create + start + services + stop + delete
    let create_out = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "env",
            "create",
            "--snapshot",
            &snap_id,
            "--name",
            "demo-a",
            "--service",
            "web:3000",
            "--op-id",
            "op_cli_create_1",
        ])
        .output()
        .unwrap();
    assert!(
        create_out.status.success(),
        "env create failed: {}",
        String::from_utf8_lossy(&create_out.stderr)
    );
    let create_json: Value = serde_json::from_slice(&create_out.stdout).unwrap();
    let env_id = create_json["environment"]["env_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(env_id.starts_with("env_"));

    let start_out = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "env",
            "start",
            &env_id,
            "--op-id",
            "op_cli_start_1",
        ])
        .output()
        .unwrap();
    assert!(start_out.status.success());

    let svc_out = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "services",
            &env_id,
            "--generation",
            "1",
        ])
        .output()
        .unwrap();
    assert!(svc_out.status.success());
    let svc_json: Value = serde_json::from_slice(&svc_out.stdout).unwrap();
    assert_eq!(svc_json[0]["internal_port"], 3000);

    let stop_out = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "env",
            "stop",
            &env_id,
            "--generation",
            "1",
            "--op-id",
            "op_cli_stop_1",
        ])
        .output()
        .unwrap();
    assert!(stop_out.status.success());

    let del_out = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "env",
            "delete",
            &env_id,
            "--confirm",
            &env_id,
            "--generation",
            "1",
            "--op-id",
            "op_cli_delete_1",
        ])
        .output()
        .unwrap();
    assert!(del_out.status.success());

    daemon.shutdown().await;
}
