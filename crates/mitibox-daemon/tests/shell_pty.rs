use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use mitibox_client::{ClientError, MitiBoxClient, ShellEvent, ShellSession, ShellSessionConfig};
use mitibox_daemon::{DaemonConfig, MitiBoxDaemon, ShellLimits};
use mitibox_protocol::{
    Capability, CreateEnvironmentRequest, EnvironmentId, ErrorCode, OpenShellRequest, OperationId,
    ResourceProfile, RunGeneration, ShellCloseReason, ShellMode, ShellSignal, SnapshotFormat,
};
use mitibox_runtime::{FakeRuntime, FakeRuntimeConfig, UstarBuilder};
use serde_json::Value;
use tokio::time::{timeout, Instant};

fn load_fixture() -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("fixtures/protocol/v1/shell_pty_sessions.json");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", path.display()));
    serde_json::from_str(&raw).expect("valid shell fixture JSON")
}

fn build_sample_archive() -> Vec<u8> {
    let mut builder = UstarBuilder::new();
    builder.add_file("app.txt", 0o644, b"hello\n").unwrap();
    builder.finish()
}

fn make_open_req(
    env_id: EnvironmentId,
    generation: RunGeneration,
    shell_id: Option<mitibox_protocol::ShellId>,
    mode: ShellMode,
    cols: u16,
    rows: u16,
    replay_bytes: u32,
) -> OpenShellRequest {
    OpenShellRequest {
        env_id,
        expected_generation: generation,
        shell_id,
        mode,
        cols,
        rows,
        replay_bytes,
    }
}

async fn setup_running_env(
    client: &mut MitiBoxClient,
    tag: &str,
    max_shells: u16,
) -> (EnvironmentId, RunGeneration) {
    let archive = build_sample_archive();
    let snap = client
        .import_snapshot(
            OperationId::parse(format!("op_snap_{tag}")).unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();
    let env = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse(format!("op_create_{tag}")).unwrap(),
            snapshot_id: snap.snapshot.snapshot_id,
            name: Some(format!("env-{tag}")),
            resources: ResourceProfile {
                max_shells,
                ..ResourceProfile::default()
            },
            declared_services: Vec::new(),
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    let started = client
        .start_environment(
            OperationId::parse(format!("op_start_{tag}")).unwrap(),
            env.env_id.clone(),
        )
        .await
        .unwrap()
        .environment;
    (started.env_id, started.run_generation)
}

async fn read_until_contains(session: &mut ShellSession, needle: &str, max_wait: Duration) -> String {
    let deadline = Instant::now() + max_wait;
    let mut acc = Vec::new();
    loop {
        let text = String::from_utf8_lossy(&acc);
        if text.contains(needle) {
            return text.into_owned();
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            panic!("timed out waiting for {needle:?}; collected output:\n{text}");
        }
        match timeout(remaining, session.next_event()).await {
            Ok(Ok(Some(ShellEvent::Output(bytes)))) => acc.extend_from_slice(&bytes),
            Ok(Ok(Some(ShellEvent::Closed(reason)))) => {
                panic!(
                    "shell closed ({reason:?}) before seeing {needle:?}; collected:\n{}",
                    String::from_utf8_lossy(&acc)
                );
            }
            Ok(Ok(None)) => {
                panic!(
                    "shell stream ended before seeing {needle:?}; collected:\n{}",
                    String::from_utf8_lossy(&acc)
                );
            }
            Ok(Err(e)) => {
                panic!(
                    "shell error ({e}) before seeing {needle:?}; collected:\n{}",
                    String::from_utf8_lossy(&acc)
                );
            }
            Err(_) => {
                panic!(
                    "timed out waiting for {needle:?}; collected output:\n{}",
                    String::from_utf8_lossy(&acc)
                );
            }
        }
    }
}

async fn read_until_closed(
    session: &mut ShellSession,
    max_wait: Duration,
) -> (Vec<u8>, ShellCloseReason) {
    let deadline = Instant::now() + max_wait;
    let mut acc = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            panic!("timed out waiting for shell close; collected {} bytes", acc.len());
        }
        match timeout(remaining, session.next_event()).await {
            Ok(Ok(Some(ShellEvent::Output(bytes)))) => acc.extend_from_slice(&bytes),
            Ok(Ok(Some(ShellEvent::Closed(reason)))) => return (acc, reason),
            Ok(Ok(None)) => panic!("stream ended without ShellEvent::Closed"),
            Ok(Err(e)) => panic!("unexpected error waiting for close: {e}"),
            Err(_) => panic!("timed out waiting for close; collected {} bytes", acc.len()),
        }
    }
}

fn scan_dir_for_needle(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut hits = Vec::new();
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir() {
                hits.extend(scan_dir_for_needle(&p, needle));
            } else if let Ok(bytes) = std::fs::read(&p) {
                if bytes.windows(needle.len()).any(|w| w == needle) {
                    hits.push(p);
                }
            }
        }
    }
    hits
}

fn assert_api_code(err: ClientError, expected: ErrorCode) {
    match err {
        ClientError::Api(api) => assert_eq!(api.code, expected, "unexpected api error: {api}"),
        other => panic!("expected Api({expected:?}), got {other:?}"),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shell_utf8_resize_interactive_interrupt_exit_and_wire_safety() {
    let fixture = load_fixture();
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("private/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::with_shell_attach());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), runtime.clone())
        .await
        .unwrap();

    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert!(client.supports(Capability::ShellAttachV1));
    let (env_id, gen) = setup_running_env(&mut client, "basic", 4).await;

    // Invalid dimensions rejected.
    for case in fixture["invalid_dimensions"].as_array().unwrap() {
        let cols = case["cols"].as_u64().unwrap() as u16;
        let rows = case["rows"].as_u64().unwrap() as u16;
        let err = client
            .attach_shell(make_open_req(
                env_id.clone(),
                gen,
                None,
                ShellMode::ReadWrite,
                cols,
                rows,
                0,
            ))
            .await
            .err()
            .expect("invalid dimensions must fail");
        assert_api_code(err, ErrorCode::InvalidRequest);
    }

    let mut sh = client
        .attach_shell(make_open_req(
            env_id.clone(),
            gen,
            None,
            ShellMode::ReadWrite,
            80,
            24,
            0,
        ))
        .await
        .unwrap();
    let detail = client.inspect_environment(env_id.clone()).await.unwrap();
    assert_eq!(detail.active_shells, 1);

    let detail_json = serde_json::to_string(&detail).unwrap();
    for forbidden in fixture["forbidden_wire_substrings"].as_array().unwrap() {
        let needle = forbidden.as_str().unwrap();
        assert!(!detail_json.contains(needle), "wire detail leaked {needle}");
    }

    // Prompt & working directory.
    read_until_contains(&mut sh, "$ ", Duration::from_secs(2)).await;
    sh.write(b"pwd\n").await.unwrap();
    read_until_contains(&mut sh, "/workspace\r\n$ ", Duration::from_secs(2)).await;

    // Full UTF-8 round-trip.
    for sample in fixture["utf8_samples"].as_array().unwrap() {
        let text = sample.as_str().unwrap();
        sh.write(format!("echo {text}\n").as_bytes()).await.unwrap();
        let out = read_until_contains(&mut sh, &format!("\r\n{text}\r\n$ "), Duration::from_secs(2)).await;
        assert!(out.contains(text));
    }

    // Initial size & resize notification.
    sh.write(b"size\n").await.unwrap();
    read_until_contains(&mut sh, "80x24", Duration::from_secs(2)).await;
    sh.write(b"watch-resize\n").await.unwrap();
    read_until_contains(&mut sh, "WATCHING:80x24", Duration::from_secs(2)).await;
    sh.resize(132, 45).await.unwrap();
    read_until_contains(&mut sh, "RESIZED:132x45", Duration::from_secs(2)).await;
    sh.write(b"\x03").await.unwrap();
    read_until_contains(&mut sh, "^C\r\n$ ", Duration::from_secs(2)).await;

    // Interactive program + Ctrl-C and SignalShell::Interrupt.
    sh.write(b"repl\n").await.unwrap();
    read_until_contains(&mut sh, "REPL_READY", Duration::from_secs(2)).await;
    sh.write(b"hello-repl\n").await.unwrap();
    read_until_contains(&mut sh, "> hello-repl", Duration::from_secs(2)).await;
    sh.interrupt().await.unwrap();
    read_until_contains(&mut sh, "INTERRUPTED\r\n$ ", Duration::from_secs(2)).await;

    // Exit status propagation.
    sh.write(b"exit 42\n").await.unwrap();
    let (_, reason) = read_until_closed(&mut sh, Duration::from_secs(2)).await;
    assert_eq!(reason, ShellCloseReason::Exited { code: 42 });

    // Signaled exit propagation.
    let mut sh2 = client
        .attach_shell(make_open_req(
            env_id.clone(),
            gen,
            None,
            ShellMode::ReadWrite,
            80,
            24,
            0,
        ))
        .await
        .unwrap();
    read_until_contains(&mut sh2, "$ ", Duration::from_secs(2)).await;
    sh2.write(b"kill 9\n").await.unwrap();
    let (_, reason2) = read_until_closed(&mut sh2, Duration::from_secs(2)).await;
    assert_eq!(reason2, ShellCloseReason::Signaled { signal: 9 });

    // Active shells cleaned up.
    tokio::time::sleep(Duration::from_millis(50)).await;
    let detail_after = client.inspect_environment(env_id).await.unwrap();
    assert_eq!(detail_after.active_shells, 0);
    assert_eq!(runtime.active_pty_count(), 0);

    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shell_contention_single_writer_readonly_observers_and_handoff() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("private/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::with_shell_attach());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), runtime.clone())
        .await
        .unwrap();

    let mut c1 = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let mut c2 = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let mut c3 = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();

    let (env_id, gen) = setup_running_env(&mut c1, "contention", 4).await;

    let mut writer = c1
        .attach_shell(make_open_req(
            env_id.clone(),
            gen,
            None,
            ShellMode::ReadWrite,
            80,
            24,
            0,
        ))
        .await
        .unwrap();
    let sh_id = writer.shell_id().clone();
    read_until_contains(&mut writer, "$ ", Duration::from_secs(2)).await;

    // Second ReadWrite writer is rejected with WriterConflict.
    let err = c2
        .attach_shell(make_open_req(
            env_id.clone(),
            gen,
            Some(sh_id.clone()),
            ShellMode::ReadWrite,
            80,
            24,
            0,
        ))
        .await
        .err()
        .expect("second writer must fail");
    assert_api_code(err, ErrorCode::WriterConflict);

    // Multiple ReadOnly observers succeed and observe live output.
    let mut ro1 = c2
        .attach_shell(make_open_req(
            env_id.clone(),
            gen,
            Some(sh_id.clone()),
            ShellMode::ReadOnly,
            80,
            24,
            1024,
        ))
        .await
        .unwrap();
    let mut ro2 = c3
        .attach_shell(make_open_req(
            env_id.clone(),
            gen,
            Some(sh_id.clone()),
            ShellMode::ReadOnly,
            80,
            24,
            1024,
        ))
        .await
        .unwrap();

    // Local ReadOnly guards reject write.
    assert_api_code(
        ro1.write(b"evil\n").await.unwrap_err(),
        ErrorCode::WriterConflict,
    );
    // Daemon rejects resize/signal from non-writer ReadOnly observer.
    assert_api_code(
        ro1.resize(100, 30).await.unwrap_err(),
        ErrorCode::WriterConflict,
    );
    assert_api_code(
        ro1.signal(ShellSignal::Interrupt).await.unwrap_err(),
        ErrorCode::WriterConflict,
    );

    writer.write(b"echo OBSERVER_SEES_THIS\n").await.unwrap();
    read_until_contains(&mut ro1, "OBSERVER_SEES_THIS", Duration::from_secs(2)).await;
    read_until_contains(&mut ro2, "OBSERVER_SEES_THIS", Duration::from_secs(2)).await;

    // Daemon-side enforcement: raw StreamData frame on ReadOnly stream is rejected and reset.
    ro1.write_raw_frame(b"echo BYPASS_ATTEMPT\n").await.unwrap();
    let (_, ro1_close) = read_until_closed(&mut ro1, Duration::from_secs(2)).await;
    assert_eq!(ro1_close, ShellCloseReason::Cancelled);

    // Explicit writer detach hands write ownership cleanly to c2.
    writer.detach().await.unwrap();
    let mut writer2 = c2
        .attach_shell(make_open_req(
            env_id.clone(),
            gen,
            Some(sh_id.clone()),
            ShellMode::ReadWrite,
            90,
            28,
            4096,
        ))
        .await
        .unwrap();
    writer2.write(b"echo HANDOFF_OK\n").await.unwrap();
    read_until_contains(&mut writer2, "HANDOFF_OK", Duration::from_secs(2)).await;
    read_until_contains(&mut ro2, "HANDOFF_OK", Duration::from_secs(2)).await;

    // Abruptly dropping writer2's client frees write ownership for c3.
    drop(writer2);
    drop(c2);
    tokio::time::sleep(Duration::from_millis(50)).await;

    let writer3 = c3
        .attach_shell(make_open_req(
            env_id.clone(),
            gen,
            Some(sh_id.clone()),
            ShellMode::ReadWrite,
            80,
            24,
            1024,
        ))
        .await
        .unwrap();
    writer3.close().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(runtime.active_pty_count(), 0);

    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shell_disconnect_keeps_server_running_bounded_replay_and_utf8_cut_safety() {
    let fixture = load_fixture();
    let replay_cap = fixture["replay_limits"]["small_buffer_bytes"].as_u64().unwrap() as usize;
    let flood_bytes = fixture["replay_limits"]["flood_bytes"].as_u64().unwrap() as usize;

    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("private/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::with_shell_attach());
    let mut cfg = DaemonConfig::new(&sock);
    cfg.shell_limits = ShellLimits {
        max_replay_buffer_bytes: replay_cap,
        ..ShellLimits::default()
    };
    let daemon = MitiBoxDaemon::start(cfg, runtime.clone()).await.unwrap();

    let mut c1 = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let (env_id, gen) = setup_running_env(&mut c1, "replay", 4).await;

    // Shell 1 starts a background server and emits UTF-8 output.
    let mut sh1 = c1
        .attach_shell(make_open_req(
            env_id.clone(),
            gen,
            None,
            ShellMode::ReadWrite,
            80,
            24,
            0,
        ))
        .await
        .unwrap();
    let sh1_id = sh1.shell_id().clone();
    read_until_contains(&mut sh1, "$ ", Duration::from_secs(2)).await;
    sh1.write(b"server start api\n").await.unwrap();
    read_until_contains(&mut sh1, "SERVER_STARTED:api", Duration::from_secs(2)).await;

    // Abruptly disconnect c1 without closing the shell.
    drop(sh1);
    drop(c1);
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(runtime.simulated_servers(&env_id, gen), vec!["api".to_string()]);

    // Shell 2 on c2 sees the server still running.
    let mut c2 = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let mut sh2 = c2
        .attach_shell(make_open_req(
            env_id.clone(),
            gen,
            None,
            ShellMode::ReadWrite,
            80,
            24,
            0,
        ))
        .await
        .unwrap();
    read_until_contains(&mut sh2, "$ ", Duration::from_secs(2)).await;
    sh2.write(b"server list\n").await.unwrap();
    read_until_contains(&mut sh2, "SERVERS:api", Duration::from_secs(2)).await;

    // Reconnect to sh1 with full replay (not truncated yet).
    let mut sh1_re = c2
        .attach_shell(make_open_req(
            env_id.clone(),
            gen,
            Some(sh1_id.clone()),
            ShellMode::ReadWrite,
            80,
            24,
            4096,
        ))
        .await
        .unwrap();
    assert!(!sh1_re.replay_truncated());
    read_until_contains(&mut sh1_re, "SERVER_STARTED:api", Duration::from_secs(2)).await;

    // Flood beyond replay_cap with multibyte UTF-8 at tail, detach, and reconnect.
    sh1_re
        .write(format!("flood {flood_bytes}\n").as_bytes())
        .await
        .unwrap();
    read_until_contains(&mut sh1_re, "$ ", Duration::from_secs(3)).await;
    sh1_re.write("echo café 🚀 日本語\n".as_bytes()).await.unwrap();
    read_until_contains(&mut sh1_re, "café 🚀 日本語", Duration::from_secs(2)).await;
    sh1_re.detach().await.unwrap();

    // Small replay cut must report replay_truncated == true AND start on valid UTF-8 boundary.
    let mut sh1_trunc = c2
        .attach_shell(make_open_req(
            env_id.clone(),
            gen,
            Some(sh1_id.clone()),
            ShellMode::ReadWrite,
            80,
            24,
            64,
        ))
        .await
        .unwrap();
    assert!(sh1_trunc.replay_truncated());
    match timeout(Duration::from_secs(2), sh1_trunc.next_event()).await {
        Ok(Ok(Some(ShellEvent::Output(bytes)))) => {
            assert!(
                std::str::from_utf8(&bytes).is_ok(),
                "truncated replay started with invalid UTF-8: {bytes:?}"
            );
        }
        other => panic!("expected replay output event, got {other:?}"),
    }

    // Uncertain input is never replayed on reconnect: writing after closing fails and never appears.
    sh1_trunc.write(b"exit 0\n").await.unwrap();
    let (_, reason) = read_until_closed(&mut sh1_trunc, Duration::from_secs(2)).await;
    assert_eq!(reason, ShellCloseReason::Exited { code: 0 });
    assert!(sh1_trunc.write(b"SHOULD_NEVER_REPLAY\n").await.is_err());

    sh2.close().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(runtime.active_pty_count(), 0);
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shell_stale_generation_cross_env_stop_invalidation_and_lost_shell() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("private/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::with_shell_attach());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), runtime.clone())
        .await
        .unwrap();

    let mut c = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let (env_a, gen_a1) = setup_running_env(&mut c, "env_a", 4).await;
    let (env_b, gen_b1) = setup_running_env(&mut c, "env_b", 4).await;

    let mut sh_a = c
        .attach_shell(make_open_req(
            env_a.clone(),
            gen_a1,
            None,
            ShellMode::ReadWrite,
            80,
            24,
            0,
        ))
        .await
        .unwrap();
    let sh_a_id = sh_a.shell_id().clone();
    read_until_contains(&mut sh_a, "$ ", Duration::from_secs(2)).await;

    // Cross-environment attach, resize, signal, detach, and close must fail.
    assert_api_code(
        c.attach_shell(make_open_req(
            env_b.clone(),
            gen_b1,
            Some(sh_a_id.clone()),
            ShellMode::ReadOnly,
            80,
            24,
            0,
        ))
        .await
        .err()
        .unwrap(),
        ErrorCode::NotFound,
    );
    assert_api_code(
        c.resize_shell(env_b.clone(), gen_b1, sh_a_id.clone(), 90, 30)
            .await
            .unwrap_err(),
        ErrorCode::NotFound,
    );
    assert_api_code(
        c.signal_shell(env_b.clone(), gen_b1, sh_a_id.clone(), ShellSignal::Interrupt)
            .await
            .unwrap_err(),
        ErrorCode::NotFound,
    );
    assert_api_code(
        c.detach_shell(env_b.clone(), gen_b1, sh_a_id.clone())
            .await
            .unwrap_err(),
        ErrorCode::NotFound,
    );
    assert_api_code(
        c.close_shell(env_b.clone(), gen_b1, sh_a_id.clone())
            .await
            .unwrap_err(),
        ErrorCode::NotFound,
    );

    // Forced PTY loss notifies attached client and tombstones shell instead of replacing it.
    let mut sh_loss = c
        .attach_shell(make_open_req(
            env_b.clone(),
            gen_b1,
            None,
            ShellMode::ReadWrite,
            80,
            24,
            0,
        ))
        .await
        .unwrap();
    let sh_loss_id = sh_loss.shell_id().clone();
    read_until_contains(&mut sh_loss, "$ ", Duration::from_secs(2)).await;
    runtime.force_lose_all_ptys(&env_b);
    let (_, loss_reason) = read_until_closed(&mut sh_loss, Duration::from_secs(2)).await;
    assert_eq!(loss_reason, ShellCloseReason::ShellLost);
    assert_api_code(
        c.attach_shell(make_open_req(
            env_b.clone(),
            gen_b1,
            Some(sh_loss_id.clone()),
            ShellMode::ReadWrite,
            80,
            24,
            0,
        ))
        .await
        .err()
        .unwrap(),
        ErrorCode::ShellLost,
    );
    assert_api_code(
        c.resize_shell(env_b.clone(), gen_b1, sh_loss_id, 100, 30)
            .await
            .unwrap_err(),
        ErrorCode::ShellLost,
    );

    // Stop invalidates active shell immediately with EnvironmentStopped.
    c.stop_environment(
        OperationId::parse("op_stop_a1").unwrap(),
        env_a.clone(),
        Some(gen_a1),
    )
    .await
    .unwrap();
    let (_, stop_reason) = read_until_closed(&mut sh_a, Duration::from_secs(2)).await;
    assert_eq!(stop_reason, ShellCloseReason::EnvironmentStopped);

    // Resume to gen 2: stale gen 1 and gen-1 shell_id are rejected.
    let resumed = c
        .resume_environment(OperationId::parse("op_resume_a2").unwrap(), env_a.clone())
        .await
        .unwrap()
        .environment;
    assert_eq!(resumed.run_generation, RunGeneration::new(2));
    assert_api_code(
        c.attach_shell(make_open_req(
            env_a.clone(),
            gen_a1,
            None,
            ShellMode::ReadWrite,
            80,
            24,
            0,
        ))
        .await
        .err()
        .unwrap(),
        ErrorCode::StaleGeneration,
    );
    assert_api_code(
        c.attach_shell(make_open_req(
            env_a.clone(),
            resumed.run_generation,
            Some(sh_a_id),
            ShellMode::ReadWrite,
            80,
            24,
            0,
        ))
        .await
        .err()
        .unwrap(),
        ErrorCode::NotFound,
    );

    assert_eq!(runtime.active_pty_count(), 0);
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shell_limits_slow_reader_backpressure_and_no_terminal_contents_in_durable_state() {
    let fixture = load_fixture();
    let secret = fixture["secret_sentinel"].as_str().unwrap();

    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    std::fs::create_dir(&state_dir).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    }
    let sock = dir.path().join("private/mitiboxd.sock");

    let mut rt_cfg = FakeRuntimeConfig::with_shell_attach();
    rt_cfg.limits.default_stream_window_bytes = 4096;
    let runtime = Arc::new(FakeRuntime::new(rt_cfg));

    let mut d_cfg = DaemonConfig::new(&sock);
    d_cfg.state_dir = Some(state_dir.clone());
    d_cfg.shell_limits = ShellLimits {
        max_total_shells: 3,
        max_attachments_per_shell: 3,
        max_replay_buffer_bytes: 16 * 1024,
        max_slow_reader_buffer_bytes: 256 * 1024,
        slow_reader_stall_timeout: Duration::from_millis(250),
        max_tombstones_per_env: 16,
    };
    let daemon = MitiBoxDaemon::start(d_cfg, runtime.clone()).await.unwrap();

    let mut c1 = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let mut c2 = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let mut c3 = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let mut c4 = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();

    let (env_id, gen) = setup_running_env(&mut c1, "limits", 2).await;

    // Enforce per-environment max_shells = 2.
    let mut s1 = c1
        .attach_shell(make_open_req(
            env_id.clone(),
            gen,
            None,
            ShellMode::ReadWrite,
            80,
            24,
            0,
        ))
        .await
        .unwrap();
    let sh_id = s1.shell_id().clone();
    let s2 = c2
        .attach_shell(make_open_req(
            env_id.clone(),
            gen,
            None,
            ShellMode::ReadWrite,
            80,
            24,
            0,
        ))
        .await
        .unwrap();
    assert_api_code(
        c3.attach_shell(make_open_req(
            env_id.clone(),
            gen,
            None,
            ShellMode::ReadWrite,
            80,
            24,
            0,
        ))
        .await
        .err()
        .unwrap(),
        ErrorCode::ResourceLimitExceeded,
    );
    s2.close().await.unwrap();

    // Enforce max_attachments_per_shell = 3 (s1 + slow_ro + fast_ro).
    let mut slow_ro = c2
        .attach_shell_with_config(
            make_open_req(
                env_id.clone(),
                gen,
                Some(sh_id.clone()),
                ShellMode::ReadOnly,
                80,
                24,
                0,
            ),
            ShellSessionConfig {
                auto_window_update: false,
                window_update_threshold_bytes: None,
            },
        )
        .await
        .unwrap();
    let mut fast_ro = c3
        .attach_shell(make_open_req(
            env_id.clone(),
            gen,
            Some(sh_id.clone()),
            ShellMode::ReadOnly,
            80,
            24,
            0,
        ))
        .await
        .unwrap();
    assert_api_code(
        c4.attach_shell(make_open_req(
            env_id.clone(),
            gen,
            Some(sh_id.clone()),
            ShellMode::ReadOnly,
            80,
            24,
            0,
        ))
        .await
        .err()
        .unwrap(),
        ErrorCode::ResourceLimitExceeded,
    );

    // Send secret sentinel + flood output: slow_ro is dropped with SlowReaderDropped while s1 and fast_ro continue.
    read_until_contains(&mut s1, "$ ", Duration::from_secs(2)).await;
    s1.write(format!("echo {secret}\n").as_bytes()).await.unwrap();
    read_until_contains(&mut s1, &format!("\r\n{secret}\r\n$ "), Duration::from_secs(2)).await;
    read_until_contains(&mut fast_ro, &format!("\r\n{secret}\r\n$ "), Duration::from_secs(2)).await;

    s1.write(b"flood 65536\n").await.unwrap();
    tokio::join!(
        read_until_contains(&mut s1, "$ ", Duration::from_secs(3)),
        read_until_contains(&mut fast_ro, "$ ", Duration::from_secs(3)),
    );
    let (_, slow_reason) = read_until_closed(&mut slow_ro, Duration::from_secs(3)).await;
    assert_eq!(slow_reason, ShellCloseReason::SlowReaderDropped);

    // Slow writer drops and frees writer lock for another client while fast_ro keeps reading.
    s1.set_auto_window_update(false);
    s1.write(b"flood 65536\n").await.unwrap();
    let (_, (_, s1_reason)) = tokio::join!(
        read_until_contains(&mut fast_ro, "$ ", Duration::from_secs(3)),
        read_until_closed(&mut s1, Duration::from_secs(3)),
    );
    assert_eq!(s1_reason, ShellCloseReason::SlowReaderDropped);

    let mut takeover = c4
        .attach_shell(make_open_req(
            env_id.clone(),
            gen,
            Some(sh_id),
            ShellMode::ReadWrite,
            80,
            24,
            0,
        ))
        .await
        .unwrap();
    takeover.write(b"echo AFTER_BACKPRESSURE\n").await.unwrap();
    read_until_contains(&mut takeover, "AFTER_BACKPRESSURE", Duration::from_secs(2)).await;
    read_until_contains(&mut fast_ro, "AFTER_BACKPRESSURE", Duration::from_secs(2)).await;

    // Verify inbound StreamWindowUpdate replenishment handles > default_stream_window_bytes (4096).
    let big_input = format!("echo {}\n", "A".repeat(10 * 1024));
    takeover.write(big_input.as_bytes()).await.unwrap();
    tokio::join!(
        read_until_contains(&mut takeover, "$ ", Duration::from_secs(3)),
        read_until_contains(&mut fast_ro, "$ ", Duration::from_secs(3)),
    );
    takeover.write(b"echo INBOUND_WINDOW_OK\n").await.unwrap();
    read_until_contains(&mut takeover, "INBOUND_WINDOW_OK", Duration::from_secs(2)).await;
    read_until_contains(&mut fast_ro, "INBOUND_WINDOW_OK", Duration::from_secs(2)).await;

    takeover.close().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    c1.stop_environment(OperationId::parse("op_stop_limits").unwrap(), env_id, Some(gen))
        .await
        .unwrap();
    assert_eq!(runtime.active_pty_count(), 0);
    daemon.shutdown().await;

    // Verify terminal contents (secret sentinel) NEVER appeared in any durable state/log file.
    let hits = scan_dir_for_needle(&state_dir, secret.as_bytes());
    assert!(
        hits.is_empty(),
        "secret terminal content leaked into durable state files: {hits:?}"
    );
}
