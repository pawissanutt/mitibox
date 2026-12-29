use std::io::{Read, Write};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::process::{Command, Stdio};
use std::sync::Arc;

use mitibox_daemon::{DaemonConfig, MitiBoxDaemon};
use mitibox_protocol::{Capability, EnvironmentId};
use mitibox_runtime::{FakeRuntime, FakeRuntimeConfig, FakeServiceHandler};
use serde_json::Value;

fn mitibox_bin() -> &'static str {
    env!("CARGO_BIN_EXE_mitibox")
}

#[test]
fn cli_help_and_actionable_errors_work_without_daemon() {
    let bin = mitibox_bin();

    for args in [
        vec!["--help"],
        vec!["env", "--help"],
        vec!["shell", "--help"],
        vec!["service", "--help"],
    ] {
        let out = Command::new(bin).args(&args).output().unwrap();
        assert!(
            out.status.success(),
            "`mitibox {:?}` failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(!stdout.trim().is_empty());
    }

    // Connecting to a missing socket yields an actionable error with a hint.
    let tmp = tempfile::tempdir().unwrap();
    let missing_sock = tmp.path().join("does-not-exist.sock");
    let out = Command::new(bin)
        .args(["--socket", missing_sock.to_str().unwrap(), "status"])
        .output()
        .unwrap();
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("hint:") && stderr.contains("mitiboxd"),
        "expected actionable connect hint, got: {stderr}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_exercises_status_snapshot_and_lifecycle_against_fake_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("private/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::default_fake());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), runtime)
        .await
        .unwrap();

    let bin = mitibox_bin();
    let sock_str = daemon.socket_path().to_str().unwrap().to_string();

    // 1. status --json & capabilities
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

    let caps_out = Command::new(bin)
        .args(["--socket", &sock_str, "capabilities"])
        .output()
        .unwrap();
    assert!(caps_out.status.success());
    assert!(String::from_utf8_lossy(&caps_out.stdout).contains("lifecycle_v1"));

    // 2. snapshot import --from-dir AND env create --from-dir (no host mount)
    let project_dir = tempfile::tempdir().unwrap();
    let original_bytes = b"console.log('port 3000');\n";
    std::fs::write(project_dir.path().join("server.js"), original_bytes).unwrap();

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

    // Create env directly from local directory (--from-dir) and a second from --snapshot.
    let create_dir_out = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "env",
            "create",
            "--from-dir",
            project_dir.path().to_str().unwrap(),
            "--name",
            "demo-from-dir",
            "--service",
            "web:3000",
            "--cpu-millicores",
            "500",
            "--memory-mib",
            "128",
            "--op-id",
            "op_cli_create_dir_1",
        ])
        .output()
        .unwrap();
    assert!(
        create_dir_out.status.success(),
        "env create --from-dir failed: {}",
        String::from_utf8_lossy(&create_dir_out.stderr)
    );
    let create_dir_json: Value = serde_json::from_slice(&create_dir_out.stdout).unwrap();
    let env_dir_id = create_dir_json["environment"]["env_id"]
        .as_str()
        .unwrap()
        .to_string();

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

    // 3. list, start, inspect, services, stop, resume, confirmed delete refusal & success
    let list_out = Command::new(bin)
        .args(["--socket", &sock_str, "--json", "env", "list"])
        .output()
        .unwrap();
    assert!(list_out.status.success());
    let list_json: Value = serde_json::from_slice(&list_out.stdout).unwrap();
    assert_eq!(list_json.as_array().unwrap().len(), 2);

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

    let inspect_out = Command::new(bin)
        .args(["--socket", &sock_str, "env", "inspect", &env_id])
        .output()
        .unwrap();
    assert!(inspect_out.status.success());
    let inspect_text = String::from_utf8_lossy(&inspect_out.stdout);
    assert!(inspect_text.contains("resources:"));
    assert!(inspect_text.contains("shells:"));
    assert!(inspect_text.contains("web:3000"));

    // Backwards-compatible `services` alias still works.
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

    // Deleting a running environment fails with actionable conflict error.
    let bad_del_running = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "env",
            "delete",
            &env_id,
            "--confirm",
            &env_id,
        ])
        .output()
        .unwrap();
    assert!(!bad_del_running.status.success());
    let bad_del_stderr = String::from_utf8_lossy(&bad_del_running.stderr);
    assert!(
        bad_del_stderr.contains("[conflict]") && bad_del_stderr.contains("mitibox env stop"),
        "expected actionable running-delete error, got: {bad_del_stderr}"
    );

    // Stop, resume (gen 2), stop again.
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

    let resume_out = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "env",
            "resume",
            &env_id,
            "--op-id",
            "op_cli_resume_1",
        ])
        .output()
        .unwrap();
    assert!(resume_out.status.success());
    let resume_json: Value = serde_json::from_slice(&resume_out.stdout).unwrap();
    assert_eq!(resume_json["environment"]["run_generation"], 2);

    let stop2_out = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "env",
            "stop",
            &env_id,
            "--generation",
            "2",
            "--op-id",
            "op_cli_stop_2",
        ])
        .output()
        .unwrap();
    assert!(stop2_out.status.success());

    // Wrong --confirm rejected with actionable error.
    let bad_confirm = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "env",
            "delete",
            &env_id,
            "--confirm",
            &env_dir_id,
        ])
        .output()
        .unwrap();
    assert!(!bad_confirm.status.success());
    let bad_confirm_stderr = String::from_utf8_lossy(&bad_confirm.stderr);
    assert!(
        bad_confirm_stderr.contains("confirmation mismatch") && bad_confirm_stderr.contains("hint:"),
        "expected actionable confirm error, got: {bad_confirm_stderr}"
    );

    // Matching --confirm deletes cleanly.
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
            "2",
            "--op-id",
            "op_cli_delete_1",
        ])
        .output()
        .unwrap();
    assert!(del_out.status.success());

    let del_dir_out = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "env",
            "delete",
            &env_dir_id,
            "--confirm",
            &env_dir_id,
            "--op-id",
            "op_cli_delete_dir_1",
        ])
        .output()
        .unwrap();
    assert!(del_dir_out.status.success());

    // Source directory remained untouched.
    assert_eq!(
        std::fs::read(project_dir.path().join("server.js")).unwrap(),
        original_bytes
    );

    daemon.shutdown().await;
}

fn fake_http_and_ws_handler(label: &'static str) -> FakeServiceHandler {
    Arc::new(move |mut stream: StdUnixStream| {
        let mut head = Vec::new();
        let mut tmp = [0u8; 4096];
        let header_end = loop {
            match stream.read(&mut tmp) {
                Ok(0) => return,
                Ok(n) => {
                    head.extend_from_slice(&tmp[..n]);
                    if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                        break pos + 4;
                    }
                }
                Err(_) => return,
            }
        };
        let header_str = String::from_utf8_lossy(&head[..header_end]);
        if header_str.starts_with("GET /ws ") {
            let key = header_str
                .lines()
                .find_map(|line| {
                    let (k, v) = line.split_once(':')?;
                    k.trim()
                        .eq_ignore_ascii_case("sec-websocket-key")
                        .then(|| v.trim().to_string())
                })
                .unwrap_or_default();
            let accept = compute_ws_accept_test(&key);
            let resp = format!(
                "HTTP/1.1 101 Switching Protocols\r\n\
                 Upgrade: websocket\r\n\
                 Connection: Upgrade\r\n\
                 Sec-WebSocket-Accept: {accept}\r\n\
                 \r\n"
            );
            if stream.write_all(resp.as_bytes()).is_err() {
                return;
            }
            let mut leftover = head[header_end..].to_vec();
            while let Some((opcode, payload)) = take_ws_frame(&mut leftover, &mut stream) {
                if opcode == 0x1 {
                    let reply = format!("echo:{label}:{}", String::from_utf8_lossy(&payload));
                    let _ = stream.write_all(&encode_unmasked_ws(0x1, reply.as_bytes()));
                } else if opcode == 0x8 {
                    let _ = stream.write_all(&encode_unmasked_ws(0x8, &payload));
                    let _ = stream.shutdown(std::net::Shutdown::Write);
                    break;
                }
            }
            return;
        }
        let body = format!("{{\"instance\":\"{label}\",\"port\":3000}}\n");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.shutdown(std::net::Shutdown::Write);
    })
}

fn fake_halfclose_handler(label: &'static str) -> FakeServiceHandler {
    Arc::new(move |mut stream: StdUnixStream| {
        let mut payload = Vec::new();
        if stream.read_to_end(&mut payload).is_err() {
            return;
        }
        let reply = format!("HALFCLOSE:{label}:{}\n", String::from_utf8_lossy(&payload));
        let _ = stream.write_all(reply.as_bytes());
        let _ = stream.shutdown(std::net::Shutdown::Write);
    })
}

fn encode_unmasked_ws(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![0x80 | (opcode & 0x0f), payload.len() as u8];
    out.extend_from_slice(payload);
    out
}

fn take_ws_frame(buf: &mut Vec<u8>, stream: &mut StdUnixStream) -> Option<(u8, Vec<u8>)> {
    let mut tmp = [0u8; 1024];
    loop {
        if buf.len() >= 2 {
            let opcode = buf[0] & 0x0f;
            let masked = (buf[1] & 0x80) != 0;
            let len = (buf[1] & 0x7f) as usize;
            let need = 2 + if masked { 4 } else { 0 } + len;
            if buf.len() >= need {
                let mut offset = 2;
                let mask = if masked {
                    let m = [buf[2], buf[3], buf[4], buf[5]];
                    offset += 4;
                    Some(m)
                } else {
                    None
                };
                let mut payload = buf[offset..offset + len].to_vec();
                if let Some(m) = mask {
                    for (i, b) in payload.iter_mut().enumerate() {
                        *b ^= m[i & 3];
                    }
                }
                buf.drain(..need);
                return Some((opcode, payload));
            }
        }
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
}

fn compute_ws_accept_test(key: &str) -> String {
    // Use python3? No, minimal RFC 3174 SHA-1 right here in tests (zero extra deps).
    const GUID: &str = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11";
    let mut input = Vec::new();
    input.extend_from_slice(key.as_bytes());
    input.extend_from_slice(GUID.as_bytes());

    let mut h0: u32 = 0x6745_2301;
    let mut h1: u32 = 0xefcd_ab89;
    let mut h2: u32 = 0x98ba_dcfe;
    let mut h3: u32 = 0x1032_5476;
    let mut h4: u32 = 0xc3d2_e1f0;
    let bit_len = (input.len() as u64) * 8;
    input.push(0x80);
    while (input.len() % 64) != 56 {
        input.push(0);
    }
    input.extend_from_slice(&bit_len.to_be_bytes());
    for chunk in input.chunks_exact(64) {
        let mut w = [0u32; 80];
        for (i, word) in chunk.chunks_exact(4).enumerate() {
            w[i] = u32::from_be_bytes([word[0], word[1], word[2], word[3]]);
        }
        for i in 16..80 {
            w[i] = (w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16]).rotate_left(1);
        }
        let (mut a, mut b, mut c, mut d, mut e) = (h0, h1, h2, h3, h4);
        for (i, &wi) in w.iter().enumerate() {
            let (f, k) = match i {
                0..=19 => ((b & c) | ((!b) & d), 0x5a82_7999u32),
                20..=39 => (b ^ c ^ d, 0x6ed9_eba1u32),
                40..=59 => ((b & c) | (b & d) | (c & d), 0x8f1b_bcdc_u32),
                _ => (b ^ c ^ d, 0xca62_c1d6_u32),
            };
            let t = a
                .rotate_left(5)
                .wrapping_add(f)
                .wrapping_add(e)
                .wrapping_add(k)
                .wrapping_add(wi);
            e = d;
            d = c;
            c = b.rotate_left(30);
            b = a;
            a = t;
        }
        h0 = h0.wrapping_add(a);
        h1 = h1.wrapping_add(b);
        h2 = h2.wrapping_add(c);
        h3 = h3.wrapping_add(d);
        h4 = h4.wrapping_add(e);
    }
    let mut digest = [0u8; 20];
    digest[0..4].copy_from_slice(&h0.to_be_bytes());
    digest[4..8].copy_from_slice(&h1.to_be_bytes());
    digest[8..12].copy_from_slice(&h2.to_be_bytes());
    digest[12..16].copy_from_slice(&h3.to_be_bytes());
    digest[16..20].copy_from_slice(&h4.to_be_bytes());

    const TBL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    let mut i = 0;
    while i < digest.len() {
        let b0 = digest[i] as u32;
        let b1 = if i + 1 < digest.len() { digest[i + 1] as u32 } else { 0 };
        let b2 = if i + 2 < digest.len() { digest[i + 2] as u32 } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TBL[((n >> 18) & 0x3f) as usize] as char);
        out.push(TBL[((n >> 12) & 0x3f) as usize] as char);
        out.push(if i + 1 < digest.len() { TBL[((n >> 6) & 0x3f) as usize] as char } else { '=' });
        out.push(if i + 2 < digest.len() { TBL[(n & 0x3f) as usize] as char } else { '=' });
        i += 3;
    }
    out
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_exercises_shell_and_service_commands_against_fake_runtime() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("private/mitiboxd.sock");
    let mut cfg = FakeRuntimeConfig::with_shell_attach();
    cfg.supported_capabilities.insert(Capability::ServiceStreamV1);
    let runtime = Arc::new(FakeRuntime::new(cfg));
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), runtime.clone())
        .await
        .unwrap();

    let bin = mitibox_bin();
    let sock_str = daemon.socket_path().to_str().unwrap().to_string();

    let project_dir = tempfile::tempdir().unwrap();
    std::fs::write(project_dir.path().join("server.js"), b"// fake\n").unwrap();

    let created = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "env",
            "create",
            "--from-dir",
            project_dir.path().to_str().unwrap(),
            "--name",
            "cli-full",
            "--service",
            "web:3000",
            "--service",
            "hc:3001",
        ])
        .output()
        .unwrap();
    assert!(
        created.status.success(),
        "{}",
        String::from_utf8_lossy(&created.stderr)
    );
    let env_id_str = serde_json::from_slice::<Value>(&created.stdout).unwrap()["environment"]
        ["env_id"]
        .as_str()
        .unwrap()
        .to_string();
    let env_id = EnvironmentId::parse(&env_id_str).unwrap();

    let started = Command::new(bin)
        .args(["--socket", &sock_str, "env", "start", &env_id_str])
        .output()
        .unwrap();
    assert!(started.status.success());

    // Register fake handlers on container-local ports 3000 and 3001.
    runtime.bind_simulated_service(env_id.clone(), 3000, fake_http_and_ws_handler("fake-alpha"));
    runtime.bind_simulated_service(env_id.clone(), 3001, fake_halfclose_handler("fake-alpha"));

    // 1. Shell management: open --detach, resize, attach (write + read + detach-on-eof), signal, close.
    let open_sh = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "shell",
            "open",
            &env_id_str,
            "--detach",
        ])
        .output()
        .unwrap();
    assert!(
        open_sh.status.success(),
        "shell open failed: {}",
        String::from_utf8_lossy(&open_sh.stderr)
    );
    let shell_id = serde_json::from_slice::<Value>(&open_sh.stdout).unwrap()["shell_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(shell_id.starts_with("sh_"));

    let resize_sh = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "shell",
            "resize",
            &env_id_str,
            &shell_id,
            "--cols",
            "100",
            "--rows",
            "30",
        ])
        .output()
        .unwrap();
    assert!(
        resize_sh.status.success(),
        "shell resize failed: {}",
        String::from_utf8_lossy(&resize_sh.stderr)
    );

    let mut attach_child = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "shell",
            "attach",
            &env_id_str,
            &shell_id,
            "--detach-on-eof",
            "--drain-ms",
            "150",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    attach_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"echo cli_shell_ok\n")
        .unwrap();
    let attach_out = attach_child.wait_with_output().unwrap();
    assert!(
        attach_out.status.success(),
        "shell attach failed: {}",
        String::from_utf8_lossy(&attach_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&attach_out.stdout).contains("cli_shell_ok"),
        "expected echoed shell output, got: {}",
        String::from_utf8_lossy(&attach_out.stdout)
    );

    let sig_sh = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "shell",
            "signal",
            &env_id_str,
            &shell_id,
            "interrupt",
        ])
        .output()
        .unwrap();
    assert!(
        sig_sh.status.success(),
        "shell signal failed: {}",
        String::from_utf8_lossy(&sig_sh.stderr)
    );

    let close_sh = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "shell",
            "close",
            &env_id_str,
            &shell_id,
        ])
        .output()
        .unwrap();
    assert!(
        close_sh.status.success(),
        "shell close failed: {}",
        String::from_utf8_lossy(&close_sh.stderr)
    );

    // 2. Service inspection & access: list, inspect, http, ws, connect (half-close).
    let svc_list = Command::new(bin)
        .args(["--socket", &sock_str, "--json", "service", "list", &env_id_str])
        .output()
        .unwrap();
    assert!(svc_list.status.success());

    let svc_inspect = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "service",
            "inspect",
            &env_id_str,
            "--name",
            "web",
        ])
        .output()
        .unwrap();
    assert!(svc_inspect.status.success());
    let svc_inspect_json: Value = serde_json::from_slice(&svc_inspect.stdout).unwrap();
    assert_eq!(svc_inspect_json["status"], "listening");

    let http_out = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "service",
            "http",
            &env_id_str,
            "--name",
            "web",
            "--path",
            "/",
        ])
        .output()
        .unwrap();
    assert!(
        http_out.status.success(),
        "service http failed: {}",
        String::from_utf8_lossy(&http_out.stderr)
    );
    let http_json: Value = serde_json::from_slice(&http_out.stdout).unwrap();
    assert_eq!(http_json["status"], 200);
    assert!(http_json["body"].as_str().unwrap().contains("fake-alpha"));

    let ws_out = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "service",
            "ws",
            &env_id_str,
            "--name",
            "web",
            "--path",
            "/ws",
            "--send",
            "ping-cli",
        ])
        .output()
        .unwrap();
    assert!(
        ws_out.status.success(),
        "service ws failed: {}",
        String::from_utf8_lossy(&ws_out.stderr)
    );
    let ws_json: Value = serde_json::from_slice(&ws_out.stdout).unwrap();
    assert_eq!(ws_json["received"][0], "echo:fake-alpha:ping-cli");

    let mut conn_child = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "service",
            "connect",
            &env_id_str,
            "--port",
            "3001",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    conn_child
        .stdin
        .take()
        .unwrap()
        .write_all(b"halfclose-payload")
        .unwrap();
    let conn_out = conn_child.wait_with_output().unwrap();
    assert!(
        conn_out.status.success(),
        "service connect failed: {}",
        String::from_utf8_lossy(&conn_out.stderr)
    );
    assert_eq!(
        String::from_utf8_lossy(&conn_out.stdout),
        "HALFCLOSE:fake-alpha:halfclose-payload\n"
    );

    // 3. Stale generation refusal via CLI returns actionable [stale_generation].
    let stale_sh = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "shell",
            "open",
            &env_id_str,
            "--generation",
            "99",
            "--detach",
        ])
        .output()
        .unwrap();
    assert!(!stale_sh.status.success());
    let stale_err = String::from_utf8_lossy(&stale_sh.stderr);
    assert!(
        stale_err.contains("[stale_generation]") && stale_err.contains("hint:"),
        "expected stale_generation hint, got: {stale_err}"
    );

    // 4. Non-listening port returns distinct [service_not_listening] with hint.
    let not_listening = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "service",
            "http",
            &env_id_str,
            "--port",
            "3999",
            "--path",
            "/",
        ])
        .output()
        .unwrap();
    assert!(!not_listening.status.success());
    let nl_err = String::from_utf8_lossy(&not_listening.stderr);
    assert!(
        nl_err.contains("[service_not_listening]") && nl_err.contains("hint:"),
        "expected service_not_listening hint, got: {nl_err}"
    );

    // 5. Reject arbitrary URL passed to --path.
    let bad_path = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "service",
            "http",
            &env_id_str,
            "--port",
            "3000",
            "--path",
            "http://127.0.0.1:3000/",
        ])
        .output()
        .unwrap();
    assert!(!bad_path.status.success());

    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_exercises_rust_cache_status_and_cleanup_online_and_offline() {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

    let bin = env!("CARGO_BIN_EXE_mitibox");
    let help = Command::new(bin).args(["cache", "--help"]).output().unwrap();
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    assert!(help_text.contains("status") && help_text.contains("cleanup"));

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&state_dir)
        .unwrap();

    // Seed one disposable corrupt dep bundle and one incomplete staging dir.
    let bundles_dir = state_dir.join("rust-deps/bundles");
    std::fs::create_dir_all(&bundles_dir).unwrap();
    std::fs::set_permissions(
        state_dir.join("rust-deps"),
        std::fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    std::fs::set_permissions(&bundles_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    let corrupt = bundles_dir.join("rdep_1234567890abcdef");
    std::fs::create_dir_all(&corrupt).unwrap();
    std::fs::write(corrupt.join("bundle.manifest.json"), b"broken").unwrap();
    let incomplete = bundles_dir.join(".staging-999999-cli");
    std::fs::create_dir_all(&incomplete).unwrap();
    std::fs::write(incomplete.join("part.bin"), vec![0x11u8; 4096]).unwrap();

    // 1. Offline CLI recovery status (no daemon needed).
    let off_st = Command::new(bin)
        .args([
            "--json",
            "cache",
            "status",
            "--offline",
            "--state-dir",
            state_dir.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        off_st.status.success(),
        "offline cache status failed: {}",
        String::from_utf8_lossy(&off_st.stderr)
    );
    let off_json: Value = serde_json::from_slice(&off_st.stdout).unwrap();
    assert_eq!(off_json["governance_schema_version"], 1);
    assert!(off_json["total_allocated_bytes"].as_u64().unwrap() >= 4096);

    // 2. Live daemon CLI status & cleanup over Unix socket.
    let boundary = mitibox_protocol::TrustBoundaryId::parse("local-trusted").unwrap();
    let proj = mitibox_protocol::ProjectId::parse("cli-rust").unwrap();
    let rt = Arc::new(FakeRuntime::new(
        mitibox_runtime::FakeRuntimeConfig::with_rust_offline_deps(mitibox_runtime::FakeRustConfig {
            state_dir: state_dir.clone(),
            image_digest: format!("sha256:{}", "a".repeat(64)),
            toolchain: mitibox_runtime::VerifiedImageToolchain {
                toolchain: "1.100.1-x86_64-unknown-linux-gnu".to_string(),
                rustc_release: "1.100.1".to_string(),
                rustc_commit_hash: "deadbeef".to_string(),
                cargo_version: "cargo 1.100.1".to_string(),
                installed_targets: vec!["x86_64-unknown-linux-gnu".to_string()],
            },
            policy: mitibox_runtime::RustDependencyPolicy::with_allowed_projects(boundary, [proj]),
            compiler_cache_enabled: false,
            cow_capabilities: mitibox_runtime::FakeRustConfig::default_cow_capabilities(),
        }),
    ));
    let sock = tmp.path().join("sock/mitiboxd.sock");
    let sock_str = sock.to_str().unwrap().to_string();
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), rt)
        .await
        .unwrap();

    let preflight = |args: &[&str]| {
        Command::new(bin)
            .args(["--socket", &sock_str, "rust", "preflight", "--project", "cli-rust"])
            .args(args)
            .output()
            .unwrap()
    };
    let cold_args = [
        "--mode", "cold", "--private-growth-mib", "24", "--invalidation-mib", "8",
        "--quota-growth-mib", "34",
    ];
    let cold = preflight(&[&cold_args[..], &["--json"]].concat());
    assert!(cold.status.success(), "{}", String::from_utf8_lossy(&cold.stderr));
    let plan: Value = serde_json::from_slice(&cold.stdout).unwrap();
    assert_eq!(plan["verdict"], "fits");
    assert_eq!(
        plan["request"]["writable_disk_mib"],
        mitibox_protocol::ResourceProfile::default().writable_disk_mib
    );
    assert_eq!(plan["request"]["seed_writable_disk_mib"], 512);
    let fit = preflight(&cold_args);
    assert!(String::from_utf8_lossy(&fit.stdout).contains("Fits the estimates"));

    let seed = [
        "--mode", "forge-target", "--seed-mib", "6760", "--seed-build-mib", "7270",
        "--dependency-mib", "128", "--staging-mib", "256", "--invalidation-mib", "2048",
        "--seed-quota-mib", "7400", "--quota-growth-mib", "2500",
    ];
    let unknown = preflight(&seed);
    assert_eq!(unknown.status.code(), Some(3));
    let text = String::from_utf8(unknown.stdout).unwrap();
    assert!(text.contains("copy-on-write") && !text.contains("--rust-cache-project"));
    let short = preflight(&[&seed[..], &["--private-growth-mib", "384"]].concat());
    assert_eq!(short.status.code(), Some(3));
    let short_text = String::from_utf8(short.stdout).unwrap();
    assert!(short_text.contains("Not enough capacity"));
    assert!(!short_text.contains(state_dir.to_str().unwrap()));
    let lower = preflight(&["--mode", "cargo-target", "--seed-mib", "9400", "--reuse-seed"]);
    assert_eq!(lower.status.code(), Some(3));
    let lower_text = String::from_utf8(lower.stdout).unwrap();
    assert!(lower_text.contains("Environments unknown · invalidated unknown"));
    assert!(lower_text.contains("known subtotal"));
    assert!(short_text.contains("Project cache: raise the cap"));
    assert!(short_text.contains("Temporary filesystem:"));
    let bad_scratch = Command::new(bin)
        .env("TMPDIR", corrupt.join("bundle.manifest.json"))
        .args(["--socket", &sock_str, "rust", "preflight", "--project", "cli-rust"])
        .args(cold_args)
        .args(["--dependency-mib", "1", "--staging-mib", "1", "--json"])
        .output()
        .unwrap();
    assert_eq!(bad_scratch.status.code(), Some(3));
    let result: Value = serde_json::from_slice(&bad_scratch.stdout).unwrap();
    assert_eq!(result["verdict"], "uncertain");
    assert!(result["request"]["scratch_free_bytes"].is_null());

    // Startup reconciliation already cleaned `.staging-999999-cli`, leaving corrupt bundle.
    assert!(!incomplete.exists());
    assert!(corrupt.exists());

    let live_st = Command::new(bin)
        .args(["--socket", &sock_str, "cache", "status"])
        .output()
        .unwrap();
    assert!(
        live_st.status.success(),
        "live cache status failed: {}",
        String::from_utf8_lossy(&live_st.stderr)
    );
    let live_text = String::from_utf8_lossy(&live_st.stdout);
    assert!(live_text.contains("governance_version: 1"));
    assert!(live_text.contains("rdep_1234567890abcdef"));
    assert!(
        live_text.contains("inactive-over-budget")
            && live_text.contains("compiler-cache")
            && live_text.contains("warm-seeds"),
        "human-readable status must print directly usable kebab-case CLI names: {live_text}"
    );
    assert!(!live_text.contains("inactive_over_budget"));
    assert!(!live_text.contains(state_dir.to_str().unwrap()));

    let live_gc_human = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "cache",
            "cleanup",
            "--mode",
            "inactive-over-budget",
            "--dry-run",
        ])
        .output()
        .unwrap();
    assert!(live_gc_human.status.success());
    let gc_human_text = String::from_utf8_lossy(&live_gc_human.stdout);
    assert!(
        gc_human_text.contains("mode=inactive-over-budget"),
        "human-readable cleanup must print usable kebab-case mode: {gc_human_text}"
    );

    let live_gc = Command::new(bin)
        .args([
            "--socket",
            &sock_str,
            "--json",
            "cache",
            "cleanup",
            "--mode",
            "corrupt-and-incomplete",
            "--op-id",
            "op_cli_cache_gc_1",
        ])
        .output()
        .unwrap();
    assert!(
        live_gc.status.success(),
        "live cache cleanup failed: {}",
        String::from_utf8_lossy(&live_gc.stderr)
    );
    let gc_json: Value = serde_json::from_slice(&live_gc.stdout).unwrap();
    assert_eq!(gc_json["reclaimed_entries"].as_array().unwrap().len(), 1);
    assert!(!corrupt.exists());

    check_snapshot_store_hints(&sock_str, &state_dir);
    daemon.shutdown().await;
}

fn check_snapshot_store_hints(socket: &str, state: &std::path::Path) {
    use std::os::fd::AsRawFd;
    let commands: &[&[&str]] = &[
        &["list"],
        &["cleanup", "--snapshot", "snap_0000000000000001", "--dry-run"],
    ];
    let errors = || {
        let mut messages = Vec::new();
        for args in commands {
            let output = Command::new(mitibox_bin())
                .args(["--socket", socket, "snapshot"])
                .args(*args)
                .output()
                .unwrap();
            assert!(!output.status.success());
            let message = String::from_utf8(output.stderr).unwrap();
            println!("$ mitibox snapshot {}\n{message}", args.join(" "));
            messages.push(message);
        }
        messages
    };
    let guard = std::fs::File::open(state).unwrap();
    // SAFETY: hold the same shared directory lock as a seed builder until drop.
    let rc = unsafe { libc::flock(guard.as_raw_fd(), libc::LOCK_SH | libc::LOCK_NB) };
    assert_eq!(rc, 0);
    let busy = errors();
    drop(guard);
    let moved = state.with_extension("unavailable");
    std::fs::rename(state, &moved).unwrap();
    let unavailable = errors();
    std::fs::rename(moved, state).unwrap();
    for message in busy.iter().chain(&unavailable) {
        assert!(!message.contains("mitibox env") && !message.contains("--dry-run"), "{message}");
    }
    assert!(busy.iter().all(|m| m.contains("seed build") && m.contains("retry")));
    assert!(unavailable.iter().all(|m| m.contains("ownership")));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_lists_and_cleans_up_named_snapshots_against_fake_runtime() {
    let bin = mitibox_bin();
    let dir = tempfile::tempdir().unwrap();

    // Help and argument errors need no daemon.
    let help = Command::new(bin)
        .args(["snapshot", "cleanup", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let help_text = String::from_utf8_lossy(&help.stdout);
    for flag in ["--snapshot", "--dry-run", "--confirm", "--op-id"] {
        assert!(help_text.contains(flag), "missing {flag}: {help_text}");
    }

    let missing_sock = dir.path().join("does-not-exist.sock");
    let missing_sock = missing_sock.to_str().unwrap();
    let id = "snap_0000000000000001";
    let token = format!("sha256:{}", "0".repeat(64));
    let mut too_many = vec!["--dry-run".to_string()];
    for n in 0..129 {
        too_many.extend(["--snapshot".to_string(), format!("snap_{n:016x}")]);
    }
    let cases: [(Vec<&str>, &str); 5] = [
        (vec!["--dry-run"], "--snapshot"),
        (vec!["--snapshot", id], "--dry-run"),
        (
            vec!["--snapshot", id, "--dry-run", "--confirm", &token],
            "cannot be used with",
        ),
        (
            vec!["--snapshot", id, "--snapshot", id, "--dry-run"],
            "duplicate snapshot ID",
        ),
        (too_many.iter().map(String::as_str).collect(), "1..=128"),
    ];
    for (args, expected) in cases {
        let out = Command::new(bin)
            .args(["--socket", missing_sock, "snapshot", "cleanup"])
            .args(&args)
            .output()
            .unwrap();
        assert!(!out.status.success(), "accepted {args:?}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(expected), "{args:?}: {stderr}");
    }

    let sock = dir.path().join("private/mitiboxd.sock");
    let daemon = MitiBoxDaemon::start(
        DaemonConfig::new(&sock),
        Arc::new(FakeRuntime::default_fake()),
    )
    .await
    .unwrap();
    let sock_str = daemon.socket_path().to_str().unwrap().to_string();
    let run = |args: &[&str]| {
        Command::new(bin)
            .args(["--socket", &sock_str])
            .args(args)
            .output()
            .unwrap()
    };
    let run_ok = |args: &[&str]| {
        let out = run(args);
        assert!(
            out.status.success(),
            "{args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap()
    };
    let run_json = |args: &[&str]| -> Value { serde_json::from_str(&run_ok(args)).unwrap() };

    assert_eq!(run_ok(&["snapshot", "list"]), "(no snapshots)\n");
    assert_eq!(
        run_json(&["--json", "snapshot", "list"]),
        serde_json::json!({ "schema_version": 1, "snapshots": [] })
    );

    let import = |contents: &str| {
        let source = tempfile::tempdir().unwrap();
        std::fs::write(source.path().join("file.txt"), contents).unwrap();
        let path = source.path().to_str().unwrap();
        let imported = run_json(&["--json", "snapshot", "import", path, "--from-dir"]);
        imported["snapshot"]["snapshot_id"]
            .as_str()
            .unwrap()
            .to_string()
    };
    let used = import("used by an environment\n");
    let unused = import("not used\n");
    let created = run_json(&["--json", "env", "create", "--snapshot", &used]);
    let env_id = created["environment"]["env_id"].as_str().unwrap();

    let listed = run_json(&["--json", "snapshot", "list"]);
    let items = listed["snapshots"].as_array().unwrap();
    assert_eq!(items.len(), 2);
    let item = |id: &str| items.iter().find(|i| i["snapshot_id"] == id).unwrap();
    assert_eq!(
        item(&used)["protected_reasons"],
        serde_json::json!(["environment"])
    );
    assert_eq!(item(&used)["environments"][0]["env_id"], env_id);
    assert_eq!(item(&unused)["protected_reasons"], serde_json::json!([]));
    let list_text = run_ok(&["snapshot", "list"]);
    assert!(list_text.contains(env_id), "{list_text}");
    assert!(list_text.contains("protected: used by an environment"));
    assert!(list_text.contains("cleanup:     eligible"));

    let select = [
        "snapshot",
        "cleanup",
        "--snapshot",
        &used,
        "--snapshot",
        &unused,
    ];
    let preview_args = [&["--json"][..], &select, &["--dry-run"]].concat();
    let preview = run_json(&preview_args);
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["candidates"], serde_json::json!([unused]));
    assert_eq!(preview["protected"][0]["snapshot_id"], used.as_str());
    assert_eq!(preview["deleted"], serde_json::json!([]));
    let confirmation = preview["confirmation"].as_str().unwrap();

    let preview_text = run_ok(&preview_args[1..]);
    assert!(
        preview_text.contains("nothing was deleted"),
        "{preview_text}"
    );
    assert!(preview_text.contains(confirmation), "{preview_text}");

    let wrong = run(&[&select[..], &["--confirm", &token]].concat());
    assert!(!wrong.status.success());
    let wrong_err = String::from_utf8_lossy(&wrong.stderr);
    println!("$ mitibox snapshot cleanup (mismatched confirmation)\n{wrong_err}");
    assert!(
        wrong_err.contains("[conflict]") && wrong_err.contains("with `--dry-run`"),
        "{wrong_err}"
    );
    let after_wrong = run_json(&["--json", "snapshot", "list"]);
    assert_eq!(after_wrong["snapshots"].as_array().unwrap().len(), 2);

    let apply = [
        &["--json"][..],
        &select[..],
        &[
            "--confirm",
            confirmation,
            "--op-id",
            "op_cli_snapshot_cleanup_1",
        ],
    ]
    .concat();
    let applied = run_json(&apply);
    assert_eq!(applied["deleted"], serde_json::json!([unused]));
    assert_eq!(applied["replayed"], false);
    let replayed = run_json(&apply);
    assert_eq!(replayed["deleted"], applied["deleted"]);
    assert_eq!(replayed["freed_bytes"], applied["freed_bytes"]);
    assert_eq!(replayed["replayed"], true);
    let replayed_text = run_ok(&apply[1..]);
    assert!(
        replayed_text.contains("replayed:     yes"),
        "{replayed_text}"
    );

    let remaining = run_json(&["--json", "snapshot", "list"]);
    assert_eq!(remaining["snapshots"].as_array().unwrap().len(), 1);
    assert_eq!(remaining["snapshots"][0]["snapshot_id"], used.as_str());

    let gone = run(&["snapshot", "cleanup", "--snapshot", &unused, "--dry-run"]);
    assert!(!gone.status.success());
    let gone_err = String::from_utf8_lossy(&gone.stderr);
    assert!(
        gone_err.contains("[not_found]") && gone_err.contains("mitibox snapshot list"),
        "{gone_err}"
    );

    daemon.shutdown().await;
}
