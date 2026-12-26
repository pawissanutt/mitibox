use std::io::{Read, Write};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use mitibox_client::{ClientError, MitiBoxClient, ServiceStream};
use mitibox_daemon::{DaemonConfig, MitiBoxDaemon};
use mitibox_protocol::frame::async_io::{read_frame, write_frame};
use mitibox_protocol::messages::ResponseOutcome;
use mitibox_protocol::{
    Capability, CreateEnvironmentRequest, DeclaredService, ErrorCode, Frame, FrameLimits,
    FrameType, HelloRequest, OpenServiceStreamRequest, OperationId, Request, RequestEnvelope,
    ResourceProfile, ResponseEnvelope, RunGeneration, ServiceStatus, SnapshotFormat,
    CONTROL_STREAM_ID, PROTOCOL_VERSION,
};
use mitibox_runtime::{FakeRuntime, FakeServiceHandler, UstarBuilder};
use sha2::{Digest, Sha256};
use tokio::net::{TcpListener, UnixStream};
use tokio::time::timeout;

fn sample_archive() -> Vec<u8> {
    let mut b = UstarBuilder::new();
    b.add_file("server.js", 0o644, b"// fixture\n").unwrap();
    b.finish()
}

fn http_service_handler(label: &'static str) -> FakeServiceHandler {
    Arc::new(move |mut stream: StdUnixStream| {
        let mut buf = Vec::new();
        let mut tmp = [0u8; 4096];
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&tmp[..n]);
                    if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                        break;
                    }
                }
                Err(_) => return,
            }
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

fn ws_and_echo_handler(label: &'static str) -> FakeServiceHandler {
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
            let resp = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
            if stream.write_all(resp.as_bytes()).is_err() {
                return;
            }
            let mut leftover = head[header_end..].to_vec();
            while let Some(frame) = take_ws_frame(&mut leftover, &mut stream) {
                match frame.0 {
                    0x1 => {
                        let text = String::from_utf8_lossy(&frame.1);
                        let reply = format!("echo:{label}:{text}");
                        if stream.write_all(&encode_ws_frame(0x1, reply.as_bytes(), false)).is_err() {
                            break;
                        }
                    }
                    0x9 => {
                        if stream.write_all(&encode_ws_frame(0xA, &frame.1, false)).is_err() {
                            break;
                        }
                    }
                    0x8 => {
                        let _ = stream.write_all(&encode_ws_frame(0x8, &frame.1, false));
                        let _ = stream.shutdown(std::net::Shutdown::Write);
                        break;
                    }
                    _ => {}
                }
            }
            return;
        }
        let body = format!("{{\"instance\":\"{label}\",\"len\":{}}}\n", head.len() - header_end);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
            body.len(),
            body
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.shutdown(std::net::Shutdown::Write);
    })
}

fn halfclose_handler(label: &'static str) -> FakeServiceHandler {
    Arc::new(move |mut stream: StdUnixStream| {
        let mut payload = Vec::new();
        if stream.read_to_end(&mut payload).is_err() {
            return;
        }
        let digest = hex::encode(Sha256::digest(&payload));
        let reply = format!("HALFCLOSE_OK:{label}:{}:{digest}\n", payload.len());
        let _ = stream.write_all(reply.as_bytes());
        let _ = stream.shutdown(std::net::Shutdown::Write);
    })
}

fn large_download_handler(total_bytes: usize) -> FakeServiceHandler {
    Arc::new(move |mut stream: StdUnixStream| {
        let data = vec![b'Z'; total_bytes];
        let _ = stream.write_all(&data);
        let _ = stream.shutdown(std::net::Shutdown::Write);
    })
}

fn hold_open_handler() -> FakeServiceHandler {
    Arc::new(move |mut stream: StdUnixStream| {
        let mut buf = [0u8; 64];
        while let Ok(n) = stream.read(&mut buf) {
            if n == 0 {
                break;
            }
            if stream.write_all(&buf[..n]).is_err() {
                break;
            }
        }
    })
}

fn encode_ws_frame(opcode: u8, payload: &[u8], masked: bool) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | (opcode & 0x0f));
    let mask_bit = if masked { 0x80 } else { 0x00 };
    if payload.len() < 126 {
        out.push(mask_bit | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        out.push(mask_bit | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(mask_bit | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    if masked {
        let key = [0x12u8, 0x34, 0x56, 0x78];
        out.extend_from_slice(&key);
        for (i, b) in payload.iter().enumerate() {
            out.push(b ^ key[i & 3]);
        }
    } else {
        out.extend_from_slice(payload);
    }
    out
}

fn take_ws_frame(buf: &mut Vec<u8>, stream: &mut StdUnixStream) -> Option<(u8, Vec<u8>)> {
    let mut tmp = [0u8; 4096];
    loop {
        if buf.len() >= 2 {
            let opcode = buf[0] & 0x0f;
            let masked = (buf[1] & 0x80) != 0;
            let mut len = (buf[1] & 0x7f) as usize;
            let mut offset = 2;
            let have_len = if len == 126 {
                if buf.len() >= 4 {
                    len = u16::from_be_bytes([buf[2], buf[3]]) as usize;
                    offset = 4;
                    true
                } else {
                    false
                }
            } else if len == 127 {
                if buf.len() >= 10 {
                    len = u64::from_be_bytes(buf[2..10].try_into().unwrap()) as usize;
                    offset = 10;
                    true
                } else {
                    false
                }
            } else {
                true
            };
            if have_len {
                let mask_len = if masked { 4 } else { 0 };
                let total = offset + mask_len + len;
                if buf.len() >= total {
                    let mut payload = buf[offset + mask_len..total].to_vec();
                    if masked {
                        let key = &buf[offset..offset + 4];
                        for (i, b) in payload.iter_mut().enumerate() {
                            *b ^= key[i & 3];
                        }
                    }
                    buf.drain(..total);
                    return Some((opcode, payload));
                }
            }
        }
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => return None,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
}

async fn read_ws_frame_from_stream(stream: &mut ServiceStream) -> (u8, Vec<u8>) {
    let mut header = [0u8; 2];
    let mut read = 0;
    while read < 2 {
        let n = stream.read(&mut header[read..]).await.unwrap();
        assert!(n > 0, "unexpected EOF reading ws header");
        read += n;
    }
    let opcode = header[0] & 0x0f;
    let len_byte = header[1] & 0x7f;
    let len = if len_byte < 126 {
        len_byte as usize
    } else if len_byte == 126 {
        let mut ext = [0u8; 2];
        let mut got = 0;
        while got < 2 {
            got += stream.read(&mut ext[got..]).await.unwrap();
        }
        u16::from_be_bytes(ext) as usize
    } else {
        let mut ext = [0u8; 8];
        let mut got = 0;
        while got < 8 {
            got += stream.read(&mut ext[got..]).await.unwrap();
        }
        u64::from_be_bytes(ext) as usize
    };
    let mut payload = vec![0u8; len];
    let mut got = 0;
    while got < len {
        let n = stream.read(&mut payload[got..]).await.unwrap();
        assert!(n > 0, "unexpected EOF reading ws payload");
        got += n;
    }
    (opcode, payload)
}

async fn read_http_headers(stream: &mut ServiceStream) -> (Vec<u8>, Vec<u8>) {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 1024];
    loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF before HTTP header end");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = buf[..pos + 4].to_vec();
            let rest = buf[pos + 4..].to_vec();
            return (head, rest);
        }
    }
}

async fn setup_daemon_with_services(
    mut cfg: DaemonConfig,
) -> (tempfile::TempDir, Arc<FakeRuntime>, mitibox_daemon::DaemonHandle) {
    let dir = tempfile::tempdir().unwrap();
    cfg.socket_path = dir.path().join("private/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::with_service_streams());
    let daemon = MitiBoxDaemon::start(cfg, runtime.clone()).await.unwrap();
    (dir, runtime, daemon)
}

async fn create_and_start_env(
    client: &mut MitiBoxClient,
    snap_id: &mitibox_protocol::SnapshotId,
    tag: &str,
    max_service_streams: u16,
) -> mitibox_protocol::EnvironmentDetail {
    let resources = ResourceProfile {
        max_service_streams,
        ..ResourceProfile::default()
    };
    let env = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse(format!("op_create_{tag}")).unwrap(),
            snapshot_id: snap_id.clone(),
            name: Some(tag.to_string()),
            resources,
            declared_services: vec![
                DeclaredService {
                    name: "web".to_string(),
                    internal_port: 3000,
                },
                DeclaredService {
                    name: "halfclose".to_string(),
                    internal_port: 3001,
                },
            ],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    client
        .start_environment(OperationId::parse(format!("op_start_{tag}")).unwrap(), env.env_id)
        .await
        .unwrap()
        .environment
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_registration_bounds_and_invalid_upstream_rejected() {
    let (_dir, _rt, daemon) = setup_daemon_with_services(DaemonConfig::new("ignored")).await;
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert!(client.supports(Capability::ServiceStreamV1));

    let snap = client
        .import_snapshot(
            OperationId::parse("op_reg_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &sample_archive(),
        )
        .await
        .unwrap()
        .snapshot;

    // Exceed max declared services per environment (16).
    let too_many: Vec<DeclaredService> = (1..=17u16)
        .map(|i| DeclaredService {
            name: format!("svc_{i}"),
            internal_port: 3000 + i,
        })
        .collect();
    let err = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_reg_many").unwrap(),
            snapshot_id: snap.snapshot_id.clone(),
            name: Some("too-many".to_string()),
            resources: ResourceProfile::default(),
            declared_services: too_many,
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Api(e) if e.code == ErrorCode::InvalidRequest));

    // Duplicate port rejected.
    let err = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_reg_dup_port").unwrap(),
            snapshot_id: snap.snapshot_id.clone(),
            name: Some("dup-port".to_string()),
            resources: ResourceProfile::default(),
            declared_services: vec![
                DeclaredService {
                    name: "a".to_string(),
                    internal_port: 3000,
                },
                DeclaredService {
                    name: "b".to_string(),
                    internal_port: 3000,
                },
            ],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Api(e) if e.code == ErrorCode::InvalidRequest));

    // Duplicate name rejected.
    let err = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_reg_dup_name").unwrap(),
            snapshot_id: snap.snapshot_id.clone(),
            name: Some("dup-name".to_string()),
            resources: ResourceProfile::default(),
            declared_services: vec![
                DeclaredService {
                    name: "web".to_string(),
                    internal_port: 3000,
                },
                DeclaredService {
                    name: "web".to_string(),
                    internal_port: 3001,
                },
            ],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Api(e) if e.code == ErrorCode::InvalidRequest));

    // Arbitrary upstream fields rejected over the wire via raw frame.
    let mut raw = UnixStream::connect(daemon.socket_path()).await.unwrap();
    let hello = RequestEnvelope {
        request_id: 1,
        request: Request::Hello(HelloRequest {
            client_version: PROTOCOL_VERSION,
            client_name: "upstream-reject".to_string(),
            client_impl_version: None,
            required_capabilities: vec![Capability::ServiceStreamV1],
        }),
    };
    write_frame(&mut raw, &Frame::control_json(&hello).unwrap())
        .await
        .unwrap();
    let _ = read_frame(&mut raw, FrameLimits::default()).await.unwrap().unwrap();

    for payload in [
        r#"{"request_id":2,"request":{"method":"open_service_stream","params":{"env_id":"env_0123456789abcdef","expected_generation":1,"internal_port":3000,"host":"example.com"}}}"#,
        r#"{"request_id":2,"request":{"method":"open_service_stream","params":{"env_id":"env_0123456789abcdef","expected_generation":1,"internal_port":3000,"addr":"127.0.0.1:8080"}}}"#,
        r#"{"request_id":2,"request":{"method":"open_service_stream","params":{"env_id":"env_0123456789abcdef","expected_generation":1,"internal_port":3000,"url":"http://127.0.0.1:3000"}}}"#,
        r#"{"request_id":2,"request":{"method":"open_service_stream","params":{"env_id":"env_0123456789abcdef","expected_generation":0,"internal_port":3000}}}"#,
        r#"{"request_id":2,"request":{"method":"open_service_stream","params":{"env_id":"env_0123456789abcdef","expected_generation":1,"internal_port":0}}}"#,
    ] {
        let mut s = UnixStream::connect(daemon.socket_path()).await.unwrap();
        write_frame(&mut s, &Frame::control_json(&hello).unwrap()).await.unwrap();
        let _ = read_frame(&mut s, FrameLimits::default()).await.unwrap().unwrap();
        write_frame(
            &mut s,
            &Frame {
                frame_type: FrameType::ControlJson,
                stream_id: CONTROL_STREAM_ID,
                payload: payload.as_bytes().to_vec(),
            },
        )
        .await
        .unwrap();
        let resp = read_frame(&mut s, FrameLimits::default()).await.unwrap().unwrap();
        let env: ResponseEnvelope = serde_json::from_slice(&resp.payload).unwrap();
        match env.outcome {
            ResponseOutcome::Err { error } => assert_eq!(error.code, ErrorCode::InvalidRequest),
            other => panic!("expected InvalidRequest for {payload}, got {other:?}"),
        }
    }

    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn service_inspection_and_distinct_unavailable_vs_not_listening_errors() {
    // Bind a host loopback decoy to ensure nothing ever falls back to host loopback.
    let decoy = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let decoy_port = decoy.local_addr().unwrap().port();
    let decoy_hits = Arc::new(AtomicUsize::new(0));
    let decoy_hits_cl = decoy_hits.clone();
    let decoy_task = tokio::spawn(async move {
        while let Ok((_s, _)) = decoy.accept().await {
            decoy_hits_cl.fetch_add(1, Ordering::SeqCst);
        }
    });

    let (_dir, rt, daemon) = setup_daemon_with_services(DaemonConfig::new("ignored")).await;
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();

    let snap = client
        .import_snapshot(
            OperationId::parse("op_insp_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &sample_archive(),
        )
        .await
        .unwrap()
        .snapshot;

    let env = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_insp_create").unwrap(),
            snapshot_id: snap.snapshot_id.clone(),
            name: Some("inspect-me".to_string()),
            resources: ResourceProfile::default(),
            declared_services: vec![
                DeclaredService {
                    name: "web".to_string(),
                    internal_port: 3000,
                },
                DeclaredService {
                    name: "decoy_port".to_string(),
                    internal_port: decoy_port,
                },
            ],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;

    let env = client
        .start_environment(OperationId::parse("op_insp_start").unwrap(), env.env_id)
        .await
        .unwrap()
        .environment;

    // Running but no listener on 3000 or decoy_port -> NotListening + ServiceNotListening.
    let svcs = client
        .list_services(env.env_id.clone(), RunGeneration::new(1))
        .await
        .unwrap();
    assert_eq!(svcs[0].status, ServiceStatus::NotListening);
    assert_eq!(svcs[1].status, ServiceStatus::NotListening);

    let err = client
        .open_service_stream(OpenServiceStreamRequest {
            env_id: env.env_id.clone(),
            expected_generation: RunGeneration::new(1),
            internal_port: decoy_port,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Api(e) if e.code == ErrorCode::ServiceNotListening));
    assert_eq!(decoy_hits.load(Ordering::SeqCst), 0);

    // Bind simulated service on 3000 -> Listening.
    rt.bind_simulated_service(env.env_id.clone(), 3000, http_service_handler("live-env"));
    let svc = client
        .inspect_service(env.env_id.clone(), RunGeneration::new(1), 3000)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(svc.status, ServiceStatus::Listening);

    // Connector fault -> ServiceUnavailable (distinct from ServiceNotListening).
    rt.set_service_connector_fault(env.env_id.clone(), Some("simulated netns error".into()));
    let svcs = client
        .list_services(env.env_id.clone(), RunGeneration::new(1))
        .await
        .unwrap();
    assert_eq!(svcs[0].status, ServiceStatus::Unavailable);
    let err = client
        .open_service_stream(OpenServiceStreamRequest {
            env_id: env.env_id.clone(),
            expected_generation: RunGeneration::new(1),
            internal_port: 3000,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Api(e) if e.code == ErrorCode::ServiceUnavailable));
    rt.set_service_connector_fault(env.env_id.clone(), None);

    // Unknown declared service name -> NotFound.
    let err = client
        .open_named_service_stream(env.env_id.clone(), RunGeneration::new(1), "missing")
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Api(e) if e.code == ErrorCode::NotFound));

    // Stopped -> ServiceUnavailable (not ServiceNotListening).
    client
        .stop_environment(
            OperationId::parse("op_insp_stop").unwrap(),
            env.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    let svcs = client
        .list_services(env.env_id.clone(), RunGeneration::new(1))
        .await
        .unwrap();
    assert_eq!(svcs[0].status, ServiceStatus::Unavailable);
    let err = client
        .open_service_stream(OpenServiceStreamRequest {
            env_id: env.env_id.clone(),
            expected_generation: RunGeneration::new(1),
            internal_port: 3000,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Api(e) if e.code == ErrorCode::ServiceUnavailable));

    // Deleted -> NotFound.
    client
        .delete_environment(
            OperationId::parse("op_insp_del").unwrap(),
            env.env_id.clone(),
            env.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    let err = client
        .open_service_stream(OpenServiceStreamRequest {
            env_id: env.env_id,
            expected_generation: RunGeneration::new(1),
            internal_port: 3000,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Api(e) if e.code == ErrorCode::NotFound));

    assert_eq!(decoy_hits.load(Ordering::SeqCst), 0);
    decoy_task.abort();
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_same_port_http_websocket_large_window_half_close_and_cancel() {
    let (_dir, rt, daemon) = setup_daemon_with_services(DaemonConfig::new("ignored")).await;
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let snap = client
        .import_snapshot(
            OperationId::parse("op_mux_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &sample_archive(),
        )
        .await
        .unwrap()
        .snapshot;

    let env_a = create_and_start_env(&mut client, &snap.snapshot_id, "mux-a", 8).await;
    let env_b = create_and_start_env(&mut client, &snap.snapshot_id, "mux-b", 8).await;

    rt.bind_simulated_service(env_a.env_id.clone(), 3000, ws_and_echo_handler("copy-a"));
    rt.bind_simulated_service(env_b.env_id.clone(), 3000, ws_and_echo_handler("copy-b"));
    rt.bind_simulated_service(env_a.env_id.clone(), 3001, halfclose_handler("copy-a"));
    rt.bind_simulated_service(env_b.env_id.clone(), 4000, large_download_handler(400 * 1024));

    // Concurrent HTTP & named-service selection on same port 3000 over one client connection.
    let mut s_a = client
        .open_named_service_stream(env_a.env_id.clone(), RunGeneration::new(1), "web")
        .await
        .unwrap();
    let mut s_b = client
        .open_service_stream(OpenServiceStreamRequest {
            env_id: env_b.env_id.clone(),
            expected_generation: RunGeneration::new(1),
            internal_port: 3000,
        })
        .await
        .unwrap();
    assert_eq!(s_a.internal_port(), 3000);
    assert_eq!(s_b.internal_port(), 3000);

    s_a.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    s_b.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        .await
        .unwrap();
    let body_a = String::from_utf8(s_a.read_to_end().await.unwrap()).unwrap();
    let body_b = String::from_utf8(s_b.read_to_end().await.unwrap()).unwrap();
    assert!(body_a.contains("\"instance\":\"copy-a\""), "body_a={body_a}");
    assert!(body_b.contains("\"instance\":\"copy-b\""), "body_b={body_b}");

    // Concurrent WebSocket exchange on both envs on port 3000.
    let mut ws_a = client
        .open_named_service_stream(env_a.env_id.clone(), RunGeneration::new(1), "web")
        .await
        .unwrap();
    let mut ws_b = client
        .open_named_service_stream(env_b.env_id.clone(), RunGeneration::new(1), "web")
        .await
        .unwrap();
    let upgrade = b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
    ws_a.write_all(upgrade).await.unwrap();
    ws_b.write_all(upgrade).await.unwrap();
    let (ha, _) = read_http_headers(&mut ws_a).await;
    let (hb, _) = read_http_headers(&mut ws_b).await;
    assert!(String::from_utf8_lossy(&ha).starts_with("HTTP/1.1 101"));
    assert!(String::from_utf8_lossy(&hb).starts_with("HTTP/1.1 101"));

    ws_a.write_all(&encode_ws_frame(0x1, b"hello-a", true))
        .await
        .unwrap();
    ws_b.write_all(&encode_ws_frame(0x1, b"hello-b", true))
        .await
        .unwrap();
    let (op_a, p_a) = read_ws_frame_from_stream(&mut ws_a).await;
    let (op_b, p_b) = read_ws_frame_from_stream(&mut ws_b).await;
    assert_eq!(op_a, 0x1);
    assert_eq!(op_b, 0x1);
    assert_eq!(String::from_utf8(p_a).unwrap(), "echo:copy-a:hello-a");
    assert_eq!(String::from_utf8(p_b).unwrap(), "echo:copy-b:hello-b");

    // Cancel ws_a explicitly and verify ws_b keeps working undisturbed.
    ws_a.cancel().await.unwrap();
    ws_b.write_all(&encode_ws_frame(0x9, b"ping-1", true))
        .await
        .unwrap();
    let (pong_op, pong_payload) = read_ws_frame_from_stream(&mut ws_b).await;
    assert_eq!(pong_op, 0xA);
    assert_eq!(pong_payload, b"ping-1");
    ws_b.write_all(&encode_ws_frame(0x8, &[], true))
        .await
        .unwrap();
    let _ = ws_b.read_to_end().await.unwrap();

    // Large half-close upload (>300 KiB exercises client->daemon StreamWindowUpdate).
    let big_upload = vec![b'X'; 340 * 1024];
    let expected_digest = hex::encode(Sha256::digest(&big_upload));
    let hc = client
        .open_named_service_stream(env_a.env_id.clone(), RunGeneration::new(1), "halfclose")
        .await
        .unwrap();
    let (mut hc_r, mut hc_w) = hc.split();
    hc_w.write_all(&big_upload).await.unwrap();
    hc_w.half_close().await.unwrap();
    drop(hc_w);
    let reply = String::from_utf8(hc_r.read_to_end().await.unwrap()).unwrap();
    assert_eq!(
        reply,
        format!("HALFCLOSE_OK:copy-a:{}:{expected_digest}\n", big_upload.len())
    );

    // Large download (>300 KiB exercises daemon->client StreamWindowUpdate).
    let mut dl = client
        .open_service_stream(OpenServiceStreamRequest {
            env_id: env_b.env_id.clone(),
            expected_generation: RunGeneration::new(1),
            internal_port: 4000,
        })
        .await
        .unwrap();
    let downloaded = dl.read_to_end().await.unwrap();
    assert_eq!(downloaded.len(), 400 * 1024);
    assert!(downloaded.iter().all(|&b| b == b'Z'));

    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn active_stream_bounds_per_env_per_conn_and_global() {
    let mut cfg = DaemonConfig::new("ignored");
    cfg.max_total_service_streams = 3;
    let (_dir, rt, daemon) = setup_daemon_with_services(cfg).await;
    let mut c1 = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let mut c2 = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();

    let snap = c1
        .import_snapshot(
            OperationId::parse("op_bound_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &sample_archive(),
        )
        .await
        .unwrap()
        .snapshot;

    let env_a = create_and_start_env(&mut c1, &snap.snapshot_id, "bound-a", 2).await;
    let env_b = create_and_start_env(&mut c1, &snap.snapshot_id, "bound-b", 2).await;
    rt.bind_simulated_service(env_a.env_id.clone(), 3000, hold_open_handler());
    rt.bind_simulated_service(env_b.env_id.clone(), 3000, hold_open_handler());

    let s1 = c1
        .open_named_service_stream(env_a.env_id.clone(), RunGeneration::new(1), "web")
        .await
        .unwrap();
    let s2 = c1
        .open_named_service_stream(env_a.env_id.clone(), RunGeneration::new(1), "web")
        .await
        .unwrap();

    // Active count reported on inspect_environment.
    let detail = c1.inspect_environment(env_a.env_id.clone()).await.unwrap();
    assert_eq!(detail.active_service_streams, 2);

    // 3rd stream on env_a hits per-env cap.
    let err = c2
        .open_named_service_stream(env_a.env_id.clone(), RunGeneration::new(1), "web")
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Api(e) if e.code == ErrorCode::ResourceLimitExceeded));

    // 1st stream on env_b succeeds (global = 3).
    let s3 = c2
        .open_named_service_stream(env_b.env_id.clone(), RunGeneration::new(1), "web")
        .await
        .unwrap();

    // 2nd stream on env_b hits global cap.
    let err = c2
        .open_named_service_stream(env_b.env_id.clone(), RunGeneration::new(1), "web")
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Api(e) if e.code == ErrorCode::ResourceLimitExceeded));

    // Cancelling s1 releases slot immediately.
    s1.cancel().await.unwrap();
    tokio::time::sleep(Duration::from_millis(50)).await;
    let detail_after = c1.inspect_environment(env_a.env_id.clone()).await.unwrap();
    assert_eq!(detail_after.active_service_streams, 1);

    // Client disconnect releases remaining slots without stopping envs.
    drop(s2);
    drop(c1);
    tokio::time::sleep(Duration::from_millis(50)).await;
    let detail_after_dc = c2.inspect_environment(env_a.env_id.clone()).await.unwrap();
    assert_eq!(detail_after_dc.active_service_streams, 0);
    assert_eq!(
        detail_after_dc.state,
        mitibox_protocol::EnvironmentState::Running
    );

    drop(s3);
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_sided_stop_delete_and_generation_change_invalidate_streams_and_handles() {
    let (_dir, rt, daemon) = setup_daemon_with_services(DaemonConfig::new("ignored")).await;
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let snap = client
        .import_snapshot(
            OperationId::parse("op_inv_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &sample_archive(),
        )
        .await
        .unwrap()
        .snapshot;

    let env_a = create_and_start_env(&mut client, &snap.snapshot_id, "inv-a", 4).await;
    let env_b = create_and_start_env(&mut client, &snap.snapshot_id, "inv-b", 4).await;
    rt.bind_simulated_service(env_a.env_id.clone(), 3000, hold_open_handler());
    rt.bind_simulated_service(env_b.env_id.clone(), 3000, hold_open_handler());

    let mut s_a = client
        .open_named_service_stream(env_a.env_id.clone(), RunGeneration::new(1), "web")
        .await
        .unwrap();
    let mut s_b = client
        .open_named_service_stream(env_b.env_id.clone(), RunGeneration::new(1), "web")
        .await
        .unwrap();

    // Stop env_a from the same multiplexed client connection while both streams are live.
    client
        .stop_environment(
            OperationId::parse("op_inv_stop_a").unwrap(),
            env_a.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();

    // s_a must reset with ServiceUnavailable.
    let err_a = timeout(Duration::from_secs(2), s_a.read_to_end())
        .await
        .expect("s_a should reset promptly on stop")
        .unwrap_err();
    assert!(matches!(err_a, ClientError::Api(e) if e.code == ErrorCode::ServiceUnavailable));

    // s_b keeps echoing normally.
    s_b.write_all(b"still-alive").await.unwrap();
    let mut buf = [0u8; 32];
    let n = s_b.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n], b"still-alive");

    // Resume env_a -> gen 2. Stale gen 1 handle rejected with StaleGeneration.
    let resumed_a = client
        .resume_environment(
            OperationId::parse("op_inv_resume_a").unwrap(),
            env_a.env_id.clone(),
        )
        .await
        .unwrap()
        .environment;
    assert_eq!(resumed_a.run_generation, RunGeneration::new(2));

    let stale_err = client
        .open_service_stream(OpenServiceStreamRequest {
            env_id: env_a.env_id.clone(),
            expected_generation: RunGeneration::new(1),
            internal_port: 3000,
        })
        .await
        .unwrap_err();
    assert!(matches!(stale_err, ClientError::Api(e) if e.code == ErrorCode::StaleGeneration));

    // Gen 2 works cleanly.
    let mut s_a2 = client
        .open_named_service_stream(env_a.env_id.clone(), RunGeneration::new(2), "web")
        .await
        .unwrap();
    s_a2.write_all(b"gen2").await.unwrap();
    let n2 = s_a2.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n2], b"gen2");

    // Stop and delete env_a -> open handle returns NotFound, s_b still alive.
    client
        .stop_environment(
            OperationId::parse("op_inv_stop_a2").unwrap(),
            env_a.env_id.clone(),
            Some(RunGeneration::new(2)),
        )
        .await
        .unwrap();
    let err_a2 = timeout(Duration::from_secs(2), s_a2.read_to_end())
        .await
        .unwrap()
        .unwrap_err();
    assert!(matches!(err_a2, ClientError::Api(e) if e.code == ErrorCode::ServiceUnavailable));

    client
        .delete_environment(
            OperationId::parse("op_inv_del_a").unwrap(),
            env_a.env_id.clone(),
            env_a.env_id.clone(),
            Some(RunGeneration::new(2)),
        )
        .await
        .unwrap();
    let del_err = client
        .open_service_stream(OpenServiceStreamRequest {
            env_id: env_a.env_id,
            expected_generation: RunGeneration::new(2),
            internal_port: 3000,
        })
        .await
        .unwrap_err();
    assert!(matches!(del_err, ClientError::Api(e) if e.code == ErrorCode::NotFound));

    s_b.write_all(b"after-del").await.unwrap();
    let n_b = s_b.read(&mut buf).await.unwrap();
    assert_eq!(&buf[..n_b], b"after-del");

    drop(s_b);
    daemon.shutdown().await;
}
