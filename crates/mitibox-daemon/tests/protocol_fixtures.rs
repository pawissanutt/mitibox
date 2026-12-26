use std::path::PathBuf;
use std::sync::Arc;

use mitibox_client::{ClientConfig, ClientError, MitiBoxClient};
use mitibox_daemon::{DaemonConfig, MitiBoxDaemon};
use mitibox_protocol::frame::async_io::{read_frame, write_frame};
use mitibox_protocol::messages::ResponseOutcome;
use mitibox_protocol::{
    Capability, CreateEnvironmentRequest, DeclaredService, EnvironmentState, ErrorCode, Frame,
    FrameLimits, FrameType, HelloRequest, ImportSnapshotRequest, OpenServiceStreamRequest,
    OpenShellRequest, OperationId, ProtocolVersion, Request, RequestEnvelope, Response,
    ResponseEnvelope, ResourceProfile, RunGeneration, ShellMode, SnapshotDigest, SnapshotFormat,
    CONTROL_STREAM_ID, PROTOCOL_VERSION,
};
use mitibox_runtime::{FakeRuntime, UstarBuilder};
use serde_json::Value;
use tokio::io::AsyncWriteExt;
use tokio::net::UnixStream;

fn fixtures_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("fixtures/protocol/v1")
}

fn load_fixture(name: &str) -> Value {
    let path = fixtures_dir().join(name);
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("failed to read fixture {}: {e}", path.display()));
    serde_json::from_str(&raw)
        .unwrap_or_else(|e| panic!("invalid JSON in fixture {}: {e}", path.display()))
}

fn build_sample_archive(content: &[u8]) -> Vec<u8> {
    let mut builder = UstarBuilder::new();
    builder.add_dir("app", 0o755).unwrap();
    builder.add_file("app/server.js", 0o644, content).unwrap();
    builder.finish()
}

fn error_code_str(code: ErrorCode) -> String {
    serde_json::to_value(code)
        .unwrap()
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn fixture_client_compatibility_and_no_podman_handles_leaked() {
    let fixture = load_fixture("client_compatibility.json");
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("private/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::default_fake());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), runtime)
        .await
        .unwrap();

    // Verify each handshake vector from fixture over raw framed socket.
    for case in fixture["handshakes"].as_array().unwrap() {
        let case_name = case["name"].as_str().unwrap();
        let mut stream = UnixStream::connect(daemon.socket_path()).await.unwrap();
        let req_bytes = serde_json::to_vec(&case["request"]).unwrap();
        let frame = Frame {
            frame_type: FrameType::ControlJson,
            stream_id: CONTROL_STREAM_ID,
            payload: req_bytes,
        };
        write_frame(&mut stream, &frame).await.unwrap();

        let resp_frame = read_frame(&mut stream, FrameLimits::default())
            .await
            .unwrap()
            .expect("expected server hello");
        let resp_text = String::from_utf8(resp_frame.payload.clone()).unwrap();
        for forbidden in fixture["forbidden_response_substrings"].as_array().unwrap() {
            let needle = forbidden.as_str().unwrap();
            assert!(
                !resp_text.contains(needle),
                "case {case_name}: hello leaked forbidden token '{needle}': {resp_text}"
            );
        }

        let env: ResponseEnvelope = serde_json::from_slice(&resp_frame.payload).unwrap();
        match env.outcome {
            ResponseOutcome::Ok {
                response: Response::Hello(hello),
            } => {
                let expected: ProtocolVersion =
                    serde_json::from_value(case["expected_negotiated_version"].clone()).unwrap();
                assert_eq!(hello.negotiated_version, expected, "case {case_name}");
                assert!(hello.runtime.ready);
                assert!(hello.runtime.is_test_runtime);
            }
            other => panic!("case {case_name}: unexpected outcome {other:?}"),
        }
    }

    // Verify typed Rust client negotiation, status, explicit unsupported capabilities, and no leaked handles.
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert!(client.supports(Capability::LifecycleV1));
    assert!(client.supports(Capability::SnapshotImportV1));
    assert!(client.supports(Capability::StreamCancellationV1));

    for cap_val in fixture["required_unsupported_capabilities_on_fake_runtime"]
        .as_array()
        .unwrap()
    {
        let cap: Capability = serde_json::from_value(cap_val.clone()).unwrap();
        assert!(!client.supports(cap), "{cap} must not be marked supported");
        assert!(
            client.capabilities().unsupported_reason(cap).is_some(),
            "{cap} must have an explicit unsupported reason"
        );
    }

    let status = client.status().await.unwrap();
    assert_eq!(status.protocol_version, PROTOCOL_VERSION);
    assert!(status.runtime.ready);
    assert!(status.runtime.is_test_runtime);

    // Import snapshot + create + start + inspect and verify serialized payloads contain zero forbidden handles.
    let archive = build_sample_archive(b"console.log('hello');\n");
    let snap = client
        .import_snapshot(
            OperationId::parse("op_compat_snap_1").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();
    assert!(!snap.replayed);

    let created = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_compat_env_1").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("web-copy-a".to_string()),
            resources: ResourceProfile::default(),
            declared_services: vec![DeclaredService {
                name: "web".to_string(),
                internal_port: 3000,
            }],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap();

    let started = client
        .start_environment(
            OperationId::parse("op_compat_start_1").unwrap(),
            created.environment.env_id.clone(),
        )
        .await
        .unwrap();
    assert_eq!(started.environment.state, EnvironmentState::Running);
    assert_eq!(started.environment.run_generation, RunGeneration::new(1));

    let inspected = client
        .inspect_environment(created.environment.env_id.clone())
        .await
        .unwrap();
    let status_after = client.status().await.unwrap();
    assert_eq!(status_after.environment_count, 1);
    assert_eq!(status_after.running_environment_count, 1);

    let combined_json = format!(
        "{}\n{}\n{}",
        serde_json::to_string(&status_after).unwrap(),
        serde_json::to_string(&inspected).unwrap(),
        serde_json::to_string(&snap).unwrap()
    );
    for forbidden in fixture["forbidden_response_substrings"].as_array().unwrap() {
        let needle = forbidden.as_str().unwrap();
        assert!(
            !combined_json.contains(needle),
            "serialized API response leaked forbidden token '{needle}': {combined_json}"
        );
    }

    // Explicitly calling unsupported capabilities returns typed UnsupportedCapability.
    let shell_err = client
        .open_shell(OpenShellRequest {
            env_id: created.environment.env_id.clone(),
            expected_generation: RunGeneration::new(1),
            shell_id: None,
            mode: ShellMode::ReadWrite,
            cols: 80,
            rows: 24,
            replay_bytes: 0,
        })
        .await
        .unwrap_err();
    match shell_err {
        ClientError::Api(api) => assert_eq!(api.code, ErrorCode::UnsupportedCapability),
        other => panic!("expected Api(UnsupportedCapability), got {other:?}"),
    }

    let svc_err = client
        .open_service_stream(OpenServiceStreamRequest {
            env_id: created.environment.env_id.clone(),
            expected_generation: RunGeneration::new(1),
            internal_port: 3000,
        })
        .await
        .unwrap_err();
    match svc_err {
        ClientError::Api(api) => assert_eq!(api.code, ErrorCode::UnsupportedCapability),
        other => panic!("expected Api(UnsupportedCapability), got {other:?}"),
    }

    // Handshake requiring an unsupported capability fails explicitly at Hello.
    let bad_cap_cfg = ClientConfig {
        required_capabilities: vec![Capability::ShellAttachV1],
        ..ClientConfig::default()
    };
    let err = MitiBoxClient::connect_with_config(daemon.socket_path(), bad_cap_cfg)
        .await
        .err()
        .expect("handshake requiring unsupported capability must fail");
    match err {
        ClientError::Api(api) => assert_eq!(api.code, ErrorCode::UnsupportedCapability),
        other => panic!("expected Api(UnsupportedCapability), got {other:?}"),
    }

    daemon.shutdown().await;
}

#[tokio::test]
async fn fixture_version_mismatch_rejected_cleanly() {
    let fixture = load_fixture("version_mismatch.json");
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("private/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::default_fake());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), runtime)
        .await
        .unwrap();

    for case in fixture["cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let client_version: ProtocolVersion =
            serde_json::from_value(case["client_version"].clone()).unwrap();
        let expected_code = case["expected_error_code"].as_str().unwrap();

        let cfg = ClientConfig {
            client_version,
            ..ClientConfig::default()
        };
        let err = MitiBoxClient::connect_with_config(daemon.socket_path(), cfg)
            .await
            .err()
            .unwrap_or_else(|| panic!("case {name}: expected version mismatch error"));
        match err {
            ClientError::Api(api) => {
                assert_eq!(error_code_str(api.code), expected_code, "case {name}");
                assert!(api.details.contains_key("client_version"));
                assert!(api.details.contains_key("server_version"));
            }
            other => panic!("case {name}: expected ClientError::Api, got {other:?}"),
        }
    }

    daemon.shutdown().await;
}

#[tokio::test]
async fn fixture_malformed_inputs_and_snapshot_vectors_rejected() {
    let fixture = load_fixture("malformed_inputs.json");
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("private/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::default_fake());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), runtime)
        .await
        .unwrap();

    // 1. Raw frame header malformed vectors sent directly over the Unix socket.
    for case in fixture["raw_frame_headers"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let header_bytes = hex::decode(case["header_hex"].as_str().unwrap()).unwrap();
        let expected_code = case["expected_error_code"].as_str().unwrap();

        let mut stream = UnixStream::connect(daemon.socket_path()).await.unwrap();
        stream.write_all(&header_bytes).await.unwrap();
        stream.flush().await.unwrap();

        let resp_frame = read_frame(&mut stream, FrameLimits::default())
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("case {name}: expected typed error frame"));
        let env: ResponseEnvelope = serde_json::from_slice(&resp_frame.payload).unwrap();
        match env.outcome {
            ResponseOutcome::Err { error } => {
                assert_eq!(error_code_str(error.code), expected_code, "case {name}");
            }
            other => panic!("case {name}: expected error outcome, got {other:?}"),
        }
    }

    // 2. Pre-handshake RPCs rejected before Hello.
    for case in fixture["pre_handshake_requests"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let json = case["json"].as_str().unwrap();
        let expected_code = case["expected_error_code"].as_str().unwrap();

        let mut stream = UnixStream::connect(daemon.socket_path()).await.unwrap();
        let frame = Frame {
            frame_type: FrameType::ControlJson,
            stream_id: CONTROL_STREAM_ID,
            payload: json.as_bytes().to_vec(),
        };
        write_frame(&mut stream, &frame).await.unwrap();

        let resp_frame = read_frame(&mut stream, FrameLimits::default())
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("case {name}: expected typed error frame"));
        let env: ResponseEnvelope = serde_json::from_slice(&resp_frame.payload).unwrap();
        match env.outcome {
            ResponseOutcome::Err { error } => {
                assert_eq!(error_code_str(error.code), expected_code, "case {name}");
            }
            other => panic!("case {name}: expected error outcome, got {other:?}"),
        }
    }

    // 3. Post-handshake malformed control JSON inputs.
    for case in fixture["post_handshake_control_inputs"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let raw_payload = case["raw_payload"].as_str().unwrap();
        let expected_code = case["expected_error_code"].as_str().unwrap();

        let mut stream = UnixStream::connect(daemon.socket_path()).await.unwrap();
        let hello = RequestEnvelope {
            request_id: 1,
            request: Request::Hello(HelloRequest {
                client_version: PROTOCOL_VERSION,
                client_name: "malformed-fixture".to_string(),
                client_impl_version: None,
                required_capabilities: vec![],
            }),
        };
        write_frame(&mut stream, &Frame::control_json(&hello).unwrap())
            .await
            .unwrap();
        let _ = read_frame(&mut stream, FrameLimits::default())
            .await
            .unwrap()
            .unwrap();

        let bad_frame = Frame {
            frame_type: FrameType::ControlJson,
            stream_id: CONTROL_STREAM_ID,
            payload: raw_payload.as_bytes().to_vec(),
        };
        write_frame(&mut stream, &bad_frame).await.unwrap();

        let resp_frame = read_frame(&mut stream, FrameLimits::default())
            .await
            .unwrap()
            .unwrap_or_else(|| panic!("case {name}: expected error response"));
        let env: ResponseEnvelope = serde_json::from_slice(&resp_frame.payload).unwrap();
        match env.outcome {
            ResponseOutcome::Err { error } => {
                assert_eq!(error_code_str(error.code), expected_code, "case {name}");
            }
            other => panic!("case {name}: expected error outcome, got {other:?}"),
        }
    }

    // 4. Malformed snapshot archive vectors streamed through MitiBoxClient.
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    for (idx, case) in fixture["malformed_snapshot_entries"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
    {
        let name = case["name"].as_str().unwrap();
        let path = case["path"].as_str().unwrap();
        let typeflag = case["typeflag"].as_str().unwrap().as_bytes()[0];
        let mode = u32::from_str_radix(case["mode_octal"].as_str().unwrap(), 8).unwrap();
        let linkname = case["linkname"].as_str().unwrap();
        let expected_code = case["expected_error_code"].as_str().unwrap();

        let mut builder = UstarBuilder::new();
        builder
            .write_raw_entry(path, typeflag, mode, linkname, b"")
            .unwrap();
        let archive = builder.finish();

        let err = client
            .import_snapshot(
                OperationId::parse(format!("op_bad_snap_{idx}")).unwrap(),
                SnapshotFormat::UstarV1,
                &archive,
            )
            .await
            .unwrap_err();
        match err {
            ClientError::Api(api) => {
                assert_eq!(error_code_str(api.code), expected_code, "case {name}");
            }
            other => panic!("case {name}: expected ClientError::Api, got {other:?}"),
        }
    }

    daemon.shutdown().await;
}

#[tokio::test]
async fn fixture_duplicate_requests_idempotent_replay_and_conflict() {
    let fixture = load_fixture("duplicate_requests.json");
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("private/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::default_fake());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), runtime.clone())
        .await
        .unwrap();

    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();

    let snap_op = OperationId::parse(fixture["snapshot_import_op_id"].as_str().unwrap()).unwrap();
    let archive = build_sample_archive(b"export default 3000;\n");

    let snap_first = client
        .import_snapshot(snap_op.clone(), SnapshotFormat::UstarV1, &archive)
        .await
        .unwrap();
    assert!(!snap_first.replayed);

    // Identical duplicate snapshot import replays immediately without re-importing.
    let snap_replay = client
        .import_snapshot(snap_op.clone(), SnapshotFormat::UstarV1, &archive)
        .await
        .unwrap();
    assert!(snap_replay.replayed);
    assert_eq!(snap_replay.snapshot, snap_first.snapshot);

    // Duplicate CreateEnvironment with identical OperationId creates ONLY ONCE.
    let create_op = OperationId::parse(fixture["create_env_op_id"].as_str().unwrap()).unwrap();
    let create_req = CreateEnvironmentRequest {
        operation_id: create_op.clone(),
        snapshot_id: snap_first.snapshot.snapshot_id.clone(),
        name: Some(
            fixture["create_env_initial_name"]
                .as_str()
                .unwrap()
                .to_string(),
        ),
        resources: ResourceProfile::default(),
        declared_services: vec![DeclaredService {
            name: "web".to_string(),
            internal_port: 3000,
        }],
        profile: mitibox_protocol::EnvironmentProfile::NodeShell,
        rust: None,
    };
    let created_first = client.create_environment(create_req.clone()).await.unwrap();
    assert!(!created_first.replayed);
    assert_eq!(runtime.total_created_sequence(), 1);

    let created_replay = client.create_environment(create_req.clone()).await.unwrap();
    assert!(created_replay.replayed);
    assert_eq!(created_replay.environment, created_first.environment);
    assert_eq!(runtime.total_created_sequence(), 1);

    // Conflicting duplicate OperationId with different parameters -> DuplicateOperationConflict.
    let mut conflicting_req = create_req;
    conflicting_req.name = Some(
        fixture["create_env_conflicting_name"]
            .as_str()
            .unwrap()
            .to_string(),
    );
    let conflict_err = client
        .create_environment(conflicting_req)
        .await
        .unwrap_err();
    let expected_conflict = fixture["expected_conflict_error_code"].as_str().unwrap();
    match conflict_err {
        ClientError::Api(api) => {
            assert_eq!(error_code_str(api.code), expected_conflict);
            assert_eq!(api.operation_id.as_ref(), Some(&create_op));
        }
        other => panic!("expected duplicate conflict, got {other:?}"),
    }

    // Start, stop, delete duplicates replay cleanly without double-advancing generation.
    let env_id = created_first.environment.env_id;
    let start_op = OperationId::parse(fixture["start_env_op_id"].as_str().unwrap()).unwrap();
    let s1 = client
        .start_environment(start_op.clone(), env_id.clone())
        .await
        .unwrap();
    assert_eq!(s1.environment.run_generation, RunGeneration::new(1));
    assert!(!s1.replayed);

    let s1_replay = client
        .start_environment(start_op, env_id.clone())
        .await
        .unwrap();
    assert!(s1_replay.replayed);
    assert_eq!(s1_replay.environment.run_generation, RunGeneration::new(1));

    let stop_op = OperationId::parse(fixture["stop_env_op_id"].as_str().unwrap()).unwrap();
    let st1 = client
        .stop_environment(stop_op.clone(), env_id.clone(), Some(RunGeneration::new(1)))
        .await
        .unwrap();
    assert!(!st1.replayed);
    let st1_replay = client
        .stop_environment(stop_op, env_id.clone(), Some(RunGeneration::new(1)))
        .await
        .unwrap();
    assert!(st1_replay.replayed);

    let del_op = OperationId::parse(fixture["delete_env_op_id"].as_str().unwrap()).unwrap();
    let d1 = client
        .delete_environment(
            del_op.clone(),
            env_id.clone(),
            env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    assert!(d1.deleted);
    assert!(!d1.replayed);
    let d1_replay = client
        .delete_environment(
            del_op,
            env_id.clone(),
            env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    assert!(d1_replay.deleted);
    assert!(d1_replay.replayed);

    daemon.shutdown().await;
}

#[tokio::test]
async fn snapshot_upload_supports_multi_chunk_flow_control_and_explicit_cancellation() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("private/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::default_fake());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), runtime)
        .await
        .unwrap();

    // 1. Multi-chunk archive exceeding initial 256 KiB stream window exercises StreamWindowUpdate.
    let big_file = vec![b'a'; 320 * 1024];
    let big_archive = build_sample_archive(&big_file);
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let imported = client
        .import_snapshot(
            OperationId::parse("op_multi_chunk_1").unwrap(),
            SnapshotFormat::UstarV1,
            &big_archive,
        )
        .await
        .unwrap();
    assert_eq!(imported.snapshot.total_file_bytes, big_file.len() as u64);

    // 2. Explicit mid-stream cancellation via StreamReset cancels upload cleanly without storing snapshot.
    let mut raw = UnixStream::connect(daemon.socket_path()).await.unwrap();
    let hello = RequestEnvelope {
        request_id: 1,
        request: Request::Hello(HelloRequest {
            client_version: PROTOCOL_VERSION,
            client_name: "cancel-test".to_string(),
            client_impl_version: None,
            required_capabilities: vec![Capability::StreamCancellationV1],
        }),
    };
    write_frame(&mut raw, &Frame::control_json(&hello).unwrap())
        .await
        .unwrap();
    let _ = read_frame(&mut raw, FrameLimits::default())
        .await
        .unwrap()
        .unwrap();

    let cancel_archive = build_sample_archive(b"will be cancelled");
    let digest = SnapshotDigest::from_bytes(&cancel_archive);
    let import_req = RequestEnvelope {
        request_id: 2,
        request: Request::ImportSnapshot(ImportSnapshotRequest {
            operation_id: OperationId::parse("op_cancel_upload_1").unwrap(),
            format: SnapshotFormat::UstarV1,
            declared_bytes: cancel_archive.len() as u64,
            declared_digest: digest,
        }),
    };
    write_frame(&mut raw, &Frame::control_json(&import_req).unwrap())
        .await
        .unwrap();

    let ready_frame = read_frame(&mut raw, FrameLimits::default())
        .await
        .unwrap()
        .unwrap();
    let ready_env: ResponseEnvelope = serde_json::from_slice(&ready_frame.payload).unwrap();
    let stream_id = match ready_env.outcome {
        ResponseOutcome::Ok {
            response: Response::ImportSnapshotUploadReady(r),
        } => r.stream_id,
        other => panic!("expected upload ready, got {other:?}"),
    };

    // Send one partial chunk then immediately cancel via StreamReset.
    write_frame(
        &mut raw,
        &Frame::stream_data(stream_id, cancel_archive[..128].to_vec()).unwrap(),
    )
    .await
    .unwrap();
    write_frame(&mut raw, &Frame::stream_reset(stream_id, None).unwrap())
        .await
        .unwrap();

    let cancel_resp_frame = read_frame(&mut raw, FrameLimits::default())
        .await
        .unwrap()
        .unwrap();
    let cancel_env: ResponseEnvelope = serde_json::from_slice(&cancel_resp_frame.payload).unwrap();
    match cancel_env.outcome {
        ResponseOutcome::Err { error } => assert_eq!(error.code, ErrorCode::Cancelled),
        other => panic!("expected Cancelled error, got {other:?}"),
    }

    // Confirm only the first snapshot was persisted (cancelled one was discarded).
    let status = client.status().await.unwrap();
    assert_eq!(status.snapshot_count, 1);

    daemon.shutdown().await;
}

#[test]
fn fixture_manifest_and_service_streams_contract_are_complete_and_valid() {
    let manifest = load_fixture("manifest.json");
    let proto_ver: ProtocolVersion =
        serde_json::from_value(manifest["protocol_version"].clone()).unwrap();
    assert_eq!(proto_ver, PROTOCOL_VERSION);
    assert_eq!(
        manifest["crate_version"].as_str().unwrap(),
        env!("CARGO_PKG_VERSION")
    );

    let caps: Vec<Capability> = manifest["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| serde_json::from_value(v.clone()).unwrap())
        .collect();
    assert_eq!(caps.as_slice(), Capability::ALL);

    for fname in manifest["fixtures"].as_array().unwrap() {
        let f = fname.as_str().unwrap();
        let loaded = load_fixture(f);
        assert_eq!(
            loaded["fixture_version"].as_str(),
            Some("1.0"),
            "fixture {f} must declare fixture_version 1.0"
        );
    }

    let svc = load_fixture("service_streams.json");
    let valid_req: OpenServiceStreamRequest =
        serde_json::from_value(svc["valid_open_service_stream_request"].clone()).unwrap();
    assert!(valid_req.validate().is_ok());

    for field in svc["forbidden_upstream_fields"].as_array().unwrap() {
        let f = field.as_str().unwrap();
        let raw = format!(
            r#"{{"env_id":"env_0123456789abcdef","expected_generation":1,"internal_port":3000,"{f}":"127.0.0.1"}}"#
        );
        assert!(
            serde_json::from_str::<OpenServiceStreamRequest>(&raw).is_err(),
            "forbidden upstream field '{f}' must fail strict deserialization"
        );
    }

    for case in svc["invalid_targets"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let parsed: OpenServiceStreamRequest =
            serde_json::from_str(case["payload"].as_str().unwrap()).unwrap();
        assert!(
            parsed.validate().is_err(),
            "invalid service stream target '{name}' must fail validation"
        );
    }
}
