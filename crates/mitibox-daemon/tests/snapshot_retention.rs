use mitibox_client::{ClientError, MitiBoxClient};
use mitibox_daemon::{DaemonConfig, MitiBoxDaemon};
use mitibox_protocol::{
    CreateEnvironmentRequest, EnvironmentId, EnvironmentState, ErrorCode, OperationId,
    SnapshotCleanupRequest, SnapshotDigest, SnapshotFormat, SnapshotId, SnapshotProtection,
};
use mitibox_runtime::{FakeRuntime, UstarBuilder};
use std::sync::Arc;

fn op(value: &str) -> OperationId {
    OperationId::parse(value).unwrap()
}

async fn import(client: &mut MitiBoxClient, name: &str, content: &[u8]) -> SnapshotId {
    let mut b = UstarBuilder::new();
    b.add_file("src/main.rs", 0o644, content).unwrap();
    client
        .import_snapshot(op(name), SnapshotFormat::UstarV1, &b.finish())
        .await
        .unwrap()
        .snapshot
        .snapshot_id
}

async fn create(client: &mut MitiBoxClient, name: &str, id: &SnapshotId) -> EnvironmentId {
    client
        .create_environment(CreateEnvironmentRequest {
            operation_id: op(name),
            snapshot_id: id.clone(),
            name: Some(name.into()),
            declared_services: vec![],
            resources: Default::default(),
            profile: Default::default(),
            rust: None,
        })
        .await
        .unwrap()
        .environment
        .env_id
}

fn request(ids: &[&SnapshotId], confirm: Option<SnapshotDigest>) -> SnapshotCleanupRequest {
    SnapshotCleanupRequest {
        operation_id: op("cleanup"),
        snapshot_ids: ids.iter().map(|id| (*id).clone()).collect(),
        dry_run: confirm.is_none(),
        confirm,
    }
}

#[tokio::test]
async fn shared_snapshot_survives_restarts_and_stale_previews_never_expand_or_shrink() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = DaemonConfig::new(tmp.path().join("sock/d.sock"));
    cfg.state_dir = Some(tmp.path().join("state"));
    let rt = Arc::new(FakeRuntime::default_fake());
    let daemon = MitiBoxDaemon::start(cfg.clone(), rt.clone()).await.unwrap();
    let mut c = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let a = import(&mut c, "import-a", b"alpha").await;
    assert_eq!(a, import(&mut c, "another-import", b"alpha").await);
    let b = import(&mut c, "import-b", b"beta").await;
    let preview = c.snapshot_cleanup(request(&[&a, &b], None)).await.unwrap();
    assert_eq!(preview.candidates.len(), 2);
    let first = create(&mut c, "first", &a).await;
    let second = create(&mut c, "second", &a).await;
    c.start_environment(op("start"), first.clone())
        .await
        .unwrap();
    let stale = c
        .snapshot_cleanup(request(&[&a, &b], preview.confirmation))
        .await;
    assert!(matches!(stale, Err(ClientError::Api(e)) if e.code == ErrorCode::Conflict));
    let list = c.list_snapshots().await.unwrap();
    assert_eq!(list.snapshots.len(), 2);
    let item = list.snapshots.iter().find(|i| i.snapshot_id == a).unwrap();
    assert_eq!(item.environments.len(), 2);
    assert!(item
        .environments
        .iter()
        .any(|e| e.state == EnvironmentState::Running));
    assert!(item
        .environments
        .iter()
        .any(|e| e.state == EnvironmentState::Stopped));
    c.stop_environment(op("stop"), first.clone(), None)
        .await
        .unwrap();
    c.delete_environment(op("delete-first"), first.clone(), first, None)
        .await
        .unwrap();
    drop(c);
    daemon.shutdown().await;
    let daemon = MitiBoxDaemon::start(cfg.clone(), rt.clone()).await.unwrap();
    let mut c = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let partial = c.snapshot_cleanup(request(&[&a, &b], None)).await.unwrap();
    assert_eq!(partial.candidates, std::slice::from_ref(&b));
    assert_eq!(partial.protected[0].environments[0].env_id, second);
    c.delete_environment(op("delete-second"), second.clone(), second, None)
        .await
        .unwrap();
    let stale = c
        .snapshot_cleanup(request(&[&b, &a], partial.confirmation))
        .await;
    assert!(matches!(stale, Err(ClientError::Api(e)) if e.code == ErrorCode::Conflict));
    let final_preview = c.snapshot_cleanup(request(&[&a], None)).await.unwrap();
    let apply = request(&[&a], final_preview.confirmation);
    let result = c.snapshot_cleanup(apply.clone()).await.unwrap();
    assert_eq!(result.deleted, std::slice::from_ref(&a));
    drop(c);
    daemon.shutdown().await;
    let daemon = MitiBoxDaemon::start(cfg.clone(), rt.clone()).await.unwrap();
    let mut c = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert!(c.snapshot_cleanup(apply.clone()).await.unwrap().replayed);
    let list = c.list_snapshots().await.unwrap();
    assert_eq!(list.snapshots.len(), 1);
    assert_eq!(list.snapshots[0].snapshot_id, b);
    assert_eq!(a, import(&mut c, "import-a", b"alpha").await);
    let stale = c
        .snapshot_cleanup(SnapshotCleanupRequest {
            operation_id: op("new-apply"),
            ..apply
        })
        .await;
    assert!(matches!(stale, Err(ClientError::Api(e)) if e.code == ErrorCode::Conflict));
    let env = create(&mut c, "recoverable", &a).await;
    rt.set_storage_ambiguous(&env, Some("unverified marker".into()));
    drop(c);
    daemon.shutdown().await;
    let daemon = MitiBoxDaemon::start(cfg, rt).await.unwrap();
    let mut c = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let blocked = c.snapshot_cleanup(request(&[&a], None)).await.unwrap();
    assert!(blocked.confirmation.is_none());
    assert!(blocked.protected[0]
        .protected_reasons
        .contains(&SnapshotProtection::UncertainOwnership));
    daemon.shutdown().await;
}

#[tokio::test]
async fn failed_receipt_write_must_recover_before_successful_replay() {
    let tmp = tempfile::tempdir().unwrap();
    let mut cfg = DaemonConfig::new(tmp.path().join("private/d.sock"));
    let state = tmp.path().join("state");
    cfg.state_dir = Some(state.clone());
    let rt = Arc::new(FakeRuntime::default_fake());
    let daemon = MitiBoxDaemon::start(cfg.clone(), rt.clone()).await.unwrap();
    let mut c = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let id = import(&mut c, "import", b"source").await;
    let token = c
        .snapshot_cleanup(request(&[&id], None))
        .await
        .unwrap()
        .confirmation;
    let apply = request(&[&id], token);
    // Make the next save fail without filling the filesystem. The clean state
    // does not need another full write before reclaiming storage.
    let dir = state.join("daemon");
    let moved = state.join("moved");
    std::fs::rename(&dir, &moved).unwrap();
    for _ in 0..2 {
        let failed = c.snapshot_cleanup(apply.clone()).await;
        assert!(matches!(failed, Err(ClientError::Api(e)) if e.code == ErrorCode::Internal));
        assert!(c.list_snapshots().await.unwrap().snapshots.is_empty());
    }
    std::fs::rename(moved, &dir).unwrap();
    assert!(c.snapshot_cleanup(apply.clone()).await.unwrap().replayed);
    // A schema-1 reader that knows no cleanup response can still load the old journal.
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("state.json")).unwrap()).unwrap();
    assert_eq!(json["schema_version"], 1);
    assert_eq!(json["operations"], serde_json::json!([]));
    assert_eq!(json["snapshot_receipts"].as_array().unwrap().len(), 1);
    drop(c);
    daemon.shutdown().await;
    let daemon = MitiBoxDaemon::start(cfg, rt).await.unwrap();
    let mut c = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert!(c.snapshot_cleanup(apply).await.unwrap().replayed);
    daemon.shutdown().await;
}

#[tokio::test]
async fn client_collects_all_inventory_pages_without_duplicates() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = DaemonConfig::new(tmp.path().join("private/d.sock"));
    let daemon = MitiBoxDaemon::start(cfg, Arc::new(FakeRuntime::default_fake()))
        .await
        .unwrap();
    let mut c = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    for n in 0..129u8 {
        import(&mut c, &format!("import-{n}"), &[n]).await;
    }
    let list = c.list_snapshots().await.unwrap();
    assert_eq!(list.snapshots.len(), 129);
    assert!(list
        .snapshots
        .windows(2)
        .all(|p| p[0].snapshot_id < p[1].snapshot_id));
    daemon.shutdown().await;
}
