use std::path::Path;
use std::sync::{Arc, Barrier};
use std::time::Duration;

use mitibox_client::{ClientError, MitiBoxClient};
use mitibox_daemon::{
    DaemonConfig, DaemonHandle, DaemonStateStore, HostCapacityLimits, InvalidationReason,
    MitiBoxDaemon, PendingOpKind, PendingOperation, PersistedEnvRecord, UncertainKind,
};
use mitibox_protocol::{
    CreateEnvironmentRequest, DeclaredService, EnvironmentId, EnvironmentState, ErrorCode,
    OperationId, Request, ResourceProfile, RunGeneration, SnapshotFormat, SnapshotId,
};
use mitibox_runtime::{
    ContainerRunState, FakeRuntime, FakeStartFault, FakeStopFault, ObservedContainer,
    OwnershipToken, RunOwnership, RuntimeAdapter, RuntimeInstanceId,
    StorageOwnership, StorageToken, UstarBuilder,
};

fn build_archive(content: &[u8]) -> Vec<u8> {
    let mut b = UstarBuilder::new();
    b.add_file("server.js", 0o644, content).unwrap();
    b.finish()
}

fn daemon_cfg(sock: &Path, state_dir: &Path, capacity: HostCapacityLimits) -> DaemonConfig {
    let mut cfg = DaemonConfig::new(sock);
    cfg.state_dir = Some(state_dir.to_path_buf());
    cfg.host_capacity = capacity;
    cfg
}

async fn start_daemon(
    sock: &Path,
    state_dir: &Path,
    capacity: HostCapacityLimits,
    runtime: Arc<FakeRuntime>,
) -> DaemonHandle {
    MitiBoxDaemon::start(daemon_cfg(sock, state_dir, capacity), runtime)
        .await
        .expect("daemon should start")
}

async fn import_sample_snapshot(client: &mut MitiBoxClient, op: &str) -> SnapshotId {
    let archive = build_archive(b"console.log('ok');\n");
    client
        .import_snapshot(OperationId::parse(op).unwrap(), SnapshotFormat::UstarV1, &archive)
        .await
        .unwrap()
        .snapshot
        .snapshot_id
}

fn small_profile() -> ResourceProfile {
    ResourceProfile {
        cpu_millicores: 250,
        memory_mib: 128,
        pids_max: 32,
        writable_disk_mib: 64,
        ..ResourceProfile::default()
    }
}

fn assert_no_internal_leaks(text: &str, state_dir: &Path, extra_secrets: &[&str]) {
    assert!(!text.contains(state_dir.to_str().unwrap()), "leaked state_dir in: {text}");
    assert!(!text.contains("inst_"), "leaked instance_id in: {text}");
    assert!(!text.contains("own_"), "leaked ownership_token in: {text}");
    assert!(!text.contains("stor_"), "leaked storage_token in: {text}");
    assert!(!text.contains("container_id"), "leaked container_id key in: {text}");
    for secret in extra_secrets {
        assert!(!text.contains(secret), "leaked secret '{secret}' in: {text}");
    }
}

fn make_unrelated_container(name: &str) -> ObservedContainer {
    ObservedContainer {
        container_id: format!("{}1111", "9".repeat(60)),
        container_name: name.to_string(),
        state: ContainerRunState::Running,
        managed_label: false,
        instance_id: None,
        env_id: None,
        generation: None,
        ownership_token: None,
        owner_uid: None,
    }
}

fn current_uid() -> u32 {
    mitibox_daemon::current_euid()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lost_replies_across_lifecycle_and_restart_replay_without_duplication() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let sock = dir.path().join("sock/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::default_fake());

    let daemon = start_daemon(&sock, &state_dir, HostCapacityLimits::default(), runtime.clone()).await;
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let snap_id = import_sample_snapshot(&mut client, "op_snap_lost_1").await;

    // 1. Create succeeds while client drops immediately mid-start-hook.
    let create_req = CreateEnvironmentRequest {
        operation_id: OperationId::parse("op_lost_create").unwrap(),
        snapshot_id: snap_id,
        name: Some("lost-reply-env".to_string()),
        resources: small_profile(),
        declared_services: vec![DeclaredService {
            name: "web".to_string(),
            internal_port: 3000,
        }],
        profile: mitibox_protocol::EnvironmentProfile::NodeShell,
        rust: None,
    };
    let created = client.create_environment(create_req.clone()).await.unwrap();
    let env_id = created.environment.env_id.clone();
    assert_eq!(runtime.total_created_sequence(), 1);

    // 2. Start op with barrier hook: disconnect client mid-flight, let operation commit durably.
    let entered = Arc::new(Barrier::new(2));
    let release = Arc::new(Barrier::new(2));
    let entered_hook = entered.clone();
    let release_hook = release.clone();
    runtime.set_start_hook(Some(Arc::new(move |_| {
        entered_hook.wait();
        release_hook.wait();
        Ok(())
    })));

    let sock_clone = sock.clone();
    let env_clone = env_id.clone();
    let client_task = tokio::spawn(async move {
        let mut c = MitiBoxClient::connect(&sock_clone).await.unwrap();
        let _ = c
            .start_environment(OperationId::parse("op_lost_start").unwrap(), env_clone)
            .await;
    });
    tokio::task::spawn_blocking(move || entered.wait())
        .await
        .unwrap();
    // Simulate client disconnect while daemon start RPC is still running.
    client_task.abort();
    let _ = client_task.await;
    tokio::task::spawn_blocking(move || release.wait())
        .await
        .unwrap();
    runtime.set_start_hook(None);

    // Wait briefly for detached start task to commit.
    let mut running = false;
    for _ in 0..40 {
        let detail = client.inspect_environment(env_id.clone()).await.unwrap();
        if detail.state == EnvironmentState::Running {
            running = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(running, "detached start operation must finish despite client disconnect");
    assert_eq!(runtime.total_started_containers(), 1);

    // Retry same start op after daemon restart -> must replay gen 1 without starting a 2nd container.
    daemon.shutdown().await;
    let daemon2 = start_daemon(&sock, &state_dir, HostCapacityLimits::default(), runtime.clone()).await;
    let mut client2 = MitiBoxClient::connect(daemon2.socket_path()).await.unwrap();

    let create_replay = client2.create_environment(create_req).await.unwrap();
    assert!(create_replay.replayed);
    assert_eq!(create_replay.environment.env_id, env_id);
    assert_eq!(runtime.total_created_sequence(), 1);

    let start_replay = client2
        .start_environment(OperationId::parse("op_lost_start").unwrap(), env_id.clone())
        .await
        .unwrap();
    assert!(start_replay.replayed);
    assert_eq!(start_replay.environment.run_generation, RunGeneration::new(1));
    assert_eq!(runtime.total_started_containers(), 1);

    // Stop and delete replays survive restart too.
    let stop_op = OperationId::parse("op_lost_stop").unwrap();
    let stopped = client2
        .stop_environment(stop_op.clone(), env_id.clone(), Some(RunGeneration::new(1)))
        .await
        .unwrap();
    assert!(!stopped.replayed);
    let del_op = OperationId::parse("op_lost_del").unwrap();
    let deleted = client2
        .delete_environment(
            del_op.clone(),
            env_id.clone(),
            env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    assert!(deleted.deleted && !deleted.replayed);

    daemon2.shutdown().await;
    let daemon3 = start_daemon(&sock, &state_dir, HostCapacityLimits::default(), runtime.clone()).await;
    let mut client3 = MitiBoxClient::connect(daemon3.socket_path()).await.unwrap();

    let stop_replay = client3
        .stop_environment(stop_op, env_id.clone(), Some(RunGeneration::new(1)))
        .await
        .unwrap();
    assert!(stop_replay.replayed);
    let del_replay = client3
        .delete_environment(
            del_op,
            env_id.clone(),
            env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    assert!(del_replay.deleted && del_replay.replayed);

    daemon3.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_disconnect_leaves_work_running_stop_invalidates_access_and_resume_advances_generation()
{
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let sock = dir.path().join("sock/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::default_fake());
    let daemon = start_daemon(&sock, &state_dir, HostCapacityLimits::default(), runtime.clone()).await;

    let mut client_a = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let snap_id = import_sample_snapshot(&mut client_a, "op_dc_snap").await;
    let env = client_a
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_dc_create").unwrap(),
            snapshot_id: snap_id,
            name: Some("disconnect-env".to_string()),
            resources: small_profile(),
            declared_services: vec![DeclaredService {
                name: "web".to_string(),
                internal_port: 3000,
            }],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;

    let started = client_a
        .start_environment(OperationId::parse("op_dc_start1").unwrap(), env.env_id.clone())
        .await
        .unwrap()
        .environment;
    assert_eq!(started.run_generation, RunGeneration::new(1));

    // Persist an edit and grab an active generation lease.
    runtime
        .write_simulated_file(&env.env_id, "notes.txt", b"retained-v1".to_vec())
        .unwrap();
    let mut lease = daemon
        .subscribe_generation_access(&env.env_id, RunGeneration::new(1))
        .expect("active lease must exist for running gen 1");
    assert!(lease.is_valid());

    // Client disconnects -> environment stays running and lease stays valid.
    drop(client_a);
    let mut client_b = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let insp = client_b.inspect_environment(env.env_id.clone()).await.unwrap();
    assert_eq!(insp.state, EnvironmentState::Running);
    assert!(lease.is_valid());
    assert_eq!(runtime.all_containers().len(), 1);

    // Stop invalidates active access, ends container, and retains edits.
    client_b
        .stop_environment(
            OperationId::parse("op_dc_stop1").unwrap(),
            env.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    assert_eq!(
        lease.wait_invalidated().await,
        Some(InvalidationReason::EnvironmentStopped)
    );
    assert!(runtime.all_containers().is_empty());
    assert_eq!(
        runtime.read_simulated_file(&env.env_id, "notes.txt"),
        Some(b"retained-v1".to_vec())
    );

    // Resume uses new generation 2 and keeps edits intact.
    let resumed = client_b
        .resume_environment(OperationId::parse("op_dc_resume").unwrap(), env.env_id.clone())
        .await
        .unwrap()
        .environment;
    assert_eq!(resumed.state, EnvironmentState::Running);
    assert_eq!(resumed.run_generation, RunGeneration::new(2));
    assert_eq!(
        runtime.read_simulated_file(&env.env_id, "notes.txt"),
        Some(b"retained-v1".to_vec())
    );

    // Stale generation 1 refused on stop, delete, and services.
    let stale_stop = client_b
        .stop_environment(
            OperationId::parse("op_dc_stale_stop").unwrap(),
            env.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap_err();
    assert!(matches!(stale_stop, ClientError::Api(e) if e.code == ErrorCode::StaleGeneration));

    let stale_svc = client_b
        .list_services(env.env_id.clone(), RunGeneration::new(1))
        .await
        .unwrap_err();
    assert!(matches!(stale_svc, ClientError::Api(e) if e.code == ErrorCode::StaleGeneration));

    let running_del = client_b
        .delete_environment(
            OperationId::parse("op_dc_run_del").unwrap(),
            env.env_id.clone(),
            env.env_id.clone(),
            Some(RunGeneration::new(2)),
        )
        .await
        .unwrap_err();
    assert!(matches!(running_del, ClientError::Api(e) if e.code == ErrorCode::Conflict));

    // Stop gen 2, verify wrong confirm_env_id and stale delete rejected, then clean delete.
    client_b
        .stop_environment(
            OperationId::parse("op_dc_stop2").unwrap(),
            env.env_id.clone(),
            Some(RunGeneration::new(2)),
        )
        .await
        .unwrap();

    let bad_confirm = client_b
        .delete_environment(
            OperationId::parse("op_dc_bad_confirm").unwrap(),
            env.env_id.clone(),
            EnvironmentId::parse("env_ffffffffffffffff").unwrap(),
            Some(RunGeneration::new(2)),
        )
        .await
        .unwrap_err();
    assert!(matches!(bad_confirm, ClientError::Api(e) if e.code == ErrorCode::InvalidRequest));

    let stale_del = client_b
        .delete_environment(
            OperationId::parse("op_dc_stale_del").unwrap(),
            env.env_id.clone(),
            env.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap_err();
    assert!(matches!(stale_del, ClientError::Api(e) if e.code == ErrorCode::StaleGeneration));

    client_b
        .delete_environment(
            OperationId::parse("op_dc_del").unwrap(),
            env.env_id.clone(),
            env.env_id.clone(),
            Some(RunGeneration::new(2)),
        )
        .await
        .unwrap();
    assert!(!runtime.storage_exists(&env.env_id));

    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_starts_same_op_different_op_and_tight_capacity() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let sock = dir.path().join("sock/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::default_fake());
    let tight = HostCapacityLimits {
        max_running_environments: 1,
        max_total_cpu_millicores: 250,
        max_total_memory_mib: 128,
        max_total_pids: 32,
        max_total_writable_disk_mib: 64,
    };
    let daemon = start_daemon(&sock, &state_dir, tight, runtime.clone()).await;
    let mut setup = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let snap_id = import_sample_snapshot(&mut setup, "op_conc_snap").await;

    let env1 = setup
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_conc_c1").unwrap(),
            snapshot_id: snap_id.clone(),
            name: Some("env-1".to_string()),
            resources: small_profile(),
            declared_services: vec![],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    let env2 = setup
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_conc_c2").unwrap(),
            snapshot_id: snap_id,
            name: Some("env-2".to_string()),
            resources: small_profile(),
            declared_services: vec![],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;

    // 1. Two concurrent starts of env1 with IDENTICAL op_id coalesce into 1 container + 1 replay.
    let s1_entered = Arc::new(Barrier::new(2));
    let s1_release = Arc::new(Barrier::new(2));
    let e_hook = s1_entered.clone();
    let r_hook = s1_release.clone();
    runtime.set_start_hook(Some(Arc::new(move |_| {
        e_hook.wait();
        r_hook.wait();
        Ok(())
    })));

    let sock_a = sock.clone();
    let sock_b = sock.clone();
    let id1_a = env1.env_id.clone();
    let id1_b = env1.env_id.clone();
    let t_a = tokio::spawn(async move {
        let mut c = MitiBoxClient::connect(&sock_a).await.unwrap();
        c.start_environment(OperationId::parse("op_same_start").unwrap(), id1_a)
            .await
    });
    tokio::task::spawn_blocking(move || s1_entered.wait())
        .await
        .unwrap();
    let t_b = tokio::spawn(async move {
        let mut c = MitiBoxClient::connect(&sock_b).await.unwrap();
        c.start_environment(OperationId::parse("op_same_start").unwrap(), id1_b)
            .await
    });
    // Also test a concurrent start of env1 with a DIFFERENT op_id while Starting.
    let sock_c = sock.clone();
    let id1_c = env1.env_id.clone();
    let t_c = tokio::spawn(async move {
        let mut c = MitiBoxClient::connect(&sock_c).await.unwrap();
        c.start_environment(OperationId::parse("op_diff_start").unwrap(), id1_c)
            .await
    });
    // Give t_b / t_c time to hit the daemon while start_hook holds env1 in Starting.
    tokio::time::sleep(Duration::from_millis(60)).await;
    // Also confirm capacity is ALREADY reserved during Starting.
    assert_eq!(daemon.reserved_capacity().await.running_environments, 1);

    // Concurrent start of env2 must fail with ResourceLimitExceeded while env1 is Starting.
    let cap_err = setup
        .start_environment(OperationId::parse("op_env2_race").unwrap(), env2.env_id.clone())
        .await
        .unwrap_err();
    match cap_err {
        ClientError::Api(api) => {
            assert_eq!(api.code, ErrorCode::ResourceLimitExceeded);
            assert!(api.details.contains_key("capacity_resource"));
        }
        other => panic!("expected ResourceLimitExceeded, got {other:?}"),
    }

    tokio::task::spawn_blocking(move || s1_release.wait())
        .await
        .unwrap();
    runtime.set_start_hook(None);

    let ra = t_a.await.unwrap().unwrap();
    let rb = t_b.await.unwrap().unwrap();
    let rc = t_c.await.unwrap().unwrap_err();
    assert!(!ra.replayed);
    assert!(rb.replayed);
    assert_eq!(ra.environment.run_generation, RunGeneration::new(1));
    assert_eq!(rb.environment.run_generation, RunGeneration::new(1));
    assert!(matches!(rc, ClientError::Api(e) if e.code == ErrorCode::InvalidStateTransition));
    assert_eq!(runtime.total_started_containers(), 1);

    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn capacity_released_only_after_verified_exit_or_cleaned_up_start() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let sock = dir.path().join("sock/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::default_fake());
    let daemon = start_daemon(&sock, &state_dir, HostCapacityLimits::default(), runtime.clone()).await;
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let snap_id = import_sample_snapshot(&mut client, "op_cap_snap").await;

    let env = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_cap_create").unwrap(),
            snapshot_id: snap_id,
            name: Some("cap-env".to_string()),
            resources: small_profile(),
            declared_services: vec![],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;

    // 1. FailedCleanedUp start releases capacity and rolls back to Stopped.
    runtime.set_start_fault(Some(FakeStartFault::FailedCleanedUp("boom".to_string())));
    let err = client
        .start_environment(OperationId::parse("op_cap_s1").unwrap(), env.env_id.clone())
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Api(e) if e.code == ErrorCode::RuntimeUnavailable));
    assert_eq!(daemon.reserved_capacity().await.running_environments, 0);
    assert_eq!(
        client.inspect_environment(env.env_id.clone()).await.unwrap().state,
        EnvironmentState::Stopped
    );

    // 2. Uncertain start keeps capacity reserved until reconciled cleanly.
    runtime.set_start_fault(Some(FakeStartFault::Uncertain {
        reason: "cleanup unverified".to_string(),
        leave_running: false,
    }));
    let err = client
        .start_environment(OperationId::parse("op_cap_s2").unwrap(), env.env_id.clone())
        .await
        .unwrap_err();
    assert!(matches!(err, ClientError::Api(e) if e.code == ErrorCode::RuntimeUnavailable));
    assert_eq!(daemon.reserved_capacity().await.running_environments, 1);
    assert!(matches!(
        client.inspect_environment(env.env_id.clone()).await.unwrap().state,
        EnvironmentState::Uncertain { .. }
    ));

    // Restart with no leftover container and verified storage heals back to Stopped and frees capacity.
    daemon.shutdown().await;
    let daemon = start_daemon(&sock, &state_dir, HostCapacityLimits::default(), runtime.clone()).await;
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert_eq!(daemon.reserved_capacity().await.running_environments, 0);
    assert_eq!(
        client.inspect_environment(env.env_id.clone()).await.unwrap().state,
        EnvironmentState::Stopped
    );

    // 3. Normal start, then stop fault leaving container running keeps capacity reserved!
    let started = client
        .start_environment(OperationId::parse("op_cap_s3").unwrap(), env.env_id.clone())
        .await
        .unwrap()
        .environment;
    assert_eq!(started.run_generation, RunGeneration::new(1));
    assert_eq!(daemon.reserved_capacity().await.running_environments, 1);

    runtime.set_stop_fault(Some(FakeStopFault::FailKeepRunning("stuck".to_string())));
    let stop_err = client
        .stop_environment(
            OperationId::parse("op_cap_st1").unwrap(),
            env.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap_err();
    assert!(matches!(stop_err, ClientError::Api(e) if e.code == ErrorCode::RuntimeUnavailable));
    assert_eq!(daemon.reserved_capacity().await.running_environments, 1);
    assert!(matches!(
        client.inspect_environment(env.env_id.clone()).await.unwrap().state,
        EnvironmentState::Uncertain { .. }
    ));

    // Retry stop succeeds with verified exit -> NOW capacity is released.
    client
        .stop_environment(
            OperationId::parse("op_cap_st2").unwrap(),
            env.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    assert_eq!(daemon.reserved_capacity().await.running_environments, 0);
    assert_eq!(
        client.inspect_environment(env.env_id.clone()).await.unwrap().state,
        EnvironmentState::Stopped
    );

    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupted_create_and_delete_reconciliation() {
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let sock = dir.path().join("sock/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::default_fake());

    let daemon = start_daemon(&sock, &state_dir, HostCapacityLimits::default(), runtime.clone()).await;
    let inst_id = daemon.instance_id().clone();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let snap_id = import_sample_snapshot(&mut client, "op_ic_snap").await;

    // Create 3 real envs to manipulate into interrupted states.
    let env_create_done = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_ic_done").unwrap(),
            snapshot_id: snap_id.clone(),
            name: Some("create-done".to_string()),
            resources: small_profile(),
            declared_services: vec![],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    let env_del_present = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_id_present_init").unwrap(),
            snapshot_id: snap_id.clone(),
            name: Some("del-present".to_string()),
            resources: small_profile(),
            declared_services: vec![],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    let env_del_ambig = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_id_ambig_init").unwrap(),
            snapshot_id: snap_id.clone(),
            name: Some("del-ambig".to_string()),
            resources: small_profile(),
            declared_services: vec![],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    let env_del_gone = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_id_gone_init").unwrap(),
            snapshot_id: snap_id.clone(),
            name: Some("del-gone".to_string()),
            resources: small_profile(),
            declared_services: vec![],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    let env_del_gone_own = {
        // Shut down daemon before mutating state.json directly.
        daemon.shutdown().await;
        let (_s, st) = DaemonStateStore::open_persistent(&state_dir).unwrap();
        st.environments[&env_del_gone.env_id].storage_ownership.clone()
    };

    // Simulate interrupted ops directly in persisted state.json.
    let (mut store, mut state) = DaemonStateStore::open_persistent(&state_dir).unwrap();
    let staging_env_id = EnvironmentId::parse("env_1111222233334444").unwrap();
    runtime.inject_staging_storage(staging_env_id.clone());
    state.environments.insert(
        staging_env_id.clone(),
        PersistedEnvRecord {
            env_id: staging_env_id.clone(),
            name: Some("staging-only".to_string()),
            development: None,
            snapshot_id: snap_id.clone(),
            snapshot_digest: env_create_done.snapshot_digest.clone(),
            state: EnvironmentState::Creating,
            run_generation: RunGeneration::NEVER_STARTED,
            resources: small_profile(),
            declared_services: vec![],
            storage_ownership: StorageOwnership {
                instance_id: inst_id.clone(),
                env_id: staging_env_id.clone(),
                storage_token: StorageToken::generate(),
                owner_uid: current_uid(),
            },
            active_run: None,
            pending_run: None,
            pending_operation: Some(PendingOperation {
                operation_id: OperationId::parse("op_interrupted_create_staging").unwrap(),
                fingerprint: "fp-staging".to_string(),
                kind: PendingOpKind::Create,
                target_generation: Some(RunGeneration::NEVER_STARTED),
            }),
            capacity_reserved: false,
            uncertain_kind: None,
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust_config: None,
            rust_status: None,
        },
    );

    // Creating with finalized verified storage -> promote to Stopped & record op.
    let create_finalize_op = OperationId::parse("op_create_finalized").unwrap();
    let create_finalize_req = Request::CreateEnvironment(CreateEnvironmentRequest {
        operation_id: create_finalize_op.clone(),
        snapshot_id: snap_id,
        name: Some("create-done".to_string()),
        resources: small_profile(),
        declared_services: vec![],
        profile: mitibox_protocol::EnvironmentProfile::NodeShell,
        rust: None,
    });
    if let Some(rec) = state.environments.get_mut(&env_create_done.env_id) {
        rec.state = EnvironmentState::Creating;
        rec.pending_operation = Some(PendingOperation {
            operation_id: create_finalize_op.clone(),
            fingerprint: create_finalize_req.canonical_fingerprint(),
            kind: PendingOpKind::Create,
            target_generation: Some(RunGeneration::NEVER_STARTED),
        });
    }
    state
        .operations
        .retain(|o| o.operation_id != OperationId::parse("op_ic_done").unwrap());

    // Deleting with verified storage still present -> complete removal & record op.
    let del_present_op = OperationId::parse("op_del_present_pending").unwrap();
    let del_present_fp = Request::DeleteEnvironment {
        operation_id: del_present_op.clone(),
        env_id: env_del_present.env_id.clone(),
        confirm_env_id: env_del_present.env_id.clone(),
        expected_generation: Some(RunGeneration::NEVER_STARTED),
    }
    .canonical_fingerprint();
    if let Some(rec) = state.environments.get_mut(&env_del_present.env_id) {
        rec.state = EnvironmentState::Deleting;
        rec.pending_operation = Some(PendingOperation {
            operation_id: del_present_op.clone(),
            fingerprint: del_present_fp,
            kind: PendingOpKind::Delete,
            target_generation: Some(RunGeneration::NEVER_STARTED),
        });
    }

    // Deleting with storage already gone -> remove record & record op.
    runtime.remove_environment_storage(&env_del_gone_own).unwrap();
    let del_gone_op = OperationId::parse("op_del_gone_pending").unwrap();
    let del_gone_fp = Request::DeleteEnvironment {
        operation_id: del_gone_op.clone(),
        env_id: env_del_gone.env_id.clone(),
        confirm_env_id: env_del_gone.env_id.clone(),
        expected_generation: Some(RunGeneration::NEVER_STARTED),
    }
    .canonical_fingerprint();
    if let Some(rec) = state.environments.get_mut(&env_del_gone.env_id) {
        rec.state = EnvironmentState::Deleting;
        rec.pending_operation = Some(PendingOperation {
            operation_id: del_gone_op.clone(),
            fingerprint: del_gone_fp,
            kind: PendingOpKind::Delete,
            target_generation: Some(RunGeneration::NEVER_STARTED),
        });
    }

    // Deleting with ambiguous storage -> mark Uncertain, DO NOT delete!
    runtime.set_storage_ambiguous(&env_del_ambig.env_id, Some("marker tampered".to_string()));
    if let Some(rec) = state.environments.get_mut(&env_del_ambig.env_id) {
        rec.state = EnvironmentState::Deleting;
    }

    store.save(&state).unwrap();
    drop(store);

    // Restart daemon to trigger reconciliation.
    let daemon2 = start_daemon(&sock, &state_dir, HostCapacityLimits::default(), runtime.clone()).await;
    let mut c = MitiBoxClient::connect(daemon2.socket_path()).await.unwrap();

    // Staging create cleaned & removed.
    assert!(!runtime.storage_exists(&staging_env_id));
    let err = c.inspect_environment(staging_env_id).await.unwrap_err();
    assert!(matches!(err, ClientError::Api(e) if e.code == ErrorCode::NotFound));

    // Finalized create promoted to Stopped & replays cleanly.
    assert_eq!(
        c.inspect_environment(env_create_done.env_id.clone()).await.unwrap().state,
        EnvironmentState::Stopped
    );
    if let Request::CreateEnvironment(req) = create_finalize_req {
        let replayed = c.create_environment(req).await.unwrap();
        assert!(replayed.replayed);
        assert_eq!(replayed.environment.env_id, env_create_done.env_id);
    }

    // Deleting with verified storage completed & replays.
    assert!(!runtime.storage_exists(&env_del_present.env_id));
    let dp_replay = c
        .delete_environment(
            del_present_op,
            env_del_present.env_id.clone(),
            env_del_present.env_id.clone(),
            Some(RunGeneration::NEVER_STARTED),
        )
        .await
        .unwrap();
    assert!(dp_replay.deleted && dp_replay.replayed);

    // Deleting with storage already gone removed record & replays.
    let dg_replay = c
        .delete_environment(
            del_gone_op,
            env_del_gone.env_id.clone(),
            env_del_gone.env_id.clone(),
            Some(RunGeneration::NEVER_STARTED),
        )
        .await
        .unwrap();
    assert!(dg_replay.deleted && dg_replay.replayed);

    // Deleting with ambiguous storage stayed Uncertain and preserved storage!
    assert!(runtime.storage_exists(&env_del_ambig.env_id));
    let ambig_detail = c.inspect_environment(env_del_ambig.env_id.clone()).await.unwrap();
    assert!(matches!(ambig_detail.state, EnvironmentState::Uncertain { .. }));
    let block_err = c
        .delete_environment(
            OperationId::parse("op_del_ambig_blocked").unwrap(),
            env_del_ambig.env_id.clone(),
            env_del_ambig.env_id.clone(),
            Some(RunGeneration::NEVER_STARTED),
        )
        .await
        .unwrap_err();
    match block_err {
        ClientError::Api(api) => {
            assert_eq!(api.code, ErrorCode::Conflict);
            assert_eq!(api.details.get("ownership_status").map(String::as_str), Some("ambiguous"));
            assert!(api.details.contains_key("recovery"));
            assert_no_internal_leaks(&serde_json::to_string(&api).unwrap(), &state_dir, &[]);
        }
        other => panic!("expected Conflict on ambiguous delete, got {other:?}"),
    }

    daemon2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn revoked_forge_grant_blocks_adoption_but_not_verified_stop() {
    use mitibox_protocol::{DevelopmentMode, DevelopmentReport, EnvironmentProfile, ProjectId};
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let sock = dir.path().join("sock/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::default_fake());
    let daemon = start_daemon(&sock, &state_dir, HostCapacityLimits::default(), runtime.clone()).await;
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let snapshot_id = import_sample_snapshot(&mut client, "op_forge_snapshot").await;
    let id = client.create_environment(CreateEnvironmentRequest {
        operation_id: OperationId::parse("op_forge_create").unwrap(),
        snapshot_id, name: None, resources: small_profile(), declared_services: vec![],
        profile: EnvironmentProfile::NodeShell, rust: None,
    }).await.unwrap().environment.env_id;
    client.start_environment(OperationId::parse("op_forge_start").unwrap(), id.clone()).await.unwrap();
    drop(client);
    daemon.shutdown().await;

    // Reuse the fake's exactly owned storage and container. Simulate a saved trusted
    // profile from before restart; the new runtime grants no project access.
    let (mut store, mut state) = DaemonStateStore::open_persistent(&state_dir).unwrap();
    let rec = state.environments.get_mut(&id).unwrap();
    rec.profile = EnvironmentProfile::RustShell;
    rec.rust_config = Some(serde_json::from_value(serde_json::json!({
        "project_id":"demo", "trust_boundary":"local-trusted", "backend":"forge",
        "warm_seed":{"seed_id":"rseed_0123456789abcdef"}
    })).unwrap());
    rec.development = Some(DevelopmentReport {
        requested: DevelopmentMode::Trusted, effective: DevelopmentMode::Trusted,
        project_id: Some(ProjectId::parse("demo").unwrap()), fallback_reason: None,
        enforcement: None, timings: Default::default(),
    });
    store.save(&state).unwrap();
    drop(store);
    let daemon = start_daemon(&sock, &state_dir, HostCapacityLimits::default(), runtime.clone()).await;
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let details = client.inspect_environment(id.clone()).await.unwrap();
    assert!(matches!(details.state, EnvironmentState::Uncertain { reason } if reason.contains("no longer authorized")));
    assert!(!runtime.is_adopted(&id));
    assert!(daemon.subscribe_generation_access(&id, RunGeneration::new(1)).is_none());
    client.stop_environment(OperationId::parse("op_forge_stop").unwrap(), id, Some(RunGeneration::new(1)))
        .await.unwrap();
    assert!(runtime.all_containers().is_empty());
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn restart_with_running_env_preserves_unrelated_container_and_handles_interrupted_start_stop()
{
    let dir = tempfile::tempdir().unwrap();
    let state_dir = dir.path().join("state");
    let sock = dir.path().join("sock/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::default_fake());

    // Pre-existing unrelated container must NEVER be modified or removed.
    let unrelated = make_unrelated_container("postgres-production");
    runtime.inject_container(unrelated.clone());

    let daemon = start_daemon(&sock, &state_dir, HostCapacityLimits::default(), runtime.clone()).await;
    let inst_id = daemon.instance_id().clone();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let snap_id = import_sample_snapshot(&mut client, "op_rst_snap").await;

    let env_run = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_rst_c1").unwrap(),
            snapshot_id: snap_id.clone(),
            name: Some("running-env".to_string()),
            resources: small_profile(),
            declared_services: vec![],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    let env_exited = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_rst_c2").unwrap(),
            snapshot_id: snap_id.clone(),
            name: Some("exited-env".to_string()),
            resources: small_profile(),
            declared_services: vec![],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    let env_starting_run = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_rst_c3").unwrap(),
            snapshot_id: snap_id.clone(),
            name: Some("starting-running".to_string()),
            resources: small_profile(),
            declared_services: vec![],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    let env_starting_created = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_rst_c4").unwrap(),
            snapshot_id: snap_id.clone(),
            name: Some("starting-created".to_string()),
            resources: small_profile(),
            declared_services: vec![],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    let env_stopping = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_rst_c5").unwrap(),
            snapshot_id: snap_id,
            name: Some("stopping-env".to_string()),
            resources: small_profile(),
            declared_services: vec![],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;

    client
        .start_environment(OperationId::parse("op_rst_s1").unwrap(), env_run.env_id.clone())
        .await
        .unwrap();
    runtime
        .write_simulated_file(&env_run.env_id, "work.txt", b"live-edit".to_vec())
        .unwrap();
    client
        .start_environment(OperationId::parse("op_rst_s2").unwrap(), env_exited.env_id.clone())
        .await
        .unwrap();
    client
        .start_environment(OperationId::parse("op_rst_s5").unwrap(), env_stopping.env_id.clone())
        .await
        .unwrap();

    // Shut down daemon leaving containers running.
    daemon.shutdown().await;

    let (mut store, mut state) = DaemonStateStore::open_persistent(&state_dir).unwrap();

    // Mark env_exited's container as Exited while daemon was down.
    let exited_cid = state.environments[&env_exited.env_id]
        .active_run
        .as_ref()
        .unwrap()
        .container_id
        .clone()
        .unwrap();
    runtime.set_container_state(&exited_cid, ContainerRunState::Exited);

    // Simulate env_starting_run with a matching Running container.
    let pending_run_1 = RunOwnership::new(
        inst_id.clone(),
        env_starting_run.env_id.clone(),
        RunGeneration::new(1),
        current_uid(),
    );
    let sr_cid = "3".repeat(64);
    runtime.inject_container(ObservedContainer {
        container_id: sr_cid.clone(),
        container_name: pending_run_1.container_name.clone(),
        state: ContainerRunState::Running,
        managed_label: true,
        instance_id: Some(inst_id.as_str().to_string()),
        env_id: Some(env_starting_run.env_id.as_str().to_string()),
        generation: Some(RunGeneration::new(1)),
        ownership_token: Some(pending_run_1.ownership_token.as_str().to_string()),
        owner_uid: Some(current_uid()),
    });
    let sr_op = OperationId::parse("op_rst_start_adopted").unwrap();
    let sr_fp = Request::StartEnvironment {
        operation_id: sr_op.clone(),
        env_id: env_starting_run.env_id.clone(),
    }
    .canonical_fingerprint();
    if let Some(rec) = state.environments.get_mut(&env_starting_run.env_id) {
        rec.state = EnvironmentState::Starting;
        rec.pending_run = Some(pending_run_1);
        rec.pending_operation = Some(PendingOperation {
            operation_id: sr_op.clone(),
            fingerprint: sr_fp,
            kind: PendingOpKind::Start,
            target_generation: Some(RunGeneration::new(1)),
        });
    }

    // Simulate env_starting_created with a matching unstarted Created container.
    let pending_run_2 = RunOwnership::new(
        inst_id.clone(),
        env_starting_created.env_id.clone(),
        RunGeneration::new(1),
        current_uid(),
    );
    let sc_cid = "4".repeat(64);
    runtime.inject_container(ObservedContainer {
        container_id: sc_cid.clone(),
        container_name: pending_run_2.container_name.clone(),
        state: ContainerRunState::Created,
        managed_label: true,
        instance_id: Some(inst_id.as_str().to_string()),
        env_id: Some(env_starting_created.env_id.as_str().to_string()),
        generation: Some(RunGeneration::new(1)),
        ownership_token: Some(pending_run_2.ownership_token.as_str().to_string()),
        owner_uid: Some(current_uid()),
    });
    if let Some(rec) = state.environments.get_mut(&env_starting_created.env_id) {
        rec.state = EnvironmentState::Starting;
        rec.pending_run = Some(pending_run_2);
    }

    // Simulate env_stopping interrupted mid-stop.
    let stop_op = OperationId::parse("op_rst_stop_finished").unwrap();
    let stop_fp = Request::StopEnvironment {
        operation_id: stop_op.clone(),
        env_id: env_stopping.env_id.clone(),
        expected_generation: Some(RunGeneration::new(1)),
    }
    .canonical_fingerprint();
    if let Some(rec) = state.environments.get_mut(&env_stopping.env_id) {
        rec.state = EnvironmentState::Stopping;
        rec.pending_operation = Some(PendingOperation {
            operation_id: stop_op.clone(),
            fingerprint: stop_fp,
            kind: PendingOpKind::Stop,
            target_generation: Some(RunGeneration::new(1)),
        });
    }

    // Inject an untracked container claiming our instance_id -> warning only, never deleted.
    let untracked = ObservedContainer {
        container_id: "5".repeat(64),
        container_name: "mitibox-env_aaaaaaaaaaaaaaaa-g1-deadbeef".to_string(),
        state: ContainerRunState::Running,
        managed_label: true,
        instance_id: Some(inst_id.as_str().to_string()),
        env_id: Some("env_aaaaaaaaaaaaaaaa".to_string()),
        generation: Some(RunGeneration::new(1)),
        ownership_token: Some(OwnershipToken::generate().as_str().to_string()),
        owner_uid: Some(current_uid()),
    };
    runtime.inject_container(untracked.clone());

    store.save(&state).unwrap();
    drop(store);

    // Restart daemon and verify every reconciliation outcome!
    let daemon2 = start_daemon(&sock, &state_dir, HostCapacityLimits::default(), runtime.clone()).await;
    let mut c = MitiBoxClient::connect(daemon2.socket_path()).await.unwrap();

    assert_eq!(
        c.inspect_environment(env_run.env_id.clone()).await.unwrap().state,
        EnvironmentState::Running
    );
    assert!(runtime.is_adopted(&env_run.env_id));
    assert_eq!(
        runtime.read_simulated_file(&env_run.env_id, "work.txt"),
        Some(b"live-edit".to_vec())
    );

    assert_eq!(
        c.inspect_environment(env_exited.env_id.clone()).await.unwrap().state,
        EnvironmentState::Stopped
    );

    assert_eq!(
        c.inspect_environment(env_starting_run.env_id.clone()).await.unwrap().state,
        EnvironmentState::Running
    );
    assert!(runtime.is_adopted(&env_starting_run.env_id));
    let sr_replay = c
        .start_environment(sr_op, env_starting_run.env_id.clone())
        .await
        .unwrap();
    assert!(sr_replay.replayed);

    assert_eq!(
        c.inspect_environment(env_starting_created.env_id.clone()).await.unwrap().state,
        EnvironmentState::Stopped
    );
    assert!(
        !runtime.all_containers().iter().any(|x| x.container_id == sc_cid),
        "unstarted created container should be cleaned up"
    );

    assert_eq!(
        c.inspect_environment(env_stopping.env_id.clone()).await.unwrap().state,
        EnvironmentState::Stopped
    );
    let stop_replay = c
        .stop_environment(stop_op, env_stopping.env_id.clone(), Some(RunGeneration::new(1)))
        .await
        .unwrap();
    assert!(stop_replay.replayed);

    // Capacity equals the 2 adopted running environments (env_run + env_starting_run).
    assert_eq!(daemon2.reserved_capacity().await.running_environments, 2);

    // Unrelated and untracked containers are untouched; warning reported for untracked.
    let all = runtime.all_containers();
    assert!(all.iter().any(|x| x.container_id == unrelated.container_id));
    assert!(all.iter().any(|x| x.container_id == untracked.container_id));
    assert!(!daemon2.reconciliation_warnings().await.is_empty());

    daemon2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ambiguous_ownership_variants_block_destructive_ops_preserve_containers_and_heal() {
    let cases = [
        "wrong_token",
        "wrong_instance",
        "wrong_generation",
        "duplicate_containers",
        "unexpected_on_stopped",
        "missing_running",
    ];

    for case in cases {
        let dir = tempfile::tempdir().unwrap();
        let state_dir = dir.path().join("state");
        let sock = dir.path().join("sock/mitiboxd.sock");
        let runtime = Arc::new(FakeRuntime::default_fake());

        let daemon = start_daemon(&sock, &state_dir, HostCapacityLimits::default(), runtime.clone()).await;
        let inst_id = daemon.instance_id().clone();
        let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
        let snap_id = import_sample_snapshot(&mut client, "op_amb_snap").await;

        let env = client
            .create_environment(CreateEnvironmentRequest {
                operation_id: OperationId::parse("op_amb_create").unwrap(),
                snapshot_id: snap_id,
                name: Some(format!("amb-{case}")),
                resources: small_profile(),
                declared_services: vec![],
                profile: mitibox_protocol::EnvironmentProfile::NodeShell,
                rust: None,
            })
            .await
            .unwrap()
            .environment;

        let mut secret_tokens = Vec::new();
        let mut injected_ids = Vec::new();

        if case != "unexpected_on_stopped" {
            client
                .start_environment(OperationId::parse("op_amb_start").unwrap(), env.env_id.clone())
                .await
                .unwrap();
        }
        daemon.shutdown().await;

        let (store, state) = DaemonStateStore::open_persistent(&state_dir).unwrap();
        drop(store);
        let rec = &state.environments[&env.env_id];

        match case {
            "wrong_token" => {
                let run = rec.active_run.as_ref().unwrap();
                secret_tokens.push(run.ownership_token.as_str().to_string());
                let cid = run.container_id.clone().unwrap();
                runtime.remove_container_raw(&cid);
                let bad_tok = OwnershipToken::generate();
                secret_tokens.push(bad_tok.as_str().to_string());
                runtime.inject_container(ObservedContainer {
                    container_id: cid.clone(),
                    container_name: run.container_name.clone(),
                    state: ContainerRunState::Running,
                    managed_label: true,
                    instance_id: Some(inst_id.as_str().to_string()),
                    env_id: Some(env.env_id.as_str().to_string()),
                    generation: Some(run.generation),
                    ownership_token: Some(bad_tok.as_str().to_string()),
                    owner_uid: Some(current_uid()),
                });
                injected_ids.push(cid);
            }
            "wrong_instance" => {
                let run = rec.active_run.as_ref().unwrap();
                let cid = run.container_id.clone().unwrap();
                runtime.remove_container_raw(&cid);
                let other_inst = RuntimeInstanceId::generate();
                runtime.inject_container(ObservedContainer {
                    container_id: cid.clone(),
                    container_name: run.container_name.clone(),
                    state: ContainerRunState::Running,
                    managed_label: true,
                    instance_id: Some(other_inst.as_str().to_string()),
                    env_id: Some(env.env_id.as_str().to_string()),
                    generation: Some(run.generation),
                    ownership_token: Some(run.ownership_token.as_str().to_string()),
                    owner_uid: Some(current_uid()),
                });
                injected_ids.push(cid);
            }
            "wrong_generation" => {
                let run = rec.active_run.as_ref().unwrap();
                let cid = run.container_id.clone().unwrap();
                runtime.remove_container_raw(&cid);
                runtime.inject_container(ObservedContainer {
                    container_id: cid.clone(),
                    container_name: run.container_name.clone(),
                    state: ContainerRunState::Running,
                    managed_label: true,
                    instance_id: Some(inst_id.as_str().to_string()),
                    env_id: Some(env.env_id.as_str().to_string()),
                    generation: Some(RunGeneration::new(99)),
                    ownership_token: Some(run.ownership_token.as_str().to_string()),
                    owner_uid: Some(current_uid()),
                });
                injected_ids.push(cid);
            }
            "duplicate_containers" => {
                let run = rec.active_run.as_ref().unwrap();
                let dup_cid = "7".repeat(64);
                runtime.inject_container(ObservedContainer {
                    container_id: dup_cid.clone(),
                    container_name: format!("mitibox-{}-g1-dupdup00", env.env_id),
                    state: ContainerRunState::Running,
                    managed_label: true,
                    instance_id: Some(inst_id.as_str().to_string()),
                    env_id: Some(env.env_id.as_str().to_string()),
                    generation: Some(RunGeneration::new(1)),
                    ownership_token: Some(OwnershipToken::generate().as_str().to_string()),
                    owner_uid: Some(current_uid()),
                });
                injected_ids.push(run.container_id.clone().unwrap());
                injected_ids.push(dup_cid);
            }
            "unexpected_on_stopped" => {
                let rogue_cid = "8".repeat(64);
                runtime.inject_container(ObservedContainer {
                    container_id: rogue_cid.clone(),
                    container_name: format!("mitibox-{}-g9-rogue000", env.env_id),
                    state: ContainerRunState::Running,
                    managed_label: true,
                    instance_id: Some(RuntimeInstanceId::generate().as_str().to_string()),
                    env_id: Some(env.env_id.as_str().to_string()),
                    generation: Some(RunGeneration::new(9)),
                    ownership_token: Some(OwnershipToken::generate().as_str().to_string()),
                    owner_uid: Some(current_uid()),
                });
                injected_ids.push(rogue_cid);
            }
            "missing_running" => {
                let run = rec.active_run.as_ref().unwrap();
                runtime.remove_container_raw(run.container_id.as_deref().unwrap());
            }
            _ => unreachable!(),
        }

        let daemon2 = start_daemon(&sock, &state_dir, HostCapacityLimits::default(), runtime.clone()).await;
        let mut c = MitiBoxClient::connect(daemon2.socket_path()).await.unwrap();
        let detail = c.inspect_environment(env.env_id.clone()).await.unwrap();
        assert!(
            matches!(detail.state, EnvironmentState::Uncertain { .. }),
            "case {case}: expected Uncertain, got {:?}",
            detail.state
        );
        let detail_json = serde_json::to_string(&detail).unwrap();
        let secret_refs: Vec<&str> = secret_tokens.iter().map(String::as_str).collect();
        assert_no_internal_leaks(&detail_json, &state_dir, &secret_refs);

        // Capacity remains reserved while uncertain.
        assert_eq!(
            daemon2.reserved_capacity().await.running_environments,
            1,
            "case {case}: expected capacity held"
        );

        // Start and delete blocked on ALL uncertain cases.
        let s_err = c
            .start_environment(OperationId::parse("op_amb_blk_start").unwrap(), env.env_id.clone())
            .await
            .unwrap_err();
        assert!(
            matches!(s_err, ClientError::Api(ref e) if e.code == ErrorCode::Conflict),
            "case {case}: expected Conflict on start"
        );
        let d_err = c
            .delete_environment(
                OperationId::parse("op_amb_blk_del").unwrap(),
                env.env_id.clone(),
                env.env_id.clone(),
                Some(detail.run_generation),
            )
            .await
            .unwrap_err();
        match d_err {
            ClientError::Api(api) => {
                assert_eq!(api.code, ErrorCode::Conflict, "case {case}");
                assert_eq!(
                    api.details.get("ownership_status").map(String::as_str),
                    Some("ambiguous"),
                    "case {case}"
                );
                assert!(api.details.contains_key("recovery"), "case {case}");
                assert_no_internal_leaks(&serde_json::to_string(&api).unwrap(), &state_dir, &secret_refs);
            }
            other => panic!("case {case}: expected Conflict on delete, got {other:?}"),
        }

        // Stop is blocked on all ownership ambiguities, and allowed only to confirm MissingRunningContainer.
        if case == "missing_running" {
            let st = c
                .stop_environment(
                    OperationId::parse("op_amb_confirm_missing").unwrap(),
                    env.env_id.clone(),
                    Some(detail.run_generation),
                )
                .await
                .unwrap();
            assert_eq!(st.environment.state, EnvironmentState::Stopped);
            assert_eq!(daemon2.reserved_capacity().await.running_environments, 0);
            daemon2.shutdown().await;
            continue;
        }

        let stop_err = c
            .stop_environment(
                OperationId::parse("op_amb_blk_stop").unwrap(),
                env.env_id.clone(),
                Some(detail.run_generation),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(stop_err, ClientError::Api(ref e) if e.code == ErrorCode::Conflict),
            "case {case}: expected Conflict on stop"
        );

        // Confirm every ambiguous/foreign container was preserved untouched!
        for cid in &injected_ids {
            assert!(
                runtime.all_containers().iter().any(|x| &x.container_id == cid),
                "case {case}: container {cid} must be preserved"
            );
        }

        // Remove conflicting containers externally and restart -> heals to Stopped with capacity 0.
        daemon2.shutdown().await;
        for cid in &injected_ids {
            runtime.remove_container_raw(cid);
        }
        let daemon3 = start_daemon(&sock, &state_dir, HostCapacityLimits::default(), runtime.clone()).await;
        let mut c3 = MitiBoxClient::connect(daemon3.socket_path()).await.unwrap();
        assert_eq!(
            c3.inspect_environment(env.env_id.clone()).await.unwrap().state,
            EnvironmentState::Stopped,
            "case {case}: expected heal to Stopped after conflict removal"
        );
        assert_eq!(daemon3.reserved_capacity().await.running_environments, 0);

        // Now deletion succeeds cleanly.
        c3.delete_environment(
            OperationId::parse("op_amb_clean_del").unwrap(),
            env.env_id.clone(),
            env.env_id.clone(),
            Some(detail.run_generation),
        )
        .await
        .unwrap();

        let _ = UncertainKind::AmbiguousOwnership; // keep import explicit for clarity
        daemon3.shutdown().await;
    }
}
