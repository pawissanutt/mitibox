use super::{assert_no_orphan_containers, assert_not_in_mountinfo, teardown_env};
use mitibox_client::ClientError;
use mitibox_protocol::{
    DevelopmentMode, EnvironmentState, ErrorCode, OperationId, RunGeneration, RustBuildBackend, RustWarmSeedMode,
    RustWarmSeedOutcome, SnapshotFormat,
};
use mitibox_runtime::{pack_directory_snapshot, remove_readonly_tree, verify_rust_warm_seed_integrity};
use std::fs;
use std::time::Instant;
#[path = "fixture.rs"]
mod fixture;
use fixture::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires local rootless Podman, CoW storage, pinned profile images, and Forge release tools"]
async fn forge_target_seed_cow_parity_and_isolation() {
    let tmp = tempfile::tempdir().unwrap();
    let Fixture {
        state_dir,
        src,
        project,
        runtime,
        daemon,
        mut client,
        cold,
        warm,
        built,
        bundle_dir,
    } = setup(&tmp).await;
    let main = src.join("src/main.rs");
    let mut candidates = Vec::new();
    let mut deleted_snapshot = None;
    for (phase, expected, modified, deleted) in [
        ("base", "base:present\n", 0, 0),
        ("edit", "edit:present\n", 1, 0),
        ("delete", "deleted\n", 1, 1),
    ] {
        if phase == "edit" {
            fs::write(
                &main,
                "mod extra; fn main() { println!(\"edit:{}\", extra::label()); }\n",
            )
            .unwrap();
        } else if phase == "delete" {
            fs::remove_file(src.join("src/extra.rs")).unwrap();
            fs::write(&main, "fn main() { println!(\"deleted\"); }\n").unwrap();
        }
        let started = Instant::now();
        let (archive, _) = pack_directory_snapshot(&src, &client.server_hello().limits.snapshot).unwrap();
        let snap = client
            .import_snapshot(
                OperationId::parse(format!("forge_cow_{phase}_snap")).unwrap(),
                SnapshotFormat::UstarV1,
                &archive,
            )
            .await
            .unwrap()
            .snapshot
            .snapshot_id;
        println!("FORGE_COW {phase} snapshot_us={}", started.elapsed().as_micros());

        let cold_name = format!("cold-{phase}");
        let started = Instant::now();
        let clean = client
            .create_environment(request(&cold_name, &snap, cold.clone()))
            .await
            .unwrap()
            .environment;
        start(&mut client, &cold_name, &clean.env_id, started.elapsed().as_micros()).await;
        exec(&runtime, &clean.env_id, &["test", "!", "-e", EXECUTABLE]);
        let cold_output = build(&runtime, &cold_name, &clean.env_id, true);
        assert_eq!(cold_output, expected);
        teardown_env(&mut client, &runtime, &cold_name, &clean.env_id).await;

        let started = Instant::now();
        let env = client
            .create_development_environment(request(phase, &snap, warm.clone()), project.clone())
            .await
            .unwrap()
            .environment;
        let create_us = started.elapsed().as_micros();
        assert_eq!(env.development.as_ref().unwrap().effective, DevelopmentMode::Trusted);
        let rust = env.rust.as_ref().unwrap();
        assert_eq!(rust.backend.as_ref().unwrap().active, RustBuildBackend::Forge);
        let report = rust.warm_seed.as_ref().unwrap();
        assert_eq!(report.outcome, RustWarmSeedOutcome::Cloned);
        assert!(
            report.cow_mechanism.is_some() && report.private_target_verified,
            "{report:?}"
        );
        assert_eq!((report.modified_files, report.deleted_files), (modified, deleted));
        assert_eq!(report.incremental, Some(true));
        let restore_us: u64 = report.restore_us.expect("CoW clone restore timing");
        println!(
            "FORGE_COW {phase} restore_us={restore_us} seed_bytes={} private_bytes={}",
            report.seed_allocated_bytes, report.clone_initial_allocated_bytes
        );
        assert_ne!(env.env_id, clean.env_id);
        assert!(!candidates.contains(&env.env_id));
        start(&mut client, phase, &env.env_id, create_us).await;
        exec(&runtime, &env.env_id, &["test", "-x", EXECUTABLE]);
        exec(&runtime, &env.env_id, &["test", "!", "-e", MARKER]);
        assert_eq!(
            exec(&runtime, &env.env_id, &["sh", "-c", "echo $CARGO_INCREMENTAL"]).trim(),
            "1"
        );
        if phase == "base" {
            assert_eq!(exec(&runtime, &env.env_id, &[EXECUTABLE]), cold_output);
        } else if phase == "delete" {
            exec(&runtime, &env.env_id, &["test", "!", "-e", EXTRA]);
            deleted_snapshot = Some(snap);
        }
        assert_eq!(build(&runtime, phase, &env.env_id, false), cold_output);
        if phase == "edit" {
            exec(&runtime, &env.env_id, &["touch", MARKER]);
        }
        candidates.push(env.env_id);
    }
    let [base, edit, deleted] = candidates.as_slice() else {
        unreachable!("expected a warm candidate per phase");
    };
    exec(&runtime, base, &["test", "-f", EXTRA]);
    exec(&runtime, base, &["test", "!", "-e", MARKER]);
    assert_eq!(exec(&runtime, base, &[EXECUTABLE]), "base:present\n");

    let started = Instant::now();
    let stopped = client
        .stop_environment(
            OperationId::parse("forge_cow_edit_stop").unwrap(),
            edit.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap()
        .environment;
    assert_eq!(stopped.state, EnvironmentState::Stopped);
    let stop_us = started.elapsed().as_micros();
    let started = Instant::now();
    let resumed = client
        .resume_environment(OperationId::parse("forge_cow_edit_resume").unwrap(), edit.clone())
        .await
        .unwrap()
        .environment;
    println!(
        "FORGE_COW edit stop_us={stop_us} resume_us={}",
        started.elapsed().as_micros()
    );
    assert_eq!(resumed.state, EnvironmentState::Running);
    assert_eq!(resumed.run_generation, RunGeneration::new(2));
    assert_eq!(exec(&runtime, edit, &[EXECUTABLE]), "edit:present\n");
    exec(&runtime, edit, &["test", "-f", MARKER]);
    assert_eq!(
        exec(&runtime, edit, &["sh", "-c", "echo $CARGO_INCREMENTAL"]).trim(),
        "1"
    );

    // Different rustflags must not reuse this target, even in a trusted environment.
    let mut mismatch = warm;
    let seed = mismatch.warm_seed.as_mut().unwrap();
    seed.build_settings.as_mut().unwrap().rustflags = Some("-C debuginfo=0".into());
    let snap = deleted_snapshot.unwrap();
    let err = client
        .create_development_environment(request("flags-require", &snap, mismatch.clone()), project.clone())
        .await
        .unwrap_err();
    assert!(
        matches!(&err, ClientError::Api(e) if e.code == ErrorCode::Conflict
            && e.details.get("reason").map(String::as_str) == Some("build_settings_mismatch")),
        "unexpected rustflags refusal: {err:?}"
    );
    mismatch.warm_seed.as_mut().unwrap().mode = RustWarmSeedMode::FallbackToPrivate;
    let started = Instant::now();
    let fallback = client
        .create_development_environment(request("flags-fallback", &snap, mismatch), project)
        .await
        .unwrap()
        .environment;
    let create_us = started.elapsed().as_micros();
    let report = fallback.rust.as_ref().unwrap().warm_seed.as_ref().unwrap();
    assert_eq!(report.outcome, RustWarmSeedOutcome::FallbackPrivate);
    assert_eq!(report.fallback_reason.as_deref(), Some("build_settings_mismatch"));
    assert!(report.private_target_verified);
    start(&mut client, "flags-fallback", &fallback.env_id, create_us).await;
    exec(&runtime, &fallback.env_id, &["test", "!", "-e", EXECUTABLE]);
    assert_eq!(
        exec(
            &runtime,
            &fallback.env_id,
            &["sh", "-c", "echo $CARGO_INCREMENTAL $RUSTFLAGS"]
        )
        .trim(),
        "1 -C debuginfo=0"
    );
    assert_eq!(build(&runtime, "flags-fallback", &fallback.env_id, false), "deleted\n");

    teardown_env(&mut client, &runtime, "flags-fallback", &fallback.env_id).await;
    teardown_env(&mut client, &runtime, "forge-cow-base", base).await;
    teardown_env(&mut client, &runtime, "forge-cow-delete", deleted).await;
    let edit_dir = runtime.private_env_dir_for_tests(edit).unwrap();
    client
        .stop_environment(
            OperationId::parse("forge_cow_edit_stop_again").unwrap(),
            edit.clone(),
            Some(RunGeneration::new(2)),
        )
        .await
        .unwrap();
    client
        .delete_environment(
            OperationId::parse("forge_cow_edit_delete").unwrap(),
            edit.clone(),
            edit.clone(),
            Some(RunGeneration::new(2)),
        )
        .await
        .unwrap();
    assert_no_orphan_containers(edit.as_str());
    assert_not_in_mountinfo(&edit_dir.to_string_lossy());

    let (_, sealed) = verify_rust_warm_seed_integrity(&state_dir, &built.manifest.seed_id).unwrap();
    assert_eq!(sealed, built.manifest);
    daemon.shutdown().await;
    remove_readonly_tree(&built.seed_dir).unwrap();
    remove_readonly_tree(&bundle_dir).unwrap();
}
