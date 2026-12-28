use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use mitibox_client::{ClientError, MitiBoxClient};
use mitibox_daemon::{DaemonConfig, MitiBoxDaemon};
use mitibox_protocol::{
    Capability, CreateEnvironmentRequest, EnvironmentProfile, ErrorCode, OperationId, ProjectId,
    ResourceProfile, RunGeneration, RustCompilerCacheMode, RustCompilerReuseReport,
    RustEnvironmentConfig, SnapshotFormat, TrustBoundaryId,
};
use mitibox_runtime::{
    pack_directory_snapshot, prepare_rust_dependency_bundle, remove_readonly_tree, FakeRuntime,
    FakeRuntimeConfig, FakeRustConfig, PinnedImageRef, PrepareRustDepsRequest,
    RustDependencyPolicy, RustToolchainRecord, VerifiedImageToolchain,
};
use serde_json::Value;

fn current_toolchain() -> (RustToolchainRecord, VerifiedImageToolchain, std::path::PathBuf) {
    let rustc_out = Command::new("rustc").args(["-Vv"]).output().unwrap();
    let vv = String::from_utf8_lossy(&rustc_out.stdout);
    let release = vv
        .lines()
        .find_map(|l| l.strip_prefix("release: "))
        .unwrap()
        .to_string();
    let commit = vv
        .lines()
        .find_map(|l| l.strip_prefix("commit-hash: "))
        .unwrap()
        .to_string();
    let host = vv
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .unwrap()
        .to_string();
    let sysroot = String::from_utf8_lossy(
        &Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();
    let cargo_bin = std::path::PathBuf::from(sysroot).join("bin/cargo");
    let cargo_version = String::from_utf8_lossy(
        &Command::new(&cargo_bin).arg("-V").output().unwrap().stdout,
    )
    .trim()
    .to_string();
    let tc = RustToolchainRecord {
        toolchain: format!("{release}-{host}"),
        rustc_release: release.clone(),
        rustc_commit_hash: commit.clone(),
        cargo_version: cargo_version.clone(),
        target: host.clone(),
    };
    let image_tc = VerifiedImageToolchain {
        toolchain: format!("{release}-{host}"),
        rustc_release: release,
        rustc_commit_hash: commit,
        cargo_version,
        installed_targets: vec![host],
    };
    (tc, image_tc, cargo_bin)
}

fn prepare_minimal_bundle(
    tmp: &Path,
) -> (
    std::path::PathBuf,
    std::path::PathBuf,
    PinnedImageRef,
    VerifiedImageToolchain,
    ProjectId,
    TrustBoundaryId,
    mitibox_protocol::RustDepBundleId,
) {
    let state_dir = tmp.join("state");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state_dir)
        .unwrap();

    let proj_dir = tmp.join("proj");
    fs::create_dir_all(proj_dir.join("src")).unwrap();
    fs::write(
        proj_dir.join("Cargo.toml"),
        "[package]\nname = \"demo-cache\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
    )
    .unwrap();
    fs::write(proj_dir.join("src/main.rs"), "fn main() {}\n").unwrap();

    let (tc, image_tc, cargo_bin) = current_toolchain();
    let lock_home = tmp.join("lock-home");
    let lock_cargo = tmp.path_join_or("lock-cargo");
    let lock_tmp = tmp.join("lock-tmp");
    for d in [&lock_home, &lock_cargo, &lock_tmp] {
        fs::create_dir_all(d).unwrap();
    }
    let st = Command::new(&cargo_bin)
        .env_clear()
        .env("HOME", &lock_home)
        .env("CARGO_HOME", &lock_cargo)
        .env("TMPDIR", &lock_tmp)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&proj_dir)
        .arg("generate-lockfile")
        .status()
        .unwrap();
    assert!(st.success());

    let image = PinnedImageRef::parse(format!("localhost/mitibox-rust-shell@sha256:{}", "b".repeat(64)))
        .unwrap();
    let project_id = ProjectId::parse("demo-cache").unwrap();
    let boundary = TrustBoundaryId::parse("local-trusted").unwrap();
    let prepared = prepare_rust_dependency_bundle(&PrepareRustDepsRequest {
        state_dir: state_dir.clone(),
        source_dir: proj_dir.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        image: image.clone(),
        expected_toolchain: tc,
        local_registry_dir: None,
        allow_network: false,
        cargo_bin: Some(cargo_bin),
        git_bin: None,
    })
    .unwrap();

    (
        state_dir,
        proj_dir,
        image,
        image_tc,
        project_id,
        boundary,
        prepared.manifest.bundle_id,
    )
}

trait PathExt {
    fn path_join_or(&self, child: &str) -> std::path::PathBuf;
}
impl PathExt for Path {
    fn path_join_or(&self, child: &str) -> std::path::PathBuf {
        self.join(child)
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn compiler_cache_capability_is_opt_in_even_when_offline_deps_enabled() {
    let tmp = tempfile::tempdir().unwrap();
    let (state_dir, proj_dir, image, image_tc, project_id, boundary, bundle_id) =
        prepare_minimal_bundle(tmp.path());

    let policy =
        RustDependencyPolicy::with_allowed_projects(boundary.clone(), [project_id.clone()]);
    let runtime = Arc::new(FakeRuntime::new(FakeRuntimeConfig::with_rust_offline_deps(
        FakeRustConfig {
            state_dir: state_dir.clone(),
            image_digest: image.digest().to_string(),
            toolchain: image_tc,
            policy,
            compiler_cache_enabled: false,
            cow_capabilities: FakeRustConfig::default_cow_capabilities(),
        },
    )));
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(tmp.path().join("sock/mitiboxd.sock")), runtime)
        .await
        .unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert!(client.supports(Capability::RustOfflineDepsV1));
    assert!(!client.supports(Capability::RustCompilerCacheV1));
    assert!(client
        .capabilities()
        .unsupported_reason(Capability::RustCompilerCacheV1)
        .is_some());

    let (archive, _) =
        pack_directory_snapshot(&proj_dir, &client.server_hello().limits.snapshot).unwrap();
    let snap = client
        .import_snapshot(
            OperationId::parse("op_cc_off_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();

    let err = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_cc_off_deny").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id,
            name: Some("rust-cc-denied".into()),
            resources: ResourceProfile::default(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(RustEnvironmentConfig {
                project_id,
                trust_boundary: boundary,
                dep_bundle_id: Some(bundle_id.clone()),
                toolchain: None,
                target: None,
                backend: Default::default(),
                compiler_cache: RustCompilerCacheMode::ReadOnly,
                warm_seed: None,
            }),
        })
        .await
        .unwrap_err();
    match err {
        ClientError::Api(api) => assert_eq!(api.code, ErrorCode::UnsupportedCapability),
        other => panic!("expected UnsupportedCapability, got {other:?}"),
    }

    daemon.shutdown().await;
    let bdir = state_dir.join("rust-deps/bundles").join(bundle_id.as_str());
    let _ = fs::set_permissions(&bdir, fs::Permissions::from_mode(0o700));
    remove_readonly_tree(&bdir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_and_cli_report_compiler_cache_separately_live_and_after_stop() {
    let tmp = tempfile::tempdir().unwrap();
    let (state_dir, proj_dir, image, image_tc, project_id, boundary, bundle_id) =
        prepare_minimal_bundle(tmp.path());

    let policy =
        RustDependencyPolicy::with_allowed_projects(boundary.clone(), [project_id.clone()]);
    let runtime = Arc::new(FakeRuntime::new(FakeRuntimeConfig::with_rust_compiler_cache(
        FakeRustConfig {
            state_dir: state_dir.clone(),
            image_digest: image.digest().to_string(),
            toolchain: image_tc,
            policy,
            compiler_cache_enabled: true,
            cow_capabilities: FakeRustConfig::default_cow_capabilities(),
        },
    )));
    let daemon = MitiBoxDaemon::start(
        DaemonConfig::new(tmp.path().join("sock/mitiboxd.sock")),
        runtime.clone(),
    )
    .await
    .unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert!(client.supports(Capability::RustCompilerCacheV1));

    let (archive, _) =
        pack_directory_snapshot(&proj_dir, &client.server_hello().limits.snapshot).unwrap();
    let snap = client
        .import_snapshot(
            OperationId::parse("op_cc_on_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();

    // Unrelated project still denied.
    let deny_err = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_cc_on_deny").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("deny".into()),
            resources: ResourceProfile::default(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(RustEnvironmentConfig {
                project_id: ProjectId::parse("foreign-proj").unwrap(),
                trust_boundary: boundary.clone(),
                dep_bundle_id: Some(bundle_id.clone()),
                toolchain: None,
                target: None,
                backend: Default::default(),
                compiler_cache: RustCompilerCacheMode::ReadOnly,
                warm_seed: None,
            }),
        })
        .await
        .unwrap_err();
    match deny_err {
        ClientError::Api(api) => assert_eq!(api.code, ErrorCode::Conflict),
        other => panic!("expected Conflict, got {other:?}"),
    }

    let created = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_cc_on_create").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id,
            name: Some("rust-cc".into()),
            resources: ResourceProfile::default(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(RustEnvironmentConfig {
                project_id,
                trust_boundary: boundary,
                dep_bundle_id: Some(bundle_id.clone()),
                toolchain: None,
                target: None,
                backend: Default::default(),
                compiler_cache: RustCompilerCacheMode::ReadOnly,
                warm_seed: None,
            }),
        })
        .await
        .unwrap()
        .environment;
    let rust = created.rust.as_ref().unwrap();
    assert!(rust.compiler_cache.enabled);
    assert_eq!(rust.compiler_cache.backend.as_deref(), Some("mediated_rustc_v1"));
    assert_eq!(
        rust.internal_paths.compiler_cache_socket.as_deref(),
        Some("/mitibox/rust/cache/cache.sock")
    );
    assert_eq!(
        rust.internal_paths.rustc_wrapper_path.as_deref(),
        Some("/usr/local/bin/mitibox-rustc-wrap")
    );

    client
        .start_environment(
            OperationId::parse("op_cc_on_start").unwrap(),
            created.env_id.clone(),
        )
        .await
        .unwrap();

    // Inject live report and confirm inspect_environment overlays it separately from deps.
    let mut bypass_reasons = BTreeMap::new();
    bypass_reasons.insert("compiler_probe".to_string(), 2u32);
    runtime.set_rust_compiler_cache_report_for_tests(
        &created.env_id,
        RustCompilerReuseReport {
            enabled: true,
            backend: Some("mediated_rustc_v1".to_string()),
            hits: 5,
            misses: 1,
            bypasses: 2,
            rejected_restores: 1,
            restore_bytes: 123_456,
            restore_duration_us: 4_200,
            bypass_reasons,
            compiled_fresh: 0,
            target_fresh: 0,
        },
    );

    let live = client
        .inspect_environment(created.env_id.clone())
        .await
        .unwrap();
    let live_cc = &live.rust.as_ref().unwrap().compiler_cache;
    assert_eq!(live_cc.hits, 5);
    assert_eq!(live_cc.misses, 1);
    assert_eq!(live_cc.bypasses, 2);
    assert_eq!(live_cc.rejected_restores, 1);
    assert_eq!(live_cc.restore_bytes, 123_456);
    assert_eq!(live_cc.restore_duration_us, 4_200);
    assert_eq!(live.rust.as_ref().unwrap().dependency_reuse.reused_crates, 0);

    // Ensure no host state path or auth.key leaked on wire.
    let wire = serde_json::to_string(&live).unwrap();
    assert!(!wire.contains(state_dir.to_str().unwrap()));
    assert!(!wire.contains("auth.key"));

    // Verify `mitibox --json env inspect` reflects the live compiler cache fields if binary exists.
    let cli_bin = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../target/debug/mitibox");
    if cli_bin.is_file() {
        let out = Command::new(cli_bin)
            .args([
                "--socket",
                daemon.socket_path().to_str().unwrap(),
                "--json",
                "env",
                "inspect",
                created.env_id.as_str(),
            ])
            .output()
            .unwrap();
        assert!(out.status.success());
        let val: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(val["rust"]["compiler_cache"]["backend"], "mediated_rustc_v1");
        assert_eq!(val["rust"]["compiler_cache"]["hits"], 5);
        assert_eq!(val["rust"]["compiler_cache"]["rejected_restores"], 1);
        assert_eq!(val["rust"]["compiler_cache"]["restore_bytes"], 123_456);
    }

    // Stopping retains the final compiler cache report on the persisted record.
    let stopped = client
        .stop_environment(
            OperationId::parse("op_cc_on_stop").unwrap(),
            created.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap()
        .environment;
    assert_eq!(stopped.rust.as_ref().unwrap().compiler_cache.hits, 5);
    assert_eq!(stopped.rust.as_ref().unwrap().compiler_cache.rejected_restores, 1);

    daemon.shutdown().await;
    let bdir = state_dir.join("rust-deps/bundles").join(bundle_id.as_str());
    let _ = fs::set_permissions(&bdir, fs::Permissions::from_mode(0o700));
    remove_readonly_tree(&bdir).unwrap();
}
