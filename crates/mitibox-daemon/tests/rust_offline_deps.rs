use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use mitibox_client::{ClientError, MitiBoxClient};
use mitibox_daemon::{DaemonConfig, MitiBoxDaemon};
use mitibox_protocol::{
    Capability, CreateEnvironmentRequest, EnvironmentProfile, ErrorCode, OperationId, ProjectId,
    ResourceProfile, RustCompilerCacheMode, RustDepBundleId, RustEnvironmentConfig, SnapshotFormat,
    TrustBoundaryId,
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

fn build_local_registry(reg_dir: &Path, crate_name: &str, version: &str, lib_rs: &str) {
    let stage = tempfile::tempdir().unwrap();
    let pkg_dir = stage.path().join(format!("{crate_name}-{version}"));
    fs::create_dir_all(pkg_dir.join("src")).unwrap();
    fs::write(
        pkg_dir.join("Cargo.toml"),
        format!("[package]\nname = \"{crate_name}\"\nversion = \"{version}\"\nedition = \"2021\"\n"),
    )
    .unwrap();
    fs::write(pkg_dir.join("src/lib.rs"), lib_rs).unwrap();
    fs::create_dir_all(reg_dir.join("index")).unwrap();
    let crate_file = reg_dir.join(format!("{crate_name}-{version}.crate"));
    let st = Command::new("tar")
        .args([
            "-czf",
            crate_file.to_str().unwrap(),
            "-C",
            stage.path().to_str().unwrap(),
            &format!("{crate_name}-{version}"),
        ])
        .status()
        .unwrap();
    assert!(st.success());
    let bytes = fs::read(&crate_file).unwrap();
    let cksum = {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(&bytes))
    };
    let index_path = reg_dir
        .join("index")
        .join(&crate_name[..2])
        .join(&crate_name[2..4])
        .join(crate_name);
    fs::create_dir_all(index_path.parent().unwrap()).unwrap();
    let line = serde_json::json!({
        "name": crate_name,
        "vers": version,
        "deps": [],
        "cksum": cksum,
        "features": {},
        "yanked": false
    });
    fs::write(index_path, format!("{line}\n")).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rust_offline_deps_is_opt_in_and_default_runtime_rejects_it() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("priv/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::default_fake());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), runtime)
        .await
        .unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();

    assert!(!client.supports(Capability::RustOfflineDepsV1));
    assert!(client
        .capabilities()
        .unsupported_reason(Capability::RustOfflineDepsV1)
        .is_some());

    let proj = tempfile::tempdir().unwrap();
    fs::write(proj.path().join("Cargo.toml"), "[package]\nname=\"x\"\nversion=\"0.1.0\"\nedition=\"2021\"\n").unwrap();
    fs::write(proj.path().join("Cargo.lock"), "version = 4\n").unwrap();
    let (archive, _) =
        pack_directory_snapshot(proj.path(), &client.server_hello().limits.snapshot).unwrap();
    let snap = client
        .import_snapshot(
            OperationId::parse("op_def_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();

    let err = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_def_rust_denied").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id,
            name: Some("rust-denied".to_string()),
            resources: ResourceProfile::default(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(RustEnvironmentConfig {
                project_id: ProjectId::parse("demo-app").unwrap(),
                trust_boundary: TrustBoundaryId::parse("local-trusted").unwrap(),
                dep_bundle_id: None,
                toolchain: None,
                target: None,
                backend: Default::default(),
                compiler_cache: RustCompilerCacheMode::Off,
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
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_and_cli_enforce_rust_policy_lockfile_missing_inputs_and_separate_reports() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state_dir)
        .unwrap();

    let reg_dir = tmp.path().join("local-reg");
    build_local_registry(
        &reg_dir,
        "reg_hello",
        "0.1.0",
        "pub fn msg() -> &'static str { \"hi\" }\n",
    );

    let proj_dir = tmp.path().join("proj");
    fs::create_dir_all(proj_dir.join("src")).unwrap();
    fs::write(
        proj_dir.join("Cargo.toml"),
        "[package]\nname = \"demo-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nreg_hello = \"=0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        proj_dir.join("src/main.rs"),
        "fn main() { println!(\"{}\", reg_hello::msg()); }\n",
    )
    .unwrap();

    let (tc, image_tc, cargo_bin) = current_toolchain();
    let lock_home = tmp.path().join("lock-home");
    let lock_cargo = tmp.path().join("lock-cargo");
    let lock_tmp = tmp.path().join("lock-tmp");
    for d in [&lock_home, &lock_cargo, &lock_tmp] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(
        lock_cargo.join("config.toml"),
        format!(
            "[source.crates-io]\nreplace-with = \"lr\"\n[source.lr]\nlocal-registry = \"{}\"\n",
            reg_dir.display()
        ),
    )
    .unwrap();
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

    let image = PinnedImageRef::parse(format!("localhost/mitibox-rust-shell@sha256:{}", "a".repeat(64)))
        .unwrap();
    let project_id = ProjectId::parse("demo-app").unwrap();
    let boundary = TrustBoundaryId::parse("local-trusted").unwrap();
    let prepared = prepare_rust_dependency_bundle(&PrepareRustDepsRequest {
        state_dir: state_dir.clone(),
        source_dir: proj_dir.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        image: image.clone(),
        expected_toolchain: tc,
        local_registry_dir: Some(reg_dir),
        allow_network: false,
        cargo_bin: Some(cargo_bin),
        git_bin: None,
    })
    .unwrap();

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
    let sock = tmp.path().join("sock/mitiboxd.sock");
    let config = || {
        let mut config = DaemonConfig::new(&sock);
        config.state_dir = Some(state_dir.clone());
        config
    };
    let daemon = MitiBoxDaemon::start(config(), runtime.clone()).await.unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert!(client.supports(Capability::RustOfflineDepsV1));

    let (archive, _) =
        pack_directory_snapshot(&proj_dir, &client.server_hello().limits.snapshot).unwrap();
    let snap = client
        .import_snapshot(
            OperationId::parse("op_rust_snap_1").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();

    // 1. Valid Rust environment creation reports dependency reuse separately from compiler hits.
    let mut create = CreateEnvironmentRequest {
        operation_id: OperationId::parse("op_rust_create_ok").unwrap(),
        snapshot_id: snap.snapshot.snapshot_id.clone(),
        name: Some("rust-a".to_string()),
        resources: ResourceProfile::default(),
        declared_services: vec![],
        profile: EnvironmentProfile::RustShell,
        rust: Some(RustEnvironmentConfig {
            project_id: project_id.clone(),
            trust_boundary: boundary.clone(),
            dep_bundle_id: Some(prepared.manifest.bundle_id.clone()),
            toolchain: None,
            target: None,
            backend: Default::default(),
            compiler_cache: RustCompilerCacheMode::Off,
            warm_seed: None,
        }),
    };
    let created = client
        .create_environment(create.clone())
        .await
        .unwrap()
        .environment;
    assert_eq!(created.profile, EnvironmentProfile::RustShell);
    let rust_status = created.rust.as_ref().expect("rust status present");
    assert_eq!(rust_status.dependency_reuse.reused_crates, 1);
    assert_eq!(rust_status.dependency_reuse.registry_crates, 1);
    assert_eq!(rust_status.dependency_reuse.fetched_crates, 0);
    assert_eq!(rust_status.dependency_reuse.unpacked_in_guest, 0);
    assert!(!rust_status.compiler_cache.enabled);
    assert_eq!(rust_status.compiler_cache.hits, 0);

    use mitibox_protocol::RustBuildBackend::{Cargo, Forge, ForgeOrCargo};
    assert!(client.supports(Capability::RustBuildBackendV1));
    let report = rust_status.backend.as_ref().unwrap();
    assert_eq!(report.active, Cargo);
    assert!(!report.llvm_fallback);
    let mut legacy = MitiBoxClient::connect_with_config(
        daemon.socket_path(),
        mitibox_client::ClientConfig {
            client_version: mitibox_protocol::ProtocolVersion::new(1, 1),
            ..Default::default()
        },
    )
    .await
    .unwrap();
    assert!(!legacy.supports(Capability::RustBuildBackendV1));
    let old = legacy
        .inspect_environment(created.env_id.clone())
        .await
        .unwrap();
    assert!(old.rust.unwrap().backend.is_none());
    create.operation_id = OperationId::parse("op_require_forge").unwrap();
    create.name = None;
    create.rust.as_mut().unwrap().backend = Forge;
    let err = client.create_environment(create.clone()).await.unwrap_err();
    assert!(
        matches!(err, ClientError::Api(api) if matches!(api.details["reason"].as_str(),
        "incompatible_forge_toolchain" | "missing_forge_tools"))
    );
    create.operation_id = OperationId::parse("op_allow_cargo").unwrap();
    create.rust.as_mut().unwrap().backend = ForgeOrCargo;
    let fallback = client.create_environment(create.clone()).await.unwrap().environment;
    let backend = fallback.rust.unwrap().backend.unwrap();
    assert_eq!(backend.active, Cargo);
    assert!(backend.llvm_fallback && backend.fallback_reason.is_some());

    // Ensure no host state path leaked on wire.
    let wire_json = serde_json::to_string(&created).unwrap();
    assert!(!wire_json.contains(state_dir.to_str().unwrap()));

    // 2. Missing bundle returns actionable offline error.
    let miss_err = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_rust_missing").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("rust-miss".to_string()),
            resources: ResourceProfile::default(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(RustEnvironmentConfig {
                project_id: project_id.clone(),
                trust_boundary: boundary.clone(),
                dep_bundle_id: Some(RustDepBundleId::parse("rdep_0000000000000000").unwrap()),
                toolchain: None,
                target: None,
                backend: Default::default(),
                compiler_cache: RustCompilerCacheMode::Off,
                warm_seed: None,
            }),
        })
        .await
        .unwrap_err();
    match miss_err {
        ClientError::Api(api) => {
            assert_eq!(api.code, ErrorCode::NotFound);
            assert_eq!(
                api.details.get("reason").map(String::as_str),
                Some("missing_offline_rust_inputs")
            );
            assert_eq!(
                api.details.get("network_mode").map(String::as_str),
                Some("offline")
            );
        }
        other => panic!("expected NotFound, got {other:?}"),
    }

    // 3. Unrelated project denied cleanly.
    let deny_err = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_rust_deny_proj").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("rust-deny".to_string()),
            resources: ResourceProfile::default(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(RustEnvironmentConfig {
                project_id: ProjectId::parse("other-project").unwrap(),
                trust_boundary: boundary.clone(),
                dep_bundle_id: Some(prepared.manifest.bundle_id.clone()),
                toolchain: None,
                target: None,
                backend: Default::default(),
                compiler_cache: RustCompilerCacheMode::Off,
                warm_seed: None,
            }),
        })
        .await
        .unwrap_err();
    match deny_err {
        ClientError::Api(api) => {
            assert_eq!(api.code, ErrorCode::Conflict);
            assert_eq!(
                api.details.get("reason").map(String::as_str),
                Some("project_or_trust_boundary_denied")
            );
        }
        other => panic!("expected Conflict, got {other:?}"),
    }

    // 4. Modified Cargo.lock snapshot rejected with lockfile_mismatch.
    let proj_changed = tmp.path().join("proj-changed");
    fs::create_dir_all(proj_changed.join("src")).unwrap();
    fs::copy(proj_dir.join("Cargo.toml"), proj_changed.join("Cargo.toml")).unwrap();
    fs::copy(proj_dir.join("src/main.rs"), proj_changed.join("src/main.rs")).unwrap();
    let old_lock = fs::read_to_string(proj_dir.join("Cargo.lock")).unwrap();
    fs::write(
        proj_changed.join("Cargo.lock"),
        format!(
            "{old_lock}\n[[package]]\nname = \"new_dep\"\nversion = \"1.0.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
            "f".repeat(64)
        ),
    )
    .unwrap();
    let (changed_arch, _) =
        pack_directory_snapshot(&proj_changed, &client.server_hello().limits.snapshot).unwrap();
    let changed_snap = client
        .import_snapshot(
            OperationId::parse("op_rust_snap_changed").unwrap(),
            SnapshotFormat::UstarV1,
            &changed_arch,
        )
        .await
        .unwrap();
    let lock_err = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_rust_lock_changed").unwrap(),
            snapshot_id: changed_snap.snapshot.snapshot_id,
            name: Some("rust-lock".to_string()),
            resources: ResourceProfile::default(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(RustEnvironmentConfig {
                project_id,
                trust_boundary: boundary,
                dep_bundle_id: Some(prepared.manifest.bundle_id.clone()),
                toolchain: None,
                target: None,
                backend: Default::default(),
                compiler_cache: RustCompilerCacheMode::Off,
                warm_seed: None,
            }),
        })
        .await
        .unwrap_err();
    match lock_err {
        ClientError::Api(api) => {
            assert_eq!(api.code, ErrorCode::Conflict);
            assert_eq!(
                api.details.get("reason").map(String::as_str),
                Some("lockfile_mismatch")
            );
            assert!(api
                .details
                .get("lockfile_diff")
                .is_some_and(|s| s.contains("new_dep@1.0.0")));
        }
        other => panic!("expected lockfile_mismatch, got {other:?}"),
    }

    // Exercise `mitibox` CLI JSON inspection output check (compile-time path check).
    let cli_bin = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../target/debug/mitibox");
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
        let inspected: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(inspected["profile"], "rust_shell");
        assert_eq!(inspected["rust"]["dependency_reuse"]["reused_crates"], 1);
        assert_eq!(inspected["rust"]["compiler_cache"]["enabled"], false);
        assert_eq!(inspected["rust"]["compiler_cache"]["hits"], 0);
    }

    daemon.shutdown().await;

    // A crash after publishing storage but before persisting the create response must
    // not erase the selected fallback or recompute it against today's installation.
    {
        use mitibox_daemon::{DaemonStateStore, PendingOpKind, PendingOperation};
        use mitibox_protocol::{EnvironmentState, Request, RunGeneration};
        let (mut store, mut persisted) = DaemonStateStore::open_persistent(&state_dir).unwrap();
        let rec = persisted.environments.get_mut(&fallback.env_id).unwrap();
        rec.state = EnvironmentState::Creating;
        rec.rust_status = None;
        rec.pending_operation = Some(PendingOperation {
            operation_id: create.operation_id.clone(),
            fingerprint: Request::CreateEnvironment(create.clone()).canonical_fingerprint(),
            kind: PendingOpKind::Create,
            target_generation: Some(RunGeneration::NEVER_STARTED),
        });
        persisted.operations.retain(|op| op.operation_id != create.operation_id);
        store.save(&persisted).unwrap();
    }
    let daemon = MitiBoxDaemon::start(config(), runtime).await.unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let replay = client.create_environment(create).await.unwrap();
    assert!(replay.replayed);
    assert_eq!(replay.environment.rust.unwrap().backend.unwrap(), backend);
    let inspected = client.inspect_environment(fallback.env_id).await.unwrap();
    assert_eq!(inspected.rust.unwrap().backend.unwrap(), backend);
    daemon.shutdown().await;
    // Cleanup read-only bundle inside tempdir before drop.
    let bundle_dir = state_dir
        .join("rust-deps/bundles")
        .join(prepared.manifest.bundle_id.as_str());
    let _ = fs::set_permissions(&bundle_dir, fs::Permissions::from_mode(0o700));
    remove_readonly_tree(&bundle_dir).unwrap();
}
