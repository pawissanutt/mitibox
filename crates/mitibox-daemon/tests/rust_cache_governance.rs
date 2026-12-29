use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use mitibox_client::{ClientConfig, ClientError, MitiBoxClient};
use mitibox_daemon::{DaemonConfig, MitiBoxDaemon};
use mitibox_protocol::frame::async_io::{read_frame, write_frame};
use mitibox_protocol::messages::ResponseOutcome;
use mitibox_protocol::{
    Capability, CreateEnvironmentRequest, EnvironmentProfile, ErrorCode, Frame, FrameLimits,
    HelloRequest, OperationId, ProjectId, ProtocolVersion, Request, RequestEnvelope, ResourceProfile,
    Response, ResponseEnvelope, RustCacheBudgetConfig, RustCacheCleanupMode, RustCacheCleanupRequest,
    RustCacheStatusRequest, RustCacheStoreKind, RustCompilerCacheMode, RustCompilerReuseReport,
    RustDepBundleId, RustEnvironmentConfig, RustStoragePreflightRequest, RustWarmBuildSettings,
    RustWarmSeedConfig, RustWarmSeedId, RustWarmSeedMode, RustWarmSeedOutcome, SnapshotDigest,
    SnapshotFormat, SnapshotLimits, StorageVerdict, TrustBoundaryId,
};
use mitibox_runtime::rust_cache_wire::{sha256_hex, WireArtifactPayload};
use mitibox_runtime::{
    pack_directory_snapshot, prepare_rust_dependency_bundle, remove_readonly_tree,
    validate_ustar_snapshot, CacheNamespaceScope, CompilerCacheBackend, FakeRuntime,
    FakeRuntimeConfig, FakeRustConfig, MediatedRustcCacheBackend, PinnedImageRef,
    PrepareRustDepsRequest, RustDependencyPolicy, RustToolchainRecord, RustWarmSeedManifest,
    StoreActionInput, TrustedProducerContext, VerifiedImageToolchain,
};
use sha2::{Digest, Sha256};
use tokio::net::UnixStream;

fn storage_preflight_request(project_id: &str) -> RustStoragePreflightRequest {
    serde_json::from_value(serde_json::json!({
        "project_id": project_id,
        "mode": "cold",
        "writable_disk_mib": 128,
        "seed_writable_disk_mib": 512,
        "private_growth_bytes": 1024,
        "invalidation_bytes": 2048,
        "environments": 2
    }))
    .unwrap()
}

async fn control_rpc(stream: &mut UnixStream, request_id: u64, request: Request) -> ResponseOutcome {
    let frame = Frame::control_json(&RequestEnvelope {
        request_id,
        request,
    })
    .unwrap();
    write_frame(stream, &frame).await.unwrap();
    let frame = read_frame(stream, FrameLimits::default())
        .await
        .unwrap()
        .unwrap();
    let envelope: ResponseEnvelope = serde_json::from_slice(&frame.payload).unwrap();
    assert_eq!(envelope.request_id, request_id);
    envelope.outcome
}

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
    assert!(Command::new("tar")
        .args([
            "-czf",
            crate_file.to_str().unwrap(),
            "-C",
            stage.path().to_str().unwrap(),
            &format!("{crate_name}-{version}"),
        ])
        .status()
        .unwrap()
        .success());
    let bytes = fs::read(&crate_file).unwrap();
    let cksum = hex::encode(Sha256::digest(&bytes));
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

fn sha256_tree_for_seed(root: &Path, label: &str) -> (SnapshotDigest, u64, u64, (i64, i64)) {
    use std::os::unix::fs::MetadataExt;
    let mut records = Vec::new();
    let mut files = 0u64;
    let mut bytes_total = 0u64;
    let mut max_mtime = (0i64, 0i64);
    fn walk(
        base: &Path,
        cur: &Path,
        records: &mut Vec<(String, u64, String)>,
        files: &mut u64,
        bytes_total: &mut u64,
        max_mtime: &mut (i64, i64),
    ) {
        let mut ents: Vec<_> = fs::read_dir(cur).unwrap().map(|e| e.unwrap()).collect();
        ents.sort_by_key(|e| e.file_name());
        for ent in ents {
            let p = ent.path();
            let rel = p.strip_prefix(base).unwrap().to_str().unwrap();
            let m = fs::symlink_metadata(&p).unwrap();
            let mt = (m.mtime(), m.mtime_nsec());
            if mt > *max_mtime {
                *max_mtime = mt;
            }
            let mode = m.mode() & 0o0777;
            if m.is_dir() {
                records.push((format!("d:{rel}"), mode as u64, "dir".to_string()));
                walk(base, &p, records, files, bytes_total, max_mtime);
            } else {
                let data = fs::read(&p).unwrap();
                let h = hex::encode(Sha256::digest(&data));
                *files += 1;
                *bytes_total += data.len() as u64;
                records.push((format!("f:{rel}"), data.len() as u64, format!("{mode:o}:{h}")));
            }
        }
    }
    walk(
        root,
        root,
        &mut records,
        &mut files,
        &mut bytes_total,
        &mut max_mtime,
    );
    records.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256::new();
    hasher.update(label.as_bytes());
    hasher.update(b"\0");
    for (r, l, d) in records {
        hasher.update(r.as_bytes());
        hasher.update([0]);
        hasher.update(l.to_be_bytes());
        hasher.update(d.as_bytes());
        hasher.update(b"\n");
    }
    (
        SnapshotDigest::parse(format!("sha256:{}", hex::encode(hasher.finalize()))).unwrap(),
        files,
        bytes_total,
        max_mtime,
    )
}

#[allow(clippy::too_many_arguments)]
fn write_fake_seed(
    state_dir: &Path,
    seed_id: &RustWarmSeedId,
    project_id: &ProjectId,
    boundary: &TrustBoundaryId,
    dep_bundle_id: &RustDepBundleId,
    image_digest: &str,
    tc: &RustToolchainRecord,
    archive: &[u8],
    lock_str: &str,
    schema_version: u32,
) -> std::path::PathBuf {
    let seeds_root = state_dir.join("rust-warm-seeds");
    let seeds_sub = seeds_root.join("seeds");
    for d in [&seeds_root, &seeds_sub] {
        if !d.exists() {
            fs::DirBuilder::new().mode(0o700).create(d).unwrap();
        }
        fs::set_permissions(d, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let seed_dir = seeds_sub.join(seed_id.as_str());
    let payload = seed_dir.join("payload");
    let proj = payload.join("project");
    let data = payload.join("data");
    let tgt = data.join("cargo-target");
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&tgt).unwrap();

    let validated = validate_ustar_snapshot(archive, None, &SnapshotLimits::default()).unwrap();
    mitibox_runtime::extract_validated_ustar_snapshot(
        archive,
        &validated.digest,
        &SnapshotLimits::default(),
        &proj,
    )
    .unwrap();
    fs::write(tgt.join("demo.bin"), vec![0x61u8; 8192]).unwrap();

    let (proj_sha, pf, pb, pm) = sha256_tree_for_seed(&proj, "project");
    let (tgt_sha, tf, tb, tm) = sha256_tree_for_seed(&tgt, "target");
    let mut ch = Sha256::new();
    ch.update(proj_sha.as_str().as_bytes());
    ch.update(b"\n");
    ch.update(tgt_sha.as_str().as_bytes());
    let tree_sha = SnapshotDigest::parse(format!("sha256:{}", hex::encode(ch.finalize()))).unwrap();
    let max_m = pm.max(tm);
    let bs = RustWarmBuildSettings::default_for_target(&tc.target);
    let bs_sha = bs.canonical_sha256();
    let manifest = RustWarmSeedManifest {
        forge: None,
        forge_target: None,
        schema_version,
        seed_id: seed_id.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        trusted_origin: true,
        clean_environment: true,
        build_succeeded: true,
        base_snapshot_digest: validated.digest,
        base_revision: Some("rev-gov".to_string()),
        dep_bundle_id: dep_bundle_id.clone(),
        lockfile_sha256: SnapshotDigest::from_bytes(lock_str.as_bytes()),
        image_ref: format!("localhost/rust@{image_digest}"),
        image_digest: image_digest.to_string(),
        toolchain: tc.clone(),
        build_settings: bs,
        build_settings_sha256: bs_sha,
        max_seed_mtime_sec: max_m.0,
        max_seed_mtime_nsec: max_m.1,
        workspace_entries: Vec::new(),
        project_tree_sha256: proj_sha,
        target_tree_sha256: tgt_sha,
        tree_sha256: tree_sha,
        total_files: pf + tf,
        total_bytes: pb + tb,
        allocated_bytes: 16384,
    };
    let mpath = seed_dir.join("seed.manifest.json");
    fs::write(&mpath, serde_json::to_vec_pretty(&manifest).unwrap()).unwrap();
    fs::set_permissions(&mpath, fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(&data, fs::Permissions::from_mode(0o500)).unwrap();
    fs::set_permissions(&payload, fs::Permissions::from_mode(0o500)).unwrap();
    fs::set_permissions(&seed_dir, fs::Permissions::from_mode(0o500)).unwrap();
    seed_dir
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cache_management_is_opt_in_and_default_runtime_reports_unsupported() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("priv/mitiboxd.sock");
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), Arc::new(FakeRuntime::default_fake()))
        .await
        .unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert!(!client.supports(Capability::RustCacheManagementV1));
    assert!(client
        .capabilities()
        .unsupported_reason(Capability::RustCacheManagementV1)
        .is_some());

    let err = client
        .rust_cache_status(RustCacheStatusRequest::default())
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ClientError::Api(api) if api.code == ErrorCode::UnsupportedCapability
    ));
    let err = client
        .rust_storage_preflight(storage_preflight_request("demo"))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        ClientError::Api(api) if api.code == ErrorCode::UnsupportedCapability
            && api.details.get("capability").map(String::as_str) == Some("rust_cache_management_v1")
    ));
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_cache_governance_status_cleanup_restart_reconciliation_and_disabled_store() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::DirBuilder::new().mode(0o700).create(&state_dir).unwrap();

    let reg_dir = tmp.path().join("reg");
    build_local_registry(&reg_dir, "reg_gov", "0.1.0", "pub fn n() -> u32 { 42 }\n");
    let proj_dir = tmp.path().join("proj");
    fs::create_dir_all(proj_dir.join("src")).unwrap();
    fs::write(
        proj_dir.join("Cargo.toml"),
        "[package]\nname=\"gov-app\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nreg_gov=\"=0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        proj_dir.join("src/main.rs"),
        "fn main() { println!(\"{}\", reg_gov::n()); }\n",
    )
    .unwrap();

    let (tc, image_tc, cargo_bin) = current_toolchain();
    let lock_home = tmp.path().join("lh");
    let lock_cargo = tmp.path().join("lc");
    let lock_tmp = tmp.path().join("lt");
    for d in [&lock_home, &lock_cargo, &lock_tmp] {
        fs::create_dir_all(d).unwrap();
    }
    fs::write(
        lock_cargo.join("config.toml"),
        format!(
            "[source.crates-io]\nreplace-with=\"lr\"\n[source.lr]\nlocal-registry=\"{}\"\n",
            reg_dir.display()
        ),
    )
    .unwrap();
    assert!(Command::new(&cargo_bin)
        .env_clear()
        .env("HOME", &lock_home)
        .env("CARGO_HOME", &lock_cargo)
        .env("TMPDIR", &lock_tmp)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&proj_dir)
        .arg("generate-lockfile")
        .status()
        .unwrap()
        .success());
    let lock_str = fs::read_to_string(proj_dir.join("Cargo.lock")).unwrap();

    let image = PinnedImageRef::parse(format!("localhost/rust@sha256:{}", "e".repeat(64))).unwrap();
    let project_id = ProjectId::parse("gov-app").unwrap();
    let boundary = TrustBoundaryId::parse("local-trusted").unwrap();
    let dep = prepare_rust_dependency_bundle(&PrepareRustDepsRequest {
        state_dir: state_dir.clone(),
        source_dir: proj_dir.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        image: image.clone(),
        expected_toolchain: tc.clone(),
        local_registry_dir: Some(reg_dir),
        allow_network: false,
        cargo_bin: Some(cargo_bin),
        git_bin: None,
    })
    .unwrap();

    let (archive, _) = pack_directory_snapshot(&proj_dir, &SnapshotLimits::default()).unwrap();
    let active_seed_id = RustWarmSeedId::parse("rseed_11111111111111111111111111111111").unwrap();
    let unused_seed_id = RustWarmSeedId::parse("rseed_22222222222222222222222222222222").unwrap();
    let old_ver_seed_id = RustWarmSeedId::parse("rseed_99999999999999999999999999999999").unwrap();
    write_fake_seed(
        &state_dir,
        &active_seed_id,
        &project_id,
        &boundary,
        &dep.manifest.bundle_id,
        image.digest(),
        &tc,
        &archive,
        &lock_str,
        mitibox_runtime::RUST_WARM_SEED_SCHEMA_VERSION,
    );
    write_fake_seed(
        &state_dir,
        &unused_seed_id,
        &project_id,
        &boundary,
        &dep.manifest.bundle_id,
        image.digest(),
        &tc,
        &archive,
        &lock_str,
        mitibox_runtime::RUST_WARM_SEED_SCHEMA_VERSION,
    );
    write_fake_seed(
        &state_dir,
        &old_ver_seed_id,
        &project_id,
        &boundary,
        &dep.manifest.bundle_id,
        image.digest(),
        &tc,
        &archive,
        &lock_str,
        99,
    );

    // Seed one compiler cache action in the project's namespace.
    let cc_backend = MediatedRustcCacheBackend::open_for_state_dir(&state_dir).unwrap();
    let cc_scope = CacheNamespaceScope::new(
        boundary.clone(),
        project_id.clone(),
        image.digest(),
        tc.toolchain.clone(),
    );
    let blob = vec![0x77u8; 8192];
    cc_backend
        .store_action(
            &cc_scope,
            &TrustedProducerContext::new("gov-seed", "seed"),
            StoreActionInput {
                primary_key: sha256_hex(b"pk-gov"),
                action_key: sha256_hex(b"ak-gov"),
                file_deps: Vec::new(),
                env_deps: Vec::new(),
                artifacts: vec![WireArtifactPayload {
                    filename: "libgov.rlib".to_string(),
                    sha256: sha256_hex(&blob),
                    executable: false,
                    bytes: blob,
                }],
                dep_info_filename: "libgov.d".to_string(),
                dep_info_template: "libgov.rlib: src/lib.rs\n".to_string(),
                stdout: Vec::new(),
                stderr_template: Vec::new(),
            },
        )
        .unwrap();

    // Start daemon with tiny 1-byte global budget so cleanup MUST evict inactive entries and
    // explain refusal on active pins!
    let tiny_budgets = RustCacheBudgetConfig {
        global_max_bytes: Some(1),
        per_store_max_bytes: BTreeMap::new(),
        default_per_project_max_bytes: Some(1),
        per_project_max_bytes: BTreeMap::new(),
        disabled_stores: BTreeSet::new(),
    };
    let make_runtime = |budgets: RustCacheBudgetConfig| {
        Arc::new(FakeRuntime::new(
            FakeRuntimeConfig::with_rust_warm_seeds(FakeRustConfig {
                state_dir: state_dir.clone(),
                image_digest: image.digest().to_string(),
                toolchain: image_tc.clone(),
                policy: RustDependencyPolicy::with_allowed_projects(
                    boundary.clone(),
                    [project_id.clone()],
                ),
                compiler_cache_enabled: true,
                cow_capabilities: FakeRustConfig::default_cow_capabilities(),
            })
            .with_rust_cache_budgets(budgets),
        ))
    };

    let rt = make_runtime(tiny_budgets.clone());
    let sock = tmp.path().join("sock/mitiboxd.sock");
    let mut dcfg = DaemonConfig::new(&sock);
    dcfg.state_dir = Some(state_dir.clone());
    dcfg.host_capacity.max_total_writable_disk_mib =
        u64::from(ResourceProfile::default().writable_disk_mib) + 128;
    let daemon = MitiBoxDaemon::start(dcfg.clone(), rt.clone()).await.unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert!(client.supports(Capability::RustCacheManagementV1));

    let snap = client
        .import_snapshot(
            OperationId::parse("op_gov_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();

    // Env A: active running env using dep bundle + cloned warm seed + compiler cache.
    let env_a = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_gov_env_a").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("gov-a".into()),
            resources: ResourceProfile::default(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(RustEnvironmentConfig {
                project_id: project_id.clone(),
                trust_boundary: boundary.clone(),
                dep_bundle_id: Some(dep.manifest.bundle_id.clone()),
                toolchain: None,
                target: None,
                backend: Default::default(),
                compiler_cache: RustCompilerCacheMode::ReadOnly,
                warm_seed: Some(Box::new(RustWarmSeedConfig {
                    seed_id: active_seed_id.clone(),
                    mode: RustWarmSeedMode::Require,
                    expected_base_snapshot_digest: None,
                    expected_base_revision: None,
                    build_settings: None,
                    require_cow_mechanism: None,
                })),
            }),
        })
        .await
        .unwrap()
        .environment;
    client
        .start_environment(
            OperationId::parse("op_gov_start_a").unwrap(),
            env_a.env_id.clone(),
        )
        .await
        .unwrap();
    let mut live_cc = RustCompilerReuseReport::enabled_empty("mediated_rustc_v1");
    live_cc.hits = 4;
    live_cc.misses = 1;
    live_cc.bypasses = 1;
    live_cc.restore_bytes = 65_536;
    live_cc
        .bypass_reasons
        .insert("compiler_probe".to_string(), 1);
    rt.set_rust_compiler_cache_report_for_tests(&env_a.env_id, live_cc);

    // Env B: stopped env whose warm seed fell back (`base_mismatch`) so fallback_reasons is reported.
    let env_b = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_gov_env_b").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("gov-b".into()),
            resources: ResourceProfile::default(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(RustEnvironmentConfig {
                project_id: project_id.clone(),
                trust_boundary: boundary.clone(),
                dep_bundle_id: Some(dep.manifest.bundle_id.clone()),
                toolchain: None,
                target: None,
                backend: Default::default(),
                compiler_cache: RustCompilerCacheMode::Off,
                warm_seed: Some(Box::new(RustWarmSeedConfig {
                    seed_id: active_seed_id.clone(),
                    mode: RustWarmSeedMode::FallbackToPrivate,
                    expected_base_snapshot_digest: None,
                    expected_base_revision: Some("wrong-rev".into()),
                    build_settings: None,
                    require_cow_mechanism: None,
                })),
            }),
        })
        .await
        .unwrap()
        .environment;
    assert_eq!(
        env_b.rust.as_ref().unwrap().warm_seed.as_ref().unwrap().outcome,
        RustWarmSeedOutcome::FallbackPrivate
    );

    // 1. Inspect cache status over local API: no host path leaks, exact reuse & fallback metrics.
    let status = client
        .rust_cache_status(RustCacheStatusRequest::default())
        .await
        .unwrap();
    let status_wire = serde_json::to_string(&status).unwrap();
    assert!(!status_wire.contains(state_dir.to_str().unwrap()));
    assert_eq!(status.reuse_summary.dep_bundles_reused_envs, 2);
    assert_eq!(status.reuse_summary.compiler_cache_hits, 4);
    assert_eq!(status.reuse_summary.warm_seed_cloned_envs, 1);
    assert_eq!(status.reuse_summary.warm_seed_fallback_envs, 1);
    assert_eq!(
        status.reuse_summary.fallback_reasons.get("base_mismatch"),
        Some(&1)
    );
    assert_eq!(
        status.reuse_summary.bypass_reasons.get("compiler_probe"),
        Some(&1)
    );
    assert!(status.total_allocated_bytes >= status.total_logical_bytes);
    assert!(status.pinned_allocated_bytes > 0);
    assert!(status.reclaimable_allocated_bytes > 0);

    // Storage preflight uses the same pins and budget policy, and snapshots the actual
    // writable disk reservation of the running environment (not the stopped environment).
    let req = storage_preflight_request(project_id.as_str());
    assert_eq!(
        client.server_hello().negotiated_version,
        ProtocolVersion::new(1, 5)
    );
    let preflight = client.rust_storage_preflight(req.clone()).await.unwrap();
    assert_eq!(preflight.request, req);
    assert_eq!(
        preflight.host_limit_mib,
        dcfg.host_capacity.max_total_writable_disk_mib
    );
    assert_eq!(
        preflight.host_reserved_mib,
        u64::from(env_a.resources.writable_disk_mib)
    );
    assert_eq!(preflight.host_shortfall_mib, 128);
    assert_eq!(preflight.verdict, StorageVerdict::Insufficient);
    assert_eq!(
        daemon.reserved_capacity().await.writable_disk_mib,
        preflight.host_reserved_mib
    );
    assert_eq!(preflight.project.limit_bytes, Some(1));
    assert_eq!(preflight.global.limit_bytes, Some(1));
    assert_eq!(preflight.global.pinned_bytes, status.pinned_allocated_bytes);
    assert_eq!(preflight.global.reserved_bytes, status.total_reserved_bytes);
    assert!(!serde_json::to_string(&preflight)
        .unwrap()
        .contains(state_dir.to_str().unwrap()));

    // Protocol 1.4 supports snapshot management but not the new cache method.
    let old_version = ProtocolVersion::new(1, 4);
    let mut old = MitiBoxClient::connect_with_config(
        daemon.socket_path(),
        ClientConfig {
            client_version: old_version,
            ..ClientConfig::default()
        },
    )
    .await
    .unwrap();
    assert!(old.supports(Capability::RustCacheManagementV1));
    assert!(old.supports(Capability::SnapshotManagementV1));
    old.list_snapshots().await.unwrap();
    assert!(matches!(
        old.rust_storage_preflight(req.clone()).await,
        Err(ClientError::Api(err)) if err.code == ErrorCode::UnsupportedCapability
    ));
    old.rust_cache_status(RustCacheStatusRequest::default())
        .await
        .unwrap();

    // A raw client cannot bypass the negotiated version check in the daemon.
    let mut raw = UnixStream::connect(daemon.socket_path()).await.unwrap();
    let hello = control_rpc(
        &mut raw,
        1,
        Request::Hello(HelloRequest {
            client_version: old_version,
            client_name: "legacy-preflight-test".into(),
            client_impl_version: None,
            required_capabilities: vec![Capability::RustCacheManagementV1],
        }),
    )
    .await;
    assert!(matches!(
        hello,
        ResponseOutcome::Ok { response: Response::Hello(hello) }
            if hello.negotiated_version == old_version
    ));
    let reply = control_rpc(&mut raw, 2, Request::RustStoragePreflight(req)).await;
    assert!(matches!(
        reply,
        ResponseOutcome::Err { error }
            if error.code == ErrorCode::UnsupportedCapability && error.message.contains("1.5")
    ));
    drop(raw);
    drop(old);

    // 2. Dry-run cleanup reports plan without deleting anything.
    let dry = client
        .rust_cache_cleanup(RustCacheCleanupRequest {
            operation_id: OperationId::parse("op_gov_dry").unwrap(),
            mode: RustCacheCleanupMode::InactiveOverBudget,
            store: None,
            project_id: None,
            entry_id: None,
            target_free_bytes: None,
            dry_run: true,
        })
        .await
        .unwrap();
    assert!(dry.dry_run);
    assert_eq!(dry.reclaimed_entries.len(), 2); // unused_seed_id + old_ver_seed_id
    assert!(state_dir
        .join("rust-warm-seeds/seeds")
        .join(unused_seed_id.as_str())
        .exists());

    // 3. Real cleanup reclaims ONLY unpinned seeds, preserves active dep/seed/compiler cache,
    //    explains refusal, and supports idempotent OperationId replay + duplicate conflict!
    let cleanup_req = RustCacheCleanupRequest {
        operation_id: OperationId::parse("op_gov_gc_1").unwrap(),
        mode: RustCacheCleanupMode::InactiveOverBudget,
        store: None,
        project_id: None,
        entry_id: None,
        target_free_bytes: None,
        dry_run: false,
    };
    let gc1 = client
        .rust_cache_cleanup(cleanup_req.clone())
        .await
        .unwrap();
    assert!(!gc1.replayed);
    assert!(!gc1.within_budget);
    assert!(gc1.refusal_reason.is_some());
    assert_eq!(gc1.reclaimed_entries.len(), 2);
    assert_eq!(gc1.skipped_pinned_entries.len(), 3); // dep bundle, active seed, running compiler cache ns
    assert!(!state_dir
        .join("rust-warm-seeds/seeds")
        .join(unused_seed_id.as_str())
        .exists());
    assert!(!state_dir
        .join("rust-warm-seeds/seeds")
        .join(old_ver_seed_id.as_str())
        .exists());
    assert!(state_dir
        .join("rust-warm-seeds/seeds")
        .join(active_seed_id.as_str())
        .exists());

    let gc1_replay = client
        .rust_cache_cleanup(cleanup_req.clone())
        .await
        .unwrap();
    assert!(gc1_replay.replayed);

    let mut conflict_req = cleanup_req;
    conflict_req.dry_run = true;
    let conflict_err = client.rust_cache_cleanup(conflict_req).await.unwrap_err();
    assert!(matches!(
        conflict_err,
        ClientError::Api(api) if api.code == ErrorCode::DuplicateOperationConflict
    ));

    // 4. Restart daemon with running env_a + retained env_b + injected crash artifacts!
    drop(client);
    daemon.shutdown().await;

    let crashed_stage = state_dir.join("rust-deps/bundles/.staging-crashed-restart");
    fs::create_dir_all(&crashed_stage).unwrap();
    fs::write(crashed_stage.join("half.bin"), b"partial").unwrap();

    let daemon2 = MitiBoxDaemon::start(dcfg.clone(), rt.clone()).await.unwrap();
    assert!(
        !crashed_stage.exists(),
        "startup reconciliation must clean abandoned incomplete writes"
    );
    let warnings = daemon2.reconciliation_warnings().await;
    assert!(warnings
        .iter()
        .any(|w| w.contains("rust cache startup reconciliation")));

    // After restart, adopted env_a still pins dep bundle, warm seed, and compiler cache!
    let mut client2 = MitiBoxClient::connect(daemon2.socket_path()).await.unwrap();
    let gc_after_restart = client2
        .rust_cache_cleanup(RustCacheCleanupRequest {
            operation_id: OperationId::parse("op_gov_after_restart").unwrap(),
            mode: RustCacheCleanupMode::AllInactive,
            store: None,
            project_id: None,
            entry_id: None,
            target_free_bytes: None,
            dry_run: false,
        })
        .await
        .unwrap();
    assert!(gc_after_restart.reclaimed_entries.is_empty());
    assert_eq!(gc_after_restart.skipped_pinned_entries.len(), 3);
    assert!(gc_after_restart.refusal_reason.is_some());

    // 5. Stop and delete both environments; then verify all entries become reclaimable!
    client2
        .stop_environment(
            OperationId::parse("op_gov_stop_a").unwrap(),
            env_a.env_id.clone(),
            None,
        )
        .await
        .unwrap();
    client2
        .delete_environment(
            OperationId::parse("op_gov_del_a").unwrap(),
            env_a.env_id.clone(),
            env_a.env_id.clone(),
            None,
        )
        .await
        .unwrap();
    client2
        .delete_environment(
            OperationId::parse("op_gov_del_b").unwrap(),
            env_b.env_id.clone(),
            env_b.env_id.clone(),
            None,
        )
        .await
        .unwrap();

    let gc_reclaimed_all = client2
        .rust_cache_cleanup(RustCacheCleanupRequest {
            operation_id: OperationId::parse("op_gov_gc_all").unwrap(),
            mode: RustCacheCleanupMode::AllInactive,
            store: None,
            project_id: None,
            entry_id: None,
            target_free_bytes: None,
            dry_run: false,
        })
        .await
        .unwrap();
    assert!(gc_reclaimed_all.within_budget);
    assert_eq!(gc_reclaimed_all.remaining_allocated_bytes, 0);
    assert_eq!(gc_reclaimed_all.reclaimed_entries.len(), 3);

    drop(client2);
    daemon2.shutdown().await;

    // 6. Explicitly disabling WarmSeeds store falls back cleanly in FallbackToPrivate mode.
    let mut disabled_budgets = RustCacheBudgetConfig::default();
    disabled_budgets
        .disabled_stores
        .insert(RustCacheStoreKind::WarmSeeds);
    let rt_disabled = make_runtime(disabled_budgets);
    let daemon3 = MitiBoxDaemon::start(dcfg, rt_disabled).await.unwrap();
    let mut client3 = MitiBoxClient::connect(daemon3.socket_path()).await.unwrap();
    let snap3 = client3
        .import_snapshot(
            OperationId::parse("op_gov_snap3").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();
    // Re-prepare dep bundle (since all were cleaned above) and seed.
    let dep2 = prepare_rust_dependency_bundle(&PrepareRustDepsRequest {
        state_dir: state_dir.clone(),
        source_dir: proj_dir.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        image: image.clone(),
        expected_toolchain: tc.clone(),
        local_registry_dir: Some(tmp.path().join("reg")),
        allow_network: false,
        cargo_bin: Some(current_toolchain().2),
        git_bin: None,
    })
    .unwrap();
    let seed_dir_disabled = write_fake_seed(
        &state_dir,
        &active_seed_id,
        &project_id,
        &boundary,
        &dep2.manifest.bundle_id,
        image.digest(),
        &tc,
        &archive,
        &lock_str,
        mitibox_runtime::RUST_WARM_SEED_SCHEMA_VERSION,
    );
    let env_fb = client3
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_gov_disabled_fb").unwrap(),
            snapshot_id: snap3.snapshot.snapshot_id,
            name: Some("disabled-ws".into()),
            resources: ResourceProfile::default(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(RustEnvironmentConfig {
                project_id,
                trust_boundary: boundary,
                dep_bundle_id: Some(dep2.manifest.bundle_id),
                toolchain: None,
                target: None,
                backend: Default::default(),
                compiler_cache: RustCompilerCacheMode::Off,
                warm_seed: Some(Box::new(RustWarmSeedConfig {
                    seed_id: active_seed_id,
                    mode: RustWarmSeedMode::FallbackToPrivate,
                    expected_base_snapshot_digest: None,
                    expected_base_revision: None,
                    build_settings: None,
                    require_cow_mechanism: None,
                })),
            }),
        })
        .await
        .unwrap()
        .environment;
    let ws_rep = env_fb.rust.unwrap().warm_seed.unwrap();
    assert_eq!(ws_rep.outcome, RustWarmSeedOutcome::FallbackPrivate);
    assert_eq!(
        ws_rep.fallback_reason.as_deref(),
        Some("cache_store_disabled")
    );

    let st3 = client3
        .rust_cache_status(RustCacheStatusRequest::default())
        .await
        .unwrap();
    let ws_st = st3
        .stores
        .iter()
        .find(|s| s.store == RustCacheStoreKind::WarmSeeds)
        .unwrap();
    assert!(!ws_st.enabled);
    assert!(ws_st.disabled_reason.is_some());

    drop(client3);
    daemon3.shutdown().await;
    let _ = remove_readonly_tree(&seed_dir_disabled);
    let _ = remove_readonly_tree(&dep2.bundle_dir);
}
