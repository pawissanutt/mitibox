use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::process::Command;
use std::sync::Arc;

use mitibox_client::{ClientError, MitiBoxClient};
use mitibox_daemon::{DaemonConfig, MitiBoxDaemon};
use mitibox_protocol::{
    Capability, CowMechanism, CreateEnvironmentRequest, EnvironmentProfile, ErrorCode, OperationId,
    ProjectId, ResourceProfile, RustCompilerCacheMode, RustCompilerReuseReport, RustDepBundleId,
    RustEnvironmentConfig, RustWarmBuildSettings, RustWarmSeedConfig, RustWarmSeedId,
    RustWarmSeedMode, RustWarmSeedOutcome, SnapshotDigest, SnapshotFormat, SnapshotLimits,
    TrustBoundaryId,
};
use mitibox_runtime::{
    pack_directory_snapshot, prepare_rust_dependency_bundle, remove_readonly_tree,
    validate_ustar_snapshot, CowCapabilities, FakeRuntime, FakeRuntimeConfig, FakeRustConfig,
    PinnedImageRef, PrepareRustDepsRequest, RustDependencyPolicy, RustToolchainRecord,
    RustWarmSeedManifest, VerifiedImageToolchain,
};
use sha2::{Digest, Sha256};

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
    walk(root, root, &mut records, &mut files, &mut bytes_total, &mut max_mtime);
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
    proj_dir: &Path,
    archive: &[u8],
    lock_str: &str,
    trusted_origin: bool,
    base_rev: &str,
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
    fs::write(tgt.join("demo.bin"), b"fake-compiled-artifact").unwrap();
    let _ = proj_dir;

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
        schema_version: mitibox_runtime::RUST_WARM_SEED_SCHEMA_VERSION,
        seed_id: seed_id.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        trusted_origin,
        clean_environment: true,
        build_succeeded: true,
        base_snapshot_digest: validated.digest,
        base_revision: Some(base_rev.to_string()),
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
        allocated_bytes: 8192,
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
async fn rust_warm_seed_is_opt_in_and_default_runtime_reports_unsupported() {
    let dir = tempfile::tempdir().unwrap();
    let sock = dir.path().join("priv/mitiboxd.sock");
    let runtime = Arc::new(FakeRuntime::default_fake());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), runtime)
        .await
        .unwrap();
    let client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert!(!client.supports(Capability::RustWarmSeedV1));
    assert!(client
        .capabilities()
        .unsupported_reason(Capability::RustWarmSeedV1)
        .is_some());
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_enforces_warm_seed_trust_policy_corruption_fallbacks_and_refusals() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::DirBuilder::new().mode(0o700).create(&state_dir).unwrap();

    let reg_dir = tmp.path().join("reg");
    build_local_registry(&reg_dir, "reg_ws", "0.1.0", "pub fn v() -> u32 { 1 }\n");

    let proj_dir = tmp.path().join("proj");
    fs::create_dir_all(proj_dir.join("src")).unwrap();
    fs::write(
        proj_dir.join("Cargo.toml"),
        "[package]\nname=\"demo-ws\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nreg_ws=\"=0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        proj_dir.join("src/main.rs"),
        "fn main() { println!(\"{}\", reg_ws::v()); }\n",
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

    let image = PinnedImageRef::parse(format!("localhost/rust@sha256:{}", "a".repeat(64))).unwrap();
    let project_id = ProjectId::parse("demo-ws").unwrap();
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
    let good_seed_id = RustWarmSeedId::parse("rseed_11111111111111111111111111111111").unwrap();
    let untrusted_seed_id = RustWarmSeedId::parse("rseed_22222222222222222222222222222222").unwrap();
    let corrupt_seed_id = RustWarmSeedId::parse("rseed_33333333333333333333333333333333").unwrap();
    let wrong_img_seed_id = RustWarmSeedId::parse("rseed_44444444444444444444444444444444").unwrap();
    let other_image_digest = format!("sha256:{}", "b".repeat(64));

    let good_dir = write_fake_seed(
        &state_dir,
        &good_seed_id,
        &project_id,
        &boundary,
        &dep.manifest.bundle_id,
        image.digest(),
        &tc,
        &proj_dir,
        &archive,
        &lock_str,
        true,
        "rev-base",
    );
    let untrusted_dir = write_fake_seed(
        &state_dir,
        &untrusted_seed_id,
        &project_id,
        &boundary,
        &dep.manifest.bundle_id,
        image.digest(),
        &tc,
        &proj_dir,
        &archive,
        &lock_str,
        false,
        "rev-base",
    );
    let corrupt_dir = write_fake_seed(
        &state_dir,
        &corrupt_seed_id,
        &project_id,
        &boundary,
        &dep.manifest.bundle_id,
        image.digest(),
        &tc,
        &proj_dir,
        &archive,
        &lock_str,
        true,
        "rev-base",
    );
    let wrong_img_dir = write_fake_seed(
        &state_dir,
        &wrong_img_seed_id,
        &project_id,
        &boundary,
        &dep.manifest.bundle_id,
        &other_image_digest,
        &tc,
        &proj_dir,
        &archive,
        &lock_str,
        true,
        "rev-base",
    );
    // Tamper corrupt seed target file.
    fs::set_permissions(corrupt_dir.join("payload/data"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(corrupt_dir.join("payload"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&corrupt_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(corrupt_dir.join("payload/data/cargo-target/demo.bin"), b"corrupted").unwrap();
    fs::set_permissions(corrupt_dir.join("payload/data"), fs::Permissions::from_mode(0o500)).unwrap();
    fs::set_permissions(corrupt_dir.join("payload"), fs::Permissions::from_mode(0o500)).unwrap();
    fs::set_permissions(&corrupt_dir, fs::Permissions::from_mode(0o500)).unwrap();

    let policy = RustDependencyPolicy::with_allowed_projects(boundary.clone(), [project_id.clone()]);
    let runtime = Arc::new(FakeRuntime::new(FakeRuntimeConfig::with_rust_warm_seeds(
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
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), runtime)
        .await
        .unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert!(client.supports(Capability::RustWarmSeedV1));

    let snap = client
        .import_snapshot(
            OperationId::parse("op_ws_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();

    // 1. Compatible clone succeeds and never leaks host paths.
    let cloned = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_ws_ok").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("ws-ok".into()),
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
                    seed_id: good_seed_id.clone(),
                    mode: RustWarmSeedMode::Require,
                    expected_base_snapshot_digest: None,
                    expected_base_revision: Some("rev-base".into()),
                    build_settings: None,
                    require_cow_mechanism: None,
                })),
            }),
        })
        .await
        .unwrap()
        .environment;
    let ws_report = cloned.rust.as_ref().unwrap().warm_seed.as_ref().unwrap();
    assert_eq!(ws_report.outcome, RustWarmSeedOutcome::Cloned);
    assert_eq!(ws_report.cow_mechanism, Some(CowMechanism::KernelOverlay));
    assert!(ws_report.private_target_verified);
    let wire = serde_json::to_string(&cloned).unwrap();
    assert!(!wire.contains(state_dir.to_str().unwrap()));

    // 2. Hard refusals even in FallbackToPrivate mode: untrusted, corrupt, policy denial.
    for (op, sid, proj, expected_reason) in [
        ("op_ws_untrusted", untrusted_seed_id, project_id.clone(), "untrusted_warm_seed"),
        ("op_ws_corrupt", corrupt_seed_id, project_id.clone(), "corrupt_warm_seed"),
        (
            "op_ws_deny",
            good_seed_id.clone(),
            ProjectId::parse("other-proj").unwrap(),
            "project_or_trust_boundary_denied",
        ),
    ] {
        let err = client
            .create_environment(CreateEnvironmentRequest {
                operation_id: OperationId::parse(op).unwrap(),
                snapshot_id: snap.snapshot.snapshot_id.clone(),
                name: None,
                resources: ResourceProfile::default(),
                declared_services: vec![],
                profile: EnvironmentProfile::RustShell,
                rust: Some(RustEnvironmentConfig {
                    project_id: proj,
                    trust_boundary: boundary.clone(),
                    dep_bundle_id: Some(dep.manifest.bundle_id.clone()),
                    toolchain: None,
                    target: None,
                    backend: Default::default(),
                    compiler_cache: RustCompilerCacheMode::Off,
                    warm_seed: Some(Box::new(RustWarmSeedConfig {
                        seed_id: sid,
                        mode: RustWarmSeedMode::FallbackToPrivate,
                        expected_base_snapshot_digest: None,
                        expected_base_revision: None,
                        build_settings: None,
                        require_cow_mechanism: None,
                    })),
                }),
            })
            .await
            .unwrap_err();
        match err {
            ClientError::Api(api) => {
                assert_eq!(api.code, ErrorCode::Conflict, "{op}");
                assert_eq!(
                    api.details.get("reason").map(String::as_str),
                    Some(expected_reason),
                    "{op}"
                );
            }
            other => panic!("{op}: expected Conflict, got {other:?}"),
        }
    }

    // 3. Incompatibility & unsupported storage: Require refuses, FallbackToPrivate falls back cleanly.
    let miss_id = RustWarmSeedId::parse("rseed_99999999999999999999999999999999").unwrap();
    let req_err = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_ws_reflink_req").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: None,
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
                    seed_id: good_seed_id.clone(),
                    mode: RustWarmSeedMode::Require,
                    expected_base_snapshot_digest: None,
                    expected_base_revision: None,
                    build_settings: None,
                    require_cow_mechanism: Some(CowMechanism::Reflink),
                })),
            }),
        })
        .await
        .unwrap_err();
    match req_err {
        ClientError::Api(api) => {
            assert_eq!(
                api.details.get("reason").map(String::as_str),
                Some("cow_storage_unsupported")
            );
            assert_eq!(
                api.details.get("backing_filesystem").map(String::as_str),
                Some("ext4")
            );
        }
        other => panic!("expected cow_storage_unsupported, got {other:?}"),
    }

    for (op, sid, rev, req_cow, expected_reason) in [
        ("op_ws_fb_miss", miss_id, None, None, "seed_not_found"),
        (
            "op_ws_fb_base",
            good_seed_id.clone(),
            Some("wrong-rev".to_string()),
            None,
            "base_mismatch",
        ),
        (
            "op_ws_fb_img",
            wrong_img_seed_id,
            None,
            None,
            "toolchain_or_image_mismatch",
        ),
        (
            "op_ws_fb_cow",
            good_seed_id.clone(),
            None,
            Some(CowMechanism::Reflink),
            "cow_storage_unsupported",
        ),
    ] {
        let env = client
            .create_environment(CreateEnvironmentRequest {
                operation_id: OperationId::parse(op).unwrap(),
                snapshot_id: snap.snapshot.snapshot_id.clone(),
                name: None,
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
                        seed_id: sid,
                        mode: RustWarmSeedMode::FallbackToPrivate,
                        expected_base_snapshot_digest: None,
                        expected_base_revision: rev,
                        build_settings: None,
                        require_cow_mechanism: req_cow,
                    })),
                }),
            })
            .await
            .unwrap()
            .environment;
        let rep = env.rust.unwrap().warm_seed.unwrap();
        assert_eq!(rep.outcome, RustWarmSeedOutcome::FallbackPrivate, "{op}");
        assert_eq!(rep.cow_mechanism, None, "{op}");
        assert_eq!(rep.fallback_reason.as_deref(), Some(expected_reason), "{op}");
        assert!(rep.private_target_verified, "{op}");
    }

    // 4. Unsupported storage advertised as unsupported capability when selected = None.
    let no_cow_rt = Arc::new(FakeRuntime::new(FakeRuntimeConfig::with_rust_warm_seeds(
        FakeRustConfig {
            state_dir: state_dir.clone(),
            image_digest: image.digest().to_string(),
            toolchain: VerifiedImageToolchain {
                toolchain: tc.toolchain,
                rustc_release: tc.rustc_release,
                rustc_commit_hash: tc.rustc_commit_hash,
                cargo_version: tc.cargo_version,
                installed_targets: vec![tc.target],
            },
            policy: RustDependencyPolicy::with_allowed_projects(boundary, [project_id]),
            compiler_cache_enabled: false,
            cow_capabilities: CowCapabilities::select_preferred(
                "nfs".into(),
                false,
                Some("unsupported".into()),
                false,
                Some("unsupported".into()),
            ),
        },
    )));
    let sock2 = tmp.path().join("sock2/mitiboxd.sock");
    let daemon2 = MitiBoxDaemon::start(DaemonConfig::new(&sock2), no_cow_rt)
        .await
        .unwrap();
    let client2 = MitiBoxClient::connect(daemon2.socket_path()).await.unwrap();
    assert!(!client2.supports(Capability::RustWarmSeedV1));
    assert!(client2
        .capabilities()
        .unsupported_reason(Capability::RustWarmSeedV1)
        .is_some());

    daemon2.shutdown().await;
    daemon.shutdown().await;
    remove_readonly_tree(&good_dir).unwrap();
    remove_readonly_tree(&untrusted_dir).unwrap();
    remove_readonly_tree(&corrupt_dir).unwrap();
    remove_readonly_tree(&wrong_img_dir).unwrap();
    remove_readonly_tree(&dep.bundle_dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn daemon_supports_combined_compiler_cache_and_warm_seed_reporting() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&state_dir)
        .unwrap();

    let reg_dir = tmp.path().join("reg");
    build_local_registry(&reg_dir, "reg_combo", "0.1.0", "pub fn v() -> u32 { 7 }\n");

    let proj_dir = tmp.path().join("proj");
    fs::create_dir_all(proj_dir.join("src")).unwrap();
    fs::write(
        proj_dir.join("Cargo.toml"),
        "[package]\nname=\"demo-combo\"\nversion=\"0.1.0\"\nedition=\"2021\"\n[dependencies]\nreg_combo=\"=0.1.0\"\n",
    )
    .unwrap();
    fs::write(
        proj_dir.join("src/main.rs"),
        "fn main() { println!(\"{}\", reg_combo::v()); }\n",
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

    let image = PinnedImageRef::parse(format!("localhost/mitibox-rust-shell@sha256:{}", "c".repeat(64)))
        .unwrap();
    let project_id = ProjectId::parse("demo-combo").unwrap();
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

    let (archive, _base_digest) =
        pack_directory_snapshot(&proj_dir, &SnapshotLimits::default()).unwrap();
    let seed_id = RustWarmSeedId::parse("rseed_aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa").unwrap();
    let seed_dir = write_fake_seed(
        &state_dir,
        &seed_id,
        &project_id,
        &boundary,
        &dep.manifest.bundle_id,
        image.digest(),
        &tc,
        &proj_dir,
        &archive,
        &lock_str,
        true,
        "rev-combo",
    );

    let policy = RustDependencyPolicy::with_allowed_projects(boundary.clone(), [project_id.clone()]);
    let runtime = Arc::new(FakeRuntime::new(FakeRuntimeConfig::with_rust_warm_seeds(
        FakeRustConfig {
            state_dir: state_dir.clone(),
            image_digest: image.digest().to_string(),
            toolchain: image_tc,
            policy,
            compiler_cache_enabled: true,
            cow_capabilities: FakeRustConfig::default_cow_capabilities(),
        },
    )));
    let sock = tmp.path().join("sock/mitiboxd.sock");
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock), runtime.clone())
        .await
        .unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();

    assert!(client.supports(Capability::RustOfflineDepsV1));
    assert!(client.supports(Capability::RustCompilerCacheV1));
    assert!(client.supports(Capability::RustWarmSeedV1));

    let snap = client
        .import_snapshot(
            OperationId::parse("op_combo_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();

    // 1. Both compiler_cache=ReadOnly and valid warm_seed=Require succeed together.
    let cloned = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_combo_cloned").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("combo-cloned".into()),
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
                    seed_id: seed_id.clone(),
                    mode: RustWarmSeedMode::Require,
                    expected_base_snapshot_digest: None,
                    expected_base_revision: Some("rev-combo".into()),
                    build_settings: None,
                    require_cow_mechanism: None,
                })),
            }),
        })
        .await
        .unwrap()
        .environment;
    let rust_cloned = cloned.rust.as_ref().unwrap();
    assert!(rust_cloned.compiler_cache.enabled);
    assert_eq!(
        rust_cloned.compiler_cache.backend.as_deref(),
        Some("mediated_rustc_v1")
    );
    assert!(rust_cloned.internal_paths.compiler_cache_socket.is_some());
    assert!(rust_cloned.internal_paths.rustc_wrapper_path.is_some());
    assert_eq!(
        rust_cloned.warm_seed.as_ref().unwrap().outcome,
        RustWarmSeedOutcome::Cloned
    );
    assert_eq!(rust_cloned.dependency_reuse.reused_crates, 1);

    // 2. Start, inject live compiler-cache metrics, and verify live + post-stop reports remain distinct.
    client
        .start_environment(
            OperationId::parse("op_combo_start").unwrap(),
            cloned.env_id.clone(),
        )
        .await
        .unwrap();
    runtime.set_rust_compiler_cache_report_for_tests(
        &cloned.env_id,
        RustCompilerReuseReport {
            enabled: true,
            backend: Some("mediated_rustc_v1".to_string()),
            hits: 3,
            misses: 1,
            bypasses: 0,
            rejected_restores: 0,
            restore_bytes: 4096,
            restore_duration_us: 1200,
            bypass_reasons: std::collections::BTreeMap::new(),
            compiled_fresh: 1,
            target_fresh: 0,
        },
    );
    let live = client
        .inspect_environment(cloned.env_id.clone())
        .await
        .unwrap();
    let live_rust = live.rust.as_ref().unwrap();
    assert_eq!(live_rust.compiler_cache.hits, 3);
    assert_eq!(live_rust.compiler_cache.misses, 1);
    assert_eq!(
        live_rust.warm_seed.as_ref().unwrap().outcome,
        RustWarmSeedOutcome::Cloned
    );
    assert_eq!(live_rust.dependency_reuse.reused_crates, 1);

    let stopped = client
        .stop_environment(
            OperationId::parse("op_combo_stop").unwrap(),
            cloned.env_id.clone(),
            None,
        )
        .await
        .unwrap()
        .environment;
    let stop_rust = stopped.rust.as_ref().unwrap();
    assert_eq!(stop_rust.compiler_cache.hits, 3);
    assert_eq!(stop_rust.compiler_cache.restore_bytes, 4096);
    assert_eq!(
        stop_rust.warm_seed.as_ref().unwrap().outcome,
        RustWarmSeedOutcome::Cloned
    );
    assert_eq!(stop_rust.dependency_reuse.reused_crates, 1);

    // 3. Mismatched warm_seed with FallbackToPrivate still keeps compiler_cache=ReadOnly active.
    let fb = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_combo_fb").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id,
            name: Some("combo-fb".into()),
            resources: ResourceProfile::default(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(RustEnvironmentConfig {
                project_id,
                trust_boundary: boundary,
                dep_bundle_id: Some(dep.manifest.bundle_id.clone()),
                toolchain: None,
                target: None,
                backend: Default::default(),
                compiler_cache: RustCompilerCacheMode::ReadOnly,
                warm_seed: Some(Box::new(RustWarmSeedConfig {
                    seed_id,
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
    let fb_rust = fb.rust.as_ref().unwrap();
    assert!(fb_rust.compiler_cache.enabled);
    assert_eq!(
        fb_rust.compiler_cache.backend.as_deref(),
        Some("mediated_rustc_v1")
    );
    assert!(fb_rust.internal_paths.compiler_cache_socket.is_some());
    assert!(fb_rust.internal_paths.rustc_wrapper_path.is_some());
    let fb_ws = fb_rust.warm_seed.as_ref().unwrap();
    assert_eq!(fb_ws.outcome, RustWarmSeedOutcome::FallbackPrivate);
    assert_eq!(fb_ws.fallback_reason.as_deref(), Some("base_mismatch"));

    daemon.shutdown().await;
    remove_readonly_tree(&seed_dir).unwrap();
    remove_readonly_tree(&dep.bundle_dir).unwrap();
}
