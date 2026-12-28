use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Instant;

use mitibox_client::{ClientError, MitiBoxClient};
use mitibox_daemon::{DaemonConfig, MitiBoxDaemon};
use mitibox_protocol::{
    Capability, CowMechanism, CreateEnvironmentRequest, EnvironmentProfile, ErrorCode, OperationId,
    ProjectId, ResourceProfile, RunGeneration, RustCompilerCacheMode, RustEnvironmentConfig,
    RustWarmBuildSettings, RustWarmSeedConfig, RustWarmSeedMode, RustWarmSeedOutcome,
    SnapshotFormat, TrustBoundaryId,
};
use mitibox_runtime::{
    build_rust_warm_seed, measure_disk_allocation, measure_env_private_delta_allocation,
    pack_directory_snapshot, parse_cargo_json_build_report, prepare_rust_dependency_bundle,
    probe_rust_image_toolchain, remove_readonly_tree, seed_rust_compiler_cache_in_podman,
    verify_rust_warm_seed_integrity, BuildRustWarmSeedRequest, CowCapabilities, PinnedImageRef,
    PodmanRuntime, PodmanRuntimeConfig, PrepareRustDepsRequest, RustDependencyPolicy,
    RustProfileConfig, SeedRustCacheRequest,
};
use sha2::{Digest, Sha256};

#[path = "rust_warm_seed_podman_integration/forge_target.rs"]
mod forge_target;

fn resolve_image_pinned(env_var: &str, tag: &str) -> PinnedImageRef {
    if let Ok(raw) = std::env::var(env_var) {
        if !raw.is_empty() {
            return PinnedImageRef::parse(raw).expect("env image must be digest-pinned");
        }
    }
    let out = Command::new("podman")
        .args(["image", "inspect", "--format", "{{.Digest}}", tag])
        .output()
        .expect("podman image inspect failed");
    assert!(
        out.status.success(),
        "local profile image '{tag}' not found (build it with profiles/.../build-local-profile.sh)"
    );
    let digest = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let repo = tag.split(':').next().unwrap();
    PinnedImageRef::parse(format!("{repo}@{digest}")).unwrap()
}

fn resolve_local_image_id(image: &PinnedImageRef) -> String {
    let list_out = Command::new("podman")
        .args(["images", "--format", "json"])
        .output()
        .unwrap();
    let entries: Vec<serde_json::Value> = serde_json::from_slice(&list_out.stdout).unwrap();
    for entry in entries {
        let Some(id) = entry.get("Id").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let insp = Command::new("podman")
            .args(["image", "inspect", "--format", "json", id])
            .output()
            .unwrap();
        if let Ok(arr) = serde_json::from_slice::<Vec<serde_json::Value>>(&insp.stdout) {
            if let Some(item) = arr.first() {
                if item.get("Digest").and_then(serde_json::Value::as_str) == Some(image.digest()) {
                    return id.to_string();
                }
            }
        }
    }
    panic!("local image ID not found for {}", image.as_str());
}

fn resolve_direct_sysroot_cargo() -> PathBuf {
    let sysroot = String::from_utf8_lossy(
        &Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string();
    PathBuf::from(sysroot).join("bin/cargo")
}

fn make_private_dir(base: &Path, name: &str) -> PathBuf {
    let dir = base.join(name);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .unwrap();
    dir
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        if sp.is_dir() {
            copy_dir_recursive(&sp, &dp);
        } else {
            fs::copy(&sp, &dp).unwrap();
        }
    }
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

fn build_local_git_crate(repo_dir: &Path, hook_sentinel: &Path, crate_name: &str, stamp: &str) -> String {
    fs::create_dir_all(repo_dir.join("src")).unwrap();
    fs::write(
        repo_dir.join("Cargo.toml"),
        format!("[package]\nname = \"{crate_name}\"\nversion = \"0.1.0\"\nedition = \"2021\"\n"),
    )
    .unwrap();
    fs::write(
        repo_dir.join("src/lib.rs"),
        format!("pub fn stamp() -> &'static str {{ \"{stamp}\" }}\n"),
    )
    .unwrap();
    let run_git = |args: &[&str]| {
        let st = Command::new("git")
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("GIT_CONFIG_GLOBAL", "/dev/null")
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.invalid")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.invalid")
            .current_dir(repo_dir)
            .args(args)
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    };
    run_git(&["init", "-b", "main"]);
    run_git(&["add", "."]);
    run_git(&["commit", "-m", "init"]);
    let hook = repo_dir.join(".git/hooks/post-checkout");
    fs::write(&hook, format!("#!/bin/sh\necho PWNED > \"{}\"\n", hook_sentinel.display())).unwrap();
    fs::set_permissions(&hook, fs::Permissions::from_mode(0o755)).unwrap();
    String::from_utf8_lossy(
        &Command::new("git")
            .current_dir(repo_dir)
            .args(["rev-parse", "HEAD"])
            .output()
            .unwrap()
            .stdout,
    )
    .trim()
    .to_string()
}

struct WarmFixture {
    _tmp: tempfile::TempDir,
    reg_dir: PathBuf,
    git_repo: PathBuf,
    hook_sentinel: PathBuf,
    base_dir: PathBuf,
    cargo_bin: PathBuf,
}

fn create_warm_fixture() -> WarmFixture {
    let tmp = tempfile::tempdir().unwrap();
    let reg_dir = tmp.path().join("local-registry");
    build_local_registry(
        &reg_dir,
        "reg_greeting",
        "0.1.0",
        "pub fn greet() -> &'static str { \"reg-ok\" }\n",
    );
    let git_repo = tmp.path().join("git-stamp");
    let hook_sentinel = tmp.path().join("hook-sentinel");
    let git_rev = build_local_git_crate(&git_repo, &hook_sentinel, "git_stamp", "git-v1");

    let fixture_src = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures/rust-warm-seed");
    let base_dir = tmp.path().join("warm-demo");
    copy_dir_recursive(&fixture_src, &base_dir);
    let _ = fs::remove_file(base_dir.join("README.md"));

    // Substitute local disposable git fixture URL and pinned rev.
    let cargo_toml = fs::read_to_string(base_dir.join("Cargo.toml")).unwrap();
    let patched = cargo_toml
        .replace(
            "file:///REPLACE_WITH_LOCAL_GIT_REPO",
            &format!("file://{}", git_repo.display()),
        )
        .replace("0000000000000000000000000000000000000000", &git_rev);
    fs::write(base_dir.join("Cargo.toml"), patched).unwrap();

    // Generate lockfile strictly offline using isolated temp CARGO_HOME.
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
    let cargo_bin = resolve_direct_sysroot_cargo();
    let out = Command::new(&cargo_bin)
        .env_clear()
        .env("HOME", &lock_home)
        .env("CARGO_HOME", &lock_cargo)
        .env("TMPDIR", &lock_tmp)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&base_dir)
        .arg("generate-lockfile")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "generate-lockfile failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    WarmFixture {
        _tmp: tmp,
        reg_dir,
        git_repo,
        hook_sentinel,
        base_dir,
        cargo_bin,
    }
}

fn resource_profile(disk_mib: u32) -> ResourceProfile {
    ResourceProfile {
        cpu_millicores: 1000,
        memory_mib: 512,
        pids_max: 64,
        writable_disk_mib: disk_mib,
        ..ResourceProfile::default()
    }
}

fn assert_no_orphan_containers(env_id: &str) {
    let out = Command::new("podman")
        .args([
            "ps",
            "-a",
            "--filter",
            &format!("label=mitibox.env_id={env_id}"),
            "--format",
            "{{.ID}}",
        ])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stdout).trim().is_empty(),
        "orphan container left for {env_id}"
    );
}

fn assert_not_in_mountinfo(needle: &str) {
    let out = Command::new("podman")
        .args(["unshare", "cat", "/proc/self/mountinfo"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains(needle),
        "mount '{needle}' still present in mountinfo"
    );
}

#[allow(clippy::too_many_arguments)]
async fn run_build_and_exec_binary(
    client: &mut MitiBoxClient,
    runtime: &PodmanRuntime,
    op_prefix: &str,
    src_dir: &Path,
    resources: ResourceProfile,
    rust_cfg: RustEnvironmentConfig,
    expect_build_ok: bool,
) -> (
    mitibox_protocol::EnvironmentDetail,
    Option<mitibox_protocol::RustCompilerReuseReport>,
    Option<String>,
    u128,
    u64,
    u64,
) {
    let (archive, _) =
        pack_directory_snapshot(src_dir, &client.server_hello().limits.snapshot).unwrap();
    let snap = client
        .import_snapshot(
            OperationId::parse(format!("{op_prefix}_snap")).unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();
    let env = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse(format!("{op_prefix}_create")).unwrap(),
            snapshot_id: snap.snapshot.snapshot_id,
            name: Some(op_prefix.to_string()),
            resources,
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(rust_cfg),
        })
        .await
        .unwrap()
        .environment;
    client
        .start_environment(
            OperationId::parse(format!("{op_prefix}_start")).unwrap(),
            env.env_id.clone(),
        )
        .await
        .unwrap();

    let t0 = Instant::now();
    let build = runtime
        .exec_in_environment(
            &env.env_id,
            &["cargo", "build", "--offline", "--locked", "--message-format=json"],
        )
        .unwrap();
    let build_ms = t0.elapsed().as_millis();

    let is_overlay = env
        .rust
        .as_ref()
        .and_then(|r| r.warm_seed.as_ref())
        .and_then(|w| w.cow_mechanism)
        == Some(CowMechanism::KernelOverlay);
    let env_dir = runtime.private_env_dir_for_tests(&env.env_id).unwrap();
    let delta = measure_env_private_delta_allocation(&env_dir, is_overlay).unwrap();

    if expect_build_ok {
        assert_eq!(
            build.exit_code, 0,
            "{op_prefix} build failed:\nstdout={}\nstderr={}",
            build.stdout, build.stderr
        );
        let report = parse_cargo_json_build_report(&build.stdout);
        let run = runtime
            .exec_in_environment(&env.env_id, &["/data/cargo-target/debug/warm_demo"])
            .unwrap();
        assert_eq!(run.exit_code, 0, "{op_prefix} binary failed: {}", run.stderr);
        (
            env,
            Some(report),
            Some(run.stdout.trim().to_string()),
            build_ms,
            delta.allocated_bytes,
            delta.logical_bytes,
        )
    } else {
        assert_ne!(build.exit_code, 0, "{op_prefix} expected build failure");
        (
            env,
            None,
            None,
            build_ms,
            delta.allocated_bytes,
            delta.logical_bytes,
        )
    }
}

async fn teardown_env(client: &mut MitiBoxClient, runtime: &PodmanRuntime, op_prefix: &str, env_id: &mitibox_protocol::EnvironmentId) {
    let dir = runtime.private_env_dir_for_tests(env_id).unwrap();
    client
        .stop_environment(
            OperationId::parse(format!("{op_prefix}_stop")).unwrap(),
            env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    client
        .delete_environment(
            OperationId::parse(format!("{op_prefix}_del")).unwrap(),
            env_id.clone(),
            env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    assert_no_orphan_containers(env_id.as_str());
    assert_not_in_mountinfo(&dir.to_string_lossy());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires local rootless Podman and staged pinned Rust profile image"]
async fn warm_seed_cow_clone_matrix_and_clean_binary_parity() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_dir(tmp.path(), "state");
    let sock_path = tmp.path().join("sock/mitiboxd.sock");

    let node_image = resolve_image_pinned("MITIBOX_TEST_IMAGE", "localhost/mitibox-node-shell:v1");
    let rust_image =
        resolve_image_pinned("MITIBOX_TEST_RUST_IMAGE", "localhost/mitibox-rust-shell:v1");
    let rust_img_id = resolve_local_image_id(&rust_image);
    let image_tc = probe_rust_image_toolchain(Path::new("podman"), &rust_img_id).unwrap();
    let tc_record = image_tc.to_record(None).unwrap();

    let fx = create_warm_fixture();
    let project_id = ProjectId::parse("warm-demo").unwrap();
    let boundary = TrustBoundaryId::parse("local-trusted").unwrap();
    let policy = RustDependencyPolicy::with_allowed_projects(boundary.clone(), [project_id.clone()]);
    let quotafs_bin = PathBuf::from(env!("CARGO_BIN_EXE_mitibox-quotafs"));

    let dep = prepare_rust_dependency_bundle(&PrepareRustDepsRequest {
        state_dir: state_dir.clone(),
        source_dir: fx.base_dir.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        image: rust_image.clone(),
        expected_toolchain: tc_record.clone(),
        local_registry_dir: Some(fx.reg_dir.clone()),
        allow_network: false,
        cargo_bin: Some(fx.cargo_bin.clone()),
        git_bin: None,
    })
    .unwrap();
    assert!(!fx.hook_sentinel.exists(), "git hook must never run");

    // Delete upstream registry and git repo to prove everything stays offline.
    fs::remove_dir_all(&fx.reg_dir).unwrap();
    fs::remove_dir_all(&fx.git_repo).unwrap();

    let base_settings = RustWarmBuildSettings::default_for_target(&tc_record.target);

    // 0a. Untrusted producer must be refused outside the guest.
    let untrusted_err = build_rust_warm_seed(&BuildRustWarmSeedRequest {
        state_dir: state_dir.clone(),
        base_source_dir: fx.base_dir.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        policy: policy.clone(),
        trusted_producer: false,
        dep_bundle_id: dep.manifest.bundle_id.clone(),
        image: rust_image.clone(),
        base_revision: Some("warm-base-v1".into()),
        build_settings: base_settings.clone(),
        resources: resource_profile(512),
        snapshot_limits: Default::default(),
        podman_bin: PathBuf::from("podman"),
        quotafs_bin: Some(quotafs_bin.clone()),
    })
    .unwrap_err();
    assert_eq!(untrusted_err.code, ErrorCode::Conflict);
    assert_eq!(
        untrusted_err.details.get("reason").map(String::as_str),
        Some("untrusted_warm_seed")
    );

    // 0b. Failed base build publishes NOTHING.
    let broken_base = tmp.path().join("broken-base");
    copy_dir_recursive(&fx.base_dir, &broken_base);
    fs::write(broken_base.join("src/main.rs"), "fn main() { INVALID SYNTAX }\n").unwrap();
    let fail_err = build_rust_warm_seed(&BuildRustWarmSeedRequest {
        state_dir: state_dir.clone(),
        base_source_dir: broken_base,
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        policy: policy.clone(),
        trusted_producer: true,
        dep_bundle_id: dep.manifest.bundle_id.clone(),
        image: rust_image.clone(),
        base_revision: Some("broken".into()),
        build_settings: base_settings.clone(),
        resources: resource_profile(512),
        snapshot_limits: Default::default(),
        podman_bin: PathBuf::from("podman"),
        quotafs_bin: Some(quotafs_bin.clone()),
    })
    .unwrap_err();
    assert_eq!(
        fail_err.details.get("reason").map(String::as_str),
        Some("seed_build_failed")
    );
    assert!(mitibox_runtime::list_rust_warm_seeds(&state_dir).unwrap().is_empty());

    // 0c. Build trusted warm seed (plant decoy .env & .cargo to verify sanitization).
    let decoy_base = tmp.path().join("decoy-base");
    copy_dir_recursive(&fx.base_dir, &decoy_base);
    fs::write(decoy_base.join(".env"), "SECRET_KEY=MUST_NOT_ENTER_SEED\n").unwrap();
    fs::create_dir_all(decoy_base.join(".cargo")).unwrap();
    fs::write(decoy_base.join(".cargo/credentials.toml"), "token=\"DECOY\"\n").unwrap();

    let built = build_rust_warm_seed(&BuildRustWarmSeedRequest {
        state_dir: state_dir.clone(),
        base_source_dir: decoy_base,
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        policy: policy.clone(),
        trusted_producer: true,
        dep_bundle_id: dep.manifest.bundle_id.clone(),
        image: rust_image.clone(),
        base_revision: Some("warm-base-v1".into()),
        build_settings: base_settings.clone(),
        resources: resource_profile(512),
        snapshot_limits: Default::default(),
        podman_bin: PathBuf::from("podman"),
        quotafs_bin: Some(quotafs_bin.clone()),
    })
    .unwrap();
    assert!(!built.reused_existing);
    assert!(!built.seed_dir.join("payload/home").exists());
    assert!(!built.seed_dir.join("payload/project/.env").exists());
    assert!(!built.seed_dir.join("payload/project/.cargo").exists());
    assert_eq!(
        fs::symlink_metadata(&built.seed_dir).unwrap().mode() & 0o222,
        0
    );
    assert_eq!(
        fs::symlink_metadata(built.seed_dir.join("seed.manifest.json"))
            .unwrap()
            .mode()
            & 0o222,
        0
    );
    let seed_alloc = measure_disk_allocation(&built.seed_dir.join("payload")).unwrap();
    assert_eq!(seed_alloc.allocated_bytes, built.manifest.allocated_bytes);
    println!(
        "SEED_REPORT seed={} compiled_fresh={} logical_bytes={} allocated_bytes={}",
        built.manifest.seed_id,
        built.build_report.compiled_fresh,
        built.manifest.total_bytes,
        built.manifest.allocated_bytes
    );

    let mut cfg = PodmanRuntimeConfig::new(&state_dir, node_image);
    cfg.quotafs_bin = Some(quotafs_bin);
    cfg.rust_profile = Some(RustProfileConfig {
        image: rust_image,
        policy,
        compiler_cache_enabled: false,
    });
    let runtime = Arc::new(PodmanRuntime::new(cfg).unwrap());
    println!(
        "COW_PREFLIGHT fs={} reflink={} ({:?}) overlay={} ({:?}) selected={:?}",
        runtime.preflight_report().cow_capabilities.filesystem_type,
        runtime.preflight_report().cow_capabilities.reflink_supported,
        runtime.preflight_report().cow_capabilities.reflink_reason,
        runtime.preflight_report().cow_capabilities.kernel_overlay_supported,
        runtime.preflight_report().cow_capabilities.kernel_overlay_reason,
        runtime.preflight_report().cow_capabilities.selected,
    );
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), runtime.clone())
        .await
        .unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert!(client.supports(Capability::RustWarmSeedV1));

    let cold_cfg = RustEnvironmentConfig {
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        dep_bundle_id: Some(dep.manifest.bundle_id.clone()),
        toolchain: None,
        target: None,
        backend: Default::default(),
        compiler_cache: RustCompilerCacheMode::Off,
        warm_seed: None,
    };
    let warm_cfg = RustEnvironmentConfig {
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        dep_bundle_id: Some(dep.manifest.bundle_id.clone()),
        toolchain: Some(tc_record.toolchain.clone()),
        target: Some(tc_record.target.clone()),
        backend: Default::default(),
        compiler_cache: RustCompilerCacheMode::Off,
        warm_seed: Some(Box::new(RustWarmSeedConfig {
            seed_id: built.manifest.seed_id.clone(),
            mode: RustWarmSeedMode::Require,
            expected_base_snapshot_digest: Some(built.manifest.base_snapshot_digest.clone()),
            expected_base_revision: Some("warm-base-v1".into()),
            build_settings: Some(base_settings.clone()),
            require_cow_mechanism: None,
        })),
    };

    // Scenario 0: Cold private reference on unchanged base.
    let (cold_env, cold_rep, cold_out, cold_ms, cold_alloc, cold_log) = run_build_and_exec_binary(
        &mut client,
        &runtime,
        "op_cold_base",
        &fx.base_dir,
        resource_profile(512),
        cold_cfg.clone(),
        true,
    )
    .await;
    let cold_rep = cold_rep.unwrap();
    assert!(cold_rep.compiled_fresh >= 4);
    assert_eq!(cold_rep.target_fresh, 0);
    teardown_env(&mut client, &runtime, "op_cold_base", &cold_env.env_id).await;

    // Scenario 1: Unchanged warm clone (must reuse all crates & allocate far less than seed).
    let (u_env, u_rep, u_out, u_ms, u_alloc, u_log) = run_build_and_exec_binary(
        &mut client,
        &runtime,
        "op_warm_unch",
        &fx.base_dir,
        resource_profile(512),
        warm_cfg.clone(),
        true,
    )
    .await;
    let u_rep = u_rep.unwrap();
    let u_ws = u_env.rust.as_ref().unwrap().warm_seed.as_ref().unwrap();
    assert_eq!(u_ws.outcome, RustWarmSeedOutcome::Cloned);
    assert_eq!(u_rep.compiled_fresh, 0, "unchanged clone should recompile 0 crates: {u_rep:?}");
    assert!(u_rep.target_fresh >= 4, "expected >=4 target-fresh crates: {u_rep:?}");
    assert_eq!(u_out, cold_out);
    assert_eq!(u_out.as_deref(), Some("base|math=222|reg=reg-ok|git=git-v1|extra=extra-present|stamp=base-stamp-v1|default-tag"));
    assert!(u_alloc < built.manifest.allocated_bytes);
    teardown_env(&mut client, &runtime, "op_warm_unch", &u_env.env_id).await;

    // Scenario 2: Small source edit (`src/main.rs`) vs clean reference.
    let edit_dir = tmp.path().join("edit-src");
    copy_dir_recursive(&fx.base_dir, &edit_dir);
    fs::write(
        edit_dir.join("src/main.rs"),
        "mod extra;\nfn main() { println!(\"edited|math={}|reg={}|git={}|extra={}|stamp={}\", core_math::compute(7, 5), reg_greeting::greet(), git_stamp::stamp(), extra::extra_label(), env!(\"WARM_STAMP\")); }\n",
    )
    .unwrap();
    let (ce_env, _, ce_out, _, _, _) = run_build_and_exec_binary(
        &mut client,
        &runtime,
        "op_clean_edit",
        &edit_dir,
        resource_profile(512),
        cold_cfg.clone(),
        true,
    )
    .await;
    teardown_env(&mut client, &runtime, "op_clean_edit", &ce_env.env_id).await;

    let (e_env, e_rep, e_out, e_ms, e_alloc, e_log) = run_build_and_exec_binary(
        &mut client,
        &runtime,
        "op_warm_edit",
        &edit_dir,
        resource_profile(512),
        warm_cfg.clone(),
        true,
    )
    .await;
    let e_rep = e_rep.unwrap();
    let e_ws = e_env.rust.as_ref().unwrap().warm_seed.as_ref().unwrap();
    assert_eq!(e_ws.modified_files, 1);
    assert_eq!(e_rep.compiled_fresh, 1, "leaf edit should recompile only 1 crate: {e_rep:?}");
    assert!(e_rep.target_fresh >= 3, "expected >=3 target-fresh crates: {e_rep:?}");
    assert_eq!(e_out, ce_out);
    assert!(e_alloc < cold_alloc, "edited CoW clone delta ({e_alloc}) should be < cold ({cold_alloc})");
    teardown_env(&mut client, &runtime, "op_warm_edit", &e_env.env_id).await;

    println!(
        "MEASUREMENTS:\n  cold_base:      ms={cold_ms} compiled={} target_fresh={} alloc={cold_alloc}B logical={cold_log}B out={cold_out:?}\n  warm_unchanged: ms={u_ms} compiled={} target_fresh={} alloc={u_alloc}B logical={u_log}B init_alloc={}B\n  warm_edit:      ms={e_ms} compiled={} target_fresh={} alloc={e_alloc}B logical={e_log}B init_alloc={}B",
        cold_rep.compiled_fresh,
        cold_rep.target_fresh,
        u_rep.compiled_fresh,
        u_rep.target_fresh,
        u_ws.clone_initial_allocated_bytes,
        e_rep.compiled_fresh,
        e_rep.target_fresh,
        e_ws.clone_initial_allocated_bytes,
    );

    // Scenario 3a: Broken file deletion (`src/extra.rs` removed alone) MUST fail like clean build.
    let del_broken = tmp.path().join("del-broken");
    copy_dir_recursive(&fx.base_dir, &del_broken);
    fs::remove_file(del_broken.join("src/extra.rs")).unwrap();
    let (db_env, _, _, _, _, _) = run_build_and_exec_binary(
        &mut client,
        &runtime,
        "op_warm_del_bad",
        &del_broken,
        resource_profile(512),
        warm_cfg.clone(),
        false,
    )
    .await;
    assert_eq!(db_env.rust.as_ref().unwrap().warm_seed.as_ref().unwrap().deleted_files, 1);
    teardown_env(&mut client, &runtime, "op_warm_del_bad", &db_env.env_id).await;

    // Scenario 3b: Clean file deletion (`src/extra.rs` removed + `src/main.rs` updated).
    let del_clean = tmp.path().join("del-clean");
    copy_dir_recursive(&fx.base_dir, &del_clean);
    fs::remove_file(del_clean.join("src/extra.rs")).unwrap();
    fs::write(
        del_clean.join("src/main.rs"),
        "fn main() { println!(\"deleted|math={}|reg={}|git={}|stamp={}\", core_math::compute(7, 5), reg_greeting::greet(), git_stamp::stamp(), env!(\"WARM_STAMP\")); }\n",
    )
    .unwrap();
    let (dc_clean_env, _, dc_clean_out, _, _, _) = run_build_and_exec_binary(
        &mut client,
        &runtime,
        "op_clean_del",
        &del_clean,
        resource_profile(512),
        cold_cfg.clone(),
        true,
    )
    .await;
    teardown_env(&mut client, &runtime, "op_clean_del", &dc_clean_env.env_id).await;

    let (dc_env, dc_rep, dc_out, _, _, _) = run_build_and_exec_binary(
        &mut client,
        &runtime,
        "op_warm_del_ok",
        &del_clean,
        resource_profile(512),
        warm_cfg.clone(),
        true,
    )
    .await;
    assert_eq!(dc_out, dc_clean_out);
    assert_eq!(dc_rep.unwrap().compiled_fresh, 1);
    let check_gone = runtime
        .exec_in_environment(&dc_env.env_id, &["test", "!", "-e", "/workspace/src/extra.rs"])
        .unwrap();
    assert_eq!(check_gone.exit_code, 0);
    teardown_env(&mut client, &runtime, "op_warm_del_ok", &dc_env.env_id).await;

    // Scenario 4a: Build-script input edited (`assets/stamp.txt` -> `stamp-v2`) vs clean reference.
    let bs_edit = tmp.path().join("bs-edit");
    copy_dir_recursive(&fx.base_dir, &bs_edit);
    fs::write(bs_edit.join("assets/stamp.txt"), "stamp-v2\n").unwrap();
    let (bsce_env, _, bsce_out, _, _, _) = run_build_and_exec_binary(
        &mut client,
        &runtime,
        "op_clean_bs_edit",
        &bs_edit,
        resource_profile(512),
        cold_cfg.clone(),
        true,
    )
    .await;
    teardown_env(&mut client, &runtime, "op_clean_bs_edit", &bsce_env.env_id).await;

    let (bse_env, _, bse_out, _, _, _) = run_build_and_exec_binary(
        &mut client,
        &runtime,
        "op_warm_bs_edit",
        &bs_edit,
        resource_profile(512),
        warm_cfg.clone(),
        true,
    )
    .await;
    assert_eq!(bse_out, bsce_out);
    assert_eq!(bse_out.as_deref(), Some("base|math=222|reg=reg-ok|git=git-v1|extra=extra-present|stamp=stamp-v2|default-tag"));
    teardown_env(&mut client, &runtime, "op_warm_bs_edit", &bse_env.env_id).await;

    // Scenario 4b: Build-script input deleted (`assets/stamp.txt` removed) vs clean reference.
    let bs_del = tmp.path().join("bs-del");
    copy_dir_recursive(&fx.base_dir, &bs_del);
    fs::remove_file(bs_del.join("assets/stamp.txt")).unwrap();
    let (bscd_env, _, bscd_out, _, _, _) = run_build_and_exec_binary(
        &mut client,
        &runtime,
        "op_clean_bs_del",
        &bs_del,
        resource_profile(512),
        cold_cfg.clone(),
        true,
    )
    .await;
    teardown_env(&mut client, &runtime, "op_clean_bs_del", &bscd_env.env_id).await;

    let (bsd_env, _, bsd_out, _, _, _) = run_build_and_exec_binary(
        &mut client,
        &runtime,
        "op_warm_bs_del",
        &bs_del,
        resource_profile(512),
        warm_cfg.clone(),
        true,
    )
    .await;
    assert_eq!(bsd_out, bscd_out);
    assert_eq!(bsd_out.as_deref(), Some("base|math=222|reg=reg-ok|git=git-v1|extra=extra-present|stamp=MISSING_STAMP|default-tag"));
    teardown_env(&mut client, &runtime, "op_warm_bs_del", &bsd_env.env_id).await;

    // Scenario 4c: Build-script env/rustflags mismatch -> Require refuses, FallbackToPrivate builds clean.
    let mut bad_env_cfg = warm_cfg.clone();
    bad_env_cfg
        .warm_seed
        .as_mut()
        .unwrap()
        .build_settings
        .as_mut()
        .unwrap()
        .build_env
        .insert("WARM_BUILD_TAG".to_string(), "different-tag".to_string());
    let (base_archive, _) =
        pack_directory_snapshot(&fx.base_dir, &client.server_hello().limits.snapshot).unwrap();
    let base_snap = client
        .import_snapshot(
            OperationId::parse("op_base_snap_reuse").unwrap(),
            SnapshotFormat::UstarV1,
            &base_archive,
        )
        .await
        .unwrap();
    let env_mismatch_err = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_bs_req_fail").unwrap(),
            snapshot_id: base_snap.snapshot.snapshot_id.clone(),
            name: None,
            resources: resource_profile(512),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(bad_env_cfg.clone()),
        })
        .await
        .unwrap_err();
    match env_mismatch_err {
        ClientError::Api(api) => assert_eq!(
            api.details.get("reason").map(String::as_str),
            Some("build_settings_mismatch")
        ),
        other => panic!("expected build_settings_mismatch, got {other:?}"),
    }
    bad_env_cfg.warm_seed.as_mut().unwrap().mode = RustWarmSeedMode::FallbackToPrivate;
    let (fb_env, _, fb_out, _, _, _) = run_build_and_exec_binary(
        &mut client,
        &runtime,
        "op_bs_fb_ok",
        &fx.base_dir,
        resource_profile(512),
        bad_env_cfg,
        true,
    )
    .await;
    assert_eq!(
        fb_env.rust.as_ref().unwrap().warm_seed.as_ref().unwrap().outcome,
        RustWarmSeedOutcome::FallbackPrivate
    );
    assert_eq!(
        fb_env.rust.as_ref().unwrap().warm_seed.as_ref().unwrap().fallback_reason.as_deref(),
        Some("build_settings_mismatch")
    );
    assert_eq!(fb_out.as_deref(), Some("base|math=222|reg=reg-ok|git=git-v1|extra=extra-present|stamp=base-stamp-v1|default-tag"));
    teardown_env(&mut client, &runtime, "op_bs_fb_ok", &fb_env.env_id).await;

    // Scenario 5: Toolchain/config change (`rust-toolchain.toml` added & toolchain override).
    let tc_dir = tmp.path().join("tc-changed");
    copy_dir_recursive(&fx.base_dir, &tc_dir);
    fs::write(tc_dir.join("rust-toolchain.toml"), "[toolchain]\nchannel = \"stable\"\n").unwrap();
    let (tc_arch, _) =
        pack_directory_snapshot(&tc_dir, &client.server_hello().limits.snapshot).unwrap();
    let tc_snap = client
        .import_snapshot(
            OperationId::parse("op_tc_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &tc_arch,
        )
        .await
        .unwrap();
    let tc_err = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_tc_cfg_req").unwrap(),
            snapshot_id: tc_snap.snapshot.snapshot_id.clone(),
            name: None,
            resources: resource_profile(512),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(warm_cfg.clone()),
        })
        .await
        .unwrap_err();
    match tc_err {
        ClientError::Api(api) => assert_eq!(
            api.details.get("reason").map(String::as_str),
            Some("toolchain_or_build_config_changed")
        ),
        other => panic!("expected toolchain_or_build_config_changed, got {other:?}"),
    }

    // FallbackToPrivate on rust-toolchain.toml change uses a safe empty private target.
    let mut tc_fb_cfg = warm_cfg.clone();
    tc_fb_cfg.warm_seed.as_mut().unwrap().mode = RustWarmSeedMode::FallbackToPrivate;
    let tc_fb_env = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_tc_cfg_fb").unwrap(),
            snapshot_id: tc_snap.snapshot.snapshot_id,
            name: None,
            resources: resource_profile(512),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(tc_fb_cfg),
        })
        .await
        .unwrap()
        .environment;
    let tc_fb_rep = tc_fb_env.rust.as_ref().unwrap().warm_seed.as_ref().unwrap();
    assert_eq!(tc_fb_rep.outcome, RustWarmSeedOutcome::FallbackPrivate);
    assert_eq!(
        tc_fb_rep.fallback_reason.as_deref(),
        Some("toolchain_or_build_config_changed")
    );
    assert!(tc_fb_rep.private_target_verified);
    client
        .delete_environment(
            OperationId::parse("op_tc_cfg_fb_del").unwrap(),
            tc_fb_env.env_id.clone(),
            tc_fb_env.env_id,
            None,
        )
        .await
        .unwrap();

    let mut wrong_tc = warm_cfg.clone();
    wrong_tc.toolchain = Some("1.99.0-x86_64-unknown-linux-gnu".into());
    let wrong_tc_err = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_tc_ver_req").unwrap(),
            snapshot_id: base_snap.snapshot.snapshot_id,
            name: None,
            resources: resource_profile(512),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(wrong_tc),
        })
        .await
        .unwrap_err();
    match wrong_tc_err {
        ClientError::Api(api) => assert_eq!(
            api.details.get("reason").map(String::as_str),
            Some("toolchain_or_image_mismatch")
        ),
        other => panic!("expected toolchain_or_image_mismatch, got {other:?}"),
    }

    // Re-verify seed integrity after all clones!
    verify_rust_warm_seed_integrity(&state_dir, &built.manifest.seed_id).unwrap();

    daemon.shutdown().await;
    remove_readonly_tree(&built.seed_dir).unwrap();
    remove_readonly_tree(&dep.bundle_dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires local rootless Podman and staged pinned Rust profile image"]
async fn warm_seed_two_clones_isolation_quota_stop_resume_and_unsupported_storage() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_dir(tmp.path(), "state");
    let sock_path = tmp.path().join("sock/mitiboxd.sock");

    let node_image = resolve_image_pinned("MITIBOX_TEST_IMAGE", "localhost/mitibox-node-shell:v1");
    let rust_image =
        resolve_image_pinned("MITIBOX_TEST_RUST_IMAGE", "localhost/mitibox-rust-shell:v1");
    let rust_img_id = resolve_local_image_id(&rust_image);
    let image_tc = probe_rust_image_toolchain(Path::new("podman"), &rust_img_id).unwrap();
    let tc_record = image_tc.to_record(None).unwrap();

    let fx = create_warm_fixture();
    let project_id = ProjectId::parse("warm-demo").unwrap();
    let boundary = TrustBoundaryId::parse("local-trusted").unwrap();
    let policy = RustDependencyPolicy::with_allowed_projects(boundary.clone(), [project_id.clone()]);
    let quotafs_bin = PathBuf::from(env!("CARGO_BIN_EXE_mitibox-quotafs"));

    let dep = prepare_rust_dependency_bundle(&PrepareRustDepsRequest {
        state_dir: state_dir.clone(),
        source_dir: fx.base_dir.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        image: rust_image.clone(),
        expected_toolchain: tc_record.clone(),
        local_registry_dir: Some(fx.reg_dir.clone()),
        allow_network: false,
        cargo_bin: Some(fx.cargo_bin.clone()),
        git_bin: None,
    })
    .unwrap();
    fs::remove_dir_all(&fx.reg_dir).unwrap();
    fs::remove_dir_all(&fx.git_repo).unwrap();

    let built = build_rust_warm_seed(&BuildRustWarmSeedRequest {
        state_dir: state_dir.clone(),
        base_source_dir: fx.base_dir.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        policy: policy.clone(),
        trusted_producer: true,
        dep_bundle_id: dep.manifest.bundle_id.clone(),
        image: rust_image.clone(),
        base_revision: Some("warm-base-v1".into()),
        build_settings: RustWarmBuildSettings::default_for_target(&tc_record.target),
        resources: resource_profile(512),
        snapshot_limits: Default::default(),
        podman_bin: PathBuf::from("podman"),
        quotafs_bin: Some(quotafs_bin.clone()),
    })
    .unwrap();

    let mut cfg = PodmanRuntimeConfig::new(&state_dir, node_image.clone());
    cfg.quotafs_bin = Some(quotafs_bin.clone());
    cfg.rust_profile = Some(RustProfileConfig {
        image: rust_image.clone(),
        policy: policy.clone(),
        compiler_cache_enabled: false,
    });
    let runtime = Arc::new(PodmanRuntime::new(cfg).unwrap());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), runtime.clone())
        .await
        .unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();

    let (archive, _) =
        pack_directory_snapshot(&fx.base_dir, &client.server_hello().limits.snapshot).unwrap();
    let snap = client
        .import_snapshot(
            OperationId::parse("op_iso_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();

    let warm_cfg = RustEnvironmentConfig {
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        dep_bundle_id: Some(dep.manifest.bundle_id.clone()),
        toolchain: None,
        target: None,
        backend: Default::default(),
        compiler_cache: RustCompilerCacheMode::Off,
        warm_seed: Some(Box::new(RustWarmSeedConfig {
            seed_id: built.manifest.seed_id.clone(),
            mode: RustWarmSeedMode::Require,
            expected_base_snapshot_digest: None,
            expected_base_revision: Some("warm-base-v1".into()),
            build_settings: None,
            require_cow_mechanism: None,
        })),
    };

    // 1. Two concurrent clones from the same warm seed.
    let env_a = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_iso_a").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("clone-a".into()),
            resources: resource_profile(512),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(warm_cfg.clone()),
        })
        .await
        .unwrap()
        .environment;
    let env_b = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_iso_b").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("clone-b".into()),
            resources: resource_profile(512),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(warm_cfg.clone()),
        })
        .await
        .unwrap()
        .environment;

    client
        .start_environment(OperationId::parse("op_iso_sa").unwrap(), env_a.env_id.clone())
        .await
        .unwrap();
    client
        .start_environment(OperationId::parse("op_iso_sb").unwrap(), env_b.env_id.clone())
        .await
        .unwrap();

    // Mutate Clone A source AND target, overwrite binary, rebuild -> CLONE-A.
    let mut_a = runtime
        .exec_in_environment(
            &env_a.env_id,
            &[
                "/bin/sh",
                "-c",
                "set -e; rm -f /data/cargo-target/debug/warm_demo; printf 'mod extra; fn main(){ println!(\"CLONE-A\"); }\\n' > /workspace/src/main.rs; cargo build --offline --locked",
            ],
        )
        .unwrap();
    assert_eq!(mut_a.exit_code, 0, "clone-a failed: {}", mut_a.stderr);

    // Clone B runs untouched seed binary first, then mutates independently -> CLONE-B.
    let b_orig = runtime
        .exec_in_environment(&env_b.env_id, &["/data/cargo-target/debug/warm_demo"])
        .unwrap();
    assert_eq!(b_orig.exit_code, 0);
    assert!(b_orig.stdout.starts_with("base|"), "clone B saw clone A mutation: {}", b_orig.stdout);

    let mut_b = runtime
        .exec_in_environment(
            &env_b.env_id,
            &[
                "/bin/sh",
                "-c",
                "set -e; printf 'mod extra; fn main(){ println!(\"CLONE-B\"); }\\n' > /workspace/src/main.rs; cargo build --offline --locked",
            ],
        )
        .unwrap();
    assert_eq!(mut_b.exit_code, 0, "clone-b failed: {}", mut_b.stderr);

    let a_out = runtime
        .exec_in_environment(&env_a.env_id, &["/data/cargo-target/debug/warm_demo"])
        .unwrap();
    let b_out = runtime
        .exec_in_environment(&env_b.env_id, &["/data/cargo-target/debug/warm_demo"])
        .unwrap();
    assert_eq!(a_out.stdout.trim(), "CLONE-A");
    assert_eq!(b_out.stdout.trim(), "CLONE-B");

    // 2. Seed integrity remains 100% untouched.
    verify_rust_warm_seed_integrity(&state_dir, &built.manifest.seed_id).unwrap();

    // 3. Stop + resume Clone A retains private edits and compiled binary across generation bump.
    client
        .stop_environment(
            OperationId::parse("op_iso_stop_a").unwrap(),
            env_a.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    client
        .resume_environment(OperationId::parse("op_iso_res_a").unwrap(), env_a.env_id.clone())
        .await
        .unwrap();
    let a_after = runtime
        .exec_in_environment(&env_a.env_id, &["/data/cargo-target/debug/warm_demo"])
        .unwrap();
    assert_eq!(a_after.exit_code, 0);
    assert_eq!(a_after.stdout.trim(), "CLONE-A");

    let dir_a = runtime.private_env_dir_for_tests(&env_a.env_id).unwrap();
    let dir_b = runtime.private_env_dir_for_tests(&env_b.env_id).unwrap();
    client
        .stop_environment(
            OperationId::parse("op_iso_stop_a2").unwrap(),
            env_a.env_id.clone(),
            Some(RunGeneration::new(2)),
        )
        .await
        .unwrap();
    client
        .stop_environment(
            OperationId::parse("op_iso_stop_b").unwrap(),
            env_b.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    client
        .delete_environment(
            OperationId::parse("op_iso_del_a").unwrap(),
            env_a.env_id.clone(),
            env_a.env_id.clone(),
            Some(RunGeneration::new(2)),
        )
        .await
        .unwrap();
    client
        .delete_environment(
            OperationId::parse("op_iso_del_b").unwrap(),
            env_b.env_id.clone(),
            env_b.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    assert_no_orphan_containers(env_a.env_id.as_str());
    assert_no_orphan_containers(env_b.env_id.as_str());
    assert_not_in_mountinfo(&dir_a.to_string_lossy());
    assert_not_in_mountinfo(&dir_b.to_string_lossy());

    // 4. Quota enforcement on overlay delta (64 MiB total -> persistent budget ~50 MiB).
    let q_env = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_iso_quota").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("clone-quota".into()),
            resources: resource_profile(64),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(warm_cfg.clone()),
        })
        .await
        .unwrap()
        .environment;
    client
        .start_environment(OperationId::parse("op_iso_sq").unwrap(), q_env.env_id.clone())
        .await
        .unwrap();
    let over_write = runtime
        .exec_in_environment(
            &q_env.env_id,
            &[
                "/bin/sh",
                "-c",
                "dd if=/dev/zero of=/data/cargo-target/fill.bin bs=1M count=64 2>&1",
            ],
        )
        .unwrap();
    assert_ne!(over_write.exit_code, 0, "expected ENOSPC inside clone target: {}", over_write.stdout);
    teardown_env(&mut client, &runtime, "op_iso_quota", &q_env.env_id).await;

    // 5a. Requesting unsupported reflink on ext4 refuses (Require) and falls back (FallbackToPrivate).
    if !runtime.preflight_report().cow_capabilities.reflink_supported {
        let mut need_reflink = warm_cfg.clone();
        need_reflink.warm_seed.as_mut().unwrap().require_cow_mechanism =
            Some(CowMechanism::Reflink);
        let ref_err = client
            .create_environment(CreateEnvironmentRequest {
                operation_id: OperationId::parse("op_reflink_req").unwrap(),
                snapshot_id: snap.snapshot.snapshot_id.clone(),
                name: None,
                resources: resource_profile(512),
                declared_services: vec![],
                profile: EnvironmentProfile::RustShell,
                rust: Some(need_reflink.clone()),
            })
            .await
            .unwrap_err();
        match ref_err {
            ClientError::Api(api) => {
                assert_eq!(
                    api.details.get("reason").map(String::as_str),
                    Some("cow_storage_unsupported")
                );
                assert!(api.message.contains(&runtime.preflight_report().cow_capabilities.filesystem_type));
            }
            other => panic!("expected cow_storage_unsupported, got {other:?}"),
        }

        need_reflink.warm_seed.as_mut().unwrap().mode = RustWarmSeedMode::FallbackToPrivate;
        let fb_env = client
            .create_environment(CreateEnvironmentRequest {
                operation_id: OperationId::parse("op_reflink_fb").unwrap(),
                snapshot_id: snap.snapshot.snapshot_id,
                name: None,
                resources: resource_profile(512),
                declared_services: vec![],
                profile: EnvironmentProfile::RustShell,
                rust: Some(need_reflink),
            })
            .await
            .unwrap()
            .environment;
        assert_eq!(
            fb_env.rust.as_ref().unwrap().warm_seed.as_ref().unwrap().outcome,
            RustWarmSeedOutcome::FallbackPrivate
        );
        client
            .delete_environment(
                OperationId::parse("op_reflink_fb_del").unwrap(),
                fb_env.env_id.clone(),
                fb_env.env_id,
                None,
            )
            .await
            .unwrap();
    }

    daemon.shutdown().await;

    // 5b. Simulated unsupported CoW runtime reports capability unsupported.
    let mut no_cow_cfg = PodmanRuntimeConfig::new(&state_dir, node_image);
    no_cow_cfg.quotafs_bin = Some(quotafs_bin);
    no_cow_cfg.rust_profile = Some(RustProfileConfig {
        image: rust_image,
        policy,
        compiler_cache_enabled: false,
    });
    no_cow_cfg.cow_override_for_tests = Some(CowCapabilities::select_preferred(
        "test-unsupported-fs".into(),
        false,
        Some("no reflink".into()),
        false,
        Some("no overlay".into()),
    ));
    let no_cow_rt = Arc::new(PodmanRuntime::new(no_cow_cfg).unwrap());
    let sock2 = tmp.path().join("sock2/mitiboxd.sock");
    let daemon2 = MitiBoxDaemon::start(DaemonConfig::new(&sock2), no_cow_rt)
        .await
        .unwrap();
    let client2 = MitiBoxClient::connect(daemon2.socket_path()).await.unwrap();
    assert!(!client2.supports(Capability::RustWarmSeedV1));
    assert!(client2
        .capabilities()
        .unsupported_reason(Capability::RustWarmSeedV1)
        .unwrap()
        .contains("test-unsupported-fs"));
    daemon2.shutdown().await;

    remove_readonly_tree(&built.seed_dir).unwrap();
    remove_readonly_tree(&dep.bundle_dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires local rootless Podman and staged pinned Rust profile image with mitibox-rustc-wrap"]
async fn combined_compiler_cache_and_warm_seed_coexist_on_single_podman_daemon() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_dir(tmp.path(), "state");
    let sock_path = tmp.path().join("sock/mitiboxd.sock");

    let node_image = resolve_image_pinned("MITIBOX_TEST_IMAGE", "localhost/mitibox-node-shell:v1");
    let rust_image =
        resolve_image_pinned("MITIBOX_TEST_RUST_IMAGE", "localhost/mitibox-rust-shell:v1");
    let rust_img_id = resolve_local_image_id(&rust_image);
    let image_tc = probe_rust_image_toolchain(Path::new("podman"), &rust_img_id).unwrap();
    let tc_record = image_tc.to_record(None).unwrap();

    let fx = create_warm_fixture();
    let project_id = ProjectId::parse("warm-combo").unwrap();
    let boundary = TrustBoundaryId::parse("local-trusted").unwrap();
    let policy = RustDependencyPolicy::with_allowed_projects(boundary.clone(), [project_id.clone()]);
    let quotafs_bin = PathBuf::from(env!("CARGO_BIN_EXE_mitibox-quotafs"));

    // 1. Prepare immutable dependency bundle.
    let dep = prepare_rust_dependency_bundle(&PrepareRustDepsRequest {
        state_dir: state_dir.clone(),
        source_dir: fx.base_dir.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        image: rust_image.clone(),
        expected_toolchain: tc_record.clone(),
        local_registry_dir: Some(fx.reg_dir.clone()),
        allow_network: false,
        cargo_bin: Some(fx.cargo_bin.clone()),
        git_bin: None,
    })
    .unwrap();
    fs::remove_dir_all(&fx.reg_dir).unwrap();
    fs::remove_dir_all(&fx.git_repo).unwrap();

    let base_settings = RustWarmBuildSettings::default_for_target(&tc_record.target);

    // 2. Build trusted warm Cargo seed.
    let built_seed = build_rust_warm_seed(&BuildRustWarmSeedRequest {
        state_dir: state_dir.clone(),
        base_source_dir: fx.base_dir.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        policy: policy.clone(),
        trusted_producer: true,
        dep_bundle_id: dep.manifest.bundle_id.clone(),
        image: rust_image.clone(),
        base_revision: Some("combo-base-v1".into()),
        build_settings: base_settings.clone(),
        resources: resource_profile(512),
        snapshot_limits: Default::default(),
        podman_bin: PathBuf::from("podman"),
        quotafs_bin: Some(quotafs_bin.clone()),
    })
    .unwrap();

    // 3. Seed host-mediated compiler cache namespace for the same project/image/toolchain.
    let cache_seed_report = seed_rust_compiler_cache_in_podman(&SeedRustCacheRequest {
        state_dir: state_dir.clone(),
        source_dir: fx.base_dir.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        dep_bundle_id: dep.manifest.bundle_id.clone(),
        image: rust_image.clone(),
        resolved_image_id: rust_img_id,
        toolchain: image_tc,
        policy: policy.clone(),
        podman_bin: PathBuf::from("podman"),
        cargo_args: vec![],
        cpu_millicores: 1000,
        memory_mib: 512,
        pids_max: 64,
        producer_label: "t2757-r2-combo-seed".to_string(),
    })
    .unwrap();
    println!(
        "COMBO_CACHE_SEED actions={} blobs={} alloc={}B misses={}",
        cache_seed_report.stats.action_count,
        cache_seed_report.stats.blob_count,
        cache_seed_report.stats.allocated_bytes,
        cache_seed_report.compiler_report.misses
    );
    assert!(cache_seed_report.stats.action_count >= 1);

    // 4. Start a single daemon enabling BOTH mediated compiler cache and CoW warm seeds.
    let mut cfg = PodmanRuntimeConfig::new(&state_dir, node_image);
    cfg.quotafs_bin = Some(quotafs_bin);
    cfg.rust_profile = Some(RustProfileConfig {
        image: rust_image,
        policy,
        compiler_cache_enabled: true,
    });
    let runtime = Arc::new(PodmanRuntime::new(cfg).unwrap());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), runtime.clone())
        .await
        .unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();

    assert!(client.supports(Capability::RustOfflineDepsV1));
    assert!(client.supports(Capability::RustCompilerCacheV1));
    assert!(client.supports(Capability::RustWarmSeedV1));

    // Create edited variant of fixture base (small src/main.rs edit).
    let edited = tmp.path().join("combo-edited");
    copy_dir_recursive(&fx.base_dir, &edited);
    let orig_main = fs::read_to_string(edited.join("src/main.rs")).unwrap();
    fs::write(edited.join("src/main.rs"), orig_main.replace("base|", "combo-edit|")).unwrap();
    let expected_out =
        "combo-edit|math=222|reg=reg-ok|git=git-v1|extra=extra-present|stamp=base-stamp-v1|default-tag";

    // Case 1: Warm seed only (compiler_cache=Off).
    let cfg_warm_only = RustEnvironmentConfig {
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        dep_bundle_id: Some(dep.manifest.bundle_id.clone()),
        toolchain: Some(tc_record.toolchain.clone()),
        target: Some(tc_record.target.clone()),
        backend: Default::default(),
        compiler_cache: RustCompilerCacheMode::Off,
        warm_seed: Some(Box::new(RustWarmSeedConfig {
            seed_id: built_seed.manifest.seed_id.clone(),
            mode: RustWarmSeedMode::Require,
            expected_base_snapshot_digest: Some(built_seed.manifest.base_snapshot_digest.clone()),
            expected_base_revision: Some("combo-base-v1".into()),
            build_settings: Some(base_settings.clone()),
            require_cow_mechanism: None,
        })),
    };
    let (e1, rep1, out1, ms1, alloc1, _) = run_build_and_exec_binary(
        &mut client,
        &runtime,
        "op_cmb_warm_only",
        &edited,
        resource_profile(512),
        cfg_warm_only,
        true,
    )
    .await;
    let r1 = e1.rust.as_ref().unwrap();
    assert!(!r1.compiler_cache.enabled);
    assert_eq!(
        r1.warm_seed.as_ref().unwrap().outcome,
        RustWarmSeedOutcome::Cloned
    );
    let rep1 = rep1.unwrap();
    assert_eq!(rep1.compiled_fresh, 1);
    assert_eq!(rep1.target_fresh, 4);
    assert_eq!(out1.as_deref(), Some(expected_out));
    println!("COMBO_WARM_ONLY ms={ms1} alloc={alloc1}B compiled={} target_fresh={}", rep1.compiled_fresh, rep1.target_fresh);
    teardown_env(&mut client, &runtime, "op_cmb_warm_only", &e1.env_id).await;

    // Case 2: Compiler cache only (warm_seed=None, compiler_cache=ReadOnly).
    let cfg_cache_only = RustEnvironmentConfig {
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        dep_bundle_id: Some(dep.manifest.bundle_id.clone()),
        toolchain: None,
        target: None,
        backend: Default::default(),
        compiler_cache: RustCompilerCacheMode::ReadOnly,
        warm_seed: None,
    };
    let (e2, _, out2, ms2, alloc2, _) = run_build_and_exec_binary(
        &mut client,
        &runtime,
        "op_cmb_cache_only",
        &edited,
        resource_profile(512),
        cfg_cache_only,
        true,
    )
    .await;
    assert_eq!(out2.as_deref(), Some(expected_out));
    let live2 = client
        .inspect_environment(e2.env_id.clone())
        .await
        .unwrap();
    let l2r = live2.rust.as_ref().unwrap();
    assert!(l2r.warm_seed.is_none());
    assert!(l2r.compiler_cache.enabled);
    assert!(l2r.compiler_cache.hits >= 1, "expected compiler cache hits, got {:?}", l2r.compiler_cache);
    let e2_dir = runtime.private_env_dir_for_tests(&e2.env_id).unwrap();
    let stopped2 = client
        .stop_environment(
            OperationId::parse("op_cmb_cache_only_stop").unwrap(),
            e2.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap()
        .environment;
    assert!(stopped2.rust.as_ref().unwrap().compiler_cache.hits >= 1);
    println!(
        "COMBO_CACHE_ONLY ms={ms2} alloc={alloc2}B hits={} misses={} bypasses={}",
        stopped2.rust.as_ref().unwrap().compiler_cache.hits,
        stopped2.rust.as_ref().unwrap().compiler_cache.misses,
        stopped2.rust.as_ref().unwrap().compiler_cache.bypasses
    );
    client
        .delete_environment(
            OperationId::parse("op_cmb_cache_only_del").unwrap(),
            e2.env_id.clone(),
            e2.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    assert_no_orphan_containers(e2.env_id.as_str());
    assert_not_in_mountinfo(&e2_dir.to_string_lossy());

    // Case 3: Warm seed fallback + compiler cache ReadOnly.
    let cfg_fb_cache = RustEnvironmentConfig {
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        dep_bundle_id: Some(dep.manifest.bundle_id.clone()),
        toolchain: Some(tc_record.toolchain.clone()),
        target: Some(tc_record.target.clone()),
        backend: Default::default(),
        compiler_cache: RustCompilerCacheMode::ReadOnly,
        warm_seed: Some(Box::new(RustWarmSeedConfig {
            seed_id: built_seed.manifest.seed_id.clone(),
            mode: RustWarmSeedMode::FallbackToPrivate,
            expected_base_snapshot_digest: None,
            expected_base_revision: Some("wrong-base-rev".into()),
            build_settings: Some(base_settings.clone()),
            require_cow_mechanism: None,
        })),
    };
    let (e3, _, out3, ms3, alloc3, _) = run_build_and_exec_binary(
        &mut client,
        &runtime,
        "op_cmb_fb_cache",
        &edited,
        resource_profile(512),
        cfg_fb_cache,
        true,
    )
    .await;
    assert_eq!(out3.as_deref(), Some(expected_out));
    let live3 = client
        .inspect_environment(e3.env_id.clone())
        .await
        .unwrap();
    let l3r = live3.rust.as_ref().unwrap();
    assert_eq!(
        l3r.warm_seed.as_ref().unwrap().outcome,
        RustWarmSeedOutcome::FallbackPrivate
    );
    assert_eq!(
        l3r.warm_seed.as_ref().unwrap().fallback_reason.as_deref(),
        Some("base_mismatch")
    );
    assert!(l3r.compiler_cache.enabled);
    assert!(l3r.compiler_cache.hits >= 1, "expected compiler cache hits on fallback, got {:?}", l3r.compiler_cache);
    let e3_dir = runtime.private_env_dir_for_tests(&e3.env_id).unwrap();
    let stopped3 = client
        .stop_environment(
            OperationId::parse("op_cmb_fb_cache_stop").unwrap(),
            e3.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap()
        .environment;
    let s3r = stopped3.rust.as_ref().unwrap();
    assert_eq!(s3r.warm_seed.as_ref().unwrap().outcome, RustWarmSeedOutcome::FallbackPrivate);
    assert!(s3r.compiler_cache.hits >= 1);
    println!(
        "COMBO_FALLBACK_PLUS_CACHE ms={ms3} alloc={alloc3}B hits={} misses={} bypasses={}",
        s3r.compiler_cache.hits, s3r.compiler_cache.misses, s3r.compiler_cache.bypasses
    );
    client
        .delete_environment(
            OperationId::parse("op_cmb_fb_cache_del").unwrap(),
            e3.env_id.clone(),
            e3.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    assert_no_orphan_containers(e3.env_id.as_str());
    assert_not_in_mountinfo(&e3_dir.to_string_lossy());

    // Case 4: Warm seed Cloned + compiler cache ReadOnly active simultaneously.
    let cfg_both = RustEnvironmentConfig {
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        dep_bundle_id: Some(dep.manifest.bundle_id.clone()),
        toolchain: Some(tc_record.toolchain.clone()),
        target: Some(tc_record.target.clone()),
        backend: Default::default(),
        compiler_cache: RustCompilerCacheMode::ReadOnly,
        warm_seed: Some(Box::new(RustWarmSeedConfig {
            seed_id: built_seed.manifest.seed_id.clone(),
            mode: RustWarmSeedMode::Require,
            expected_base_snapshot_digest: Some(built_seed.manifest.base_snapshot_digest.clone()),
            expected_base_revision: Some("combo-base-v1".into()),
            build_settings: Some(base_settings),
            require_cow_mechanism: None,
        })),
    };
    let (e4, rep4, out4, ms4, alloc4, _) = run_build_and_exec_binary(
        &mut client,
        &runtime,
        "op_cmb_both",
        &edited,
        resource_profile(512),
        cfg_both,
        true,
    )
    .await;
    assert_eq!(out4.as_deref(), Some(expected_out));
    let live4 = client
        .inspect_environment(e4.env_id.clone())
        .await
        .unwrap();
    let l4r = live4.rust.as_ref().unwrap();
    assert_eq!(
        l4r.warm_seed.as_ref().unwrap().outcome,
        RustWarmSeedOutcome::Cloned
    );
    assert!(l4r.compiler_cache.enabled);
    assert!(
        l4r.compiler_cache.hits + l4r.compiler_cache.misses + l4r.compiler_cache.bypasses >= 1,
        "expected mediator activity when both warm_seed and compiler_cache enabled: {:?}",
        l4r.compiler_cache
    );
    assert!(l4r.internal_paths.compiler_cache_socket.is_some());
    assert!(l4r.internal_paths.rustc_wrapper_path.is_some());
    let e4_dir = runtime.private_env_dir_for_tests(&e4.env_id).unwrap();
    let stopped4 = client
        .stop_environment(
            OperationId::parse("op_cmb_both_stop").unwrap(),
            e4.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap()
        .environment;
    let s4r = stopped4.rust.as_ref().unwrap();
    assert_eq!(s4r.warm_seed.as_ref().unwrap().outcome, RustWarmSeedOutcome::Cloned);
    assert!(s4r.compiler_cache.enabled);
    let rep4 = rep4.unwrap();
    println!(
        "COMBO_BOTH ms={ms4} alloc={alloc4}B compiled={} target_fresh={} cache_hits={} cache_misses={} cache_bypasses={}",
        rep4.compiled_fresh,
        rep4.target_fresh,
        s4r.compiler_cache.hits,
        s4r.compiler_cache.misses,
        s4r.compiler_cache.bypasses
    );
    client
        .delete_environment(
            OperationId::parse("op_cmb_both_del").unwrap(),
            e4.env_id.clone(),
            e4.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    assert_no_orphan_containers(e4.env_id.as_str());
    assert_not_in_mountinfo(&e4_dir.to_string_lossy());
    assert!(!e4_dir.join("cache-mediator/cache.sock").exists());

    // Confirm warm seed integrity is completely untouched after all combined runs.
    verify_rust_warm_seed_integrity(&state_dir, &built_seed.manifest.seed_id).unwrap();

    daemon.shutdown().await;
    remove_readonly_tree(&built_seed.seed_dir).unwrap();
    remove_readonly_tree(&dep.bundle_dir).unwrap();
}
