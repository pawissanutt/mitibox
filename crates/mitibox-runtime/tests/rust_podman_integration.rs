use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use mitibox_client::{ClientError, MitiBoxClient};
use mitibox_daemon::{DaemonConfig, MitiBoxDaemon};
use mitibox_protocol::{
    Capability, CreateEnvironmentRequest, EnvironmentProfile, EnvironmentState, ErrorCode,
    OperationId, ProjectId, ResourceProfile, RunGeneration, RustCompilerCacheMode, RustDepBundleId,
    RustEnvironmentConfig, SnapshotFormat, TrustBoundaryId,
};
use mitibox_runtime::{
    pack_directory_snapshot, parse_cargo_json_build_report, prepare_rust_dependency_bundle,
    probe_rust_image_toolchain, remove_readonly_tree, verify_rust_dep_bundle, PinnedImageRef,
    PodmanRuntime, PodmanRuntimeConfig, PrepareRustDepsRequest, RustDependencyPolicy,
    RustProfileConfig, CONTAINER_RUSTUP_HOME, CONTAINER_RUST_CARGO_CONFIG_FILE,
    CONTAINER_RUST_CARGO_HOME, CONTAINER_RUST_DEPS_DIR, CONTAINER_RUST_TARGET_DIR,
    CONTAINER_RUST_WORKSPACE_DIR,
};
use sha2::{Digest, Sha256};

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

fn build_local_registry(reg_dir: &Path, crate_name: &str, version: &str, lib_rs: &str) -> String {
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
    cksum
}

fn build_local_git_crate_with_hook(
    repo_dir: &Path,
    hook_sentinel: &Path,
    crate_name: &str,
    stamp: &str,
) -> String {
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
    fs::write(
        &hook,
        format!("#!/bin/sh\necho PWNED > \"{}\"\n", hook_sentinel.display()),
    )
    .unwrap();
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

struct FixtureProject {
    _tmp: tempfile::TempDir,
    reg_dir: PathBuf,
    git_repo: PathBuf,
    hook_sentinel: PathBuf,
    proj_dir: PathBuf,
    reg_cksum: String,
    git_rev: String,
    lockfile: String,
    cargo_bin: PathBuf,
}

fn create_locked_fixture_project() -> FixtureProject {
    let tmp = tempfile::tempdir().unwrap();
    let reg_dir = tmp.path().join("local-registry");
    let reg_cksum = build_local_registry(
        &reg_dir,
        "reg_greeting",
        "0.1.0",
        "pub fn greet() -> &'static str { \"reg-ok\" }\n",
    );
    let git_repo = tmp.path().join("git-stamp");
    let hook_sentinel = tmp.path().join("hook-sentinel");
    let git_rev = build_local_git_crate_with_hook(&git_repo, &hook_sentinel, "git_stamp", "git-v1");

    let proj_dir = tmp.path().join("demo-rust-app");
    fs::create_dir_all(proj_dir.join("src")).unwrap();
    // Plant decoy mutable Cargo config and credentials inside the project; prep must ignore them.
    fs::create_dir_all(proj_dir.join(".cargo")).unwrap();
    fs::write(
        proj_dir.join(".cargo/credentials.toml"),
        "[registry]\ntoken = \"DECOY_HOST_SECRET\"\n",
    )
    .unwrap();
    fs::write(
        proj_dir.join(".cargo/config.toml"),
        "[net]\ngit-fetch-with-cli = true\n",
    )
    .unwrap();
    fs::write(
        proj_dir.join("Cargo.toml"),
        format!(
            "[package]\nname = \"demo-rust-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nreg_greeting = \"=0.1.0\"\ngit_stamp = {{ git = \"file://{}\", rev = \"{git_rev}\" }}\n",
            git_repo.display()
        ),
    )
    .unwrap();
    fs::write(
        proj_dir.join("src/main.rs"),
        "fn main() { println!(\"base: {} {}\", reg_greeting::greet(), git_stamp::stamp()); }\n",
    )
    .unwrap();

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

    let cargo_bin = resolve_direct_sysroot_cargo();
    let out = Command::new(&cargo_bin)
        .env_clear()
        .env("HOME", &lock_home)
        .env("CARGO_HOME", &lock_cargo)
        .env("TMPDIR", &lock_tmp)
        .env("PATH", "/usr/bin:/bin")
        .current_dir(&proj_dir)
        .arg("generate-lockfile")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "generate-lockfile failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let lockfile = fs::read_to_string(proj_dir.join("Cargo.lock")).unwrap();
    // Remove decoy .cargo before packing snapshot (prep test already ran before delete or sees it).
    FixtureProject {
        _tmp: tmp,
        reg_dir,
        git_repo,
        hook_sentinel,
        proj_dir,
        reg_cksum,
        git_rev,
        lockfile,
        cargo_bin,
    }
}

fn make_podman_config(
    state_dir: &Path,
    node_image: PinnedImageRef,
    rust_image: PinnedImageRef,
    policy: RustDependencyPolicy,
) -> PodmanRuntimeConfig {
    let mut cfg = PodmanRuntimeConfig::new(state_dir, node_image);
    cfg.quotafs_bin = Some(PathBuf::from(env!("CARGO_BIN_EXE_mitibox-quotafs")));
    cfg.rust_profile = Some(RustProfileConfig {
        image: rust_image,
        policy,
        compiler_cache_enabled: false,
    });
    cfg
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
    let ids = String::from_utf8_lossy(&out.stdout);
    assert!(ids.trim().is_empty(), "orphan container(s) for {env_id}: {ids}");
}

fn assert_not_mounted(mnt_dir: &Path) {
    let target = mnt_dir.to_str().unwrap();
    let out = Command::new("podman")
        .args(["unshare", "cat", "/proc/self/mountinfo"])
        .output()
        .unwrap();
    assert!(out.status.success());
    assert!(
        !String::from_utf8_lossy(&out.stdout).contains(target),
        "mountpoint '{target}' still mounted"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires local rootless Podman and staged pinned Rust profile image"]
async fn two_fresh_rust_envs_build_locked_registry_and_git_deps_offline_without_second_fetch() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_dir(tmp.path(), "state");
    let sock_path = tmp.path().join("sock/mitiboxd.sock");

    let node_image = resolve_image_pinned("MITIBOX_TEST_IMAGE", "localhost/mitibox-node-shell:v1");
    let rust_image =
        resolve_image_pinned("MITIBOX_TEST_RUST_IMAGE", "localhost/mitibox-rust-shell:v1");
    let rust_img_id = resolve_local_image_id(&rust_image);
    let image_tc = probe_rust_image_toolchain(Path::new("podman"), &rust_img_id).unwrap();
    let tc_record = image_tc.to_record(None).unwrap();

    let fx = create_locked_fixture_project();
    let project_id = ProjectId::parse("demo-rust-app").unwrap();
    let boundary = TrustBoundaryId::parse("local-trusted").unwrap();

    // 1. Trusted host preparation ONCE (while decoy .cargo exists in proj_dir and hook exists in git repo).
    let prepared = prepare_rust_dependency_bundle(&PrepareRustDepsRequest {
        state_dir: state_dir.clone(),
        source_dir: fx.proj_dir.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        image: rust_image.clone(),
        expected_toolchain: tc_record,
        local_registry_dir: Some(fx.reg_dir.clone()),
        allow_network: false,
        cargo_bin: Some(fx.cargo_bin.clone()),
        git_bin: None,
    })
    .unwrap();
    assert!(!fx.hook_sentinel.exists(), "git hook must never execute");
    assert_eq!(prepared.manifest.sources.len(), 2);
    assert!(prepared
        .manifest
        .sources
        .iter()
        .any(|s| s.package_checksum.as_deref() == Some(fx.reg_cksum.as_str())));
    assert!(prepared
        .manifest
        .sources
        .iter()
        .any(|s| s.git_revision.as_deref() == Some(fx.git_rev.as_str())));

    // Confirm prepared bundle contains zero decoy credentials or host config.
    let ro_cfg = fs::read_to_string(prepared.bundle_dir.join("readonly/config.toml")).unwrap();
    assert!(!ro_cfg.contains("DECOY_HOST_SECRET"));
    assert!(!ro_cfg.contains("git-fetch-with-cli"));
    assert!(!ro_cfg.contains("local-registry"));

    // 2. Delete BOTH upstream sources from disk so a second fetch is physically impossible!
    fs::remove_dir_all(&fx.reg_dir).unwrap();
    fs::remove_dir_all(&fx.git_repo).unwrap();
    assert!(!fx.reg_dir.exists() && !fx.git_repo.exists());

    // Remove decoy .cargo before packing guest snapshot so Cargo uses only immutable /.cargo/config.toml.
    fs::remove_dir_all(fx.proj_dir.join(".cargo")).unwrap();

    let policy =
        RustDependencyPolicy::with_allowed_projects(boundary.clone(), [project_id.clone()]);
    let runtime = Arc::new(
        PodmanRuntime::new(make_podman_config(&state_dir, node_image, rust_image, policy)).unwrap(),
    );
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), runtime.clone())
        .await
        .unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert!(client.supports(Capability::RustOfflineDepsV1));

    let (archive, _) =
        pack_directory_snapshot(&fx.proj_dir, &client.server_hello().limits.snapshot).unwrap();
    let snap = client
        .import_snapshot(
            OperationId::parse("op_rp_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();

    let profile = ResourceProfile {
        cpu_millicores: 1000,
        memory_mib: 512,
        pids_max: 64,
        writable_disk_mib: 256,
        ..ResourceProfile::default()
    };
    let rust_cfg = RustEnvironmentConfig {
        project_id,
        trust_boundary: boundary,
        dep_bundle_id: Some(prepared.manifest.bundle_id.clone()),
        toolchain: None,
        target: None,
        backend: Default::default(),
        compiler_cache: RustCompilerCacheMode::Off,
        warm_seed: None,
    };

    // Only the explicit live Forge test inputs change A. B always exercises plain Cargo.
    let mut config_a = rust_cfg.clone();
    let forge_dir = std::env::var_os("MITIBOX_TEST_FORGE_BIN").map(|binary| {
        let plugin = std::env::var_os("MITIBOX_TEST_FORGE_PLUGIN").expect("missing Forge plugin");
        config_a.backend = mitibox_protocol::RustBuildBackend::Forge;
        mitibox_runtime::rust_forge::prepare_files(
            &state_dir, Path::new(&binary), Path::new(&plugin),
        ).unwrap()
    });
    let env_a = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_rp_create_a").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("rust-a".to_string()),
            resources: profile.clone(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(config_a),
        })
        .await
        .unwrap()
        .environment;
    let env_b = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_rp_create_b").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id,
            name: Some("rust-b".to_string()),
            resources: profile,
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(rust_cfg),
        })
        .await
        .unwrap()
        .environment;

    let dep_a = &env_a.rust.as_ref().unwrap().dependency_reuse;
    let cc_a_init = &env_a.rust.as_ref().unwrap().compiler_cache;
    assert_eq!(dep_a.reused_crates, 2);
    assert_eq!(dep_a.registry_crates, 1);
    assert_eq!(dep_a.git_crates, 1);
    assert_eq!(dep_a.fetched_crates, 0);
    assert_eq!(dep_a.unpacked_in_guest, 0);
    assert!(dep_a.immutable_mount_verified);
    assert!(!cc_a_init.enabled);
    assert_eq!(cc_a_init.hits, 0);

    client
        .start_environment(OperationId::parse("op_rp_start_a").unwrap(), env_a.env_id.clone())
        .await
        .unwrap();
    client
        .start_environment(OperationId::parse("op_rp_start_b").unwrap(), env_b.env_id.clone())
        .await
        .unwrap();

    // 3. Verify identical internal paths, clean offline env, and empty private targets.
    for env_id in [&env_a.env_id, &env_b.env_id] {
        let check = runtime
            .exec_in_environment(
                env_id,
                &[
                    "/bin/sh",
                    "-c",
                    "set -e; printf '%s|%s|%s|%s|%s|%s|%s\n' \"$PWD\" \"$CARGO_HOME\" \"$CARGO_TARGET_DIR\" \"$RUSTUP_HOME\" \"$MITIBOX_RUST_DEPS_DIR\" \"$CARGO_NET_OFFLINE\" \"$(ls -A /data/cargo-target | wc -l)\"; cat /proc/net/dev",
                ],
            )
            .unwrap();
        assert_eq!(check.exit_code, 0, "stderr: {}", check.stderr);
        let expected_line = format!(
            "{CONTAINER_RUST_WORKSPACE_DIR}|{CONTAINER_RUST_CARGO_HOME}|{CONTAINER_RUST_TARGET_DIR}|{CONTAINER_RUSTUP_HOME}|{CONTAINER_RUST_DEPS_DIR}|true|0"
        );
        assert!(
            check.stdout.contains(&expected_line),
            "unexpected internal paths in {}: {}",
            env_id,
            check.stdout
        );
        assert!(!check.stdout.contains("eth0:"));

        let env_dump = runtime.exec_in_environment(env_id, &["env"]).unwrap();
        assert!(!env_dump.stdout.contains("DECOY_HOST_SECRET"));
        assert!(!env_dump.stdout.contains("SSH_AUTH_SOCK"));
    }

    // 4. First offline locked build in Env A and Env B (zero second fetch; fresh private targets).
    let build_a1 = runtime
        .exec_in_environment(
            &env_a.env_id,
            &["cargo", "build", "--offline", "--locked", "--message-format=json"],
        )
        .unwrap();
    assert_eq!(
        build_a1.exit_code, 0,
        "env A build failed:\nstdout={}\nstderr={}",
        build_a1.stdout, build_a1.stderr
    );
    let comp_a1 = parse_cargo_json_build_report(&build_a1.stdout);
    assert!(!comp_a1.enabled && comp_a1.hits == 0);
    assert!(comp_a1.compiled_fresh >= 3, "expected >=3 crates compiled in fresh target: {comp_a1:?}");
    assert_eq!(comp_a1.target_fresh, 0);

    let build_b1 = runtime
        .exec_in_environment(
            &env_b.env_id,
            &["cargo", "build", "--offline", "--locked", "--message-format=json"],
        )
        .unwrap();
    assert_eq!(
        build_b1.exit_code, 0,
        "env B build failed:\nstdout={}\nstderr={}",
        build_b1.stdout, build_b1.stderr
    );
    let comp_b1 = parse_cargo_json_build_report(&build_b1.stdout);
    assert!(!comp_b1.enabled && comp_b1.hits == 0);
    assert!(comp_b1.compiled_fresh >= 3);
    assert_eq!(comp_b1.target_fresh, 0);

    // Repeat unchanged build in Env A shows target-local freshness (distinct from compiler cache hits).
    let build_a_repeat = runtime
        .exec_in_environment(
            &env_a.env_id,
            &["cargo", "build", "--offline", "--locked", "--message-format=json"],
        )
        .unwrap();
    assert_eq!(build_a_repeat.exit_code, 0);
    let comp_a_repeat = parse_cargo_json_build_report(&build_a_repeat.stdout);
    assert!(!comp_a_repeat.enabled && comp_a_repeat.hits == 0);
    assert_eq!(comp_a_repeat.compiled_fresh, 0);
    assert!(comp_a_repeat.target_fresh >= 3);

    println!(
        "REPORT dependency_reuse: bundle={} reused={} (registry={}, git={}) fetched={} unpacked_in_guest={} immutable_bytes={}",
        dep_a.bundle_id,
        dep_a.reused_crates,
        dep_a.registry_crates,
        dep_a.git_crates,
        dep_a.fetched_crates,
        dep_a.unpacked_in_guest,
        dep_a.immutable_store_bytes
    );
    println!("REPORT compiler_cache env_a_first: {comp_a1:?}");
    println!("REPORT compiler_cache env_b_first: {comp_b1:?}");
    println!("REPORT compiler_cache env_a_repeat: {comp_a_repeat:?}");

    // 5. Edit Env A and Env B independently and verify separate binaries.
    runtime
        .exec_in_environment(
            &env_a.env_id,
            &[
                "/bin/sh",
                "-c",
                "printf 'fn main() { println!(\"A: {} {}\", reg_greeting::greet(), git_stamp::stamp()); }\\n' > /workspace/src/main.rs && cargo build --offline --locked",
            ],
        )
        .unwrap();
    runtime
        .exec_in_environment(
            &env_b.env_id,
            &[
                "/bin/sh",
                "-c",
                "printf 'fn main() { println!(\"B: {} {}\", reg_greeting::greet(), git_stamp::stamp()); }\\n' > /workspace/src/main.rs && cargo build --offline --locked",
            ],
        )
        .unwrap();

    let run_a = runtime
        .exec_in_environment(&env_a.env_id, &["/data/cargo-target/debug/demo-rust-app"])
        .unwrap();
    let run_b = runtime
        .exec_in_environment(&env_b.env_id, &["/data/cargo-target/debug/demo-rust-app"])
        .unwrap();
    assert_eq!(run_a.exit_code, 0, "run_a stderr: {}", run_a.stderr);
    assert_eq!(run_b.exit_code, 0, "run_b stderr: {}", run_b.stderr);
    assert_eq!(run_a.stdout.trim(), "A: reg-ok git-v1");
    assert_eq!(run_b.stdout.trim(), "B: reg-ok git-v1");

    // Cleanup.
    let dir_a = runtime.private_env_dir_for_tests(&env_a.env_id).unwrap();
    let dir_b = runtime.private_env_dir_for_tests(&env_b.env_id).unwrap();
    client
        .stop_environment(OperationId::parse("op_rp_stop_a").unwrap(), env_a.env_id.clone(), Some(RunGeneration::new(1)))
        .await
        .unwrap();
    client
        .stop_environment(OperationId::parse("op_rp_stop_b").unwrap(), env_b.env_id.clone(), Some(RunGeneration::new(1)))
        .await
        .unwrap();
    let mut generation_a = RunGeneration::new(1);
    if let Some(dir) = forge_dir {
        let resumed = client.resume_environment(
            OperationId::parse("op_forge_resume").unwrap(), env_a.env_id.clone(),
        ).await.unwrap().environment;
        generation_a = resumed.run_generation;
        let backend = resumed.rust.unwrap().backend.unwrap();
        assert_eq!(backend.active, mitibox_protocol::RustBuildBackend::Forge);
        assert!(!backend.llvm_fallback);
        let check = runtime.exec_in_environment(&env_a.env_id, &["/bin/sh", "-ec", r#"
            test "$(command -v cargo)" = /mitibox/rust/forge/cargo
            test -d /data/forge/store
            test -z "${RUSTC_WRAPPER:-}"
            cargo build --offline --locked
            /data/cargo-target/debug/demo-rust-app
        "#]).unwrap();
        assert_eq!(check.exit_code, 0, "{}", check.stderr);
        assert_eq!(check.stdout.trim(), "A: reg-ok git-v1");
        client.stop_environment(
            OperationId::parse("op_forge_stop").unwrap(), env_a.env_id.clone(), Some(generation_a),
        ).await.unwrap();
        remove_readonly_tree(&dir).unwrap();
    }
    client
        .delete_environment(OperationId::parse("op_rp_del_a").unwrap(), env_a.env_id.clone(), env_a.env_id.clone(), Some(generation_a))
        .await
        .unwrap();
    client
        .delete_environment(OperationId::parse("op_rp_del_b").unwrap(), env_b.env_id.clone(), env_b.env_id.clone(), Some(RunGeneration::new(1)))
        .await
        .unwrap();

    daemon.shutdown().await;
    assert_no_orphan_containers(env_a.env_id.as_str());
    assert_no_orphan_containers(env_b.env_id.as_str());
    assert_not_mounted(&dir_a.join("mnt"));
    assert_not_mounted(&dir_b.join("mnt"));
    remove_readonly_tree(&prepared.bundle_dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires local rootless Podman and staged pinned Rust profile image"]
async fn rust_env_blocks_dependency_mutation_enforces_lockfile_change_denies_unrelated_project_and_rejects_corrupt_bundle()
{
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_dir(tmp.path(), "state");
    let sock_path = tmp.path().join("sock/mitiboxd.sock");

    let node_image = resolve_image_pinned("MITIBOX_TEST_IMAGE", "localhost/mitibox-node-shell:v1");
    let rust_image =
        resolve_image_pinned("MITIBOX_TEST_RUST_IMAGE", "localhost/mitibox-rust-shell:v1");
    let rust_img_id = resolve_local_image_id(&rust_image);
    let image_tc = probe_rust_image_toolchain(Path::new("podman"), &rust_img_id).unwrap();
    let tc_record = image_tc.to_record(None).unwrap();

    let fx = create_locked_fixture_project();
    fs::remove_dir_all(fx.proj_dir.join(".cargo")).unwrap();
    let project_id = ProjectId::parse("demo-rust-app").unwrap();
    let boundary = TrustBoundaryId::parse("local-trusted").unwrap();

    let prepared = prepare_rust_dependency_bundle(&PrepareRustDepsRequest {
        state_dir: state_dir.clone(),
        source_dir: fx.proj_dir.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        image: rust_image.clone(),
        expected_toolchain: tc_record,
        local_registry_dir: Some(fx.reg_dir.clone()),
        allow_network: false,
        cargo_bin: Some(fx.cargo_bin.clone()),
        git_bin: None,
    })
    .unwrap();

    let policy =
        RustDependencyPolicy::with_allowed_projects(boundary.clone(), [project_id.clone()]);
    let mut config = make_podman_config(&state_dir, node_image, rust_image.clone(), policy.clone());
    config.trusted_dev_projects.insert(project_id.clone());
    let runtime = Arc::new(PodmanRuntime::new(config).unwrap());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), runtime.clone())
        .await
        .unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();

    let (archive, _) =
        pack_directory_snapshot(&fx.proj_dir, &client.server_hello().limits.snapshot).unwrap();
    let snap = client
        .import_snapshot(
            OperationId::parse("op_rm_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();

    let profile = ResourceProfile {
        cpu_millicores: 1000,
        memory_mib: 512,
        pids_max: 64,
        writable_disk_mib: 256,
        ..ResourceProfile::default()
    };
    let ok_cfg = RustEnvironmentConfig {
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        dep_bundle_id: Some(prepared.manifest.bundle_id.clone()),
        toolchain: None,
        target: None,
        backend: Default::default(),
        compiler_cache: RustCompilerCacheMode::Off,
        warm_seed: None,
    };

    // 1. Missing offline inputs fail without enabling networking.
    let miss_err = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_rm_missing").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("miss".to_string()),
            resources: profile.clone(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(RustEnvironmentConfig {
                project_id: project_id.clone(),
                trust_boundary: boundary.clone(),
                dep_bundle_id: Some(RustDepBundleId::parse("rdep_1111111111111111").unwrap()),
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
        }
        other => panic!("expected NotFound, got {other:?}"),
    }

    // 2. Unrelated project denial.
    let deny_err = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_rm_deny").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("deny".to_string()),
            resources: profile.clone(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(RustEnvironmentConfig {
                project_id: ProjectId::parse("unrelated-proj").unwrap(),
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

    // 3. Create-time lockfile change rejected.
    let changed_dir = tmp.path().join("changed-lock");
    fs::create_dir_all(changed_dir.join("src")).unwrap();
    fs::copy(fx.proj_dir.join("Cargo.toml"), changed_dir.join("Cargo.toml")).unwrap();
    fs::copy(fx.proj_dir.join("src/main.rs"), changed_dir.join("src/main.rs")).unwrap();
    fs::write(
        changed_dir.join("Cargo.lock"),
        format!(
            "{}\n[[package]]\nname = \"added_crate\"\nversion = \"0.9.0\"\nsource = \"registry+https://github.com/rust-lang/crates.io-index\"\nchecksum = \"{}\"\n",
            fx.lockfile,
            "b".repeat(64)
        ),
    )
    .unwrap();
    let (changed_arch, _) =
        pack_directory_snapshot(&changed_dir, &client.server_hello().limits.snapshot).unwrap();
    let changed_snap = client
        .import_snapshot(
            OperationId::parse("op_rm_snap_chg").unwrap(),
            SnapshotFormat::UstarV1,
            &changed_arch,
        )
        .await
        .unwrap();
    let lock_err = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_rm_lock").unwrap(),
            snapshot_id: changed_snap.snapshot.snapshot_id,
            name: Some("lock-chg".to_string()),
            resources: profile.clone(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(ok_cfg.clone()),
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
        }
        other => panic!("expected lockfile_mismatch, got {other:?}"),
    }

    // 4. Start valid env and attempt mutation of immutable deps & /.cargo/config.toml + in-guest lockfile change.
    let create = CreateEnvironmentRequest {
        operation_id: OperationId::parse("op_rm_create_ok").unwrap(),
        snapshot_id: snap.snapshot.snapshot_id,
        name: Some("mut-test".to_string()),
        resources: profile,
        declared_services: vec![],
        profile: EnvironmentProfile::RustShell,
        rust: Some(ok_cfg.clone()),
    };
    let mut mismatched = create.clone();
    mismatched.rust.as_mut().unwrap().project_id = ProjectId::parse("different").unwrap();
    let refused = client
        .create_development_environment(mismatched, project_id.clone())
        .await;
    assert!(matches!(refused, Err(ClientError::Api(e))
        if e.details.get("reason").map(String::as_str) == Some("project_not_authorized")));
    let env = client
        .create_development_environment(create, project_id.clone())
        .await
        .unwrap()
        .environment;
    client
        .start_environment(OperationId::parse("op_rm_start_ok").unwrap(), env.env_id.clone())
        .await
        .unwrap();

    for cmd in [
        format!("echo hacked >> {CONTAINER_RUST_DEPS_DIR}/vendor/reg_greeting-0.1.0/src/lib.rs"),
        format!("touch {CONTAINER_RUST_DEPS_DIR}/newfile"),
        format!("echo bad >> {CONTAINER_RUST_CARGO_CONFIG_FILE}"),
    ] {
        let mut_res = runtime
            .exec_in_environment(&env.env_id, &["/bin/sh", "-c", &cmd])
            .unwrap();
        assert_ne!(mut_res.exit_code, 0, "expected mutation '{cmd}' to fail");
    }

    // Host bundle remains intact after attempted guest mutations.
    verify_rust_dep_bundle(
        &state_dir,
        &policy,
        rust_image.digest(),
        &image_tc,
        &ok_cfg,
        &fx.lockfile,
    )
    .unwrap();

    // In-guest lockfile change (adding unvendored dependency) fails offline and never enables networking.
    let in_guest_add = runtime
        .exec_in_environment(
            &env.env_id,
            &[
                "/bin/sh",
                "-c",
                "printf '\\nunvendored_pkg = \"=9.9.9\"\\n' >> /workspace/Cargo.toml && cargo build --offline",
            ],
        )
        .unwrap();
    assert_ne!(in_guest_add.exit_code, 0, "in-guest unvendored dep must fail offline");
    let in_guest_plain = runtime
        .exec_in_environment(&env.env_id, &["cargo", "build"])
        .unwrap();
    assert_ne!(in_guest_plain.exit_code, 0, "plain cargo build must also stay offline");

    let env_dir = runtime.private_env_dir_for_tests(&env.env_id).unwrap();
    client
        .stop_environment(OperationId::parse("op_rm_stop").unwrap(), env.env_id.clone(), Some(RunGeneration::new(1)))
        .await
        .unwrap();

    // 5. Corrupt a vendored file on disk and verify restart is rejected before launching container.
    let victim = prepared
        .bundle_dir
        .join("readonly/vendor/reg_greeting-0.1.0/src/lib.rs");
    fs::set_permissions(victim.parent().unwrap(), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&victim, "pub fn greet() -> &'static str { \"TAMPERED\" }\n").unwrap();
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(victim.parent().unwrap(), fs::Permissions::from_mode(0o500)).unwrap();

    let corrupt_start = client
        .start_environment(OperationId::parse("op_rm_start_corrupt").unwrap(), env.env_id.clone())
        .await
        .unwrap_err();
    match corrupt_start {
        ClientError::Api(api) => {
            assert_eq!(api.code, ErrorCode::Conflict);
            assert_eq!(
                api.details.get("reason").map(String::as_str),
                Some("corrupt_dependency_bundle")
            );
        }
        other => panic!("expected corrupt_dependency_bundle, got {other:?}"),
    }

    client
        .delete_environment(OperationId::parse("op_rm_del").unwrap(), env.env_id.clone(), env.env_id.clone(), Some(RunGeneration::new(1)))
        .await
        .unwrap();
    daemon.shutdown().await;
    assert_no_orphan_containers(env.env_id.as_str());
    assert_not_mounted(&env_dir.join("mnt"));
    remove_readonly_tree(&prepared.bundle_dir).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires local rootless Podman and staged pinned Rust profile image"]
async fn rust_env_retains_cpu_memory_pids_and_writable_disk_limits_without_altering_node_profile() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_dir(tmp.path(), "state");
    let sock_path = tmp.path().join("sock/mitiboxd.sock");

    let node_image = resolve_image_pinned("MITIBOX_TEST_IMAGE", "localhost/mitibox-node-shell:v1");
    let rust_image =
        resolve_image_pinned("MITIBOX_TEST_RUST_IMAGE", "localhost/mitibox-rust-shell:v1");
    let rust_img_id = resolve_local_image_id(&rust_image);
    let image_tc = probe_rust_image_toolchain(Path::new("podman"), &rust_img_id).unwrap();
    let tc_record = image_tc.to_record(None).unwrap();

    let fx = create_locked_fixture_project();
    fs::remove_dir_all(fx.proj_dir.join(".cargo")).unwrap();
    let project_id = ProjectId::parse("demo-rust-app").unwrap();
    let boundary = TrustBoundaryId::parse("local-trusted").unwrap();
    let prepared = prepare_rust_dependency_bundle(&PrepareRustDepsRequest {
        state_dir: state_dir.clone(),
        source_dir: fx.proj_dir.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        image: rust_image.clone(),
        expected_toolchain: tc_record,
        local_registry_dir: Some(fx.reg_dir.clone()),
        allow_network: false,
        cargo_bin: Some(fx.cargo_bin.clone()),
        git_bin: None,
    })
    .unwrap();

    let policy = RustDependencyPolicy::with_allowed_projects(boundary.clone(), [project_id.clone()]);
    let runtime = Arc::new(
        PodmanRuntime::new(make_podman_config(&state_dir, node_image, rust_image, policy)).unwrap(),
    );
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), runtime.clone())
        .await
        .unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();

    // 1. Rust environment enforces CPU, memory, PIDs, read-only /, and combined persistent quota.
    let (rust_arch, _) =
        pack_directory_snapshot(&fx.proj_dir, &client.server_hello().limits.snapshot).unwrap();
    let rust_snap = client
        .import_snapshot(OperationId::parse("op_rb_rsnap").unwrap(), SnapshotFormat::UstarV1, &rust_arch)
        .await
        .unwrap();
    // writable_disk_mib=64 -> run=2, shm=4, tmp=8, persistent=50 MiB.
    let rust_env = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_rb_rcreate").unwrap(),
            snapshot_id: rust_snap.snapshot.snapshot_id,
            name: Some("rust-budget".to_string()),
            resources: ResourceProfile {
                cpu_millicores: 250,
                memory_mib: 128,
                pids_max: 32,
                writable_disk_mib: 64,
                ..ResourceProfile::default()
            },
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
        .unwrap()
        .environment;
    client
        .start_environment(OperationId::parse("op_rb_rstart").unwrap(), rust_env.env_id.clone())
        .await
        .unwrap();

    let caps = runtime
        .exec_in_environment(
            &rust_env.env_id,
            &[
                "/bin/sh",
                "-c",
                "cat /sys/fs/cgroup/cpu.max; cat /sys/fs/cgroup/memory.max; cat /sys/fs/cgroup/pids.max",
            ],
        )
        .unwrap();
    assert_eq!(caps.exit_code, 0);
    let lines: Vec<&str> = caps.stdout.lines().map(str::trim).collect();
    assert_eq!(lines[0], "25000 100000");
    assert_eq!(lines[1], "134217728");
    assert_eq!(lines[2], "32");

    let quota_check = runtime
        .exec_in_environment(
            &rust_env.env_id,
            &[
                "/bin/sh",
                "-c",
                "dd if=/dev/zero of=/home/mitibox/.cargo/a.bin bs=1M count=25 && dd if=/dev/zero of=/data/cargo-target/b.bin bs=1M count=20 && dd if=/dev/zero of=/workspace/c.bin bs=1M count=10",
            ],
        )
        .unwrap();
    assert_ne!(
        quota_check.exit_code, 0,
        "combined writable quota across /workspace, /home/mitibox/.cargo, /data/cargo-target must reject 55 MiB in 50 MiB cap"
    );

    // 2. Default Node profile continues running cleanly on the same PodmanRuntime unchanged.
    let node_example = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("examples/offline-node-web");
    let (node_arch, _) =
        pack_directory_snapshot(&node_example, &client.server_hello().limits.snapshot).unwrap();
    let node_snap = client
        .import_snapshot(OperationId::parse("op_rb_nsnap").unwrap(), SnapshotFormat::UstarV1, &node_arch)
        .await
        .unwrap();
    let node_env = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_rb_ncreate").unwrap(),
            snapshot_id: node_snap.snapshot.snapshot_id,
            name: Some("node-unchanged".to_string()),
            resources: ResourceProfile {
                writable_disk_mib: 64,
                ..ResourceProfile::default()
            },
            declared_services: vec![],
            profile: EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    assert_eq!(node_env.profile, EnvironmentProfile::NodeShell);
    assert!(node_env.rust.is_none());
    let started_node = client
        .start_environment(OperationId::parse("op_rb_nstart").unwrap(), node_env.env_id.clone())
        .await
        .unwrap()
        .environment;
    assert_eq!(started_node.state, EnvironmentState::Running);

    let node_check = runtime
        .exec_in_environment(&node_env.env_id, &["node", "--version"])
        .unwrap();
    assert_eq!(node_check.exit_code, 0);

    let rust_dir = runtime.private_env_dir_for_tests(&rust_env.env_id).unwrap();
    let node_dir = runtime.private_env_dir_for_tests(&node_env.env_id).unwrap();
    client
        .stop_environment(OperationId::parse("op_rb_rstop").unwrap(), rust_env.env_id.clone(), Some(RunGeneration::new(1)))
        .await
        .unwrap();
    client
        .stop_environment(OperationId::parse("op_rb_nstop").unwrap(), node_env.env_id.clone(), Some(RunGeneration::new(1)))
        .await
        .unwrap();
    client
        .delete_environment(OperationId::parse("op_rb_rdel").unwrap(), rust_env.env_id.clone(), rust_env.env_id.clone(), Some(RunGeneration::new(1)))
        .await
        .unwrap();
    client
        .delete_environment(OperationId::parse("op_rb_ndel").unwrap(), node_env.env_id.clone(), node_env.env_id.clone(), Some(RunGeneration::new(1)))
        .await
        .unwrap();
    daemon.shutdown().await;
    assert_no_orphan_containers(rust_env.env_id.as_str());
    assert_no_orphan_containers(node_env.env_id.as_str());
    assert_not_mounted(&rust_dir.join("mnt"));
    assert_not_mounted(&node_dir.join("mnt"));
    remove_readonly_tree(&prepared.bundle_dir).unwrap();
}
