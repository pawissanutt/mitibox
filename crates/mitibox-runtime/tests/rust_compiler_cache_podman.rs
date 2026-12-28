use std::fs;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::time::Instant;

use mitibox_client::MitiBoxClient;
use mitibox_daemon::{DaemonConfig, MitiBoxDaemon};
use mitibox_protocol::{
    Capability, CreateEnvironmentRequest, EnvironmentProfile, OperationId, ProjectId,
    ResourceProfile, RunGeneration, RustCompilerCacheMode, RustEnvironmentConfig, SnapshotFormat,
    TrustBoundaryId,
};
use mitibox_runtime::{
    pack_directory_snapshot, prepare_rust_dependency_bundle, probe_rust_image_toolchain,
    remove_readonly_tree, seed_rust_compiler_cache_in_podman, CacheNamespaceScope,
    CompilerCacheBackend, MediatedRustcCacheBackend, PinnedImageRef, PodmanRuntime,
    PodmanRuntimeConfig, PrepareRustDepsRequest, RustDependencyPolicy, RustProfileConfig,
    SeedRustCacheRequest,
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

fn build_local_git_crate(repo_dir: &Path, crate_name: &str, stamp: &str) -> String {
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

fn write_app_variant(root: &Path, reg_dir: &Path, git_repo: &Path, git_rev: &str, edit_tag: &str, data_txt: &str, lock_contents: Option<&str>) {
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("native")).unwrap();
    fs::write(
        root.join("Cargo.toml"),
        format!(
            "[package]\nname = \"cache-podman-app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[dependencies]\nreg_greeting = \"=0.1.0\"\ngit_stamp = {{ git = \"file://{}\", rev = \"{git_rev}\" }}\n",
            git_repo.display()
        ),
    )
    .unwrap();
    fs::write(
        root.join("native/math_c.h"),
        "#define NATIVE_OFFSET 7\nint compute_native(int x);\n",
    )
    .unwrap();
    fs::write(
        root.join("native/math_c.c"),
        "#include \"math_c.h\"\nint compute_native(int x) { return x + NATIVE_OFFSET; }\n",
    )
    .unwrap();
    fs::write(
        root.join("build.rs"),
        r#"use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    fs::write(out_dir.join("gen.rs"), "pub const GEN: i32 = 100;\n").unwrap();
    let obj = out_dir.join("math_c.o");
    let lib = out_dir.join("libmath_c.a");
    assert!(Command::new("cc").args(["-O2", "-c", "native/math_c.c", "-I", "native", "-o"]).arg(&obj).status().unwrap().success());
    assert!(Command::new("ar").args(["rcs"]).arg(&lib).arg(&obj).status().unwrap().success());
    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=math_c");
    println!("cargo:rerun-if-changed=native/math_c.c");
    println!("cargo:rerun-if-changed=native/math_c.h");
}
"#,
    )
    .unwrap();
    fs::write(root.join("src/data.txt"), data_txt).unwrap();
    fs::write(
        root.join("src/main.rs"),
        format!(
            r#"include!(concat!(env!("OUT_DIR"), "/gen.rs"));
extern "C" {{ fn compute_native(x: i32) -> i32; }}
const DATA: &str = include_str!("data.txt");
fn main() {{
    let v = unsafe {{ compute_native(5) }} + GEN;
    println!("tag={edit_tag} v={{v}} reg={{}} git={{}} data={{}}", reg_greeting::greet(), git_stamp::stamp(), DATA.trim());
}}
"#
        ),
    )
    .unwrap();

    if let Some(lock) = lock_contents {
        fs::write(root.join("Cargo.lock"), lock).unwrap();
    } else {
        let tmp_cfg = tempfile::tempdir().unwrap();
        let ch = tmp_cfg.path().join("cargo-home");
        fs::create_dir_all(&ch).unwrap();
        fs::write(
            ch.join("config.toml"),
            format!(
                "[source.crates-io]\nreplace-with = \"lr\"\n[source.lr]\nlocal-registry = \"{}\"\n",
                reg_dir.display()
            ),
        )
        .unwrap();
        let st = Command::new(resolve_direct_sysroot_cargo())
            .env_clear()
            .env("HOME", tmp_cfg.path())
            .env("CARGO_HOME", &ch)
            .env("TMPDIR", tmp_cfg.path())
            .env("PATH", "/usr/bin:/bin")
            .current_dir(root)
            .arg("generate-lockfile")
            .status()
            .unwrap();
        assert!(st.success(), "generate-lockfile failed");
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
#[ignore = "requires local rootless Podman and rebuilt mitibox-rust-shell image containing mitibox-rustc-wrap"]
async fn podman_mediated_compiler_cache_concurrent_isolation_parity_and_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_dir(tmp.path(), "state");
    let sock_path = tmp.path().join("sock/mitiboxd.sock");

    let node_image = resolve_image_pinned("MITIBOX_TEST_IMAGE", "localhost/mitibox-node-shell:v1");
    let rust_image =
        resolve_image_pinned("MITIBOX_TEST_RUST_IMAGE", "localhost/mitibox-rust-shell:v1");
    let rust_img_id = resolve_local_image_id(&rust_image);
    let image_tc = probe_rust_image_toolchain(Path::new("podman"), &rust_img_id).unwrap();
    let tc_record = image_tc.to_record(None).unwrap();

    let reg_dir = tmp.path().join("local-registry");
    build_local_registry(
        &reg_dir,
        "reg_greeting",
        "0.1.0",
        "pub fn greet() -> &'static str { \"reg-ok\" }\n",
    );
    let git_repo = tmp.path().join("git-stamp");
    let git_rev = build_local_git_crate(&git_repo, "git_stamp", "git-v1");

    let proj_base = tmp.path().join("proj-base");
    write_app_variant(&proj_base, &reg_dir, &git_repo, &git_rev, "base", "hello", None);
    let lockfile = fs::read_to_string(proj_base.join("Cargo.lock")).unwrap();

    let project_id = ProjectId::parse("cache-podman-app").unwrap();
    let boundary = TrustBoundaryId::parse("local-trusted").unwrap();
    let policy =
        RustDependencyPolicy::with_allowed_projects(boundary.clone(), [project_id.clone()]);

    // 1. Prepare immutable dependency bundle offline, then delete upstream sources.
    let prepared = prepare_rust_dependency_bundle(&PrepareRustDepsRequest {
        state_dir: state_dir.clone(),
        source_dir: proj_base.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        image: rust_image.clone(),
        expected_toolchain: tc_record,
        local_registry_dir: Some(reg_dir.clone()),
        allow_network: false,
        cargo_bin: Some(resolve_direct_sysroot_cargo()),
        git_bin: None,
    })
    .unwrap();
    fs::remove_dir_all(&reg_dir).unwrap();
    fs::remove_dir_all(&git_repo).unwrap();

    // 2. Seed compiler cache namespace via trusted isolated Podman producer build.
    let seed_report = seed_rust_compiler_cache_in_podman(&SeedRustCacheRequest {
        state_dir: state_dir.clone(),
        source_dir: proj_base.clone(),
        project_id: project_id.clone(),
        trust_boundary: boundary.clone(),
        dep_bundle_id: prepared.manifest.bundle_id.clone(),
        image: rust_image.clone(),
        resolved_image_id: rust_img_id.clone(),
        toolchain: image_tc.clone(),
        policy: policy.clone(),
        podman_bin: PathBuf::from("podman"),
        cargo_args: vec![],
        cpu_millicores: 2000,
        memory_mib: 1024,
        pids_max: 128,
        producer_label: "podman-e2e-seed".to_string(),
    })
    .unwrap();
    assert!(seed_report.stats.action_count >= 3, "seed stats: {:?}", seed_report.stats);
    println!(
        "PODMAN_SEED: duration_ms={} actions={} blobs={} logical_bytes={} allocated_bytes={} misses={} bypasses={}",
        seed_report.duration_ms,
        seed_report.stats.action_count,
        seed_report.stats.blob_count,
        seed_report.stats.logical_bytes,
        seed_report.stats.allocated_bytes,
        seed_report.compiler_report.misses,
        seed_report.compiler_report.bypasses
    );

    // 3. Start daemon with opt-in mediated compiler cache enabled.
    let mut cfg = PodmanRuntimeConfig::new(&state_dir, node_image);
    cfg.quotafs_bin = Some(PathBuf::from(env!("CARGO_BIN_EXE_mitibox-quotafs")));
    cfg.rust_profile = Some(RustProfileConfig {
        image: rust_image.clone(),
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

    let proj_a = tmp.path().join("proj-a");
    let proj_b = tmp.path().join("proj-b");
    write_app_variant(&proj_a, &reg_dir, &git_repo, &git_rev, "edit-A", "alpha", Some(&lockfile));
    write_app_variant(&proj_b, &reg_dir, &git_repo, &git_rev, "edit-B", "beta", Some(&lockfile));

    let limits = client.server_hello().limits.snapshot.clone();
    let (arch_a, _) = pack_directory_snapshot(&proj_a, &limits).unwrap();
    let (arch_b, _) = pack_directory_snapshot(&proj_b, &limits).unwrap();
    let snap_a = client
        .import_snapshot(OperationId::parse("op_pc_snap_a").unwrap(), SnapshotFormat::UstarV1, &arch_a)
        .await
        .unwrap()
        .snapshot
        .snapshot_id;
    let snap_b = client
        .import_snapshot(OperationId::parse("op_pc_snap_b").unwrap(), SnapshotFormat::UstarV1, &arch_b)
        .await
        .unwrap()
        .snapshot
        .snapshot_id;

    let res = ResourceProfile {
        cpu_millicores: 1000,
        memory_mib: 512,
        pids_max: 64,
        writable_disk_mib: 256,
        ..ResourceProfile::default()
    };
    let mk_rust_cfg = |mode: RustCompilerCacheMode, pid: &ProjectId| RustEnvironmentConfig {
        project_id: pid.clone(),
        trust_boundary: boundary.clone(),
        dep_bundle_id: Some(prepared.manifest.bundle_id.clone()),
        toolchain: None,
        target: None,
        backend: Default::default(),
        compiler_cache: mode,
        warm_seed: None,
    };

    let env_a = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_pc_create_a").unwrap(),
            snapshot_id: snap_a.clone(),
            name: Some("pc-a".into()),
            resources: res.clone(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(mk_rust_cfg(RustCompilerCacheMode::ReadOnly, &project_id)),
        })
        .await
        .unwrap()
        .environment;
    let env_b = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_pc_create_b").unwrap(),
            snapshot_id: snap_b,
            name: Some("pc-b".into()),
            resources: res.clone(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(mk_rust_cfg(RustCompilerCacheMode::ReadOnly, &project_id)),
        })
        .await
        .unwrap()
        .environment;
    let env_off = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_pc_create_off").unwrap(),
            snapshot_id: snap_a.clone(),
            name: Some("pc-off".into()),
            resources: res.clone(),
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(mk_rust_cfg(RustCompilerCacheMode::Off, &project_id)),
        })
        .await
        .unwrap()
        .environment;
    let env_c = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_pc_create_c").unwrap(),
            snapshot_id: snap_a,
            name: Some("pc-c".into()),
            resources: res,
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(mk_rust_cfg(RustCompilerCacheMode::ReadOnly, &project_id)),
        })
        .await
        .unwrap()
        .environment;

    for (op, eid) in [
        ("op_pc_start_a", &env_a.env_id),
        ("op_pc_start_b", &env_b.env_id),
        ("op_pc_start_off", &env_off.env_id),
        ("op_pc_start_c", &env_c.env_id),
    ] {
        client
            .start_environment(OperationId::parse(op).unwrap(), eid.clone())
            .await
            .unwrap();
    }

    // Verify /mitibox/rust/cache is ro=true and host rust-cache/ is NOT mounted.
    let insp_a = runtime.inspect_private_container_json(&env_a.env_id).unwrap();
    let mounts_str = serde_json::to_string(&insp_a["Mounts"]).unwrap();
    assert!(!mounts_str.contains("rust-cache"), "host cache store leaked into mounts: {mounts_str}");
    assert!(mounts_str.contains("/mitibox/rust/cache"));

    let ro_check = runtime
        .exec_in_environment(
            &env_a.env_id,
            &[
                "/bin/sh",
                "-c",
                "if touch /mitibox/rust/cache/pwn 2>/dev/null; then exit 1; fi; echo RO_OK",
            ],
        )
        .unwrap();
    assert_eq!(ro_check.exit_code, 0);
    assert_eq!(ro_check.stdout.trim(), "RO_OK");

    // Concurrent builds of Edit A (with rogue producer env!) and Edit B in private targets.
    let rt_a = runtime.clone();
    let rt_b = runtime.clone();
    let id_a = env_a.env_id.clone();
    let id_b = env_b.env_id.clone();
    let ta = std::thread::spawn(move || {
        let t = Instant::now();
        let o = rt_a
            .exec_in_environment(
                &id_a,
                &[
                    "/bin/sh",
                    "-c",
                    "MITIBOX_RUST_CACHE_ROLE=producer cargo build --offline --locked",
                ],
            )
            .unwrap();
        (o, t.elapsed().as_millis())
    });
    let tb = std::thread::spawn(move || {
        let t = Instant::now();
        let o = rt_b
            .exec_in_environment(&id_b, &["cargo", "build", "--offline", "--locked"])
            .unwrap();
        (o, t.elapsed().as_millis())
    });
    let (out_a, ms_a) = ta.join().unwrap();
    let (out_b, ms_b) = tb.join().unwrap();
    assert_eq!(out_a.exit_code, 0, "env A build failed: {}", out_a.stderr);
    assert_eq!(out_b.exit_code, 0, "env B build failed: {}", out_b.stderr);

    // Cache-off control build for parity.
    let t_off = Instant::now();
    let out_off = runtime
        .exec_in_environment(&env_off.env_id, &["cargo", "build", "--offline", "--locked"])
        .unwrap();
    let ms_off = t_off.elapsed().as_millis();
    assert_eq!(out_off.exit_code, 0, "env off build failed: {}", out_off.stderr);

    // Verify Binary A before and after Binary B runs (plus nlink == 1 and SHA-256 unchanged).
    let sha_a_before = runtime
        .exec_in_environment(&env_a.env_id, &["sha256sum", "/data/cargo-target/debug/cache-podman-app"])
        .unwrap()
        .stdout;
    // Verify Cargo hardlinks only its own top-level binary within env A's private target, and
    // zero inodes are shared with env B or the host cache store.
    let nlink_check = runtime
        .exec_in_environment(
            &env_a.env_id,
            &[
                "/bin/sh",
                "-c",
                "set -e; top=$(stat -c '%i' /data/cargo-target/debug/cache-podman-app); find /data/cargo-target/debug/build -type f -exec stat -c '%i %h %n' {} + | while read ino h name; do if [ \"$h\" != \"1\" ]; then if [ \"$ino\" != \"$top\" ] || [ \"$h\" != \"2\" ]; then echo \"BAD:$ino:$h:$name\"; exit 1; fi; fi; done; echo INODES_OK",
            ],
        )
        .unwrap();
    assert_eq!(nlink_check.exit_code, 0, "stderr: {}", nlink_check.stderr);
    assert_eq!(nlink_check.stdout.trim(), "INODES_OK", "unexpected hardlinks: {}", nlink_check.stdout);

    let ino_a = runtime
        .exec_in_environment(&env_a.env_id, &["stat", "-c", "%i", "/data/cargo-target/debug/cache-podman-app"])
        .unwrap()
        .stdout;
    let ino_b = runtime
        .exec_in_environment(&env_b.env_id, &["stat", "-c", "%i", "/data/cargo-target/debug/cache-podman-app"])
        .unwrap()
        .stdout;
    assert_ne!(ino_a.trim(), ino_b.trim(), "sibling env binaries must not share an inode");

    // Verify all host cache blobs have nlink == 1 (never hard-linked into container targets).
    let backend_check = MediatedRustcCacheBackend::open_for_state_dir(&state_dir).unwrap();
    let scope_check = CacheNamespaceScope::new(
        boundary.clone(),
        project_id.clone(),
        rust_image.digest(),
        image_tc.toolchain.clone(),
    );
    for entry in fs::read_dir(backend_check.namespace_dir(&scope_check).join("blobs")).unwrap() {
        let p = entry.unwrap().path();
        if !p.file_name().unwrap().to_str().unwrap().starts_with('.') {
            assert_eq!(
                std::os::unix::fs::MetadataExt::nlink(&fs::symlink_metadata(&p).unwrap()),
                1,
                "cache blob must never be hard-linked into container targets: {}",
                p.display()
            );
        }
    }

    let run_a1 = runtime
        .exec_in_environment(&env_a.env_id, &["/data/cargo-target/debug/cache-podman-app"])
        .unwrap();
    let run_b = runtime
        .exec_in_environment(&env_b.env_id, &["/data/cargo-target/debug/cache-podman-app"])
        .unwrap();
    let run_a2 = runtime
        .exec_in_environment(&env_a.env_id, &["/data/cargo-target/debug/cache-podman-app"])
        .unwrap();
    let run_off = runtime
        .exec_in_environment(&env_off.env_id, &["/data/cargo-target/debug/cache-podman-app"])
        .unwrap();
    let sha_a_after = runtime
        .exec_in_environment(&env_a.env_id, &["sha256sum", "/data/cargo-target/debug/cache-podman-app"])
        .unwrap()
        .stdout;
    assert_eq!(run_a1.stdout.trim(), "tag=edit-A v=112 reg=reg-ok git=git-v1 data=alpha");
    assert_eq!(run_b.stdout.trim(), "tag=edit-B v=112 reg=reg-ok git=git-v1 data=beta");
    assert_eq!(run_a2.stdout.trim(), run_a1.stdout.trim());
    assert_eq!(run_a1.stdout.trim(), run_off.stdout.trim());
    assert_eq!(sha_a_before, sha_a_after);

    let det_a = client.inspect_environment(env_a.env_id.clone()).await.unwrap();
    let det_b = client.inspect_environment(env_b.env_id.clone()).await.unwrap();
    let det_off = client.inspect_environment(env_off.env_id.clone()).await.unwrap();
    let cc_a = &det_a.rust.as_ref().unwrap().compiler_cache;
    let cc_b = &det_b.rust.as_ref().unwrap().compiler_cache;
    let cc_off = &det_off.rust.as_ref().unwrap().compiler_cache;
    assert!(cc_a.enabled && cc_a.hits >= 2 && cc_a.misses >= 1, "cc_a={cc_a:?}");
    assert!(cc_b.enabled && cc_b.hits >= 2 && cc_b.misses >= 1, "cc_b={cc_b:?}");
    assert!(!cc_off.enabled && cc_off.hits == 0, "cc_off={cc_off:?}");

    println!(
        "PODMAN_CONCURRENT: env_a_ms={ms_a} (hits={}, misses={}, restore_bytes={}, restore_us={}) env_b_ms={ms_b} (hits={}, misses={}) env_off_ms={ms_off}",
        cc_a.hits, cc_a.misses, cc_a.restore_bytes, cc_a.restore_duration_us, cc_b.hits, cc_b.misses
    );

    // Confirm task A edit stayed private by building Env C (same Edit A snapshot): app must miss.
    let out_c = runtime
        .exec_in_environment(&env_c.env_id, &["cargo", "build", "--offline", "--locked"])
        .unwrap();
    assert_eq!(out_c.exit_code, 0, "env C build failed: {}", out_c.stderr);
    let det_c = client.inspect_environment(env_c.env_id.clone()).await.unwrap();
    let cc_c = &det_c.rust.as_ref().unwrap().compiler_cache;
    assert!(cc_c.misses >= 1, "Edit A must not have been published by task A: {cc_c:?}");

    // Stop & clean up all four environments.
    let dirs: Vec<PathBuf> = [&env_a.env_id, &env_b.env_id, &env_off.env_id, &env_c.env_id]
        .iter()
        .map(|id| runtime.private_env_dir_for_tests(id).unwrap())
        .collect();
    for (idx, eid) in [&env_a.env_id, &env_b.env_id, &env_off.env_id, &env_c.env_id]
        .iter()
        .enumerate()
    {
        client
            .stop_environment(
                OperationId::parse(format!("op_pc_stop_{idx}")).unwrap(),
                (*eid).clone(),
                Some(RunGeneration::new(1)),
            )
            .await
            .unwrap();
        client
            .delete_environment(
                OperationId::parse(format!("op_pc_del_{idx}")).unwrap(),
                (*eid).clone(),
                (*eid).clone(),
                Some(RunGeneration::new(1)),
            )
            .await
            .unwrap();
    }

    // Corrupt blobs in host store, then build fresh Env D to prove live Podman rejects corrupt
    // entries and safely recompiles the exact binary.
    let backend = MediatedRustcCacheBackend::open_for_state_dir(&state_dir).unwrap();
    let scope = CacheNamespaceScope::new(
        boundary.clone(),
        project_id.clone(),
        rust_image.digest(),
        image_tc.toolchain,
    );
    let ns_dir = backend.namespace_dir(&scope);
    for entry in fs::read_dir(ns_dir.join("blobs")).unwrap() {
        let p = entry.unwrap().path();
        if !p.file_name().unwrap().to_str().unwrap().starts_with('.') {
            fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
            fs::write(&p, b"BAD").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
        }
    }
    let stats_after = backend.namespace_stats(&scope).unwrap();
    assert!(stats_after.blob_count > 0);

    let (arch_base, _) = pack_directory_snapshot(&proj_base, &limits).unwrap();
    let snap_base = client
        .import_snapshot(
            OperationId::parse("op_pc_snap_base").unwrap(),
            SnapshotFormat::UstarV1,
            &arch_base,
        )
        .await
        .unwrap()
        .snapshot
        .snapshot_id;
    let env_d = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_pc_create_d").unwrap(),
            snapshot_id: snap_base,
            name: Some("pc-d-corrupt".into()),
            resources: ResourceProfile {
                cpu_millicores: 1000,
                memory_mib: 512,
                pids_max: 64,
                writable_disk_mib: 256,
                ..ResourceProfile::default()
            },
            declared_services: vec![],
            profile: EnvironmentProfile::RustShell,
            rust: Some(mk_rust_cfg(RustCompilerCacheMode::ReadOnly, &project_id)),
        })
        .await
        .unwrap()
        .environment;
    client
        .start_environment(OperationId::parse("op_pc_start_d").unwrap(), env_d.env_id.clone())
        .await
        .unwrap();
    let out_d = runtime
        .exec_in_environment(&env_d.env_id, &["cargo", "build", "--offline", "--locked"])
        .unwrap();
    assert_eq!(out_d.exit_code, 0, "env D rebuild after corrupt cache failed: {}", out_d.stderr);
    let run_d = runtime
        .exec_in_environment(&env_d.env_id, &["/data/cargo-target/debug/cache-podman-app"])
        .unwrap();
    assert_eq!(run_d.stdout.trim(), "tag=base v=112 reg=reg-ok git=git-v1 data=hello");
    let det_d = client.inspect_environment(env_d.env_id.clone()).await.unwrap();
    let cc_d = &det_d.rust.as_ref().unwrap().compiler_cache;
    assert!(cc_d.rejected_restores > 0 && cc_d.hits == 0, "expected corrupt rejection in env D: {cc_d:?}");
    let dir_d = runtime.private_env_dir_for_tests(&env_d.env_id).unwrap();
    client
        .stop_environment(
            OperationId::parse("op_pc_stop_d").unwrap(),
            env_d.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    client
        .delete_environment(
            OperationId::parse("op_pc_del_d").unwrap(),
            env_d.env_id.clone(),
            env_d.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();

    daemon.shutdown().await;
    for eid in [&env_a.env_id, &env_b.env_id, &env_off.env_id, &env_c.env_id, &env_d.env_id] {
        assert_no_orphan_containers(eid.as_str());
    }
    for d in dirs.into_iter().chain(std::iter::once(dir_d)) {
        assert_not_mounted(&d.join("mnt"));
    }
    remove_readonly_tree(&prepared.bundle_dir).unwrap();
}
