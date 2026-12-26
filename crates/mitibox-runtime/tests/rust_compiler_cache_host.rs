use std::fs;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::thread;
use std::time::Instant;

use mitibox_protocol::{ProjectId, TrustBoundaryId};
use mitibox_runtime::rust_cache_wire::{
    read_wire_frame, sha256_hex, write_wire_frame, StoreActionReq, MAX_ACTION_FRAME_BYTES,
    MAX_META_FRAME_BYTES, MSG_ERROR_RESP, MSG_STORE_ACTION_REQ,
};
use mitibox_runtime::{
    CacheNamespaceScope, CompilerCacheBackend, MediatedRustcCacheBackend, MediatorRole,
    RustCacheMediator, TrustedProducerContext,
};

fn sysroot_paths() -> (PathBuf, PathBuf, String) {
    let sysroot = String::from_utf8_lossy(
        &Command::new("rustc")
            .args(["--print", "sysroot"])
            .output()
            .expect("rustc --print sysroot failed")
            .stdout,
    )
    .trim()
    .to_string();
    let bin_dir = PathBuf::from(&sysroot).join("bin");
    let cargo_bin = bin_dir.join("cargo");
    let vv = String::from_utf8_lossy(
        &Command::new(bin_dir.join("rustc"))
            .args(["-vV"])
            .output()
            .expect("rustc -vV failed")
            .stdout,
    )
    .to_string();
    let release = vv
        .lines()
        .find_map(|l| l.strip_prefix("release: "))
        .unwrap()
        .to_string();
    let host = vv
        .lines()
        .find_map(|l| l.strip_prefix("host: "))
        .unwrap()
        .to_string();
    (bin_dir, cargo_bin, format!("{release}-{host}"))
}

fn wrapper_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_mitibox-rustc-wrap"))
}

fn make_private_dir(path: &Path) {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(path)
        .unwrap();
}

/// Write a small realistic workspace fixture with:
/// - `dep_calc` library crate with optional `bonus` feature
/// - `dep_calc/build.rs` generating `$OUT_DIR/generated_const.rs` and compiling native C via `cc` + `ar`
/// - `app/src/data.txt` included via `include_str!`
/// - `app` binary crate linking `dep_calc`
fn write_fixture_root(root: &Path, edit_tag: &str, data_txt: &str, gen_val: u32, native_add: i32) {
    fs::create_dir_all(root.join("dep_calc/src")).unwrap();
    fs::create_dir_all(root.join("dep_calc/native")).unwrap();
    fs::create_dir_all(root.join("app/src")).unwrap();

    fs::write(
        root.join("Cargo.toml"),
        "[workspace]\nresolver = \"2\"\nmembers = [\"dep_calc\", \"app\"]\n",
    )
    .unwrap();

    fs::write(
        root.join("dep_calc/Cargo.toml"),
        "[package]\nname = \"dep_calc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[features]\ndefault = []\nbonus = []\n",
    )
    .unwrap();
    fs::write(
        root.join("dep_calc/native/math_c.h"),
        format!("#define NATIVE_ADD {native_add}\nint native_compute(int x);\n"),
    )
    .unwrap();
    fs::write(
        root.join("dep_calc/native/math_c.c"),
        "#include \"math_c.h\"\nint native_compute(int x) { return x + NATIVE_ADD; }\n",
    )
    .unwrap();
    fs::write(
        root.join("dep_calc/build.rs"),
        format!(
            r#"use std::env;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

fn main() {{
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    fs::write(
        out_dir.join("generated_const.rs"),
        "pub const GEN_VAL: u32 = {gen_val};\n",
    )
    .unwrap();
    let obj = out_dir.join("math_c.o");
    let lib = out_dir.join("libmath_c.a");
    let st1 = Command::new("cc")
        .args(["-O2", "-c", "native/math_c.c", "-I", "native", "-o"])
        .arg(&obj)
        .status()
        .expect("cc failed");
    assert!(st1.success(), "cc compile failed");
    let st2 = Command::new("ar")
        .args(["rcs"])
        .arg(&lib)
        .arg(&obj)
        .status()
        .expect("ar failed");
    assert!(st2.success(), "ar failed");
    println!("cargo:rustc-link-search=native={{}}", out_dir.display());
    println!("cargo:rustc-link-lib=static=math_c");
    println!("cargo:rerun-if-changed=native/math_c.c");
    println!("cargo:rerun-if-changed=native/math_c.h");
    println!("cargo:rerun-if-changed=build.rs");
}}
"#
        ),
    )
    .unwrap();
    fs::write(
        root.join("dep_calc/src/lib.rs"),
        r#"include!(concat!(env!("OUT_DIR"), "/generated_const.rs"));
extern "C" {
    fn native_compute(x: i32) -> i32;
}
pub fn compute(x: i32) -> i32 {
    let base = unsafe { native_compute(x) } + (GEN_VAL as i32);
    if cfg!(feature = "bonus") {
        base + 1000
    } else {
        base
    }
}
"#,
    )
    .unwrap();

    fs::write(
        root.join("app/Cargo.toml"),
        "[package]\nname = \"app\"\nversion = \"0.1.0\"\nedition = \"2021\"\n\n[features]\ndefault = []\nbonus = [\"dep_calc/bonus\"]\n\n[dependencies]\ndep_calc = { path = \"../dep_calc\" }\n",
    )
    .unwrap();
    fs::write(root.join("app/src/data.txt"), data_txt).unwrap();
    fs::write(
        root.join("app/src/main.rs"),
        format!(
            r#"const DATA: &str = include_str!("data.txt");
fn main() {{
    let mode = option_env!("APP_MODE").unwrap_or("std");
    println!("tag={edit_tag} calc={{}} data={{}} mode={{}}", dep_calc::compute(5), DATA.trim(), mode);
}}
"#
        ),
    )
    .unwrap();
}

#[allow(clippy::too_many_arguments)]
fn run_cargo(
    sysroot_bin: &Path,
    cargo_bin: &Path,
    cwd: &Path,
    cargo_home: &Path,
    target_dir: &Path,
    sock_path: Option<&Path>,
    role: Option<&str>,
    extra_env: &[(&str, &str)],
    args: &[&str],
) -> Output {
    let path_env = format!("{}:/usr/bin:/bin", sysroot_bin.display());
    let mut cmd = Command::new(cargo_bin);
    cmd.env_clear()
        .current_dir(cwd)
        .env("PATH", path_env)
        .env("HOME", cargo_home)
        .env("CARGO_HOME", cargo_home)
        .env("CARGO_TARGET_DIR", target_dir)
        .env("CARGO_INCREMENTAL", "0")
        .env("TMPDIR", std::env::temp_dir())
        .args(args);
    if let Some(sock) = sock_path {
        cmd.env("RUSTC_WRAPPER", wrapper_bin())
            .env("MITIBOX_RUST_CACHE_SOCK", sock);
    }
    if let Some(r) = role {
        cmd.env("MITIBOX_RUST_CACHE_ROLE", r);
    }
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    cmd.output().expect("cargo invocation failed")
}

fn find_app_binary(target_dir: &Path, profile: &str) -> PathBuf {
    target_dir.join(profile).join("app")
}

fn run_bin(bin: &Path) -> String {
    let out = Command::new(bin).output().expect("run app binary failed");
    assert!(
        out.status.success(),
        "binary {} failed: {}",
        bin.display(),
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).trim().to_string()
}

fn test_scope(toolchain: &str, project: &str) -> CacheNamespaceScope {
    CacheNamespaceScope::new(
        TrustBoundaryId::parse("local-trusted").unwrap(),
        ProjectId::parse(project).unwrap(),
        format!("sha256:{}", "a".repeat(64)),
        toolchain,
    )
}

#[test]
fn reuse_across_fresh_roots_and_cache_off_parity() {
    let (sysroot_bin, cargo_bin, toolchain) = sysroot_paths();
    let tmp = tempfile::tempdir().unwrap();
    let cache_root = tmp.path().join("rust-cache");
    let backend = Arc::new(MediatedRustcCacheBackend::open(&cache_root).unwrap());
    let scope = test_scope(&toolchain, "fixture-app");

    let root_seed = tmp.path().join("root-seed");
    let root_restore = tmp.path().join("root-restore");
    let root_off = tmp.path().join("root-off");
    write_fixture_root(&root_seed, "base", "hello", 100, 10);
    write_fixture_root(&root_restore, "base", "hello", 100, 10);
    write_fixture_root(&root_off, "base", "hello", 100, 10);

    // Seed in Root 0 with TrustedProducer role.
    let seed_sock_dir = tmp.path().join("seed-sock");
    let mut seed_med = RustCacheMediator::start(
        backend.clone(),
        scope.clone(),
        MediatorRole::TrustedProducer(TrustedProducerContext::new("host-test", "seed-base")),
        &seed_sock_dir,
    )
    .unwrap();
    let seed_target = root_seed.join("target");
    let seed_out = run_cargo(
        &sysroot_bin,
        &cargo_bin,
        &root_seed,
        &tmp.path().join("ch-seed"),
        &seed_target,
        Some(seed_med.socket_path()),
        Some("producer"),
        &[],
        &["build", "--offline"],
    );
    assert!(
        seed_out.status.success(),
        "seed failed: {}",
        String::from_utf8_lossy(&seed_out.stderr)
    );
    let seed_report = seed_med.report();
    seed_med.shutdown();
    assert_eq!(seed_report.hits, 0);
    assert!(seed_report.misses >= 2, "seed report: {seed_report:?}");

    // Ensure timestamps of a future `ar rcs` rebuild differ from seed.
    thread::sleep(std::time::Duration::from_secs(2));

    // Restore into Fresh Root 1 with Consumer role.
    let restore_sock_dir = tmp.path().join("restore-sock");
    let mut restore_med = RustCacheMediator::start(
        backend.clone(),
        scope.clone(),
        MediatorRole::Consumer,
        &restore_sock_dir,
    )
    .unwrap();
    let restore_target = root_restore.join("target");
    let t0 = Instant::now();
    let restore_out = run_cargo(
        &sysroot_bin,
        &cargo_bin,
        &root_restore,
        &tmp.path().join("ch-restore"),
        &restore_target,
        Some(restore_med.socket_path()),
        Some("consumer"),
        &[],
        &["build", "--offline"],
    );
    let restore_ms = t0.elapsed().as_millis();
    assert!(
        restore_out.status.success(),
        "restore failed: {}",
        String::from_utf8_lossy(&restore_out.stderr)
    );
    let restore_report = restore_med.report();
    restore_med.shutdown();
    assert!(
        restore_report.hits >= 1 && restore_report.misses >= 1,
        "expected cross-root hit on build_script_build and honest env!(OUT_DIR) miss on dep_calc: {restore_report:?}"
    );
    assert!(restore_report.restore_bytes > 0);
    assert_eq!(restore_report.rejected_restores, 0);
    // Confirm zero inodes are shared between restore_target and either the host cache blobs or
    // the sibling seed_target/off_target (Cargo 1.100.1 creates internal links inside one target).
    let mut external_inos = std::collections::BTreeSet::new();
    fn collect_inos(dir: &Path, set: &mut std::collections::BTreeSet<u64>) {
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if let Ok(meta) = fs::symlink_metadata(&p) {
                    if meta.is_dir() {
                        collect_inos(&p, set);
                    } else if meta.is_file() {
                        set.insert(meta.ino());
                    }
                }
            }
        }
    }
    collect_inos(&backend.namespace_dir(&scope).join("blobs"), &mut external_inos);
    collect_inos(&seed_target, &mut external_inos);
    let mut restore_inos = std::collections::BTreeSet::new();
    collect_inos(&restore_target, &mut restore_inos);
    assert!(
        restore_inos.is_disjoint(&external_inos),
        "restore_target must never share inodes with cache store or sibling seed_target"
    );

    // Also verify FULL hit (build_script_build + dep_calc w/ ar rcs + app) when CARGO_TARGET_DIR
    // is a fresh empty directory at the same path (matching MitiBox containers' /data/cargo-target),
    // even after a 2s sleep that changes `ar rcs` mtimes.
    let const_target = tmp.path().join("const-target");
    let root_const = tmp.path().join("root-const");
    write_fixture_root(&root_const, "base", "hello", 100, 10);
    let mut c_seed_med = RustCacheMediator::start(
        backend.clone(),
        scope.clone(),
        MediatorRole::TrustedProducer(TrustedProducerContext::new("host-test", "seed-const")),
        &tmp.path().join("const-seed-sock"),
    )
    .unwrap();
    let cs_out = run_cargo(
        &sysroot_bin,
        &cargo_bin,
        &root_const,
        &tmp.path().join("ch-cs"),
        &const_target,
        Some(c_seed_med.socket_path()),
        Some("producer"),
        &[],
        &["build", "--offline"],
    );
    assert!(cs_out.status.success(), "{}", String::from_utf8_lossy(&cs_out.stderr));
    c_seed_med.shutdown();
    fs::remove_dir_all(&const_target).unwrap();
    thread::sleep(std::time::Duration::from_secs(2));
    let mut c_res_med = RustCacheMediator::start(
        backend.clone(),
        scope.clone(),
        MediatorRole::Consumer,
        &tmp.path().join("const-res-sock"),
    )
    .unwrap();
    let cr_out = run_cargo(
        &sysroot_bin,
        &cargo_bin,
        &root_const,
        &tmp.path().join("ch-cr"),
        &const_target,
        Some(c_res_med.socket_path()),
        Some("consumer"),
        &[],
        &["build", "--offline"],
    );
    assert!(cr_out.status.success(), "{}", String::from_utf8_lossy(&cr_out.stderr));
    let cr_report = c_res_med.report();
    c_res_med.shutdown();
    assert!(
        cr_report.hits >= 3 && cr_report.misses == 0,
        "expected full hit including dep_calc (ar rcs mtime ignored) and app: {cr_report:?}"
    );
    assert_eq!(
        run_bin(&find_app_binary(&const_target, "debug")),
        "tag=base calc=115 data=hello mode=std"
    );

    // Build cache-off control in Fresh Root 2.
    let off_target = root_off.join("target");
    let t1 = Instant::now();
    let off_out = run_cargo(
        &sysroot_bin,
        &cargo_bin,
        &root_off,
        &tmp.path().join("ch-off"),
        &off_target,
        None,
        None,
        &[],
        &["build", "--offline"],
    );
    let off_ms = t1.elapsed().as_millis();
    assert!(
        off_out.status.success(),
        "cache-off failed: {}",
        String::from_utf8_lossy(&off_out.stderr)
    );

    let seed_stdout = run_bin(&find_app_binary(&seed_target, "debug"));
    let restore_stdout = run_bin(&find_app_binary(&restore_target, "debug"));
    let off_stdout = run_bin(&find_app_binary(&off_target, "debug"));
    assert_eq!(seed_stdout, "tag=base calc=115 data=hello mode=std");
    assert_eq!(restore_stdout, off_stdout);
    assert_eq!(seed_stdout, restore_stdout);

    // Hide seed root to verify restored binary has zero runtime dependency on seed root.
    fs::rename(&root_seed, tmp.path().join("root-seed-hidden")).unwrap();
    assert_eq!(run_bin(&find_app_binary(&restore_target, "debug")), off_stdout);

    let stats = backend.namespace_stats(&scope).unwrap();
    assert!(stats.action_count >= 2);
    assert!(stats.blob_count >= 2);
    assert!(stats.allocated_bytes > 0);
    eprintln!(
        "host_fixture_stats: restore_hits={} restore_misses={} restore_bytes={} restore_us={} restore_ms={} off_ms={} ns_logical={} ns_alloc={}",
        restore_report.hits,
        restore_report.misses,
        restore_report.restore_bytes,
        restore_report.restore_duration_us,
        restore_ms,
        off_ms,
        stats.logical_bytes,
        stats.allocated_bytes
    );
}

#[test]
fn concurrent_two_edits_isolated_private_targets_and_private_task_results() {
    let (sysroot_bin, cargo_bin, toolchain) = sysroot_paths();
    let tmp = tempfile::tempdir().unwrap();
    let backend = Arc::new(MediatedRustcCacheBackend::open(&tmp.path().join("rust-cache")).unwrap());
    let scope = test_scope(&toolchain, "fixture-concurrent");

    // Seed base.
    let root_base = tmp.path().join("root-base");
    write_fixture_root(&root_base, "base", "hello", 100, 10);
    let mut seed_med = RustCacheMediator::start(
        backend.clone(),
        scope.clone(),
        MediatorRole::TrustedProducer(TrustedProducerContext::new("host-test", "seed")),
        &tmp.path().join("seed-sock"),
    )
    .unwrap();
    let out = run_cargo(
        &sysroot_bin,
        &cargo_bin,
        &root_base,
        &tmp.path().join("ch-seed"),
        &root_base.join("target"),
        Some(seed_med.socket_path()),
        Some("producer"),
        &[],
        &["build", "--offline"],
    );
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    seed_med.shutdown();

    // Two distinct edits built concurrently against separate Consumer sockets & private targets.
    let root_a = tmp.path().join("root-edit-a");
    let root_b = tmp.path().join("root-edit-b");
    write_fixture_root(&root_a, "edit-A", "alpha", 100, 10);
    write_fixture_root(&root_b, "edit-B", "beta", 100, 10);

    let med_a = Arc::new(
        RustCacheMediator::start(
            backend.clone(),
            scope.clone(),
            MediatorRole::Consumer,
            &tmp.path().join("sock-a"),
        )
        .unwrap(),
    );
    let med_b = Arc::new(
        RustCacheMediator::start(
            backend.clone(),
            scope.clone(),
            MediatorRole::Consumer,
            &tmp.path().join("sock-b"),
        )
        .unwrap(),
    );

    // Even if a rogue task sets MITIBOX_RUST_CACHE_ROLE=producer, the Consumer socket MUST deny it.
    let (sb1, cb1, ra, ch_a, sa) = (
        sysroot_bin.clone(),
        cargo_bin.clone(),
        root_a.clone(),
        tmp.path().join("ch-a"),
        med_a.socket_path().to_path_buf(),
    );
    let (sb2, cb2, rb, ch_b, sb_path) = (
        sysroot_bin.clone(),
        cargo_bin.clone(),
        root_b.clone(),
        tmp.path().join("ch-b"),
        med_b.socket_path().to_path_buf(),
    );
    let t_a = thread::spawn(move || {
        run_cargo(
            &sb1,
            &cb1,
            &ra,
            &ch_a,
            &ra.join("target"),
            Some(&sa),
            Some("producer"),
            &[],
            &["build", "--offline"],
        )
    });
    let t_b = thread::spawn(move || {
        run_cargo(
            &sb2,
            &cb2,
            &rb,
            &ch_b,
            &rb.join("target"),
            Some(&sb_path),
            Some("consumer"),
            &[],
            &["build", "--offline"],
        )
    });

    let out_a = t_a.join().unwrap();
    let out_b = t_b.join().unwrap();
    assert!(out_a.status.success(), "{}", String::from_utf8_lossy(&out_a.stderr));
    assert!(out_b.status.success(), "{}", String::from_utf8_lossy(&out_b.stderr));

    // Verify Binary A before and after Binary B runs (and its SHA-256 is untouched).
    let bin_a = find_app_binary(&root_a.join("target"), "debug");
    let bin_b = find_app_binary(&root_b.join("target"), "debug");
    let sha_a_before = sha256_hex(&fs::read(&bin_a).unwrap());
    assert_eq!(run_bin(&bin_a), "tag=edit-A calc=115 data=alpha mode=std");
    assert_eq!(run_bin(&bin_b), "tag=edit-B calc=115 data=beta mode=std");
    assert_eq!(run_bin(&bin_a), "tag=edit-A calc=115 data=alpha mode=std");
    assert_eq!(sha256_hex(&fs::read(&bin_a).unwrap()), sha_a_before);

    // dep_calc hit from base seed; app missed because edited; Edit A was NOT stored.
    let rep_a = med_a.report();
    let rep_b = med_b.report();
    assert!(rep_a.hits >= 1 && rep_a.misses >= 1, "rep_a={rep_a:?}");
    assert!(rep_b.hits >= 1 && rep_b.misses >= 1, "rep_b={rep_b:?}");
    assert!(
        med_a.producer_writes_denied() >= 1,
        "rogue producer write from task A must be denied on Consumer socket"
    );

    // Direct raw StoreAction frame against Consumer socket is rejected.
    let mut raw = UnixStream::connect(med_b.socket_path()).unwrap();
    let req = StoreActionReq {
        primary_key: "0".repeat(64),
        action_key: "1".repeat(64),
        file_deps: vec![],
        env_deps: vec![],
        artifacts: vec![],
        dep_info_filename: "x.d".into(),
        dep_info_template: String::new(),
        stdout: vec![],
        stderr_template: vec![],
    };
    write_wire_frame(&mut raw, MSG_STORE_ACTION_REQ, &req.encode(), MAX_ACTION_FRAME_BYTES)
        .unwrap();
    let (ty, body) = read_wire_frame(&mut raw, MAX_META_FRAME_BYTES).unwrap().unwrap();
    assert_eq!(ty, MSG_ERROR_RESP);
    assert_eq!(
        mitibox_runtime::rust_cache_wire::decode_string_payload(&body).unwrap(),
        "unauthorized_producer"
    );
    assert_eq!(med_b.producer_writes_denied(), 1);

    // Fresh Root C repeating Edit A must NOT get a cache hit on app (task results stayed private).
    let root_c = tmp.path().join("root-edit-c");
    write_fixture_root(&root_c, "edit-A", "alpha", 100, 10);
    let mut med_c = RustCacheMediator::start(
        backend,
        scope,
        MediatorRole::Consumer,
        &tmp.path().join("sock-c"),
    )
    .unwrap();
    let out_c = run_cargo(
        &sysroot_bin,
        &cargo_bin,
        &root_c,
        &tmp.path().join("ch-c"),
        &root_c.join("target"),
        Some(med_c.socket_path()),
        Some("consumer"),
        &[],
        &["build", "--offline"],
    );
    assert!(out_c.status.success());
    assert_eq!(
        run_bin(&find_app_binary(&root_c.join("target"), "debug")),
        "tag=edit-A calc=115 data=alpha mode=std"
    );
    let rep_c = med_c.report();
    assert!(rep_c.misses >= 1, "Edit A must not have been cached: {rep_c:?}");
    med_c.shutdown();
}

#[test]
fn compatibility_invalidation_failure_preservation_and_safe_bypasses() {
    let (sysroot_bin, cargo_bin, toolchain) = sysroot_paths();
    let tmp = tempfile::tempdir().unwrap();
    let backend = Arc::new(MediatedRustcCacheBackend::open(&tmp.path().join("rust-cache")).unwrap());
    let scope = test_scope(&toolchain, "fixture-compat");

    let seed_root = tmp.path().join("seed");
    write_fixture_root(&seed_root, "base", "hello", 100, 10);
    let mut seed_med = RustCacheMediator::start(
        backend.clone(),
        scope.clone(),
        MediatorRole::TrustedProducer(TrustedProducerContext::new("host-test", "seed")),
        &tmp.path().join("seed-sock"),
    )
    .unwrap();
    let s_out = run_cargo(
        &sysroot_bin,
        &cargo_bin,
        &seed_root,
        &tmp.path().join("ch-seed"),
        &seed_root.join("target"),
        Some(seed_med.socket_path()),
        Some("producer"),
        &[],
        &["build", "--offline"],
    );
    assert!(s_out.status.success());
    seed_med.shutdown();

    let run_case = |label: &str,
                    edit_tag: &str,
                    data_txt: &str,
                    gen_val: u32,
                    native_add: i32,
                    extra_env: &[(&str, &str)],
                    args: &[&str],
                    profile: &str,
                    expected: &str| {
        let r = tmp.path().join(label);
        write_fixture_root(&r, edit_tag, data_txt, gen_val, native_add);
        let mut med = RustCacheMediator::start(
            backend.clone(),
            scope.clone(),
            MediatorRole::Consumer,
            &tmp.path().join(format!("sock-{label}")),
        )
        .unwrap();
        let out = run_cargo(
            &sysroot_bin,
            &cargo_bin,
            &r,
            &tmp.path().join(format!("ch-{label}")),
            &r.join("target"),
            Some(med.socket_path()),
            Some("consumer"),
            extra_env,
            args,
        );
        assert!(
            out.status.success(),
            "case {label} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        let rep = med.report();
        med.shutdown();
        assert_eq!(run_bin(&find_app_binary(&r.join("target"), profile)), expected, "case {label}");
        rep
    };

    // Profile change (--release): 0 hits.
    let rep_rel = run_case(
        "release",
        "base",
        "hello",
        100,
        10,
        &[],
        &["build", "--offline", "--release"],
        "release",
        "tag=base calc=115 data=hello mode=std",
    );
    assert_eq!(rep_rel.hits, 0, "release must not hit debug cache: {rep_rel:?}");

    // Feature change (--features bonus): 0 hits.
    let rep_feat = run_case(
        "feature",
        "base",
        "hello",
        100,
        10,
        &[],
        &["build", "--offline", "--features", "bonus"],
        "debug",
        "tag=base calc=1115 data=hello mode=std",
    );
    assert_eq!(rep_feat.hits, 0, "feature change must miss: {rep_feat:?}");

    // RUSTFLAGS change: 0 hits.
    let rep_flags = run_case(
        "rustflags",
        "base",
        "hello",
        100,
        10,
        &[("RUSTFLAGS", "--cfg mitibox_flag_test")],
        &["build", "--offline"],
        "debug",
        "tag=base calc=115 data=hello mode=std",
    );
    assert_eq!(rep_flags.hits, 0, "RUSTFLAGS change must miss: {rep_flags:?}");

    // option_env! / semantic env change: conservative primary_key invalidates cleanly.
    let rep_env = run_case(
        "optenv",
        "base",
        "hello",
        100,
        10,
        &[("APP_MODE", "custom")],
        &["build", "--offline"],
        "debug",
        "tag=base calc=115 data=hello mode=custom",
    );
    assert!(rep_env.hits == 0 && rep_env.misses >= 1, "optenv={rep_env:?}");

    // include_str! edit: dep_calc hits, app misses.
    let rep_inc = run_case(
        "include",
        "base",
        "changed-data",
        100,
        10,
        &[],
        &["build", "--offline"],
        "debug",
        "tag=base calc=115 data=changed-data mode=std",
    );
    assert!(rep_inc.hits >= 1 && rep_inc.misses >= 1, "include={rep_inc:?}");

    // build.rs generated constant edit: 0 hits.
    let rep_gen = run_case(
        "buildgen",
        "base",
        "hello",
        250,
        10,
        &[],
        &["build", "--offline"],
        "debug",
        "tag=base calc=265 data=hello mode=std",
    );
    assert_eq!(rep_gen.hits, 0, "build.rs output change must miss: {rep_gen:?}");

    // native C header edit: build_script_build itself is unchanged (hits), while dep_calc and app
    // must miss because libmath_c.a changed.
    let rep_c = run_case(
        "nativec",
        "base",
        "hello",
        100,
        42,
        &[],
        &["build", "--offline"],
        "debug",
        "tag=base calc=147 data=hello mode=std",
    );
    assert!(
        rep_c.hits == 1 && rep_c.misses >= 2,
        "native C change must invalidate dep_calc and app while reusing build_script_build: {rep_c:?}"
    );

    // Compiler failure preservation (never cached, never turned into success).
    // Note: in `bad_root`, `dep_calc` compiles cleanly (different OUT_DIR) while `app` fails.
    // Re-running `bad_root` after deleting its target proves the failing `app` unit is never
    // cached (zero new actions added) and still exits non-zero with the compiler diagnostic.
    let bad_root = tmp.path().join("bad");
    write_fixture_root(&bad_root, "bad", "hello", 100, 10);
    fs::write(bad_root.join("app/src/main.rs"), "fn main() { compile_error!(\"boom\"); }\n")
        .unwrap();
    let mut bad_med1 = RustCacheMediator::start(
        backend.clone(),
        scope.clone(),
        MediatorRole::TrustedProducer(TrustedProducerContext::new("host-test", "fail-1")),
        &tmp.path().join("sock-bad-1"),
    )
    .unwrap();
    let bad_out1 = run_cargo(
        &sysroot_bin,
        &cargo_bin,
        &bad_root,
        &tmp.path().join("ch-bad"),
        &bad_root.join("target"),
        Some(bad_med1.socket_path()),
        Some("producer"),
        &[],
        &["build", "--offline"],
    );
    assert!(!bad_out1.status.success(), "compiler failure must stay failed");
    assert!(String::from_utf8_lossy(&bad_out1.stderr).contains("boom"));
    bad_med1.shutdown();
    let mid_stats = backend.namespace_stats(&scope).unwrap();

    fs::remove_dir_all(bad_root.join("target")).unwrap();
    let mut bad_med2 = RustCacheMediator::start(
        backend.clone(),
        scope.clone(),
        MediatorRole::TrustedProducer(TrustedProducerContext::new("host-test", "fail-2")),
        &tmp.path().join("sock-bad-2"),
    )
    .unwrap();
    let bad_out2 = run_cargo(
        &sysroot_bin,
        &cargo_bin,
        &bad_root,
        &tmp.path().join("ch-bad"),
        &bad_root.join("target"),
        Some(bad_med2.socket_path()),
        Some("producer"),
        &[],
        &["build", "--offline"],
    );
    assert!(!bad_out2.status.success(), "repeated compiler failure must stay failed");
    assert!(String::from_utf8_lossy(&bad_out2.stderr).contains("boom"));
    let bad_rep2 = bad_med2.report();
    bad_med2.shutdown();
    let after_stats = backend.namespace_stats(&scope).unwrap();
    assert_eq!(
        after_stats.action_count, mid_stats.action_count,
        "failed compile must never add cache entries"
    );
    assert!(
        bad_rep2.hits >= 1 && bad_rep2.misses >= 1,
        "expected dep_calc hit and failing app miss: {bad_rep2:?}"
    );

    // Safe bypasses: CARGO_INCREMENTAL=1, MITIBOX_RUST_CACHE_BYPASS=1, compiler probe, unsupported driver.
    let rep_inc_bypass = run_case(
        "bypass-inc",
        "base",
        "hello",
        100,
        10,
        &[("CARGO_INCREMENTAL", "1")],
        &["build", "--offline"],
        "debug",
        "tag=base calc=115 data=hello mode=std",
    );
    assert!(rep_inc_bypass.bypasses > 0 && rep_inc_bypass.hits == 0);
    assert!(rep_inc_bypass.bypass_reasons.contains_key("incremental_enabled"));

    let rep_env_bypass = run_case(
        "bypass-env",
        "base",
        "hello",
        100,
        10,
        &[("MITIBOX_RUST_CACHE_BYPASS", "1")],
        &["build", "--offline"],
        "debug",
        "tag=base calc=115 data=hello mode=std",
    );
    assert!(rep_env_bypass.bypasses > 0 && rep_env_bypass.hits == 0);
    assert!(rep_env_bypass.bypass_reasons.contains_key("cache_disabled_by_env"));

    // Probe and unsupported compiler direct wrapper calls.
    let mut direct_med = RustCacheMediator::start(
        backend,
        scope,
        MediatorRole::Consumer,
        &tmp.path().join("sock-direct"),
    )
    .unwrap();
    let probe = Command::new(wrapper_bin())
        .env("MITIBOX_RUST_CACHE_SOCK", direct_med.socket_path())
        .args([sysroot_bin.join("rustc").to_str().unwrap(), "-vV"])
        .output()
        .unwrap();
    assert!(probe.status.success());
    let unsup = Command::new(wrapper_bin())
        .env("MITIBOX_RUST_CACHE_SOCK", direct_med.socket_path())
        .args(["/usr/bin/cc", "--version"])
        .output()
        .unwrap();
    assert!(unsup.status.success());
    let direct_rep = direct_med.report();
    direct_med.shutdown();
    assert!(direct_rep.bypass_reasons.contains_key("compiler_probe"));
    assert!(direct_rep.bypass_reasons.contains_key("unsupported_compiler"));
}

#[test]
fn reject_stale_corrupt_and_foreign_cache_entries_and_safely_recompile() {
    let (sysroot_bin, cargo_bin, toolchain) = sysroot_paths();
    let tmp = tempfile::tempdir().unwrap();
    let backend = Arc::new(MediatedRustcCacheBackend::open(&tmp.path().join("rust-cache")).unwrap());
    let scope_a = test_scope(&toolchain, "fixture-reject-a");
    let scope_b = test_scope(&toolchain, "fixture-reject-b");

    // Seed scope A.
    let root_seed = tmp.path().join("seed");
    write_fixture_root(&root_seed, "base", "hello", 100, 10);
    let mut seed_med = RustCacheMediator::start(
        backend.clone(),
        scope_a.clone(),
        MediatorRole::TrustedProducer(TrustedProducerContext::new("host-test", "seed")),
        &tmp.path().join("seed-sock"),
    )
    .unwrap();
    let s_out = run_cargo(
        &sysroot_bin,
        &cargo_bin,
        &root_seed,
        &tmp.path().join("ch-seed"),
        &root_seed.join("target"),
        Some(seed_med.socket_path()),
        Some("producer"),
        &[],
        &["build", "--offline"],
    );
    assert!(s_out.status.success());
    seed_med.shutdown();

    // 1. Copy scope A's cache tree into scope B (foreign namespace poison) and build under scope B.
    let ns_a = backend.namespace_dir(&scope_a);
    let ns_b = backend.namespace_dir(&scope_b);
    for sub in ["manifests", "actions", "blobs"] {
        make_private_dir(&ns_b.join(sub));
        for entry in fs::read_dir(ns_a.join(sub)).unwrap() {
            let entry = entry.unwrap();
            if entry.file_name().to_str().unwrap().starts_with('.') {
                continue;
            }
            let dst = ns_b.join(sub).join(entry.file_name());
            fs::copy(entry.path(), &dst).unwrap();
            fs::set_permissions(&dst, fs::Permissions::from_mode(0o400)).unwrap();
        }
    }
    let root_b = tmp.path().join("root-foreign");
    write_fixture_root(&root_b, "base", "hello", 100, 10);
    let mut med_b = RustCacheMediator::start(
        backend.clone(),
        scope_b,
        MediatorRole::Consumer,
        &tmp.path().join("sock-b"),
    )
    .unwrap();
    let out_b = run_cargo(
        &sysroot_bin,
        &cargo_bin,
        &root_b,
        &tmp.path().join("ch-b"),
        &root_b.join("target"),
        Some(med_b.socket_path()),
        Some("consumer"),
        &[],
        &["build", "--offline"],
    );
    assert!(out_b.status.success());
    let rep_b = med_b.report();
    med_b.shutdown();
    assert!(rep_b.rejected_restores > 0, "foreign namespace must be rejected: {rep_b:?}");
    assert_eq!(rep_b.hits, 0);
    assert_eq!(
        run_bin(&find_app_binary(&root_b.join("target"), "debug")),
        "tag=base calc=115 data=hello mode=std"
    );

    // 2. Corrupt every blob in scope A -> rejected and safely recompiled.
    for entry in fs::read_dir(ns_a.join("blobs")).unwrap() {
        let p = entry.unwrap().path();
        if p.file_name().unwrap().to_str().unwrap().starts_with('.') {
            continue;
        }
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&p, b"CORRUPT").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
    }
    let root_corrupt = tmp.path().join("root-corrupt");
    write_fixture_root(&root_corrupt, "base", "hello", 100, 10);
    let mut med_c = RustCacheMediator::start(
        backend.clone(),
        scope_a.clone(),
        MediatorRole::Consumer,
        &tmp.path().join("sock-c"),
    )
    .unwrap();
    let out_c = run_cargo(
        &sysroot_bin,
        &cargo_bin,
        &root_corrupt,
        &tmp.path().join("ch-c"),
        &root_corrupt.join("target"),
        Some(med_c.socket_path()),
        Some("consumer"),
        &[],
        &["build", "--offline"],
    );
    assert!(out_c.status.success());
    let rep_c = med_c.report();
    med_c.shutdown();
    assert!(rep_c.rejected_restores > 0, "corrupt blobs must be rejected: {rep_c:?}");
    assert_eq!(rep_c.hits, 0);
    assert_eq!(
        run_bin(&find_app_binary(&root_corrupt.join("target"), "debug")),
        "tag=base calc=115 data=hello mode=std"
    );

    // 3. Tamper manifest JSON in scope A -> rejected and safely recompiled.
    for entry in fs::read_dir(ns_a.join("manifests")).unwrap() {
        let p = entry.unwrap().path();
        if p.file_name().unwrap().to_str().unwrap().starts_with('.') {
            continue;
        }
        let mut val: serde_json::Value =
            serde_json::from_slice(&fs::read(&p).unwrap()).unwrap();
        val["payload"]["schema_version"] = serde_json::json!(999);
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();
        fs::write(&p, serde_json::to_vec(&val).unwrap()).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o400)).unwrap();
    }
    let root_stale = tmp.path().join("root-stale");
    write_fixture_root(&root_stale, "base", "hello", 100, 10);
    let mut med_s = RustCacheMediator::start(
        backend,
        scope_a,
        MediatorRole::Consumer,
        &tmp.path().join("sock-s"),
    )
    .unwrap();
    let out_s = run_cargo(
        &sysroot_bin,
        &cargo_bin,
        &root_stale,
        &tmp.path().join("ch-s"),
        &root_stale.join("target"),
        Some(med_s.socket_path()),
        Some("consumer"),
        &[],
        &["build", "--offline"],
    );
    assert!(out_s.status.success());
    let rep_s = med_s.report();
    med_s.shutdown();
    assert!(rep_s.rejected_restores > 0, "stale schema must be rejected: {rep_s:?}");
    assert_eq!(rep_s.hits, 0);
    assert_eq!(
        run_bin(&find_app_binary(&root_stale.join("target"), "debug")),
        "tag=base calc=115 data=hello mode=std"
    );
}
