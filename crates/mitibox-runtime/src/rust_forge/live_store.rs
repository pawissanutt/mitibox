use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use sha2::{Digest, Sha256};

use super::{copy_store, prepare_files, seal_store, CARGO, COMMIT, TARGET};

struct Scratch(tempfile::TempDir);

impl Drop for Scratch {
    fn drop(&mut self) {
        // TempDir alone cannot unlink entries under the sealed producer directories.
        if let Err(e) = crate::rust_deps::remove_readonly_tree(self.0.path()) {
            eprintln!("failed to clean live test scratch: {e}");
        }
    }
}

fn run(cmd: &mut Command) -> Output {
    let output = cmd.output().unwrap_or_else(|e| panic!("{cmd:?}: {e}"));
    assert!(
        output.status.success(),
        "{cmd:?} exited {}:\n{}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    output
}

fn digest(path: &Path) -> [u8; 32] {
    Sha256::digest(fs::read(path).unwrap()).into()
}

fn tree(root: &Path) -> BTreeMap<PathBuf, Option<[u8; 32]>> {
    let mut entries = BTreeMap::new();
    let mut dirs = vec![root.to_path_buf()];
    while let Some(dir) = dirs.pop() {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let ty = entry.file_type().unwrap();
            let content = if ty.is_dir() {
                dirs.push(path.clone());
                None
            } else {
                assert!(ty.is_file(), "not a regular store file: {path:?}");
                Some(digest(&path))
            };
            entries.insert(path.strip_prefix(root).unwrap().to_path_buf(), content);
        }
    }
    entries
}

fn report(log: &str, hits: u32, transfer: &str, detail: &str) {
    let units = if hits == 1 { "unit" } else { "units" };
    let compiled = 2 - hits;
    let prefix = format!("forge: {hits} {units} from the store");
    let suffix = format!(", {compiled} compiled ({compiled} added to the store)");
    let line = log
        .lines()
        .find(|line| line.starts_with(&prefix) && line.ends_with(&suffix))
        .unwrap_or_else(|| panic!("expected {prefix}…{suffix}, got:\n{log}"));
    assert!(line.contains(transfer) && log.contains(detail), "{log}");
    println!("{line}; {detail}");
}

fn rlib(base: &Path) -> PathBuf {
    let dir = base.join("target/debug/build/probe_dep");
    let mut variants = fs::read_dir(dir).unwrap();
    let variant = variants.next().unwrap().unwrap().path();
    assert!(variants.next().is_none());
    let hash = variant.file_name().unwrap().to_str().unwrap();
    variant.join("out").join(format!("libprobe_dep-{hash}.rlib"))
}

fn inode(path: &Path) -> (u64, u64) {
    let meta = fs::symlink_metadata(path).unwrap();
    assert!(meta.is_file(), "not a regular file: {path:?}");
    (meta.ino(), meta.nlink())
}

fn force_write(path: &Path, marker: &[u8]) {
    // Write through the same inode even when Forge made a hardlinked artifact read-only.
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(path, marker).unwrap();
}

/// Use the capped offline container from docs/rust-forge.md, with writable ext4 backing.
#[test]
#[ignore = "needs a capped offline Podman guest, ext4 /out or /data, and the pinned Forge inputs"]
fn offline_forge_private_store_isolation() {
    assert!(Path::new("/run/.containerenv").exists(), "container only");
    let backing = Path::new("/out");
    assert_eq!(crate::cow::probe_filesystem_type(backing).unwrap(), "ext4");
    let tmp = Scratch(tempfile::tempdir_in(backing).unwrap());
    let root = tmp.0.path();
    let tools =
        prepare_files(&root.join("tools"), Path::new("/inputs/forge"), Path::new("/inputs/backend")).unwrap();
    let forge = tools.join("forge");
    let path = format!("/usr/local/rustup/toolchains/{}/bin:/usr/bin:/bin", super::TOOLCHAIN);
    let command = |program: &Path| {
        let mut cmd = Command::new(program);
        cmd.env_clear().env("PATH", &path).env("HOME", root);
        cmd
    };
    let output = run(command(Path::new("rustc")).arg("-Vv"));
    let version = String::from_utf8_lossy(&output.stdout);
    for expected in ["release: 1.100.1", COMMIT, TARGET] {
        assert!(version.contains(expected), "{version}");
    }
    let configure = |program: &Path, base: &Path| {
        let mut cmd = command(program);
        cmd.current_dir(base.join("project"))
            .env("CARGO_HOME", base.join("cargo"))
            .env("CARGO_TARGET_DIR", base.join("target"))
            .env("CARGO_NET_OFFLINE", "true")
            .env("CARGO_INCREMENTAL", "0")
            .env("FORGE_HOME", base.join("forge"))
            .env("FORGE_STORE", base.join("store"))
            .env("FORGE_CARGO", "cargo")
            .env("FORGE_RUSTC", "rustc")
            .env("FORGE_BACKEND", tools.join("librustc_codegen_forge.so"))
            .env("FORGE_OFFLINE", "1")
            .env("FORGE_NO_LLVM_FALLBACK", "1")
            .env("FORGE_THREADS", "2")
            .env("FORGE_CODEGEN_THREADS", "1");
        cmd
    };
    let output = run(configure(&forge, root).current_dir(root).arg("--version"));
    let version = String::from_utf8_lossy(&output.stdout);
    assert!(version.starts_with("forge v0.2.4 "));
    assert!(version.lines().any(|line| line == CARGO));

    fs::create_dir_all(root.join("dep/src")).unwrap();
    let dep_manifest = "[package]\nname='probe_dep'\nversion='0.1.0'\nedition='2021'\n";
    let dep_source = "pub fn value() -> u8 { if cfg!(debug_assertions) { 17 } else { 23 } }\n";
    fs::write(root.join("dep/Cargo.toml"), dep_manifest).unwrap();
    fs::write(root.join("dep/src/lib.rs"), dep_source).unwrap();
    let [seed, a, b] = ["seed", "a", "b"].map(|name| root.join(name));
    for (name, base) in [("seed", &seed), ("a", &a), ("b", &b)] {
        let project = base.join("project");
        fs::create_dir_all(project.join("src")).unwrap();
        fs::write(
            project.join("Cargo.toml"),
            "[package]\nname='probe'\nversion='0.1.0'\nedition='2021'\n\
             [dependencies]\nprobe_dep={path='../../dep'}\n",
        )
        .unwrap();
        fs::write(
            project.join("src/main.rs"),
            format!(
                "fn main() {{ println!(\"{name}:{{}}:{{}}\", cfg!(debug_assertions), probe_dep::value()); }}\n"
            ),
        )
        .unwrap();
        run(configure(Path::new("cargo"), base).args(["generate-lockfile", "--offline"]));
        fs::create_dir(base.join("target")).unwrap();
    }
    let build = |base: &Path, mode, flags| {
        let output = run(configure(&forge, base)
            .env("FORGE_STORE_LINK_MODE", mode)
            .env("RUSTFLAGS", flags)
            .args(["build", "--offline", "--locked", "-j1", "--explain-misses"]));
        String::from_utf8(output.stderr).unwrap()
    };
    let executable = |base: &Path| base.join("target/debug/probe");
    let expect_output = |base: &Path, value: &str| {
        let out = run(&mut command(&executable(base)));
        assert_eq!(String::from_utf8(out.stdout).unwrap().trim(), value);
    };
    report(&build(&seed, "copy", ""), 0, "", "nothing stored");
    expect_output(&seed, "seed:true:17");
    let seed_store = seed.join("store");
    seal_store(&seed_store).unwrap();
    let verify =
        |base: &Path| configure(&forge, base).args(["store", "verify", "--dry-run"]).output().unwrap();
    assert!(super::guest::verified_units(&verify(&seed)));
    let seed_tree = tree(&seed_store);
    let clean = digest(&rlib(&seed));
    let blob = seed_tree
        .iter()
        .find(|(p, bytes)| p.starts_with("v2/blobs") && **bytes == Some(clean))
        .expect("seed dependency rlib blob")
        .0;
    let [a_store, b_store] = [&a, &b].map(|base| base.join("store"));
    for store in [&a_store, &b_store] {
        copy_store(&seed_store, store, 32 * 1024 * 1024).unwrap();
        assert_eq!(tree(store), seed_tree, "store copy {store:?}");
    }

    let source_miss = "src/main.rs changed";
    report(&build(&a, "copy", ""), 1, "copied;", source_miss);
    expect_output(&a, "a:true:17");
    let a_binary = digest(&executable(&a));
    let a_tree = tree(&a_store);

    report(&build(&b, "hardlink", ""), 1, "hardlinked, no extra disk", source_miss);
    expect_output(&b, "b:true:17");
    let copy = rlib(&a);
    let link = rlib(&b);
    let [seed_blob, a_blob, b_blob] = [&seed_store, &a_store, &b_store].map(|p| p.join(blob));
    assert_eq!(digest(&copy), clean);
    assert_eq!(digest(&link), clean);
    let ids = [&seed_blob, &a_blob, &b_blob, &copy].map(|p| inode(p));
    let [(seed_id, 1), (a_id, 1), (b_id, 2), (copy_id, 1)] = ids else {
        panic!("unexpected (inode, link count) pairs: {ids:?}");
    };
    assert_eq!(inode(&link), (b_id, 2));
    assert_eq!(BTreeSet::from([seed_id, a_id, b_id, copy_id]).len(), 4);
    println!("ext4: seed={seed_id}, a-blob={a_id}, copy={copy_id}, b-blob=hardlink={b_id}");

    let flags = "-C debug-assertions=off";
    report(&build(&b, "copy", flags), 0, "", &format!("profile: added {flags}"));
    expect_output(&b, "b:false:23");

    force_write(&copy, b"tamper-copy");
    force_write(&link, b"tamper-link");
    assert_ne!(digest(&copy), clean);
    assert_ne!(digest(&link), clean);
    assert_eq!(digest(&b_blob), digest(&link));
    assert!(!super::guest::verified_units(&verify(&b)));
    assert_eq!(tree(&a_store), a_tree);
    assert_eq!(tree(&seed_store), seed_tree);
    assert_eq!(inode(&seed_blob), (seed_id, 1));
    assert_eq!(digest(&executable(&a)), a_binary);
    expect_output(&a, "a:true:17");
    expect_output(&b, "b:false:23");
    expect_output(&seed, "seed:true:17");
    println!("forced writes: copy did not touch the store; hardlink changed only the private blob; seed and A output unchanged");
}
