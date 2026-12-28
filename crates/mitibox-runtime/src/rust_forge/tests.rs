use super::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::process::Command;
use RustBuildBackend::{Cargo, Forge, ForgeOrCargo};

fn pinned() -> RustToolchainRecord {
    RustToolchainRecord {
        toolchain: TOOLCHAIN.into(),
        rustc_release: "1.100.1".into(),
        rustc_commit_hash: COMMIT.into(),
        cargo_version: CARGO.into(),
        target: TARGET.into(),
    }
}

#[test]
fn fallback_is_explicit_and_sticky_but_corruption_is_fatal() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let tc = pinned();
    let err = resolve(&state, Forge, &tc).unwrap_err();
    assert_eq!(err.details["reason"], "missing_forge_tools");
    let (saved, tools) = resolve(&state, ForgeOrCargo, &tc).unwrap();
    assert!(tools.is_none() && saved.llvm_fallback);
    assert_eq!(saved.active, Cargo);
    assert_eq!(
        saved.fallback_reason.as_deref(),
        Some("missing_forge_tools")
    );
    assert!(resume(&state, Forge, &tc, Some(&saved)).is_err());
    assert!(resume(&state, Forge, &tc, None).is_err());
    assert!(resume(&state, Cargo, &tc, None).unwrap().is_none());
    fs::create_dir(&state).unwrap();
    fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
    fs::write(state.join("rust-forge"), b"corrupt").unwrap();
    assert!(resume(&state, ForgeOrCargo, &tc, Some(&saved))
        .unwrap()
        .is_none());
    assert_eq!(
        resolve(&state, ForgeOrCargo, &tc).unwrap_err().details["reason"],
        "corrupt_forge_tools"
    );
    let (plain, tools) = resolve(&state, Cargo, &tc).unwrap();
    assert!(tools.is_none() && !plain.llvm_fallback && plain.compatible.is_none());
}

#[test]
fn incompatible_image_or_target_cannot_select_forge() {
    for field in ["toolchain", "release", "commit", "cargo", "target"] {
        let mut tc = pinned();
        match field {
            "toolchain" => tc.toolchain = "stable".into(),
            "release" => tc.rustc_release = "1.101.0".into(),
            "commit" => tc.rustc_commit_hash.clear(),
            "cargo" => tc.cargo_version = "cargo 1.101.0".into(),
            _ => tc.target = "wasm32-unknown-unknown".into(),
        }
        let state = Path::new("/absent");
        assert_eq!(
            resolve(state, Forge, &tc).unwrap_err().details["reason"],
            "incompatible_forge_toolchain"
        );
        let (report, tools) = resolve(state, ForgeOrCargo, &tc).unwrap();
        assert!(tools.is_none() && report.llvm_fallback);
        assert_eq!(report.compatible, Some(false));
        assert_eq!(report.rustc_commit_hash, tc.rustc_commit_hash);
    }
}

// Run only in the disposable, offline container described in docs/rust-forge.md.
#[test]
#[ignore = "needs a capped Linux guest, the pinned toolchain and both release files"]
fn offline_forge_edit_and_invalidation() {
    let state = Path::new("/mitibox/rust");
    assert!(Path::new("/run/.containerenv").exists());
    assert!(!state.exists());
    let binary = Path::new("/inputs/forge");
    let backend = Path::new("/inputs/backend");
    let dir = prepare_files(state, binary, backend).unwrap();
    let (report, tools) = resolve(state, Forge, &pinned()).unwrap();
    assert_eq!(tools.as_ref(), Some(&dir));
    assert_eq!(report.active, Forge);
    assert!(!report.llvm_fallback);
    println!("{}", serde_json::to_string(&report).unwrap());
    assert_eq!(
        resume(state, Forge, &pinned(), Some(&report)).unwrap(),
        tools
    );

    // Expose the sealed install at the same path as the runtime's read-only bind.
    let guest = state.join("forge");
    fs::rename(&dir, &guest).unwrap();
    let mut args = vec![];
    add_guest_args(&mut args, &dir);
    let mut command = Command::new("/bin/sh");
    command
        .env_clear()
        .env("HOME", "/tmp")
        .env("CARGO_HOME", "/tmp/cargo")
        .env("CARGO_NET_OFFLINE", "true")
        .env("CARGO_TARGET_DIR", "/data/target");
    for pair in args.chunks_exact(2).filter(|p| p[0] == "-e") {
        let (key, value) = pair[1].split_once('=').unwrap();
        command.env(key, value);
    }
    let edits = r#"
set -ex
test -z "${RUSTC_WRAPPER:-}"
cargo --version
rustc -Vv
printf 'fn main() { println!("edit:{}", cfg!(debug_assertions)); }\n' > src/main.rs
for mode in true false; do
    if [ "$mode" = false ]; then export RUSTFLAGS='-C debug-assertions=off'; fi
    cargo build --offline --locked -j1
    result=$(/data/target/debug/probe)
    test "$result" = "edit:$mode"
    CARGO_TARGET_DIR=/data/clean-$mode "$FORGE_CARGO" build --offline --locked -j1
    test "$result" = "$(/data/clean-$mode/debug/probe)"
done
test -n "$(ls -A "$FORGE_STORE")"
if RUSTC_BOOTSTRAP=-1 CARGO_TARGET_DIR=/data/no-plugin cargo build --offline --locked -j1; then
    echo 'Forge unexpectedly accepted an LLVM-only build' >&2
    exit 1
fi
"#;
    assert!(command
        .args(["-c", &format!("{}\n{edits}", guest::CHECK)])
        .status()
        .unwrap()
        .success());
    fs::rename(&guest, &dir).unwrap();
    let plugin = dir.join("librustc_codegen_forge.so");
    fs::set_permissions(&plugin, fs::Permissions::from_mode(0o600)).unwrap();
    use std::os::unix::fs::FileExt;
    fs::File::options()
        .write(true)
        .open(&plugin)
        .unwrap()
        .write_all_at(b"bad", 0)
        .unwrap();
    fs::set_permissions(&plugin, fs::Permissions::from_mode(0o400)).unwrap();
    let err = resolve(state, ForgeOrCargo, &pinned()).unwrap_err();
    assert!(err.message.contains("SHA-256 pin mismatch"));
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::remove_file(plugin).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    assert!(resume(state, Forge, &pinned(), Some(&report)).is_err());
}
