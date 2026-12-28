use std::path::Path;

use mitibox_protocol::{ApiError, ErrorCode};

use super::TOOLCHAIN;

const GUEST: &str = "/mitibox/rust/forge";

/// The guest-only `cargo` entry point delegates to Forge, which must invoke the real Cargo.
pub(crate) fn add_guest_args(args: &mut Vec<String>, tools: &Path) {
    let bin = format!("/usr/local/rustup/toolchains/{TOOLCHAIN}/bin");
    args.extend([
        "--mount".into(),
        format!("type=bind,src={},dst={GUEST},ro=true", tools.display()),
    ]);
    for value in [
        format!("PATH={GUEST}:{bin}:/usr/local/cargo/bin:/usr/local/bin:/usr/bin:/bin"),
        format!("FORGE_CARGO={bin}/cargo"),
        format!("FORGE_RUSTC={bin}/rustc"),
        format!("FORGE_BACKEND={GUEST}/librustc_codegen_forge.so"),
        "FORGE_HOME=/data/forge".into(),
        "FORGE_STORE=/data/forge/store".into(),
        "FORGE_STORE_LINK_MODE=copy".into(),
        "FORGE_OFFLINE=1".into(),
        "FORGE_NO_LLVM_FALLBACK=1".into(),
    ] {
        args.extend(["-e".into(), value]);
    }
}

// Use the same mount and executable lookup as a build. A matching release string alone
// does not establish that this image can load the plugin and link an executable.
pub(super) const CHECK: &str = r#"set -eu
cd /tmp
mkdir src
printf '[package]\nname="probe"\nversion="0.1.0"\nedition="2021"\n' > Cargo.toml
printf 'fn main() { println!("verified"); }\n' > src/main.rs
case "$(cargo --version)" in 'forge v0.2.4 '*) ;; *) exit 1 ;; esac
cargo build --offline -j1
test "$(/data/target/debug/probe)" = verified
test -d "$FORGE_STORE"
"#;

pub(crate) fn probe(podman: &Path, image_id: &str, tools: &Path) -> Result<(), ApiError> {
    run_check(podman, image_id, tools, None)
}

/// Validate the actual Forge format and referenced blob digests after builder teardown.
/// Only the pinned verifier sees the sealed staging tree, never a project process.
pub(crate) fn verify_store(
    podman: &Path,
    image_id: &str,
    tools: &Path,
    store: &Path,
) -> Result<(), ApiError> {
    run_check(podman, image_id, tools, Some(store))
}

pub(super) fn verified_units(output: &std::process::Output) -> bool {
    output.status.success()
        && String::from_utf8_lossy(&output.stdout).lines().any(|line| {
            line.split_once(" units verified, 0 damaged")
                .and_then(|(prefix, _)| prefix.split_whitespace().next_back())
                .and_then(|count| count.parse::<u64>().ok())
                .is_some_and(|count| count > 0)
        })
}

fn run_check(
    podman: &Path,
    image_id: &str,
    tools: &Path,
    store: Option<&Path>,
) -> Result<(), ApiError> {
    let mut args = crate::podman::extra_bench_podman_args();
    add_guest_args(&mut args, tools);
    let check = if let Some(path) = store {
        args.extend([
            "--mount".into(),
            format!(
                "type=bind,src={},dst=/mitibox/units,ro=true",
                path.display()
            ),
        ]);
        "FORGE_STORE=/mitibox/units exec /mitibox/rust/forge/forge store verify --dry-run"
    } else {
        CHECK
    };
    let result = super::local_podman(podman)
        .args([
            "run",
            "--rm",
            "--pull=never",
            "--network=none",
            "--read-only",
            "--read-only-tmpfs=false",
            "--cap-drop=ALL",
            "--security-opt=no-new-privileges:true",
            "--userns=keep-id:uid=1000,gid=1000",
            "--user=1000:1000",
            "--cpus=1",
            "--memory=512m",
            "--memory-swap=512m",
            "--pids-limit=64",
            if store.is_some() {
                "--timeout=180"
            } else {
                "--timeout=30"
            },
            "--tmpfs=/tmp:rw,nosuid,nodev,mode=1777,size=16m",
            "--tmpfs=/data:rw,exec,nosuid,nodev,mode=1777,size=128m",
            "-e",
            "HOME=/tmp",
            "-e",
            "CARGO_HOME=/tmp/cargo",
            "-e",
            "CARGO_NET_OFFLINE=true",
            "-e",
            "CARGO_TARGET_DIR=/data/target",
        ])
        .args(args)
        .args([image_id, "/bin/sh", "-c", check])
        .output()
        .map_err(|e| {
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("Forge probe failed: {e}"),
            )
        })?;
    if store.is_some() && !verified_units(&result) {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "Forge could not verify a nonempty unit store; nothing was published",
        )
        .with_detail("reason", "corrupt_warm_seed"));
    }
    if !result.status.success() {
        return Err(ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!(
                "Offline Forge build probe failed ({}): {}",
                result.status,
                String::from_utf8_lossy(&result.stderr).trim()
            ),
        )
        .with_detail("reason", "forge_probe_failed"));
    }
    Ok(())
}
