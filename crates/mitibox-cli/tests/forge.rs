use std::path::Path;
use std::process::{Command, Output};

fn cli(dir: &Path) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_mitibox"));
    cmd.arg("--socket").arg(dir.join("missing.sock"));
    cmd
}

fn assert_error(output: Output, expected: &str) {
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains(expected), "expected {expected:?}: {stderr}");
}

#[test]
fn forge_commands_accept_shared_flags_and_reject_unpinned_images_without_a_daemon() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = tmp.path().join("state");
    for subcommand in ["prepare", "verify"] {
        let mut cmd = cli(tmp.path());
        cmd.args(["rust", "forge", subcommand]);
        if subcommand == "prepare" {
            cmd.args(["--binary", "forge", "--backend", "backend.so"]);
        }
        let output = cmd
            .args(["--image", "rust:latest", "--state-dir"])
            .arg(&state_dir)
            .arg("--podman-bin")
            .arg(tmp.path().join("missing-podman"))
            .arg("--json")
            .output()
            .unwrap();
        assert_error(output, "must be pinned by digest");
        assert!(!state_dir.exists());
    }
}

#[test]
fn remote_podman_is_rejected_before_preparation_or_image_lookup() {
    let tmp = tempfile::tempdir().unwrap();
    let image = format!("localhost/rust@sha256:{}", "a".repeat(64));
    let out = cli(tmp.path())
        .env("CONTAINER_HOST", "unix:///absent.sock")
        .args([
            "rust",
            "seed",
            "build",
            "--forge-store",
            "--image",
            &image,
            "--source",
            ".",
            "--project",
            "demo",
            "--dep-bundle",
            "rdep_0123456789abcdef",
            "--podman-bin",
            "/bin/false",
        ])
        .output()
        .unwrap();
    assert_error(out, "Remote mode is configured by CONTAINER_HOST");
    for action in ["prepare", "verify"] {
        let mut cmd = cli(tmp.path());
        cmd.env("CONTAINER_HOST", "unix:///absent.sock").args([
            "rust",
            "forge",
            action,
            "--image",
            &image,
            "--podman-bin",
            "/bin/false",
        ]);
        if action == "prepare" {
            cmd.args(["--binary", "missing", "--backend", "missing"]);
        }
        assert_error(
            cmd.output().unwrap(),
            "Remote mode is configured by CONTAINER_HOST",
        );
    }
}

#[test]
fn forge_prepare_requires_both_tool_paths() {
    let tmp = tempfile::tempdir().unwrap();
    let output = cli(tmp.path())
        .args(["rust", "forge", "prepare", "--image", "rust:latest"])
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(2));
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("--binary") && stderr.contains("--backend"));
}

#[test]
fn rust_backend_selection_is_checked_before_connecting() {
    let tmp = tempfile::tempdir().unwrap();
    let create = || {
        let mut cmd = cli(tmp.path());
        cmd.args(["env", "create", "--from-dir"])
            .arg(tmp.path().join("missing-project"));
        cmd
    };

    let output = create().args(["--rust-backend", "cargo"]).output().unwrap();
    assert_error(
        output,
        "--rust-backend is only valid with --profile rust-shell",
    );

    let rust_create = || {
        let mut cmd = create();
        cmd.args(["--profile", "rust-shell", "--project", "test-project"]);
        cmd
    };
    for backend in ["forge", "forge-or-cargo"] {
        for (args, expected) in [
            (
                &["--rust-compiler-cache"][..],
                "--rust-compiler-cache requires --rust-backend cargo",
            ),
            (
                &["--rust-warm-seed", "rseed_test"][..],
                if backend == "forge" {
                    "Forge store reuse requires --trusted-dev-project"
                } else {
                    "--rust-warm-seed requires --rust-backend cargo or forge"
                },
            ),
        ] {
            let output = rust_create()
                .args(["--rust-backend", backend])
                .args(args)
                .output()
                .unwrap();
            assert_error(output, expected);
        }

        let output = rust_create()
            .args(["--rust-backend", backend])
            .output()
            .unwrap();
        assert_error(output, "could not connect to MitiBox daemon");
    }

    let output = rust_create()
        .args([
            "--rust-backend",
            "forge",
            "--trusted-dev-project",
            "test-project",
            "--rust-warm-seed",
            "rseed_test",
        ])
        .output()
        .unwrap();
    assert_error(output, "could not connect to MitiBox daemon");

    for selection in [None, Some("cargo")] {
        let mut cmd = rust_create();
        cmd.args(["--rust-compiler-cache", "--rust-warm-seed", "rseed_test"]);
        if let Some(backend) = selection {
            cmd.args(["--rust-backend", backend]);
        }
        assert_error(cmd.output().unwrap(), "could not connect to MitiBox daemon");
    }
}
