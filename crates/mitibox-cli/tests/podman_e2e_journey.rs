//! Disposable live rootless Podman end-to-end journey driven through the standalone `mitibox`
//! CLI and `mitiboxd` daemon binaries.
//!
//! Explicitly separated from fake-runtime tests via `#[ignore]` so missing runtime prerequisites
//! cannot silently masquerade as a pass. Run with:
//!   cargo build --workspace
//!   cargo test -p mitibox-cli --test podman_e2e_journey -- --ignored --test-threads=1 --nocapture

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use serde_json::Value;
use sha2::{Digest, Sha256};

fn mitibox_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_mitibox"))
}

fn sibling_bin(name: &str) -> PathBuf {
    let mitibox = mitibox_bin();
    let dir = mitibox
        .parent()
        .expect("mitibox binary must have a parent directory");
    let candidate = dir.join(name);
    assert!(
        candidate.is_file(),
        "required binary '{}' not found next to mitibox at {}. Run `cargo build --workspace` first.",
        name,
        candidate.display()
    );
    candidate
}

fn resolve_test_pinned_image() -> String {
    if let Ok(raw) = std::env::var("MITIBOX_TEST_IMAGE") {
        if !raw.is_empty() {
            return raw;
        }
    }
    let tag = "localhost/mitibox-node-shell:v1";
    let out = Command::new("podman")
        .args(["image", "inspect", "--format", "{{.Digest}}", tag])
        .output()
        .expect("failed to run `podman image inspect` — is rootless Podman installed?");
    assert!(
        out.status.success(),
        "local profile image '{tag}' not found. Run `./profiles/node-shell/build-local-profile.sh` \
         or set MITIBOX_TEST_IMAGE=<repo>@sha256:<64-hex>. stderr: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let digest = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let repo = tag.split(':').next().unwrap();
    format!("{repo}@{digest}")
}

fn example_app_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("examples/offline-node-web")
}

fn copy_dir_recursive(src: &Path, dst: &Path) {
    fs::create_dir_all(dst).unwrap();
    for entry in fs::read_dir(src).unwrap() {
        let entry = entry.unwrap();
        let meta = fs::symlink_metadata(entry.path()).unwrap();
        let target = dst.join(entry.file_name());
        if meta.file_type().is_dir() {
            copy_dir_recursive(&entry.path(), &target);
        } else if meta.file_type().is_file() {
            fs::copy(entry.path(), &target).unwrap();
        }
    }
}

fn hash_tree(root: &Path) -> BTreeMap<String, String> {
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<String, String>) {
        for entry in fs::read_dir(dir).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            let rel = path
                .strip_prefix(base)
                .unwrap()
                .to_string_lossy()
                .into_owned();
            let meta = fs::symlink_metadata(&path).unwrap();
            if meta.file_type().is_dir() {
                out.insert(rel, "DIR".to_string());
                walk(base, &path, out);
            } else if meta.file_type().is_file() {
                let bytes = fs::read(&path).unwrap();
                let digest = hex::encode(Sha256::digest(&bytes));
                out.insert(rel, format!("FILE:{digest}"));
            } else {
                out.insert(rel, "OTHER".to_string());
            }
        }
    }
    let mut map = BTreeMap::new();
    walk(root, root, &mut map);
    map
}

struct DaemonProcess {
    child: Child,
    socket: PathBuf,
}

impl DaemonProcess {
    fn spawn(state_dir: &Path, socket: &Path, image: &str, trusted_project: Option<&str>) -> Self {
        let mitiboxd = sibling_bin("mitiboxd");
        let quotafs = sibling_bin("mitibox-quotafs");
        let mut cmd = Command::new(&mitiboxd);
        cmd.args([
            "--image",
            image,
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--socket",
            socket.to_str().unwrap(),
            "--quotafs-bin",
            quotafs.to_str().unwrap(),
        ]);
        if let Some(project) = trusted_project {
            cmd.args(["--trusted-dev-project", project]);
        }
        let child = cmd
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("failed to spawn mitiboxd");

        let mut proc = Self {
            child,
            socket: socket.to_path_buf(),
        };
        proc.wait_until_ready();
        proc
    }

    fn wait_until_ready(&mut self) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if let Some(status) = self.child.try_wait().unwrap() {
                let mut err_buf = String::new();
                if let Some(mut stderr) = self.child.stderr.take() {
                    let _ = stderr.read_to_string(&mut err_buf);
                }
                panic!("mitiboxd exited prematurely ({status}): {err_buf}");
            }
            let out = Command::new(mitibox_bin())
                .args(["--socket", self.socket.to_str().unwrap(), "--json", "status"])
                .output()
                .unwrap();
            if out.status.success() {
                return;
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("timed out waiting for mitiboxd to accept connections");
    }

    fn stop_gracefully(mut self) {
        let pid = self.child.id() as libc::pid_t;
        // SAFETY: sending SIGINT to our own spawned child process.
        unsafe {
            libc::kill(pid, libc::SIGINT);
        }
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(
                    status.success(),
                    "mitiboxd did not exit cleanly on SIGINT: {status}"
                );
                return;
            }
            if Instant::now() >= deadline {
                let _ = self.child.kill();
                let _ = self.child.wait();
                panic!("mitiboxd did not exit cleanly within 10s on SIGINT");
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

impl Drop for DaemonProcess {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let pid = self.child.id() as libc::pid_t;
            // SAFETY: signal our own child process on unwind cleanup.
            unsafe {
                libc::kill(pid, libc::SIGINT);
            }
            let deadline = Instant::now() + Duration::from_secs(5);
            while Instant::now() < deadline {
                if let Ok(Some(_)) = self.child.try_wait() {
                    return;
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn run_cli(socket: &Path, args: &[&str]) -> Output {
    let mut cmd = Command::new(mitibox_bin());
    cmd.args(["--socket", socket.to_str().unwrap()]);
    cmd.args(args);
    cmd.output().expect("failed to execute mitibox CLI")
}

fn run_cli_json(socket: &Path, args: &[&str]) -> Value {
    let mut full_args = vec!["--json"];
    full_args.extend_from_slice(args);
    let out = run_cli(socket, &full_args);
    assert!(
        out.status.success(),
        "mitibox {:?} failed (status {:?}):\nstdout: {}\nstderr: {}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "invalid JSON from mitibox {:?}: {e}\nstdout: {}",
            args,
            String::from_utf8_lossy(&out.stdout)
        )
    })
}

/// Attach to an existing shell via CLI, write `script`, wait until `ready_marker` appears on
/// stdout, then close stdin so `--detach-on-eof` detaches cleanly leaving the shell alive.
fn run_in_shell_and_detach(
    socket: &Path,
    env_id: &str,
    shell_id: &str,
    script: &str,
    ready_marker: &str,
) -> String {
    let mut child = Command::new(mitibox_bin())
        .args([
            "--socket",
            socket.to_str().unwrap(),
            "shell",
            "attach",
            env_id,
            shell_id,
            "--detach-on-eof",
            "--drain-ms",
            "150",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("failed to spawn mitibox shell attach");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = child.stdout.take().unwrap();
    stdin.write_all(script.as_bytes()).unwrap();
    stdin.flush().unwrap();

    // Read stdout in a background thread so we can wait deterministically for `ready_marker`
    // before closing stdin (which triggers clean `--detach-on-eof`).
    let marker = ready_marker.to_string();
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let reader_handle = std::thread::spawn(move || {
        let mut collected = Vec::new();
        let mut buf = [0u8; 1024];
        let mut signaled = false;
        while let Ok(n) = stdout.read(&mut buf) {
            if n == 0 {
                break;
            }
            collected.extend_from_slice(&buf[..n]);
            if !signaled && String::from_utf8_lossy(&collected).contains(&marker) {
                signaled = true;
                let _ = tx.send(String::from_utf8_lossy(&collected).into_owned());
            }
        }
        String::from_utf8_lossy(&collected).into_owned()
    });

    let wait_res = rx.recv_timeout(Duration::from_secs(20));
    drop(stdin); // Closes stdin -> CLI detaches cleanly via --detach-on-eof.

    let status = child.wait().expect("failed waiting for shell attach");
    let mut stderr_str = String::new();
    if let Some(mut err) = child.stderr.take() {
        let _ = err.read_to_string(&mut stderr_str);
    }
    let full_output = reader_handle.join().unwrap();

    assert!(
        wait_res.is_ok(),
        "timed out waiting for marker '{ready_marker}' in shell {shell_id} ({env_id}).\n\
         stdout:\n{full_output}\nstderr:\n{stderr_str}"
    );
    assert!(
        status.success(),
        "mitibox shell attach did not detach cleanly (status {status}):\nstderr:\n{stderr_str}"
    );
    full_output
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
    assert!(
        ids.trim().is_empty(),
        "found orphan container(s) for {env_id}: {}",
        ids.trim()
    );
}

fn assert_no_mounts_under(state_dir: &Path) {
    let resolved = fs::canonicalize(state_dir).unwrap();
    let target = resolved.to_str().unwrap().replace(' ', "\\040");
    let out = Command::new("podman")
        .args(["unshare", "cat", "/proc/self/mountinfo"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let info = String::from_utf8_lossy(&out.stdout);
    assert!(
        !info.contains(&target),
        "found leaked FUSE mount(s) under {target}"
    );
}

struct EnvCleanupGuard {
    socket: PathBuf,
    env_ids: Vec<String>,
}

impl Drop for EnvCleanupGuard {
    fn drop(&mut self) {
        // Even during unwind, require the daemon's exact run and storage ownership checks.
        for env_id in &self.env_ids {
            for args in [
                vec!["env", "stop", env_id],
                vec!["env", "delete", env_id, "--confirm", env_id],
            ] {
                let _ = Command::new(mitibox_bin())
                    .arg("--socket")
                    .arg(&self.socket)
                    .args(args)
                    .output();
            }
        }
    }
}

fn env_create_args<'a>(
    source: [&'a str; 2],
    name: &'a str,
    trusted_project: Option<&'a str>,
) -> Vec<&'a str> {
    let mut args = vec!["env", "create"];
    args.extend(source);
    args.extend([
        "--name",
        name,
        "--service",
        "web:3000",
        "--cpu-millicores",
        "500",
        "--memory-mib",
        "128",
        "--pids-max",
        "64",
        "--writable-disk-mib",
        "64",
    ]);
    if let Some(project) = trusted_project {
        args.extend(["--trusted-dev-project", project]);
    }
    args
}

#[test]
#[ignore = "requires local rootless Podman and staged pinned profile image"]
fn standalone_cli_two_port_3000_copies_end_to_end_journey() {
    run_two_port_3000_copies_journey(None);
}

#[test]
#[ignore = "requires local rootless Podman and staged pinned profile image"]
fn standalone_cli_trusted_two_port_3000_copies_end_to_end_journey() {
    run_two_port_3000_copies_journey(Some("demo"));
}

fn run_two_port_3000_copies_journey(trusted_project: Option<&str>) {
    let image = resolve_test_pinned_image();
    let tmp = tempfile::tempdir().unwrap();

    // Private 0700 state and socket directories.
    let state_dir = if trusted_project.is_some() {
        let alias = tmp.path().join("alias");
        std::os::unix::fs::symlink(tmp.path(), &alias).unwrap();
        alias.join("trusted state")
    } else {
        tmp.path().join("state")
    };
    let sock_dir = tmp.path().join("sock");
    for d in [&state_dir, &sock_dir] {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(d)
            .unwrap();
    }
    let sock = sock_dir.join("mitiboxd.sock");

    // Disposable copy of the offline project so we can prove zero source-tree mutation.
    let source_dir = tmp.path().join("source-offline-web");
    copy_dir_recursive(&example_app_dir(), &source_dir);
    let source_manifest_before = hash_tree(&source_dir);

    // 1. Start standalone mitiboxd against rootless Podman.
    let mut daemon = DaemonProcess::spawn(&state_dir, &sock, &image, trusted_project);
    let mut cleanup_guard = EnvCleanupGuard {
        socket: sock.clone(),
        env_ids: Vec::new(),
    };
    let status = run_cli_json(&sock, &["status"]);
    assert_eq!(status["runtime"]["ready"], true);
    assert_eq!(status["runtime"]["is_test_runtime"], false);
    assert_eq!(status["protocol_version"]["major"], 1);

    // 2. Create two copies of ONE offline project snapshot (never mounting source_dir).
    let created_a = run_cli_json(
        &sock,
        &env_create_args(
            ["--from-dir", source_dir.to_str().unwrap()],
            "copy-a",
            trusted_project,
        ),
    );
    let env_a = created_a["environment"]["env_id"]
        .as_str()
        .unwrap()
        .to_string();
    cleanup_guard.env_ids.push(env_a.clone());
    let snap_id = created_a["environment"]["snapshot_id"]
        .as_str()
        .unwrap()
        .to_string();

    let mut create_b = env_create_args(["--snapshot", &snap_id], "copy-b", trusted_project);
    create_b.extend(["--op-id", "op_create_b"]);
    let created_b = run_cli_json(&sock, &create_b);
    let env_b = created_b["environment"]["env_id"]
        .as_str()
        .unwrap()
        .to_string();
    cleanup_guard.env_ids.push(env_b.clone());
    assert_eq!(created_b["environment"]["snapshot_id"], snap_id);
    for created in [&created_a, &created_b] {
        let report = &created["environment"]["development"];
        assert_eq!(report["timings"]["snapshot_index_reused"], trusted_project.is_some());
        assert!(report["enforcement"].is_null());
    }
    if trusted_project.is_some() {
        let denied = run_cli(
            &sock,
            &env_create_args(["--snapshot", &snap_id], "denied", Some("unapproved")),
        );
        let stderr = String::from_utf8_lossy(&denied.stderr);
        assert!(
            !denied.status.success() && stderr.contains("not authorized for trusted development"),
            "expected refusal of an unapproved project, got {}: {stderr}",
            denied.status
        );
    }

    let listed = run_cli_json(&sock, &["env", "list"]);
    assert_eq!(listed.as_array().unwrap().len(), 2);

    // 3. Start both environments (generation 1).
    let start_a = run_cli_json(&sock, &["env", "start", &env_a]);
    assert_eq!(start_a["environment"]["run_generation"], 1);
    let start_b = run_cli_json(&sock, &["env", "start", &env_b]);
    assert_eq!(start_b["environment"]["run_generation"], 1);
    if trusted_project.is_none() {
        assert_eq!(start_a["environment"]["development"]["effective"], "standard");
        assert_eq!(start_a["environment"]["development"]["timings"]["container_inspections"], 2);
    } else {
        for start in [&start_a, &start_b] {
            let development = &start["environment"]["development"];
            assert_eq!(development["requested"], "trusted");
            assert_eq!(development["effective"], "trusted");
            assert!(development["fallback_reason"].is_null());
            assert_eq!(development["timings"]["container_inspections"], 1);
            let enforced = &development["enforcement"];
            assert_eq!(enforced["cpu_millicores"], 500);
            assert_eq!(enforced["memory_mib"], 128);
            assert_eq!(enforced["pids_max"], 64);
            // The 64 MiB disk cap includes 8 MiB /tmp, 2 MiB /run, and 4 MiB /dev/shm.
            assert_eq!(enforced["persistent_quota_bytes"], 50 * 1024 * 1024);
            assert_eq!(enforced["tmpfs_mib"], 14);
        }
    }

    // 4. Open independent terminals, perform distinct writes, launch port-3000 servers, and detach.
    let shell_a1 = run_cli_json(&sock, &["shell", "open", &env_a, "--detach"])["shell_id"]
        .as_str()
        .unwrap()
        .to_string();
    let shell_b1 = run_cli_json(&sock, &["shell", "open", &env_b, "--detach"])["shell_id"]
        .as_str()
        .unwrap()
        .to_string();

    std::thread::scope(|s| {
        let a = s.spawn(|| {
            run_in_shell_and_detach(
                &sock,
                &env_a,
                &shell_a1,
                "printf 'copy-a\\n' > /workspace/instance.txt\n\
                 printf 'note-from-a\\n' > /data/note.txt\n\
                 printf 'home-a\\n' > /home/mitibox/.env-marker\n\
                 node /workspace/server.js\n",
                "listening on http://127.0.0.1:3000",
            )
        });

        // Give copy-b's server its own session so it survives the daemon closing its PTY bridge.
        // Split the grep pattern so echoed shell input cannot satisfy the readiness check.
        let b = s.spawn(|| {
            run_in_shell_and_detach(
                &sock,
                &env_b,
                &shell_b1,
                "printf 'copy-b\\n' > /workspace/instance.txt\n\
                 printf 'note-from-b\\n' > /data/note.txt\n\
                 printf 'home-b\\n' > /home/mitibox/.env-marker\n\
                 node -e \"const fs=require('node:fs'),cp=require('node:child_process');const out=fs.openSync('/tmp/web.log','w');cp.spawn('node',['/workspace/server.js'],{detached:true,stdio:['ignore',out,out]}).unref();\"\n\
                 i=0; while ! grep -Fq 'listening on http://127.0.0.1:'3000 /tmp/web.log 2>/dev/null; do i=$((i+1)); [ $i -gt 50 ] && break; sleep 0.1; done; cat /tmp/web.log\n",
                "listening on http://127.0.0.1:3000",
            )
        });
        a.join().unwrap();
        b.join().unwrap();
    });
    if trusted_project.is_some() {
        for env_id in [&env_a, &env_b] {
            let inspected = run_cli_json(&sock, &["env", "inspect", env_id]);
            let first_shell_us = &inspected["development"]["timings"]["first_shell_us"];
            assert!(
                first_shell_us.is_u64(),
                "expected first-shell timing for {env_id}: {inspected}"
            );
        }
    }

    // Open a second independent terminal in copy-a while shell_a1 runs server.js, inspect files, then close it.
    let shell_a2 = run_cli_json(&sock, &["shell", "open", &env_a, "--detach"])["shell_id"]
        .as_str()
        .unwrap()
        .to_string();
    let a2_out = run_in_shell_and_detach(
        &sock,
        &env_a,
        &shell_a2,
        "echo SECOND_SHELL:$(cat /workspace/instance.txt):$(cat /data/note.txt)\n",
        "SECOND_SHELL:copy-a:note-from-a",
    );
    assert!(a2_out.contains("SECOND_SHELL:copy-a:note-from-a"));
    run_cli_json(&sock, &["shell", "close", &env_a, &shell_a2]);

    // 5. Inspect private services on both copies: both report listening on 127.0.0.1:3000.
    let svc_a = run_cli_json(&sock, &["service", "inspect", &env_a, "--name", "web"]);
    let svc_b = run_cli_json(&sock, &["service", "inspect", &env_b, "--name", "web"]);
    assert_eq!(svc_a["internal_port"], 3000);
    assert_eq!(svc_a["status"], "listening");
    assert_eq!(svc_b["internal_port"], 3000);
    assert_eq!(svc_b["status"], "listening");

    // 6. Simultaneous port-3000 HTTP (GET / + POST /echo) and WebSocket (/ws) requests on both copies.
    let (http_a, http_b, echo_a, echo_b, ws_a, ws_b) = std::thread::scope(|s| {
        let ha = s.spawn(|| run_cli_json(&sock, &["service", "http", &env_a, "--name", "web", "--path", "/"]));
        let hb = s.spawn(|| run_cli_json(&sock, &["service", "http", &env_b, "--name", "web", "--path", "/"]));
        let ea = s.spawn(|| {
            run_cli_json(
                &sock,
                &[
                    "service",
                    "http",
                    &env_a,
                    "--name",
                    "web",
                    "--method",
                    "POST",
                    "--path",
                    "/echo",
                    "--body",
                    "payload-a",
                ],
            )
        });
        let eb = s.spawn(|| {
            run_cli_json(
                &sock,
                &[
                    "service",
                    "http",
                    &env_b,
                    "--name",
                    "web",
                    "--method",
                    "POST",
                    "--path",
                    "/echo",
                    "--body",
                    "payload-b",
                ],
            )
        });
        let wa = s.spawn(|| {
            run_cli_json(
                &sock,
                &[
                    "service",
                    "ws",
                    &env_a,
                    "--name",
                    "web",
                    "--path",
                    "/ws",
                    "--send",
                    "ws-a-1",
                    "--send",
                    "ws-a-2",
                ],
            )
        });
        let wb = s.spawn(|| {
            run_cli_json(
                &sock,
                &[
                    "service",
                    "ws",
                    &env_b,
                    "--name",
                    "web",
                    "--path",
                    "/ws",
                    "--send",
                    "ws-b-1",
                    "--send",
                    "ws-b-2",
                ],
            )
        });
        (
            ha.join().unwrap(),
            hb.join().unwrap(),
            ea.join().unwrap(),
            eb.join().unwrap(),
            wa.join().unwrap(),
            wb.join().unwrap(),
        )
    });

    let body_a: Value = serde_json::from_str(http_a["body"].as_str().unwrap()).unwrap();
    let body_b: Value = serde_json::from_str(http_b["body"].as_str().unwrap()).unwrap();
    assert_eq!(body_a["instance"], "copy-a");
    assert_eq!(body_a["home_marker"], "home-a");
    assert_eq!(body_a["data_note"], "note-from-a");
    assert_eq!(body_a["port"], 3000);
    let hits_a_gen1 = body_a["hits"].as_u64().unwrap();
    assert!(hits_a_gen1 >= 1);

    assert_eq!(body_b["instance"], "copy-b");
    assert_eq!(body_b["home_marker"], "home-b");
    assert_eq!(body_b["data_note"], "note-from-b");
    assert_eq!(body_b["port"], 3000);
    let pid_b = body_b["pid"].as_u64().unwrap();
    let hits_b_initial = body_b["hits"].as_u64().unwrap();
    assert!(hits_b_initial >= 1);

    let echo_a_body: Value = serde_json::from_str(echo_a["body"].as_str().unwrap()).unwrap();
    let echo_b_body: Value = serde_json::from_str(echo_b["body"].as_str().unwrap()).unwrap();
    assert_eq!(echo_a_body["instance"], "copy-a");
    assert_eq!(echo_a_body["body"], "payload-a");
    assert_eq!(echo_b_body["instance"], "copy-b");
    assert_eq!(echo_b_body["body"], "payload-b");

    assert_eq!(ws_a["received"][0], "echo:copy-a:ws-a-1");
    assert_eq!(ws_a["received"][1], "echo:copy-a:ws-a-2");
    assert_eq!(ws_b["received"][0], "echo:copy-b:ws-b-1");
    assert_eq!(ws_b["received"][1], "echo:copy-b:ws-b-2");

    // 7. Reconnect read-only after disconnect and confirm bounded replay still shows the running server.
    let replay_child = Command::new(mitibox_bin())
        .args([
            "--socket",
            sock.to_str().unwrap(),
            "shell",
            "attach",
            &env_a,
            &shell_a1,
            "--read-only",
            "--replay-bytes",
            "4096",
            "--detach-on-eof",
            "--drain-ms",
            "200",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let replay_out = replay_child.wait_with_output().unwrap();
    assert!(
        replay_out.status.success(),
        "reconnect replay failed: {}",
        String::from_utf8_lossy(&replay_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&replay_out.stdout).contains("listening on http://127.0.0.1:3000"),
        "expected replay output from running server in shell_a1"
    );

    // 8. Stop copy-a while copy-b stays live; then restart mitiboxd and verify recovery + persistence.
    let stop_a = run_cli_json(&sock, &["env", "stop", &env_a, "--generation", "1"]);
    assert_eq!(stop_a["environment"]["state"]["state"], "stopped");

    // Verify copy-b stayed untouched while copy-a stopped.
    let http_b_after_a_stop =
        run_cli_json(&sock, &["service", "http", &env_b, "--name", "web", "--path", "/"]);
    let body_b2: Value =
        serde_json::from_str(http_b_after_a_stop["body"].as_str().unwrap()).unwrap();
    assert_eq!(body_b2["instance"], "copy-b");
    assert_eq!(body_b2["hits"].as_u64().unwrap(), hits_b_initial + 1);

    // Restart without any trusted project opt-in. The running copy keeps its original profile.
    daemon.stop_gracefully();
    daemon = DaemonProcess::spawn(&state_dir, &sock, &image, None);

    let inspect_b_after_restart = run_cli_json(&sock, &["env", "inspect", &env_b]);
    assert_eq!(inspect_b_after_restart["state"]["state"], "running");
    assert_eq!(inspect_b_after_restart["run_generation"], 1);
    if trusted_project.is_some() {
        let replay = run_cli_json(&sock, &create_b);
        assert_eq!(replay["replayed"], true);
        assert_eq!(replay["environment"], created_b["environment"]);
        let mut changed = env_create_args(["--snapshot", &snap_id], "copy-b", Some("other"));
        changed.extend(["--op-id", "op_create_b"]);
        let conflict = run_cli(&sock, &changed);
        assert!(!conflict.status.success());
        assert!(String::from_utf8_lossy(&conflict.stderr).contains("duplicate_operation_conflict"));
        let retained = &inspect_b_after_restart["development"];
        assert_eq!(retained["requested"], "trusted");
        assert_eq!(retained["effective"], "trusted");
        assert!(retained["fallback_reason"].is_null());
        assert_eq!(
            retained["enforcement"],
            start_b["environment"]["development"]["enforcement"]
        );
    }

    let ws_b_after_restart = run_cli_json(
        &sock,
        &[
            "service",
            "ws",
            &env_b,
            "--name",
            "web",
            "--path",
            "/ws",
            "--send",
            "survived-daemon-restart",
        ],
    );
    assert_eq!(
        ws_b_after_restart["received"][0],
        "echo:copy-b:survived-daemon-restart"
    );

    // 9. Resume copy-a to generation 2 and prove stale attachments are refused.
    let resume_a = run_cli_json(&sock, &["env", "resume", &env_a]);
    assert_eq!(resume_a["environment"]["state"]["state"], "running");
    assert_eq!(resume_a["environment"]["run_generation"], 2);
    if trusted_project.is_some() {
        let resumed = &resume_a["environment"]["development"];
        assert_eq!(resumed["requested"], "trusted");
        assert_eq!(resumed["effective"], "standard");
        assert_eq!(resumed["fallback_reason"], "project_not_authorized");
    }

    // Stale generation 1 shell attach refused.
    let stale_shell_gen1 = run_cli(
        &sock,
        &[
            "shell",
            "attach",
            &env_a,
            &shell_a1,
            "--generation",
            "1",
            "--detach-on-eof",
        ],
    );
    assert!(!stale_shell_gen1.status.success());
    let stale_shell_err = String::from_utf8_lossy(&stale_shell_gen1.stderr);
    assert!(
        stale_shell_err.contains("[stale_generation]"),
        "expected [stale_generation], got: {stale_shell_err}"
    );

    // Stale generation 1 service access refused.
    let stale_svc_gen1 = run_cli(
        &sock,
        &[
            "service",
            "http",
            &env_a,
            "--name",
            "web",
            "--generation",
            "1",
            "--path",
            "/",
        ],
    );
    assert!(!stale_svc_gen1.status.success());
    let stale_svc_err = String::from_utf8_lossy(&stale_svc_gen1.stderr);
    assert!(
        stale_svc_err.contains("[stale_generation]"),
        "expected [stale_generation], got: {stale_svc_err}"
    );

    // Old shell_a1 ID on generation 2 refused (stopped shells are never resurrected or silently replaced).
    let old_shell_gen2 = run_cli(
        &sock,
        &[
            "shell",
            "attach",
            &env_a,
            &shell_a1,
            "--generation",
            "2",
            "--detach-on-eof",
        ],
    );
    assert!(!old_shell_gen2.status.success());

    // Port 3000 is not listening yet on gen 2 (prior process was not resurrected).
    let not_listening_gen2 = run_cli(
        &sock,
        &[
            "service",
            "http",
            &env_a,
            "--name",
            "web",
            "--generation",
            "2",
            "--path",
            "/",
        ],
    );
    assert!(!not_listening_gen2.status.success());
    let nl_err = String::from_utf8_lossy(&not_listening_gen2.stderr);
    assert!(
        nl_err.contains("[service_not_listening]"),
        "expected [service_not_listening], got: {nl_err}"
    );

    // 10. Retained edits on copy-a after resume (workspace, home, data, and hits counter).
    let shell_a_gen2 = run_cli_json(&sock, &["shell", "open", &env_a, "--detach"])["shell_id"]
        .as_str()
        .unwrap()
        .to_string();
    run_in_shell_and_detach(
        &sock,
        &env_a,
        &shell_a_gen2,
        "node /workspace/server.js\n",
        "listening on http://127.0.0.1:3000",
    );

    let http_a_gen2 =
        run_cli_json(&sock, &["service", "http", &env_a, "--name", "web", "--path", "/"]);
    let body_a_gen2: Value =
        serde_json::from_str(http_a_gen2["body"].as_str().unwrap()).unwrap();
    assert_eq!(body_a_gen2["instance"], "copy-a");
    assert_eq!(body_a_gen2["home_marker"], "home-a");
    assert_eq!(body_a_gen2["data_note"], "note-from-a");
    assert_eq!(body_a_gen2["hits"].as_u64().unwrap(), hits_a_gen1 + 1);

    // 11. Targeted cleanup of copy-a while sibling copy-b remains completely unchanged.
    let del_running = run_cli(&sock, &["env", "delete", &env_a, "--confirm", &env_a]);
    assert!(!del_running.status.success());

    run_cli_json(&sock, &["env", "stop", &env_a, "--generation", "2"]);

    let del_wrong_confirm = run_cli(&sock, &["env", "delete", &env_a, "--confirm", &env_b]);
    assert!(!del_wrong_confirm.status.success());

    let del_a = run_cli_json(
        &sock,
        &[
            "env",
            "delete",
            &env_a,
            "--confirm",
            &env_a,
            "--generation",
            "2",
        ],
    );
    assert_eq!(del_a["deleted"], true);
    assert_no_orphan_containers(&env_a);

    // Verify sibling copy-b is completely unchanged after copy-a was deleted.
    let list_after_del_a = run_cli_json(&sock, &["env", "list"]);
    let remaining = list_after_del_a.as_array().unwrap();
    assert_eq!(remaining.len(), 1);
    assert_eq!(remaining[0]["env_id"], env_b);

    let http_b_final =
        run_cli_json(&sock, &["service", "http", &env_b, "--name", "web", "--path", "/"]);
    let body_b_final: Value =
        serde_json::from_str(http_b_final["body"].as_str().unwrap()).unwrap();
    assert_eq!(body_b_final["instance"], "copy-b");
    assert_eq!(body_b_final["home_marker"], "home-b");
    assert_eq!(body_b_final["data_note"], "note-from-b");
    assert_eq!(body_b_final["pid"], pid_b);
    assert_eq!(body_b_final["hits"].as_u64().unwrap(), hits_b_initial + 2);

    let ws_b_final = run_cli_json(
        &sock,
        &[
            "service",
            "ws",
            &env_b,
            "--name",
            "web",
            "--path",
            "/ws",
            "--send",
            "sibling-intact",
        ],
    );
    assert_eq!(ws_b_final["received"][0], "echo:copy-b:sibling-intact");

    if trusted_project.is_some() {
        // Simulate a durable request that no longer matches the running helper. The tmpfs
        // sizes are identical at 64 and 65 MiB; only the persistent quota differs.
        daemon.stop_gracefully();
        let path = state_dir.join("daemon/state.json");
        let mut state: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        state["environments"][&env_b]["resources"]["writable_disk_mib"] = 65.into();
        fs::write(&path, serde_json::to_vec(&state).unwrap()).unwrap();
        daemon = DaemonProcess::spawn(&state_dir, &sock, &image, None);
        let uncertain = run_cli_json(&sock, &["env", "inspect", &env_b]);
        assert_eq!(uncertain["state"]["state"], "uncertain");
        assert!(uncertain["state"]["reason"].as_str().unwrap().contains("resource limits"));
        assert!(uncertain["development"]["enforcement"].is_null());
        assert!(!run_cli(&sock, &["shell", "open", &env_b, "--detach"]).status.success());
    }

    // 12. Clean teardown of copy-b and daemon, plus zero orphans/mounts and unchanged original source.
    run_cli_json(&sock, &["env", "stop", &env_b, "--generation", "1"]);
    let del_b = run_cli_json(
        &sock,
        &[
            "env",
            "delete",
            &env_b,
            "--confirm",
            &env_b,
            "--generation",
            "1",
        ],
    );
    assert_eq!(del_b["deleted"], true);

    cleanup_guard.env_ids.clear();
    daemon.stop_gracefully();

    assert_no_orphan_containers(&env_a);
    assert_no_orphan_containers(&env_b);
    assert_no_mounts_under(&state_dir);

    let source_manifest_after = hash_tree(&source_dir);
    assert_eq!(
        source_manifest_before, source_manifest_after,
        "original local source directory was mutated during the journey!"
    );
}
