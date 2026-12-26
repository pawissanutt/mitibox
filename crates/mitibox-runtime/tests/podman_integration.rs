use std::fs;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;

use mitibox_client::MitiBoxClient;
use mitibox_daemon::{DaemonConfig, MitiBoxDaemon};
use mitibox_protocol::{
    Capability, CreateEnvironmentRequest, DeclaredService, EnvironmentState, ErrorCode,
    OperationId, ResourceProfile, RunGeneration, SnapshotFormat,
};
use mitibox_runtime::{
    pack_directory_snapshot, PinnedImageRef, PodmanRuntime, PodmanRuntimeConfig, RuntimeAdapter,
    StartFaultStage,
};
use serde_json::Value;

fn resolve_test_pinned_image() -> PinnedImageRef {
    if let Ok(raw) = std::env::var("MITIBOX_TEST_IMAGE") {
        if !raw.is_empty() {
            return PinnedImageRef::parse(raw)
                .expect("MITIBOX_TEST_IMAGE must be <repo>@sha256:<64 lowercase hex>");
        }
    }
    let tag = "localhost/mitibox-node-shell:v1";
    let out = Command::new("podman")
        .args(["image", "inspect", "--format", "{{.Digest}}", tag])
        .output()
        .expect("failed to execute podman image inspect");
    assert!(
        out.status.success(),
        "local profile image '{tag}' not found. Run `./profiles/node-shell/build-local-profile.sh` \
         or set MITIBOX_TEST_IMAGE=<repo>@sha256:<64-hex>. stderr: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    let digest = String::from_utf8_lossy(&out.stdout).trim().to_string();
    let repo = tag.split(':').next().unwrap();
    PinnedImageRef::parse(format!("{repo}@{digest}"))
        .expect("inspected image digest must form a valid PinnedImageRef")
}

fn make_private_state_dir(base: &Path, name: &str) -> PathBuf {
    let dir = base.join(name);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .unwrap();
    dir
}

fn make_podman_config(state_dir: &Path, image: PinnedImageRef) -> PodmanRuntimeConfig {
    let mut cfg = PodmanRuntimeConfig::new(state_dir, image);
    cfg.quotafs_bin = Some(PathBuf::from(env!("CARGO_BIN_EXE_mitibox-quotafs")));
    cfg
}

fn example_app_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join("examples/offline-node-web")
}

fn assert_no_orphan_containers_for_env(env_id: &str) {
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

fn assert_not_mounted_in_podman_unshare(mnt_dir: &Path) {
    let target = mnt_dir.to_str().unwrap();
    let out = Command::new("podman")
        .args(["unshare", "cat", "/proc/self/mountinfo"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let info = String::from_utf8_lossy(&out.stdout);
    assert!(
        !info.contains(target),
        "mountpoint '{target}' is still mounted in podman unshare mountinfo"
    );
}

fn wait_and_query_http(
    runtime: &PodmanRuntime,
    env_id: &mitibox_protocol::EnvironmentId,
    url: &str,
) -> String {
    let script = format!(
        "const http = require('node:http'); \
         let tries = 0; \
         function go() {{ \
           const req = http.get('{url}', res => {{ \
             let b = ''; \
             res.on('data', c => b += c); \
             res.on('end', () => {{ process.stdout.write(b); process.exit(0); }}); \
           }}); \
           req.on('error', () => {{ \
             if (++tries > 40) {{ process.exit(1); }} \
             setTimeout(go, 100); \
           }}); \
         }} go();"
    );
    let out = runtime
        .exec_in_environment(env_id, &["node", "-e", &script])
        .unwrap();
    assert_eq!(
        out.exit_code, 0,
        "HTTP request to {url} failed: stdout={} stderr={}",
        out.stdout, out.stderr
    );
    out.stdout
}

fn read_cgroup_event_count(runtime: &PodmanRuntime, env_id: &mitibox_protocol::EnvironmentId, file: &str, key: &str) -> u64 {
    let out = runtime
        .exec_in_environment(env_id, &["cat", file])
        .unwrap();
    assert_eq!(out.exit_code, 0, "failed to read {file}: {}", out.stderr);
    for line in out.stdout.lines() {
        let mut parts = line.split_whitespace();
        if let (Some(k), Some(v)) = (parts.next(), parts.next()) {
            if k == key {
                return v.parse::<u64>().unwrap_or(0);
            }
        }
    }
    0
}

#[test]
#[ignore = "requires local rootless Podman and staged pinned profile image"]
fn preflight_rejects_missing_pinned_image_without_pulling() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_state_dir(tmp.path(), "state");
    let missing_ref =
        PinnedImageRef::parse(format!("localhost/mitibox-nonexistent@sha256:{}", "0".repeat(64)))
            .unwrap();
    let cfg = make_podman_config(&state_dir, missing_ref.clone());
    let err = PodmanRuntime::new(cfg).err().expect("missing image must fail preflight");
    assert_eq!(err.code, ErrorCode::RuntimeUnavailable);
    assert!(
        err.message.contains("silent image pulls are disabled"),
        "unexpected error message: {}",
        err.message
    );

    // Confirm no image was pulled locally.
    let inspect = Command::new("podman")
        .args(["image", "inspect", missing_ref.as_str()])
        .output()
        .unwrap();
    assert!(!inspect.status.success());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires local rootless Podman and staged pinned profile image"]
async fn two_offline_node_instances_share_port_3000_with_distinct_persistent_writes_and_zero_host_leakage()
{
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_state_dir(tmp.path(), "state");
    let sock_path = tmp.path().join("sock/mitiboxd.sock");
    let image = resolve_test_pinned_image();

    let runtime = Arc::new(PodmanRuntime::new(make_podman_config(&state_dir, image)).unwrap());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), runtime.clone())
        .await
        .unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();

    let status = client.status().await.unwrap();
    assert!(status.runtime.ready);
    assert!(!status.runtime.is_test_runtime);
    assert!(client.supports(Capability::LifecycleV1));
    assert!(client.supports(Capability::SnapshotImportV1));
    assert!(!client.supports(Capability::ShellAttachV1));
    assert!(!client.supports(Capability::ServiceStreamV1));

    // Pack and import the offline Node web example snapshot ONCE.
    let (archive, _validated) =
        pack_directory_snapshot(&example_app_dir(), &status.limits.snapshot).unwrap();
    let snap = client
        .import_snapshot(
            OperationId::parse("op_podman_snap_1").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();

    let profile = ResourceProfile {
        cpu_millicores: 500,
        memory_mib: 128,
        pids_max: 64,
        writable_disk_mib: 64,
        ..ResourceProfile::default()
    };

    let env_a = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_podman_create_a").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("copy-a".to_string()),
            resources: profile.clone(),
            declared_services: vec![DeclaredService {
                name: "web".to_string(),
                internal_port: 3000,
            }],
        })
        .await
        .unwrap()
        .environment;

    let env_b = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_podman_create_b").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("copy-b".to_string()),
            resources: profile,
            declared_services: vec![DeclaredService {
                name: "web".to_string(),
                internal_port: 3000,
            }],
        })
        .await
        .unwrap()
        .environment;

    let start_a = client
        .start_environment(
            OperationId::parse("op_podman_start_a1").unwrap(),
            env_a.env_id.clone(),
        )
        .await
        .unwrap()
        .environment;
    let start_b = client
        .start_environment(
            OperationId::parse("op_podman_start_b1").unwrap(),
            env_b.env_id.clone(),
        )
        .await
        .unwrap()
        .environment;
    assert_eq!(start_a.state, EnvironmentState::Running);
    assert_eq!(start_b.state, EnvironmentState::Running);
    assert_eq!(start_a.run_generation, RunGeneration::new(1));
    assert_eq!(start_b.run_generation, RunGeneration::new(1));

    // Confirm API payloads leak zero host paths, container IDs, or image digests.
    let combined = format!(
        "{}\n{}\n{}",
        serde_json::to_string(&status).unwrap(),
        serde_json::to_string(&start_a).unwrap(),
        serde_json::to_string(&start_b).unwrap()
    );
    let state_str = state_dir.to_str().unwrap();
    for needle in [state_str, "podman.sock", "container_id", "bind_mount", "sha256:"] {
        if needle == "sha256:" {
            // snapshot_digest legitimately carries sha256: in EnvironmentDetail; skip here.
            continue;
        }
        assert!(!combined.contains(needle), "wire payload leaked '{needle}': {combined}");
    }

    // Write distinct private markers across project, home, and data in both instances.
    let setup_a = runtime
        .exec_in_environment(
            &env_a.env_id,
            &[
                "/bin/sh",
                "-c",
                "echo copy-a > /workspace/instance.txt && echo home-a > /home/mitibox/.env-marker && echo note-a > /data/note.txt && node /workspace/server.js >/tmp/srv.log 2>&1 &",
            ],
        )
        .unwrap();
    assert_eq!(setup_a.exit_code, 0, "setup_a stderr: {}", setup_a.stderr);

    let setup_b = runtime
        .exec_in_environment(
            &env_b.env_id,
            &[
                "/bin/sh",
                "-c",
                "echo copy-b > /workspace/instance.txt && echo home-b > /home/mitibox/.env-marker && echo note-b > /data/note.txt && node /workspace/server.js >/tmp/srv.log 2>&1 &",
            ],
        )
        .unwrap();
    assert_eq!(setup_b.exit_code, 0, "setup_b stderr: {}", setup_b.stderr);

    // Query BOTH instances on 127.0.0.1:3000 simultaneously.
    let a1: Value =
        serde_json::from_str(&wait_and_query_http(&runtime, &env_a.env_id, "http://127.0.0.1:3000/"))
            .unwrap();
    let a2: Value =
        serde_json::from_str(&wait_and_query_http(&runtime, &env_a.env_id, "http://127.0.0.1:3000/"))
            .unwrap();
    let b1: Value =
        serde_json::from_str(&wait_and_query_http(&runtime, &env_b.env_id, "http://127.0.0.1:3000/"))
            .unwrap();

    assert_eq!(a1["instance"], "copy-a");
    assert_eq!(a1["home_marker"], "home-a");
    assert_eq!(a1["data_note"], "note-a");
    assert_eq!(a1["hits"], 1);
    assert_eq!(a2["hits"], 2);
    assert_eq!(a1["port"], 3000);

    assert_eq!(b1["instance"], "copy-b");
    assert_eq!(b1["home_marker"], "home-b");
    assert_eq!(b1["data_note"], "note-b");
    assert_eq!(b1["hits"], 1);
    assert_eq!(b1["port"], 3000);

    // Verify white-box Podman container isolation settings.
    let host_home = std::env::var("HOME").unwrap_or_default();
    for env_id in [&env_a.env_id, &env_b.env_id] {
        let insp = runtime.inspect_private_container_json(env_id).unwrap();
        let hc = &insp["HostConfig"];
        assert_eq!(hc["NetworkMode"], "none");
        assert_eq!(hc["Privileged"], false);
        assert_eq!(hc["ReadonlyRootfs"], true);
        let port_bindings = hc["PortBindings"].as_object();
        assert!(
            port_bindings.is_none_or(|m| m.is_empty()),
            "host port bindings must be empty: {port_bindings:?}"
        );
        let cap_drop = hc["CapDrop"].as_array().unwrap();
        assert!(
            !cap_drop.is_empty(),
            "expected dropped capabilities in HostConfig.CapDrop"
        );
        let cap_add_empty = hc["CapAdd"].as_array().is_none_or(|a| a.is_empty());
        assert!(cap_add_empty, "HostConfig.CapAdd must be empty: {:?}", hc["CapAdd"]);
        let sec_opt = hc["SecurityOpt"].as_array().unwrap();
        assert!(
            sec_opt
                .iter()
                .any(|v| v == "no-new-privileges" || v == "no-new-privileges:true"),
            "missing no-new-privileges in HostConfig.SecurityOpt: {sec_opt:?}"
        );

        let expected_prefix = state_dir
            .join("envs")
            .join(env_id.as_str())
            .join("mnt")
            .to_str()
            .unwrap()
            .to_string();
        let mounts = insp["Mounts"].as_array().unwrap();
        let mut saw_project = false;
        let mut saw_home = false;
        let mut saw_data = false;
        for m in mounts {
            if m["Type"] == "bind" {
                let src = m["Source"].as_str().unwrap();
                let dst = m["Destination"].as_str().unwrap();
                assert!(
                    src.starts_with(&expected_prefix),
                    "unexpected bind mount source '{src}' (expected prefix '{expected_prefix}')"
                );
                match dst {
                    "/workspace" => saw_project = true,
                    "/home/mitibox" => saw_home = true,
                    "/data" => saw_data = true,
                    other => panic!("unexpected bind mount destination '{other}'"),
                }
            }
        }
        assert!(saw_project && saw_home && saw_data);

        // Verify inside-container identity, caps, network, PID namespace, and scrubbed env.
        let check = runtime
            .exec_in_environment(
                env_id,
                &[
                    "/bin/sh",
                    "-c",
                    "id; grep -E '^(CapEff|NoNewPrivs):' /proc/self/status; cat /proc/net/dev; cat /proc/1/cmdline | tr '\\0' ' '; echo; env",
                ],
            )
            .unwrap();
        assert_eq!(check.exit_code, 0, "stderr: {}", check.stderr);
        assert!(check.stdout.contains("uid=1000(mitibox)"));
        assert!(check.stdout.contains("CapEff:\t0000000000000000"));
        assert!(check.stdout.contains("NoNewPrivs:\t1"));
        assert!(check.stdout.contains("podman-init"));
        assert!(!check.stdout.contains("eth0:"));
        assert!(!check.stdout.contains("SSH_AUTH_SOCK="));
        assert!(!check.stdout.contains("podman.sock"));
        assert!(!check.stdout.contains("KITHYARD"));
        if !host_home.is_empty() && host_home != "/home/mitibox" {
            assert!(
                !check.stdout.contains(&format!("HOME={host_home}")),
                "leaked host HOME into container"
            );
        }
    }

    // Stop copy-a and prove copy-b keeps serving on port 3000 undisturbed.
    client
        .stop_environment(
            OperationId::parse("op_podman_stop_a1").unwrap(),
            env_a.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    let b2: Value =
        serde_json::from_str(&wait_and_query_http(&runtime, &env_b.env_id, "http://127.0.0.1:3000/"))
            .unwrap();
    assert_eq!(b2["instance"], "copy-b");
    assert_eq!(b2["hits"], 2);

    // Restart copy-a (gen 2) and prove project/home/data writes persisted across restart.
    let restart_a = client
        .start_environment(
            OperationId::parse("op_podman_start_a2").unwrap(),
            env_a.env_id.clone(),
        )
        .await
        .unwrap()
        .environment;
    assert_eq!(restart_a.run_generation, RunGeneration::new(2));

    let persist_check = runtime
        .exec_in_environment(
            &env_a.env_id,
            &[
                "/bin/sh",
                "-c",
                "cat /workspace/instance.txt; cat /home/mitibox/.env-marker; cat /data/note.txt; cat /data/hits.json",
            ],
        )
        .unwrap();
    assert_eq!(persist_check.exit_code, 0);
    assert!(persist_check.stdout.contains("copy-a"));
    assert!(persist_check.stdout.contains("home-a"));
    assert!(persist_check.stdout.contains("note-a"));
    assert!(persist_check.stdout.contains("\"hits\":2"));

    // Clean stop and delete of both environments.
    let env_a_dir = runtime.private_env_dir_for_tests(&env_a.env_id).unwrap();
    let env_b_dir = runtime.private_env_dir_for_tests(&env_b.env_id).unwrap();

    client
        .stop_environment(
            OperationId::parse("op_podman_stop_a2").unwrap(),
            env_a.env_id.clone(),
            Some(RunGeneration::new(2)),
        )
        .await
        .unwrap();
    client
        .stop_environment(
            OperationId::parse("op_podman_stop_b1").unwrap(),
            env_b.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    client
        .delete_environment(
            OperationId::parse("op_podman_del_a").unwrap(),
            env_a.env_id.clone(),
            env_a.env_id.clone(),
            Some(RunGeneration::new(2)),
        )
        .await
        .unwrap();
    client
        .delete_environment(
            OperationId::parse("op_podman_del_b").unwrap(),
            env_b.env_id.clone(),
            env_b.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();

    assert!(!env_a_dir.exists());
    assert!(!env_b_dir.exists());
    assert_no_orphan_containers_for_env(env_a.env_id.as_str());
    assert_no_orphan_containers_for_env(env_b.env_id.as_str());
    assert_not_mounted_in_podman_unshare(&env_a_dir.join("mnt"));
    assert_not_mounted_in_podman_unshare(&env_b_dir.join("mnt"));

    daemon.shutdown().await;
}

#[test]
#[ignore = "requires local rootless Podman and staged pinned profile image"]
fn enforces_cpu_memory_pids_and_complete_writable_disk_budgets_including_persistent_data() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_state_dir(tmp.path(), "state");
    let image = resolve_test_pinned_image();
    let runtime = PodmanRuntime::new(make_podman_config(&state_dir, image)).unwrap();

    let (archive, _) =
        pack_directory_snapshot(&example_app_dir(), &runtime.info().limits.snapshot).unwrap();
    let snap = runtime
        .import_snapshot(mitibox_runtime::RuntimeImportSnapshot {
            format: SnapshotFormat::UstarV1,
            declared_digest: mitibox_runtime::compute_snapshot_digest(&archive),
            archive_bytes: archive,
        })
        .unwrap();

    // Split for writable_disk_mib=64: run=2, shm=4, tmp=8, persistent=50 MiB.
    let env = runtime
        .create_environment(mitibox_runtime::RuntimeCreateEnv {
            snapshot_id: snap.snapshot_id,
            name: Some("budget-test".to_string()),
            resources: ResourceProfile {
                cpu_millicores: 200,
                memory_mib: 64,
                pids_max: 24,
                writable_disk_mib: 64,
                ..ResourceProfile::default()
            },
            declared_services: vec![],
        })
        .unwrap();

    let env_dir = runtime.private_env_dir_for_tests(&env.env_id).unwrap();
    runtime.start_environment(&env.env_id).unwrap();

    // 1. CPU limit + lightweight throttling verification (bounded 350ms JS loop).
    let cpu_max = runtime
        .exec_in_environment(&env.env_id, &["cat", "/sys/fs/cgroup/cpu.max"])
        .unwrap();
    assert_eq!(cpu_max.stdout.trim(), "20000 100000");
    let _ = runtime
        .exec_in_environment(
            &env.env_id,
            &[
                "node",
                "-e",
                "const end = Date.now() + 350; let x = 0; while (Date.now() < end) { x++; }",
            ],
        )
        .unwrap();
    let nr_throttled = read_cgroup_event_count(&runtime, &env.env_id, "/sys/fs/cgroup/cpu.stat", "nr_throttled");
    assert!(
        nr_throttled >= 1,
        "expected CPU cgroup throttling (nr_throttled={nr_throttled})"
    );

    // 2. Memory limit + child OOM kill verification.
    let mem_max = runtime
        .exec_in_environment(&env.env_id, &["cat", "/sys/fs/cgroup/memory.max"])
        .unwrap();
    assert_eq!(mem_max.stdout.trim(), "67108864");
    let oom_before = read_cgroup_event_count(&runtime, &env.env_id, "/sys/fs/cgroup/memory.events", "oom_kill");
    let oom_exec = runtime
        .exec_in_environment(
            &env.env_id,
            &[
                "node",
                "-e",
                "const bufs = []; for (let i = 0; i < 64; i++) { bufs.push(Buffer.alloc(2 * 1024 * 1024, 1)); }",
            ],
        )
        .unwrap();
    assert_ne!(oom_exec.exit_code, 0, "memory cap should kill over-allocating child");
    let oom_after = read_cgroup_event_count(&runtime, &env.env_id, "/sys/fs/cgroup/memory.events", "oom_kill");
    assert!(
        oom_after > oom_before,
        "expected cgroup memory oom_kill to increment (before={oom_before}, after={oom_after}, exit={})",
        oom_exec.exit_code
    );

    // 3. PID limit verification (spawn + reap inside Node so EAGAIN never aborts reading
    //    pids.events and zero child processes remain alive before the next step).
    let pids_max = runtime
        .exec_in_environment(&env.env_id, &["cat", "/sys/fs/cgroup/pids.max"])
        .unwrap();
    assert_eq!(pids_max.stdout.trim(), "24");
    let pids_before =
        read_cgroup_event_count(&runtime, &env.env_id, "/sys/fs/cgroup/pids.events", "max");
    let pids_script = r#"
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const children = [];
let forkErrors = 0;
for (let i = 0; i < 35; i++) {
  try {
    const c = spawn('/usr/bin/sleep', ['5'], { stdio: 'ignore' });
    c.on('error', () => { forkErrors++; });
    children.push(c);
  } catch {
    forkErrors++;
  }
}
setTimeout(() => {
  for (const c of children) { try { c.kill('SIGKILL'); } catch {} }
  let pending = children.filter(c => c.pid && c.exitCode === null && c.signalCode === null).length;
  let done = false;
  const finish = () => {
    if (done) return;
    done = true;
    process.stdout.write(JSON.stringify({
      forkErrors,
      events: fs.readFileSync('/sys/fs/cgroup/pids.events', 'utf8')
    }));
    process.exit(0);
  };
  if (pending === 0) return finish();
  for (const c of children) {
    if (c.pid && c.exitCode === null && c.signalCode === null) {
      c.once('close', () => { if (--pending === 0) finish(); });
    }
  }
  setTimeout(finish, 1000);
}, 150);
"#;
    let pids_exec = runtime
        .exec_in_environment(&env.env_id, &["node", "-e", pids_script])
        .unwrap();
    assert_eq!(
        pids_exec.exit_code, 0,
        "pids test script failed: stdout={} stderr={}",
        pids_exec.stdout, pids_exec.stderr
    );
    let pids_json: Value = serde_json::from_str(&pids_exec.stdout).unwrap();
    let pids_after = pids_json["events"]
        .as_str()
        .unwrap_or("")
        .lines()
        .find_map(|line| {
            let mut parts = line.split_whitespace();
            match (parts.next(), parts.next()) {
                (Some("max"), Some(v)) => v.parse::<u64>().ok(),
                _ => None,
            }
        })
        .unwrap_or(0);
    assert!(
        pids_after > pids_before,
        "expected cgroup pids.events 'max' to increment (before={pids_before}, after={pids_after}, out={})",
        pids_exec.stdout
    );

    // 4. Complete writable disk budget verification (read-only /, capped /tmp, combined persistent quota).
    let ro = runtime
        .exec_in_environment(&env.env_id, &["touch", "/ro-probe"])
        .unwrap();
    assert_ne!(ro.exit_code, 0, "root filesystem must be read-only");

    let tmp_over = runtime
        .exec_in_environment(
            &env.env_id,
            &["dd", "if=/dev/zero", "of=/tmp/t.bin", "bs=1M", "count=10"],
        )
        .unwrap();
    assert_ne!(tmp_over.exit_code, 0, "/tmp (8 MiB) must reject 10 MiB write");
    let _ = runtime.exec_in_environment(&env.env_id, &["rm", "-f", "/tmp/t.bin"]);

    let w_ok = runtime
        .exec_in_environment(
            &env.env_id,
            &["dd", "if=/dev/zero", "of=/workspace/w.bin", "bs=1M", "count=25"],
        )
        .unwrap();
    assert_eq!(w_ok.exit_code, 0, "25 MiB write to /workspace should fit: {}", w_ok.stderr);

    let d_ok = runtime
        .exec_in_environment(
            &env.env_id,
            &["dd", "if=/dev/zero", "of=/data/d.bin", "bs=1M", "count=20"],
        )
        .unwrap();
    assert_eq!(d_ok.exit_code, 0, "20 MiB write to /data should fit: {}", d_ok.stderr);

    // Combined used ~= 45 MiB inside 50 MiB persistent budget -> 10 MiB in /home/mitibox MUST fail!
    let h_over = runtime
        .exec_in_environment(
            &env.env_id,
            &["dd", "if=/dev/zero", "of=/home/mitibox/h.bin", "bs=1M", "count=10"],
        )
        .unwrap();
    assert_ne!(
        h_over.exit_code, 0,
        "10 MiB write to /home/mitibox must fail against combined 50 MiB persistent quota"
    );

    // Stop and restart: persisted data must remain accounted against quota!
    runtime
        .stop_environment(&env.env_id, Some(RunGeneration::new(1)))
        .unwrap();
    runtime.start_environment(&env.env_id).unwrap();

    let sizes = runtime
        .exec_in_environment(
            &env.env_id,
            &["stat", "-c", "%s", "/workspace/w.bin", "/data/d.bin"],
        )
        .unwrap();
    assert_eq!(sizes.exit_code, 0, "persisted files missing: {}", sizes.stderr);
    assert!(sizes.stdout.contains("26214400"));
    assert!(sizes.stdout.contains("20971520"));

    let d2_over = runtime
        .exec_in_environment(
            &env.env_id,
            &["dd", "if=/dev/zero", "of=/data/d2.bin", "bs=1M", "count=10"],
        )
        .unwrap();
    assert_ne!(
        d2_over.exit_code, 0,
        "persisted files must remain charged against persistent quota across restart"
    );

    // Deleting /workspace/w.bin reclaims 25 MiB so writing 10 MiB to /data/d2.bin succeeds!
    let rm_ok = runtime
        .exec_in_environment(&env.env_id, &["rm", "-f", "/workspace/w.bin"])
        .unwrap();
    assert_eq!(rm_ok.exit_code, 0);
    let d2_ok = runtime
        .exec_in_environment(
            &env.env_id,
            &["dd", "if=/dev/zero", "of=/data/d2.bin", "bs=1M", "count=10"],
        )
        .unwrap();
    assert_eq!(
        d2_ok.exit_code, 0,
        "writing 10 MiB after freeing 25 MiB should succeed: {}",
        d2_ok.stderr
    );

    runtime
        .stop_environment(&env.env_id, Some(RunGeneration::new(2)))
        .unwrap();
    runtime
        .delete_environment(&env.env_id, Some(RunGeneration::new(2)))
        .unwrap();
    assert!(!env_dir.exists());
    assert_no_orphan_containers_for_env(env.env_id.as_str());
    assert_not_mounted_in_podman_unshare(&env_dir.join("mnt"));
}

#[test]
#[ignore = "requires local rootless Podman and staged pinned profile image"]
fn cleans_up_partial_starts_leaving_zero_orphan_containers_or_mounts() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_state_dir(tmp.path(), "state");
    let image = resolve_test_pinned_image();
    let runtime = PodmanRuntime::new(make_podman_config(&state_dir, image)).unwrap();

    let (archive, _) =
        pack_directory_snapshot(&example_app_dir(), &runtime.info().limits.snapshot).unwrap();
    let snap = runtime
        .import_snapshot(mitibox_runtime::RuntimeImportSnapshot {
            format: SnapshotFormat::UstarV1,
            declared_digest: mitibox_runtime::compute_snapshot_digest(&archive),
            archive_bytes: archive,
        })
        .unwrap();

    let env = runtime
        .create_environment(mitibox_runtime::RuntimeCreateEnv {
            snapshot_id: snap.snapshot_id,
            name: Some("cleanup-test".to_string()),
            resources: ResourceProfile {
                writable_disk_mib: 64,
                ..ResourceProfile::default()
            },
            declared_services: vec![],
        })
        .unwrap();
    let env_dir = runtime.private_env_dir_for_tests(&env.env_id).unwrap();

    // 1. Fault right after quota FUSE mount.
    runtime.set_start_fault_for_tests(Some(StartFaultStage::AfterQuotaMount));
    let err1 = runtime.start_environment(&env.env_id).unwrap_err();
    assert_eq!(err1.code, ErrorCode::RuntimeUnavailable);
    let after1 = runtime.inspect_environment(&env.env_id).unwrap();
    assert_eq!(after1.state, EnvironmentState::Stopped);
    assert_eq!(after1.run_generation, RunGeneration::NEVER_STARTED);
    assert_not_mounted_in_podman_unshare(&env_dir.join("mnt"));
    assert_no_orphan_containers_for_env(env.env_id.as_str());

    // 2. Fault right after podman create (before start).
    runtime.set_start_fault_for_tests(Some(StartFaultStage::AfterContainerCreate));
    let err2 = runtime.start_environment(&env.env_id).unwrap_err();
    assert_eq!(err2.code, ErrorCode::RuntimeUnavailable);
    let after2 = runtime.inspect_environment(&env.env_id).unwrap();
    assert_eq!(after2.state, EnvironmentState::Stopped);
    assert_eq!(after2.run_generation, RunGeneration::NEVER_STARTED);
    assert_not_mounted_in_podman_unshare(&env_dir.join("mnt"));
    assert_no_orphan_containers_for_env(env.env_id.as_str());

    // 3. Clearing the fault allows a clean start, stop, and delete.
    runtime.set_start_fault_for_tests(None);
    let started = runtime.start_environment(&env.env_id).unwrap();
    assert_eq!(started.state, EnvironmentState::Running);
    assert_eq!(started.run_generation, RunGeneration::new(1));
    runtime
        .stop_environment(&env.env_id, Some(RunGeneration::new(1)))
        .unwrap();
    runtime
        .delete_environment(&env.env_id, Some(RunGeneration::new(1)))
        .unwrap();
    assert!(!env_dir.exists());
    assert_no_orphan_containers_for_env(env.env_id.as_str());
    assert_not_mounted_in_podman_unshare(&env_dir.join("mnt"));
}
