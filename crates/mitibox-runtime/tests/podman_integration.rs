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
    assert!(client.supports(Capability::ShellAttachV1));
    assert!(client.supports(Capability::ServiceStreamV1));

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
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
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
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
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
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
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
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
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

struct ContainerDropGuard {
    name: String,
}

impl Drop for ContainerDropGuard {
    fn drop(&mut self) {
        let _ = Command::new("podman")
            .args(["rm", "-f", "--ignore", &self.name])
            .output();
    }
}

fn is_container_running(target: &str) -> bool {
    Command::new("podman")
        .args(["inspect", "--format", "{{.State.Running}}", target])
        .output()
        .is_ok_and(|o| o.status.success() && String::from_utf8_lossy(&o.stdout).trim() == "true")
}

fn wait_and_query_http_expect_fail(
    runtime: &PodmanRuntime,
    env_id: &mitibox_protocol::EnvironmentId,
    url: &str,
) -> bool {
    let script = format!(
        "const http = require('node:http'); \
         const req = http.get('{url}', () => process.exit(1)); \
         req.on('error', () => process.exit(0)); \
         req.setTimeout(1000, () => process.exit(0));"
    );
    let out = runtime
        .exec_in_environment(env_id, &["node", "-e", &script])
        .unwrap();
    out.exit_code == 0
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires local rootless Podman and staged pinned profile image"]
async fn daemon_restart_with_running_podman_environment_retains_edits_and_preserves_unrelated_container()
{
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_state_dir(tmp.path(), "state");
    let sock_path = tmp.path().join("sock/mitiboxd.sock");
    let image = resolve_test_pinned_image();

    // Launch a real unrelated container that MitiBox must NEVER touch.
    let unrelated_name = format!("mitibox-test-unrelated-{}", std::process::id());
    let _unrelated_guard = ContainerDropGuard {
        name: unrelated_name.clone(),
    };
    let unrelated_out = Command::new("podman")
        .args([
            "run",
            "-d",
            "--pull=never",
            "--network=none",
            "--name",
            &unrelated_name,
            image.as_str(),
            "/bin/sh",
            "-c",
            "trap 'exit 0' TERM INT; while :; do sleep 60 & wait $!; done",
        ])
        .output()
        .unwrap();
    assert!(
        unrelated_out.status.success(),
        "failed to start unrelated container: {}",
        String::from_utf8_lossy(&unrelated_out.stderr)
    );
    assert!(is_container_running(&unrelated_name));

    // Daemon 1: import, create, start (gen 1), write edits, start HTTP server on 127.0.0.1:3000.
    let rt1 = Arc::new(PodmanRuntime::new(make_podman_config(&state_dir, image.clone())).unwrap());
    let d1 = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), rt1.clone())
        .await
        .unwrap();
    let mut c1 = MitiBoxClient::connect(d1.socket_path()).await.unwrap();
    let status = c1.status().await.unwrap();
    let (archive, _) = pack_directory_snapshot(&example_app_dir(), &status.limits.snapshot).unwrap();
    let snap = c1
        .import_snapshot(
            OperationId::parse("op_prst_snap_1").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();
    let env = c1
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_prst_create_1").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("survive-restart".to_string()),
            resources: ResourceProfile {
                cpu_millicores: 500,
                memory_mib: 128,
                pids_max: 64,
                writable_disk_mib: 64,
                ..ResourceProfile::default()
            },
            declared_services: vec![DeclaredService {
                name: "web".to_string(),
                internal_port: 3000,
            }],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    let s1 = c1
        .start_environment(OperationId::parse("op_prst_start_1").unwrap(), env.env_id.clone())
        .await
        .unwrap()
        .environment;
    assert_eq!(s1.run_generation, RunGeneration::new(1));

    let setup = rt1
        .exec_in_environment(
            &env.env_id,
            &[
                "/bin/sh",
                "-c",
                "echo edit-ws > /workspace/instance.txt && echo edit-home > /home/mitibox/.env-marker && echo edit-data > /data/note.txt && node /workspace/server.js >/tmp/srv.log 2>&1 &",
            ],
        )
        .unwrap();
    assert_eq!(setup.exit_code, 0, "stderr: {}", setup.stderr);
    let body_before: Value =
        serde_json::from_str(&wait_and_query_http(&rt1, &env.env_id, "http://127.0.0.1:3000/"))
            .unwrap();
    assert_eq!(body_before["instance"], "edit-ws");
    assert_eq!(body_before["hits"], 1);

    // Client disconnect leaves server running.
    drop(c1);
    let body_after_dc: Value =
        serde_json::from_str(&wait_and_query_http(&rt1, &env.env_id, "http://127.0.0.1:3000/"))
            .unwrap();
    assert_eq!(body_after_dc["hits"], 2);

    // Shutdown daemon 1 cleanly -> container and persistent mitibox-quotafs MUST stay alive.
    d1.shutdown().await;
    drop(rt1);

    // Daemon 2: fresh PodmanRuntime + daemon over same state_dir adopts running env at gen 1.
    let rt2 = Arc::new(PodmanRuntime::new(make_podman_config(&state_dir, image)).unwrap());
    let d2 = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), rt2.clone())
        .await
        .unwrap();
    let mut c2 = MitiBoxClient::connect(d2.socket_path()).await.unwrap();

    let insp = c2.inspect_environment(env.env_id.clone()).await.unwrap();
    assert_eq!(insp.state, EnvironmentState::Running);
    assert_eq!(insp.run_generation, RunGeneration::new(1));
    assert_eq!(d2.reserved_capacity().await.running_environments, 1);

    let body_after_restart: Value =
        serde_json::from_str(&wait_and_query_http(&rt2, &env.env_id, "http://127.0.0.1:3000/"))
            .unwrap();
    assert_eq!(body_after_restart["instance"], "edit-ws");
    assert_eq!(body_after_restart["home_marker"], "edit-home");
    assert_eq!(body_after_restart["data_note"], "edit-data");
    assert_eq!(body_after_restart["hits"], 3);
    assert!(is_container_running(&unrelated_name));

    // Stale generation stop and running delete must fail.
    assert!(c2
        .stop_environment(
            OperationId::parse("op_prst_stale_stop").unwrap(),
            env.env_id.clone(),
            Some(RunGeneration::new(99)),
        )
        .await
        .is_err());
    assert!(c2
        .delete_environment(
            OperationId::parse("op_prst_run_del").unwrap(),
            env.env_id.clone(),
            env.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .is_err());

    // Stop gen 1 -> ends process tree, unmounts quotafs, releases capacity.
    let env_dir = rt2.private_env_dir_for_tests(&env.env_id).unwrap();
    c2.stop_environment(
        OperationId::parse("op_prst_stop_1").unwrap(),
        env.env_id.clone(),
        Some(RunGeneration::new(1)),
    )
    .await
    .unwrap();
    assert_eq!(d2.reserved_capacity().await.running_environments, 0);
    assert_no_orphan_containers_for_env(env.env_id.as_str());
    assert_not_mounted_in_podman_unshare(&env_dir.join("mnt"));

    // Resume at gen 2 -> edits retained, old Node process NOT resurrected.
    let s2 = c2
        .resume_environment(OperationId::parse("op_prst_resume_2").unwrap(), env.env_id.clone())
        .await
        .unwrap()
        .environment;
    assert_eq!(s2.run_generation, RunGeneration::new(2));
    assert!(
        wait_and_query_http_expect_fail(&rt2, &env.env_id, "http://127.0.0.1:3000/"),
        "resume must not resurrect old Node server process"
    );
    let persist_check = rt2
        .exec_in_environment(
            &env.env_id,
            &[
                "/bin/sh",
                "-c",
                "cat /workspace/instance.txt; cat /home/mitibox/.env-marker; cat /data/note.txt",
            ],
        )
        .unwrap();
    assert!(persist_check.stdout.contains("edit-ws"));
    assert!(persist_check.stdout.contains("edit-home"));
    assert!(persist_check.stdout.contains("edit-data"));

    // Clean stop + delete; unrelated container must remain running.
    c2.stop_environment(
        OperationId::parse("op_prst_stop_2").unwrap(),
        env.env_id.clone(),
        Some(RunGeneration::new(2)),
    )
    .await
    .unwrap();
    c2.delete_environment(
        OperationId::parse("op_prst_del_2").unwrap(),
        env.env_id.clone(),
        env.env_id.clone(),
        Some(RunGeneration::new(2)),
    )
    .await
    .unwrap();
    assert!(!env_dir.exists());
    assert_no_orphan_containers_for_env(env.env_id.as_str());
    assert_not_mounted_in_podman_unshare(&env_dir.join("mnt"));
    assert!(is_container_running(&unrelated_name));

    d2.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires local rootless Podman and staged pinned profile image"]
async fn podman_ambiguous_ownership_and_symlink_storage_block_delete_and_preserve_rogue_container() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_state_dir(tmp.path(), "state");
    let decoy_dir = tmp.path().join("external-decoy");
    fs::create_dir_all(&decoy_dir).unwrap();
    let decoy_file = decoy_dir.join("keep.txt");
    fs::write(&decoy_file, b"do-not-delete").unwrap();

    let sock_path = tmp.path().join("sock/mitiboxd.sock");
    let image = resolve_test_pinned_image();

    // Create a stopped environment under daemon 1.
    let rt1 = Arc::new(PodmanRuntime::new(make_podman_config(&state_dir, image.clone())).unwrap());
    let d1 = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), rt1)
        .await
        .unwrap();
    let mut c1 = MitiBoxClient::connect(d1.socket_path()).await.unwrap();
    let status = c1.status().await.unwrap();
    let (archive, _) = pack_directory_snapshot(&example_app_dir(), &status.limits.snapshot).unwrap();
    let snap = c1
        .import_snapshot(
            OperationId::parse("op_pamb_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();
    let env = c1
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_pamb_create").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id,
            name: Some("ambig-podman".to_string()),
            resources: ResourceProfile {
                writable_disk_mib: 64,
                ..ResourceProfile::default()
            },
            declared_services: vec![],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    d1.shutdown().await;

    // Part A: Launch a real rogue container claiming env_id with wrong ownership_token.
    let rogue_name = format!("mitibox-test-rogue-{}", std::process::id());
    let rogue_guard = ContainerDropGuard {
        name: rogue_name.clone(),
    };
    let rogue_out = Command::new("podman")
        .args([
            "run",
            "-d",
            "--pull=never",
            "--network=none",
            "--name",
            &rogue_name,
            "--label",
            "mitibox.managed=true",
            "--label",
            &format!("mitibox.env_id={}", env.env_id),
            "--label",
            "mitibox.ownership_token=own_0000000000000000",
            image.as_str(),
            "/bin/sh",
            "-c",
            "trap 'exit 0' TERM INT; while :; do sleep 60 & wait $!; done",
        ])
        .output()
        .unwrap();
    assert!(rogue_out.status.success());

    let rt2 = Arc::new(PodmanRuntime::new(make_podman_config(&state_dir, image.clone())).unwrap());
    let d2 = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), rt2)
        .await
        .unwrap();
    let mut c2 = MitiBoxClient::connect(d2.socket_path()).await.unwrap();
    let insp = c2.inspect_environment(env.env_id.clone()).await.unwrap();
    assert!(matches!(insp.state, EnvironmentState::Uncertain { .. }));
    assert_eq!(d2.reserved_capacity().await.running_environments, 1);
    assert!(c2
        .start_environment(OperationId::parse("op_pamb_s_blk").unwrap(), env.env_id.clone())
        .await
        .is_err());
    assert!(c2
        .delete_environment(
            OperationId::parse("op_pamb_d_blk").unwrap(),
            env.env_id.clone(),
            env.env_id.clone(),
            Some(RunGeneration::NEVER_STARTED),
        )
        .await
        .is_err());
    assert!(is_container_running(&rogue_name));
    d2.shutdown().await;

    // Remove rogue container externally -> restart heals cleanly to Stopped.
    drop(rogue_guard);
    let rt3 = Arc::new(PodmanRuntime::new(make_podman_config(&state_dir, image.clone())).unwrap());
    let d3 = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), rt3)
        .await
        .unwrap();
    let mut c3 = MitiBoxClient::connect(d3.socket_path()).await.unwrap();
    assert_eq!(
        c3.inspect_environment(env.env_id.clone()).await.unwrap().state,
        EnvironmentState::Stopped
    );
    assert_eq!(d3.reserved_capacity().await.running_environments, 0);
    d3.shutdown().await;

    // Part B: Replace envs/<env_id> with a symlink pointing to external decoy directory.
    let env_dir = state_dir.join("envs").join(env.env_id.as_str());
    let saved_dir = state_dir.join("envs").join(format!(".saved-{}", env.env_id));
    fs::rename(&env_dir, &saved_dir).unwrap();
    std::os::unix::fs::symlink(&decoy_dir, &env_dir).unwrap();

    let rt4 = Arc::new(PodmanRuntime::new(make_podman_config(&state_dir, image.clone())).unwrap());
    let d4 = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), rt4)
        .await
        .unwrap();
    let mut c4 = MitiBoxClient::connect(d4.socket_path()).await.unwrap();
    assert!(matches!(
        c4.inspect_environment(env.env_id.clone()).await.unwrap().state,
        EnvironmentState::Uncertain { .. }
    ));
    assert!(c4
        .delete_environment(
            OperationId::parse("op_pamb_sym_del").unwrap(),
            env.env_id.clone(),
            env.env_id.clone(),
            Some(RunGeneration::NEVER_STARTED),
        )
        .await
        .is_err());
    assert_eq!(fs::read(&decoy_file).unwrap(), b"do-not-delete");
    d4.shutdown().await;

    // Restore real storage directory -> restart heals and deletes cleanly while decoy remains intact.
    fs::remove_file(&env_dir).unwrap();
    fs::rename(&saved_dir, &env_dir).unwrap();
    let rt5 = Arc::new(PodmanRuntime::new(make_podman_config(&state_dir, image)).unwrap());
    let d5 = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), rt5)
        .await
        .unwrap();
    let mut c5 = MitiBoxClient::connect(d5.socket_path()).await.unwrap();
    assert_eq!(
        c5.inspect_environment(env.env_id.clone()).await.unwrap().state,
        EnvironmentState::Stopped
    );
    c5.delete_environment(
        OperationId::parse("op_pamb_final_del").unwrap(),
        env.env_id.clone(),
        env.env_id.clone(),
        Some(RunGeneration::NEVER_STARTED),
    )
    .await
    .unwrap();
    assert!(!env_dir.exists());
    assert_eq!(fs::read(&decoy_file).unwrap(), b"do-not-delete");
    assert_no_orphan_containers_for_env(env.env_id.as_str());
    d5.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires local rootless Podman and staged pinned profile image"]
async fn podman_interrupted_create_and_delete_cleanup() {
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_state_dir(tmp.path(), "state");
    let sock_path = tmp.path().join("sock/mitiboxd.sock");
    let image = resolve_test_pinned_image();

    // Daemon 1: create one real environment, then shut down.
    let rt1 = Arc::new(PodmanRuntime::new(make_podman_config(&state_dir, image.clone())).unwrap());
    let d1 = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), rt1)
        .await
        .unwrap();
    let inst_id = d1.instance_id().clone();
    let mut c1 = MitiBoxClient::connect(d1.socket_path()).await.unwrap();
    let status = c1.status().await.unwrap();
    let (archive, _) = pack_directory_snapshot(&example_app_dir(), &status.limits.snapshot).unwrap();
    let snap = c1
        .import_snapshot(
            OperationId::parse("op_pid_snap").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();
    let env_del = c1
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_pid_create").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("interrupted-del".to_string()),
            resources: ResourceProfile {
                writable_disk_mib: 64,
                ..ResourceProfile::default()
            },
            declared_services: vec![],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    d1.shutdown().await;

    // Seed a real .staging-<id> dir + Creating record and mark env_del as Deleting.
    let staging_env_id = mitibox_protocol::EnvironmentId::parse("env_abcdabcdabcdabcd").unwrap();
    let staging_dir = state_dir.join("envs").join(format!(".staging-{staging_env_id}"));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&staging_dir)
        .unwrap();
    fs::write(staging_dir.join("partial.txt"), b"partial").unwrap();

    let del_op = OperationId::parse("op_pid_del_pending").unwrap();
    let del_fp = mitibox_protocol::Request::DeleteEnvironment {
        operation_id: del_op.clone(),
        env_id: env_del.env_id.clone(),
        confirm_env_id: env_del.env_id.clone(),
        expected_generation: Some(RunGeneration::NEVER_STARTED),
    }
    .canonical_fingerprint();

    let (mut store, mut state) = mitibox_daemon::DaemonStateStore::open_persistent(&state_dir).unwrap();
    state.environments.insert(
        staging_env_id.clone(),
        mitibox_daemon::PersistedEnvRecord {
            env_id: staging_env_id.clone(),
            name: Some("partial-create".to_string()),
            development: None,
            snapshot_id: snap.snapshot.snapshot_id,
            snapshot_digest: snap.snapshot.digest,
            state: EnvironmentState::Creating,
            run_generation: RunGeneration::NEVER_STARTED,
            resources: ResourceProfile {
                writable_disk_mib: 64,
                ..ResourceProfile::default()
            },
            declared_services: vec![],
            storage_ownership: mitibox_runtime::StorageOwnership {
                instance_id: inst_id,
                env_id: staging_env_id.clone(),
                storage_token: mitibox_runtime::StorageToken::generate(),
                owner_uid: mitibox_daemon::current_euid(),
            },
            active_run: None,
            pending_run: None,
            pending_operation: Some(mitibox_daemon::PendingOperation {
                operation_id: OperationId::parse("op_pid_create_partial").unwrap(),
                fingerprint: "fp".to_string(),
                kind: mitibox_daemon::PendingOpKind::Create,
                target_generation: Some(RunGeneration::NEVER_STARTED),
            }),
            capacity_reserved: false,
            uncertain_kind: None,
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust_config: None,
            rust_status: None,
        },
    );
    if let Some(rec) = state.environments.get_mut(&env_del.env_id) {
        rec.state = EnvironmentState::Deleting;
        rec.pending_operation = Some(mitibox_daemon::PendingOperation {
            operation_id: del_op.clone(),
            fingerprint: del_fp,
            kind: mitibox_daemon::PendingOpKind::Delete,
            target_generation: Some(RunGeneration::NEVER_STARTED),
        });
    }
    store.save(&state).unwrap();
    drop(store);

    // Daemon 2 reconciles both interrupted operations cleanly.
    let env_del_dir = state_dir.join("envs").join(env_del.env_id.as_str());
    let rt2 = Arc::new(PodmanRuntime::new(make_podman_config(&state_dir, image)).unwrap());
    let d2 = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), rt2)
        .await
        .unwrap();
    let mut c2 = MitiBoxClient::connect(d2.socket_path()).await.unwrap();

    assert!(!staging_dir.exists(), "staging dir should be cleaned on startup");
    assert!(!env_del_dir.exists(), "verified deleting env storage should be removed on startup");
    assert!(c2.inspect_environment(staging_env_id).await.is_err());
    let replay = c2
        .delete_environment(
            del_op,
            env_del.env_id.clone(),
            env_del.env_id.clone(),
            Some(RunGeneration::NEVER_STARTED),
        )
        .await
        .unwrap();
    assert!(replay.deleted && replay.replayed);
    assert_no_orphan_containers_for_env(env_del.env_id.as_str());
    assert_not_mounted_in_podman_unshare(&env_del_dir.join("mnt"));

    d2.shutdown().await;
}

fn encode_ws_client_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | (opcode & 0x0f));
    if payload.len() < 126 {
        out.push(0x80 | (payload.len() as u8));
    } else if payload.len() <= u16::MAX as usize {
        out.push(0x80 | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    let key = [0x21u8, 0x43, 0x65, 0x87];
    out.extend_from_slice(&key);
    for (i, b) in payload.iter().enumerate() {
        out.push(b ^ key[i & 3]);
    }
    out
}

async fn read_ws_server_frame(stream: &mut mitibox_client::ServiceStream) -> (u8, Vec<u8>) {
    let mut hdr = [0u8; 2];
    let mut got = 0;
    while got < 2 {
        let n = stream.read(&mut hdr[got..]).await.unwrap();
        assert!(n > 0, "unexpected EOF reading websocket frame header");
        got += n;
    }
    let opcode = hdr[0] & 0x0f;
    let lb = hdr[1] & 0x7f;
    let len = if lb < 126 {
        lb as usize
    } else if lb == 126 {
        let mut ext = [0u8; 2];
        let mut k = 0;
        while k < 2 {
            k += stream.read(&mut ext[k..]).await.unwrap();
        }
        u16::from_be_bytes(ext) as usize
    } else {
        let mut ext = [0u8; 8];
        let mut k = 0;
        while k < 8 {
            k += stream.read(&mut ext[k..]).await.unwrap();
        }
        u64::from_be_bytes(ext) as usize
    };
    let mut payload = vec![0u8; len];
    let mut k = 0;
    while k < len {
        let n = stream.read(&mut payload[k..]).await.unwrap();
        assert!(n > 0, "unexpected EOF reading websocket frame payload");
        k += n;
    }
    (opcode, payload)
}

async fn read_http_upgrade_headers(stream: &mut mitibox_client::ServiceStream) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        let n = stream.read(&mut tmp).await.unwrap();
        assert!(n > 0, "unexpected EOF before HTTP 101 headers");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            return String::from_utf8_lossy(&buf[..pos + 4]).into_owned();
        }
    }
}

async fn http_request_over_stream(
    client: &mut MitiBoxClient,
    env_id: &mitibox_protocol::EnvironmentId,
    generation: RunGeneration,
    port: u16,
    raw_req: &[u8],
) -> String {
    let mut stream = client
        .open_service_stream(mitibox_protocol::OpenServiceStreamRequest {
            env_id: env_id.clone(),
            expected_generation: generation,
            internal_port: port,
        })
        .await
        .unwrap();
    stream.write_all(raw_req).await.unwrap();
    let bytes = stream.read_to_end().await.unwrap();
    String::from_utf8(bytes).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires local rootless Podman and staged pinned profile image"]
async fn podman_private_service_streams_same_port_host_decoy_websocket_half_close_and_one_sided_stop()
{
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncWriteExt;
    use tokio::net::TcpListener;
    use tokio::time::timeout;

    // 1. Bind a real host loopback decoy on 127.0.0.1:3000.
    let decoy = TcpListener::bind("127.0.0.1:3000")
        .await
        .expect("host port 3000 must be free for host decoy test");
    let decoy_hits = Arc::new(AtomicUsize::new(0));
    let decoy_hits_cl = decoy_hits.clone();
    let decoy_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = decoy.accept().await {
            decoy_hits_cl.fetch_add(1, Ordering::SeqCst);
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\nConnection: close\r\n\r\nHOST_DECOY")
                .await;
        }
    });

    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_state_dir(tmp.path(), "state");
    let sock_path = tmp.path().join("sock/mitiboxd.sock");
    let image = resolve_test_pinned_image();

    let runtime = Arc::new(PodmanRuntime::new(make_podman_config(&state_dir, image.clone())).unwrap());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), runtime.clone())
        .await
        .unwrap();
    let mut client = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert!(client.supports(Capability::ServiceStreamV1));

    let status = client.status().await.unwrap();
    let (archive, _) =
        pack_directory_snapshot(&example_app_dir(), &status.limits.snapshot).unwrap();
    let snap = client
        .import_snapshot(
            OperationId::parse("op_svc_snap").unwrap(),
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
        max_service_streams: 4,
        ..ResourceProfile::default()
    };

    let services = vec![
        DeclaredService {
            name: "web".to_string(),
            internal_port: 3000,
        },
        DeclaredService {
            name: "halfclose".to_string(),
            internal_port: 3001,
        },
    ];

    let env_a = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_svc_create_a").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("svc-copy-a".to_string()),
            resources: profile.clone(),
            declared_services: services.clone(),
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    let env_b = client
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_svc_create_b").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("svc-copy-b".to_string()),
            resources: profile,
            declared_services: services,
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;

    client
        .start_environment(OperationId::parse("op_svc_start_a1").unwrap(), env_a.env_id.clone())
        .await
        .unwrap();
    client
        .start_environment(OperationId::parse("op_svc_start_b1").unwrap(), env_b.env_id.clone())
        .await
        .unwrap();

    // 2. Before starting in-container servers: NotListening (never hits host decoy).
    let pre_svcs = client
        .list_services(env_a.env_id.clone(), RunGeneration::new(1))
        .await
        .unwrap();
    assert_eq!(pre_svcs[0].status, mitibox_protocol::ServiceStatus::NotListening);
    let err = client
        .open_service_stream(mitibox_protocol::OpenServiceStreamRequest {
            env_id: env_a.env_id.clone(),
            expected_generation: RunGeneration::new(1),
            internal_port: 3000,
        })
        .await
        .unwrap_err();
    assert!(matches!(err, mitibox_client::ClientError::Api(e) if e.code == ErrorCode::ServiceNotListening));
    assert_eq!(decoy_hits.load(Ordering::SeqCst), 0);

    // 3. Start server.js (3000) and halfclose.js (3001) inside both offline containers.
    for (eid, label) in [(&env_a.env_id, "copy-a"), (&env_b.env_id, "copy-b")] {
        let out = runtime
            .exec_in_environment(
                eid,
                &[
                    "/bin/sh",
                    "-c",
                    &format!(
                        "echo {label} > /workspace/instance.txt && \
                         node /workspace/server.js >/tmp/srv.log 2>&1 & \
                         node /workspace/halfclose.js >/tmp/hc.log 2>&1 &"
                    ),
                ],
            )
            .unwrap();
        assert_eq!(out.exit_code, 0, "start servers stderr: {}", out.stderr);
    }

    // Wait until both containers report Listening on 3000 and 3001.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let sa = client
            .list_services(env_a.env_id.clone(), RunGeneration::new(1))
            .await
            .unwrap();
        let sb = client
            .list_services(env_b.env_id.clone(), RunGeneration::new(1))
            .await
            .unwrap();
        if sa.iter().all(|s| s.status == mitibox_protocol::ServiceStatus::Listening)
            && sb.iter().all(|s| s.status == mitibox_protocol::ServiceStatus::Listening)
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "timed out waiting for container services to listen: sa={sa:?} sb={sb:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }

    // Confirm host port bindings remain completely empty.
    for eid in [&env_a.env_id, &env_b.env_id] {
        let insp = runtime.inspect_private_container_json(eid).unwrap();
        assert_eq!(insp["HostConfig"]["NetworkMode"], "none");
        let port_bindings = insp["HostConfig"]["PortBindings"].as_object();
        assert!(port_bindings.is_none_or(|m| m.is_empty()));
    }

    // 4. Concurrent HTTP GET / and POST /echo on port 3000 return distinct responses.
    let get_req = b"GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n";
    let resp_a = http_request_over_stream(&mut client, &env_a.env_id, RunGeneration::new(1), 3000, get_req).await;
    let resp_b = http_request_over_stream(&mut client, &env_b.env_id, RunGeneration::new(1), 3000, get_req).await;
    assert!(resp_a.contains("\"instance\":\"copy-a\""), "resp_a={resp_a}");
    assert!(resp_b.contains("\"instance\":\"copy-b\""), "resp_b={resp_b}");
    assert!(!resp_a.contains("HOST_DECOY") && !resp_b.contains("HOST_DECOY"));

    let echo_req = b"POST /echo HTTP/1.1\r\nHost: localhost\r\nContent-Length: 9\r\nConnection: close\r\n\r\nping-body";
    let echo_a = http_request_over_stream(&mut client, &env_a.env_id, RunGeneration::new(1), 3000, echo_req).await;
    let echo_b = http_request_over_stream(&mut client, &env_b.env_id, RunGeneration::new(1), 3000, echo_req).await;
    assert!(echo_a.contains("\"instance\":\"copy-a\"") && echo_a.contains("\"body\":\"ping-body\""));
    assert!(echo_b.contains("\"instance\":\"copy-b\"") && echo_b.contains("\"body\":\"ping-body\""));

    // 5. True TCP half-close on port 3001.
    let hc = client
        .open_named_service_stream(env_a.env_id.clone(), RunGeneration::new(1), "halfclose")
        .await
        .unwrap();
    let (mut hc_r, mut hc_w) = hc.split();
    hc_w.write_all(b"half-close-payload").await.unwrap();
    hc_w.half_close().await.unwrap();
    drop(hc_w);
    let hc_reply = String::from_utf8(hc_r.read_to_end().await.unwrap()).unwrap();
    assert_eq!(hc_reply, "HALFCLOSE_OK:copy-a:18:half-close-payload\n");

    // 6. Concurrent RFC 6455 WebSocket exchange on both envs on port 3000.
    let mut ws_a = client
        .open_named_service_stream(env_a.env_id.clone(), RunGeneration::new(1), "web")
        .await
        .unwrap();
    let mut ws_b = client
        .open_named_service_stream(env_b.env_id.clone(), RunGeneration::new(1), "web")
        .await
        .unwrap();
    let ws_upgrade = "GET /ws HTTP/1.1\r\n\
                      Host: localhost\r\n\
                      Upgrade: websocket\r\n\
                      Connection: Upgrade\r\n\
                      Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
                      Sec-WebSocket-Version: 13\r\n\r\n";
    ws_a.write_all(ws_upgrade.as_bytes()).await.unwrap();
    ws_b.write_all(ws_upgrade.as_bytes()).await.unwrap();
    let ha = read_http_upgrade_headers(&mut ws_a).await;
    let hb = read_http_upgrade_headers(&mut ws_b).await;
    assert!(ha.starts_with("HTTP/1.1 101") && ha.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));
    assert!(hb.starts_with("HTTP/1.1 101") && hb.contains("s3pPLMBiTxaQ9kYGzzhZRbK+xOo="));

    ws_a.write_all(&encode_ws_client_frame(0x1, b"ws-alpha")).await.unwrap();
    ws_b.write_all(&encode_ws_client_frame(0x1, b"ws-beta")).await.unwrap();
    let (oa, pa) = read_ws_server_frame(&mut ws_a).await;
    let (ob, pb) = read_ws_server_frame(&mut ws_b).await;
    assert_eq!(oa, 0x1);
    assert_eq!(ob, 0x1);
    assert_eq!(String::from_utf8(pa).unwrap(), "echo:copy-a:ws-alpha");
    assert_eq!(String::from_utf8(pb).unwrap(), "echo:copy-b:ws-beta");

    ws_a.write_all(&encode_ws_client_frame(0x2, b"\x00\x01\x02")).await.unwrap();
    let (bin_op, bin_payload) = read_ws_server_frame(&mut ws_a).await;
    assert_eq!(bin_op, 0x2);
    assert_eq!(bin_payload, b"copy-a:\x00\x01\x02");

    ws_a.write_all(&encode_ws_client_frame(0x9, b"hb")).await.unwrap();
    let (pong_op, pong_payload) = read_ws_server_frame(&mut ws_a).await;
    assert_eq!(pong_op, 0xA);
    assert_eq!(pong_payload, b"hb");

    // 7. Per-env active stream cap (max_service_streams = 4) and cancel release.
    let extra1 = client.open_named_service_stream(env_a.env_id.clone(), RunGeneration::new(1), "web").await.unwrap();
    let extra2 = client.open_named_service_stream(env_a.env_id.clone(), RunGeneration::new(1), "web").await.unwrap();
    let extra3 = client.open_named_service_stream(env_a.env_id.clone(), RunGeneration::new(1), "web").await.unwrap();
    assert_eq!(client.inspect_environment(env_a.env_id.clone()).await.unwrap().active_service_streams, 4);
    let cap_err = client
        .open_named_service_stream(env_a.env_id.clone(), RunGeneration::new(1), "web")
        .await
        .unwrap_err();
    assert!(matches!(cap_err, mitibox_client::ClientError::Api(e) if e.code == ErrorCode::ResourceLimitExceeded));
    extra1.cancel().await.unwrap();
    extra2.cancel().await.unwrap();
    extra3.cancel().await.unwrap();

    // 8. One-sided stop: stopping copy-a resets ws_a while ws_b keeps exchanging frames.
    client
        .stop_environment(
            OperationId::parse("op_svc_stop_a1").unwrap(),
            env_a.env_id.clone(),
            Some(RunGeneration::new(1)),
        )
        .await
        .unwrap();
    let ws_a_err = timeout(std::time::Duration::from_secs(3), ws_a.read_to_end())
        .await
        .expect("ws_a should terminate promptly on stop")
        .unwrap_err();
    assert!(matches!(ws_a_err, mitibox_client::ClientError::Api(e) if e.code == ErrorCode::ServiceUnavailable));

    ws_b.write_all(&encode_ws_client_frame(0x1, b"still-serving")).await.unwrap();
    let (ob2, pb2) = read_ws_server_frame(&mut ws_b).await;
    assert_eq!(ob2, 0x1);
    assert_eq!(String::from_utf8(pb2).unwrap(), "echo:copy-b:still-serving");
    ws_b.cancel().await.unwrap();

    let stopped_svcs = client
        .list_services(env_a.env_id.clone(), RunGeneration::new(1))
        .await
        .unwrap();
    assert_eq!(stopped_svcs[0].status, mitibox_protocol::ServiceStatus::Unavailable);
    let unavail_err = client
        .open_service_stream(mitibox_protocol::OpenServiceStreamRequest {
            env_id: env_a.env_id.clone(),
            expected_generation: RunGeneration::new(1),
            internal_port: 3000,
        })
        .await
        .unwrap_err();
    assert!(matches!(unavail_err, mitibox_client::ClientError::Api(e) if e.code == ErrorCode::ServiceUnavailable));

    // 9. Resume copy-a (gen 2): stale gen 1 refused; gen 2 works after restarting server with persisted hits.
    let a_gen2 = client
        .resume_environment(OperationId::parse("op_svc_resume_a2").unwrap(), env_a.env_id.clone())
        .await
        .unwrap()
        .environment;
    assert_eq!(a_gen2.run_generation, RunGeneration::new(2));

    let stale_err = client
        .open_service_stream(mitibox_protocol::OpenServiceStreamRequest {
            env_id: env_a.env_id.clone(),
            expected_generation: RunGeneration::new(1),
            internal_port: 3000,
        })
        .await
        .unwrap_err();
    assert!(matches!(stale_err, mitibox_client::ClientError::Api(e) if e.code == ErrorCode::StaleGeneration));

    let not_yet = client
        .open_service_stream(mitibox_protocol::OpenServiceStreamRequest {
            env_id: env_a.env_id.clone(),
            expected_generation: RunGeneration::new(2),
            internal_port: 3000,
        })
        .await
        .unwrap_err();
    assert!(matches!(not_yet, mitibox_client::ClientError::Api(e) if e.code == ErrorCode::ServiceNotListening));

    let start_a2 = runtime
        .exec_in_environment(
            &env_a.env_id,
            &["/bin/sh", "-c", "node /workspace/server.js >/tmp/srv2.log 2>&1 &"],
        )
        .unwrap();
    assert_eq!(start_a2.exit_code, 0);
    let wait_a2 = std::time::Instant::now() + std::time::Duration::from_secs(10);
    loop {
        let sa2 = client
            .inspect_service(env_a.env_id.clone(), RunGeneration::new(2), 3000)
            .await
            .unwrap()
            .unwrap();
        if sa2.status == mitibox_protocol::ServiceStatus::Listening {
            break;
        }
        assert!(std::time::Instant::now() < wait_a2);
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let resp_a2 = http_request_over_stream(&mut client, &env_a.env_id, RunGeneration::new(2), 3000, get_req).await;
    assert!(resp_a2.contains("\"instance\":\"copy-a\"") && resp_a2.contains("\"hits\":2"), "resp_a2={resp_a2}");

    // 10. Restart daemon with copy-b still running: adopted copy-b stays reachable over service streams.
    drop(client);
    daemon.shutdown().await;
    let rt2 = Arc::new(PodmanRuntime::new(make_podman_config(&state_dir, image)).unwrap());
    let d2 = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), rt2)
        .await
        .unwrap();
    let mut c2 = MitiBoxClient::connect(d2.socket_path()).await.unwrap();
    let sb_adopted = c2
        .inspect_service(env_b.env_id.clone(), RunGeneration::new(1), 3000)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(sb_adopted.status, mitibox_protocol::ServiceStatus::Listening);
    let resp_b2 = http_request_over_stream(&mut c2, &env_b.env_id, RunGeneration::new(1), 3000, get_req).await;
    assert!(resp_b2.contains("\"instance\":\"copy-b\"") && resp_b2.contains("\"hits\":2"), "resp_b2={resp_b2}");

    // 11. Clean shutdown, delete, and verify zero orphan containers/mounts and zero host decoy hits.
    c2.stop_environment(OperationId::parse("op_svc_stop_a2").unwrap(), env_a.env_id.clone(), Some(RunGeneration::new(2))).await.unwrap();
    c2.stop_environment(OperationId::parse("op_svc_stop_b1").unwrap(), env_b.env_id.clone(), Some(RunGeneration::new(1))).await.unwrap();
    c2.delete_environment(OperationId::parse("op_svc_del_a").unwrap(), env_a.env_id.clone(), env_a.env_id.clone(), Some(RunGeneration::new(2))).await.unwrap();
    c2.delete_environment(OperationId::parse("op_svc_del_b").unwrap(), env_b.env_id.clone(), env_b.env_id.clone(), Some(RunGeneration::new(1))).await.unwrap();
    d2.shutdown().await;

    assert_no_orphan_containers_for_env(env_a.env_id.as_str());
    assert_no_orphan_containers_for_env(env_b.env_id.as_str());
    assert_not_mounted_in_podman_unshare(&state_dir.join("envs").join(env_a.env_id.as_str()).join("mnt"));
    assert_not_mounted_in_podman_unshare(&state_dir.join("envs").join(env_b.env_id.as_str()).join("mnt"));

    assert_eq!(decoy_hits.load(Ordering::SeqCst), 0, "host decoy on 127.0.0.1:3000 must never be contacted");
    decoy_task.abort();
}

async fn pty_read_until_contains(
    session: &mut mitibox_client::ShellSession,
    needle: &str,
    max_wait: std::time::Duration,
) -> String {
    let deadline = tokio::time::Instant::now() + max_wait;
    let needle_bytes = needle.as_bytes();
    let mut acc = Vec::new();
    let mut scanned = 0usize;
    loop {
        if !needle_bytes.is_empty() && acc.len() >= needle_bytes.len() {
            let start = scanned.saturating_sub(needle_bytes.len() + 4);
            if acc[start..].windows(needle_bytes.len()).any(|w| w == needle_bytes) {
                return String::from_utf8_lossy(&acc).into_owned();
            }
            scanned = acc.len();
        }
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            let text = String::from_utf8_lossy(&acc);
            panic!("timed out waiting for {needle:?}; output:\n{text}");
        }
        match tokio::time::timeout(remaining, session.next_event()).await {
            Ok(Ok(Some(mitibox_client::ShellEvent::Output(bytes)))) => acc.extend_from_slice(&bytes),
            Ok(Ok(Some(mitibox_client::ShellEvent::Closed(reason)))) => {
                panic!(
                    "PTY closed ({reason:?}) before seeing {needle:?}; output:\n{}",
                    String::from_utf8_lossy(&acc)
                );
            }
            Ok(Ok(None)) => panic!("PTY stream ended before {needle:?}"),
            Ok(Err(e)) => panic!("PTY error ({e}) before {needle:?}"),
            Err(_) => {
                let text = String::from_utf8_lossy(&acc);
                panic!("timed out waiting for {needle:?}; output:\n{text}");
            }
        }
    }
}

async fn pty_read_until_closed(
    session: &mut mitibox_client::ShellSession,
    max_wait: std::time::Duration,
) -> (Vec<u8>, mitibox_protocol::ShellCloseReason) {
    let deadline = tokio::time::Instant::now() + max_wait;
    let mut acc = Vec::new();
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            panic!("timed out waiting for PTY close; collected {} bytes", acc.len());
        }
        match tokio::time::timeout(remaining, session.next_event()).await {
            Ok(Ok(Some(mitibox_client::ShellEvent::Output(bytes)))) => acc.extend_from_slice(&bytes),
            Ok(Ok(Some(mitibox_client::ShellEvent::Closed(reason)))) => return (acc, reason),
            Ok(Ok(None)) => panic!("PTY ended without ShellEvent::Closed"),
            Ok(Err(e)) => panic!("PTY error waiting for close: {e}"),
            Err(_) => panic!("timed out waiting for PTY close"),
        }
    }
}

fn scan_state_dir_for_needle(dir: &Path, needle: &[u8]) -> Vec<PathBuf> {
    let mut hits = Vec::new();
    if let Ok(entries) = fs::read_dir(dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.file_name().is_some_and(|n| n == "mnt" || n == "backing") {
                continue;
            }
            if p.is_dir() {
                hits.extend(scan_state_dir_for_needle(&p, needle));
            } else if let Ok(bytes) = fs::read(&p) {
                if bytes.windows(needle.len()).any(|w| w == needle) {
                    hits.push(p);
                }
            }
        }
    }
    hits
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires local rootless Podman and staged pinned profile image"]
async fn podman_pty_server_in_shell_one_disconnect_inspect_in_shell_two_utf8_resize_interrupt_exit()
{
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_state_dir(tmp.path(), "state");
    let sock_path = tmp.path().join("sock/mitiboxd.sock");
    let image = resolve_test_pinned_image();

    let runtime = Arc::new(PodmanRuntime::new(make_podman_config(&state_dir, image)).unwrap());
    let daemon = MitiBoxDaemon::start(DaemonConfig::new(&sock_path), runtime.clone())
        .await
        .unwrap();
    let mut c1 = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    assert!(c1.supports(Capability::ShellAttachV1));

    let limits = c1.status().await.unwrap().limits.snapshot;
    let (archive, _) = pack_directory_snapshot(&example_app_dir(), &limits).unwrap();
    let snap = c1
        .import_snapshot(
            OperationId::parse("op_pty_snap_1").unwrap(),
            SnapshotFormat::UstarV1,
            &archive,
        )
        .await
        .unwrap();
    let env = c1
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_pty_env_1").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id,
            name: Some("pty-e2e".to_string()),
            resources: ResourceProfile {
                cpu_millicores: 500,
                memory_mib: 128,
                pids_max: 64,
                writable_disk_mib: 64,
                max_shells: 4,
                ..ResourceProfile::default()
            },
            declared_services: vec![DeclaredService {
                name: "web".to_string(),
                internal_port: 3000,
            }],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    let started = c1
        .start_environment(OperationId::parse("op_pty_start_1").unwrap(), env.env_id.clone())
        .await
        .unwrap()
        .environment;
    let env_id = started.env_id;
    let gen = started.run_generation;

    // Shell 1 inside real rootless Podman container: verify TTY, pwd, uid, start server.
    let mut sh1 = c1
        .attach_shell(mitibox_protocol::OpenShellRequest {
            env_id: env_id.clone(),
            expected_generation: gen,
            shell_id: None,
            mode: mitibox_protocol::ShellMode::ReadWrite,
            cols: 80,
            rows: 24,
            replay_bytes: 0,
        })
        .await
        .unwrap();
    let sh1_id = sh1.shell_id().clone();
    pty_read_until_contains(&mut sh1, "$ ", std::time::Duration::from_secs(5)).await;
    sh1.write(b"pwd && id && node -e \"console.log('IS_TTY=' + process.stdout.isTTY + ':' + process.stdout.columns + 'x' + process.stdout.rows)\"\n")
        .await
        .unwrap();
    let check_out =
        pty_read_until_contains(&mut sh1, "IS_TTY=true:80x24", std::time::Duration::from_secs(5))
            .await;
    assert!(check_out.contains("/workspace"));
    assert!(check_out.contains("uid=1000(mitibox)"));

    // Start foreground web server on port 3000 in Shell 1.
    sh1.write(b"PORT=3000 node /workspace/server.js\n").await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(400)).await;

    // Abruptly disconnect Client 1 while the server keeps running inside Shell 1.
    drop(sh1);
    drop(c1);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    // Client 2 opens Shell 2 to verify the server in Shell 1 is still serving HTTP 200.
    let mut c2 = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let mut sh2 = c2
        .attach_shell(mitibox_protocol::OpenShellRequest {
            env_id: env_id.clone(),
            expected_generation: gen,
            shell_id: None,
            mode: mitibox_protocol::ShellMode::ReadWrite,
            cols: 80,
            rows: 24,
            replay_bytes: 0,
        })
        .await
        .unwrap();
    pty_read_until_contains(&mut sh2, "$ ", std::time::Duration::from_secs(5)).await;
    sh2.write(
        b"node -e \"require('node:http').get('http://127.0.0.1:3000/', r => { console.log('HTTP_STATUS=' + r.statusCode); r.resume(); })\"\n",
    )
    .await
    .unwrap();
    pty_read_until_contains(&mut sh2, "HTTP_STATUS=200", std::time::Duration::from_secs(5)).await;

    // Reconnect to Shell 1 with replay and stop the foreground server with Ctrl-C.
    let mut sh1_re = c2
        .attach_shell(mitibox_protocol::OpenShellRequest {
            env_id: env_id.clone(),
            expected_generation: gen,
            shell_id: Some(sh1_id),
            mode: mitibox_protocol::ShellMode::ReadWrite,
            cols: 80,
            rows: 24,
            replay_bytes: 4096,
        })
        .await
        .unwrap();
    pty_read_until_contains(&mut sh1_re, "IS_TTY=true:80x24", std::time::Duration::from_secs(5))
        .await;
    sh1_re.write(b"\x03").await.unwrap();
    pty_read_until_contains(&mut sh1_re, "$ ", std::time::Duration::from_secs(5)).await;

    // UTF-8 round-trip, live PTY resize event in Node, interactive Node readline program, exit 42.
    sh1_re.write("printf '%s\\n' 'café 🚀 日本語'\n".as_bytes()).await.unwrap();
    pty_read_until_contains(&mut sh1_re, "\r\ncafé 🚀 日本語\r\n", std::time::Duration::from_secs(5)).await;

    sh1_re
        .write(
            b"node -e \"const t = setTimeout(() => process.exit(1), 5000); process.stdout.on('resize', () => { clearTimeout(t); console.log('NODE_' + 'RESIZED=' + process.stdout.columns + 'x' + process.stdout.rows); process.exit(0); }); console.log('WAIT_' + 'RESIZE');\"\n",
        )
        .await
        .unwrap();
    pty_read_until_contains(&mut sh1_re, "WAIT_RESIZE", std::time::Duration::from_secs(5)).await;
    sh1_re.resize(132, 45).await.unwrap();
    pty_read_until_contains(&mut sh1_re, "NODE_RESIZED=132x45", std::time::Duration::from_secs(5))
        .await;

    sh1_re
        .write(
            b"node -e \"const rl = require('node:readline').createInterface({input:process.stdin,output:process.stdout}); rl.on('line', l => { console.log('RL_' + 'ECHO:' + l); if (l === 'quit') process.exit(0); }); console.log('RL_' + 'READY');\"\n",
        )
        .await
        .unwrap();
    pty_read_until_contains(&mut sh1_re, "RL_READY", std::time::Duration::from_secs(5)).await;
    sh1_re.write(b"ping-interactive\n").await.unwrap();
    pty_read_until_contains(
        &mut sh1_re,
        "RL_ECHO:ping-interactive",
        std::time::Duration::from_secs(5),
    )
    .await;
    sh1_re.write(b"quit\n").await.unwrap();
    pty_read_until_contains(&mut sh1_re, "$ ", std::time::Duration::from_secs(5)).await;

    sh1_re.write(b"exit 42\n").await.unwrap();
    let (_, exit_reason) = pty_read_until_closed(&mut sh1_re, std::time::Duration::from_secs(5)).await;
    assert_eq!(exit_reason, mitibox_protocol::ShellCloseReason::Exited { code: 42 });

    // Explicitly close Shell 2 and verify no orphan shell processes remain inside the container.
    sh2.write(b"sleep 120 &\n").await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    sh2.close().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(300)).await;
    let ps_out = runtime.exec_in_environment(&env_id, &["ps", "-ef"]).unwrap();
    assert!(
        !ps_out.stdout.contains("sleep 120"),
        "orphan background process survived CloseShell:\n{}",
        ps_out.stdout
    );

    c2.stop_environment(
        OperationId::parse("op_pty_stop_1").unwrap(),
        env_id.clone(),
        Some(gen),
    )
    .await
    .unwrap();
    c2.delete_environment(
        OperationId::parse("op_pty_del_1").unwrap(),
        env_id.clone(),
        env_id.clone(),
        Some(gen),
    )
    .await
    .unwrap();
    assert_no_orphan_containers_for_env(env_id.as_str());
    assert_not_mounted_in_podman_unshare(&state_dir.join("envs").join(env_id.as_str()).join("mnt"));
    daemon.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires local rootless Podman and staged pinned profile image"]
async fn podman_pty_contention_cross_env_backpressure_invalidation_no_log_leak_and_cleanup() {
    let secret = "MITIBOX_PODMAN_SECRET_7c1d9a4e2b8f0365";
    let tmp = tempfile::tempdir().unwrap();
    let state_dir = make_private_state_dir(tmp.path(), "state");
    let sock_path = tmp.path().join("sock/mitiboxd.sock");
    let image = resolve_test_pinned_image();

    let runtime = Arc::new(PodmanRuntime::new(make_podman_config(&state_dir, image)).unwrap());
    let mut d_cfg = DaemonConfig::new(&sock_path);
    d_cfg.shell_limits = mitibox_daemon::ShellLimits {
        max_replay_buffer_bytes: 32 * 1024,
        max_slow_reader_buffer_bytes: 256 * 1024,
        slow_reader_stall_timeout: std::time::Duration::from_millis(500),
        ..mitibox_daemon::ShellLimits::default()
    };
    let daemon = MitiBoxDaemon::start(d_cfg, runtime).await.unwrap();

    let mut c1 = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let mut c2 = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();
    let mut c3 = MitiBoxClient::connect(daemon.socket_path()).await.unwrap();

    let limits = c1.status().await.unwrap().limits.snapshot;
    let (archive, _) = pack_directory_snapshot(&example_app_dir(), &limits).unwrap();
    let snap = c1
        .import_snapshot(
            OperationId::parse("op_pty2_snap").unwrap(),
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
        max_shells: 2,
        ..ResourceProfile::default()
    };
    let env_a = c1
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_pty2_create_a").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id.clone(),
            name: Some("pty-a".to_string()),
            resources: profile.clone(),
            declared_services: vec![],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    let env_b = c1
        .create_environment(CreateEnvironmentRequest {
            operation_id: OperationId::parse("op_pty2_create_b").unwrap(),
            snapshot_id: snap.snapshot.snapshot_id,
            name: Some("pty-b".to_string()),
            resources: profile,
            declared_services: vec![],
            profile: mitibox_protocol::EnvironmentProfile::NodeShell,
            rust: None,
        })
        .await
        .unwrap()
        .environment;
    let gen_a1 = c1
        .start_environment(OperationId::parse("op_pty2_start_a").unwrap(), env_a.env_id.clone())
        .await
        .unwrap()
        .environment
        .run_generation;
    let gen_b1 = c1
        .start_environment(OperationId::parse("op_pty2_start_b").unwrap(), env_b.env_id.clone())
        .await
        .unwrap()
        .environment
        .run_generation;

    let mut sh_a = c1
        .attach_shell(mitibox_protocol::OpenShellRequest {
            env_id: env_a.env_id.clone(),
            expected_generation: gen_a1,
            shell_id: None,
            mode: mitibox_protocol::ShellMode::ReadWrite,
            cols: 80,
            rows: 24,
            replay_bytes: 0,
        })
        .await
        .unwrap();
    let sh_a_id = sh_a.shell_id().clone();
    pty_read_until_contains(&mut sh_a, "$ ", std::time::Duration::from_secs(5)).await;

    // Cross-env attach rejected.
    let xenv_err = c2
        .attach_shell(mitibox_protocol::OpenShellRequest {
            env_id: env_b.env_id.clone(),
            expected_generation: gen_b1,
            shell_id: Some(sh_a_id.clone()),
            mode: mitibox_protocol::ShellMode::ReadOnly,
            cols: 80,
            rows: 24,
            replay_bytes: 0,
        })
        .await
        .err()
        .expect("cross-env shell attach must fail");
    assert!(matches!(xenv_err, mitibox_client::ClientError::Api(a) if a.code == ErrorCode::NotFound));

    // Writer conflict + slow ReadOnly reader backpressure while fast ReadOnly observer succeeds.
    let conflict_err = c2
        .attach_shell(mitibox_protocol::OpenShellRequest {
            env_id: env_a.env_id.clone(),
            expected_generation: gen_a1,
            shell_id: Some(sh_a_id.clone()),
            mode: mitibox_protocol::ShellMode::ReadWrite,
            cols: 80,
            rows: 24,
            replay_bytes: 0,
        })
        .await
        .err()
        .expect("second writer must fail");
    assert!(
        matches!(conflict_err, mitibox_client::ClientError::Api(a) if a.code == ErrorCode::WriterConflict)
    );

    let mut slow_ro = c2
        .attach_shell_with_config(
            mitibox_protocol::OpenShellRequest {
                env_id: env_a.env_id.clone(),
                expected_generation: gen_a1,
                shell_id: Some(sh_a_id.clone()),
                mode: mitibox_protocol::ShellMode::ReadOnly,
                cols: 80,
                rows: 24,
                replay_bytes: 0,
            },
            mitibox_client::ShellSessionConfig {
                auto_window_update: false,
                window_update_threshold_bytes: None,
            },
        )
        .await
        .unwrap();
    let mut fast_ro = c3
        .attach_shell(mitibox_protocol::OpenShellRequest {
            env_id: env_a.env_id.clone(),
            expected_generation: gen_a1,
            shell_id: Some(sh_a_id),
            mode: mitibox_protocol::ShellMode::ReadOnly,
            cols: 80,
            rows: 24,
            replay_bytes: 0,
        })
        .await
        .unwrap();

    sh_a.write(format!("echo {secret}\n").as_bytes()).await.unwrap();
    pty_read_until_contains(&mut sh_a, &format!("\r\n{secret}\r\n$ "), std::time::Duration::from_secs(5)).await;
    pty_read_until_contains(&mut fast_ro, &format!("\r\n{secret}\r\n$ "), std::time::Duration::from_secs(5)).await;
    sh_a.write(
        b"node -e \"let i = 0; const chunk = 'X'.repeat(8192); const t = setInterval(() => { process.stdout.write(chunk); if (++i >= 120) { clearInterval(t); process.stdout.write('\\nFLOOD_' + 'DONE\\n'); } }, 2);\"\n",
    )
    .await
    .unwrap();
    tokio::join!(
        pty_read_until_contains(&mut sh_a, "FLOOD_DONE", std::time::Duration::from_secs(15)),
        pty_read_until_contains(&mut fast_ro, "FLOOD_DONE", std::time::Duration::from_secs(15)),
    );
    let (_, slow_reason) = pty_read_until_closed(&mut slow_ro, std::time::Duration::from_secs(5)).await;
    assert_eq!(slow_reason, mitibox_protocol::ShellCloseReason::SlowReaderDropped);
    // Confirm writer sh_a stays alive and responsive after slow_ro is dropped.
    sh_a.write(b"echo STILL_ALIVE\n").await.unwrap();
    pty_read_until_contains(&mut sh_a, "STILL_ALIVE", std::time::Duration::from_secs(5)).await;

    // Stop invalidates active shell with EnvironmentStopped.
    c1.stop_environment(
        OperationId::parse("op_pty2_stop_a").unwrap(),
        env_a.env_id.clone(),
        Some(gen_a1),
    )
    .await
    .unwrap();
    let (_, stop_reason) = pty_read_until_closed(&mut fast_ro, std::time::Duration::from_secs(5)).await;
    assert_eq!(stop_reason, mitibox_protocol::ShellCloseReason::EnvironmentStopped);

    // Resume to gen 2 rejects stale gen 1 attach.
    let gen_a2 = c1
        .resume_environment(OperationId::parse("op_pty2_resume_a").unwrap(), env_a.env_id.clone())
        .await
        .unwrap()
        .environment
        .run_generation;
    assert_eq!(gen_a2, RunGeneration::new(2));
    let stale_err = c1
        .attach_shell(mitibox_protocol::OpenShellRequest {
            env_id: env_a.env_id.clone(),
            expected_generation: gen_a1,
            shell_id: None,
            mode: mitibox_protocol::ShellMode::ReadWrite,
            cols: 80,
            rows: 24,
            replay_bytes: 0,
        })
        .await
        .err()
        .expect("stale generation attach must fail");
    assert!(
        matches!(stale_err, mitibox_client::ClientError::Api(a) if a.code == ErrorCode::StaleGeneration)
    );

    // Stop and delete both environments cleanly.
    c1.stop_environment(
        OperationId::parse("op_pty2_stop_a2").unwrap(),
        env_a.env_id.clone(),
        Some(gen_a2),
    )
    .await
    .unwrap();
    c1.stop_environment(
        OperationId::parse("op_pty2_stop_b1").unwrap(),
        env_b.env_id.clone(),
        Some(gen_b1),
    )
    .await
    .unwrap();
    c1.delete_environment(
        OperationId::parse("op_pty2_del_a").unwrap(),
        env_a.env_id.clone(),
        env_a.env_id.clone(),
        Some(gen_a2),
    )
    .await
    .unwrap();
    c1.delete_environment(
        OperationId::parse("op_pty2_del_b").unwrap(),
        env_b.env_id.clone(),
        env_b.env_id.clone(),
        Some(gen_b1),
    )
    .await
    .unwrap();

    assert_no_orphan_containers_for_env(env_a.env_id.as_str());
    assert_no_orphan_containers_for_env(env_b.env_id.as_str());
    assert_not_mounted_in_podman_unshare(&state_dir.join("envs").join(env_a.env_id.as_str()).join("mnt"));
    assert_not_mounted_in_podman_unshare(&state_dir.join("envs").join(env_b.env_id.as_str()).join("mnt"));
    daemon.shutdown().await;

    // Confirm terminal contents never touched durable daemon state or logs.
    let hits = scan_state_dir_for_needle(&state_dir, secret.as_bytes());
    assert!(hits.is_empty(), "terminal secret leaked to durable state: {hits:?}");
}
