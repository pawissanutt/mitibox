//! Installs an assembled bundle into a disposable home and runs `mitibox doctor` from it.
//!
//! Host prerequisites differ between machines, so these tests check only what the scenario
//! controls. `src/doctor/scenarios.rs` covers the verdict for every host problem.

use std::collections::BTreeMap;
use std::fs;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
use std::os::unix::net::UnixListener;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use mitibox_protocol::frame::async_io::{read_frame, write_frame};
use mitibox_protocol::{
    CapabilitySet, DaemonLimits, Frame, FrameLimits, Response, ResponseEnvelope, RuntimeHealth,
    ServerHello, PROTOCOL_VERSION,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const NODE_IMAGE: &str = "localhost/mitibox-node-shell@sha256:1111111111111111111111111111111111111111111111111111111111111111";

/// One test at a time: a program copied by one thread cannot be executed (`ETXTBSY`) while a
/// child process started by another thread still holds its file open for writing.
static SERIAL: Mutex<()> = Mutex::new(());

struct Home {
    dir: tempfile::TempDir,
    _serial: MutexGuard<'static, ()>,
}

impl Home {
    fn new() -> Self {
        let serial = SERIAL.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        let dir = tempfile::tempdir().unwrap();
        for name in ["home", "run"] {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(dir.path().join(name))
                .unwrap();
        }
        // Any Podman call would be recorded in the home directory.
        write_program(
            &dir.path().join("tools/podman"),
            "#!/bin/sh\ntouch \"$HOME/podman-was-run\"\nexit 1\n",
        );
        Self {
            dir,
            _serial: serial,
        }
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.dir.path().join(relative)
    }

    fn command(&self, program: &Path) -> Command {
        let mut command = Command::new(program);
        command
            .env_clear()
            .env("HOME", self.path("home"))
            .env("XDG_RUNTIME_DIR", self.path("run"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.path("tools").display()),
            );
        command
    }

    fn install(&self, bundle: &Path, args: &[&str]) -> Output {
        self.command(&bundle.join("install.sh"))
            .args(args)
            .output()
            .unwrap()
    }

    /// Run install.sh, but kill it with all its children just before its `nth` file move.
    /// Returns false when it finished because it makes fewer moves.
    fn install_killed_at(&self, bundle: &Path, args: &[&str], nth: usize) -> bool {
        let count = self.path("moves");
        let _ = fs::remove_file(&count);
        write_program(
            &self.path("tools/mv"),
            "#!/bin/sh\necho >>\"$MOVES\"\n\
             [ \"$(wc -l <\"$MOVES\")\" -ne \"$KILL_AT\" ] || kill -9 0\n\
             exec /usr/bin/mv \"$@\"\n",
        );
        let output = self
            .command(&bundle.join("install.sh"))
            .args(args)
            .env("MOVES", &count)
            .env("KILL_AT", nth.to_string())
            .process_group(0)
            .output()
            .unwrap();
        fs::remove_file(self.path("tools/mv")).unwrap();
        if output.status.signal() == Some(9) {
            return true;
        }
        assert_success(&output);
        false
    }

    fn link(&self, name: &str) -> PathBuf {
        fs::read_link(self.path("home/.local/lib/mitibox").join(name)).unwrap()
    }

    fn assert_cli_runs(&self) {
        let cli = self.path("home/.local/bin/mitibox");
        assert_success(&self.command(&cli).arg("--version").output().unwrap());
    }

    fn installed_doctor(&self) -> (Option<i32>, Value) {
        let output = self
            .command(&self.path("home/.local/bin/mitibox"))
            .args(["doctor", "--json"])
            .output()
            .unwrap();
        let report = serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
            panic!("{e}: {}", String::from_utf8_lossy(&output.stderr));
        });
        (output.status.code(), report)
    }

    /// Every path below the home directory, with a digest for regular files.
    fn contents(&self) -> BTreeMap<PathBuf, String> {
        fn walk(dir: &Path, out: &mut BTreeMap<PathBuf, String>) {
            for entry in fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                let meta = fs::symlink_metadata(&path).unwrap();
                if meta.is_dir() {
                    walk(&path, out);
                    out.insert(path, "directory".into());
                } else if meta.is_file() {
                    let digest = sha256(&path);
                    out.insert(path, digest);
                } else {
                    out.insert(path, "other".into());
                }
            }
        }
        let mut out = BTreeMap::new();
        walk(self.dir.path(), &mut out);
        out
    }

    /// An unpacked bundle with the real CLI, stand-ins for the other programs and one image.
    fn bundle(&self, build: &str, change: impl FnOnce(&mut Value)) -> PathBuf {
        let root = self.path(&format!("bundle-{build}"));
        fs::create_dir_all(root.join("bin")).unwrap();
        fs::copy(env!("CARGO_BIN_EXE_mitibox"), root.join("bin/mitibox")).unwrap();
        for name in ["mitiboxd", "mitibox-quotafs"] {
            write_program(
                &root.join("bin").join(name),
                &format!("#!/bin/sh\n# {build}\necho '{name} 0.1.0'\n"),
            );
        }
        fs::create_dir(root.join("images")).unwrap();
        fs::write(root.join("images/node-shell.tar"), build).unwrap();
        fs::copy(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/bundle/install.sh"),
            root.join("install.sh"),
        )
        .unwrap();

        let binaries: Vec<Value> = ["mitibox", "mitiboxd", "mitibox-quotafs"]
            .iter()
            .map(|name| {
                let path = format!("bin/{name}");
                json!({"name": name, "path": path, "sha256": sha256(&root.join(&path))})
            })
            .collect();
        let mut manifest = json!({
            "schema": "mitibox.bundle.v1",
            "version": "0.1.0",
            "target": format!("{}-unknown-linux-gnu", std::env::consts::ARCH),
            "source_revision": build,
            "protocol_version": {"major": 1, "minor": 0},
            "binaries": binaries,
            "images": [{
                "profile": "node-shell",
                "reference": NODE_IMAGE,
                "required": true,
                "archive": {
                    "path": "images/node-shell.tar",
                    "sha256": sha256(&root.join("images/node-shell.tar")),
                    "size": build.len(),
                },
            }],
        });
        change(&mut manifest);
        fs::write(
            root.join("bundle.json"),
            serde_json::to_string_pretty(&manifest).unwrap() + "\n",
        )
        .unwrap();
        let sums: String = [
            "bin/mitibox",
            "bin/mitibox-quotafs",
            "bin/mitiboxd",
            "bundle.json",
            "images/node-shell.tar",
            "install.sh",
        ]
        .iter()
        .map(|file| format!("{}  {file}\n", sha256(&root.join(file))))
        .collect();
        fs::write(root.join("SHA256SUMS"), sums).unwrap();
        root
    }
}

fn write_program(path: &Path, text: &str) {
    fs::create_dir_all(path.parent().unwrap()).unwrap();
    fs::write(path, text).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn sha256(path: &Path) -> String {
    hex::encode(Sha256::digest(fs::read(path).unwrap()))
}

fn assert_success(output: &Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout.clone()).unwrap()
}

fn assert_refused(output: &Output, reason: &str) {
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "expected a refusal");
    assert!(stderr.contains(reason), "{stderr}");
}

fn check<'a>(report: &'a Value, id: &str) -> &'a Value {
    report["checks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap_or_else(|| panic!("no check {id}"))
}

fn source_revision(home: &Home) -> Value {
    home.installed_doctor().1["installation"]["source_revision"].clone()
}

#[test]
fn a_clean_home_is_checked_without_changing_it() {
    let home = Home::new();
    let bundle = home.bundle("one", |_| {});

    let before = home.contents();
    let status = assert_success(&home.install(&bundle, &["--check"]));
    assert!(status.contains("state=none\naction=install\n"), "{status}");
    assert_eq!(home.contents(), before, "--check changed something");

    assert_success(&home.install(&bundle, &[]));
    let status = assert_success(&home.install(&bundle, &["--check"]));
    assert!(status.contains("state=installed\naction=none\n"), "{status}");

    let before = home.contents();
    let (code, report) = home.installed_doctor();
    assert_eq!(home.contents(), before, "doctor changed something");

    assert_eq!(code, Some(3));
    assert_eq!(report["status"], "action_required");
    assert_eq!(check(&report, "bundle")["code"], "bundle_compatible");
    assert_eq!(check(&report, "binaries")["code"], "binaries_match");
    assert_eq!(check(&report, "podman")["code"], "podman_never_used");
    assert_eq!(check(&report, "daemon")["code"], "daemon_not_running");
    let step = &check(&report, "image.node-shell")["steps"][0];
    assert_eq!(step["id"], "load_image");
    assert_eq!(step["params"]["reference"], NODE_IMAGE);
    let archive = Path::new(step["argv"][3].as_str().unwrap());
    assert!(archive.starts_with(home.path("home").canonicalize().unwrap()));
    assert!(archive.is_file());
}

#[test]
fn an_incomplete_installation_is_reported_and_repaired_by_installing_again() {
    let home = Home::new();
    let bundle = home.bundle("one", |_| {});
    assert_success(&home.install(&bundle, &[]));
    let bin = home.path("home/.local/lib/mitibox/current/bin");

    fs::remove_file(bin.join("mitibox-quotafs")).unwrap();
    let (_, report) = home.installed_doctor();
    assert_eq!(check(&report, "binaries")["code"], "binaries_missing");
    assert_eq!(
        check(&report, "binaries")["details"]["missing"],
        json!(["mitibox-quotafs"])
    );
    assert_eq!(report["next_step"]["id"], "install_matching_bundle");

    // A daemon from another build passes a version check, but not the checksum.
    write_program(&bin.join("mitibox-quotafs"), "#!/bin/sh\n# one\necho 'mitibox-quotafs 0.1.0'\n");
    write_program(&bin.join("mitiboxd"), "#!/bin/sh\necho 'mitiboxd 0.1.0'\n");
    let (_, report) = home.installed_doctor();
    assert_eq!(check(&report, "binaries")["code"], "binaries_mismatched");
    assert_eq!(
        check(&report, "binaries")["details"]["mismatched"],
        json!(["mitiboxd"])
    );

    let status = assert_success(&home.install(&bundle, &["--check"]));
    assert!(status.contains("state=damaged\naction=install\n"), "{status}");
    assert_success(&home.install(&bundle, &[]));
    let (_, report) = home.installed_doctor();
    assert_eq!(check(&report, "binaries")["code"], "binaries_match");
}

#[test]
fn incompatible_and_damaged_bundles_are_refused_before_anything_is_installed() {
    let home = Home::new();
    let other_arch = home.bundle("arch", |m| m["target"] = json!("m68k-unknown-linux-gnu"));
    let other_os = home.bundle("os", |m| {
        m["target"] = json!(format!("{}-apple-darwin", std::env::consts::ARCH));
    });
    let newer = home.bundle("schema", |m| m["schema"] = json!("mitibox.bundle.v2"));
    let damaged = home.bundle("damaged", |_| {});
    fs::write(damaged.join("images/node-shell.tar"), "truncated").unwrap();

    assert_refused(&home.install(&other_arch, &[]), "m68k");
    assert_refused(&home.install(&other_os, &[]), "apple-darwin");
    assert_refused(&home.install(&newer, &[]), "mitibox.bundle.v2");
    assert_refused(&home.install(&damaged, &[]), "incomplete or damaged");
    assert!(!home.path("home/.local").exists());

    // The doctor recognises the same problems when run straight from the unpacked bundle.
    for (bundle, reason) in [
        (&other_arch, "target"),
        (&other_os, "target"),
        (&newer, "schema"),
    ] {
        let output = home
            .command(&bundle.join("bin/mitibox"))
            .args(["doctor", "--json"])
            .output()
            .unwrap();
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(check(&report, "bundle")["code"], "bundle_incompatible");
        assert_eq!(check(&report, "bundle")["details"]["reason"], reason);
        assert_eq!(report["next_step"]["id"], "install_matching_bundle");
    }
}

#[test]
fn updates_can_be_rolled_back_and_restored() {
    let home = Home::new();
    let one = home.bundle("one", |_| {});
    let two = home.bundle("two", |_| {});
    assert_success(&home.install(&one, &[]));
    assert_refused(&home.install(&one, &["--rollback"]), "no previous version");
    assert_success(&home.install(&two, &[]));
    assert_eq!(source_revision(&home), "two");

    assert_success(&home.install(&two, &["--rollback"]));
    assert_eq!(source_revision(&home), "one");
    assert_success(&home.install(&two, &["--rollback"]));
    assert_eq!(source_revision(&home), "two");

    // Interrupted after `current` moved back to "one", before `previous` was updated to "two".
    let lib = home.path("home/.local/lib/mitibox");
    let one_dir = fs::read_link(lib.join("previous")).unwrap();
    let two_dir = fs::read_link(lib.join("current")).unwrap();
    fs::remove_file(lib.join("current")).unwrap();
    symlink(&one_dir, lib.join("current")).unwrap();
    symlink(&two_dir, lib.join("switching-from")).unwrap();
    let status = assert_success(&home.install(&two, &["--check"]));
    let two_id = two_dir.file_name().unwrap().to_str().unwrap();
    assert!(status.contains(&format!("previous={two_id}\n")), "{status}");
    assert_success(&home.install(&two, &["--rollback"]));
    assert_eq!(source_revision(&home), "two");
    assert_eq!(fs::read_link(lib.join("previous")).unwrap(), one_dir);
    assert!(fs::symlink_metadata(lib.join("switching-from")).is_err());

    let previous = lib.join("previous/bin/mitiboxd");
    fs::remove_file(previous).unwrap();
    assert_refused(&home.install(&two, &["--rollback"]), "incomplete or damaged");
    assert_eq!(source_revision(&home), "two");
}

/// Whenever an update or rollback is killed, the CLI runs and `--rollback` reaches another build.
#[test]
fn killed_switches_keep_a_working_version_and_a_way_back() {
    let home = Home::new();
    let builds = ["one", "two", "three"].map(|name| home.bundle(name, |_| {}));
    let lib = home.path("home/.local/lib/mitibox");
    for rollback in [false, true] {
        for nth in 1.. {
            let _ = fs::remove_dir_all(&lib);
            assert_success(&home.install(&builds[0], &[]));
            assert_success(&home.install(&builds[1], &[]));
            let (one, two) = (home.link("previous"), home.link("current"));
            let (bundle, args): (_, &[&str]) = if rollback {
                (&builds[1], &["--rollback"])
            } else {
                (&builds[2], &[])
            };
            if !home.install_killed_at(bundle, args, nth) {
                assert!(nth > 3, "the switch was not interrupted at each step");
                break;
            }
            home.assert_cli_runs();
            let current = home.link("current");
            assert_success(&home.install(bundle, &["--rollback"]));
            let expected = if current == two { &one } else { &two };
            assert_eq!(&home.link("current"), expected, "move {nth}");
            assert_eq!(home.link("previous"), current, "move {nth}");
            home.assert_cli_runs();
        }
    }
}

/// Only the image archive is damaged, so the programs must keep working throughout the repair.
#[test]
fn a_killed_repair_leaves_the_programs_working() {
    let home = Home::new();
    let bundle = home.bundle("one", |_| {});
    assert_success(&home.install(&bundle, &[]));
    let images = home.path("home/.local/lib/mitibox/current/images");
    for nth in 1.. {
        // A file in place of the directory is the worst case for a retry.
        fs::remove_dir_all(&images).or_else(|_| fs::remove_file(&images)).unwrap();
        fs::write(&images, "").unwrap();
        let killed = home.install_killed_at(&bundle, &[], nth);
        home.assert_cli_runs();
        if !killed {
            assert!(nth > 5, "the repair was not interrupted at each step");
            break;
        }
    }
    let status = assert_success(&home.install(&bundle, &["--check"]));
    assert!(status.contains("state=installed\naction=none\n"), "{status}");
    let leftovers = fs::read_dir(home.path("home/.local/lib/mitibox/versions")).unwrap();
    assert_eq!(leftovers.count(), 1);
}

/// `sha256sum` and `echo` both treat backslashes specially, and none of these may split a path.
#[test]
fn unusual_paths_do_not_change_what_is_recognized() {
    let home = Home::new();
    let one = home.bundle(r"one\back 'slash", |_| {});
    let two = home.bundle("two", |_| {});
    for name in [r"one\slash", r"new\nline\c", "space 'quote\" $HOME *"] {
        let prefix = home.path(name);
        let run = |bundle: &Path, action: &[&str]| {
            let mut args = vec!["--prefix", prefix.to_str().unwrap()];
            args.extend(action);
            assert_success(&home.install(bundle, &args))
        };
        let current = || fs::read_link(prefix.join("lib/mitibox/current")).unwrap();

        let output = run(&one, &[]);
        assert!(output.contains(&format!("in {}\n", prefix.join("lib/mitibox").display())), "{output}");
        let status = run(&one, &["--check"]);
        assert!(status.contains("state=installed\naction=none\n"), "{status}");
        let first = current();
        run(&two, &[]);
        assert_ne!(current(), first);
        run(&two, &["--rollback"]);
        assert_eq!(current(), first);
        let status = run(&one, &["--check"]);
        assert!(status.contains("state=installed\naction=none\n"), "{status}");
    }
}

/// Writing into a linked directory would change the build it leads to.
#[test]
fn a_repair_never_writes_through_links_into_another_version() {
    let home = Home::new();
    let one = home.bundle("one", |_| {});
    let two = home.bundle("two", |_| {});
    assert_success(&home.install(&one, &[]));
    assert_success(&home.install(&two, &[]));
    let lib = home.path("home/.local/lib/mitibox");
    let (one_dir, two_dir) = (lib.join(home.link("previous")), lib.join(home.link("current")));

    // `None` links the whole version, which then has valid checksums but is the wrong build.
    for part in [Some("bin"), Some("images"), None] {
        let (link, target) = match part {
            Some(part) => (two_dir.join(part), one_dir.join(part)),
            None => (two_dir.clone(), one_dir.clone()),
        };
        fs::remove_dir_all(&link).unwrap();
        symlink(&target, &link).unwrap();
        let before = home.contents();

        let status = assert_success(&home.install(&two, &["--check"]));
        assert!(status.contains("state=damaged\naction=refuse\n"), "{status}");
        assert!(status.contains(&format!("linked={}\n", link.display())), "{status}");
        assert_refused(&home.install(&two, &[]), link.to_str().unwrap());
        assert_eq!(home.contents(), before);

        // The way out that the message gives.
        fs::remove_file(&link).unwrap();
        assert_success(&home.install(&two, &[]));
        assert_eq!(source_revision(&home), "two");
        assert_success(&home.install(&two, &["--rollback"]));
        assert_eq!(source_revision(&home), "one");
        assert_success(&home.install(&two, &["--rollback"]));
    }
}

#[test]
fn a_damaged_image_archive_is_repaired_instead_of_loaded() {
    let home = Home::new();
    let bundle = home.bundle("one", |_| {});
    assert_success(&home.install(&bundle, &[]));
    let archive = home.path("home/.local/lib/mitibox/current/images/node-shell.tar");
    for damage in ["", "eno"] {
        fs::write(&archive, damage).unwrap();
        let report = home.installed_doctor().1;
        let image = check(&report, "image.node-shell");
        assert_eq!(image["code"], "image_archive_damaged");
        assert_eq!(image["steps"][0]["id"], "install_matching_bundle");
    }
    // Lost together with its checksum, as when a restore stops halfway.
    fs::remove_file(&archive).unwrap();
    let sums = home.path("home/.local/lib/mitibox/current/SHA256SUMS");
    let text = fs::read_to_string(&sums).unwrap();
    let kept: Vec<&str> = text.lines().filter(|l| !l.contains("images/")).collect();
    fs::write(&sums, kept.join("\n") + "\n").unwrap();
    let report = home.installed_doctor().1;
    assert_eq!(check(&report, "image.node-shell")["code"], "image_archive_damaged");
    assert_success(&home.install(&bundle, &[]));
    let report = home.installed_doctor().1;
    assert_eq!(check(&report, "image.node-shell")["steps"][0]["id"], "load_image");
}

/// Neither a clean home nor existing storage may lead to Podman contacting the remote service.
#[test]
fn remote_podman_is_reported_without_running_it() {
    let home = Home::new();
    let bundle = home.bundle("one", |_| {});
    let conf = home.path("remote.conf");
    fs::write(&conf, "engine = { remote = true }\n").unwrap();
    let conf = conf.to_str().unwrap();
    for storage_exists in [false, true] {
        if storage_exists {
            fs::create_dir_all(home.path("home/.local/share/containers/storage/libpod")).unwrap();
        }
        for (name, value) in [
            ("CONTAINER_HOST", "unix:///nonexistent.sock"),
            ("CONTAINER_HOST", ""),
            ("CONTAINER_CONNECTION", "elsewhere"),
            ("CONTAINERS_CONF", conf),
            ("CONTAINERS_CONF_OVERRIDE", conf),
        ] {
            let output = home
                .command(&bundle.join("bin/mitibox"))
                .args(["doctor", "--json"])
                .env(name, value)
                .output()
                .unwrap();
            let report: Value = serde_json::from_slice(&output.stdout).unwrap();
            let podman = check(&report, "podman");
            assert_eq!(podman["code"], "podman_remote", "{name}={value}");
            assert_eq!(podman["steps"][0]["id"], "use_local_podman");
            assert_eq!(check(&report, "image.node-shell")["steps"], json!([]));
        }
    }
    assert!(!home.path("home/podman-was-run").exists());
}

#[test]
fn a_stalled_image_lookup_still_produces_a_report() {
    let home = Home::new();
    let bundle = home.bundle("one", |_| {});
    fs::create_dir_all(home.path("home/.local/share/containers/storage/libpod")).unwrap();
    write_program(
        &home.path("tools/podman"),
        "#!/bin/sh\nif [ \"$1\" = info ]; then\n\
         echo '{\"host\":{\"security\":{\"rootless\":true}}}'\nelse\nsleep 300\nfi\n",
    );
    let started = Instant::now();
    let output = home
        .command(&bundle.join("bin/mitibox"))
        .args(["doctor", "--json"])
        .output()
        .unwrap();
    assert!(started.elapsed() < Duration::from_secs(30));
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(check(&report, "image.node-shell")["code"], "image_lookup_failed");
}

#[test]
fn programs_from_elsewhere_are_never_overwritten() {
    let home = Home::new();
    let bundle = home.bundle("one", |_| {});
    let bin = home.path("home/.local/bin");
    write_program(&bin.join("mitiboxd"), "#!/bin/sh\n# mine\n");
    symlink("/nowhere/mitibox", bin.join("mitibox")).unwrap();

    let before = home.contents();
    let status = assert_success(&home.install(&bundle, &["--check"]));
    assert!(status.contains("state=unmanaged\naction=refuse\n"), "{status}");
    assert_eq!(status.matches("unmanaged=").count(), 2, "{status}");
    assert_refused(&home.install(&bundle, &[]), "left alone");
    assert_eq!(home.contents(), before);

    let prefix = home.path("elsewhere");
    assert_success(&home.install(&bundle, &["--prefix", prefix.to_str().unwrap()]));
    assert!(prefix.join("bin/mitibox").is_file());
}

/// Each of these makes `mitiboxd` refuse to start, so the doctor must not say it can.
#[test]
fn paths_the_daemon_would_refuse_are_reported() {
    let home = Home::new();
    let bundle = home.bundle("one", |_| {});
    let doctor = |args: &[&str]| -> Value {
        let output = home
            .command(&bundle.join("bin/mitibox"))
            .args(["doctor", "--json"])
            .args(args)
            .output()
            .unwrap();
        serde_json::from_slice(&output.stdout).unwrap()
    };
    let private = |path: &Path| {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .unwrap();
    };

    let state = home.path("state");
    private(&state);
    fs::write(state.join("snapshots"), "").unwrap();
    let report = doctor(&["--state-dir", state.to_str().unwrap()]);
    assert_eq!(check(&report, "storage")["code"], "state_dir_not_a_directory");

    private(&home.path("run/mitibox/mitiboxd.sock.lock"));
    assert_eq!(check(&doctor(&[]), "daemon")["code"], "socket_inaccessible");
    let report = doctor(&["--socket", "bare.sock"]);
    assert_eq!(check(&report, "daemon")["code"], "socket_inaccessible");

    // Left by a crashed daemon, with a lock file that can no longer be opened for writing.
    let sockets = home.path("run/mitibox");
    fs::remove_dir(sockets.join("mitiboxd.sock.lock")).unwrap();
    drop(UnixListener::bind(sockets.join("mitiboxd.sock")).unwrap());
    let daemon = check(&doctor(&[]), "daemon").clone();
    assert_eq!(daemon["code"], "daemon_not_running");
    assert_eq!(daemon["details"]["stale_socket"], true);
    fs::write(sockets.join("mitiboxd.sock.lock"), "").unwrap();
    fs::set_permissions(
        sockets.join("mitiboxd.sock.lock"),
        fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    assert_eq!(check(&doctor(&[]), "daemon")["code"], "socket_inaccessible");

    // Held by a daemon that is starting, or whose socket was deleted.
    let lock_path = sockets.join("mitiboxd.sock.lock");
    fs::remove_file(&lock_path).unwrap();
    let lock = fs::File::create(&lock_path).unwrap();
    // SAFETY: `lock` is an open file descriptor.
    assert_eq!(unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX) }, 0);
    for socket_exists in [true, false] {
        if !socket_exists {
            fs::remove_file(sockets.join("mitiboxd.sock")).unwrap();
        }
        let daemon = check(&doctor(&[]), "daemon").clone();
        assert_eq!(daemon["code"], "socket_locked");
        assert_eq!(daemon["details"]["pid"], std::process::id());
    }
    drop(lock);
    assert_eq!(check(&doctor(&[]), "daemon")["code"], "daemon_not_running");

    let directory = sockets.to_str().unwrap();
    for (length, code) in [(107, "daemon_not_running"), (108, "socket_path_too_long")] {
        let name = "s".repeat(length - directory.len() - 1);
        let report = doctor(&["--socket", &format!("{directory}/{name}")]);
        assert_eq!(check(&report, "daemon")["code"], code);
    }

    // A storage directory that Podman has not initialized still counts as never used.
    fs::create_dir_all(home.path("home/.local/share/containers/storage/lost+found")).unwrap();
    assert_eq!(check(&doctor(&[]), "podman")["code"], "podman_never_used");
    assert!(!home.path("home/podman-was-run").exists());
}

/// Another installation's daemon already serves this user: nothing local may block using it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_working_existing_daemon_makes_the_setup_ready() {
    let home = Home::new();
    let bundle = home.bundle("one", |_| {});
    assert_success(&home.install(&bundle, &[]));

    let socket_dir = home.path("run/mitibox");
    fs::DirBuilder::new().mode(0o700).create(&socket_dir).unwrap();
    let listener = UnixListener::bind(socket_dir.join("mitiboxd.sock")).unwrap();
    listener.set_nonblocking(true).unwrap();
    let listener = tokio::net::UnixListener::from_std(listener).unwrap();
    let server = tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            // The doctor's first connection only reads the peer's process ID.
            let Ok(Some(_)) = read_frame(&mut stream, FrameLimits::default()).await else {
                continue;
            };
            let hello = Response::Hello(ServerHello {
                negotiated_version: PROTOCOL_VERSION,
                server_version: PROTOCOL_VERSION,
                daemon_version: "0.1.0".into(),
                runtime: RuntimeHealth {
                    ready: true,
                    summary: "ready".into(),
                    is_test_runtime: false,
                },
                capabilities: CapabilitySet::default(),
                limits: DaemonLimits::default(),
            });
            let frame = Frame::control_json(&ResponseEnvelope::ok(1, hello)).unwrap();
            write_frame(&mut stream, &frame).await.unwrap();
        }
    });

    let (code, report) = tokio::task::block_in_place(|| home.installed_doctor());
    server.abort();
    assert_eq!(code, Some(0), "{report:#}");
    assert_eq!(report["status"], "ready");
    assert_eq!(report["next_step"], Value::Null);
    let daemon = check(&report, "daemon");
    assert_eq!(daemon["code"], "compatible_external_daemon");
    assert_eq!(daemon["details"]["origin"], "external");
    assert_eq!(daemon["details"]["pid"], std::process::id());
    assert_eq!(check(&report, "image.node-shell")["blocking"], false);
}
