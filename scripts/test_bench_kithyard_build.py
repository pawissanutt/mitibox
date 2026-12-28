"""Fast fixtures for the build-only launcher and guest. No engine or compiler required."""

import contextlib
import importlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
launcher = importlib.import_module("bench-kithyard-build")
guest = importlib.import_module("bench_build_guest")


class LauncherTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.args = ["--kithyard-repo", str(self.root), "--cargo-home", str(self.root),
                     "--forge-bin", str(self.root / "forge"), "--forge-backend", str(self.root / "backend")]
        for name in (".git/objects", "registry/cache/index.crates.io-1949cf8c6b5b557f",
                     "registry/index/index.crates.io-1949cf8c6b5b557f"):
            (self.root / name).mkdir(parents=True)
        for name in ("forge", "backend"):
            (self.root / name).touch()
        no_defaults = patch.object(Path, "lstat", side_effect=FileNotFoundError)
        self.mounts = no_defaults.start()
        self.addCleanup(no_defaults.stop)
        self.calls = []
        self.live = False
        self.leak = False
        self.guest_result = (0, {"mode": "build-only", "status": "ready"})
        self.owned = "a" * 64

    def podman(self, cmd, **kwargs):
        self.assertEqual(cmd[:2], ["/usr/bin/podman", "--remote=false"])
        self.assertEqual(kwargs["env"]["CONTAINERS_CONF"], "/dev/null")
        self.assertNotIn("CONTAINERS_CONF_OVERRIDE", kwargs["env"])
        self.calls.append(cmd)
        action = cmd[2]
        if action == "info":
            result = "true v2"
        elif action == "run":
            self.live = True
            self.label = cmd[cmd.index("--label") + 1]
            if self.guest_result is None:
                raise KeyboardInterrupt()
            rc, payload = self.guest_result
            return subprocess.CompletedProcess(cmd, rc, json.dumps(payload), "")
        elif action == "ps":
            self.assertEqual(cmd[-2:], ["--filter", f"label={self.label}"])
            result = self.owned if self.live else ""
        elif action == "rm":
            self.assertEqual(cmd[3:], ["--force", "--ignore", "a" * 64])
            self.live = self.leak
            result = ""
        else:
            self.fail(cmd)
        return subprocess.CompletedProcess(cmd, 0, result, "")

    def run_cli(self, *extra):
        stdout = io.StringIO()
        with patch.object(subprocess, "run", self.podman), contextlib.redirect_stdout(stdout):
            rc = launcher.main(self.args + list(extra))
        return rc, json.loads(stdout.getvalue())

    def test_one_capped_container_only_read_only_inputs_and_no_host_shims(self):
        with patch.dict(os.environ, {"CONTAINERS_CONF_OVERRIDE": "/host/override.conf"}):
            rc, report = self.run_cli("--check-prereqs")
        self.assertEqual((rc, report["mode"], report["status"]), (0, "build-only", "ready"))
        self.assertNotIn("trials", report)
        self.assertEqual([c[2] for c in self.calls], ["info", "run", "ps", "rm", "ps"])
        cmd = self.calls[1]
        for flag in ("--rm", "--network=none", "--pull=never", "--user=1000:1000", "--cap-drop=ALL",
                     "--privileged=false", "--image-volume=ignore", "--memory-swap=6144m",
                     "--security-opt=no-new-privileges:true", "--cpus=4", "--memory=6144m", "--pids-limit=512"):
            self.assertIn(flag, cmd)
        self.assertEqual(cmd[-2:], ["check", "3"])
        mounts = [cmd[i + 1] for i, arg in enumerate(cmd) if arg == "--volume"]
        self.assertEqual(len(mounts), 8)
        for mount in mounts:
            self.assertTrue(mount.endswith(":ro"))
            self.assertNotEqual(mount.split(":")[0], str(self.root))
        self.assertRegex(self.label, r"^mitibox.bench_run_id=build-[0-9a-f]{32}$")

    def test_default_mounts_block_before_podman(self):
        self.mounts.side_effect = [FileNotFoundError, FileNotFoundError, object()]
        rc, report = self.run_cli()
        self.assertEqual((rc, report["status"], self.calls), (3, "blocked", []))
        self.assertIn("mounts.conf", report["reason"])

    def test_failure_interruption_and_cleanup_failure_do_not_publish_timings(self):
        for result in (None, (1, {"mode": "build-only", "status": "failed", "reason": "mismatch"}),
                       (0, {"mode": "end-to-end", "status": "complete"})):
            self.guest_result = result
            rc, report = self.run_cli()
            self.assertEqual((rc, report["status"], self.live), (1, "failed", False))
        self.guest_result = (0, {"mode": "build-only", "status": "complete", "trials": [1]})
        self.leak = True
        rc, report = self.run_cli()
        self.assertEqual(rc, 1)
        self.assertNotIn("trials", report)
        self.assertIn("still present", report["reason"])

    def test_invalid_ownership_and_missing_input_fail_closed(self):
        self.owned = "unrelated"
        rc, report = self.run_cli("--check-prereqs")
        self.assertEqual(rc, 1)
        self.assertNotIn("rm", [c[2] for c in self.calls])
        self.calls.clear()
        (self.root / "backend").unlink()
        rc, report = self.run_cli()
        self.assertEqual((rc, report["status"], self.calls), (3, "blocked", []))

    def test_guest_prerequisite_and_completion_exit_contract(self):
        for rc, status in ((3, "blocked"), (0, "complete")):
            self.guest_result = (rc, {"mode": "build-only", "status": status})
            code, report = self.run_cli("--trials", "2")
            self.assertEqual((code, report["status"]), (rc, status))
            self.assertEqual(self.calls[-4][-2:], ["run", "2"])


class GuestTests(unittest.TestCase):
    def test_guest_refuses_host_before_toolchain_or_source_access(self):
        with patch.object(guest.legacy, "is_running_in_container", return_value=False), \
                patch.object(guest, "toolchain", side_effect=AssertionError):
            code, report = guest.main(False, 3)
        self.assertEqual((code, report["status"]), (3, "blocked"))
        self.assertIn("container", report["reason"])

    def test_limits_must_be_effective_including_zero_swap(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            caps = {"cpu.max": "400000 100000", "memory.max": "6442450944",
                    "memory.swap.max": "0", "pids.max": "512"}
            for name, value in caps.items():
                (root / name).write_text(value)
            self.assertEqual(guest.check_caps(root), caps)
            for name, value in caps.items():
                (root / name).write_text("max 100000" if name == "cpu.max" else "max")
                with self.assertRaisesRegex(RuntimeError, "unexpected cgroup limits"):
                    guest.check_caps(root)
                (root / name).write_text(value)

    def test_wrong_backend_stops_before_execution(self):
        with patch.object(guest.legacy, "sha256_file", side_effect=[guest.FORGE_SHA, "incorrect"]), \
                patch.object(guest.legacy, "run_cmd", side_effect=AssertionError):
            with self.assertRaisesRegex(RuntimeError, "SHA-256 mismatch: /opt/librustc_codegen_forge.so"):
                guest.toolchain(Path("/unused"))

    def test_wrong_source_or_lock_stops_before_staging(self):
        with patch.object(guest.legacy, "run_cmd"), \
                patch.object(guest.legacy, "stage_local_registry_from_cargo_home", side_effect=AssertionError), \
                patch.object(guest.legacy, "check_export_and_strip_dot_cargo") as meta:
            for tree, error in (("incorrect", "export mismatch"), (guest.TREE, "Cargo.lock")):
                with tempfile.TemporaryDirectory() as tmp:
                    meta.return_value = {"source_tree_sha256": tree, "cargo_lock_sha256": "wrong"}
                    with self.assertRaisesRegex(RuntimeError, error):
                        guest.prepare(Path(tmp), Path(tmp) / "source")

    def test_builder_uses_only_direct_pinned_tools_and_private_state(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {"RUSTC_WRAPPER": "host"}):
            root = Path(tmp)
            for engine in ("forge", "cargo"):
                state = root / engine
                state.mkdir()
                if engine == "forge":
                    (state / "store").mkdir()
                    (state / "store/unit").touch()
                with patch.object(guest.legacy, "run_cmd", return_value=subprocess.CompletedProcess([], 0, "", "")) as run:
                    result = guest.builder(root / "registry")(engine, root, state, root / "target", None)
                self.assertGreaterEqual(result["build_s"], 0)
                cmd = run.call_args.args[0]
                env = run.call_args.kwargs["env"]
                self.assertNotIn("RUSTC_WRAPPER", env)
                self.assertEqual(cmd[-13:], ["-j", "4", "--offline", "--locked", "-p", "kithyard-cli",
                                             "-p", "kithyard-daemon", "--bin", "kithyard", "--bin",
                                             "kithyard-daemon", "--timings"])
                self.assertEqual(env["CARGO_TARGET_DIR"], str(root / "target"))
                if engine == "forge":
                    self.assertEqual(cmd[:3], ["/opt/forge", "build", "--no-llvm-fallback"])
                    self.assertEqual(env["FORGE_STORE"], str(state / "store"))
                else:
                    self.assertTrue(cmd[0].endswith("1.100.1-x86_64-unknown-linux-gnu/bin/cargo"))
                    self.assertNotIn("FORGE_HOME", env)


if __name__ == "__main__":
    unittest.main()
