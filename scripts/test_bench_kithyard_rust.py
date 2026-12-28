#!/usr/bin/env python3
"""Fast zero-load unit & regression tests for scripts/bench-kithyard-rust.py."""

from __future__ import annotations

import contextlib
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

BENCH_PATH = Path(__file__).resolve().parent / "bench-kithyard-rust.py"
SPEC = importlib.util.spec_from_file_location("bench_kithyard_rust", BENCH_PATH)
assert SPEC is not None and SPEC.loader is not None
bench = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(bench)


def make_minimal_export(root: Path) -> None:
    (root / "crates/kithyard-cli/src").mkdir(parents=True, exist_ok=True)
    (root / "Cargo.toml").write_text("[workspace]\nmembers = []\n", encoding="utf-8")
    (root / "Cargo.lock").write_text(
        '[[package]]\nname = "demo"\nversion = "0.1.0"\n'
        'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
        'checksum = "' + ("a" * 64) + '"\n',
        encoding="utf-8",
    )
    (root / bench.EDIT_TARGET_REL).write_text(
        f'#[command(\n    name = "kithyard",\n    {bench.EDIT_ANCHOR}\n)]\n',
        encoding="utf-8",
    )


class BenchHarnessTests(unittest.TestCase):
    # --- 1. Single-capped-container isolation enforcement & CPU/jobs caps ---
    def test_main_stops_and_reports_isolation_gap_without_running_host_load(self) -> None:
        with mock.patch.object(bench, "run_cmd", side_effect=AssertionError("must not invoke host subprocesses")), mock.patch.object(
            bench.subprocess, "Popen", side_effect=AssertionError("must not spawn host subprocesses")
        ):
            out = io.StringIO()
            with contextlib.redirect_stdout(out):
                rc_prereq = bench.main(["--kithyard-repo", "/tmp/repo", "--check-prereqs"])
            self.assertEqual(rc_prereq, 2)
            doc = json.loads(out.getvalue())
            self.assertEqual((doc["mode"], doc["status"]), ("end-to-end", "blocked"))
            self.assertNotIn("trials", doc)
            self.assertFalse(doc["prerequisites_ok"])
            self.assertFalse(doc["single_container_isolation_available"])
            self.assertEqual(doc["reason"], "single_capped_container_isolation_unavailable")
            comps = {c["component"] for c in doc["host_bound_components"]}
            self.assertIn("rust_prepare_cargo_vendor", comps)
            self.assertIn("rust_compiler_cache_mediator", comps)
            self.assertIn("rust_warm_seed_sealing", comps)
            self.assertIn("mitiboxd_daemon", comps)

            err = io.StringIO()
            with contextlib.redirect_stderr(err):
                rc_run = bench.main(["--kithyard-repo", "/tmp/repo", "--output-dir", "/tmp/nonexistent-out"])
            self.assertEqual(rc_run, 2)
            doc2 = json.loads(err.getvalue())
            self.assertFalse(doc2["prerequisites_ok"])

    def test_single_slice_cpu_verification_and_args_caps(self) -> None:
        args = bench.parse_args(["--kithyard-repo", "/tmp/repo", "--check-prereqs", "--cpu-millicores", "4000"])
        self.assertEqual(args.cpu_millicores, 4000)
        self.assertEqual(args.jobs, 4)

        with self.assertRaises(SystemExit):
            bench.parse_args(["--kithyard-repo", "/tmp/repo", "--check-prereqs", "--cpu-millicores", "5000"])
        with self.assertRaises(SystemExit):
            bench.parse_args(["--kithyard-repo", "/tmp/repo", "--check-prereqs", "--cpu-millicores", "3000", "--jobs", "4"])

        ok = bench._verify_slice_cpu_max_str(
            "mitibox_bench_1_abcd.slice",
            "/user.slice/user-1000.slice/user@1000.service/mitibox_bench_1_abcd.slice/run-p1.scope",
            "400000 100000",
            4000,
        )
        self.assertTrue(ok["enforced"])
        self.assertEqual(ok["effective_millicores"], 4000)

        with self.assertRaisesRegex(RuntimeError, "not inside aggregate slice"):
            bench._verify_slice_cpu_max_str(
                "mitibox_bench_1_abcd.slice",
                "/user.slice/user-1000.slice/user@1000.service/app.slice/run-p1.scope",
                "400000 100000",
                4000,
            )

        with self.assertRaisesRegex(RuntimeError, "did not apply kernel cpu.max"):
            bench._verify_slice_cpu_max_str(
                "mitibox_bench_1_abcd.slice",
                "/user.slice/user-1000.slice/user@1000.service/mitibox_bench_1_abcd.slice/run-p1.scope",
                "max 100000",
                4000,
            )

        with self.assertRaisesRegex(RuntimeError, "exceeds requested cap"):
            bench._verify_slice_cpu_max_str(
                "mitibox_bench_1_abcd.slice",
                "/user.slice/user-1000.slice/user@1000.service/mitibox_bench_1_abcd.slice/run-p1.scope",
                "500000 100000",
                4000,
            )

    def test_probe_image_toolchain_passes_slice_label_caps_and_cleans_up(self) -> None:
        captured: list[list[str]] = []

        def fake_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
            captured.append(cmd)
            if cmd[1] == "run":
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout="WRAP=mitibox-rustc-wrap v1\nCARGO=cargo 1.100.1\nTOOLCHAIN=1.100.1\nTARGETS=x86_64\nCC=cc\nOPENSSL=3.5\nRUSTC_VV_START\nrustc 1.100.1\nRUSTC_VV_END\n",
                    stderr="",
                )
            if cmd[1] == "inspect":
                return subprocess.CompletedProcess(cmd, 0, stdout="mitibox_bench_1_abcd.slice\n", stderr="")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        with mock.patch.object(bench, "run_cmd", side_effect=fake_run):
            info = bench.probe_image_toolchain(
                "/custom/podman",
                "img123",
                3000,
                cgroup_parent="mitibox_bench_1_abcd.slice",
                bench_run_id="mbxbench_1_abcdef123456",
            )
        self.assertEqual(info["cargo"], "cargo 1.100.1")
        self.assertEqual(info["podman_cgroup_parent"], "mitibox_bench_1_abcd.slice")
        run_cmd_args = captured[0]
        self.assertEqual(run_cmd_args[0], "/custom/podman")
        self.assertIn("--cgroup-parent", run_cmd_args)
        self.assertEqual(run_cmd_args[run_cmd_args.index("--cgroup-parent") + 1], "mitibox_bench_1_abcd.slice")
        self.assertIn("mitibox.bench_run_id=mbxbench_1_abcdef123456", run_cmd_args)
        self.assertIn("--cpu-period=100000", run_cmd_args)
        self.assertEqual(run_cmd_args[run_cmd_args.index("--cpu-quota") + 1], "300000")
        self.assertIn("--memory", run_cmd_args)
        self.assertIn("--pids-limit", run_cmd_args)
        # Explicit fail-closed rm -f on the named probe container must run
        self.assertTrue(any(c[1:3] == ["rm", "-f"] for c in captured))

    # --- 2. Fail-closed teardown & leak detection ---
    def test_cleanup_fails_closed_when_podman_rm_returns_125(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_podman = Path(td) / "podman"
            fake_podman.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_podman.chmod(0o755)
            args = bench.parse_args(
                ["--kithyard-repo", "/tmp/repo", "--check-prereqs", "--podman-bin", str(fake_podman)]
            )
            runner = bench.BenchmarkRunner(args)
            try:
                cname = f"{runner.cold_name_prefix}1"
                runner.active_cold_containers.append(cname)

                def fake_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
                    if cmd[1:3] == ["rm", "-f"]:
                        return subprocess.CompletedProcess(cmd, 125, stdout="", stderr="rm failed")
                    if cmd[1:3] == ["ps", "-a"]:
                        return subprocess.CompletedProcess(cmd, 0, stdout=f"cid123\t{cname}\trunning\t\n", stderr="")
                    if cmd[1:3] == ["unshare", "cat"]:
                        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

                with mock.patch.object(bench, "run_cmd", side_effect=fake_run):
                    with self.assertRaisesRegex(RuntimeError, "teardown failed"):
                        runner.cleanup()
                # Tracked container must NOT be dropped on failed removal!
                self.assertIn(cname, runner.active_cold_containers)
            finally:
                bench.remove_readonly_tree(runner.work_dir)

    def test_cleanup_removes_only_positively_owned_containers_and_never_unrelated_or_other_runs(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_podman = Path(td) / "podman"
            fake_podman.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_podman.chmod(0o755)
            args = bench.parse_args(
                ["--kithyard-repo", "/tmp/repo", "--check-prereqs", "--podman-bin", str(fake_podman)]
            )
            runner = bench.BenchmarkRunner(args)
            try:
                remaining = {
                    # Positively owned by THIS invocation -> MUST be removed
                    "cid_cc": f"cid_cc\tmitibox-seed-cache-1-2\trunning\tmitibox.producer=compiler_cache,mitibox.bench_run_id={runner.bench_run_id}",
                    "cid_ws": f"cid_ws\tmitibox-seed-build-1-3\trunning\tmitibox.producer=warm_seed,mitibox.bench_run_id={runner.bench_run_id}",
                    # Unrelated unlabeled web container started AFTER runner init -> MUST NOT be touched
                    "cid_web": "cid_web\tshared_web_app\trunning\t",
                    # Exited producer explicitly labeled for ANOTHER benchmark run -> MUST NOT be touched
                    "cid_other_run": "cid_other_run\tmitibox-seed-cache-9-9\texited\tmitibox.producer=compiler_cache,mitibox.bench_run_id=mbxbench_other_123456",
                    # Generic unlabeled warm-seed container not carrying this run's ID -> MUST NOT be touched
                    "cid_unlabeled_seed": "cid_unlabeled_seed\tmitibox-seed-build-9-8\trunning\tmitibox.producer=warm_seed",
                }
                removed: list[str] = []

                def fake_run(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
                    if cmd[1:3] == ["ps", "-a"]:
                        return subprocess.CompletedProcess(cmd, 0, stdout="\n".join(remaining.values()) + ("\n" if remaining else ""), stderr="")
                    if cmd[1:3] == ["rm", "-f"]:
                        target = cmd[3]
                        removed.append(target)
                        remaining.pop(target, None)
                        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                    if cmd[1:3] == ["unshare", "cat"]:
                        return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
                    return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

                with mock.patch.object(bench, "run_cmd", side_effect=fake_run):
                    runner.cleanup()
                self.assertEqual(set(removed), {"cid_cc", "cid_ws"})
                # Unrelated web container, other-run producer, and unlabeled seed must remain untouched!
                self.assertIn("cid_web", remaining)
                self.assertIn("cid_other_run", remaining)
                self.assertIn("cid_unlabeled_seed", remaining)
            finally:
                bench.remove_readonly_tree(runner.work_dir)

    def test_leak_check_catches_only_positively_owned_containers_and_mounts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_podman = Path(td) / "podman"
            fake_podman.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_podman.chmod(0o755)
            args = bench.parse_args(
                ["--kithyard-repo", "/tmp/repo", "--check-prereqs", "--podman-bin", str(fake_podman)]
            )
            runner = bench.BenchmarkRunner(args)
            try:
                runner.created_env_ids.add("env_abc")
                # Unrelated containers (new running web container, other-run producer, generic seed) must NOT be flagged
                unrelated_ps = (
                    "cid_web\tshared_web_app\trunning\t\n"
                    "cid_other\tmitibox-seed-cache-9-9\texited\tmitibox.producer=compiler_cache,mitibox.bench_run_id=mbxbench_other_123456\n"
                    "cid_other_env\tmbx-other\trunning\tmitibox.env_id=env_other\n"
                )
                with mock.patch.object(
                    bench,
                    "run_cmd",
                    side_effect=[
                        subprocess.CompletedProcess([], 0, stdout=unrelated_ps, stderr=""),
                        subprocess.CompletedProcess([], 0, stdout="", stderr=""),
                    ],
                ):
                    runner.assert_no_leaked_resources()

                # Case A: leaked cold container (run-ID-prefixed name)
                with mock.patch.object(
                    bench,
                    "run_cmd",
                    side_effect=[
                        subprocess.CompletedProcess([], 0, stdout=f"id1\t{runner.cold_name_prefix}9\texited\t\n", stderr=""),
                    ],
                ):
                    with self.assertRaisesRegex(RuntimeError, "leaked benchmark container"):
                        runner.assert_no_leaked_resources()

                # Case B: leaked warm-seed and compiler-cache producer containers carrying THIS run's ID
                for row in (
                    f"id2\tmitibox-seed-build-99-1\trunning\tmitibox.producer=warm_seed,mitibox.bench_run_id={runner.bench_run_id}\n",
                    f"id2b\tmitibox-seed-cache-99-2\texited\tmitibox.producer=compiler_cache,mitibox.bench_run_id={runner.bench_run_id}\n",
                ):
                    with mock.patch.object(
                        bench,
                        "run_cmd",
                        side_effect=[subprocess.CompletedProcess([], 0, stdout=row, stderr="")],
                    ):
                        with self.assertRaisesRegex(RuntimeError, "leaked benchmark container"):
                            runner.assert_no_leaked_resources()

                # Case C: leaked daemon-owned container (both Go map[...] and k=v formats)
                for lbl in ("map[mitibox.env_id:env_abc]", "mitibox.env_id=env_abc"):
                    with mock.patch.object(
                        bench,
                        "run_cmd",
                        side_effect=[
                            subprocess.CompletedProcess([], 0, stdout=f"id3\tmbx-c\texited\t{lbl}\n", stderr=""),
                        ],
                    ):
                        with self.assertRaisesRegex(RuntimeError, "leaked benchmark container"):
                            runner.assert_no_leaked_resources()

                # Case D: leaked mount under work_dir
                with mock.patch.object(
                    bench,
                    "run_cmd",
                    side_effect=[
                        subprocess.CompletedProcess([], 0, stdout="", stderr=""),
                        subprocess.CompletedProcess([], 0, stdout=f"12 1 0:50 / {runner.work_dir}/cold-1/mnt rw - fuse.mitibox\n", stderr=""),
                    ],
                ):
                    with self.assertRaisesRegex(RuntimeError, "leaked benchmark mount"):
                        runner.assert_no_leaked_resources()
            finally:
                bench.remove_readonly_tree(runner.work_dir)

    # --- 3. Export symlink & hardlink protection ---
    def test_export_rejects_escaping_and_edit_target_symlinks_and_hardlinks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            outside = tdp / "outside-args.rs"
            outside.write_text(f"{bench.EDIT_ANCHOR}\n", encoding="utf-8")

            # Linked args.rs -> outside file
            exp1 = tdp / "exp1"
            make_minimal_export(exp1)
            (exp1 / bench.EDIT_TARGET_REL).unlink()
            os.symlink(outside, exp1 / bench.EDIT_TARGET_REL)
            with self.assertRaisesRegex(RuntimeError, "symlink"):
                bench.validate_export_tree(exp1)
            with self.assertRaisesRegex(RuntimeError, "symlink"):
                bench.apply_source_edit(exp1, bench.EDIT_A_MARKER)
            self.assertEqual(outside.read_text(encoding="utf-8"), f"{bench.EDIT_ANCHOR}\n")

            # Linked parent directory
            exp2 = tdp / "exp2"
            make_minimal_export(exp2)
            outside_dir = tdp / "outside-src"
            outside_dir.mkdir()
            (outside_dir / "args.rs").write_text(f"{bench.EDIT_ANCHOR}\n", encoding="utf-8")
            (exp2 / bench.EDIT_TARGET_REL).unlink()
            (exp2 / "crates/kithyard-cli/src").rmdir()
            os.symlink(outside_dir, exp2 / "crates/kithyard-cli/src")
            with self.assertRaisesRegex(RuntimeError, "symlink"):
                bench.validate_export_tree(exp2)

            # Hardlinked args.rs
            exp3 = tdp / "exp3"
            make_minimal_export(exp3)
            (exp3 / bench.EDIT_TARGET_REL).unlink()
            os.link(outside, exp3 / bench.EDIT_TARGET_REL)
            with self.assertRaisesRegex(RuntimeError, "hardlink"):
                bench.validate_export_tree(exp3)
            with self.assertRaisesRegex(RuntimeError, "hardlink"):
                bench.apply_source_edit(exp3, bench.EDIT_A_MARKER)
            self.assertEqual(outside.read_text(encoding="utf-8"), f"{bench.EDIT_ANCHOR}\n")

    # --- 4. Reproducible directory source identity & enforced prerequisites ---
    def test_directory_export_records_content_addressed_tree_digest(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            src = tdp / "dir-export"
            make_minimal_export(src)
            args = bench.parse_args(["--kithyard-export", str(src), "--check-prereqs"])
            rev1, meta1 = bench.export_kithyard_source(args, tdp / "out1")
            self.assertTrue(rev1.startswith("dir-tree:"))
            self.assertEqual(len(rev1.split(":", 1)[1]), 64)
            self.assertEqual(rev1, f"dir-tree:{meta1['source_tree_sha256']}")

            # Mutating a source file must change the directory revision identity
            helper = src / "helper.sh"
            helper.write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
            helper.chmod(0o644)
            rev2, _ = bench.export_kithyard_source(args, tdp / "out2")
            self.assertNotEqual(rev1, rev2)

            # Toggling executable mode (0644 -> 0755) must ALSO change the directory revision identity
            helper.chmod(0o755)
            rev3, _ = bench.export_kithyard_source(args, tdp / "out3")
            self.assertNotEqual(rev2, rev3)

    def test_validate_local_registry_rejects_empty_index_and_bad_checksum(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            crate_bytes = b"fake-crate-bytes"
            cksum = hashlib.sha256(crate_bytes).hexdigest()
            lock = (
                '[[package]]\nname = "demo"\nversion = "0.1.0"\n'
                'source = "registry+https://github.com/rust-lang/crates.io-index"\n'
                f'checksum = "{cksum}"\n'
            )
            reg = tdp / "reg"
            (reg / "index").mkdir(parents=True)
            # Empty index/ must fail!
            with self.assertRaisesRegex(RuntimeError, "local registry failed validation"):
                bench.validate_local_registry(reg, lock)

            # Populate valid crate + index -> passes
            (reg / "demo-0.1.0.crate").write_bytes(crate_bytes)
            idx = reg / "index" / bench.index_rel_path("demo")
            idx.parent.mkdir(parents=True)
            idx.write_text(json.dumps({"name": "demo", "vers": "0.1.0", "cksum": cksum}) + "\n", encoding="utf-8")
            res = bench.validate_local_registry(reg, lock)
            self.assertTrue(res["validated"])
            self.assertEqual(res["crate_count"], 1)

            # Corrupt crate -> fails
            (reg / "demo-0.1.0.crate").write_bytes(b"corrupt")
            with self.assertRaisesRegex(RuntimeError, "bad_checksums=1"):
                bench.validate_local_registry(reg, lock)

    def test_probe_host_facts_enforces_rootless_cgroupv2_and_cow(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            tdp = Path(td)
            for b in ("mitibox", "mitiboxd", "mitibox-quotafs"):
                p = tdp / b
                p.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                p.chmod(0o755)

            def fake_run_cgroupv1(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
                if cmd[0] == "uname":
                    return subprocess.CompletedProcess(cmd, 0, stdout="Linux\n", stderr="")
                if cmd[0] == "df":
                    return subprocess.CompletedProcess(cmd, 0, stdout="FS Type 1B Used Avail\n/dev/x ext4 100 10 90\n", stderr="")
                if "info" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="overlay v1 true\n", stderr="")
                return subprocess.CompletedProcess(cmd, 0, stdout="podman 5.7\n", stderr="")

            with mock.patch.object(bench, "run_cmd", side_effect=fake_run_cgroupv1):
                with self.assertRaisesRegex(RuntimeError, "cgroup v2"):
                    bench.probe_host_facts(tdp, "/usr/bin/podman", tdp / "mitibox-quotafs", tdp, cpu_millicores=4000, require_cow=True)

            def fake_run_no_cow(cmd: list[str], **_kw: object) -> subprocess.CompletedProcess[str]:
                if cmd[0] == "uname":
                    return subprocess.CompletedProcess(cmd, 0, stdout="Linux\n", stderr="")
                if cmd[0] == "df":
                    return subprocess.CompletedProcess(cmd, 0, stdout="FS Type 1B Used Avail\n/dev/x ext4 100 10 90\n", stderr="")
                if "info" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, stdout="overlay v2 true\n", stderr="")
                if "--probe-overlay" in cmd:
                    return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="no userxattr")
                return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")

            # Missing /dev/fuse must fail closed
            with mock.patch.object(bench, "run_cmd", side_effect=fake_run_no_cow), mock.patch.object(
                bench, "check_fuse_device_accessible", return_value=False
            ):
                with self.assertRaisesRegex(RuntimeError, "/dev/fuse"):
                    bench.probe_host_facts(tdp, "/usr/bin/podman", tdp / "mitibox-quotafs", tdp, cpu_millicores=4000, require_cow=True)

            # With /dev/fuse mocked accessible, missing CoW backend must fail closed even on hosts without /dev/fuse
            with mock.patch.object(bench, "run_cmd", side_effect=fake_run_no_cow), mock.patch.object(
                bench, "check_fuse_device_accessible", return_value=True
            ), mock.patch.object(
                bench, "probe_single_slice_cgroup_cap", return_value={"enforced": True}
            ), mock.patch.object(bench, "probe_reflink_support", return_value=False):
                with self.assertRaisesRegex(RuntimeError, "no usable|CoW modes require"):
                    bench.probe_host_facts(tdp, "/usr/bin/podman", tdp / "mitibox-quotafs", tdp, cpu_millicores=4000, require_cow=True)

    # --- 5. Unverified builds must NOT be reported as verified ---
    def test_summary_never_marks_none_matches_clean_reference_as_verified(self) -> None:
        trial = {
            "mode": "warm-private",
            "variant": "invalidating",
            "phases_s": {
                "setup_s": 0.4,
                "restore_s": 0.0,
                "build_s": 290.0,
                "fresh_task_e2e_s": 290.4,
                "full_lifecycle_e2e_s": 291.0,
            },
            "timings": {
                "available": True,
                "units_compiled": 662,
                "cargo_fingerprint_s": 8.0,
                "non_bin_compile_s": 250.0,
                "bin_codegen_and_link_s": 80.0,
            },
            "disk_private": {
                "accounting_mode": "private_backing_exact",
                "exclusive_allocated_bytes": 1000,
                "total": {"allocated_bytes": 1000},
                "target": {"allocated_bytes": 900},
                "home": {"allocated_bytes": 0},
            },
            "verify": {"matches_clean_reference": None},
            "host_load": {"max": 0.3},
        }
        summary = bench.build_summary({}, {}, [trial], None, None)
        agg = summary["aggregates"]["invalidating"]["warm-private"]
        self.assertFalse(agg["all_verified"])
        self.assertEqual(agg["verification"]["status"], "unavailable")
        self.assertEqual(agg["verification"]["unverified_count"], 1)

    # --- 6. Missing/unreadable timings vs genuine 0-unit unchanged build ---
    def test_parse_cargo_timings_distinguishes_missing_from_zero_units(self) -> None:
        missing = bench.parse_cargo_timings_html("", 25.0)
        self.assertFalse(missing["available"])
        self.assertIsNone(missing["units_compiled"])
        self.assertIsNone(missing["cargo_fingerprint_s"])

        unreadable = bench.parse_cargo_timings_html(None, 25.0, read_error="cat failed")
        self.assertFalse(unreadable["available"])
        self.assertIsNone(unreadable["units_compiled"])
        self.assertIn("cat failed", unreadable["error"])

        noop = bench.parse_cargo_timings_html("<script>const UNIT_DATA = [];</script>", 10.5)
        self.assertTrue(noop["available"])
        self.assertEqual(noop["units_compiled"], 0)
        self.assertEqual(noop["cargo_fingerprint_s"], 10.5)

        # Unsupported UNIT_DATA schemas must degrade cleanly to available=False instead of raising KeyError/TypeError
        for bad_html in (
            "<script>const UNIT_DATA = [{}];</script>",
            '<script>const UNIT_DATA = [{"start": true, "duration": 1.0}];</script>',
            '<script>const UNIT_DATA = [{"start": 0.1, "duration": -2.0}];</script>',
            "<script>const UNIT_DATA = [123];</script>",
        ):
            bad = bench.parse_cargo_timings_html(bad_html, 25.0)
            self.assertFalse(bad["available"])
            self.assertIsNone(bad["units_compiled"])
            self.assertIsNone(bad["cargo_fingerprint_s"])
            self.assertIn("unsupported UNIT_DATA schema", bad["error"])

    # --- 7. Reflink shared extents must NOT be double-counted ---
    def test_reflink_private_allocation_is_not_summed_with_seed_blocks(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            env_dir = Path(td)
            (env_dir / "backing/data/cargo-target").mkdir(parents=True)
            (env_dir / "backing/data/cargo-target/a.rlib").write_bytes(b"x" * 8192)
            reflink_disk = bench.measure_env_private_delta(env_dir, "reflink")
            self.assertEqual(reflink_disk["accounting_mode"], "reflink_shared_extents_unmeasured")
            self.assertIsNone(reflink_disk["exclusive_allocated_bytes"])

            overlay_disk = bench.measure_env_private_delta(env_dir, "kernel_overlay")
            self.assertEqual(overlay_disk["accounting_mode"], "overlay_upperdir_exact")
            self.assertEqual(overlay_disk["exclusive_allocated_bytes"], 0)

            cold_trial = {
                "mode": "cold-private",
                "variant": "edit-a",
                "phases_s": {"setup_s": 2.0, "restore_s": 0.0, "build_s": 500.0, "fresh_task_e2e_s": 502.0, "full_lifecycle_e2e_s": 505.0},
                "timings": {"available": True, "units_compiled": 662, "cargo_fingerprint_s": 200.0, "non_bin_compile_s": 250.0, "bin_codegen_and_link_s": 80.0},
                "disk_private": {"accounting_mode": "private_backing_exact", "exclusive_allocated_bytes": 10 * 1024**3, "total": {"allocated_bytes": 10 * 1024**3}, "target": {"allocated_bytes": 9 * 1024**3}, "home": {"allocated_bytes": 0}},
                "verify": {"matches_clean_reference": True},
                "host_load": {"max": 0.2},
            }
            warm_priv_trial = {**cold_trial, "mode": "warm-private", "phases_s": {"setup_s": 0.4, "restore_s": 0.0, "build_s": 30.0, "fresh_task_e2e_s": 30.4, "full_lifecycle_e2e_s": 31.0}}
            reflink_trial = {
                **cold_trial,
                "mode": "warm-seed",
                "phases_s": {"setup_s": 10.0, "restore_s": 0.0, "build_s": 32.0, "fresh_task_e2e_s": 42.0, "full_lifecycle_e2e_s": 45.0},
                "disk_private": reflink_disk,
            }
            seeds = {"dependency_bundle": {"disk": {"allocated_bytes": 1024**3}}, "warm_seed": {"allocated_bytes": 11 * 1024**3}}
            summary = bench.build_summary({}, seeds, [cold_trial, warm_priv_trial, reflink_trial], None, None)
            self.assertIsNone(summary["edit_a_comparison"]["warm-seed"]["total_storage_gib_by_n_tasks"])
            self.assertIsNone(summary["edit_a_comparison"]["warm-seed"]["net_storage_vs_cold_bytes_by_n_tasks"])

    # --- 8. Consistent --podman-bin forwarding ---
    def test_podman_bin_forwarded_to_daemon_and_rust_subcommands(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            fake_podman = Path(td) / "custom-podman"
            fake_podman.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_podman.chmod(0o755)
            args = bench.parse_args(
                ["--kithyard-repo", "/tmp/repo", "--check-prereqs", "--podman-bin", str(fake_podman)]
            )
            runner = bench.BenchmarkRunner(args)
            runner.active_slice = "mitibox_bench_99_abcd.slice"
            try:
                runner.node_image = "localhost/n@sha256:" + ("0" * 64)
                runner.rust_image = "localhost/r@sha256:" + ("1" * 64)
                captured_popen: list[tuple[list[str], dict[str, str] | None]] = []

                class FakeProc:
                    def poll(self) -> None:
                        return None

                    def terminate(self) -> None:
                        pass

                    def wait(self, timeout: float = 0) -> int:
                        return 0

                def fake_popen(cmd: list[str], **kw: object) -> FakeProc:
                    captured_popen.append((cmd, kw.get("env")))  # type: ignore[arg-type]
                    runner.sock.write_text("", encoding="utf-8")
                    return FakeProc()

                with mock.patch.object(bench.subprocess, "Popen", side_effect=fake_popen), mock.patch.object(
                    bench, "run_cmd", return_value=subprocess.CompletedProcess([], 0, stdout="{}", stderr="")
                ):
                    runner.start_daemon()
                daemon_cmd, daemon_env = captured_popen[0]
                self.assertIn("--podman-bin", daemon_cmd)
                self.assertEqual(daemon_cmd[daemon_cmd.index("--podman-bin") + 1], str(fake_podman.resolve()))
                # Daemon must inherit the single parent slice rather than spawning a separate systemd-run scope
                self.assertNotEqual(daemon_cmd[0], "systemd-run")
                assert daemon_env is not None
                self.assertEqual(daemon_env["MITIBOX_PODMAN_CGROUP_PARENT"], "mitibox_bench_99_abcd.slice")
                self.assertEqual(daemon_env["MITIBOX_BENCH_RUN_ID"], runner.bench_run_id)
                self.assertEqual(daemon_env["TMPDIR"], str(runner.tmp_dir))
            finally:
                if runner.daemon_log_fh is not None:
                    runner.daemon_log_fh.close()
                bench.remove_readonly_tree(runner.work_dir)

        # Static audit: every `mitibox ... rust ...` invocation in bench-kithyard-rust.py must include `--podman-bin`.
        src = BENCH_PATH.read_text(encoding="utf-8")
        for subcmd in ('"prepare"', '"seed-cache"', '"build"', '"verify"', '"cache-stats"'):
            idx = src.find(f'"rust", {subcmd}') if subcmd != '"build"' and subcmd != '"verify"' else src.find(f'"seed", {subcmd}')
            self.assertNotEqual(idx, -1, f"missing rust subcommand {subcmd}")
            window = src[idx : idx + 1000]
            self.assertIn('"--podman-bin", self.podman', window, f"subcommand {subcmd} missing --podman-bin forwarding")

    # --- 9. Fail-fast subset schedule validation ---
    def test_schedule_validation_rejects_empty_and_incompatible_subsets(self) -> None:
        with self.assertRaises(ValueError):
            bench.validate_schedule([], trials=1, control_trials=0, invalidating_trials=0, skip_independence=True)
        with self.assertRaisesRegex(ValueError, "two-candidate independence requires"):
            bench.validate_schedule(["cold-private"], trials=1, control_trials=0, invalidating_trials=0, skip_independence=False)
        with self.assertRaisesRegex(ValueError, "zero trials"):
            bench.validate_schedule(["cold-private"], trials=0, control_trials=0, invalidating_trials=0, skip_independence=True)
        with self.assertRaisesRegex(ValueError, "no eligible modes"):
            bench.validate_schedule(["cold-private"], trials=0, control_trials=0, invalidating_trials=1, skip_independence=True)

        ok = bench.validate_schedule(["cold-private"], trials=1, control_trials=0, invalidating_trials=0, skip_independence=True)
        self.assertFalse(ok["needs_bundle"])
        self.assertFalse(ok["needs_cc"])
        self.assertFalse(ok["needs_ws"])


if __name__ == "__main__":
    unittest.main()
