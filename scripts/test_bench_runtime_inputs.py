"""Small fixtures for native benchmark inputs and preflight records."""

import copy
import json
from pathlib import Path
import tempfile
import unittest

import bench_runtime_inputs as inputs


def record():
    value = inputs.preflight_template()
    value.update({
        "run_id": "separately-validated", "node_image_ref": "localhost/node@sha256:" + "a" * 64,
        "node_image_id": "sha256:" + "b" * 64, "rust_image_id": "sha256:" + "c" * 64,
        "host_cargo_version": "cargo 1.100.1 (3acc79c0c 2026-11-05)", "runtime_tree_sha256": "e" * 64,
        "registry_crates_verified": 629, "local_rootless": True, "cgroup_version": 2,
        "native_fuse": True, "native_quota": True, "cow_mechanism": "reflink",
        "release_binary_sha256s": {name: "d" * 64 for name in
                                   ("mitibox", "mitiboxd", "mitibox-quotafs")},
        "isolation": {"operator_approved": True, "approval_reference": "approval-1",
                      "single_use": True, "separate_vm": True, "vcpus": 4,
                      "whole_job_including_daemon_and_preparation": True,
                      "identity": "vm-1", "destruction_policy": "destroy after job"},
    })
    return value


class InputTests(unittest.TestCase):
    def test_manifest_pins_and_independent_copies(self):
        data = inputs.manifest()
        self.assertEqual(data["mitibox_revision"], "63811df4950e23e0b35ce86998ddd2d8387cc73c")
        self.assertEqual(data["kithyard"]["revision"], "dd25b3f047c3412a4731e6f4ea7301ccc2216c2e")
        self.assertEqual(data["tools"]["rustc_commit"], "20ddd01716a87c0fcf06ae4752d85a4abc15bcdf")
        self.assertEqual(data["build"]["argv"], ["build", "-j", "4", "--offline", "--locked",
                         "-p", "kithyard-cli", "-p", "kithyard-daemon", "--bin", "kithyard",
                         "--bin", "kithyard-daemon", "--timings"])
        self.assertEqual(data["edit"]["a"], 'about = "Manage tasks and agent runs in a Kithyard workspace [mitibox-bench-edit-a]"')
        self.assertEqual(data["edit"]["b"], 'about = "Manage tasks and agent runs in a Kithyard workspace [mitibox-bench-edit-b]"')
        self.assertEqual(data["limits"], {"cpu_millis": 4000, "memory_mib": 6144, "pids": 512,
                                          "disk_mib": 24576, "cache_mib": 32768, "running": 1})
        self.assertEqual(json.loads(json.dumps(data)), data)
        data["build"]["argv"].clear()
        self.assertEqual(inputs.manifest()["build"]["argv"][0], "build")

    def test_runtime_export_excludes_nested_cargo_before_any_candidate_copy(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            export, base = root / "export", root / "base"
            target = export / inputs.legacy.EDIT_TARGET_REL
            target.parent.mkdir(parents=True)
            target.write_text(inputs.legacy.EDIT_ANCHOR)
            for name in ("Cargo.toml", "Cargo.lock"):
                (export / name).touch()
            app = Path("apps/kithyard-app")
            for directory in (export, export / app):
                (directory / ".cargo").mkdir(parents=True)
                (directory / ".cargo/config.toml").write_text("[build]")
            (export / app / "Cargo.toml").touch()
            original = inputs.legacy.check_export_and_strip_dot_cargo(export)
            self.assertTrue((export / app / ".cargo/config.toml").is_file())
            digest = inputs.copy_runtime_base(export, base)
            self.assertNotEqual(digest, original["source_tree_sha256"])
            self.assertFalse(list(base.rglob(".cargo")))
            self.assertTrue((base / app / "Cargo.toml").is_file())
            self.assertEqual((base / inputs.legacy.EDIT_TARGET_REL).read_text(), inputs.legacy.EDIT_ANCHOR)
            self.assertEqual(digest, inputs.legacy.compute_source_tree_sha256(base))

    def test_valid_and_template(self):
        inputs.validate_preflight(record())
        data = record()
        data["cow_mechanism"] = "kernel_overlay"
        inputs.validate_preflight(data)
        with self.assertRaises(ValueError):
            inputs.validate_preflight(inputs.preflight_template())

    def test_missing_and_malformed_evidence(self):
        cases = [
            ("event", "wrong"), ("inputs", []), ("node_image_ref", "node:latest"),
            ("node_image_id", "b" * 64), ("rust_image_id", None), ("runtime_tree_sha256", inputs.guest.TREE),
            ("host_cargo_version", "cargo 1.100.1"), ("registry_crates_verified", True),
            ("local_rootless", 1), ("cgroup_version", "2"), ("native_fuse", False),
            ("native_quota", False), ("cow_mechanism", "copy"), ("isolation", []),
        ]
        for key, bad in cases:
            with self.subTest(key=key):
                data = record()
                data[key] = bad
                with self.assertRaisesRegex(ValueError, key):
                    inputs.validate_preflight(data)
                del data[key]
                with self.assertRaisesRegex(ValueError, key):
                    inputs.validate_preflight(data)
        for key in ("operator_approved", "single_use", "separate_vm",
                    "whole_job_including_daemon_and_preparation", "vcpus", "approval_reference",
                    "identity", "destruction_policy"):
            with self.subTest(isolation=key):
                data = record()
                data["isolation"][key] = None
                with self.assertRaisesRegex(ValueError, key):
                    inputs.validate_preflight(data)
        for key in ("mitibox", "mitiboxd", "mitibox-quotafs"):
            data = record()
            data["release_binary_sha256s"][key] = "A" * 64
            with self.assertRaisesRegex(ValueError, key):
                inputs.validate_preflight(data)
        with self.assertRaisesRegex(ValueError, "run_id"):
            data = record()
            del data["run_id"]
            inputs.validate_preflight(data)
        with self.assertRaisesRegex(ValueError, "record"):
            inputs.validate_preflight(None)

    def test_manifest_strict_types_and_shape(self):
        for path, bad in (("incremental", 1), ("argv", ["build"]), ("profile", "release")):
            data = record()
            data["inputs"]["build"][path] = bad
            with self.subTest(path=path), self.assertRaisesRegex(ValueError, path):
                inputs.validate_preflight(data)
        data = record()
        data["inputs"]["limits"]["running"] = True
        with self.assertRaisesRegex(ValueError, "running"):
            inputs.validate_preflight(data)
        data = record()
        data["inputs"]["extra"] = None
        with self.assertRaisesRegex(ValueError, "inputs"):
            inputs.validate_preflight(data)
        data = copy.deepcopy(record())
        del data["inputs"]["kithyard"]["revision"]
        with self.assertRaisesRegex(ValueError, "kithyard"):
            inputs.validate_preflight(data)
