"""Pinned native benchmark inputs and preflight record validation, not authorization.

The offline checker only reads supplied evidence. Only the approved runner copies the export.
"""

import importlib
from pathlib import Path
import re
import shutil

_prefix = f"{__package__}." if __package__ else ""
guest = importlib.import_module(_prefix + "bench_build_guest")
launcher = importlib.import_module(_prefix + "bench-kithyard-build")
legacy = guest.legacy

CARGO_VERSION = "cargo 1.100.1 (3acc79c0c 2026-11-05)"
# Match should_skip_project_entry in rust_deps.rs, including nested Cargo configuration.
EXCLUDE = (".git", ".cargo", ".netrc", "credentials", "credentials.toml")
ROOT_EXCLUDE = ("target", ".env", ".env.*")


def copy_runtime_base(export, base):
    """Copy the verified build-only export into a fresh producer and import tree."""
    def ignore(directory, names):
        patterns = EXCLUDE + ROOT_EXCLUDE if Path(directory) == export else EXCLUDE
        return shutil.ignore_patterns(*patterns)(directory, names)

    shutil.copytree(export, base, symlinks=True, ignore=ignore)
    legacy.validate_export_tree(base)
    return legacy.compute_source_tree_sha256(base)


def manifest():
    """Return a fresh JSON-compatible description of the fixed comparison inputs."""
    anchor = legacy.EDIT_ANCHOR
    return {
        "mitibox_revision": "63811df4950e23e0b35ce86998ddd2d8387cc73c",
        "platform": "linux-x86_64",
        "kithyard": {"revision": guest.REVISION, "build_only_tree_sha256": guest.TREE,
                     "runtime_exclude": list(EXCLUDE), "runtime_root_exclude": list(ROOT_EXCLUDE),
                     "lock_sha256": guest.LOCK, "registry_crates": 629},
        "rust_image": launcher.IMAGE,
        "tools": {"toolchain": guest.BIN.parent.name, "cargo_version": CARGO_VERSION,
                  "rustc_commit": "20ddd01716a87c0fcf06ae4752d85a4abc15bcdf",
                  "forge_version": "0.2.4", "forge_sha256": guest.FORGE_SHA,
                  "forge_backend_sha256": guest.BACKEND_SHA},
        "edit": {"file": str(legacy.EDIT_TARGET_REL), "original": anchor,
                 "a": anchor[:-1] + " " + legacy.EDIT_A_MARKER + '"',
                 "b": anchor[:-1] + " " + legacy.EDIT_B_MARKER + '"'},
        "build": {"argv": ["build", *guest.ARGS], "target": "x86_64-unknown-linux-gnu",
                  "profile": "dev", "incremental": True},
        "limits": {"cpu_millis": 4000, "memory_mib": 6144, "pids": 512,
                   "disk_mib": 24576, "cache_mib": 32768, "running": 1},
        "rounds": 3,
    }


def preflight_template():
    """Return a blank evidence record; placeholders do not pass validation."""
    return {
        "run_id": None, "event": "preflight", "inputs": manifest(),
        "release_binary_sha256s": {"mitibox": None, "mitiboxd": None, "mitibox-quotafs": None},
        "node_image_ref": None, "node_image_id": None, "rust_image_id": None,
        "host_cargo_version": None, "registry_crates_verified": None, "runtime_tree_sha256": None,
        "isolation": {"operator_approved": None, "approval_reference": None,
                      "single_use": None, "separate_vm": None, "vcpus": None,
                      "whole_job_including_daemon_and_preparation": None,
                      "identity": None, "destruction_policy": None},
        "local_rootless": None, "cgroup_version": None, "native_fuse": None,
        "native_quota": None, "cow_mechanism": None,
    }


def _equal(actual, expected, path):
    if type(actual) is not type(expected):
        raise ValueError(f"{path}: wrong type")
    if isinstance(expected, dict):
        if actual.keys() != expected.keys():
            raise ValueError(f"{path}: missing or unexpected fields")
        for key, value in expected.items():
            _equal(actual[key], value, f"{path}.{key}")
    elif isinstance(expected, list):
        if len(actual) != len(expected):
            raise ValueError(f"{path}: wrong length")
        for index, value in enumerate(expected):
            _equal(actual[index], value, f"{path}[{index}]")
    elif actual != expected:
        raise ValueError(f"{path}: wrong value")


def _field(obj, key, kind, path="record"):
    if key not in obj:
        raise ValueError(f"{path}.{key}: missing")
    value = obj[key]
    if type(value) is not kind:
        raise ValueError(f"{path}.{key}: wrong type")
    return value


def _text(obj, key, path="record"):
    value = _field(obj, key, str, path)
    if not value.strip():
        raise ValueError(f"{path}.{key}: must be nonempty")
    return value


def _hash(value, path, prefix=""):
    if not re.fullmatch(re.escape(prefix) + r"[0-9a-f]{64}", value):
        raise ValueError(f"{path}: expected {prefix}lowercase SHA-256")


def validate_preflight(record):
    """Validate a caller-supplied preflight record; success is not permission to run.

    run_id must be present but its value is deliberately validated by the caller.
    Image IDs use the sha256:<64 lowercase hex> form, binary hashes use bare hex.
    """
    if type(record) is not dict:
        raise ValueError("record: expected object")
    if "run_id" not in record:
        raise ValueError("record.run_id: missing")
    _equal(_field(record, "event", str), "preflight", "record.event")
    _equal(_field(record, "inputs", dict), manifest(), "record.inputs")
    runtime_tree = _text(record, "runtime_tree_sha256")
    _hash(runtime_tree, "record.runtime_tree_sha256")
    if runtime_tree == guest.TREE:
        raise ValueError("record.runtime_tree_sha256: build-only tree still includes nested .cargo")
    hashes = _field(record, "release_binary_sha256s", dict)
    for name in ("mitibox", "mitiboxd", "mitibox-quotafs"):
        _hash(_text(hashes, name, "record.release_binary_sha256s"),
              f"record.release_binary_sha256s.{name}")
    ref = _text(record, "node_image_ref")
    if not re.fullmatch(r"[^\s@]+@sha256:[0-9a-f]{64}", ref):
        raise ValueError("record.node_image_ref: expected digest-pinned image reference")
    for name in ("node_image_id", "rust_image_id"):
        _hash(_text(record, name), f"record.{name}", "sha256:")
    _equal(_field(record, "host_cargo_version", str), CARGO_VERSION, "record.host_cargo_version")
    _equal(_field(record, "registry_crates_verified", int), 629, "record.registry_crates_verified")
    isolation = _field(record, "isolation", dict)
    for name in ("operator_approved", "single_use", "separate_vm",
                 "whole_job_including_daemon_and_preparation"):
        _equal(_field(isolation, name, bool, "record.isolation"), True, f"record.isolation.{name}")
    _equal(_field(isolation, "vcpus", int, "record.isolation"), 4, "record.isolation.vcpus")
    for name in ("approval_reference", "identity", "destruction_policy"):
        _text(isolation, name, "record.isolation")
    for name in ("local_rootless", "native_fuse", "native_quota"):
        _equal(_field(record, name, bool), True, f"record.{name}")
    _equal(_field(record, "cgroup_version", int), 2, "record.cgroup_version")
    if _field(record, "cow_mechanism", str) not in ("reflink", "kernel_overlay"):
        raise ValueError("record.cow_mechanism: expected reflink or kernel_overlay")
