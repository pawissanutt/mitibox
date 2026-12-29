"""Tiny protocol fixtures. No tools, images, source checkouts or runner required."""

import io
import json
import unittest
from unittest.mock import patch

import bench_runtime_report as report
from test_bench_runtime_inputs import record


BUNDLE = "rdep_" + "a" * 32
BASE = "sha256:" + "b" * 64


def backend(engine):
    pins = report.PINS["tools"]
    result = {"requested": engine, "active": engine, "llvm_fallback": False, "rustc_release": "1.100.1",
              "toolchain": pins["toolchain"], "rustc_commit_hash": pins["rustc_commit"],
              "cargo_version": pins["cargo_version"], "target": "x86_64-unknown-linux-gnu"}
    if engine == "forge":
        result.update(compatible=True, forge_version="0.2.4", forge_sha256=pins["forge_sha256"],
                      backend_sha256=pins["forge_backend_sha256"])
    return result


def fixture():
    rows = list(report.schedule())
    rows[0] = dict(record(), forge_verify=backend("forge"))
    rows[1].update(dict.fromkeys(report.SETUP, 5), bundle_id=BUNDLE, bundle_allocated_bytes=512)
    seeds = {}
    for index, row in enumerate(rows[2:4]):
        engine = row["engine"]
        seed = {"seed_id": "rseed_" + str(index) * 32, "base_snapshot_digest": BASE,
                "allocated_bytes": 4096, "project_id": "kithyard-bench", "trust_boundary": "local-trusted",
                "trusted_origin": True, "clean_environment": True, "build_succeeded": True,
                "dep_bundle_id": BUNDLE, "base_revision": report.PINS["kithyard"]["revision"],
                "lockfile_sha256": "sha256:" + report.PINS["kithyard"]["lock_sha256"],
                "image_ref": report.PINS["rust_image"], "toolchain": backend(engine),
                "build_settings": {"cargo_profile": "dev", "incremental": True, "features": [],
                                   "all_features": False, "no_default_features": False, "build_env": {},
                                   "target": "x86_64-unknown-linux-gnu", "cargo_args": report.PINS["build"]["argv"]}}
        if engine == "forge":
            seed["forge_target"] = backend("forge")
        seed["tree_sha256"] = "sha256:" + str(index) * 64
        seeds[engine] = seed
        verification = {key: seed[key] for key in ("seed_id", "tree_sha256", "allocated_bytes")}
        producer = {"compiled_fresh": 50, "backend": "forge" if engine == "forge" else None}
        row.update(produce_us=500, verify_us=22, verification=dict(verification, verified=True),
                   result={"reused_existing": False, "manifest": seed, "build_report": producer})
    stores = []
    for kind, ids, size in (("dependencies", [BUNDLE], 512),
                            ("warm_seeds", [s["seed_id"] for s in seeds.values()], 4096),
                            ("compiler_cache", [], 0)):
        entries = [dict(store=kind, entry_id=key, health="valid", project_id="kithyard-bench",
                        allocated_bytes=size) for key in ids]
        stores.append(dict(store=kind, entries=entries, enabled=True, entries_truncated=False,
                           entry_count=len(ids), allocated_bytes=size * len(ids)))
    rows[4].update(scan_us=10, status={"limits": {"global_max_bytes": 32 << 30,
                   "default_per_project_max_bytes": 32 << 30}, "total_allocated_bytes": 8704, "stores": stores})
    for index, row in enumerate(rows[5:-1]):
        engine = row["engine"]
        seed = seeds[engine]
        rust = {"backend": backend(engine), "compiler_cache": {"enabled": False},
                "dependency_reuse": {"bundle_id": BUNDLE, "lockfile_sha256": seed["lockfile_sha256"],
                                     "immutable_mount_verified": True, "registry_crates": 629, "fetched_crates": 0}}
        if row["mode"] == "cow":
            rust["warm_seed"] = {"outcome": "cloned", "mode": "require", "cow_mechanism": "reflink",
                                 "seed_id": seed["seed_id"], "base_revision": seed["base_revision"],
                                 "base_snapshot_digest": BASE, "private_target_verified": True,
                                 "incremental": True, "modified_files": 1, "added_files": 0, "deleted_files": 0,
                                 "seed_allocated_bytes": 4096, "clone_initial_allocated_bytes": 0, "restore_us": 22}
        dev = {"requested": "trusted", "effective": "trusted", "project_id": "kithyard-bench",
               "enforcement": {"cpu_millicores": 4000, "memory_mib": 6144, "pids_max": 512,
                               "persistent_quota_bytes": 24254 << 20, "tmpfs_mib": 322},
               "timings": {"create_us": 110, "start_us": 51, "first_shell_us": 5, "start_validation_us": 11,
                           "quota_mount_us": 14, "snapshot_validation_us": 2}}
        version = "forge v0.2.4 (fixture)" if engine == "forge" else report.PINS["tools"]["cargo_version"]
        env = f"env_{index:032x}"
        variant = row["builds"][0]["variant"]
        prefix = {"base": "b", "edit-a": "a", "edit-b": "c"}[variant]
        digest = "sha256:" + prefix * 64
        snap_id = "snap_" + prefix * 32
        row.update(dict.fromkeys(report.WALL, 200), deleted=True, quota_errors=0, guest_cargo_version=version,
                   forge_no_llvm_fallback="1" if engine == "forge" else None,
                   snapshot=dict(snapshot_id=snap_id, digest=digest),
                   container=dict(id=f"{index:064x}", image_id=rows[0]["rust_image_id"], env_id=env,
                                  run_id="native-fixture", generation="1"),
                   inspect={"env_id": env, "profile": "rust_shell", "state": {"state": "running"},
                            "snapshot_id": snap_id, "snapshot_digest": digest,
                            "run_generation": 1, "rust": rust, "development": dev})
        for build in row["builds"]:
            digest = {"base": "0", "edit-a": "1", "edit-b": "2"}[build["variant"]]
            build.update(edit_us=1, compile_us=300, verify_us=80, exit_code=0, marker_verified=True,
                         output_sha256=digest * 64, private_allocated_bytes=512, memory_max_events=3, oom=0, oom_kill=0)
    rows[-1].update(aborted=False, daemon_stopped=True, environments_left=0, containers_left=0,
                    mounts_left=0, cleanup_us=50, vm_identity="vm-1", vm_destroyed=True)
    return [dict(row, run_id="native-fixture") for row in rows]


def check(rows, preflight=False):
    return report.check(io.StringIO("\n".join(map(json.dumps, rows))), preflight)


class EvidenceTests(unittest.TestCase):
    def test_valid_rotated_run_and_preflight_do_not_launch_anything(self):
        rows = fixture()
        with patch("subprocess.Popen", side_effect=AssertionError):
            self.assertEqual(check(rows[:1], True)[1]["status"], "ready")
            self.assertEqual([rows[i]["engine"] for i in (8, 14, 20)], ["cargo", "forge", "cargo"])
            self.assertEqual(check(rows), (0, {"mode": "native-evidence", "run_id": "native-fixture",
                                               "status": "complete", "rounds": 3, "trials": 18}))
            self.assertEqual(check(rows[:1])[0], 1)
            self.assertEqual(check(list(report.schedule())[:1], True)[0], 3)

    def test_missing_images_incompatible_storage_and_llvm_fallback_block(self):
        for field, value in (("rust_image_id", None), ("node_image_id", ""), ("cow_mechanism", "copy"),
                             ("run_id", "bad id"), ("forge_verify", backend("cargo"))):
            with self.subTest(field=field):
                row = fixture()[0]
                row[field] = value
                self.assertEqual(check([row], True)[0], 3)

    def test_missing_mismatched_or_failed_observations_never_complete(self):
        for path, value in [((2, "result", "manifest", "forge_target"), None),
                            ((2, "result", "build_report", "backend"), "cargo"), ((2, "verification", "verified"), False),
                            ((3, "result", "reused_existing"), True), ((4, "scan_us"), None),
                            ((1, "bundle_allocated_bytes"), 99999), ((1, "bundle_allocated_bytes"), 1),
                            ((4, "status", "stores"), []),
                            ((4, "status", "stores", 1, "entries", 0, "health"), "corrupt"),
                            ((4, "status", "stores", 1, "entries", 1, "entry_id"), "rseed_" + "f" * 32),
                            ((8, "container", "image_id"), "sha256:" + "b" * 64), ((9, "container", "generation"), "2"),
                            ((8, "container", "run_id"), "other-run"), ((9, "container", "id"), "0" * 64),
                            ((9, "inspect", "snapshot_id"), "snap_" + "f" * 32), ((9, "builds", 0, "oom"), 1),
                            ((9, "guest_cargo_version"), "cargo 1.100.1"), ((9, "forge_no_llvm_fallback"), "0"),
                            ((8, "import_us"), -1), ((8, "deleted"), False), ((8, "round"), True),
                            ((9, "inspect", "rust", "backend", "active"), "cargo"),
                            ((9, "inspect", "rust", "backend", "llvm_fallback"), True),
                            ((9, "inspect", "development", "timings", "first_shell_us"), None),
                            ((9, "inspect", "development", "enforcement", "persistent_quota_bytes"), 1),
                            ((10, "builds", 0, "compile_us"), float("nan")), ((11, "builds"), []),
                            ((12, "inspect", "rust", "warm_seed", "fallback_reason"), "seed_not_found"),
                            ((12, "inspect", "rust", "warm_seed", "outcome"), "fallback_private"),
                            ((13, "inspect", "rust", "warm_seed", "cow_mechanism"), "copy"),
                            ((13, "inspect", "rust", "warm_seed", "restore_us"), None),
                            ((13, "inspect", "rust", "warm_seed", "seed_id"), "rseed_" + "1" * 32),
                            ((14, "run_id"), "another-run"), ((15, "quota_errors"), 1),
                            ((16, "builds", 1, "output_sha256"), "f" * 64), ((17, "builds", 0, "oom_kill"), 1),
                            ((-1, "vm_destroyed"), False), ((-1, "aborted"), True), ((-1, "mounts_left"), 1),
                            ((-1, "containers_left"), False), ((-1, "daemon_stopped"), None)]:
            with self.subTest(path=path):
                rows = fixture()
                obj = rows
                for key in path[:-1]:
                    obj = obj[key]
                obj[path[-1]] = value
                code, result = check(rows)
                self.assertEqual((code, result["status"]), (1, "failed"))
                self.assertNotIn("trials", result)

    def test_both_producers_and_clones_can_agree_on_the_wrong_base(self):
        rows = fixture()
        other = "sha256:" + "d" * 64
        for row in rows[2:4]:
            row["result"]["manifest"]["base_snapshot_digest"] = other
        for row in rows[5:-1]:
            if row["mode"] == "cow":
                row["inspect"]["rust"]["warm_seed"]["base_snapshot_digest"] = other
        code, result = check(rows)
        self.assertEqual(code, 1)
        self.assertIn("base_snapshot_digest", result["reason"])

    def test_wrong_snapshot_even_when_import_and_inspect_agree(self):
        rows = fixture()
        rows[8]["inspect"]["snapshot_id"] = rows[8]["snapshot"]["snapshot_id"] = "snap_" + "b" * 32
        self.assertEqual(check(rows)[0], 1)
        rows[8]["inspect"]["snapshot_digest"] = rows[8]["snapshot"]["digest"] = BASE
        self.assertEqual(check(rows)[0], 1)

    def test_unfiltered_cache_status_needs_one_empty_compiler_store(self):
        rows = fixture()
        stores = rows[4]["status"]["stores"]
        compiler = stores.pop()
        self.assertEqual(check(rows)[0], 1)
        stores.extend([compiler, compiler])
        self.assertEqual(check(rows)[0], 1)

    def test_seed_rejection_survives_aborted_cleanup(self):
        rows = fixture()
        abort = dict(event="abort", stage="create", reason="seed_not_found", seed_id="rseed_" + "1" * 32)
        events = rows[:12] + [dict(abort, run_id="native-fixture"), dict(rows[-1], aborted=True)]
        code, result = check(events)
        self.assertEqual((code, result["status"], result["abort"]["reason"]), (1, "failed", "seed_not_found"))
        self.assertNotIn("trials", result)

    def test_truncated_aborted_duplicate_and_out_of_order_records(self):
        rows = fixture()
        for events in ([], rows[:-1], rows[:10] + rows[-1:], rows + rows[-1:],
                       rows[:9] + [rows[10], rows[9]] + rows[11:], rows[:6] + [{"event": "abort"}] + rows[-1:]):
            self.assertEqual(check(events)[0], 1)
        for data in ('{"event":"abort","event":"preflight"}', 'not json', 'null'):
            self.assertEqual(report.check(io.StringIO(data), True)[0], 3)
