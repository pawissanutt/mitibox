"""Offline JSONL contract for the native comparison. No runner or workload entry point."""

import argparse
import json
import secrets
import sys

from bench_runtime_checks import (
    PINS, backend, cache_status, expect, identifier, inspect, number, producer, require, trial_inputs,
)
from bench_runtime_inputs import preflight_template, validate_preflight


MODES = [(mode, engine) for mode in ("cold", "retained", "cow") for engine in ("cargo", "forge")]
SETUP = ("export_us", "registry_us", "forge_prepare_us", "daemon_start_us", "dependencies_us")
WALL = ("import_us", "create_us", "start_us", "shell_us", "teardown_us")


def trial(round_no, mode, engine, variants):
    return {"event": "trial", "round": round_no, "mode": mode, "engine": engine, "inspect": None,
            "snapshot": None, "container": dict.fromkeys(("id", "image_id", "env_id", "run_id", "generation")),
            **dict.fromkeys(WALL), "deleted": None, "quota_errors": None, "guest_cargo_version": None,
            "forge_no_llvm_fallback": None,
            "builds": [{"variant": v, "edit_us": None, "compile_us": None, "verify_us": None,
                        "exit_code": None, "marker_verified": None, "output_sha256": None,
                        "private_allocated_bytes": None, "memory_max_events": None, "oom": None, "oom_kill": None}
                       for v in variants]}


def schedule():
    yield {**preflight_template(), "forge_verify": None}
    yield {"event": "setup", **dict.fromkeys(SETUP), "bundle_id": None, "bundle_allocated_bytes": None}
    for engine in ("forge", "cargo"):
        yield {"event": "producer", "engine": engine, "produce_us": None, "verify_us": None,
               "verification": None, "result": None}
    yield {"event": "cache", "status": None, "scan_us": None}
    for variant in ("base", "edit-a", "edit-b"):
        yield trial(0, "reference", "cargo", [variant])
    for index in range(PINS["rounds"]):
        for mode, engine in MODES[index:] + MODES[:index]:
            variants = ["edit-a", "edit-b"]
            if mode == "retained":
                variants.insert(0, "base")
            yield trial(index + 1, mode, engine, variants)
    yield {"event": "cleanup", "aborted": None, "daemon_stopped": None, "environments_left": None,
           "containers_left": None, "mounts_left": None, "cleanup_us": None, "vm_identity": None,
           "vm_destroyed": None}


def check_builds(row, expected, references):
    builds = row["builds"]
    require(isinstance(builds, list) and len(builds) == len(expected), "incomplete build sequence")
    for build, template in zip(builds, expected):
        variant = template["variant"]
        expect(build, variant=variant, exit_code=0, marker_verified=True, oom=0, oom_kill=0)
        number(build, "memory_max_events")
        number(build, "edit_us", 0 if variant == "base" else 1)
        for key in ("compile_us", "verify_us", "private_allocated_bytes"):
            number(build, key, 1)
        digest = identifier(build, "output_sha256", r"[0-9a-f]{64}")
        if row["mode"] == "reference":
            require(digest not in references.values(), "clean outputs do not distinguish the edits")
            references[variant] = digest
        else:
            require(digest == references[variant], f"{variant} output differs from clean Cargo")


def check_measurements(rows, plan):
    setup = rows[1]
    for key in (*SETUP, "bundle_allocated_bytes"):
        number(setup, key, 1)
    bundle = identifier(setup, "bundle_id", r"rdep_[0-9a-f]{16,64}")
    seeds = {}
    for row in rows[2:4]:
        number(row, "produce_us", 1)
        number(row, "verify_us", 1)
        seeds[row["engine"]] = producer(row["result"], row["verification"], row["engine"], bundle)
    require(seeds["cargo"]["seed_id"] != seeds["forge"]["seed_id"], "reused seed ID across backends")
    # Comparing producers to each other misses a config file filtered out by both.
    for seed in seeds.values():
        expect(seed, base_snapshot_digest=rows[5]["snapshot"]["digest"])
    number(rows[4], "scan_us", 1)
    cache_status(rows[4]["status"], setup, seeds)

    environments, containers = set(), set()
    references, snapshots = {}, {}
    for row, template in zip(rows[5:-1], plan[5:-1]):
        expect(row, deleted=True, quota_errors=0)
        if row["engine"] == "forge":
            expect(row, forge_no_llvm_fallback="1")
            identifier(row, "guest_cargo_version", r"forge v0\.2\.4 .+")
        else:
            expect(row, guest_cargo_version=PINS["tools"]["cargo_version"], forge_no_llvm_fallback=None)
        for key in WALL:
            number(row, key, 1)
        seed = seeds[row["engine"]] if row["mode"] == "cow" else None
        env = inspect(row["inspect"], row["engine"], bundle, seed, rows[0]["cow_mechanism"])
        require(env not in environments, f"reused environment: {env}")
        environments.add(env)
        cid = trial_inputs(row, rows[0], template["builds"][0]["variant"], snapshots)
        require(cid not in containers, f"reused container: {cid}")
        containers.add(cid)
        check_builds(row, template["builds"], references)


def unique_keys(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "duplicate JSON key")
    return obj


def check(stream, preflight_only):
    plan = list(schedule())
    rows = []
    result = {"mode": "native-evidence"}
    try:
        while line := stream.readline((1 << 20) + 1):
            require(len(rows) < len(plan) and len(line) <= 1 << 20, "too many events or oversized record")
            row = json.loads(line, object_pairs_hook=unique_keys)
            require(isinstance(row, dict), "expected JSONL objects")
            if not rows:
                result["run_id"] = identifier(row, "run_id", r"[A-Za-z0-9_-]{8,64}")
            expect(row, run_id=result["run_id"])
            rows.append(row)
        require(rows, "missing preflight")
        validate_preflight(rows[0])
        backend(rows[0]["forge_verify"], "forge")
        if preflight_only:
            require(len(rows) == 1 and rows[0].keys() == plan[0].keys(), "expected only the preflight fields")
            return 0, {**result, "status": "ready"}
        cleanup = rows[-1]
        for row in rows:
            if row.get("event") == "abort":
                result["abort"] = {"stage": row["stage"], "reason": row["reason"], "seed_id": row.get("seed_id")}
                break
        expect(cleanup, event="cleanup", aborted=False, daemon_stopped=True, environments_left=0,
               containers_left=0, mounts_left=0, vm_destroyed=True, vm_identity=rows[0]["isolation"]["identity"])
        number(cleanup, "cleanup_us", 1)
        require("abort" not in result, "run aborted")
        require(len(rows) == len(plan), f"incomplete schedule: {len(rows)} of {len(plan)} events")
        for index, (row, template) in enumerate(zip(rows, plan), 1):
            expect(row, **{k: template[k] for k in ("event", "mode", "engine", "round") if k in template})
            require(row.keys() == template.keys() | {"run_id"}, f"unexpected or missing fields at event {index}")
        check_measurements(rows, plan)
        return 0, {**result, "status": "complete", "rounds": PINS["rounds"], "trials": len(MODES) * PINS["rounds"]}
    except (KeyError, ValueError, TypeError, RecursionError) as exc:
        code, status = (3, "blocked") if preflight_only else (1, "failed")
        return code, {**result, "status": status, "reason": str(exc)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("manifest", "template", "preflight", "report"))
    action = parser.parse_args().action
    if action == "manifest":
        print(json.dumps(PINS, indent=2))
    elif action == "template":
        run_id = "native-" + secrets.token_hex(16)
        for row in schedule():
            print(json.dumps({**row, "run_id": run_id}))
    else:
        code, result = check(sys.stdin, action == "preflight")
        print(json.dumps(result))
        return code
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
