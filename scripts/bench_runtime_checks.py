"""Check native MitiBox JSON against the pinned workload. Never invoke the runtime."""

import re

from bench_runtime_inputs import legacy, manifest

PINS = manifest()
BUILD = PINS["build"]
TOOLS = PINS["tools"]
LIMITS = PINS["limits"]
LOCK = "sha256:" + PINS["kithyard"]["lock_sha256"]
REVISION = PINS["kithyard"]["revision"]
SPLIT = legacy.writable_budget_split(LIMITS["disk_mib"])


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def expect(obj, **fields):
    require(isinstance(obj, dict), "expected a JSON object")
    for name, expected in fields.items():
        actual = obj.get(name)
        require(type(actual) is type(expected) and actual == expected, f"unexpected {name}: {actual!r}")


def number(obj, key, minimum=0):
    value = obj[key]
    require(type(value) is int and value >= minimum, f"invalid {key}: {value!r}")
    return value


def identifier(obj, key, pattern):
    value = obj[key]
    require(isinstance(value, str) and re.fullmatch(pattern, value), f"invalid {key}")
    return value


def toolchain(obj):
    expect(obj, toolchain=TOOLS["toolchain"], rustc_release="1.100.1",
           rustc_commit_hash=TOOLS["rustc_commit"], cargo_version=TOOLS["cargo_version"], target=BUILD["target"])


def backend(obj, engine):
    expect(obj, requested=engine, active=engine, llvm_fallback=False, fallback_reason=None)
    toolchain(obj)
    if engine == "forge":
        expect(obj, compatible=True, forge_version=TOOLS["forge_version"], forge_sha256=TOOLS["forge_sha256"],
               backend_sha256=TOOLS["forge_backend_sha256"])


def producer(result, verification, engine, bundle):
    expect(result, reused_existing=False)
    expect(result["build_report"], backend="forge" if engine == "forge" else None)
    number(result["build_report"], "compiled_fresh", 1)
    seed = result["manifest"]
    expect(seed, trusted_origin=True, clean_environment=True, build_succeeded=True,
           project_id=legacy.PROJECT_ID, trust_boundary=legacy.TRUST_BOUNDARY, dep_bundle_id=bundle,
           image_ref=PINS["rust_image"], lockfile_sha256=LOCK, base_revision=REVISION, forge=None)
    toolchain(seed["toolchain"])
    if engine == "forge":
        backend(seed["forge_target"], engine)
    else:
        expect(seed, forge_target=None)
    expect(seed["build_settings"], cargo_args=BUILD["argv"], target=BUILD["target"], incremental=True,
           cargo_profile="dev", rustflags=None, build_env={}, features=[], all_features=False,
           no_default_features=False)
    identifier(seed, "seed_id", r"rseed_[0-9a-f]{16,64}")
    identifier(seed, "base_snapshot_digest", r"sha256:[0-9a-f]{64}")
    number(seed, "allocated_bytes", 1)
    identifier(seed, "tree_sha256", r"sha256:[0-9a-f]{64}")
    expect(verification, verified=True, seed_id=seed["seed_id"], tree_sha256=seed["tree_sha256"],
           allocated_bytes=seed["allocated_bytes"])
    return seed


def cache_status(cache, setup, seeds):
    budget = LIMITS["cache_mib"] << 20
    expect(cache["limits"], global_max_bytes=budget, default_per_project_max_bytes=budget)
    wanted = {"compiler_cache": {}, "dependencies": {setup["bundle_id"]: setup["bundle_allocated_bytes"]},
              "warm_seeds": {s["seed_id"]: s["allocated_bytes"] for s in seeds.values()}}
    total = 0
    for store in cache["stores"]:
        kind = store["store"]
        size = number(store, "allocated_bytes")
        total += size
        require(kind in wanted, f"unexpected or duplicate cache store: {kind}")
        entries = wanted.pop(kind)
        expect(store, enabled=True, entries_truncated=False, entry_count=len(entries))
        charged = 0
        for entry in store["entries"]:
            expect(entry, store=kind, health="valid", project_id=legacy.PROJECT_ID)
            minimum = entries.pop(entry["entry_id"])
            # Setup takes the bundle charge from this entry. Seed manifests omit their own blocks.
            if kind == "dependencies":
                expect(entry, allocated_bytes=minimum)
            charged += number(entry, "allocated_bytes", minimum)
        require(not entries and charged == size, f"inconsistent {kind} inventory")
    require(not wanted and total <= budget, "missing store or cache over budget")
    expect(cache, total_allocated_bytes=total)


def trial_inputs(row, preflight, variant, snapshots):
    snapshot = row["snapshot"]
    digest = identifier(snapshot, "digest", r"sha256:[0-9a-f]{64}")
    # The pinned native runtime derives its snapshot ID from the first 16 digest bytes.
    snap_id = "snap_" + digest.removeprefix("sha256:")[:32]
    expect(snapshot, snapshot_id=snap_id)
    expect(row["inspect"], snapshot_id=snap_id, snapshot_digest=digest)
    if row["mode"] == "reference":
        require(digest not in snapshots.values(), "identical reference snapshots")
        snapshots[variant] = digest
    else:
        require(digest == snapshots[variant], f"wrong {variant} snapshot")
    container = row["container"]
    expect(container, image_id=preflight["rust_image_id"], run_id=preflight["run_id"],
           env_id=row["inspect"]["env_id"], generation="1")
    return identifier(container, "id", r"[0-9a-f]{64}")


def inspect(detail, engine, bundle, seed, cow):
    expect(detail, profile="rust_shell", run_generation=1)
    expect(detail["state"], state="running")
    dev = detail["development"]
    expect(dev, requested="trusted", effective="trusted", fallback_reason=None, project_id=legacy.PROJECT_ID)
    expect(dev["enforcement"], cpu_millicores=LIMITS["cpu_millis"], memory_mib=LIMITS["memory_mib"],
           pids_max=LIMITS["pids"], persistent_quota_bytes=SPLIT["persistent_bytes"],
           tmpfs_mib=LIMITS["disk_mib"] - SPLIT["persistent_mib"])
    for key in ("create_us", "snapshot_validation_us", "start_us", "start_validation_us",
                "quota_mount_us", "first_shell_us"):
        number(dev["timings"], key, 0 if key == "snapshot_validation_us" else 1)
    rust = detail["rust"]
    backend(rust["backend"], engine)
    expect(rust["dependency_reuse"], bundle_id=bundle, lockfile_sha256=LOCK, immutable_mount_verified=True,
           registry_crates=PINS["kithyard"]["registry_crates"], fetched_crates=0)
    expect(rust["compiler_cache"], enabled=False)
    if seed is None:
        expect(rust, warm_seed=None)
    else:
        hit = rust["warm_seed"]
        expect(hit, fallback_reason=None, outcome="cloned", mode="require", cow_mechanism=cow,
               seed_id=seed["seed_id"], base_revision=REVISION, base_snapshot_digest=seed["base_snapshot_digest"],
               incremental=True, private_target_verified=True, seed_allocated_bytes=seed["allocated_bytes"],
               modified_files=1, added_files=0, deleted_files=0)
        number(hit, "restore_us", 1)
        number(hit, "clone_initial_allocated_bytes")
    return identifier(detail, "env_id", r"env_[0-9a-f]{16,64}")
