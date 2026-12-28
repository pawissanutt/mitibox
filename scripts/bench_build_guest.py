"""Private entry point for the pinned, offline build container."""

import importlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
legacy = importlib.import_module("bench-kithyard-rust")

REVISION = "dd25b3f047c3412a4731e6f4ea7301ccc2216c2e"
TREE = "2336422d7601b2d56eec0a843cd20ff2c089467aeb824851823dc50ea7b2aae1"
LOCK = "ee7330d865a9849a5a7f68d7d893d05dde7bbfa96c0055c8bb11501b905dc5f5"
BIN = Path("/usr/local/rustup/toolchains/1.100.1-x86_64-unknown-linux-gnu/bin")
FORGE = Path("/opt/forge")
BACKEND = Path("/opt/librustc_codegen_forge.so")
FORGE_SHA = "f982c54762543413cf9784b7291b111abfc2ea1e39a75e544b3251046317f450"
BACKEND_SHA = "0369abee353587acef0e7d22c306e2222a62a1e6b29951b8af8bcca628cde549"
ARGS = ["-j", "4", "--offline", "--locked", "-p", "kithyard-cli", "-p", "kithyard-daemon",
        "--bin", "kithyard", "--bin", "kithyard-daemon", "--timings"]


def check_boundary(cgroup=Path("/sys/fs/cgroup")):
    if not legacy.is_running_in_container() or os.geteuid() != 1000:
        raise RuntimeError("requires the unprivileged build container")
    status = dict(line.split(":", 1) for line in Path("/proc/self/status").read_text().splitlines())
    if (int(status["CapEff"], 16) or int(status["CapBnd"], 16)
            or int(status["NoNewPrivs"]) != 1 or int(status["Seccomp"]) != 2):
        raise RuntimeError("requires dropped capabilities, no-new-privileges and seccomp filtering")
    return check_caps(cgroup)


def check_caps(cgroup):
    names = ("cpu.max", "memory.max", "memory.swap.max", "pids.max")
    caps = {name: (cgroup / name).read_text().strip() for name in names}
    quota, period = caps["cpu.max"].split()
    if (quota == "max" or int(quota) != 4 * int(period) or caps["memory.max"] != str(6 << 30)
            or caps["memory.swap.max"] != "0" or caps["pids.max"] != "512"):
        raise RuntimeError(f"unexpected cgroup limits: {caps}")
    return caps


def environment(engine, state):
    env = {"HOME": str(state), "CARGO_HOME": str(state / "cargo"), "CARGO_NET_OFFLINE": "true",
           "LC_ALL": "C.UTF-8", "PATH": f"{BIN}:/usr/bin:/bin"}
    if engine == "forge":
        env.update(PATH=env["PATH"] + ":/opt", FORGE_HOME=str(state / "forge"),
                   FORGE_STORE=str(state / "store"), FORGE_BACKEND=str(BACKEND),
                   FORGE_OFFLINE="1", FORGE_NO_LLVM_FALLBACK="1", FORGE_JOBS="4")
    return env


def toolchain(root):
    for path, digest in ((FORGE, FORGE_SHA), (BACKEND, BACKEND_SHA)):
        if legacy.sha256_file(path) != digest:
            raise RuntimeError(f"SHA-256 mismatch: {path}, expected {digest}")
    env = environment("forge", root)
    versions = {}
    for path, expected in ((BIN / "rustc", "rustc 1.100.1"), (BIN / "cargo", "cargo 1.100.1"),
                           (FORGE, "forge v0.2.4")):
        version = legacy.run_cmd([str(path), "--version"], env=env, check=True).stdout.splitlines()[0]
        if not version.startswith(expected + " "):
            raise RuntimeError(f"expected {expected}, got {version}")
        versions[path.name] = version
    doctor = legacy.run_cmd([str(FORGE), "doctor"], env=env, check=True)
    return {**versions, "forge_sha256": FORGE_SHA, "backend": str(BACKEND),
            "backend_sha256": BACKEND_SHA, "llvm_fallback_allowed": False,
            "doctor": (doctor.stdout + doctor.stderr).strip()}


def prepare(root, source):
    # A new repository has no host config, hooks, replacement refs or working tree.
    repo = root / "archive.git"
    tar = root / "source.tar"
    legacy.run_cmd(["git", "init", "--bare", str(repo)], check=True)
    legacy.run_cmd(["git", "-C", str(repo), "archive", "--format=tar", "-o", str(tar), REVISION],
                   env={**os.environ, "GIT_OBJECT_DIRECTORY": "/inputs/objects"}, check=True)
    source.mkdir()
    legacy.run_cmd(["tar", "-xf", str(tar), "-C", str(source)], check=True)
    meta = legacy.check_export_and_strip_dot_cargo(source)
    if meta["source_tree_sha256"] != TREE:
        raise RuntimeError(f"sanitized export mismatch for {REVISION}: {meta['source_tree_sha256']}")
    if meta["cargo_lock_sha256"] != LOCK or meta["locked_registry_crates"] != 629:
        raise RuntimeError("expected the T-2759 Cargo.lock and 629 locked registry packages")
    registry = legacy.stage_local_registry_from_cargo_home(
        Path("/inputs"), (source / "Cargo.lock").read_text(), root / "registry")
    return {"revision": REVISION, **meta, "registry_crates_verified": registry["crate_count"]}


def builder(registry):
    def build(engine, project, state, target, rustflags):
        env = environment(engine, state)
        env["CARGO_TARGET_DIR"] = str(target)
        if rustflags is not None:
            env["RUSTFLAGS"] = rustflags
        cargo = Path(env["CARGO_HOME"])
        cargo.mkdir(exist_ok=True)
        (cargo / "config.toml").write_text(
            '[source.crates-io]\nreplace-with = "locked"\n'
            f'[source.locked]\nlocal-registry = "{registry}"\n')
        cmd = ([str(FORGE), "build", "--no-llvm-fallback"] if engine == "forge"
               else [str(BIN / "cargo"), "build"])
        timing = target / "cargo-timings/cargo-timing.html"
        timing.unlink(missing_ok=True)
        start = time.monotonic()
        proc = legacy.run_cmd(cmd + ARGS, cwd=project, env=env, check=True)
        elapsed = time.monotonic() - start
        html = timing.read_text() if timing.is_file() else None
        data = {"build_s": elapsed, "timings": legacy.parse_cargo_timings_html(html, elapsed)}
        if engine == "forge":
            summary = [s for s in proc.stderr.splitlines() if s.startswith("forge:")]
            if not (state / "store").is_dir() or not any((state / "store").iterdir()):
                raise RuntimeError("Forge did not populate its private store")
            data["forge_diagnostics"] = summary[-10:]
            data["store_disk"] = legacy.measure_tree_dedup(state / "store")
        data["target_disk"] = legacy.measure_tree_dedup(target)
        data["private_disk_including_store"] = legacy.measure_tree_dedup(state.parent)
        return data
    return build


def main(check, rounds):
    status = "blocked"
    try:
        caps = check_boundary()
        with tempfile.TemporaryDirectory(dir="/workspace") as tmp:
            root = Path(tmp)
            start = time.monotonic()
            source = root / "source"
            report = {"caps": caps, "toolchain": toolchain(root), "inputs": prepare(root, source),
                      "cargo_args": ARGS, "jobs": 4, "rounds": rounds}
            if not check:
                from bench_build_trials import run_trials
                status = "failed"
                report["preparation_s"] = time.monotonic() - start
                scratch = root / "arms"
                scratch.mkdir()
                report.update(run_trials(legacy, scratch, source, rounds, builder(root / "registry")))
                report["memory_events"] = Path("/sys/fs/cgroup/memory.events").read_text()
        return 0, {"status": "ready" if check else "complete", **report}
    except (OSError, RuntimeError, ValueError, subprocess.SubprocessError) as exc:
        return 3 if status == "blocked" else 1, {"status": status, "reason": str(exc)}


if __name__ == "__main__":
    code, payload = main(sys.argv[1] == "check", int(sys.argv[2]))
    print(json.dumps({"mode": "build-only", **payload}))
    raise SystemExit(code)
