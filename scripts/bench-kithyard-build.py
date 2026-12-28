#!/usr/bin/env python3
"""Launch the build-only comparison. Never stage inputs or run a build on the host."""

import argparse
import json
import os
from pathlib import Path
import re
import secrets
import signal
import subprocess
import sys

IMAGE = "localhost/mitibox-rust-shell@sha256:e8df40785f58dceebc98a2965bd74c41f8aa626aa6921321e1bc3b7e19ceff3d"
PODMAN = ["/usr/bin/podman", "--remote=false"]
SCRIPTS = Path(__file__).resolve().parent


def podman_env():
    # Use Podman's built-in defaults, not user overrides (including implicit
    # volumes and remote connections). mounts.conf is loaded independently.
    env = {key: os.environ[key] for key in ("HOME", "XDG_RUNTIME_DIR") if key in os.environ}
    return {**env, "PATH": "/usr/bin:/bin", "CONTAINERS_CONF": "/dev/null"}


def reject_default_mounts():
    for base in (Path("/usr/share"), Path("/etc"), Path.home() / ".config"):
        path = base / "containers/mounts.conf"
        try:
            path.lstat()
        except FileNotFoundError:
            continue
        raise ValueError(f"cannot guarantee only benchmark mounts with {path} present")


def inputs(args):
    yield args.kithyard_repo / ".git/objects", "/inputs/objects", True
    for name in ("cache", "index"):
        directory = f"registry/{name}/index.crates.io-1949cf8c6b5b557f"
        yield args.cargo_home / directory, f"/inputs/{directory}", True
    yield args.forge_bin, "/opt/forge", False
    yield args.forge_backend, "/opt/librustc_codegen_forge.so", False
    for name in ("bench-kithyard-rust.py", "bench_build_guest.py", "bench_build_trials.py"):
        yield SCRIPTS / name, f"/bench/{name}", False


def command(args, label):
    cmd = [*PODMAN, "run", "--rm", "--pull=never", "--network=none", "--privileged=false",
           "--cap-drop=ALL", "--image-volume=ignore", "--memory-swap=6144m",
           "--security-opt=no-new-privileges:true", "--userns=keep-id:uid=1000,gid=1000",
           "--user=1000:1000", "--cpus=4", "--memory=6144m", "--pids-limit=512",
           "--label", label, "--entrypoint=/usr/bin/env"]
    for path, destination, directory in inputs(args):
        path = path.resolve(strict=True)
        if ":" in str(path) or not (path.is_dir() if directory else path.is_file()):
            raise ValueError(f"invalid input for {destination}: {path}")
        cmd.extend(["--volume", f"{path}:{destination}:ro"])
    return [*cmd, IMAGE, "-i", "PATH=/usr/bin:/bin", "HOME=/workspace", "LC_ALL=C.UTF-8",
            "/usr/bin/python3", "-I", "-B", "/bench/bench_build_guest.py",
            "check" if args.check_prereqs else "run", str(args.trials)]


def inspect_podman(*args):
    result = subprocess.run([*PODMAN, *args], env=podman_env(), capture_output=True, text=True, timeout=30)
    if result.returncode:
        raise RuntimeError(f"podman {args[0]} failed: {result.stderr[-1000:]}")
    return result.stdout.strip()


def cleanup(label):
    # Even a cancelled Podman client can leave a running container. Never remove by
    # inferred name, creation time, or the difference between two global listings.
    query = ["ps", "-aq", "--no-trunc", "--filter", f"label={label}"]
    for cid in inspect_podman(*query).splitlines():
        if not re.fullmatch("[0-9a-f]{64}", cid):
            raise RuntimeError(f"invalid container ID for {label}")
        inspect_podman("rm", "--force", "--ignore", cid)
    if inspect_podman(*query):
        raise RuntimeError(f"container still present for {label}")


def launch(args):
    label = "mitibox.bench_run_id=build-" + secrets.token_hex(16)
    try:
        reject_default_mounts()
        cmd = command(args, label)
        if inspect_podman("info", "--format", "{{.Host.Security.Rootless}} {{.Host.CgroupsVersion}}") != "true v2":
            raise ValueError("rootless Podman with cgroup v2 is required")
    except (ValueError, RuntimeError, OSError, subprocess.TimeoutExpired) as exc:
        return 3, {"status": "blocked", "reason": str(exc)}
    try:
        proc = subprocess.run(cmd, env=podman_env(), capture_output=True, text=True)
    finally:
        cleanup(label)
    if proc.stderr:
        print(proc.stderr[-3000:], file=sys.stderr)
    if proc.returncode in (125, 126, 127):
        return 3, {"status": "blocked", "reason": proc.stderr[-2000:] or "container failed to start"}
    try:
        result = json.loads(proc.stdout)
    except ValueError as exc:
        raise RuntimeError(f"no valid guest report (exit {proc.returncode})") from exc
    expected = {0: "ready" if args.check_prereqs else "complete", 3: "blocked", 1: "failed"}
    if (not isinstance(result, dict) or proc.returncode not in expected
            or result.get("status") != expected[proc.returncode]
            or result.get("mode") != "build-only"):
        raise RuntimeError("guest report does not match requested mode or exit status")
    return proc.returncode, result


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--kithyard-repo", type=Path, required=True)
    parser.add_argument("--cargo-home", type=Path, required=True)
    parser.add_argument("--forge-bin", type=Path, required=True)
    parser.add_argument("--forge-backend", type=Path, required=True)
    parser.add_argument("--trials", type=int, default=3, choices=range(1, 11))
    parser.add_argument("--check-prereqs", action="store_true")
    args = parser.parse_args(argv)
    try:
        rc, result = launch(args)
    except (OSError, RuntimeError, subprocess.TimeoutExpired, KeyboardInterrupt) as exc:
        rc, result = 1, {"status": "failed", "reason": str(exc) or "interrupted"}
    print(json.dumps({**result, "mode": "build-only", "image": IMAGE}, indent=2))
    return rc


if __name__ == "__main__":
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    raise SystemExit(main())
