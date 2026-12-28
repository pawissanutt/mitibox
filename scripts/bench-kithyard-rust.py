#!/usr/bin/env python3
"""Opt-in reproducible MitiBox Rust build benchmark against a pinned, disposable Kithyard export.

Measures whether a fresh isolated MitiBox container can build a small Kithyard source edit closer
to an in-place warm private incremental build than a cold build, and quantifies actual allocated
storage, reuse diagnostics, regressions, and candidate isolation.

Isolation & safety invariants:
- Never edits Kithyard, its gate policy, or any live MitiBox / Cargo cache.
- Rejects escaping symlinks, absolute symlinks, and symlinked/hardlinked edit targets before edits.
- Enforces strict single-capped-container isolation (`<= 4` CPUs, zero host load, no weakened
  privileges): before doing any copying, hashing, daemon startup, or Podman execution, checks
  whether all benchmark-generated work can execute inside one single capped unprivileged container.
  Because MitiBox's current architecture executes `mitiboxd`, `mitibox-quotafs`, `mitibox rust
  prepare` (`cargo vendor`), `mitibox rust seed-cache` (host mediator), and `mitibox rust seed
  build` (host sealing) as host processes—and nesting them in an outer container would require
  loosening isolation—the harness stops and reports the exact isolation gap (`prerequisites_ok:
  false`, exit `2`) rather than falling back to host load or claiming a pass.
- Tags every container created by a run with an invocation-specific identity (`mitibox.bench_run_id`)
  and restricts force-removal and leak detection strictly to containers positively identified as
  belonging to this invocation (never touching unrelated containers or another run's containers).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import stat
import statistics
import subprocess
import sys
import tempfile
import threading
import time
from typing import Any

ALL_MODES = (
    "cold-private",
    "dep-only",
    "compiler-cache",
    "warm-seed",
    "combined",
    "warm-private",
)

EDIT_TARGET_REL = Path("crates/kithyard-cli/src/args.rs")
EDIT_ANCHOR = 'about = "Manage tasks and agent runs in a Kithyard workspace"'
EDIT_A_MARKER = "[mitibox-bench-edit-a]"
EDIT_B_MARKER = "[mitibox-bench-edit-b]"
INVALIDATING_RUSTFLAGS = "-C debug-assertions=on"
TRUST_BOUNDARY = "local-trusted"
PROJECT_ID = "kithyard-bench"


class BenchmarkInterrupted(BaseException):
    """Raised on SIGINT/SIGTERM so in-flight subprocesses unwind cleanly before final cleanup."""

    def __init__(self, signum: int) -> None:
        super().__init__(f"interrupted by signal {signum}")
        self.signum = signum


def repo_root() -> Path:
    return Path(__file__).resolve().parent.parent


def write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, sort_keys=False) + "\n", encoding="utf-8")


def append_jsonl(path: Path, record: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record, sort_keys=False) + "\n")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def remove_readonly_tree(path: Path) -> None:
    """Recursively restore owner write bits on 0500/0400 immutable cache dirs and remove strictly."""
    if not path.exists() and not path.is_symlink():
        return
    if path.is_symlink() or path.is_file():
        path.unlink()
        return
    for root, dirs, files in os.walk(path, topdown=True, followlinks=False):
        os.chmod(root, 0o700)
        for d in dirs:
            dp = os.path.join(root, d)
            if not os.path.islink(dp):
                os.chmod(dp, 0o700)
        for f in files:
            fp = os.path.join(root, f)
            if not os.path.islink(fp):
                os.chmod(fp, 0o600)
    shutil.rmtree(path)


def run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    check: bool = False,
) -> subprocess.CompletedProcess[str]:
    proc = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        input=input_text,
        text=True,
        capture_output=True,
        check=False,
    )
    if check and proc.returncode != 0:
        raise RuntimeError(
            f"command failed (rc={proc.returncode}): {' '.join(cmd)}\n"
            f"stdout:\n{proc.stdout[-2000:]}\nstderr:\n{proc.stderr[-3000:]}"
        )
    return proc


def is_running_in_container() -> bool:
    return Path("/run/.containerenv").exists() or Path("/.dockerenv").exists()


def check_single_container_isolation_gap(
    modes: list[str],
    *,
    cpu_millicores: int,
) -> dict[str, Any] | None:
    """Check whether all benchmark-generated work can run inside one single capped container (<= 4 CPUs)
    without generating host load or loosening isolation.

    Returns a structured gap report when single-capped-container isolation is unavailable; never
    falls back to running host work in a systemd slice or loosening container privileges.
    """
    in_container = is_running_in_container()
    host_bound_components: list[dict[str, str]] = []
    if not in_container:
        host_bound_components.append(
            {
                "component": "benchmark_driver",
                "location": "scripts/bench-kithyard-rust.py",
                "reason": "Driver runs on the host (export archiving/copying, tree hashing, registry staging).",
            }
        )
    host_bound_components.append(
        {
            "component": "mitibox_quotafs_and_podman",
            "location": "crates/mitibox-quotafs, crates/mitibox-runtime/src/podman.rs",
            "reason": "Spawns mitibox-quotafs (/dev/fuse + podman unshare) and rootless Podman containers on the host.",
        }
    )
    if any(m != "cold-private" for m in modes):
        host_bound_components.extend(
            [
                {
                    "component": "mitiboxd_daemon",
                    "location": "crates/mitibox-daemon/src/main.rs",
                    "reason": "Runs host daemon managing environments, FUSE3 mounts, and container lifecycle.",
                },
                {
                    "component": "rust_prepare_cargo_vendor",
                    "location": "crates/mitibox-runtime/src/rust_deps.rs",
                    "reason": "Runs trusted host `cargo vendor` and dependency auditing outside any container.",
                },
            ]
        )
    if any(m in ("compiler-cache", "combined") for m in modes):
        host_bound_components.append(
            {
                "component": "rust_compiler_cache_mediator",
                "location": "crates/mitibox-runtime/src/rust_cache.rs",
                "reason": "Runs host RustCacheMediator (including store hashing/budget scans) outside the guest container.",
            }
        )
    if any(m in ("warm-seed", "combined") for m in modes):
        host_bound_components.append(
            {
                "component": "rust_warm_seed_sealing",
                "location": "crates/mitibox-runtime/src/rust_warm_seed.rs",
                "reason": "Runs host warm-seed auditing, SHA-256 verification, and sealing outside the guest container.",
            }
        )

    return {
        "mode": "end-to-end",
        "status": "blocked",
        "prerequisites_ok": False,
        "single_container_isolation_available": False,
        "reason": "single_capped_container_isolation_unavailable",
        "requested_cpu_millicores": cpu_millicores,
        "requested_modes": list(modes),
        "driver_in_container": in_container,
        "summary": (
            f"Single-capped-container isolation (<= {cpu_millicores}m, zero host load, no weakened privileges) "
            "is unavailable for the current MitiBox architecture; stopping without generating host load."
        ),
        "host_bound_components": host_bound_components,
        "why_shared_slice_insufficient": (
            "A systemd user cgroup v2 slice bounds aggregate CPU across host processes and Podman containers, "
            "but does not contain host-side work inside a single container boundary."
        ),
        "why_outer_container_disallowed": (
            "Nesting mitiboxd, mitibox-quotafs (/dev/fuse), and rootless Podman inside an outer container requires "
            "loosening isolation (--device /dev/fuse, relaxed seccomp/capabilities, setuid newuidmap), which is forbidden."
        ),
    }


def cpu_quota_pct(cpu_millicores: int) -> str:
    # systemd CPUQuota expects percentage of one CPU (e.g. 4000m -> 400%, 500m -> 50%).
    pct = cpu_millicores / 10.0
    if pct.is_integer():
        return f"{int(pct)}%"
    return f"{pct:.1f}%"


def parse_podman_labels(raw: str) -> dict[str, str]:
    """Parse Podman --format '{{.Labels}}' in either comma-separated k=v or Go map[k:v ...] form."""
    text = raw.strip()
    if not text or text in ("map[]", "<no value>"):
        return {}
    labels: dict[str, str] = {}
    if text.startswith("map[") and text.endswith("]"):
        inner = text[4:-1].strip()
        for tok in inner.split():
            if ":" in tok:
                k, v = tok.split(":", 1)
                labels[k.strip()] = v.strip()
        return labels
    for part in text.split(","):
        part = part.strip()
        if "=" in part:
            k, v = part.split("=", 1)
            labels[k.strip()] = v.strip()
    return labels


def _verify_slice_cpu_max_str(slice_name: str, cg_path: str, cpu_max_raw: str, cpu_millicores: int) -> dict[str, Any]:
    if f"/{slice_name}/" not in cg_path and not cg_path.endswith(f"/{slice_name}"):
        raise RuntimeError(
            f"prerequisite gap: process cgroup '{cg_path}' is not inside aggregate slice '{slice_name}'"
        )
    parts = cpu_max_raw.strip().split()
    if len(parts) != 2 or parts[0] == "max":
        raise RuntimeError(
            f"prerequisite gap: aggregate slice '{slice_name}' did not apply kernel cpu.max limit (got {cpu_max_raw!r})"
        )
    quota_us, period_us = int(parts[0]), int(parts[1])
    if period_us <= 0 or quota_us <= 0:
        raise RuntimeError(
            f"prerequisite gap: invalid cpu.max values on aggregate slice '{slice_name}': {cpu_max_raw!r}"
        )
    effective_millicores = round((quota_us / period_us) * 1000.0)
    if effective_millicores > cpu_millicores + 1 or effective_millicores > 4001:
        raise RuntimeError(
            f"prerequisite gap: aggregate slice '{slice_name}' kernel cpu.max "
            f"({quota_us}/{period_us} = {effective_millicores}m) exceeds requested cap ({cpu_millicores}m)"
        )
    return {
        "mechanism": "single-systemd-user-slice",
        "enforced": True,
        "slice": slice_name,
        "driver_cgroup": cg_path,
        "slice_cpu_max": cpu_max_raw.strip(),
        "effective_millicores": effective_millicores,
    }


def verify_active_aggregate_slice(slice_name: str, cpu_millicores: int) -> dict[str, Any]:
    """Verify the current process runs inside `slice_name` and that the slice's kernel cpu.max <= cpu_millicores."""
    cg_raw = Path("/proc/self/cgroup").read_text(encoding="utf-8").strip()
    cg_path = cg_raw.split(":", 2)[2]
    idx = cg_path.find(f"/{slice_name}")
    if idx == -1:
        raise RuntimeError(
            f"prerequisite gap: current process cgroup '{cg_path}' is not under aggregate slice '{slice_name}'"
        )
    slice_rel = cg_path[: idx + len(f"/{slice_name}")]
    cpu_max_path = Path("/sys/fs/cgroup" + slice_rel) / "cpu.max"
    if not cpu_max_path.is_file():
        raise RuntimeError(
            f"prerequisite gap: aggregate slice cpu.max file '{cpu_max_path}' not found"
        )
    return _verify_slice_cpu_max_str(
        slice_name, cg_path, cpu_max_path.read_text(encoding="utf-8"), cpu_millicores
    )


def probe_single_slice_cgroup_cap(
    cpu_millicores: int,
    *,
    active_slice: str | None = None,
) -> dict[str, Any]:
    """Verify a single transient systemd user slice enforces kernel cgroup v2 cpu.max <= cpu_millicores."""
    if active_slice:
        return verify_active_aggregate_slice(active_slice, cpu_millicores)

    if not shutil.which("systemd-run") or not shutil.which("systemctl"):
        raise RuntimeError(
            "prerequisite gap: 'systemd-run' and 'systemctl' are required to enforce a single aggregate cgroup v2 CPU slice"
        )
    slice_name = f"mitibox_probe_{os.getpid()}_{secrets.token_hex(4)}.slice"
    set_r = run_cmd(
        ["systemctl", "--user", "set-property", "--runtime", slice_name, f"CPUQuota={cpu_quota_pct(cpu_millicores)}"]
    )
    if set_r.returncode != 0:
        raise RuntimeError(
            f"prerequisite gap: failed to configure transient slice '{slice_name}': {set_r.stderr.strip()}"
        )
    try:
        probe_code = (
            "import json, pathlib; "
            "cg = pathlib.Path('/proc/self/cgroup').read_text().strip().split(':', 2)[2]; "
            f"s = '/{slice_name}'; "
            "idx = cg.find(s); "
            "parent = pathlib.Path('/sys/fs/cgroup' + (cg[:idx+len(s)] if idx != -1 else cg)); "
            "print(json.dumps({'cgroup': cg, 'cpu_max': (parent / 'cpu.max').read_text().strip()}))"
        )
        r = run_cmd(
            ["systemd-run", "--user", "--scope", f"--slice={slice_name}", "--quiet", "--", sys.executable, "-c", probe_code]
        )
        if r.returncode != 0:
            raise RuntimeError(
                f"prerequisite gap: systemd-run --user --scope --slice={slice_name} failed (rc={r.returncode}): {r.stderr.strip()}"
            )
        try:
            info = json.loads(r.stdout.strip().splitlines()[-1])
        except Exception as exc:
            raise RuntimeError(
                f"prerequisite gap: failed to parse single-slice cgroup probe output ({r.stdout!r}): {exc}"
            ) from exc
        return _verify_slice_cpu_max_str(
            slice_name, str(info.get("cgroup", "")), str(info.get("cpu_max", "")), cpu_millicores
        )
    finally:
        run_cmd(["systemctl", "--user", "stop", slice_name])
        run_cmd(["systemctl", "--user", "revert", slice_name])


def sample_host(elapsed_s: float, cpu_affinity: int) -> dict[str, Any]:
    one, five, fifteen = os.getloadavg()
    mem_avail_kib = None
    try:
        m = re.search(r"MemAvailable:\s+(\d+)", Path("/proc/meminfo").read_text(encoding="utf-8"))
        if m:
            mem_avail_kib = int(m.group(1))
    except OSError:
        pass
    runnable = None
    try:
        runnable = Path("/proc/loadavg").read_text(encoding="utf-8").split()[3]
    except (OSError, IndexError):
        pass
    return {
        "t": round(elapsed_s, 3),
        "load1": round(one, 4),
        "load5": round(five, 4),
        "load15": round(fifteen, 4),
        "load_per_cpu": round(one / max(1, cpu_affinity), 6),
        "runnable": runnable,
        "mem_available_kib": mem_avail_kib,
    }


def run_cmd_sampled(
    cmd: list[str],
    *,
    cpu_affinity: int,
    sample_interval_s: float = 2.0,
    env: dict[str, str] | None = None,
    active_procs: list[subprocess.Popen[Any]] | None = None,
) -> tuple[subprocess.CompletedProcess[str], float, list[dict[str, Any]]]:
    samples: list[dict[str, Any]] = []
    stop_evt = threading.Event()
    t0 = time.monotonic()
    samples.append(sample_host(0.0, cpu_affinity))

    def sampler() -> None:
        while not stop_evt.wait(sample_interval_s):
            samples.append(sample_host(time.monotonic() - t0, cpu_affinity))

    th = threading.Thread(target=sampler, daemon=True)
    th.start()
    proc_obj: subprocess.Popen[str] | None = None
    try:
        proc_obj = subprocess.Popen(
            cmd,
            env=env,
            text=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if active_procs is not None:
            active_procs.append(proc_obj)
        stdout, stderr = proc_obj.communicate()
        proc = subprocess.CompletedProcess(cmd, proc_obj.returncode, stdout, stderr)
    except BaseException:
        if proc_obj is not None and proc_obj.poll() is None:
            proc_obj.terminate()
            try:
                proc_obj.wait(timeout=10)
            except subprocess.TimeoutExpired:
                proc_obj.kill()
                proc_obj.wait(timeout=5)
        raise
    finally:
        if active_procs is not None and proc_obj is not None and proc_obj in active_procs:
            active_procs.remove(proc_obj)
        stop_evt.set()
        th.join(timeout=2.0)
    wall = time.monotonic() - t0
    samples.append(sample_host(wall, cpu_affinity))
    return proc, wall, samples


def measure_tree_dedup(root: Path) -> dict[str, int]:
    """Measure deduplicated logical and allocated (st_blocks * 512) bytes for a directory tree."""
    if not root.exists():
        return {"logical_bytes": 0, "allocated_bytes": 0, "files": 0}
    seen: set[tuple[int, int]] = set()
    logical = 0
    allocated = 0
    files = 0
    stack = [root]
    while stack:
        cur = stack.pop()
        try:
            with os.scandir(cur) as it:
                for entry in it:
                    try:
                        st = entry.stat(follow_symlinks=False)
                    except OSError:
                        continue
                    mode = st.st_mode
                    if stat.S_ISDIR(mode):
                        stack.append(Path(entry.path))
                    elif stat.S_ISREG(mode):
                        key = (st.st_dev, st.st_ino)
                        if key in seen:
                            continue
                        seen.add(key)
                        files += 1
                        logical += st.st_size
                        allocated += st.st_blocks * 512
        except OSError:
            continue
    return {"logical_bytes": logical, "allocated_bytes": allocated, "files": files}


def measure_env_private_delta(env_dir: Path, cow_mechanism: str | None) -> dict[str, Any]:
    """Measure per-environment private disk allocation, never double-counting reflinked extents."""
    if cow_mechanism == "kernel_overlay":
        target = measure_tree_dedup(env_dir / "ovl/upper/cargo-target")
        project = measure_tree_dedup(env_dir / "ovl/upper/project")
        home = measure_tree_dedup(env_dir / "backing/home")
        total_logical = target["logical_bytes"] + project["logical_bytes"] + home["logical_bytes"]
        total_alloc = target["allocated_bytes"] + project["allocated_bytes"] + home["allocated_bytes"]
        total_files = target["files"] + project["files"] + home["files"]
        return {
            "accounting_mode": "overlay_upperdir_exact",
            "is_overlay": True,
            "cow_mechanism": "kernel_overlay",
            "target": target,
            "project": project,
            "home": home,
            "total": {
                "logical_bytes": total_logical,
                "allocated_bytes": total_alloc,
                "files": total_files,
            },
            "exclusive_allocated_bytes": total_alloc,
        }

    target = measure_tree_dedup(env_dir / "backing/data/cargo-target")
    project = measure_tree_dedup(env_dir / "backing/project")
    home = measure_tree_dedup(env_dir / "backing/home")
    total = measure_tree_dedup(env_dir / "backing")
    if cow_mechanism == "reflink":
        # Reflinked files have distinct inodes that share physical extents with the warm seed.
        # st_blocks cannot separate exclusive vs shared extents without FIEMAP/btrfs extent accounting,
        # so exclusive_allocated_bytes is explicitly None and must NOT be added to seed blocks.
        return {
            "accounting_mode": "reflink_shared_extents_unmeasured",
            "is_overlay": False,
            "cow_mechanism": "reflink",
            "target": target,
            "project": project,
            "home": home,
            "total": total,
            "exclusive_allocated_bytes": None,
            "apparent_backing_allocated_bytes": total["allocated_bytes"],
        }

    return {
        "accounting_mode": "private_backing_exact",
        "is_overlay": False,
        "cow_mechanism": None,
        "target": target,
        "project": project,
        "home": home,
        "total": total,
        "exclusive_allocated_bytes": total["allocated_bytes"],
    }


def parse_cargo_timings_html(
    html: str | None,
    build_wall_s: float,
    *,
    read_error: str | None = None,
) -> dict[str, Any]:
    """Parse Cargo --timings HTML, returning an explicit unavailable state if missing or unparseable."""
    if html is None:
        return {
            "available": False,
            "error": read_error or "cargo-timing.html unreadable or missing",
            "units_compiled": None,
            "cargo_fingerprint_s": None,
            "non_bin_compile_s": None,
            "bin_codegen_and_link_s": None,
            "link_tail_s": None,
            "bin_units": [],
        }

    m = re.search(r"const UNIT_DATA = (\[.*?\]);", html, re.S)
    if not m:
        return {
            "available": False,
            "error": read_error or "const UNIT_DATA not found in cargo-timing.html",
            "units_compiled": None,
            "cargo_fingerprint_s": None,
            "non_bin_compile_s": None,
            "bin_codegen_and_link_s": None,
            "link_tail_s": None,
            "bin_units": [],
        }
    try:
        units = json.loads(m.group(1))
        if not isinstance(units, list):
            raise ValueError("UNIT_DATA is not a JSON list")
    except Exception as exc:
        return {
            "available": False,
            "error": f"failed to parse UNIT_DATA JSON: {exc}",
            "units_compiled": None,
            "cargo_fingerprint_s": None,
            "non_bin_compile_s": None,
            "bin_codegen_and_link_s": None,
            "link_tail_s": None,
            "bin_units": [],
        }

    if not units:
        return {
            "available": True,
            "error": None,
            "units_compiled": 0,
            "cargo_fingerprint_s": round(build_wall_s, 4),
            "non_bin_compile_s": 0.0,
            "bin_codegen_and_link_s": 0.0,
            "link_tail_s": 0.0,
            "bin_units": [],
        }

    def _parse_num(rec: Any, field: str) -> float:
        if not isinstance(rec, dict):
            raise TypeError(f"UNIT_DATA entry is {type(rec).__name__}, expected dict")
        val = rec[field]
        if isinstance(val, bool) or not isinstance(val, (int, float)):
            raise TypeError(f"UNIT_DATA entry field '{field}' is {type(val).__name__}, expected number")
        fval = float(val)
        if not math.isfinite(fval):
            raise ValueError(f"UNIT_DATA entry field '{field}' is not finite: {val!r}")
        if field == "duration" and fval < 0.0:
            raise ValueError(f"UNIT_DATA entry field 'duration' is negative: {val!r}")
        return fval

    try:
        parsed_units: list[tuple[dict[str, Any], float, float]] = [
            (u, _parse_num(u, "start"), _parse_num(u, "duration")) for u in units
        ]
        min_start = min(start for _, start, _ in parsed_units)
        bin_units: list[tuple[dict[str, Any], float, float]] = []
        non_bin_units: list[tuple[dict[str, Any], float, float]] = []
        for entry in parsed_units:
            u = entry[0]
            target = str(u.get("target", ""))
            if '"bin"' in target or target.strip().endswith('"bin"'):
                bin_units.append(entry)
            else:
                non_bin_units.append(entry)

        if bin_units:
            first_bin_start = min(start for _, start, _ in bin_units)
            last_bin_end = max(start + dur for _, start, dur in bin_units)
            bin_span = max(0.0, last_bin_end - first_bin_start)
            if non_bin_units:
                last_non_bin_end = max(start + dur for _, start, dur in non_bin_units)
                non_bin_span = max(0.0, last_non_bin_end - min_start)
                link_tail = max(0.0, last_bin_end - max(first_bin_start, last_non_bin_end))
            else:
                non_bin_span = 0.0
                link_tail = bin_span
        else:
            max_end = max(start + dur for _, start, dur in parsed_units)
            non_bin_span = max(0.0, max_end - min_start)
            bin_span = 0.0
            link_tail = 0.0

        bin_summary = [
            {
                "name": u.get("name"),
                "target": str(u.get("target", "")).strip(),
                "start_s": round(start, 4),
                "duration_s": round(dur, 4),
                "sections": u.get("sections"),
            }
            for u, start, dur in bin_units
        ]
    except (KeyError, TypeError, ValueError) as exc:
        return {
            "available": False,
            "error": f"unsupported UNIT_DATA schema: {exc}",
            "units_compiled": None,
            "cargo_fingerprint_s": None,
            "non_bin_compile_s": None,
            "bin_codegen_and_link_s": None,
            "link_tail_s": None,
            "bin_units": [],
        }

    return {
        "available": True,
        "error": None,
        "units_compiled": len(parsed_units),
        "cargo_fingerprint_s": round(min_start, 4),
        "non_bin_compile_s": round(non_bin_span, 4),
        "bin_codegen_and_link_s": round(bin_span, 4),
        "link_tail_s": round(link_tail, 4),
        "bin_units": bin_summary,
    }


def index_rel_path(name: str) -> Path:
    n = name.lower()
    if len(n) == 1:
        return Path("1") / n
    if len(n) == 2:
        return Path("2") / n
    if len(n) == 3:
        return Path("3") / n[0] / n
    return Path(n[:2]) / n[2:4] / n


def parse_locked_registry_packages(lock_text: str) -> list[tuple[str, str, str]]:
    return re.findall(
        r'\[\[package\]\]\nname = "([^"]+)"\nversion = "([^"]+)"\n'
        r'source = "registry\+[^"]+"\nchecksum = "([^"]+)"',
        lock_text,
    )


def validate_local_registry(reg_dir: Path, lock_text: str) -> dict[str, Any]:
    """Validate that a local-registry directory contains every locked crate and matching index entry."""
    if not reg_dir.is_dir() or not (reg_dir / "index").is_dir():
        raise RuntimeError(f"prerequisite gap: local registry '{reg_dir}' missing index/ directory")
    pkgs = parse_locked_registry_packages(lock_text)
    if not pkgs:
        raise RuntimeError("prerequisite gap: Cargo.lock contains zero locked registry packages")

    missing_crates: list[str] = []
    bad_checksums: list[str] = []
    missing_index: list[str] = []
    by_name: dict[str, list[tuple[str, str]]] = {}

    for name, ver, cksum in pkgs:
        by_name.setdefault(name, []).append((ver, cksum))
        fname = f"{name}-{ver}.crate"
        crate_path = reg_dir / fname
        if not crate_path.is_file() or crate_path.is_symlink():
            missing_crates.append(fname)
            continue
        actual_sha = sha256_file(crate_path)
        if actual_sha != cksum:
            bad_checksums.append(f"{fname} (expected {cksum[:12]}, got {actual_sha[:12]})")

    for name, vers in by_name.items():
        rel = index_rel_path(name)
        idx_file = reg_dir / "index" / rel
        if not idx_file.is_file() or idx_file.is_symlink():
            missing_index.append(f"{name} ({rel})")
            continue
        found: dict[str, str] = {}
        for line in idx_file.read_text(encoding="utf-8", errors="replace").splitlines():
            line = line.strip()
            if not line:
                continue
            try:
                obj = json.loads(line)
            except Exception:
                continue
            if isinstance(obj, dict) and obj.get("vers") and obj.get("cksum"):
                found[str(obj["vers"])] = str(obj["cksum"])
        for ver, cksum in vers:
            if found.get(ver) != cksum:
                missing_index.append(f"{name} {ver} (index entry missing or checksum mismatch)")

    if missing_crates or bad_checksums or missing_index:
        raise RuntimeError(
            "prerequisite gap: local registry failed validation against Cargo.lock "
            f"(missing_crates={len(missing_crates)} {missing_crates[:5]}, "
            f"bad_checksums={len(bad_checksums)} {bad_checksums[:5]}, "
            f"missing_index={len(missing_index)} {missing_index[:5]})"
        )
    return {
        "validated": True,
        "crate_count": len(pkgs),
        "tree": measure_tree_dedup(reg_dir),
    }


def stage_local_registry_from_cargo_home(
    cargo_home: Path,
    lock_text: str,
    dest_dir: Path,
) -> dict[str, Any]:
    """Read-only copy of locked .crate archives and sparse index metadata into a disposable local-registry."""
    t0 = time.monotonic()
    pkgs = parse_locked_registry_packages(lock_text)
    cache_dirs = sorted((cargo_home / "registry/cache").glob("*"))
    index_dirs = sorted((cargo_home / "registry/index").glob("*"))
    (dest_dir / "index").mkdir(parents=True, exist_ok=True)

    missing_crates: list[str] = []
    missing_index: list[str] = []
    by_name: dict[str, list[tuple[str, str]]] = {}

    for name, ver, cksum in pkgs:
        by_name.setdefault(name, []).append((ver, cksum))
        fname = f"{name}-{ver}.crate"
        src = next((cd / fname for cd in cache_dirs if (cd / fname).is_file()), None)
        if src is None:
            missing_crates.append(fname)
            continue
        shutil.copy2(src, dest_dir / fname)

    for name, vers in by_name.items():
        rel = index_rel_path(name)
        cf = next((idir / ".cache" / rel for idir in index_dirs if (idir / ".cache" / rel).is_file()), None)
        if cf is None:
            missing_index.append(f"{name} ({rel})")
            continue
        wanted = {v for v, _ in vers}
        lines: list[str] = []
        for part in cf.read_bytes().split(b"\x00"):
            if part.startswith(b'{"name":'):
                try:
                    obj = json.loads(part.decode("utf-8"))
                except Exception:
                    continue
                if obj.get("vers") in wanted:
                    lines.append(part.decode("utf-8"))
        if len(lines) != len(wanted):
            missing_index.append(f"{name} versions={sorted(wanted)} found={len(lines)}")
            continue
        dst = dest_dir / "index" / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_text("\n".join(lines) + "\n", encoding="utf-8")

    if missing_crates or missing_index:
        raise RuntimeError(
            "prerequisite gap: local Cargo cache is missing locked Kithyard registry inputs "
            f"(missing_crates={missing_crates[:10]}, total_missing_crates={len(missing_crates)}, "
            f"missing_index={missing_index[:10]}, total_missing_index={len(missing_index)})"
        )

    validated = validate_local_registry(dest_dir, lock_text)
    return {
        "staged": True,
        "source_cargo_home": str(cargo_home),
        "stage_s": round(time.monotonic() - t0, 3),
        **validated,
    }


def resolve_podman_bin(raw: str) -> str:
    if "/" in raw:
        p = Path(raw)
        if not p.is_file() or not os.access(p, os.X_OK):
            raise RuntimeError(f"prerequisite gap: --podman-bin '{raw}' is not an executable file")
        return str(p.resolve())
    found = shutil.which(raw)
    if not found:
        raise RuntimeError(f"prerequisite gap: podman binary '{raw}' not found on PATH")
    return str(Path(found).resolve())


def resolve_pinned_image(podman_bin: str, explicit: str | None, default_tag: str) -> tuple[str, str]:
    if explicit:
        if not re.match(r"^[^@\s]+@sha256:[0-9a-f]{64}$", explicit):
            raise RuntimeError(f"image '{explicit}' must be digest-pinned (<repo>@sha256:<64 hex>)")
        digest = explicit.split("@", 1)[1]
        out = run_cmd([podman_bin, "images", "--format", "json"], check=True)
        for item in json.loads(out.stdout):
            img_id = item.get("Id")
            if not img_id:
                continue
            insp = run_cmd([podman_bin, "image", "inspect", "--format", "{{.Digest}}", img_id])
            if insp.returncode == 0 and insp.stdout.strip() == digest:
                return explicit, img_id
        raise RuntimeError(f"prerequisite gap: pinned image '{explicit}' not found in local Podman storage")

    insp = run_cmd([podman_bin, "image", "inspect", "--format", "{{.Digest}} {{.Id}}", default_tag])
    if insp.returncode != 0:
        raise RuntimeError(
            f"prerequisite gap: local profile image '{default_tag}' not found "
            "(build offline via profiles/rust-shell/build-local-profile.sh and profiles/node-shell/build-local-profile.sh)"
        )
    digest, img_id = insp.stdout.strip().split()
    repo = default_tag.split(":", 1)[0]
    return f"{repo}@{digest}", img_id


def probe_image_toolchain(
    podman_bin: str,
    image_id: str,
    cpu_millicores: int,
    *,
    cgroup_parent: str | None = None,
    bench_run_id: str | None = None,
) -> dict[str, Any]:
    script = """
set -eu
wrap="$(/usr/local/bin/mitibox-rustc-wrap --mitibox-self-check)"
printf "WRAP=%s\\n" "$wrap"
printf "CARGO=%s\\n" "$(cargo -V)"
printf "TOOLCHAIN=%s\\n" "$(rustup show active-toolchain | awk '{print $1}')"
printf "TARGETS=%s\\n" "$(rustup target list --installed | tr '\\n' ' ' | sed 's/ $//')"
printf "CC=%s\\n" "$(cc --version | head -n 1)"
printf "OPENSSL=%s\\n" "$(pkg-config --modversion openssl 2>/dev/null || echo unavailable)"
printf "RUSTC_VV_START\\n"
rustc -Vv
printf "RUSTC_VV_END\\n"
"""
    cpu_quota = max(100, min(4000, cpu_millicores)) * 100
    probe_name = f"mbx-bench-probe-{bench_run_id or os.getpid()}-{secrets.token_hex(4)}"
    cmd = [
        podman_bin, "run",
        "--name", probe_name,
        "--label", "mitibox.managed=true",
        "--label", "mitibox.producer=image_probe",
    ]
    if bench_run_id:
        cmd += ["--label", f"mitibox.bench_run_id={bench_run_id}"]
    if cgroup_parent:
        cmd += ["--cgroup-parent", cgroup_parent]
    cmd += [
        "--pull=never", "--network=none",
        "--read-only", "--read-only-tmpfs=false",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=16m",
        "--userns=keep-id:uid=1000,gid=1000", "--user=1000:1000",
        "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
        "--cpu-period=100000", "--cpu-quota", str(cpu_quota),
        "--memory", "512m", "--memory-swap", "512m", "--pids-limit", "64",
        image_id, "/bin/sh", "-c", script,
    ]
    observed_cgroup_parent: str | None = None
    try:
        r = run_cmd(cmd, check=True)
        if cgroup_parent:
            insp = run_cmd([podman_bin, "inspect", "--format", "{{.HostConfig.CgroupParent}}", probe_name])
            if insp.returncode != 0 or insp.stdout.strip() != cgroup_parent:
                raise RuntimeError(
                    f"prerequisite gap: Podman did not place probe container inside aggregate slice '{cgroup_parent}' "
                    f"(observed={insp.stdout.strip()!r}, rc={insp.returncode}, stderr={insp.stderr.strip()!r})"
                )
            observed_cgroup_parent = insp.stdout.strip()
    finally:
        rm_r = run_cmd([podman_bin, "rm", "-f", probe_name])
        if rm_r.returncode != 0:
            chk = run_cmd([podman_bin, "ps", "-a", "--filter", f"name=^{probe_name}$", "--format", "{{.ID}}"])
            if chk.returncode != 0 or chk.stdout.strip():
                raise RuntimeError(
                    f"failed to remove probe container '{probe_name}' (rc={rm_r.returncode}): {rm_r.stderr.strip()}"
                )

    info: dict[str, Any] = {}
    vv_lines: list[str] = []
    in_vv = False
    for line in r.stdout.splitlines():
        if line == "RUSTC_VV_START":
            in_vv = True
            continue
        if line == "RUSTC_VV_END":
            in_vv = False
            continue
        if in_vv:
            vv_lines.append(line)
        elif "=" in line:
            k, v = line.split("=", 1)
            info[k.lower()] = v.strip()
    info["rustc_vv"] = "\n".join(vv_lines)
    if observed_cgroup_parent:
        info["podman_cgroup_parent"] = observed_cgroup_parent
    return info


def find_matching_host_cargo(expected_cargo_version: str, explicit: Path | None) -> Path:
    candidates: list[Path] = []
    if explicit is not None:
        candidates.append(explicit)
    else:
        rustup_home = Path(os.environ.get("RUSTUP_HOME", Path.home() / ".rustup"))
        toolchains = rustup_home / "toolchains"
        if toolchains.is_dir():
            for tc in sorted(toolchains.iterdir()):
                c = tc / "bin/cargo"
                if c.is_file():
                    candidates.append(c)
        which_cargo = shutil.which("cargo")
        if which_cargo:
            candidates.append(Path(which_cargo))

    seen_versions: list[str] = []
    for cand in candidates:
        if not cand.is_file():
            continue
        r = run_cmd([str(cand), "-V"])
        if r.returncode == 0:
            ver = r.stdout.strip()
            seen_versions.append(f"{cand}: {ver}")
            if ver == expected_cargo_version:
                return cand.resolve()
    raise RuntimeError(
        f"prerequisite gap: no host cargo binary matching pinned image '{expected_cargo_version}' "
        f"found for `mitibox rust prepare` (checked: {seen_versions}). Pass --cargo-bin <path>."
    )


def writable_budget_split(total_mib: int) -> dict[str, int]:
    run_mib = 2
    shm_mib = max(2, min(64, total_mib // 16))
    tmp_mib = max(4, min(256, total_mib // 8))
    persistent_mib = total_mib - (run_mib + shm_mib + tmp_mib)
    assert persistent_mib > 0
    return {
        "total_mib": total_mib,
        "persistent_mib": persistent_mib,
        "persistent_bytes": persistent_mib * 1024 * 1024,
        "tmp_mib": tmp_mib,
        "run_mib": run_mib,
        "shm_mib": shm_mib,
    }


def _validate_relative_symlink_in_tree(rel_path: Path, target: str) -> None:
    if not target or target.startswith("/") or "\x00" in target or "\\" in target:
        raise RuntimeError(
            f"export security check failed: forbidden symlink '{rel_path}' -> '{target}'"
        )
    depth = len(rel_path.parts) - 1
    for seg in target.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            depth -= 1
            if depth < 0:
                raise RuntimeError(
                    f"export security check failed: symlink '{rel_path}' -> '{target}' escapes export root"
                )
        else:
            depth += 1


def validate_export_tree(root: Path) -> None:
    """Validate an exported source tree has no escaping symlinks, special files, or linked edit target."""
    root_real = root.resolve()
    for cur_dir, dirs, files in os.walk(root, topdown=True, followlinks=False):
        cur_path = Path(cur_dir)
        for name in sorted(dirs) + sorted(files):
            entry = cur_path / name
            rel = entry.relative_to(root)
            st = os.lstat(entry)
            mode = st.st_mode
            if stat.S_ISLNK(mode):
                target = os.readlink(entry)
                _validate_relative_symlink_in_tree(rel, target)
                resolved = (entry.parent / target).resolve()
                try:
                    resolved.relative_to(root_real)
                except ValueError as exc:
                    raise RuntimeError(
                        f"export security check failed: symlink '{rel}' resolves outside export root ({resolved})"
                    ) from exc
            elif stat.S_ISDIR(mode) or stat.S_ISREG(mode):
                continue
            else:
                raise RuntimeError(
                    f"export security check failed: special file '{rel}' is not allowed in disposable export"
                )

    # Verify every ancestor component and the edit target itself are real (non-symlink) entries.
    cur = root
    for comp in EDIT_TARGET_REL.parts[:-1]:
        cur = cur / comp
        if not cur.exists():
            raise RuntimeError(f"Kithyard export '{root}' missing directory '{cur.relative_to(root)}'")
        st = os.lstat(cur)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise RuntimeError(
                f"export security check failed: edit ancestor '{cur.relative_to(root)}' must be a real directory, not a symlink"
            )
    target = root / EDIT_TARGET_REL
    if not target.exists():
        raise RuntimeError(f"Kithyard export '{root}' missing {EDIT_TARGET_REL}")
    st = os.lstat(target)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RuntimeError(
            f"export security check failed: edit target '{EDIT_TARGET_REL}' must be a regular file, not a symlink"
        )
    if st.st_nlink > 1:
        raise RuntimeError(
            f"export security check failed: edit target '{EDIT_TARGET_REL}' has hardlinks (nlink={st.st_nlink})"
        )


def compute_source_tree_sha256(root: Path) -> str:
    """Compute a deterministic SHA-256 over the full sanitized export tree."""
    records: list[tuple[str, str, str]] = []
    for cur_dir, dirs, files in os.walk(root, topdown=True, followlinks=False):
        dirs.sort()
        files.sort()
        cur_path = Path(cur_dir)
        for name in dirs:
            p = cur_path / name
            rel = p.relative_to(root).as_posix()
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                records.append((rel, "L", os.readlink(p)))
            else:
                records.append((rel, "D", ""))
        for name in files:
            p = cur_path / name
            rel = p.relative_to(root).as_posix()
            st = os.lstat(p)
            if stat.S_ISLNK(st.st_mode):
                records.append((rel, "L", os.readlink(p)))
            else:
                exec_bit = "1" if (st.st_mode & 0o111) else "0"
                records.append((rel, "F", f"{exec_bit}:{st.st_size}:{sha256_file(p)}"))
    records.sort()
    h = hashlib.sha256()
    for rel, kind, val in records:
        h.update(f"{kind}\0{rel}\0{val}\n".encode("utf-8"))
    return h.hexdigest()


def apply_source_edit(src_dir: Path, marker: str) -> dict[str, str]:
    """Safely edit EDIT_TARGET_REL strictly inside src_dir without following symlinks or mutating hardlinks."""
    cur = src_dir
    for comp in EDIT_TARGET_REL.parts[:-1]:
        cur = cur / comp
        st = os.lstat(cur)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise RuntimeError(f"refusing to edit through symlinked directory '{cur.relative_to(src_dir)}'")

    target = src_dir / EDIT_TARGET_REL
    st = os.lstat(target)
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise RuntimeError(f"refusing to edit symlink or non-regular file '{EDIT_TARGET_REL}'")
    if st.st_nlink > 1:
        raise RuntimeError(f"refusing to edit hardlinked file '{EDIT_TARGET_REL}' (nlink={st.st_nlink})")

    fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW)
    try:
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            text = fh.read()
    except BaseException:
        raise

    if EDIT_ANCHOR not in text:
        raise RuntimeError(f"edit anchor not found in {target}")
    replacement = f'about = "Manage tasks and agent runs in a Kithyard workspace {marker}"'
    new_text = text.replace(EDIT_ANCHOR, replacement, 1)
    assert new_text != text

    tmp_path = target.parent / f".{target.name}.bench-tmp-{os.getpid()}-{time.time_ns()}"
    wfd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, st.st_mode & 0o777)
    try:
        with os.fdopen(wfd, "w", encoding="utf-8") as wfh:
            wfh.write(new_text)
        os.replace(tmp_path, target)
    except BaseException:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise

    return {
        "file": str(EDIT_TARGET_REL),
        "old": EDIT_ANCHOR,
        "new": replacement,
    }


def check_export_and_strip_dot_cargo(export_dir: Path) -> dict[str, Any]:
    validate_export_tree(export_dir)
    if not (export_dir / "Cargo.toml").is_file() or not (export_dir / "Cargo.lock").is_file():
        raise RuntimeError(f"Kithyard export '{export_dir}' missing Cargo.toml or Cargo.lock")
    args_text = (export_dir / EDIT_TARGET_REL).read_text(encoding="utf-8")
    if EDIT_ANCHOR not in args_text:
        raise RuntimeError(f"Kithyard export '{export_dir}' missing expected anchor in {EDIT_TARGET_REL}")

    stripped_dot_cargo = False
    dot_cargo_contents = None
    dot_cargo = export_dir / ".cargo"
    if dot_cargo.exists() or dot_cargo.is_symlink():
        if dot_cargo.is_symlink():
            dot_cargo.unlink()
        else:
            cfg = dot_cargo / "config.toml"
            if cfg.is_file() and not cfg.is_symlink():
                dot_cargo_contents = cfg.read_text(encoding="utf-8", errors="replace").strip()
            remove_readonly_tree(dot_cargo)
        stripped_dot_cargo = True

    tree_sha256 = compute_source_tree_sha256(export_dir)
    return {
        "stripped_dot_cargo": stripped_dot_cargo,
        "stripped_dot_cargo_config": dot_cargo_contents,
        "cargo_lock_sha256": sha256_file(export_dir / "Cargo.lock"),
        "source_tree_sha256": tree_sha256,
        "locked_registry_crates": len(
            parse_locked_registry_packages((export_dir / "Cargo.lock").read_text(encoding="utf-8"))
        ),
    }


def export_kithyard_source(args: argparse.Namespace, dest_dir: Path) -> tuple[str, dict[str, Any]]:
    dest_dir.mkdir(parents=True, exist_ok=True)
    if args.kithyard_export:
        src = Path(args.kithyard_export).resolve()
        if src.is_dir():
            validate_export_tree(src)
            shutil.copytree(src, dest_dir, dirs_exist_ok=True, symlinks=True)
            meta = check_export_and_strip_dot_cargo(dest_dir)
            rev = args.kithyard_rev or f"dir-tree:{meta['source_tree_sha256']}"
            return rev, meta
        if src.is_file():
            run_cmd(["tar", "-xf", str(src), "-C", str(dest_dir)], check=True)
            meta = check_export_and_strip_dot_cargo(dest_dir)
            rev = args.kithyard_rev or f"tar:{sha256_file(src)}:{meta['source_tree_sha256'][:16]}"
            return rev, meta
        raise RuntimeError(f"prerequisite gap: --kithyard-export '{src}' does not exist")

    repo = Path(args.kithyard_repo).resolve()
    if not (repo / ".git").exists():
        raise RuntimeError(f"prerequisite gap: --kithyard-repo '{repo}' is not a Git repository")
    rev_spec = args.kithyard_rev or "HEAD"
    rev = run_cmd(
        ["git", "-C", str(repo), "rev-parse", "--verify", f"{rev_spec}^{{commit}}"],
        check=True,
    ).stdout.strip()
    tar_path = dest_dir.parent / "kithyard-export.tar"
    try:
        run_cmd(["git", "-C", str(repo), "archive", "--format=tar", "-o", str(tar_path), rev], check=True)
        run_cmd(["tar", "-xf", str(tar_path), "-C", str(dest_dir)], check=True)
    finally:
        if tar_path.exists():
            tar_path.unlink()

    meta = check_export_and_strip_dot_cargo(dest_dir)
    return rev, meta


def probe_reflink_support(work_dir: Path) -> bool:
    src = work_dir / ".reflink-probe-src"
    dst = work_dir / ".reflink-probe-dst"
    try:
        src.write_bytes(b"mitibox-reflink-probe\n" * 512)
        r = run_cmd(["cp", "--reflink=always", str(src), str(dst)])
        if r.returncode != 0 or not dst.is_file():
            return False
        return os.lstat(src).st_ino != os.lstat(dst).st_ino
    except OSError:
        return False
    finally:
        src.unlink(missing_ok=True)
        dst.unlink(missing_ok=True)


def check_fuse_device_accessible() -> bool:
    fuse = Path("/dev/fuse")
    return fuse.exists() and os.access(fuse, os.R_OK | os.W_OK)


def probe_host_facts(
    work_dir: Path,
    podman_bin: str,
    quotafs_bin: Path,
    bin_dir: Path,
    *,
    cpu_millicores: int,
    require_cow: bool,
    active_slice: str | None = None,
) -> dict[str, Any]:
    affinity = len(os.sched_getaffinity(0))
    uname = run_cmd(["uname", "-srmo"], check=True).stdout.strip()
    cpu_model = None
    try:
        for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
            if line.startswith("model name"):
                cpu_model = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    df_out = run_cmd(["df", "-T", "-B1", str(work_dir)], check=True).stdout.splitlines()[-1].split()
    fs_type = df_out[1]
    avail_bytes = int(df_out[4])

    podman_ver = run_cmd([podman_bin, "--version"], check=True).stdout.strip()
    podman_info_raw = run_cmd(
        [podman_bin, "info", "--format", "{{.Store.GraphDriverName}} {{.Host.CgroupsVersion}} {{.Host.Security.Rootless}}"],
        check=True,
    ).stdout.strip()
    parts = podman_info_raw.split()
    if len(parts) != 3:
        raise RuntimeError(f"prerequisite gap: unexpected podman info output: {podman_info_raw!r}")
    graph_driver, cgroups_version, rootless_str = parts
    if cgroups_version != "v2":
        raise RuntimeError(
            f"prerequisite gap: rootless cgroup v2 is required for hard CPU/memory/PID caps (detected cgroups={cgroups_version!r})"
        )
    if rootless_str.lower() != "true":
        raise RuntimeError(
            f"prerequisite gap: rootless Podman is required (detected rootless={rootless_str!r})"
        )
    if not check_fuse_device_accessible():
        raise RuntimeError("prerequisite gap: /dev/fuse is missing or inaccessible for mitibox-quotafs")

    aggregate_cgroup_cap = probe_single_slice_cgroup_cap(cpu_millicores, active_slice=active_slice)

    bins = {}
    for bname in ("mitibox", "mitiboxd", "mitibox-quotafs"):
        bp = bin_dir / bname
        if not bp.is_file() or not os.access(bp, os.X_OK):
            raise RuntimeError(
                f"prerequisite gap: missing executable binary '{bp}' "
                "(build under a <=4-CPU cap; see docs/rust-benchmark.md)"
            )
        bins[bname] = {"path": str(bp), "sha256": sha256_file(bp)}

    fuse_probe_dir = work_dir / "fuse-probe"
    fuse_probe_dir.mkdir(mode=0o700, exist_ok=True)
    fuse_r = run_cmd([podman_bin, "unshare", str(quotafs_bin), "--probe", "--probe-dir", str(fuse_probe_dir)])
    shutil.rmtree(fuse_probe_dir, ignore_errors=True)
    if fuse_r.returncode != 0:
        raise RuntimeError(f"prerequisite gap: mitibox-quotafs FUSE probe failed: {fuse_r.stderr.strip()}")

    reflink_ok = probe_reflink_support(work_dir)
    ovl_probe_dir = work_dir / "ovl-probe"
    ovl_probe_dir.mkdir(mode=0o700, exist_ok=True)
    ovl_r = run_cmd([podman_bin, "unshare", str(quotafs_bin), "--probe-overlay", "--probe-dir", str(ovl_probe_dir)])
    shutil.rmtree(ovl_probe_dir, ignore_errors=True)
    overlay_ok = ovl_r.returncode == 0
    selected_cow = "reflink" if reflink_ok else ("kernel_overlay" if overlay_ok else None)
    if require_cow and selected_cow is None:
        raise RuntimeError(
            f"prerequisite gap: CoW modes require reflink or kernel overlayfs on backing filesystem '{fs_type}', "
            f"but both probes failed (overlay stderr: {ovl_r.stderr.strip()})"
        )

    mitibox_rev = run_cmd(["git", "-C", str(repo_root()), "rev-parse", "HEAD"]).stdout.strip()
    mitibox_dirty = bool(run_cmd(["git", "-C", str(repo_root()), "status", "--porcelain"]).stdout.strip())

    return {
        "timestamp_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "uname": uname,
        "cpu_model": cpu_model,
        "host_logical_cpus": affinity,
        "backing_filesystem": fs_type,
        "work_dir_available_bytes": avail_bytes,
        "podman_bin": podman_bin,
        "podman_version": podman_ver,
        "podman_info": {
            "graph_driver": graph_driver,
            "cgroups_version": cgroups_version,
            "rootless": True,
        },
        "aggregate_cgroup_cpu_cap": aggregate_cgroup_cap,
        "fuse_probe_ok": True,
        "cow_capabilities": {
            "reflink": reflink_ok,
            "kernel_overlay": overlay_ok,
            "selected": selected_cow,
        },
        "mitibox_revision": mitibox_rev,
        "mitibox_dirty": mitibox_dirty,
        "mitibox_bin_dir": str(bin_dir),
        "mitibox_binaries": bins,
    }


def validate_schedule(
    modes: list[str],
    *,
    trials: int,
    control_trials: int,
    invalidating_trials: int,
    skip_independence: bool,
) -> dict[str, Any]:
    """Validate mode subset and trial schedule before starting the daemon or doing any seeding."""
    if not modes:
        raise ValueError("--modes must select at least one mode")
    seen: set[str] = set()
    for m in modes:
        if m not in ALL_MODES:
            raise ValueError(f"unknown mode '{m}'; valid modes: {', '.join(ALL_MODES)}")
        if m in seen:
            raise ValueError(f"duplicate mode '{m}' in --modes")
        seen.add(m)

    if trials < 0 or control_trials < 0 or invalidating_trials < 0:
        raise ValueError("--trials, --control-trials, and --invalidating-trials must be >= 0")

    if not skip_independence and not {"warm-seed", "compiler-cache"}.issubset(seen):
        raise ValueError(
            "two-candidate independence requires 'warm-seed' and 'compiler-cache' stores; "
            "include both in --modes or pass --skip-independence"
        )

    edit_runs = len(modes) * trials
    control_runs = sum(
        (1 if m in ("cold-private", "dep-only") else control_trials)
        for m in modes
    ) if control_trials > 0 else 0
    inv_modes = [m for m in modes if m != "cold-private"]
    invalidating_runs = len(inv_modes) * invalidating_trials
    indep_runs = 0 if skip_independence else 1

    if invalidating_trials > 0 and not inv_modes:
        raise ValueError("--invalidating-trials > 0 has no eligible modes when only 'cold-private' is selected")
    if edit_runs + control_runs + invalidating_runs + indep_runs == 0:
        raise ValueError(
            "schedule executes zero trials and skips independence; "
            "select at least one trial or enable independence"
        )

    needs_cc = any(m in ("compiler-cache", "combined") for m in modes) or (not skip_independence)
    needs_ws = any(m in ("warm-seed", "combined") for m in modes) or (not skip_independence)
    needs_wp = "warm-private" in modes
    needs_bundle = any(m != "cold-private" for m in modes) or needs_cc or needs_ws

    return {
        "modes": modes,
        "inv_modes": inv_modes,
        "needs_bundle": needs_bundle,
        "needs_cc": needs_cc,
        "needs_ws": needs_ws,
        "needs_wp": needs_wp,
        "run_independence": not skip_independence,
        "planned_trial_count": edit_runs + control_runs + invalidating_runs,
    }


class BenchmarkRunner:
    def __init__(self, args: argparse.Namespace) -> None:
        self.args = args
        self.bin_dir = Path(args.mitibox_bin_dir).resolve()
        self.mitibox = self.bin_dir / "mitibox"
        self.mitiboxd = self.bin_dir / "mitiboxd"
        self.quotafs = self.bin_dir / "mitibox-quotafs"
        self.podman = resolve_podman_bin(args.podman_bin)
        self.cpu_affinity = len(os.sched_getaffinity(0))

        self.cpu_millicores = args.cpu_millicores
        self.active_slice = os.environ.get("MITIBOX_BENCH_ACTIVE_SLICE") or None
        self.bench_run_id = (
            os.environ.get("MITIBOX_BENCH_RUN_ID")
            or f"mbxbench_{os.getpid()}_{secrets.token_hex(6)}"
        )

        self.schedule = validate_schedule(
            [m.strip() for m in args.modes.split(",") if m.strip()],
            trials=args.trials,
            control_trials=args.control_trials,
            invalidating_trials=args.invalidating_trials,
            skip_independence=args.skip_independence,
        )

        self.cargo_args = [
            "build",
            "-j",
            str(args.jobs),
            "--offline",
            "--locked",
            "-p",
            "kithyard-cli",
            "-p",
            "kithyard-daemon",
            "--bin",
            "kithyard",
            "--bin",
            "kithyard-daemon",
        ]

        # Short /tmp root tagged with invocation identity so Unix sockets stay strictly under Linux SUN_LEN (108 bytes).
        self.work_dir = Path(tempfile.mkdtemp(prefix=f"mbx-{self.bench_run_id[-8:]}-"))
        os.chmod(self.work_dir, 0o700)
        self.tmp_dir = self.work_dir / "tmp"
        self.tmp_dir.mkdir(mode=0o700)
        self.state_dir = self.work_dir / "s"
        self.state_dir.mkdir(mode=0o700)
        self.sock = self.work_dir / "d.sock"
        self.daemon: subprocess.Popen[Any] | None = None
        self.daemon_log_fh: Any | None = None

        self.cold_name_prefix = f"mbx-bench-cold-{self.bench_run_id}-"
        self.probe_name_prefix = f"mbx-bench-probe-{self.bench_run_id}-"
        self.preexisting_container_ids: set[str] = self._list_all_container_ids()
        self.created_env_ids: set[str] = set()
        self.active_env_ids: list[str] = []
        self.active_cold_containers: list[str] = []
        self.active_cold_quotafs_pids: list[tuple[int, Path, subprocess.Popen[Any] | None]] = []
        self.active_child_procs: list[subprocess.Popen[Any]] = []

        self.rust_image = ""
        self.rust_image_id = ""
        self.node_image = ""
        self.node_image_id = ""
        self.toolchain_info: dict[str, Any] = {}
        self.host_cargo_bin: Path | None = None

        self.kithyard_rev = ""
        self.export_base = self.work_dir / "src-base"
        self.export_edit_a = self.work_dir / "src-edit-a"
        self.export_edit_b = self.work_dir / "src-edit-b"
        self.local_registry = self.work_dir / "local-reg"
        self.bundle_id: str | None = None
        self.seed_id: str | None = None
        self.warm_private_env_id: str | None = None
        self.warm_private_dirty = False
        self.clean_refs: dict[str, dict[str, str]] = {}

        self.out_dir = Path(args.output_dir).resolve() if args.output_dir else None
        self.trial_seq = 0
        self.trials: list[dict[str, Any]] = []
        self.seeds_meta: dict[str, Any] = {}

    def subproc_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["TMPDIR"] = str(self.tmp_dir)
        env["MITIBOX_BENCH_RUN_ID"] = self.bench_run_id
        if self.active_slice:
            env["MITIBOX_PODMAN_CGROUP_PARENT"] = self.active_slice
        return env

    def _list_all_containers(self, *, check: bool = False) -> list[tuple[str, str, str, dict[str, str]]]:
        r = run_cmd(
            [self.podman, "ps", "-a", "--no-trunc", "--format", "{{.ID}}\t{{.Names}}\t{{.State}}\t{{.Labels}}"],
            check=check,
        )
        if r.returncode != 0:
            return []
        rows: list[tuple[str, str, str, dict[str, str]]] = []
        for line in r.stdout.splitlines():
            if not line.strip():
                continue
            parts = line.split("\t")
            cid = parts[0].strip()
            cname = parts[1].strip() if len(parts) > 1 else ""
            cstate = parts[2].strip() if len(parts) > 2 else ""
            labels = parse_podman_labels(parts[3] if len(parts) > 3 else "")
            rows.append((cid, cname, cstate, labels))
        return rows

    def _list_all_container_ids(self) -> set[str]:
        r = run_cmd([self.podman, "ps", "-a", "--no-trunc", "--format", "{{.ID}}"])
        if r.returncode != 0:
            return set()
        return {ln.strip() for ln in r.stdout.splitlines() if ln.strip()}

    def _is_invocation_container(self, cid: str, cname: str, cstate: str, labels: dict[str, str]) -> bool:
        """Return True ONLY for containers positively identified as belonging to this invocation.

        Never treats unrelated containers, generic producer/seed names, another run's bench_run_id,
        or newly observed unlabeled containers as owned by this invocation.
        """
        if cid in self.preexisting_container_ids:
            return False
        run_id = labels.get("mitibox.bench_run_id")
        if run_id is not None:
            return run_id == self.bench_run_id
        if cname.startswith(self.cold_name_prefix) or cname.startswith(self.probe_name_prefix):
            return True
        env_id = labels.get("mitibox.env_id")
        if env_id is not None and (env_id in self.created_env_ids or env_id in self.active_env_ids):
            return True
        return False

    def terminate_in_flight_children(self) -> None:
        for p in list(self.active_child_procs):
            if p.poll() is None:
                try:
                    p.terminate()
                except OSError:
                    pass

    def _is_mountpoint_present(self, needle: Path) -> bool:
        r = run_cmd([self.podman, "unshare", "cat", "/proc/self/mountinfo"])
        if r.returncode != 0:
            raise RuntimeError(f"failed to inspect mountinfo during teardown verification: {r.stderr.strip()}")
        return str(needle) in r.stdout

    def assert_no_leaked_resources(self, *, allowed_stopped_env_ids: set[str] | None = None) -> None:
        """Fail closed if any container or mount positively owned by this invocation leaked."""
        allowed = allowed_stopped_env_ids or set()
        leaked_containers: list[str] = []
        for cid, cname, cstate, labels in self._list_all_containers(check=True):
            if not self._is_invocation_container(cid, cname, cstate, labels):
                continue
            env_id = labels.get("mitibox.env_id")
            if env_id is not None and env_id in allowed:
                if cstate.lower() in ("running", "created", "paused", "restarting"):
                    leaked_containers.append(f"{cid[:12]} ({cname}, state={cstate}, env={env_id} expected stopped)")
                continue
            producer = labels.get("mitibox.producer")
            extra = f", producer={producer}" if producer else (f", env={env_id}" if env_id else "")
            leaked_containers.append(f"{cid[:12]} ({cname}, state={cstate}{extra})")

        if leaked_containers:
            raise RuntimeError(f"leaked benchmark container(s) detected: {', '.join(leaked_containers)}")

        # Also verify no leaked FUSE/overlay mounts remain under work_dir.
        mi = run_cmd([self.podman, "unshare", "cat", "/proc/self/mountinfo"], check=True)
        leaked_mounts = [
            ln.strip() for ln in mi.stdout.splitlines() if str(self.work_dir) in ln
        ]
        if leaked_mounts:
            raise RuntimeError(f"leaked benchmark mount(s) under {self.work_dir}: {leaked_mounts[:5]}")

    def _remove_cold_container_and_mount(
        self,
        cname: str | None,
        qpid: int | None,
        qproc: subprocess.Popen[Any] | None,
        mnt: Path | None,
        cold_dir: Path | None,
    ) -> list[str]:
        errors: list[str] = []
        if cname is not None:
            rm_r = run_cmd([self.podman, "rm", "-f", cname])
            if rm_r.returncode != 0:
                # Confirm whether container actually disappeared or genuinely failed to remove.
                chk = run_cmd([self.podman, "ps", "-a", "--filter", f"name=^{cname}$", "--format", "{{.ID}}"])
                if chk.returncode != 0 or chk.stdout.strip():
                    errors.append(f"podman rm -f {cname} failed (rc={rm_r.returncode}): {rm_r.stderr.strip()}")
                else:
                    if cname in self.active_cold_containers:
                        self.active_cold_containers.remove(cname)
            else:
                if cname in self.active_cold_containers:
                    self.active_cold_containers.remove(cname)

        if qpid is not None:
            try:
                os.kill(qpid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            except OSError as exc:
                errors.append(f"failed to SIGTERM quotafs pid {qpid}: {exc}")
        if qproc is not None:
            try:
                qproc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                qproc.kill()
                qproc.wait(timeout=5)
        if mnt is not None:
            try:
                if self._is_mountpoint_present(mnt):
                    um = run_cmd([self.podman, "unshare", "fusermount3", "-u", str(mnt)])
                    if um.returncode != 0 or self._is_mountpoint_present(mnt):
                        errors.append(f"failed to unmount {mnt} (rc={um.returncode}): {um.stderr.strip()}")
                if not errors and qpid is not None:
                    self.active_cold_quotafs_pids = [x for x in self.active_cold_quotafs_pids if x[0] != qpid]
            except Exception as exc:
                errors.append(str(exc))

        if cold_dir is not None and not errors:
            try:
                remove_readonly_tree(cold_dir)
            except Exception as exc:
                errors.append(f"failed to remove cold scratch dir {cold_dir}: {exc}")
        return errors

    def _stop_and_delete_env(self, env_id: str) -> list[str]:
        errors: list[str] = []
        st = run_cmd([str(self.mitibox), "--socket", str(self.sock), "env", "stop", env_id])
        if st.returncode != 0:
            # Stopping an already-stopped env may return InvalidStateTransition; verify via inspect.
            insp = run_cmd([str(self.mitibox), "--socket", str(self.sock), "--json", "env", "inspect", env_id])
            state = None
            if insp.returncode == 0:
                try:
                    state = json.loads(insp.stdout).get("state")
                except Exception:
                    state = None
            if state != "stopped":
                errors.append(f"env stop {env_id} failed (rc={st.returncode}, state={state}): {st.stderr.strip()}")

        dl = run_cmd([str(self.mitibox), "--socket", str(self.sock), "env", "delete", env_id, "--confirm", env_id])
        if dl.returncode != 0:
            errors.append(f"env delete {env_id} failed (rc={dl.returncode}): {dl.stderr.strip()}")
        else:
            if env_id in self.active_env_ids:
                self.active_env_ids.remove(env_id)
        return errors

    def _force_remove_remaining_invocation_containers(self) -> list[str]:
        """Actively remove any remaining invocation containers (cold, daemon-owned, probes, and BOTH producers)."""
        errors: list[str] = []
        try:
            rows = self._list_all_containers(check=True)
        except Exception as exc:
            return [f"failed to list containers for invocation cleanup: {exc}"]

        for cid, cname, cstate, labels in rows:
            if not self._is_invocation_container(cid, cname, cstate, labels):
                continue
            target = cid or cname
            rm_r = run_cmd([self.podman, "rm", "-f", target])
            if rm_r.returncode != 0:
                chk = run_cmd([self.podman, "ps", "-a", "--no-trunc", "--filter", f"id={cid}", "--format", "{{.ID}}"])
                if chk.returncode != 0 or chk.stdout.strip():
                    errors.append(
                        f"failed to remove invocation container {cid[:12]} ({cname}, state={cstate}, rc={rm_r.returncode}): {rm_r.stderr.strip()}"
                    )
        return errors

    def cleanup(self) -> None:
        """Fail-closed cleanup of all invocation containers (including producers), mounts, daemon, and scratch directory."""
        errors: list[str] = []

        self.terminate_in_flight_children()
        for p in list(self.active_child_procs):
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                try:
                    p.kill()
                    p.wait(timeout=5)
                except OSError:
                    pass
            except OSError:
                pass
        self.active_child_procs.clear()

        for cname in list(self.active_cold_containers):
            errors.extend(self._remove_cold_container_and_mount(cname, None, None, None, None))
        for qpid, mnt, qproc in list(self.active_cold_quotafs_pids):
            errors.extend(self._remove_cold_container_and_mount(None, qpid, qproc, mnt, None))

        if self.sock.exists():
            for eid in list(self.active_env_ids):
                errors.extend(self._stop_and_delete_env(eid))
        elif self.active_env_ids:
            errors.append(f"daemon socket missing while active environments remained: {self.active_env_ids}")

        # Actively force-remove any remaining producer (compiler_cache / warm_seed), probe, or orphaned containers.
        errors.extend(self._force_remove_remaining_invocation_containers())

        if self.daemon is not None:
            if self.daemon.poll() is None:
                self.daemon.terminate()
                try:
                    self.daemon.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    self.daemon.kill()
                    self.daemon.wait(timeout=5)
            self.daemon = None
        if self.daemon_log_fh is not None:
            self.daemon_log_fh.close()
            self.daemon_log_fh = None

        # Attempt to unmount any leftover FUSE/overlay mount under work_dir (e.g. interrupted warm-seed producer).
        mi = run_cmd([self.podman, "unshare", "cat", "/proc/self/mountinfo"])
        if mi.returncode == 0:
            mountpoints: list[str] = []
            for ln in mi.stdout.splitlines():
                if str(self.work_dir) in ln:
                    flds = ln.split()
                    if len(flds) >= 5:
                        mountpoints.append(flds[4])
            for mp in sorted(set(mountpoints), key=len, reverse=True):
                um = run_cmd([self.podman, "unshare", "fusermount3", "-u", mp])
                if um.returncode != 0:
                    run_cmd([self.podman, "unshare", "umount", "-l", mp])

        try:
            self.assert_no_leaked_resources()
        except Exception as exc:
            errors.append(str(exc))

        if not errors:
            try:
                remove_readonly_tree(self.work_dir)
            except Exception as exc:
                errors.append(f"failed to remove disposable work_dir {self.work_dir}: {exc}")

        if errors:
            raise RuntimeError("teardown failed:\n  - " + "\n  - ".join(errors))

    def start_daemon(self) -> None:
        log_path = (self.out_dir / "daemon.log") if self.out_dir else (self.work_dir / "daemon.log")
        log_path.parent.mkdir(parents=True, exist_ok=True)
        self.daemon_log_fh = log_path.open("w", encoding="utf-8")
        daemon_cmd = [
            str(self.mitiboxd),
            "--socket", str(self.sock),
            "--state-dir", str(self.state_dir),
            "--image", self.node_image,
            "--podman-bin", self.podman,
            "--rust-image", self.rust_image,
            "--rust-trust-boundary", TRUST_BOUNDARY,
            "--rust-allow-project", PROJECT_ID,
            "--rust-compiler-cache",
            "--rust-cache-max-mib", str(self.args.cache_max_mib),
            "--rust-cache-project-max-mib", str(self.args.cache_max_mib),
            "--max-running-envs", "1",
            "--max-total-cpu-millicores", str(self.cpu_millicores),
            "--max-total-memory-mib", str(self.args.memory_mib + 2048),
            "--max-total-pids", str(self.args.pids_max),
            "--max-total-writable-disk-mib", str(self.args.writable_disk_mib * 2),
            "--quotafs-bin", str(self.quotafs),
        ]
        self.daemon = subprocess.Popen(
            daemon_cmd,
            env=self.subproc_env(),
            stdout=self.daemon_log_fh,
            stderr=subprocess.STDOUT,
        )
        for _ in range(150):
            if self.sock.exists():
                r = run_cmd([str(self.mitibox), "--socket", str(self.sock), "--json", "status"])
                if r.returncode == 0:
                    return
            if self.daemon.poll() is not None:
                break
            time.sleep(0.2)
        raise RuntimeError(f"mitiboxd failed to start; see {log_path}")

    def mitibox_json(self, args: list[str]) -> dict[str, Any] | list[Any]:
        r = run_cmd([str(self.mitibox), "--socket", str(self.sock), "--json", *args], check=True)
        return json.loads(r.stdout)

    def container_id_for_env(self, env_id: str) -> str:
        r = run_cmd(
            [self.podman, "ps", "--filter", f"label=mitibox.env_id={env_id}", "--format", "{{.ID}}"],
            check=True,
        )
        cid = r.stdout.strip()
        if not cid:
            raise RuntimeError(f"no running container found for env_id={env_id}")
        return cid

    def verify_binaries_in_container(self, cid: str, variant: str) -> dict[str, Any]:
        ver_cli = run_cmd(
            [self.podman, "exec", cid, "/data/cargo-target/debug/kithyard", "--version"],
            check=True,
        ).stdout.strip()
        ver_dmn = run_cmd(
            [self.podman, "exec", cid, "/data/cargo-target/debug/kithyard-daemon", "--version"],
            check=True,
        ).stdout.strip()
        help_cli = run_cmd(
            [self.podman, "exec", cid, "/data/cargo-target/debug/kithyard", "--help"],
            check=True,
        ).stdout
        sha_cli = run_cmd(
            [self.podman, "exec", cid, "sha256sum", "/data/cargo-target/debug/kithyard"],
            check=True,
        ).stdout.split()[0]
        sha_dmn = run_cmd(
            [self.podman, "exec", cid, "sha256sum", "/data/cargo-target/debug/kithyard-daemon"],
            check=True,
        ).stdout.split()[0]
        help_line1 = help_cli.splitlines()[0] if help_cli else ""

        if variant == "unchanged":
            assert EDIT_A_MARKER not in help_cli and EDIT_B_MARKER not in help_cli, (
                f"unchanged build unexpectedly contained edit marker: {help_line1!r}"
            )
        elif variant in ("edit-a", "invalidating"):
            assert EDIT_A_MARKER in help_cli, f"edit-a build missing marker in --help: {help_line1!r}"
        elif variant == "edit-b":
            assert EDIT_B_MARKER in help_cli, f"edit-b build missing marker in --help: {help_line1!r}"

        ref_key = "edit-a" if variant == "invalidating" else variant
        matches_ref: bool | None = None
        if ref_key in self.clean_refs:
            ref = self.clean_refs[ref_key]
            matches_ref = (
                help_cli == ref["help_cli"]
                and ver_cli == ref["ver_cli"]
                and ver_dmn == ref["ver_dmn"]
            )
            if not matches_ref:
                raise RuntimeError(
                    f"output verification failed for variant={variant}: "
                    f"got line1={help_line1!r} vs ref={ref['help_line1']!r}"
                )

        return {
            "kithyard_version": ver_cli,
            "daemon_version": ver_dmn,
            "help_line1": help_line1,
            "help_sha256": hashlib.sha256(help_cli.encode("utf-8")).hexdigest(),
            "kithyard_bin_sha256": sha_cli,
            "daemon_bin_sha256": sha_dmn,
            "matches_clean_reference": matches_ref,
            "_raw_help_cli": help_cli,
        }

    def read_timings_from_container(self, cid: str, build_wall_s: float) -> dict[str, Any]:
        r = run_cmd([self.podman, "exec", cid, "cat", "/data/cargo-target/cargo-timings/cargo-timing.html"])
        if r.returncode != 0:
            return parse_cargo_timings_html(
                None,
                build_wall_s,
                read_error=f"failed to read cargo-timing.html (rc={r.returncode}): {r.stderr.strip()}",
            )
        return parse_cargo_timings_html(r.stdout, build_wall_s)

    def _allowed_stopped_envs(self, extra: set[str] | None = None) -> set[str]:
        allowed = set(extra or set())
        if self.warm_private_env_id is not None:
            allowed.add(self.warm_private_env_id)
        return allowed

    def ensure_clean_reference(self, variant: str) -> None:
        """Establish a clean empty-target reference before running cached/warm trials for variant."""
        ref_key = "edit-a" if variant == "invalidating" else variant
        if ref_key in self.clean_refs:
            return
        src = {
            "unchanged": self.export_base,
            "edit-a": self.export_edit_a,
            "edit-b": self.export_edit_b,
        }[ref_key]
        print(f"[bench] Establishing clean reference for '{ref_key}' before comparisons...", flush=True)
        if self.bundle_id is not None:
            self.run_fresh_mitibox_trial("dep-only", 0, ref_key, src, None, record_as_clean_ref=True)
        else:
            self.run_cold_private_trial(0, ref_key, src, None, record_as_clean_ref=True)
        assert ref_key in self.clean_refs, f"failed to record clean reference for {ref_key}"

    def run_cold_private_trial(
        self,
        trial_idx: int,
        variant: str,
        src_dir: Path,
        rustflags: str | None,
        *,
        record_as_clean_ref: bool = True,
    ) -> dict[str, Any]:
        self.trial_seq += 1
        tag = f"t{self.trial_seq:02d}_cold-private_{variant}_r{trial_idx}"
        cold_dir = self.work_dir / f"cold-{self.trial_seq}"
        backing = cold_dir / "backing"
        mnt = cold_dir / "mnt"
        dot_cargo = cold_dir / "dot-cargo"
        pid_file = cold_dir / "quotafs.pid"
        cname = f"{self.cold_name_prefix}{self.trial_seq}"

        for d in (backing / "home/.cargo", backing / "data/cargo-target", mnt, dot_cargo):
            d.mkdir(parents=True, exist_ok=True)
        os.chmod(cold_dir, 0o700)

        cfg_text = (
            "[net]\noffline = true\n\n"
            "[source.crates-io]\nreplace-with = \"bench-local-registry\"\n\n"
            "[source.bench-local-registry]\nlocal-registry = \"/mitibox/rust/local-registry\"\n"
        )
        (dot_cargo / "config.toml").write_text(cfg_text, encoding="utf-8")
        os.chmod(dot_cargo / "config.toml", 0o400)
        os.chmod(dot_cargo, 0o500)

        split = writable_budget_split(self.args.writable_disk_mib)
        cpu_quota = self.cpu_millicores * 100
        qproc: subprocess.Popen[str] | None = None
        qpid: int | None = None
        teardown_errors: list[str] = []

        t_setup0 = time.monotonic()
        try:
            shutil.copytree(src_dir, backing / "project", symlinks=True)
            qcmd = [
                self.podman, "unshare", str(self.quotafs),
                "--backing", str(backing),
                "--mountpoint", str(mnt),
                "--budget-bytes", str(split["persistent_bytes"]),
                "--persist",
                "--pid-file", str(pid_file),
            ]
            qproc = subprocess.Popen(
                qcmd,
                env=self.subproc_env(),
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                start_new_session=True,
            )
            assert qproc.stdout is not None
            ready_line = qproc.stdout.readline().strip()
            if ready_line != "READY":
                err_txt = qproc.stderr.read() if qproc.stderr else ""
                raise RuntimeError(f"cold-private mitibox-quotafs failed to start: ready={ready_line!r} stderr={err_txt}")
            meta = json.loads(pid_file.read_text(encoding="utf-8"))
            qpid = int(meta["pid"])
            self.active_cold_quotafs_pids.append((qpid, mnt, qproc))

            create_cmd = [
                self.podman, "create",
                "--name", cname,
                "--label", "mitibox.managed=true",
                "--label", "mitibox.producer=cold_private",
                "--label", f"mitibox.bench_run_id={self.bench_run_id}",
            ]
            if self.active_slice:
                create_cmd += ["--cgroup-parent", self.active_slice]
            create_cmd += [
                "--pull=never",
                "--network=none",
                "--pid=private",
                "--ipc=private",
                "--uts=private",
                "--hostname=mitibox-cold-bench",
                "--init",
                "--userns=keep-id:uid=1000,gid=1000",
                "--user=1000:1000",
                "--cap-drop=ALL",
                "--security-opt=no-new-privileges:true",
                "--read-only",
                "--read-only-tmpfs=false",
                "--tmpfs", f"/tmp:rw,nosuid,nodev,mode=1777,size={split['tmp_mib']}m",
                "--tmpfs", f"/run:rw,nosuid,nodev,size={split['run_mib']}m",
                "--tmpfs", f"/dev/shm:rw,nosuid,nodev,size={split['shm_mib']}m",
                "--cpu-period=100000",
                "--cpu-quota", str(cpu_quota),
                "--memory", f"{self.args.memory_mib}m",
                "--memory-swap", f"{self.args.memory_mib}m",
                "--pids-limit", str(self.args.pids_max),
                "--mount", f"type=bind,src={mnt / 'project'},dst=/workspace,rw=true",
                "--mount", f"type=bind,src={mnt / 'home'},dst=/home/mitibox,rw=true",
                "--mount", f"type=bind,src={mnt / 'data'},dst=/data,rw=true",
                "--mount", f"type=bind,src={dot_cargo},dst=/.cargo,ro=true",
                "--mount", f"type=bind,src={self.local_registry},dst=/mitibox/rust/local-registry,ro=true",
                "--workdir=/workspace",
                self.rust_image_id,
                "/bin/sh", "-c", "trap 'exit 0' TERM INT; while true; do sleep 3600 & wait $!; done",
            ]
            run_cmd(create_cmd, check=True)
            self.active_cold_containers.append(cname)
            run_cmd([self.podman, "start", cname], check=True)
            setup_s = time.monotonic() - t_setup0

            exec_cmd = [self.podman, "exec"]
            if rustflags is not None:
                exec_cmd += ["-e", f"RUSTFLAGS={rustflags}"]
            exec_cmd += [cname, "cargo", *self.cargo_args, "--timings"]

            proc, build_s, samples = run_cmd_sampled(
                exec_cmd,
                cpu_affinity=self.cpu_affinity,
                active_procs=self.active_child_procs,
            )
            if self.out_dir:
                (self.out_dir / "logs" / f"{tag}.stderr").parent.mkdir(parents=True, exist_ok=True)
                (self.out_dir / "logs" / f"{tag}.stderr").write_text(proc.stderr, encoding="utf-8")
            if proc.returncode != 0:
                raise RuntimeError(f"{tag} build failed (rc={proc.returncode}):\n{proc.stderr[-3000:]}")

            t_ver0 = time.monotonic()
            timings = self.read_timings_from_container(cname, build_s)
            verify = self.verify_binaries_in_container(cname, variant)
            if record_as_clean_ref and variant in ("unchanged", "edit-a", "edit-b") and variant not in self.clean_refs:
                self.clean_refs[variant] = {
                    "help_cli": verify["_raw_help_cli"],
                    "help_line1": verify["help_line1"],
                    "ver_cli": verify["kithyard_version"],
                    "ver_dmn": verify["daemon_version"],
                    "source_tag": tag,
                }
                verify["matches_clean_reference"] = True
            verify.pop("_raw_help_cli", None)
            verify_s = time.monotonic() - t_ver0

            disk_home = measure_tree_dedup(backing / "home")
            disk_target = measure_tree_dedup(backing / "data/cargo-target")
            disk_project = measure_tree_dedup(backing / "project")
            disk_total = measure_tree_dedup(backing)
            disk_stats = {
                "accounting_mode": "private_backing_exact",
                "is_overlay": False,
                "cow_mechanism": None,
                "home": disk_home,
                "target": disk_target,
                "project": disk_project,
                "total": disk_total,
                "exclusive_allocated_bytes": disk_total["allocated_bytes"],
            }
        finally:
            t_td0 = time.monotonic()
            teardown_errors = self._remove_cold_container_and_mount(cname, qpid, qproc, mnt, cold_dir)
            teardown_s = time.monotonic() - t_td0

        if teardown_errors:
            raise RuntimeError(f"{tag} teardown failed: {'; '.join(teardown_errors)}")
        self.assert_no_leaked_resources(allowed_stopped_env_ids=self._allowed_stopped_envs())

        loads = [s["load_per_cpu"] for s in samples]
        return {
            "seq": self.trial_seq,
            "tag": tag,
            "mode": "cold-private",
            "variant": variant,
            "trial": trial_idx,
            "rustflags": rustflags,
            "phases_s": {
                "create_s": round(setup_s, 4),
                "start_s": 0.0,
                "setup_s": round(setup_s, 4),
                "restore_s": 0.0,
                "build_s": round(build_s, 4),
                "verify_s": round(verify_s, 4),
                "teardown_s": round(teardown_s, 4),
                "fresh_task_e2e_s": round(setup_s + build_s, 4),
                "full_lifecycle_e2e_s": round(setup_s + build_s + verify_s + teardown_s, 4),
            },
            "timings": timings,
            "disk_private": disk_stats,
            "diagnostics": {
                "dependency_reuse": None,
                "compiler_cache": None,
                "warm_seed": None,
                "cargo_compiling_lines": sum(1 for ln in proc.stderr.splitlines() if ln.lstrip().startswith("Compiling ")),
            },
            "verify": verify,
            "host_load": {
                "start": loads[0],
                "end": loads[-1],
                "max": max(loads),
                "samples": samples,
            },
        }

    def run_fresh_mitibox_trial(
        self,
        mode: str,
        trial_idx: int,
        variant: str,
        src_dir: Path,
        rustflags: str | None,
        *,
        record_as_clean_ref: bool = False,
    ) -> dict[str, Any]:
        assert mode in ("dep-only", "compiler-cache", "warm-seed", "combined")
        assert self.bundle_id is not None
        self.trial_seq += 1
        tag = f"t{self.trial_seq:02d}_{mode}_{variant}_r{trial_idx}"

        use_cc = mode in ("compiler-cache", "combined")
        use_ws = mode in ("warm-seed", "combined")

        create_cmd = [
            "env", "create",
            "--from-dir", str(src_dir),
            "--name", f"b-{self.trial_seq}-{mode[:4]}",
            "--profile", "rust-shell",
            "--project", PROJECT_ID,
            "--trust-boundary", TRUST_BOUNDARY,
            "--rust-bundle", self.bundle_id,
            "--cpu-millicores", str(self.cpu_millicores),
            "--memory-mib", str(self.args.memory_mib),
            "--pids-max", str(self.args.pids_max),
            "--writable-disk-mib", str(self.args.writable_disk_mib),
        ]
        if use_cc:
            create_cmd.append("--rust-compiler-cache")
        if use_ws:
            assert self.seed_id is not None
            create_cmd += [
                "--rust-target", "x86_64-unknown-linux-gnu",
                "--rust-warm-seed", self.seed_id,
                "--rust-warm-seed-mode", "fallback-to-private" if variant == "invalidating" else "require",
                "--rust-base-rev", self.kithyard_rev,
            ]
            if rustflags is not None:
                create_cmd.append(f"--rust-flags={rustflags}")
            for a in self.cargo_args:
                create_cmd.append(f"--rust-cargo-arg={a}")

        env_id: str | None = None
        teardown_errors: list[str] = []
        t_c0 = time.monotonic()
        try:
            created = self.mitibox_json(create_cmd)
            assert isinstance(created, dict)
            env_id = created["environment"]["env_id"]
            self.created_env_ids.add(env_id)
            self.active_env_ids.append(env_id)
            create_s = time.monotonic() - t_c0

            t_s0 = time.monotonic()
            self.mitibox_json(["env", "start", env_id])
            start_s = time.monotonic() - t_s0
            setup_s = create_s + start_s

            cid = self.container_id_for_env(env_id)
            exec_cmd = [self.podman, "exec"]
            if rustflags is not None:
                exec_cmd += ["-e", f"RUSTFLAGS={rustflags}"]
            exec_cmd += [cid, "cargo", *self.cargo_args, "--timings"]

            proc, build_s, samples = run_cmd_sampled(
                exec_cmd,
                cpu_affinity=self.cpu_affinity,
                active_procs=self.active_child_procs,
            )
            if self.out_dir:
                (self.out_dir / "logs" / f"{tag}.stderr").parent.mkdir(parents=True, exist_ok=True)
                (self.out_dir / "logs" / f"{tag}.stderr").write_text(proc.stderr, encoding="utf-8")
            if proc.returncode != 0:
                raise RuntimeError(f"{tag} build failed (rc={proc.returncode}):\n{proc.stderr[-3000:]}")

            t_v0 = time.monotonic()
            timings = self.read_timings_from_container(cid, build_s)
            verify = self.verify_binaries_in_container(cid, variant)
            if (
                (record_as_clean_ref or mode == "dep-only")
                and variant in ("unchanged", "edit-a", "edit-b")
                and variant not in self.clean_refs
            ):
                self.clean_refs[variant] = {
                    "help_cli": verify["_raw_help_cli"],
                    "help_line1": verify["help_line1"],
                    "ver_cli": verify["kithyard_version"],
                    "ver_dmn": verify["daemon_version"],
                    "source_tag": tag,
                }
                verify["matches_clean_reference"] = True
            verify.pop("_raw_help_cli", None)
            verify_s = time.monotonic() - t_v0

            insp = self.mitibox_json(["env", "inspect", env_id])
            assert isinstance(insp, dict)
            rust_info = insp.get("rust") or {}
            ws_info = rust_info.get("warm_seed")
            cc_info = rust_info.get("compiler_cache")

            if variant == "invalidating":
                if use_ws:
                    assert ws_info and ws_info.get("outcome") == "fallback_private", (
                        f"expected fallback_private on invalidating change, got {ws_info}"
                    )
                if use_cc:
                    assert cc_info and cc_info.get("hits", 0) == 0, (
                        f"expected 0 compiler-cache hits on invalidating change, got {cc_info}"
                    )
            elif use_cc and mode == "compiler-cache":
                assert cc_info and cc_info.get("hits", 0) > 0, (
                    f"expected >0 compiler-cache hits for {mode}/{variant}, got {cc_info}"
                )

            cow_mech = (
                ws_info.get("cow_mechanism")
                if (ws_info and ws_info.get("outcome") == "cloned")
                else None
            )
            disk_stats = measure_env_private_delta(self.state_dir / "envs" / env_id, cow_mech)
            restore_s = (cc_info.get("restore_duration_us", 0) / 1e6) if (cc_info and cc_info.get("enabled")) else 0.0
        finally:
            t_td0 = time.monotonic()
            if env_id is not None:
                teardown_errors = self._stop_and_delete_env(env_id)
            teardown_s = time.monotonic() - t_td0

        if teardown_errors:
            raise RuntimeError(f"{tag} teardown failed: {'; '.join(teardown_errors)}")
        self.assert_no_leaked_resources(allowed_stopped_env_ids=self._allowed_stopped_envs())

        loads = [s["load_per_cpu"] for s in samples]
        return {
            "seq": self.trial_seq,
            "tag": tag,
            "mode": mode,
            "variant": variant,
            "trial": trial_idx,
            "rustflags": rustflags,
            "phases_s": {
                "create_s": round(create_s, 4),
                "start_s": round(start_s, 4),
                "setup_s": round(setup_s, 4),
                "restore_s": round(restore_s, 4),
                "build_s": round(build_s, 4),
                "verify_s": round(verify_s, 4),
                "teardown_s": round(teardown_s, 4),
                "fresh_task_e2e_s": round(setup_s + build_s, 4),
                "full_lifecycle_e2e_s": round(setup_s + build_s + verify_s + teardown_s, 4),
            },
            "timings": timings,
            "disk_private": disk_stats,
            "diagnostics": {
                "dependency_reuse": rust_info.get("dependency_reuse"),
                "compiler_cache": cc_info,
                "warm_seed": ws_info,
                "cargo_compiling_lines": sum(1 for ln in proc.stderr.splitlines() if ln.lstrip().startswith("Compiling ")),
            },
            "verify": verify,
            "host_load": {
                "start": loads[0],
                "end": loads[-1],
                "max": max(loads),
                "samples": samples,
            },
        }

    def prime_warm_private_env(self) -> dict[str, Any]:
        assert self.bundle_id is not None
        t0 = time.monotonic()
        created = self.mitibox_json([
            "env", "create",
            "--from-dir", str(self.export_base),
            "--name", "warm-private-base",
            "--profile", "rust-shell",
            "--project", PROJECT_ID,
            "--trust-boundary", TRUST_BOUNDARY,
            "--rust-bundle", self.bundle_id,
            "--cpu-millicores", str(self.cpu_millicores),
            "--memory-mib", str(self.args.memory_mib),
            "--pids-max", str(self.args.pids_max),
            "--writable-disk-mib", str(self.args.writable_disk_mib),
        ])
        assert isinstance(created, dict)
        env_id = created["environment"]["env_id"]
        self.warm_private_env_id = env_id
        self.created_env_ids.add(env_id)
        self.active_env_ids.append(env_id)
        self.mitibox_json(["env", "start", env_id])
        cid = self.container_id_for_env(env_id)

        proc, prime_build_s, _ = run_cmd_sampled(
            [self.podman, "exec", cid, "cargo", *self.cargo_args],
            cpu_affinity=self.cpu_affinity,
            active_procs=self.active_child_procs,
        )
        if proc.returncode != 0:
            raise RuntimeError(f"warm-private prime build failed:\n{proc.stderr[-3000:]}")
        disk = measure_env_private_delta(self.state_dir / "envs" / env_id, None)
        self.mitibox_json(["env", "stop", env_id])
        self.warm_private_dirty = False
        self.assert_no_leaked_resources(allowed_stopped_env_ids=self._allowed_stopped_envs())
        return {
            "env_id": env_id,
            "prime_total_s": round(time.monotonic() - t0, 4),
            "prime_build_s": round(prime_build_s, 4),
            "disk_private": disk,
        }

    def run_warm_private_trial(self, trial_idx: int, variant: str, rustflags: str | None) -> dict[str, Any]:
        assert self.warm_private_env_id is not None
        self.trial_seq += 1
        tag = f"t{self.trial_seq:02d}_warm-private_{variant}_r{trial_idx}"
        env_id = self.warm_private_env_id

        t_res0 = time.monotonic()
        self.mitibox_json(["env", "resume", env_id])
        resume_s = time.monotonic() - t_res0
        cid = self.container_id_for_env(env_id)

        try:
            if self.warm_private_dirty:
                base_args = (self.export_base / EDIT_TARGET_REL).read_text(encoding="utf-8")
                run_cmd(
                    [self.podman, "exec", "-i", cid, "sh", "-c", f"cat > /workspace/{EDIT_TARGET_REL}"],
                    input_text=base_args,
                    check=True,
                )
                run_cmd([self.podman, "exec", cid, "cargo", *self.cargo_args], check=True)
                self.warm_private_dirty = False

            t_edit0 = time.monotonic()
            if variant in ("edit-a", "invalidating"):
                edited_args = (self.export_edit_a / EDIT_TARGET_REL).read_text(encoding="utf-8")
                run_cmd(
                    [self.podman, "exec", "-i", cid, "sh", "-c", f"cat > /workspace/{EDIT_TARGET_REL}"],
                    input_text=edited_args,
                    check=True,
                )
                self.warm_private_dirty = True
            edit_apply_s = time.monotonic() - t_edit0

            exec_cmd = [self.podman, "exec"]
            if rustflags is not None:
                exec_cmd += ["-e", f"RUSTFLAGS={rustflags}"]
                self.warm_private_dirty = True
            exec_cmd += [cid, "cargo", *self.cargo_args, "--timings"]

            proc, build_s, samples = run_cmd_sampled(
                exec_cmd,
                cpu_affinity=self.cpu_affinity,
                active_procs=self.active_child_procs,
            )
            if self.out_dir:
                (self.out_dir / "logs" / f"{tag}.stderr").parent.mkdir(parents=True, exist_ok=True)
                (self.out_dir / "logs" / f"{tag}.stderr").write_text(proc.stderr, encoding="utf-8")
            if proc.returncode != 0:
                raise RuntimeError(f"{tag} build failed (rc={proc.returncode}):\n{proc.stderr[-3000:]}")

            t_v0 = time.monotonic()
            timings = self.read_timings_from_container(cid, build_s)
            verify = self.verify_binaries_in_container(cid, variant)
            verify.pop("_raw_help_cli", None)
            verify_s = time.monotonic() - t_v0

            disk_stats = measure_env_private_delta(self.state_dir / "envs" / env_id, None)
        finally:
            t_st0 = time.monotonic()
            self.mitibox_json(["env", "stop", env_id])
            stop_s = time.monotonic() - t_st0

        self.assert_no_leaked_resources(allowed_stopped_env_ids=self._allowed_stopped_envs())
        loads = [s["load_per_cpu"] for s in samples]
        return {
            "seq": self.trial_seq,
            "tag": tag,
            "mode": "warm-private",
            "variant": variant,
            "trial": trial_idx,
            "rustflags": rustflags,
            "phases_s": {
                "create_s": 0.0,
                "start_s": round(edit_apply_s, 4),
                "resume_for_harness_s": round(resume_s, 4),
                "setup_s": round(edit_apply_s, 4),
                "restore_s": 0.0,
                "build_s": round(build_s, 4),
                "verify_s": round(verify_s, 4),
                "teardown_s": round(stop_s, 4),
                "fresh_task_e2e_s": round(edit_apply_s + build_s, 4),
                "full_lifecycle_e2e_s": round(edit_apply_s + build_s + verify_s, 4),
            },
            "timings": timings,
            "disk_private": disk_stats,
            "diagnostics": {
                "dependency_reuse": {"bundle_id": self.bundle_id},
                "compiler_cache": None,
                "warm_seed": None,
                "cargo_compiling_lines": sum(1 for ln in proc.stderr.splitlines() if ln.lstrip().startswith("Compiling ")),
            },
            "verify": verify,
            "host_load": {
                "start": loads[0],
                "end": loads[-1],
                "max": max(loads),
                "samples": samples,
            },
        }

    def run_independence_proof(self) -> dict[str, Any]:
        """Prove two candidates (edit-a and edit-b) sharing dep bundle, warm seed, and compiler cache remain independent."""
        assert self.bundle_id is not None and self.seed_id is not None
        print("[bench] Running two-candidate independence verification (edit-a vs edit-b)...", flush=True)

        # Ensure clean references exist for BOTH edit-a and edit-b so both are strictly verified in-run.
        self.ensure_clean_reference("edit-a")
        clean_b = self.run_fresh_mitibox_trial("dep-only", 0, "edit-b", self.export_edit_b, None, record_as_clean_ref=True)

        cc_before = json.loads(
            run_cmd(
                [
                    str(self.mitibox), "--json", "rust", "cache-stats",
                    "--project", PROJECT_ID,
                    "--trust-boundary", TRUST_BOUNDARY,
                    "--image", self.rust_image,
                    "--state-dir", str(self.state_dir),
                    "--podman-bin", self.podman,
                ],
                env=self.subproc_env(),
                check=True,
            ).stdout
        )

        def make_ws_cmd(src: Path, name: str) -> list[str]:
            cmd = [
                "env", "create",
                "--from-dir", str(src),
                "--name", name,
                "--profile", "rust-shell",
                "--project", PROJECT_ID,
                "--trust-boundary", TRUST_BOUNDARY,
                "--rust-bundle", self.bundle_id,
                "--rust-target", "x86_64-unknown-linux-gnu",
                "--rust-warm-seed", self.seed_id,
                "--rust-warm-seed-mode", "require",
                "--rust-base-rev", self.kithyard_rev,
                "--cpu-millicores", str(self.cpu_millicores),
                "--memory-mib", str(self.args.memory_mib),
                "--pids-max", str(self.args.pids_max),
                "--writable-disk-mib", str(self.args.writable_disk_mib),
            ]
            for a in self.cargo_args:
                cmd.append(f"--rust-cargo-arg={a}")
            return cmd

        env_a: str | None = None
        env_b: str | None = None
        teardown_errors: list[str] = []
        try:
            # 1. Build Candidate A (edit-a), capture output & binary SHA-256, stop (retain stopped)
            env_a = self.mitibox_json(make_ws_cmd(self.export_edit_a, "indep-cand-a"))["environment"]["env_id"]
            self.created_env_ids.add(env_a)
            self.active_env_ids.append(env_a)
            self.mitibox_json(["env", "start", env_a])
            cid_a = self.container_id_for_env(env_a)
            run_cmd([self.podman, "exec", cid_a, "cargo", *self.cargo_args], check=True)
            ver_a_before = self.verify_binaries_in_container(cid_a, "edit-a")
            ver_a_before.pop("_raw_help_cli", None)
            self.mitibox_json(["env", "stop", env_a])
            self.assert_no_leaked_resources(allowed_stopped_env_ids=self._allowed_stopped_envs({env_a}))

            # 2. Build Candidate B (edit-b) against the same warm seed + consumer compiler cache
            cmd_b = make_ws_cmd(self.export_edit_b, "indep-cand-b") + ["--rust-compiler-cache"]
            env_b = self.mitibox_json(cmd_b)["environment"]["env_id"]
            self.created_env_ids.add(env_b)
            self.active_env_ids.append(env_b)
            self.mitibox_json(["env", "start", env_b])
            cid_b = self.container_id_for_env(env_b)
            run_cmd([self.podman, "exec", cid_b, "cargo", *self.cargo_args], check=True)
            ver_b = self.verify_binaries_in_container(cid_b, "edit-b")
            ver_b.pop("_raw_help_cli", None)
            insp_b = self.mitibox_json(["env", "inspect", env_b])
            teardown_errors.extend(self._stop_and_delete_env(env_b))
            env_b = None
            if teardown_errors:
                raise RuntimeError("independence Candidate B teardown failed: " + "; ".join(teardown_errors))
            self.assert_no_leaked_resources(allowed_stopped_env_ids=self._allowed_stopped_envs({env_a}))

            # 3. Resume Candidate A and prove its binary SHA-256 and edited output are untouched
            self.mitibox_json(["env", "resume", env_a])
            cid_a2 = self.container_id_for_env(env_a)
            ver_a_after = self.verify_binaries_in_container(cid_a2, "edit-a")
            ver_a_after.pop("_raw_help_cli", None)
            teardown_errors.extend(self._stop_and_delete_env(env_a))
            env_a = None
            if teardown_errors:
                raise RuntimeError("independence Candidate A teardown failed: " + "; ".join(teardown_errors))
        finally:
            for eid in (env_b, env_a):
                if eid is not None:
                    teardown_errors.extend(self._stop_and_delete_env(eid))

        if teardown_errors:
            raise RuntimeError("independence teardown failed: " + "; ".join(teardown_errors))
        self.assert_no_leaked_resources(allowed_stopped_env_ids=self._allowed_stopped_envs())

        # 4. Verify shared warm seed integrity & shared compiler cache immutability
        seed_verify_r = run_cmd(
            [
                str(self.mitibox), "--json", "rust", "seed", "verify",
                "--seed", self.seed_id,
                "--project", PROJECT_ID,
                "--trust-boundary", TRUST_BOUNDARY,
                "--image", self.rust_image,
                "--dep-bundle", self.bundle_id,
                "--source", str(self.export_base),
                "--state-dir", str(self.state_dir),
                "--podman-bin", self.podman,
            ],
            env=self.subproc_env(),
            check=True,
        )
        cc_after = json.loads(
            run_cmd(
                [
                    str(self.mitibox), "--json", "rust", "cache-stats",
                    "--project", PROJECT_ID,
                    "--trust-boundary", TRUST_BOUNDARY,
                    "--image", self.rust_image,
                    "--state-dir", str(self.state_dir),
                    "--podman-bin", self.podman,
                ],
                env=self.subproc_env(),
                check=True,
            ).stdout
        )

        a_unchanged = (
            ver_a_before["kithyard_bin_sha256"] == ver_a_after["kithyard_bin_sha256"]
            and ver_a_before["help_sha256"] == ver_a_after["help_sha256"]
        )
        a_b_distinct = (
            ver_a_before["kithyard_bin_sha256"] != ver_b["kithyard_bin_sha256"]
            and ver_a_before["help_line1"] != ver_b["help_line1"]
        )
        cc_unmutated = (
            cc_before["action_count"] == cc_after["action_count"]
            and cc_before["blob_count"] == cc_after["blob_count"]
        )
        assert ver_a_before["matches_clean_reference"] is True, "Candidate A before failed clean reference check"
        assert ver_a_after["matches_clean_reference"] is True, "Candidate A after failed clean reference check"
        assert ver_b["matches_clean_reference"] is True, "Candidate B failed clean reference check"
        assert a_unchanged, "Candidate A binary changed after Candidate B build!"
        assert a_b_distinct, "Candidate A and Candidate B outputs were not distinct!"
        assert cc_unmutated, "Consumer Candidate B mutated shared compiler cache!"

        return {
            "passed": True,
            "clean_ref_edit_a_source": self.clean_refs["edit-a"].get("source_tag"),
            "clean_ref_edit_b_build_s": clean_b["phases_s"]["build_s"],
            "candidate_a_before": ver_a_before,
            "candidate_a_after": ver_a_after,
            "candidate_b": ver_b,
            "candidate_b_compiler_cache": (insp_b.get("rust") or {}).get("compiler_cache") if isinstance(insp_b, dict) else None,
            "candidate_a_unchanged_after_b": a_unchanged,
            "candidates_distinct": a_b_distinct,
            "warm_seed_verify_ok": seed_verify_r.returncode == 0,
            "compiler_cache_unmutated_by_consumer": cc_unmutated,
            "compiler_cache_stats_before": cc_before,
            "compiler_cache_stats_after": cc_after,
        }

    def run(self) -> int:
        # Step 0: Enforce single-capped-container isolation before any host I/O, hashing, daemon, or Podman work.
        gap = check_single_container_isolation_gap(
            self.schedule["modes"], cpu_millicores=self.cpu_millicores
        )
        if gap is not None:
            payload = json.dumps(gap, indent=2)
            if self.args.check_prereqs:
                print(payload)
            else:
                print(payload, file=sys.stderr)
            return 2

        # Step 1: Preflight & enforced prerequisites check
        host_facts = probe_host_facts(
            self.work_dir,
            self.podman,
            self.quotafs,
            self.bin_dir,
            cpu_millicores=self.cpu_millicores,
            require_cow=self.schedule["needs_ws"],
            active_slice=self.active_slice,
        )
        self.rust_image, self.rust_image_id = resolve_pinned_image(
            self.podman, self.args.rust_image, "localhost/mitibox-rust-shell:v1"
        )
        self.node_image, self.node_image_id = resolve_pinned_image(
            self.podman, self.args.node_image, "localhost/mitibox-node-shell:v1"
        )
        self.toolchain_info = probe_image_toolchain(
            self.podman,
            self.rust_image_id,
            self.cpu_millicores,
            cgroup_parent=self.active_slice,
            bench_run_id=self.bench_run_id,
        )
        self.host_cargo_bin = find_matching_host_cargo(
            self.toolchain_info["cargo"], Path(self.args.cargo_bin) if self.args.cargo_bin else None
        )

        self.kithyard_rev, export_meta = export_kithyard_source(self.args, self.export_base)
        shutil.copytree(self.export_base, self.export_edit_a, symlinks=True)
        shutil.copytree(self.export_base, self.export_edit_b, symlinks=True)
        edit_a_diff = apply_source_edit(self.export_edit_a, EDIT_A_MARKER)
        edit_b_diff = apply_source_edit(self.export_edit_b, EDIT_B_MARKER)

        lock_text = (self.export_base / "Cargo.lock").read_text(encoding="utf-8")
        if self.args.local_registry:
            src_reg = Path(self.args.local_registry).resolve()
            reg_valid = validate_local_registry(src_reg, lock_text)
            self.local_registry = src_reg
            reg_meta = {"source": str(src_reg), "staged": False, **reg_valid}
        else:
            cargo_home = Path(
                self.args.stage_local_registry_from or os.environ.get("CARGO_HOME", str(Path.home() / ".cargo"))
            ).resolve()
            reg_meta = stage_local_registry_from_cargo_home(cargo_home, lock_text, self.local_registry)

        selected_modes = self.schedule["modes"]

        setup_doc = {
            "host": host_facts,
            "kithyard": {
                "revision": self.kithyard_rev,
                "source_kind": "export" if self.args.kithyard_export else "git_archive",
                "source_path": str(Path(self.args.kithyard_export or self.args.kithyard_repo).resolve()),
                **export_meta,
                "edit_a": edit_a_diff,
                "edit_b": edit_b_diff,
                "invalidating_rustflags": INVALIDATING_RUSTFLAGS,
            },
            "images": {
                "rust_image": self.rust_image,
                "rust_image_id": self.rust_image_id,
                "node_image": self.node_image,
                "node_image_id": self.node_image_id,
            },
            "toolchain": self.toolchain_info,
            "host_prepare_cargo_bin": str(self.host_cargo_bin),
            "local_registry": reg_meta,
            "workload": {
                "cargo_args": self.cargo_args,
                "profile": "dev",
                "jobs": self.args.jobs,
                "rustflags_default": None,
            },
            "caps": {
                "max_running_envs": 1,
                "aggregate_slice_cpu_millicores": self.cpu_millicores,
                "container_cpu_millicores": self.cpu_millicores,
                "cgroup_slice": self.active_slice,
                "bench_run_id": self.bench_run_id,
                "memory_mib": self.args.memory_mib,
                "pids_max": self.args.pids_max,
                "writable_disk_mib": self.args.writable_disk_mib,
                "cache_max_mib": self.args.cache_max_mib,
            },
            "schedule": {
                "modes": selected_modes,
                "edit_trials": self.args.trials,
                "control_trials": self.args.control_trials,
                "invalidating_trials": self.args.invalidating_trials,
                "run_independence": self.schedule["run_independence"],
            },
        }

        if self.args.check_prereqs:
            print(json.dumps({"prerequisites_ok": True, "setup": setup_doc}, indent=2))
            return 0

        assert self.out_dir is not None
        if self.out_dir.exists():
            raise RuntimeError(f"--output-dir '{self.out_dir}' already exists; pass a new directory")
        self.out_dir.mkdir(parents=True)
        write_json(self.out_dir / "setup.json", setup_doc)
        print(f"[bench] Preflight OK. Output dir: {self.out_dir}", flush=True)

        # Step 2: Start cgroup-capped daemon and prepare one-time seeds in deterministic order
        # (dep bundle -> compiler cache -> warm seed, so seed-cache avoids rescanning the 12 GiB warm seed!)
        needs_bundle = self.schedule["needs_bundle"]
        needs_cc = self.schedule["needs_cc"]
        needs_ws = self.schedule["needs_ws"]
        needs_wp = self.schedule["needs_wp"]

        if needs_bundle:
            self.start_daemon()
            print("[bench] Seed 1/3: Preparing immutable Rust dependency bundle (inside aggregate slice)...", flush=True)
            t0 = time.monotonic()
            r = run_cmd(
                [
                    str(self.mitibox), "--json", "rust", "prepare",
                    "--source", str(self.export_base),
                    "--project", PROJECT_ID,
                    "--trust-boundary", TRUST_BOUNDARY,
                    "--image", self.rust_image,
                    "--state-dir", str(self.state_dir),
                    "--local-registry", str(self.local_registry),
                    "--cargo-bin", str(self.host_cargo_bin),
                    "--podman-bin", self.podman,
                ],
                env=self.subproc_env(),
                check=True,
            )
            prep_s = time.monotonic() - t0
            prep = json.loads(r.stdout)
            self.bundle_id = prep["manifest"]["bundle_id"]
            dep_tree = measure_tree_dedup(self.state_dir / "rust-deps/bundles" / self.bundle_id)
            self.seeds_meta["dependency_bundle"] = {
                "bundle_id": self.bundle_id,
                "seed_s": round(prep_s, 4),
                "crates": len(prep["manifest"]["sources"]),
                "manifest_logical_bytes": prep["manifest"]["total_bytes"],
                "disk": dep_tree,
            }
            self.assert_no_leaked_resources()
            print(
                f"[bench]   bundle={self.bundle_id} prep={prep_s:.2f}s "
                f"alloc={dep_tree['allocated_bytes'] / (1024**3):.3f} GiB",
                flush=True,
            )

        if needs_cc:
            assert self.bundle_id is not None
            print("[bench] Seed 2/3: Seeding host-mediated compiler cache (inside aggregate slice)...", flush=True)
            t0 = time.monotonic()
            r = run_cmd(
                [
                    str(self.mitibox), "--json", "rust", "seed-cache",
                    "--source", str(self.export_base),
                    "--project", PROJECT_ID,
                    "--trust-boundary", TRUST_BOUNDARY,
                    "--rust-bundle", self.bundle_id,
                    "--image", self.rust_image,
                    "--state-dir", str(self.state_dir),
                    "--podman-bin", self.podman,
                    "--cpu-millicores", str(self.cpu_millicores),
                    "--memory-mib", str(self.args.memory_mib),
                    "--pids-max", str(self.args.pids_max),
                    "--", *self.cargo_args,
                ],
                env=self.subproc_env(),
                check=True,
            )
            cc_seed_s = time.monotonic() - t0
            cc_rep = json.loads(r.stdout)
            self.seeds_meta["compiler_cache"] = {
                "seed_s": round(cc_seed_s, 4),
                **cc_rep,
            }
            self.assert_no_leaked_resources()
            print(
                f"[bench]   compiler_cache actions={cc_rep['stats']['action_count']} "
                f"seed={cc_seed_s:.2f}s alloc={cc_rep['stats']['allocated_bytes'] / (1024**3):.3f} GiB",
                flush=True,
            )

        if needs_ws:
            assert self.bundle_id is not None
            print("[bench] Seed 3/3: Building trusted warm CoW Cargo seed (inside aggregate slice)...", flush=True)
            t0 = time.monotonic()
            r = run_cmd(
                [
                    str(self.mitibox), "--json", "rust", "seed", "build",
                    "--source", str(self.export_base),
                    "--project", PROJECT_ID,
                    "--trust-boundary", TRUST_BOUNDARY,
                    "--dep-bundle", self.bundle_id,
                    "--image", self.rust_image,
                    "--base-rev", self.kithyard_rev,
                    "--cpu-millicores", str(self.cpu_millicores),
                    "--memory-mib", str(self.args.memory_mib),
                    "--pids-max", str(self.args.pids_max),
                    "--writable-disk-mib", str(self.args.writable_disk_mib),
                    "--state-dir", str(self.state_dir),
                    "--podman-bin", self.podman,
                    "--quotafs-bin", str(self.quotafs),
                    "--", *self.cargo_args,
                ],
                env=self.subproc_env(),
                check=True,
            )
            ws_seed_s = time.monotonic() - t0
            ws_rep = json.loads(r.stdout)
            self.seed_id = ws_rep["manifest"]["seed_id"]
            self.seeds_meta["warm_seed"] = {
                "seed_id": self.seed_id,
                "seed_s": round(ws_seed_s, 4),
                "total_files": ws_rep["manifest"]["total_files"],
                "logical_bytes": ws_rep["manifest"]["total_bytes"],
                "allocated_bytes": ws_rep["manifest"]["allocated_bytes"],
                "base_snapshot_digest": ws_rep["manifest"]["base_snapshot_digest"],
                "build_report": ws_rep.get("build_report"),
            }
            self.assert_no_leaked_resources()
            print(
                f"[bench]   warm_seed={self.seed_id} seed={ws_seed_s:.2f}s "
                f"alloc={ws_rep['manifest']['allocated_bytes'] / (1024**3):.3f} GiB",
                flush=True,
            )

        if needs_wp:
            print("[bench] Priming existing warm-private baseline environment...", flush=True)
            wp_meta = self.prime_warm_private_env()
            self.seeds_meta["warm_private_prime"] = wp_meta
            print(
                f"[bench]   warm_private env={wp_meta['env_id']} prime_build={wp_meta['prime_build_s']:.2f}s "
                f"alloc={wp_meta['disk_private']['total']['allocated_bytes'] / (1024**3):.3f} GiB",
                flush=True,
            )

        if self.daemon is not None:
            self.seeds_meta["cache_status_after_seeds"] = self.mitibox_json(["cache", "status"])
        write_json(self.out_dir / "seeds.json", self.seeds_meta)

        def record_trial(rec: dict[str, Any]) -> None:
            self.trials.append(rec)
            append_jsonl(self.out_dir / "trials.jsonl", rec)
            p = rec["phases_s"]
            ex_b = rec["disk_private"].get("exclusive_allocated_bytes")
            alloc_str = f"{ex_b / (1024**3):.3f} GiB" if ex_b is not None else "n/a(reflink)"
            u = rec["timings"]["units_compiled"]
            u_str = str(u) if u is not None else "n/a"
            print(
                f"[bench]   {rec['tag']}: setup={p['setup_s']:.2f}s restore={p['restore_s']:.2f}s "
                f"build={p['build_s']:.2f}s e2e={p['fresh_task_e2e_s']:.2f}s "
                f"priv_alloc={alloc_str} units={u_str} ver={rec['verify']['matches_clean_reference']}",
                flush=True,
            )

        def run_one(mode: str, trial_idx: int, variant: str) -> None:
            src = self.export_base if variant == "unchanged" else self.export_edit_a
            rf = INVALIDATING_RUSTFLAGS if variant == "invalidating" else None
            if mode == "cold-private":
                rec = self.run_cold_private_trial(trial_idx, variant, src, rf)
            elif mode == "warm-private":
                rec = self.run_warm_private_trial(trial_idx, variant, rf)
            else:
                rec = self.run_fresh_mitibox_trial(mode, trial_idx, variant, src, rf)
            record_trial(rec)

        # Step 3: Primary matched trials on the real source edit (edit-a) with rotated order
        if self.args.trials > 0:
            if selected_modes[0] not in ("cold-private", "dep-only"):
                self.ensure_clean_reference("edit-a")
            for t in range(1, self.args.trials + 1):
                if t % 3 == 1:
                    order = list(selected_modes)
                elif t % 3 == 2:
                    order = list(reversed(selected_modes))
                else:
                    shift = len(selected_modes) // 2
                    order = selected_modes[shift:] + selected_modes[:shift]
                print(f"[bench] === Edit-A Trial {t}/{self.args.trials} (order: {', '.join(order)}) ===", flush=True)
                for mode in order:
                    run_one(mode, t, "edit-a")

        # Step 4: Unchanged controls
        if self.args.control_trials > 0:
            if selected_modes[0] not in ("cold-private", "dep-only"):
                self.ensure_clean_reference("unchanged")
            print(
                f"[bench] === Unchanged Controls ({self.args.control_trials} trials for cached modes, 1 for cold/dep-only) ===",
                flush=True,
            )
            for t in range(1, self.args.control_trials + 1):
                for mode in selected_modes:
                    if mode in ("cold-private", "dep-only") and t > 1:
                        continue
                    run_one(mode, t, "unchanged")

        # Step 5: Invalidating change (RUSTFLAGS change)
        if self.args.invalidating_trials > 0:
            self.ensure_clean_reference("edit-a")
            inv_modes = self.schedule["inv_modes"]
            print(
                f"[bench] === Invalidating Change ({self.args.invalidating_trials} trials: {', '.join(inv_modes)}) ===",
                flush=True,
            )
            for t in range(1, self.args.invalidating_trials + 1):
                for mode in inv_modes:
                    run_one(mode, t, "invalidating")

        # Step 6: Two-candidate independence proof
        independence: dict[str, Any] | None = None
        if self.schedule["run_independence"]:
            independence = self.run_independence_proof()
            write_json(self.out_dir / "independence.json", independence)
            print("[bench] Two-candidate independence PASSED.", flush=True)

        # Step 7: Final cache status, summary JSON, and Markdown report
        final_cache_status = self.mitibox_json(["cache", "status"]) if self.daemon is not None else None
        summary = build_summary(setup_doc, self.seeds_meta, self.trials, independence, final_cache_status)
        write_json(self.out_dir / "summary.json", summary)
        (self.out_dir / "summary.md").write_text(render_summary_md(summary), encoding="utf-8")
        print(f"[bench] Complete. Summary written to {self.out_dir / 'summary.md'}", flush=True)
        return 0


def build_summary(
    setup: dict[str, Any],
    seeds: dict[str, Any],
    trials: list[dict[str, Any]],
    independence: dict[str, Any] | None,
    final_cache_status: Any,
) -> dict[str, Any]:
    gib = 1024.0 ** 3
    dep_alloc = (seeds.get("dependency_bundle") or {}).get("disk", {}).get("allocated_bytes", 0)
    cc_alloc = (seeds.get("compiler_cache") or {}).get("stats", {}).get("allocated_bytes", 0)
    ws_alloc = (seeds.get("warm_seed") or {}).get("allocated_bytes", 0)

    shared_alloc_by_mode = {
        "cold-private": 0,
        "dep-only": dep_alloc,
        "compiler-cache": dep_alloc + cc_alloc,
        "warm-seed": dep_alloc + ws_alloc,
        "combined": dep_alloc + cc_alloc + ws_alloc,
        "warm-private": dep_alloc,
    }

    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for tr in trials:
        groups.setdefault((tr["variant"], tr["mode"]), []).append(tr)

    agg: dict[str, dict[str, Any]] = {}
    for (variant, mode), rows in sorted(groups.items()):
        def med(vals: list[float]) -> float:
            return round(statistics.median(vals), 4)

        def med_opt(vals: list[float | None]) -> float | None:
            clean = [v for v in vals if v is not None]
            return round(statistics.median(clean), 4) if clean else None

        setup_vals = [r["phases_s"]["setup_s"] for r in rows]
        restore_vals = [r["phases_s"]["restore_s"] for r in rows]
        build_vals = [r["phases_s"]["build_s"] for r in rows]
        e2e_vals = [r["phases_s"]["fresh_task_e2e_s"] for r in rows]
        full_vals = [r["phases_s"]["full_lifecycle_e2e_s"] for r in rows]

        timings_avail = sum(1 for r in rows if r["timings"].get("available", True) and r["timings"].get("units_compiled") is not None)
        fp_vals = [r["timings"]["cargo_fingerprint_s"] for r in rows if r["timings"].get("available", True)]
        non_bin_vals = [r["timings"]["non_bin_compile_s"] for r in rows if r["timings"].get("available", True)]
        bin_link_vals = [r["timings"]["bin_codegen_and_link_s"] for r in rows if r["timings"].get("available", True)]
        unit_vals = [r["timings"]["units_compiled"] for r in rows if r["timings"].get("available", True) and r["timings"]["units_compiled"] is not None]

        # Exclusive physical private bytes: None if any trial used reflink (shared extents cannot be summed via st_blocks).
        excl_vals: list[int | None] = []
        for r in rows:
            dp = r["disk_private"]
            if "exclusive_allocated_bytes" in dp:
                excl_vals.append(dp["exclusive_allocated_bytes"])
            else:
                excl_vals.append(dp["total"]["allocated_bytes"])
        all_excl_known = all(v is not None for v in excl_vals)
        priv_excl_med = int(statistics.median([v for v in excl_vals if v is not None])) if all_excl_known and excl_vals else None
        priv_target_vals = [r["disk_private"]["target"]["allocated_bytes"] for r in rows]
        priv_home_vals = [r["disk_private"]["home"]["allocated_bytes"] for r in rows]
        accounting_modes = sorted({r["disk_private"].get("accounting_mode", "legacy") for r in rows})

        verified_count = sum(1 for r in rows if r["verify"]["matches_clean_reference"] is True)
        failed_count = sum(1 for r in rows if r["verify"]["matches_clean_reference"] is False)
        unverified_count = sum(1 for r in rows if r["verify"]["matches_clean_reference"] is None)
        if failed_count > 0:
            ver_status = "failed"
        elif unverified_count > 0 or verified_count == 0:
            ver_status = "unavailable"
        else:
            ver_status = "verified"

        agg.setdefault(variant, {})[mode] = {
            "n": len(rows),
            "setup_s": {"median": med(setup_vals), "values": setup_vals},
            "restore_s": {"median": med(restore_vals), "values": restore_vals},
            "build_s": {
                "median": med(build_vals),
                "min": min(build_vals),
                "max": max(build_vals),
                "spread_s": round(max(build_vals) - min(build_vals), 4),
                "values": build_vals,
            },
            "fresh_task_e2e_s": {
                "median": med(e2e_vals),
                "min": min(e2e_vals),
                "max": max(e2e_vals),
                "spread_s": round(max(e2e_vals) - min(e2e_vals), 4),
                "values": e2e_vals,
            },
            "full_lifecycle_e2e_s": {"median": med(full_vals), "values": full_vals},
            "timings_median_s": {
                "available_count": timings_avail,
                "cargo_fingerprint_s": med_opt(fp_vals),
                "non_bin_compile_s": med_opt(non_bin_vals),
                "bin_codegen_and_link_s": med_opt(bin_link_vals),
                "units_compiled": int(statistics.median(unit_vals)) if unit_vals else None,
            },
            "storage_bytes": {
                "accounting_modes": accounting_modes,
                "shared_store_allocated": shared_alloc_by_mode[mode],
                "private_total_allocated_median": priv_excl_med,
                "private_target_allocated_median": int(statistics.median(priv_target_vals)) if all_excl_known else None,
                "private_home_allocated_median": int(statistics.median(priv_home_vals)),
                "private_total_allocated_values": excl_vals,
            },
            "load_per_cpu_max": max(r["host_load"]["max"] for r in rows),
            "verification": {
                "status": ver_status,
                "verified_count": verified_count,
                "unverified_count": unverified_count,
                "failed_count": failed_count,
            },
            "all_verified": ver_status == "verified",
        }

    # Distance from warm-edit and cold baselines, plus wall-time saved per allocated GiB
    edit_comparison: dict[str, Any] = {}
    edit_group = agg.get("edit-a", {})
    cold_row = edit_group.get("cold-private") or edit_group.get("dep-only")
    warm_row = edit_group.get("warm-private")
    if cold_row and warm_row:
        cold_build = cold_row["build_s"]["median"]
        warm_build = warm_row["build_s"]["median"]
        cold_e2e = cold_row["fresh_task_e2e_s"]["median"]
        warm_e2e = warm_row["fresh_task_e2e_s"]["median"]
        cold_priv = cold_row["storage_bytes"]["private_total_allocated_median"]

        for mode, row in edit_group.items():
            mb = row["build_s"]["median"]
            me = row["fresh_task_e2e_s"]["median"]
            shared_b = row["storage_bytes"]["shared_store_allocated"]
            priv_b = row["storage_bytes"]["private_total_allocated_median"]
            saved_build = cold_build - mb
            saved_e2e = cold_e2e - me
            denom_b = cold_build - warm_build
            denom_e = cold_e2e - warm_e2e
            pct_b = (saved_build / denom_b * 100.0) if denom_b > 0 else 0.0
            pct_e = (saved_e2e / denom_e * 100.0) if denom_e > 0 else 0.0
            shared_gib = shared_b / gib

            if priv_b is not None and cold_priv is not None:
                net_by_n: dict[str, int] | None = {
                    str(n): (shared_b + n * priv_b) - (n * cold_priv)
                    for n in (1, 2, 5, 10)
                }
                tot_by_n: dict[str, float] | None = {
                    str(n): round((shared_b + n * priv_b) / gib, 3)
                    for n in (1, 2, 5, 10)
                }
                storage_note = None
            else:
                net_by_n = None
                tot_by_n = None
                storage_note = (
                    "exclusive physical private bytes unavailable (reflink shared extents cannot be summed via st_blocks)"
                )

            edit_comparison[mode] = {
                "build_saved_vs_cold_s": round(saved_build, 3),
                "e2e_saved_vs_cold_s": round(saved_e2e, 3),
                "build_pct_of_cold_to_warm": round(pct_b, 2),
                "e2e_pct_of_cold_to_warm": round(pct_e, 2),
                "build_closer_to_warm_than_cold": abs(mb - warm_build) < abs(mb - cold_build),
                "e2e_closer_to_warm_than_cold": abs(me - warm_e2e) < abs(me - cold_e2e),
                "e2e_gap_above_warm_s": round(me - warm_e2e, 3),
                "e2e_ratio_vs_warm": round(me / warm_e2e, 2) if warm_e2e > 0 else None,
                "e2e_saved_s_per_shared_gib": round(saved_e2e / shared_gib, 3) if shared_gib > 0 else None,
                "build_saved_s_per_shared_gib": round(saved_build / shared_gib, 3) if shared_gib > 0 else None,
                "net_storage_vs_cold_bytes_by_n_tasks": net_by_n,
                "total_storage_gib_by_n_tasks": tot_by_n,
                "storage_accounting_note": storage_note,
            }

    return {
        "setup": setup,
        "seeds": seeds,
        "aggregates": agg,
        "edit_a_comparison": edit_comparison,
        "independence": independence,
        "final_cache_status": final_cache_status,
        "trial_count": len(trials),
    }


def render_summary_md(summary: dict[str, Any]) -> str:
    gib = 1024.0 ** 3
    s = summary["setup"]
    caps = s["caps"]
    cow = s["host"].get("cow_capabilities", {})
    lines = [
        "# MitiBox Rust Benchmark Summary (Kithyard Workload)",
        "",
        f"- **MitiBox revision:** `{s['host']['mitibox_revision']}` (dirty={s['host']['mitibox_dirty']})",
        f"- **Kithyard revision:** `{s['kithyard']['revision']}` (tree SHA-256: `{s['kithyard'].get('source_tree_sha256', 'n/a')}`)",
        f"- **Cargo.lock SHA-256:** `{s['kithyard']['cargo_lock_sha256']}` ({s['kithyard']['locked_registry_crates']} locked registry crates)",
        f"- **Rust image:** `{s['images']['rust_image']}` (`{s['toolchain']['toolchain']}`, `{s['toolchain']['cargo']}`)",
        f"- **Host:** `{s['host']['uname']}` · `{s['host']['cpu_model']}` ({s['host']['host_logical_cpus']} logical CPUs) · FS=`{s['host']['backing_filesystem']}` · CoW=`{cow.get('selected')}`",
        f"- **Caps:** max_running_envs={caps['max_running_envs']}, aggregate_slice_cpu={caps.get('aggregate_slice_cpu_millicores', caps.get('cpu_millicores'))}m (slice=`{caps.get('cgroup_slice')}`), container_cpu={caps.get('container_cpu_millicores', caps.get('cpu_millicores'))}m, mem={caps['memory_mib']} MiB, pids={caps['pids_max']}, writable_disk={caps['writable_disk_mib']} MiB, jobs={s['workload']['jobs']}",
        f"- **Command:** `cargo {' '.join(s['workload']['cargo_args'])}` (profile=`{s['workload']['profile']}`)",
        "",
        "## One-Time Seeds",
        "",
        "| Store | Seed wall (s) | Allocated (GiB) | Notes |",
        "| :--- | ---: | ---: | :--- |",
    ]
    seeds = summary["seeds"]
    if "dependency_bundle" in seeds:
        db = seeds["dependency_bundle"]
        lines.append(
            f"| `dependencies` | {db['seed_s']:.2f} | {db['disk']['allocated_bytes']/gib:.3f} | {db['crates']} crates (`{db['bundle_id']}`) |"
        )
    if "compiler_cache" in seeds:
        cc = seeds["compiler_cache"]
        lines.append(
            f"| `compiler_cache` | {cc['seed_s']:.2f} | {cc['stats']['allocated_bytes']/gib:.3f} | "
            f"{cc['stats']['action_count']} actions, {cc['stats']['blob_count']} blobs, bypasses={cc['compiler_report'].get('bypass_reasons')} |"
        )
    if "warm_seed" in seeds:
        ws = seeds["warm_seed"]
        lines.append(
            f"| `warm_seeds` | {ws['seed_s']:.2f} | {ws['allocated_bytes']/gib:.3f} | "
            f"{ws['total_files']} files (`{ws['seed_id']}`) |"
        )
    if "warm_private_prime" in seeds:
        wp = seeds["warm_private_prime"]
        lines.append(
            f"| `warm-private` prime | {wp['prime_build_s']:.2f} | {wp['disk_private']['total']['allocated_bytes']/gib:.3f} | "
            f"Retained private baseline (`{wp['env_id']}`) |"
        )

    for variant in ("edit-a", "unchanged", "invalidating"):
        grp = summary["aggregates"].get(variant)
        if not grp:
            continue
        lines += [
            "",
            f"## Variant: `{variant}`",
            "",
            "| Mode | n | Setup med (s) | Restore med (s) | Build med (s) [min..max] | E2E med (s) | Units | Priv alloc (GiB) | Shared alloc (GiB) | Verified | Max load/core |",
            "| :--- | ---: | ---: | ---: | :--- | ---: | ---: | ---: | ---: | :--- | ---: |",
        ]
        for mode in ALL_MODES:
            if mode not in grp:
                continue
            r = grp[mode]
            b = r["build_s"]
            u = r["timings_median_s"]["units_compiled"]
            u_str = str(u) if u is not None else "n/a"
            priv_b = r["storage_bytes"]["private_total_allocated_median"]
            priv_str = f"{priv_b/gib:.3f}" if priv_b is not None else "n/a (reflink)"
            ver = r["verification"]["status"]
            lines.append(
                f"| `{mode}` | {r['n']} | {r['setup_s']['median']:.2f} | {r['restore_s']['median']:.2f} | "
                f"**{b['median']:.2f}** [{b['min']:.2f}..{b['max']:.2f}] | "
                f"**{r['fresh_task_e2e_s']['median']:.2f}** | {u_str} | "
                f"{priv_str} | {r['storage_bytes']['shared_store_allocated']/gib:.3f} | {ver} | {r['load_per_cpu_max']:.3f} |"
            )

    comp = summary.get("edit_a_comparison") or {}
    if comp:
        lines += [
            "",
            "## Edit-A Distance to Warm-Edit vs Cold & Wall-Time Gain per Allocated GiB",
            "",
            "| Mode | E2E saved vs cold (s) | % of cold→warm (E2E) | Closer to warm? | E2E saved s / shared GiB | Total GiB (1 / 5 / 10 tasks) |",
            "| :--- | ---: | ---: | :---: | ---: | :--- |",
        ]
        for mode in ALL_MODES:
            if mode not in comp:
                continue
            c = comp[mode]
            per_gib = f"{c['e2e_saved_s_per_shared_gib']:.2f}" if c["e2e_saved_s_per_shared_gib"] is not None else "—"
            tot = c["total_storage_gib_by_n_tasks"]
            tot_str = f"{tot['1']:.2f} / {tot['5']:.2f} / {tot['10']:.2f}" if tot is not None else "n/a (reflink shared extents)"
            lines.append(
                f"| `{mode}` | {c['e2e_saved_vs_cold_s']:.2f} | {c['e2e_pct_of_cold_to_warm']:.1f}% | "
                f"{'YES' if c['e2e_closer_to_warm_than_cold'] else 'NO'} | {per_gib} | {tot_str} |"
            )

    indep = summary.get("independence")
    if indep:
        lines += [
            "",
            "## Two-Candidate Independence (`edit-a` vs `edit-b`)",
            "",
            f"- **Passed:** `{indep['passed']}`",
            f"- **Candidate A verified against clean ref (before/after):** `{indep['candidate_a_before']['matches_clean_reference']}` / `{indep['candidate_a_after']['matches_clean_reference']}`",
            f"- **Candidate B verified against clean ref:** `{indep['candidate_b']['matches_clean_reference']}`",
            f"- **Candidate A unchanged after Candidate B build:** `{indep['candidate_a_unchanged_after_b']}` (`{indep['candidate_a_before']['kithyard_bin_sha256'][:16]}` == `{indep['candidate_a_after']['kithyard_bin_sha256'][:16]}`)",
            f"- **Candidate A & B distinct outputs:** `{indep['candidates_distinct']}` (`{indep['candidate_a_before']['help_line1']}` vs `{indep['candidate_b']['help_line1']}`)",
            f"- **Warm seed verified intact after both builds:** `{indep['warm_seed_verify_ok']}`",
            f"- **Shared compiler cache unmutated by consumer:** `{indep['compiler_cache_unmutated_by_consumer']}` (actions={indep['compiler_cache_stats_after']['action_count']})",
        ]

    return "\n".join(lines) + "\n"


def parse_args(argv: list[str]) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="Reproducible opt-in MitiBox Rust build benchmark against a pinned, disposable Kithyard source export."
    )
    src = p.add_mutually_exclusive_group(required=True)
    src.add_argument("--kithyard-repo", help="Path to local Kithyard Git repository (read-only via git archive).")
    src.add_argument("--kithyard-export", help="Path to a pinned disposable Kithyard source directory or .tar archive.")
    p.add_argument("--kithyard-rev", help="Pinned Git commit SHA (recommended for --kithyard-repo; directory exports default to content-addressed dir-tree:<sha256>).")
    p.add_argument("--local-registry", help="Pre-staged Cargo local-registry directory containing all locked crates and matching index entries.")
    p.add_argument("--stage-local-registry-from", help="Read-only Cargo home (default $CARGO_HOME or ~/.cargo) to stage a disposable local-registry from.")
    p.add_argument("--output-dir", help="New directory to write benchmark results, logs, and summary (required unless --check-prereqs).")
    p.add_argument("--mitibox-bin-dir", default=str(repo_root() / "target/release"), help="Directory containing mitibox, mitiboxd, and mitibox-quotafs.")
    p.add_argument("--podman-bin", default="podman", help="Path to podman binary (forwarded consistently to mitiboxd and all mitibox rust commands).")
    p.add_argument("--rust-image", help="Digest-pinned rust-shell image (<repo>@sha256:<64 hex>); defaults to local localhost/mitibox-rust-shell:v1 digest.")
    p.add_argument("--node-image", help="Digest-pinned node-shell image (<repo>@sha256:<64 hex>); defaults to local localhost/mitibox-node-shell:v1 digest.")
    p.add_argument("--cargo-bin", help="Direct host cargo binary matching the pinned rust-shell image version (auto-discovered from rustup toolchains if omitted).")
    p.add_argument("--cpu-millicores", type=int, default=4000, help="Single aggregate cgroup v2 CPU ceiling in millicores across driver, daemon, producers, and containers (hard max 4000 = 4 CPUs).")
    p.add_argument("--memory-mib", type=int, default=6144, help="Per-container memory cap in MiB (default 6144).")
    p.add_argument("--pids-max", type=int, default=512, help="Per-container PID ceiling (default 512).")
    p.add_argument("--writable-disk-mib", type=int, default=24576, help="Per-container writable disk cap in MiB (default 24576; fresh Kithyard dev build uses ~10 GiB and retained warm-private invalidation accumulates ~16 GiB).")
    p.add_argument("--cache-max-mib", type=int, default=32768, help="Disposable daemon global & per-project Rust cache ceiling in MiB (default 32768).")
    p.add_argument("--jobs", type=int, default=None, help="Cargo -j parallelism (defaults to floor(cpu_millicores/1000), hard-capped to that ceiling).")
    p.add_argument("--trials", type=int, default=3, help="Matched trials per mode for the primary edit-a comparison (default 3).")
    p.add_argument("--control-trials", type=int, default=2, help="Matched trials for unchanged controls (default 2).")
    p.add_argument("--invalidating-trials", type=int, default=1, help="Matched trials for the invalidating RUSTFLAGS change (default 1).")
    p.add_argument("--modes", default=",".join(ALL_MODES), help=f"Comma-separated subset of modes ({','.join(ALL_MODES)}).")
    p.add_argument("--skip-independence", action="store_true", help="Skip the two-candidate edit-a vs edit-b independence proof.")
    p.add_argument("--check-prereqs", action="store_true", help="Validate all host/image/export/registry/cgroup prerequisites and exit without running builds.")
    args = p.parse_args(argv)

    if not (200 <= args.cpu_millicores <= 4000):
        p.error("--cpu-millicores must be in 200..=4000 (benchmark enforces at most 4 CPUs aggregate)")
    max_jobs = max(1, args.cpu_millicores // 1000)
    if args.jobs is None:
        args.jobs = max_jobs
    if not (1 <= args.jobs <= max_jobs):
        p.error(
            f"--jobs ({args.jobs}) must be in 1..={max_jobs} for aggregate CPU cap {args.cpu_millicores}m"
        )
    if not args.check_prereqs and not args.output_dir:
        p.error("--output-dir is required unless --check-prereqs is set")

    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    try:
        validate_schedule(
            modes,
            trials=args.trials,
            control_trials=args.control_trials,
            invalidating_trials=args.invalidating_trials,
            skip_independence=args.skip_independence,
        )
    except ValueError as exc:
        p.error(str(exc))

    return args


def main(argv: list[str] | None = None) -> int:
    raw_argv = sys.argv[1:] if argv is None else argv
    args = parse_args(raw_argv)
    modes = [m.strip() for m in args.modes.split(",") if m.strip()]

    # Stop immediately and report the gap if full single-capped-container isolation is unavailable.
    # Never fall back to running host-side benchmark work in a systemd user slice or loosening isolation.
    gap = check_single_container_isolation_gap(modes, cpu_millicores=args.cpu_millicores)
    if gap is not None:
        payload = json.dumps(gap, indent=2)
        if args.check_prereqs:
            print(payload)
        else:
            print(payload, file=sys.stderr)
        return 2

    runner = BenchmarkRunner(args)

    def handle_signal(signum: int, _frame: Any) -> None:
        print(
            f"\n[bench] Received signal {signum}; unwinding in-flight subprocesses before cleanup...",
            file=sys.stderr,
            flush=True,
        )
        runner.terminate_in_flight_children()
        raise BenchmarkInterrupted(signum)

    signal.signal(signal.SIGTERM, handle_signal)
    signal.signal(signal.SIGINT, handle_signal)

    rc = 1
    try:
        rc = runner.run()
    except BenchmarkInterrupted as exc:
        rc = 128 + exc.signum
    except Exception as exc:
        print(f"error: {exc}", file=sys.stderr)
        rc = 1
    finally:
        try:
            runner.cleanup()
        except Exception as cleanup_exc:
            print(f"error: {cleanup_exc}", file=sys.stderr)
            if rc == 0:
                rc = 1
    return rc


if __name__ == "__main__":
    raise SystemExit(main())
