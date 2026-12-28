"""Matched build-only trials. The caller owns isolation, toolchain and command execution."""

from __future__ import annotations

from collections.abc import Callable
import hashlib
import math
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from types import ModuleType
from typing import Any


Build = Callable[[str, Path, Path, Path, str | None], dict[str, Any]]
MODES = (
    ("cold-cargo", "cargo"),
    ("cold-forge", "forge"),
    ("primed-forge-fresh-target", "forge"),
    ("retained-cargo", "cargo"),
    ("retained-forge", "forge"),
)


class _Arm:
    def __init__(self, directory: Path, source: Path) -> None:
        started = time.monotonic()
        self.directory = directory
        self.source = source
        self.project = directory / "project"
        self.state = directory / "state"
        self.target = directory / "target"
        self.state.mkdir()
        self.target.mkdir()
        self._copy_project()
        self.prepare_s = time.monotonic() - started

    def _copy_project(self) -> None:
        shutil.copytree(self.source, self.project, symlinks=True)
        self.project.chmod(self.project.stat().st_mode | 0o700)

    def reset_except_store(self) -> None:
        # Retain only FORGE_STORE, not a primed Cargo registry, HOME, target,
        # or project-local cache. Keep the same paths for cache identity.
        store = self.state / "store"
        if store.is_symlink() or not store.is_dir():
            raise RuntimeError(f"{self.directory.name}: prime did not create a private Forge store")
        saved_store = self.directory / "primed-store"
        store.rename(saved_store)
        for path in (self.state, self.target, self.project):
            if path.is_symlink():
                raise RuntimeError(f"{self.directory.name}: non-private prime output at {path}")
            for directory, _, _ in os.walk(path):
                entry = Path(directory)
                entry.chmod(entry.stat().st_mode | 0o700)
            # Leave file modes alone: target artifacts can be hardlinked to the store.
            shutil.rmtree(path)
        self.state.mkdir()
        self.target.mkdir()
        self._copy_project()
        saved_store.rename(store)

    def observe(
        self,
        build: Build,
        engine: str,
        variant: str,
        markers: dict[str, str | None],
        prepare_s: float,
        reference: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        details = build(engine, self.project, self.state, self.target, None)
        seconds = details.get("build_s")
        if type(seconds) not in (int, float) or not math.isfinite(seconds) or seconds < 0:
            raise RuntimeError(f"{self.directory.name} {variant}: invalid build_s: {seconds!r}")
        with tempfile.TemporaryDirectory(prefix="verify-", dir=self.directory) as home:
            outputs = self._binary_outputs(Path(home), variant)
        marker = markers[variant]
        help_text = outputs["kithyard_help"]["stdout"]
        for known in (value for value in markers.values() if value is not None):
            if (known in help_text) != (known == marker):
                raise RuntimeError(
                    f"{self.directory.name} {variant}: --help expected marker {marker!r}; "
                    f"unexpected presence/absence of {known!r}"
                )
        verification: dict[str, Any] = {
            "expected_marker": marker,
            "help_sha256": hashlib.sha256(help_text.encode()).hexdigest(),
            "kithyard_version": outputs["kithyard_version"]["stdout"],
            "daemon_version": outputs["daemon_version"]["stdout"],
        }
        if reference is None:
            verification["outputs"] = outputs
        else:
            expected = reference["verification"]["outputs"]
            mismatches = [name for name, value in outputs.items() if value != expected[name]]
            if mismatches:
                raise RuntimeError(
                    f"{self.directory.name} {variant}: output differs from clean Cargo reference: "
                    + ", ".join(mismatches)
                )
            verification["matches_clean_reference"] = True
        return {**details, "variant": variant, "prepare_s": prepare_s, "verification": verification}

    def _binary_outputs(self, home: Path, variant: str) -> dict[str, dict[str, str]]:
        env = {"HOME": str(home), "LC_ALL": "C", "TERM": "dumb", "NO_COLOR": "1"}
        outputs = {}
        for key, binary, flag in (
            ("kithyard_help", "kithyard", "--help"),
            ("kithyard_version", "kithyard", "--version"),
            ("daemon_version", "kithyard-daemon", "--version"),
        ):
            executable = self.target / "debug" / binary
            label = f"{self.directory.name} {variant} {binary} {flag}"
            if not executable.resolve().is_relative_to(self.directory) or not executable.is_file():
                raise RuntimeError(f"{label}: missing or non-private binary at {executable}")
            try:
                result = subprocess.run(
                    [str(executable), flag], cwd=home, env=env, stdin=subprocess.DEVNULL,
                    capture_output=True, check=False, timeout=20,
                )
            except (OSError, subprocess.TimeoutExpired) as exc:
                raise RuntimeError(f"{label}: verification failed: {exc}") from exc
            if result.returncode or not result.stdout:
                raise RuntimeError(
                    f"{label}: verification failed (exit {result.returncode}): {result.stderr[-1024:]!r}"
                )
            # Keep trailing whitespace and line endings; compare both streams verbatim.
            outputs[key] = {"stdout": result.stdout.decode(), "stderr": result.stderr.decode()}
        return outputs


def _edit_path(legacy: ModuleType, project: Path) -> Path:
    path = project / legacy.EDIT_TARGET_REL
    # The immutable base may have read-only directories. Touch only private copies.
    if path.resolve() != path:
        raise RuntimeError(f"refusing to prepare symlinked edit path {path}")
    path.parent.chmod(path.parent.stat().st_mode | 0o700)
    return path


def _next_edit(path: Path, edit_a: dict[str, str], edit_b: dict[str, str]) -> None:
    # Both replacements come from the real edit helper; use B in place of A without
    # restoring the base, replacing the project, or churning unrelated source mtimes.
    if path.resolve() != path or not path.is_file():
        raise RuntimeError(f"refusing to replace non-private edit path {path}")
    content = path.read_bytes()
    before, after = edit_a["new"].encode(), edit_b["new"].encode()
    if content.count(before) != 1 or after in content:
        raise RuntimeError(f"expected exactly one edit-a and no edit-b in {path}")
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as temp:
        replacement = Path(temp.name)
        try:
            temp.write(content.replace(before, after, 1))
            temp.close()
            shutil.copymode(path, replacement)
            replacement.replace(path)
        finally:
            replacement.unlink(missing_ok=True)


def run_trials(legacy: ModuleType, root: Path, source: Path, rounds: int, build: Build) -> dict[str, Any]:
    """Enter with empty scratch and a separate sanitized source tree. Build must raise on failure.

    The callback gets private precreated state and target directories, with its Forge store
    at state/store. Within an arm the project, state and target paths stay fixed. A cold or
    primed-store label describes the starting condition of edit A; edit B retains A's state.
    Build time comes from the callback; preparation is distinct and never includes priming.
    """
    root, source = root.resolve(), source.resolve()
    if rounds < 1:
        raise ValueError("rounds must be at least 1")
    if not root.is_dir() or any(root.iterdir()) or root.is_relative_to(source) or not source.is_dir():
        raise ValueError("trial root must be an empty directory separate from the source tree")

    markers = {"base": None, "edit-a": legacy.EDIT_A_MARKER, "edit-b": legacy.EDIT_B_MARKER}
    references = {}
    edits = {}
    for variant, marker in markers.items():
        with tempfile.TemporaryDirectory(prefix=f"reference-{variant}-", dir=root) as directory:
            arm = _Arm(Path(directory), source)
            started = time.monotonic()
            if marker is not None:
                _edit_path(legacy, arm.project)
                edits[variant] = legacy.apply_source_edit(arm.project, marker)
            references[variant] = arm.observe(
                build, "cargo", variant, markers, arm.prepare_s + (time.monotonic() - started),
            )

    trials = []
    for index in range(rounds):
        shift = index % len(MODES)
        for mode, engine in MODES[shift:] + MODES[:shift]:
            with tempfile.TemporaryDirectory(prefix=f"round-{index + 1}-{mode}-", dir=root) as directory:
                arm = _Arm(Path(directory), source)
                prime = None
                if mode not in ("cold-cargo", "cold-forge"):
                    prime = arm.observe(build, engine, "base", markers, 0.0, references["base"])
                started = time.monotonic()
                if mode == "primed-forge-fresh-target":
                    arm.reset_except_store()
                edit_path = _edit_path(legacy, arm.project)
                edit_a = legacy.apply_source_edit(arm.project, legacy.EDIT_A_MARKER)
                first = arm.observe(
                    build, engine, "edit-a", markers, time.monotonic() - started, references["edit-a"],
                )
                started = time.monotonic()
                _next_edit(edit_path, edit_a, edits["edit-b"])
                second = arm.observe(
                    build, engine, "edit-b", markers, time.monotonic() - started, references["edit-b"],
                )
                trials.append({
                    "round": index + 1, "mode": mode, "engine": engine, "prepare_s": arm.prepare_s,
                    "prime": prime, "observations": [first, second],
                })
    return {"references": references, "trials": trials}
