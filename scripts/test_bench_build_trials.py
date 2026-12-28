"""Tiny scheduler fixtures; no Cargo, Forge, containers, or actual Rust binaries."""

from __future__ import annotations

import importlib.util
import json
import os
from pathlib import Path
import shlex
import tempfile
import unittest
from unittest import mock

if __package__:
    from .bench_build_trials import run_trials
else:
    from bench_build_trials import run_trials


spec = importlib.util.spec_from_file_location(
    "bench_kithyard_rust", Path(__file__).with_name("bench-kithyard-rust.py"),
)
assert spec is not None and spec.loader is not None
legacy = importlib.util.module_from_spec(spec)
spec.loader.exec_module(legacy)


class BuildTrialTests(unittest.TestCase):
    def setUp(self) -> None:
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.workspace = Path(temp.name)
        self.source = self.workspace / "base"
        self.root = self.workspace / "scratch"
        self.root.mkdir()
        self.source_args = self.source / legacy.EDIT_TARGET_REL
        self.source_args.parent.mkdir(parents=True)
        self.base_text = f"pub struct Args;\n#[command({legacy.EDIT_ANCHOR})]\n"
        self.source_args.write_text(self.base_text, encoding="utf-8")
        self.calls: list[dict] = []
        self.previous_arm: Path | None = None

    def build(self, engine: str, project: Path, state: Path, target: Path, rustflags: str | None) -> dict:
        self.assertIsNone(rustflags)
        self.assertTrue(project.is_absolute() and state.is_absolute() and target.is_absolute())
        self.assertEqual(project.parent, state.parent)
        self.assertEqual(project.parent, target.parent)
        self.assertTrue(state.is_dir() and target.is_dir())
        if self.previous_arm is not None and project.parent != self.previous_arm:
            self.assertFalse(self.previous_arm.exists(), "previous arm was not cleaned before the next")
        self.previous_arm = project.parent
        args = (project / legacy.EDIT_TARGET_REL).read_text(encoding="utf-8")
        marker = next((m for m in (legacy.EDIT_A_MARKER, legacy.EDIT_B_MARKER) if m in args), None)
        variant = {None: "base", legacy.EDIT_A_MARKER: "edit-a", legacy.EDIT_B_MARKER: "edit-b"}[marker]
        expected = self.base_text
        if marker is not None:
            expected = expected.replace(legacy.EDIT_ANCHOR, f'{legacy.EDIT_ANCHOR[:-1]} {marker}"')
        self.assertEqual(args, expected)

        self.calls.append({
            "engine": engine, "variant": variant, "path": (project, state, target),
            "state": self.previous(state / "home" / "stamp"),
            "registry": self.previous(state / "cargo-home" / "stamp"),
            "target": self.previous(target / "stamp"), "store": self.previous(state / "store" / "stamp"),
            "empty_target": not any(target.iterdir()),
            "project_cache": self.previous(project / ".forge" / "stamp"),
        })
        if engine == "forge":
            cache = project / ".forge"
            cache.mkdir(exist_ok=True)
            (cache / "stamp").write_text(variant, encoding="utf-8")
        for relative in ("home", "cargo-home") + (("store",) if engine == "forge" else ()):
            directory = state / relative
            directory.mkdir(exist_ok=True)
            (directory / "stamp").write_text(variant, encoding="utf-8")
        (target / "stamp").write_text(variant, encoding="utf-8")
        debug = target / "debug"
        debug.mkdir(exist_ok=True)
        guard = (
            'test -z "${RUSTC_WRAPPER+x}${FORGE_STORE+x}${COLUMNS+x}" || exit 18\n'
            'test "$PWD" = "$HOME" || exit 19\n'
        )
        help_text = "Kithyard fixture" + (f" {marker}" if marker is not None else "")
        self.executable(debug / "kithyard", guard + (
            f'case "$1" in\n--help) printf "%s\\r\\n" {shlex.quote(help_text)};;\n'
            '--version) printf "kithyard 0.1.0\\n";;\n*) exit 20;;\nesac\n'
        ))
        self.executable(debug / "kithyard-daemon", guard + (
            'test "$1" = --version || exit 20\nprintf "kithyard-daemon 0.1.0\\n"\n'
        ))
        return {"build_s": 0.125, "fixture_engine": engine}

    @staticmethod
    def previous(path: Path) -> str | None:
        return path.read_text(encoding="utf-8") if path.exists() else None

    @staticmethod
    def executable(path: Path, commands: str) -> None:
        path.write_text("#!/bin/sh\n" + commands, encoding="utf-8")
        path.chmod(0o755)

    def test_matched_rounds_rotate_and_each_arm_has_only_its_intended_state(self) -> None:
        self.source_args.chmod(0o444)
        self.source_args.parent.chmod(0o555)
        self.addCleanup(self.source_args.parent.chmod, 0o755)
        with mock.patch.dict(os.environ, {"RUSTC_WRAPPER": "bad", "FORGE_STORE": "bad", "COLUMNS": "4"}):
            result = run_trials(legacy, self.root, self.source, 2, self.build)
        self.assertEqual(json.loads(json.dumps(result)), result)
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertEqual(self.source_args.read_text(encoding="utf-8"), self.base_text)
        self.assertEqual(self.source_args.stat().st_mode & 0o777, 0o444)
        modes = ["cold-cargo", "cold-forge", "primed-forge-fresh-target", "retained-cargo", "retained-forge"]
        trials = result["trials"]
        self.assertEqual([(row["round"], row["mode"]) for row in trials],
                         [(1, mode) for mode in modes] + [(2, mode) for mode in modes[1:] + modes[:1]])
        self.assertEqual(list(result["references"]), ["base", "edit-a", "edit-b"])
        for variant, call in zip(result["references"], self.calls[:3], strict=True):
            self.assertEqual((call["engine"], call["variant"]), ("cargo", variant))
            self.assertTrue(call["empty_target"])
            self.assertIsNone(call["state"])
            self.assertTrue(result["references"][variant]["verification"]["outputs"]["kithyard_help"]["stdout"]
                            .endswith("\r\n"))
        call_index = 3
        for trial in trials:
            engine, mode = trial["engine"], trial["mode"]
            is_cold, is_store = mode.startswith("cold-"), mode == "primed-forge-fresh-target"
            self.assertGreaterEqual(trial["prepare_s"], 0)
            if is_cold:
                self.assertIsNone(trial["prime"])
            else:
                prime = self.calls[call_index]
                self.assertEqual(prime["engine"], engine)
                self.assertEqual(prime["variant"], "base")
                self.assertIsNone(prime["state"])
                self.assertIsNone(prime["store"])
                self.assertTrue(prime["empty_target"])
                self.assertEqual(trial["prime"]["build_s"], 0.125)
                self.assertTrue(trial["prime"]["verification"]["matches_clean_reference"])
                call_index += 1
            first, second = self.calls[call_index:call_index + 2]
            call_index += 2
            self.assertEqual([first["variant"], second["variant"]], ["edit-a", "edit-b"])
            self.assertEqual([first["engine"], second["engine"]], [engine, engine])
            self.assertEqual(first["path"], second["path"])
            if not is_cold:
                self.assertEqual(first["path"], prime["path"])
            self.assertEqual(first["empty_target"], is_cold or is_store)
            self.assertEqual(first["target"], None if is_cold or is_store else "base")
            self.assertEqual(first["state"], first["target"])
            self.assertEqual(first["registry"], first["state"])
            self.assertEqual(first["store"], "base" if engine == "forge" and not is_cold else None)
            self.assertEqual(first["project_cache"], "base" if mode == "retained-forge" else None)
            self.assertEqual(second["project_cache"], "edit-a" if engine == "forge" else None)
            self.assertEqual(second["state"], "edit-a")
            self.assertEqual(second["registry"], "edit-a")
            self.assertEqual(second["target"], "edit-a")
            self.assertEqual(second["store"], "edit-a" if engine == "forge" else None)
            for variant, obs in zip(("edit-a", "edit-b"), trial["observations"], strict=True):
                self.assertEqual(obs["variant"], variant)
                self.assertEqual(obs["build_s"], 0.125)
                self.assertEqual(obs["fixture_engine"], engine)
                verified = obs["verification"]
                self.assertTrue(verified["matches_clean_reference"])
                self.assertNotIn("outputs", verified)
                self.assertEqual(verified["help_sha256"], result["references"][variant]["verification"]["help_sha256"])
                self.assertEqual(verified["daemon_version"], "kithyard-daemon 0.1.0\n")
        self.assertEqual(call_index, len(self.calls))

    def test_verifier_rejects_stale_help_and_verbatim_drift_in_each_output(self) -> None:
        for output, diagnostic in (
            ("stale_marker", "expected marker"),
            ("kithyard_help", "kithyard_help"),
            ("kithyard_version", "kithyard_version"),
            ("daemon_version", "daemon_version"),
        ):
            with self.subTest(output=output):
                def drift(engine: str, project: Path, state: Path, target: Path, rustflags: str | None) -> dict:
                    details = self.build(engine, project, state, target, rustflags)
                    if engine == "forge":
                        debug = target / "debug"
                        if output == "daemon_version":
                            self.executable(debug / "kithyard-daemon", 'printf "kithyard-daemon 0.1.0 \\n"\n')
                        else:
                            cli = debug / "kithyard"
                            data = cli.read_text(encoding="utf-8")
                            old, new = {
                                "stale_marker": (legacy.EDIT_A_MARKER, legacy.EDIT_B_MARKER),
                                "kithyard_help": ('%s\\r\\n', '%s\\n'),
                                "kithyard_version": ('0.1.0\\n', '0.1.0 \\n'),
                            }[output]
                            self.assertIn(old, data)
                            cli.write_text(data.replace(old, new), encoding="utf-8")
                    return details

                with self.assertRaisesRegex(RuntimeError, diagnostic):
                    run_trials(legacy, self.root, self.source, 1, drift)
                self.assertEqual(list(self.root.iterdir()), [])

    def test_build_failure_cleans_state_and_stops(self) -> None:
        def fail(engine: str, project: Path, state: Path, target: Path, rustflags: str | None) -> dict:
            details = self.build(engine, project, state, target, rustflags)
            if engine == "forge" and self.calls[-1]["variant"] == "base":
                raise RuntimeError("fixture prime failed")
            return details

        with self.assertRaisesRegex(RuntimeError, "fixture prime failed"):
            run_trials(legacy, self.root, self.source, 2, fail)
        self.assertEqual(len(self.calls), 8)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_verifier_does_not_use_a_binary_outside_an_arm(self) -> None:
        external = self.workspace / "external-daemon"
        self.executable(external, 'printf "kithyard-daemon 0.1.0\\n"\n')

        def escaped_binary(engine: str, project: Path, state: Path, target: Path, rustflags: str | None) -> dict:
            details = self.build(engine, project, state, target, rustflags)
            daemon = target / "debug/kithyard-daemon"
            daemon.unlink()
            daemon.symlink_to(external)
            return details

        with self.assertRaisesRegex(RuntimeError, "non-private binary"):
            run_trials(legacy, self.root, self.source, 1, escaped_binary)
        self.assertEqual(list(self.root.iterdir()), [])
        self.assertTrue(external.is_file())

    def test_requires_empty_scratch_and_positive_rounds(self) -> None:
        with self.assertRaisesRegex(ValueError, "rounds"):
            run_trials(legacy, self.root, self.source, 0, self.build)
        sentinel = self.root / "unowned"
        sentinel.touch()
        with self.assertRaisesRegex(ValueError, "empty directory"):
            run_trials(legacy, self.root, self.source, 1, self.build)
        self.assertTrue(sentinel.exists())
        self.assertEqual(self.calls, [])


if __name__ == "__main__":
    unittest.main()
