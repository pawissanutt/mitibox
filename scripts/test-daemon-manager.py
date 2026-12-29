#!/usr/bin/env python3
"""Run with Python 3.11+ and prebuilt target/debug/{mitibox,mitiboxd} on Linux.

Needs strip, installer coreutils/flock, pidfds, and an accessible /dev/fuse. No builds,
image pulls, mounts, or real service manager calls. Runs one ordered manual-mode journey.
"""

import json
import os
import re
import select
import signal
import socket
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
import manager_fixture as fixture  # noqa: E402


def report(f, action, *flags, outcome, state=None, cli=None):
    args = (cli or f.cli, "daemon", action, "--json", *flags)
    rc, out, err = f.invoke(*args)
    details = f"{args!r} exited {rc}\nstdout: {out}\nstderr: {err}"
    try:
        data = json.loads(out)
    except json.JSONDecodeError as exc:
        raise AssertionError(f"expected daemon JSON: {details}") from exc
    assert (rc != 0) == (outcome in ("error", "rolled_back")), details
    assert data["schema"] == "mitibox.daemon.v1" and data["action"] == action, details
    assert data["outcome"] == outcome, details
    if state is not None:
        assert data["state"] == state, details
    if state in ("healthy", "external"):
        assert type(data["pid"]) is int and data["pid"] > 0, details
    if state == "stopped":
        assert data["pid"] is None, details
    if outcome == "preview":
        assert re.fullmatch(r"[0-9a-f]{64}", data["approval"]), details
    elif outcome in ("applied", "unchanged", "status"):
        assert data["approval"] is None, details
    return data


def apply(f, action, *flags, before, after, outcome="applied"):
    preview = report(f, action, *flags, outcome="preview", state=before)
    return report(f, action, *flags, "--approve", preview["approval"], outcome=outcome, state=after)


def unmodified(before, *roots):
    after = fixture.snapshot(*roots)
    diff = sorted(str(p) for p in before.keys() | after.keys() if before.get(p) != after.get(p))
    assert not diff, f"preview or refused approval changed: {diff}"


def ready(path):
    with socket.socket(socket.AF_UNIX) as client:
        client.settimeout(0.2)
        try:
            client.connect(str(path))
        except (FileNotFoundError, ConnectionRefusedError, TimeoutError):
            return False
    return True


def wait_for(predicate, child, output, description):
    deadline = time.monotonic() + fixture.TIMEOUT
    while time.monotonic() < deadline:
        if child.poll() is not None:
            raise AssertionError(f"process exited {child.returncode} before {description}: {output()}")
        if predicate():
            return
        time.sleep(0.025)
    raise AssertionError(f"timed out waiting for {description}: {output()}")


def assert_build(f, target, pid):
    assert f.current.readlink() == target, f"wrong current build: {f.current.readlink()}"
    exe = Path(f"/proc/{pid}/exe").readlink()
    assert exe == f.current.parent / target / "bin/mitiboxd", f"unexpected daemon executable: {exe}"


def setup(f):
    bundle, target = f.bundle("initial")
    flags = ("--mode", "manual", "--bundle", bundle)
    roots = (f.home, f.runtime, bundle)
    before = fixture.snapshot(*roots)
    preview = report(f, "setup", *flags, outcome="preview", state="stopped")
    unmodified(before, *roots)
    token = preview["approval"]
    wrong = ("1" if token[0] == "0" else "0") + token[1:]
    report(f, "setup", *flags, "--approve", wrong, outcome="error", state="stopped")
    unmodified(before, *roots)

    with f.command(f.daemon, "--fake-runtime", "--socket", f.socket) as (child, output):
        wait_for(lambda: ready(f.socket), child, output, "external daemon socket")
        external = report(f, "status", outcome="status", state="external")
        assert external["pid"] == child.pid, external
        report(f, "setup", *flags, outcome="error", state="external")
        assert not f.prefix.exists(), "setup touched the prefix while an external daemon was listening"
        assert child.poll() is None and ready(f.socket), "setup stopped the external daemon"
    f.socket.unlink(missing_ok=True)

    pid = apply(f, "setup", *flags, before="stopped", after="healthy")["pid"]
    assert_build(f, target, pid)
    repeat = report(f, "setup", *flags, outcome="unchanged", state="healthy")
    assert repeat["pid"] == pid, repeat
    assert_build(f, target, pid)
    assert report(f, "status", cli=f.installed, outcome="status", state="healthy")["pid"] == pid
    print("ok: read-only preview, approval mismatch, external daemon and repeated manual setup")


def lifecycle(f):
    apply(f, "stop", before="healthy", after="stopped")
    report(f, "stop", outcome="unchanged", state="stopped")
    f.check_foreign_process(report, wait_for, ready)
    f.current.unlink()
    apply(f, 'repair', before='stopped', after='stopped')
    report(f, 'repair', outcome='unchanged', state='stopped')
    with socket.socket(socket.AF_UNIX) as stale:
        stale.bind(str(f.socket))
    assert f.socket.is_socket() and not ready(f.socket), "fixture did not create a stale socket"
    pid = apply(f, "start", before="stopped", after="healthy")["pid"]
    repeat = report(f, "start", outcome="unchanged", state="healthy")
    assert repeat["pid"] == pid, repeat
    renewed = apply(f, "restart", before="healthy", after="healthy")
    assert renewed["pid"] != pid, renewed
    print("ok: idempotent start/stop, stale socket recovery and restart")


def preserve(f):
    def env_command(*args):
        _, out, _ = f.invoke(f.installed, "--json", "env", *args, check=True)
        return json.loads(out)

    project = f.root / "project"
    project.mkdir()
    (project / "README").write_text("test project\n")
    created = env_command("create", "--from-dir", project, "--name", "keep-me")["environment"]
    env_id = created["env_id"]
    assert created["state"] == {"state": "stopped"}, created
    data = f.state / "envs" / env_id / "backing/data/manager-test"
    cache = f.state / "rust-cache/manager-test"
    cache.parent.mkdir(mode=0o700)
    data.write_bytes(b"persistent environment data\n")
    cache.write_bytes(b"cache contents\n")
    original = env_command("list")
    assert len(original) == 1 and original[0]["env_id"] == env_id, original
    assert original[0]["state"] == {"state": "stopped"}, original

    def verify():
        current = env_command("list")
        assert current == original, f"stopped environment changed: {current}"
        assert data.read_bytes() == b"persistent environment data\n", "environment data was changed"
        assert cache.read_bytes() == b"cache contents\n", "cache was changed"

    return verify


def rust(f, verify):
    def access(data):
        plan = data["plan"]["target_rust"]
        return plan and (plan["projects"], plan["forge_projects"])

    def capable():
        _, out, _ = f.invoke(f.installed, "--json", "status", check=True)
        return "rust_offline_deps_v1" in json.loads(out)["capabilities"]["supported"]

    missing = f.root / "no-rust-image"
    missing.touch()
    report(f, "rust", "--allow", "demo", outcome="error", state="healthy")
    missing.unlink()
    roots = (f.home, f.runtime)
    before = fixture.snapshot(*roots)
    preview = report(f, "rust", "--allow", "demo", outcome="preview", state="healthy")
    assert preview["plan"]["rust"] is None and preview["plan"]["disconnect_sessions"], preview
    unmodified(before, *roots)
    assert not capable()

    # A daemon that can't start with Rust must not cost the owner the one that worked.
    broken = f.root / "broken-rust-image"
    broken.touch()
    apply(f, "rust", "--allow", "demo", before="healthy", after="healthy", outcome="rolled_back")
    broken.unlink()
    assert report(f, "status", outcome="status", state="healthy")["plan"]["rust"] is None
    assert not capable()
    verify()

    allowed = apply(f, "rust", "--allow", "demo", before="healthy", after="healthy")
    assert access(allowed) == (["demo"], []) and capable(), allowed
    argv = Path(f"/proc/{allowed['pid']}/cmdline").read_bytes().split(b"\0")
    assert argv[argv.index(b"--rust-allow-project") + 1] == b"demo", argv
    assert b"--trusted-dev-project" not in argv, argv
    report(f, "rust", "--allow", "demo", outcome="unchanged", state="healthy")
    # A cache limit belongs to an allowed project and reaches its daemon, and nothing else changes.
    report(f, "rust", "--cache-limit", "other=9000000000", outcome="error", state="healthy")
    raised = apply(f, "rust", "--cache-limit", "demo=9000000000", before="healthy", after="healthy")
    assert raised["plan"]["target_rust"]["cache_limits"] == {"demo": 9000000000}, raised
    assert access(raised) == (["demo"], []), raised
    def limits():
        # What offline builds go by, whether or not a daemon runs.
        saved = json.loads(next(f.state.rglob("budgets.json")).read_text())
        return saved.get("per_project_max_bytes") or {}

    assert limits() == {"demo": 9000000000}
    report(f, "rust", "--cache-limit", "demo=9000000000", outcome="unchanged", state="healthy")
    # Unreadable limits refuse the change and leave the running daemon alone.
    saved = next(f.state.rglob("budgets.json"))
    good, pid = saved.read_text(), raised["pid"]
    saved.write_text("{")
    refused = apply(f, "rust", "--default-cache-limit", "demo", before="healthy", after="healthy", outcome="error")
    assert refused["pid"] == pid, refused
    saved.write_text(good)
    undone = apply(f, "rust", "--default-cache-limit", "demo", before="healthy", after="healthy")
    assert undone["plan"]["target_rust"]["cache_limits"] == {}, undone
    assert limits() == {}
    apply(f, "stop", before="healthy", after="stopped")
    apply(f, "rust", "--cache-limit", "demo=9000000000", before="stopped", after="stopped")
    assert limits() == {"demo": 9000000000}
    apply(f, "rust", "--default-cache-limit", "demo", before="stopped", after="stopped")
    assert limits() == {}
    apply(f, "start", before="stopped", after="healthy")
    # Withdrawing the last project turns Rust off, and its limit must not outlive that.
    apply(f, "rust", "--cache-limit", "demo=9000000000", before="healthy", after="healthy")
    apply(f, "rust", "--withdraw", "demo", before="healthy", after="healthy")
    assert limits() == {}
    apply(f, "rust", "--allow", "demo", before="healthy", after="healthy")
    # Forge is a further permission, and allowing another project keeps the first.
    both = apply(f, "rust", "--allow", "other", "--forge", before="healthy", after="healthy")
    assert access(both) == (["demo", "other"], ["other"]), both
    apply(f, "restart", before="healthy", after="healthy")
    assert capable(), "restart lost the permission"
    apply(f, "stop", before="healthy", after="stopped")
    one = apply(f, "rust", "--withdraw", "other", before="stopped", after="stopped")
    assert access(one) == (["demo"], []), one
    apply(f, "start", before="stopped", after="healthy")
    # The daemon would read an empty list as every project, so the last one turns Rust off.
    none = apply(f, "rust", "--withdraw", "demo", before="healthy", after="healthy")
    assert access(none) is None and not capable(), none
    report(f, "rust", "--withdraw", "demo", outcome="unchanged", state="healthy")
    # Kept through the updates and the repair that follow.
    apply(f, "rust", "--allow", "demo", before="healthy", after="healthy")
    older, _ = f.bundle("no-rust-command")
    current = f.current.readlink()
    pid = report(f, "status", outcome="status", state="healthy")["pid"]
    refused = apply(f, "update", "--bundle", older, before="healthy", after="healthy", outcome="error")
    assert refused["pid"] == pid and f.current.readlink() == current, refused
    verify()
    print("ok: Rust permission: preview, rollback, allow, Forge, restart and withdraw")


def updates(f, verify):
    good, target = f.bundle("good-update")
    roots = (f.home, f.runtime, good)
    before = fixture.snapshot(*roots)
    preview = report(f, "update", "--bundle", good, outcome="preview", state="healthy")
    unmodified(before, *roots)
    good_report = report(f, "update", "--bundle", good, "--approve", preview["approval"],
                         outcome="applied", state="healthy")
    assert good_report["pid"] != preview["pid"], good_report
    assert_build(f, target, good_report["pid"])
    verify()

    broken, _ = f.bundle("broken-update", broken=True)
    storage = f.home / '.local/share/containers/storage/libpod'
    storage.rmdir()
    assert apply(f, 'update', '--bundle', broken, before='healthy', after='healthy', outcome='error')['pid'] == good_report['pid']
    storage.mkdir()
    rolled_back = apply(f, "update", "--bundle", broken, before="healthy", after="healthy",
                        outcome="rolled_back")
    assert rolled_back["pid"] != good_report["pid"], rolled_back
    assert_build(f, target, rolled_back["pid"])
    verify()
    print("ok: update and rollback preserve the stopped environment, data and cache")
    return target


def interrupt_and_repair(f, previous):
    candidate, target = f.bundle("interrupted-update")
    flags = ("--bundle", candidate)
    preview = report(f, "update", *flags, outcome="preview", state="healthy")
    marker = f.root / "preflight-reached"
    arm = f.root / "arm-preflight"
    arm.write_text(str(f.current.parent / target / "bin/mitiboxd"))
    try:
        with f.command(f.cli, "daemon", "update", "--json", *flags,
                       "--approve", preview["approval"]) as (child, output):
            # The embedded installer uses a fixed PATH. Pause at the first candidate
            # preflight, after its install/symlink switch but before update can commit.
            wait_for(marker.is_file, child, output, "candidate Podman preflight")
            pid = int(marker.read_text())
            fd = os.pidfd_open(pid)
            try:
                assert_build(f, target, pid)
                assert os.getpgid(pid) == pid, "expected an isolated candidate process group"
                fixture.kill_group(child.pid)
                assert child.wait(timeout=5) == -signal.SIGKILL, output()
                status = report(f, "status", outcome="status", state="starting")
                assert status["pid"] == pid and f.current.readlink() == target, status
                repaired = apply(f, "repair", before="starting", after="healthy")
                assert select.select([fd], [], [], 5)[0], "candidate survived repair"
            finally:
                os.close(fd)
    finally:
        arm.unlink()
    assert_build(f, previous, repaired["pid"])
    print("ok: interrupted update after switching builds, then repaired to the previous running build")


def main():
    if not __debug__:
        sys.exit("run without -O (the test uses assertions)")
    try:
        os.close(os.open("/dev/fuse", os.O_RDWR | os.O_CLOEXEC))
    except OSError as exc:
        sys.exit(f"the real daemon's preflight needs accessible /dev/fuse: {exc}")
    with tempfile.TemporaryDirectory(prefix="mitibox-manager-", dir="/tmp") as directory:
        f = fixture.Fixture(Path(directory))
        try:
            setup(f)
            lifecycle(f)
            verify = preserve(f)
            rust(f, verify)
            previous = updates(f, verify)
            interrupt_and_repair(f, previous)
            kept = report(f, "status", outcome="status", state="healthy")["plan"]["rust"]
            assert kept and kept["projects"] == ["demo"], kept
            verify()
            apply(f, "stop", before="healthy", after="stopped")
            report(f, "status", outcome="status", state="stopped")
            unexpected = f.root / "unexpected-tools"
            assert not unexpected.exists(), unexpected.read_text()
        except BaseException:
            log = f.state / "mitiboxd.log"
            if log.is_file():
                print(log.read_bytes()[-4000:].decode(errors="replace"), file=sys.stderr)
            raise
        finally:
            f.cleanup()


if __name__ == "__main__":
    main()
