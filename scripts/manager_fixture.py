"""Disposable Linux fixture for test-daemon-manager.py; never calls real Podman/systemd."""

import contextlib
import hashlib
import json
import os
import platform
import re
import shutil
import signal
import stat
import subprocess
import tempfile
import tomllib
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
HOST_TOOLS = "/usr/bin:/bin"
TIMEOUT = 30
NAMES = ("mitibox", "mitiboxd", "mitibox-quotafs")
IMAGE = "localhost/mitibox-node-shell@sha256:" + "a" * 64
RUST_IMAGE = "localhost/mitibox-rust-shell@sha256:" + "e" * 64

PODMAN_STUB = '''
args = sys.argv[1:]
if args[:1] == ["--remote=false"]:
    args = args[1:]
if args == ["info", "--format", "json"]:
    arm = ROOT / "arm-preflight"
    parent = os.getppid()
    if arm.is_file() and str(Path(f"/proc/{parent}/exe").readlink()) == arm.read_text():
        tmp = ROOT / "preflight-reached.tmp"
        tmp.write_text(str(parent))
        tmp.rename(ROOT / "preflight-reached")
        deadline = time.monotonic() + 40
        while os.getppid() == parent and time.monotonic() < deadline:
            time.sleep(0.05)
        sys.exit("test did not interrupt candidate preflight")
    print(json.dumps({"host": {"security": {"rootless": True}, "serviceIsRemote": False,
        "cgroupVersion": "v2", "cgroupControllers": ["cpu", "memory", "pids"],
        "idMappings": {key: [{"size": 65536}] for key in ("uidmap", "gidmap")}},
        "version": {"Version": "5.0.0"}}))
    sys.exit(0)
# Exercise the local-image-list fallback when a pinned digest is not directly indexed.
repo, digest = IMAGE.split("@")
image_id = "sha256:" + "b" * 64
if args == ["image", "inspect", "--format", "json", IMAGE]:
    sys.exit(1)
if args == ['image', 'inspect', '--format', 'json', IMAGE[:-64] + 'c' * 64]:
    print(json.dumps([{'Id': 'sha256:' + 'd' * 64, 'Digest': 'sha256:' + 'c' * 64}]))
    sys.exit(0)
if args == ["image", "inspect", "--format", "json", RUST_IMAGE]:
    if (ROOT / "no-rust-image").exists():
        sys.exit(1)
    print(json.dumps([{"Id": "sha256:" + "f" * 64, "Digest": "sha256:" + "e" * 64}]))
    sys.exit(0)
# The daemon's toolchain probe, answered as rust-shell does.
if args[:1] == ["run"] and args[-4:-1] == ["sha256:" + "f" * 64, "/bin/sh", "-c"]:
    if (ROOT / "broken-rust-image").exists():
        sys.exit("toolchain probe failed")
    print("RUSTC_RELEASE=1.100.1\\nRUSTC_COMMIT=" + "1" * 40 + "\\nCARGO_VERSION=cargo 1.100.1\\n"
          "TOOLCHAIN=1.100.1-x86_64-unknown-linux-gnu\\nTARGET=x86_64-unknown-linux-gnu")
    sys.exit(0)
loaded = ROOT / 'home/.local/share/containers/storage/libpod'
if args == ['load']:
    assert sys.argv[1] == '--remote=false' and sys.stdin.buffer.read() == b'node archive'
    loaded.mkdir(parents=True, exist_ok=False)
    sys.exit(0)
if args == ["images", "--format", "json"]:
    print(json.dumps([{"Id": image_id, "Names": [repo + ":v1"]}] if loaded.exists() else []))
    sys.exit(0)
if args == ["image", "inspect", "--format", "json", image_id]:
    print(json.dumps([{"Id": image_id, "Digest": digest}]))
    sys.exit(0)
if args in (["ps", "-a", "--no-trunc", "--format", "json"],
            ["unshare", "cat", "/proc/self/mountinfo"]):
    print("[]" if args[0] == "ps" else "")
    sys.exit(0)
if len(args) >= 3 and args[0] == "unshare":
    helper = Path(args[1]).resolve()
    if helper.name == "mitibox-quotafs" and helper.is_relative_to(ROOT):
        probe = args[2:]
        if probe == ["--probe-private"] or (len(probe) == 3
            and probe[0] in ("--probe", "--probe-overlay") and probe[1] == "--probe-dir"
            and Path(probe[2]).resolve().is_relative_to(ROOT)):
            os.execv(helper, [str(helper), *probe])
with (ROOT / "unexpected-tools").open("a") as log:
    print(sys.argv, file=log)
sys.exit("unexpected Podman invocation: " + repr(sys.argv))
'''

def host_tool(name):
    path = shutil.which(name, path=HOST_TOOLS)
    if not path:
        raise RuntimeError(f"required host tool not found: {name}")
    return path


def sha256(path):
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def snapshot(*roots):
    """Capture mutations without relying on wall-clock resolution or directory atimes."""
    result = {}
    for root in roots:
        for path in (root, *sorted(root.rglob("*"))):
            st = path.lstat()
            data = (path.readlink() if path.is_symlink() else
                    sha256(path) if stat.S_ISREG(st.st_mode) else None)
            result[path] = (st.st_ino, st.st_mode, st.st_mtime_ns, data)
    return result


def kill_group(group):
    assert group != os.getpgrp(), "refusing to signal the caller's process group"
    with contextlib.suppress(ProcessLookupError):
        os.killpg(group, signal.SIGKILL)


class Fixture:
    def __init__(self, root):
        self.root = root
        self.home, self.runtime, tools, stripped = (
            root / name for name in ("home", "run", "tools", "stripped")
        )
        for directory in (self.home, self.runtime, tools, stripped):
            directory.mkdir(mode=0o700)
        self.prefix = self.home / ".local"
        self.state = self.prefix / "share/mitibox"
        self.current = self.prefix / "lib/mitibox/current"
        self.socket = self.runtime / "mitibox/mitiboxd.sock"
        self.cli = stripped / "mitibox"
        self.daemon = stripped / "mitiboxd"
        self.installed = self.prefix / "bin/mitibox"
        self.env = {
            "HOME": str(self.home), "XDG_RUNTIME_DIR": str(self.runtime),
            "PATH": f"{tools}:{self.installed.parent}", "LC_ALL": "C",
            "TMPDIR": str(root), "TOKIO_WORKER_THREADS": "2",
            "DBUS_SESSION_BUS_ADDRESS": f"unix:path={self.runtime}/no-bus",
        }
        constants = f"ROOT = Path({str(root)!r})\nIMAGE = {IMAGE!r}\nRUST_IMAGE = {RUST_IMAGE!r}\n"
        scripts = {
            "podman": PODMAN_STUB,
            "systemctl": 'with (ROOT / "unexpected-tools").open("a") as log: '
                         'print(sys.argv, file=log)\nsys.exit("systemd is not available here")\n',
        }
        for name, body in scripts.items():
            tool = tools / name
            tool.write_text(f"#!{host_tool('python3')}\n"
                            "import json, os, sys, time\nfrom pathlib import Path\n"
                            + constants + body)
            tool.chmod(0o755)
        for path in (self.cli, self.daemon):
            source = REPO / "target/debug" / path.name
            if not source.is_file():
                raise RuntimeError(f"build {source} before running this test")
            self.invoke(host_tool("strip"), "-o", path, source, check=True)
        shutil.copy2("/bin/true", stripped / NAMES[2])
        # Keep the real package/protocol versions; revisions distinguish the test builds.
        self.version = tomllib.loads((REPO / "Cargo.toml").read_text())["workspace"]["package"]["version"]
        source = (REPO / "crates/mitibox-protocol/src/version.rs").read_text()
        self.protocol = {part: int(re.findall(rf"PROTOCOL_{part.upper()}: u16 = (\d+);", source)[0])
                         for part in ("major", "minor")}

    def bundle(self, label, *, broken=False):
        root = self.root / label
        (root / "bin").mkdir(parents=True)
        for name in NAMES:
            shutil.copy2(self.cli.parent / name, root / "bin" / name)
        if broken:
            # Valid checksums/executable mode, but fails when the manager boots it.
            # Lose the previous image during startup. Rollback must reload its archive.
            (root / "bin/mitiboxd").write_text(
                '#!/bin/sh\n/usr/bin/rmdir "$HOME/.local/share/containers/storage/libpod" || exit 96\nexit 97\n'
            )
        if label == 'no-rust-command':
            # Like an older build: its daemon starts, but its manager can't read the permission.
            (root / "bin/mitibox").write_text("#!/bin/sh\nexit 1\n")
        shutil.copy2(REPO / "scripts/bundle/install.sh", root / "install.sh")
        for name in ("install", "doctor"):
            shutil.copy2(REPO / f"docs/{name}.md", root / f"{name.upper()}.md")
        manifest = {
            "schema": "mitibox.bundle.v1", "version": self.version,
            "target": f"{platform.machine()}-unknown-linux-gnu",
            "source_revision": hashlib.sha256(label.encode()).hexdigest()[:40],
            "rustc_version": "integration fixture (prebuilt target/debug)",
            "protocol_version": self.protocol,
            "binaries": [{"name": name, "path": f"bin/{name}", "sha256": sha256(root / "bin" / name),
                          "size": (root / "bin" / name).stat().st_size} for name in NAMES],
            "images": [{"profile": "node-shell", "reference": IMAGE, "required": True, "archive": None},
                       {"profile": "rust-shell", "reference": RUST_IMAGE, "required": False, "archive": None}],
        }
        if broken:
            manifest['images'][0]['reference'] = IMAGE[:-64] + 'c' * 64
        if label in ('initial', 'login', 'good-update'):
            archive = root / 'images/node-shell.tar'
            archive.parent.mkdir()
            archive.write_bytes(b'node archive')
            manifest['images'][0]['archive'] = {'path': 'images/node-shell.tar',
                                              'sha256': sha256(archive), 'size': archive.stat().st_size}
        (root / "bundle.json").write_text(json.dumps(manifest, indent=2) + "\n")
        files = sorted(p for p in root.rglob("*") if p.is_file())
        (root / "SHA256SUMS").write_text("".join(f"{sha256(p)}  {p.relative_to(root)}\n" for p in files))
        return root, Path("versions") / f"{self.version}-{sha256(root / 'bundle.json')[:12]}"

    @contextlib.contextmanager
    def command(self, *args):
        # Files rather than pipes: even a daemon incorrectly inheriting stdio can't hang reads.
        with (tempfile.TemporaryFile(dir=self.root) as out,
              tempfile.TemporaryFile(dir=self.root) as err):
            child = subprocess.Popen(args, cwd=self.root, env=self.env, stdin=subprocess.DEVNULL,
                                     stdout=out, stderr=err, start_new_session=True)

            def output():
                return tuple(os.pread(file.fileno(), 256_000, 0).decode(errors="replace")
                             for file in (out, err))

            try:
                yield child, output
            finally:
                if child.returncode is None:
                    kill_group(child.pid)
                    child.wait(timeout=5)

    def invoke(self, *args, check=False):
        with self.command(*args) as (child, output):
            try:
                rc = child.wait(timeout=TIMEOUT)
            except subprocess.TimeoutExpired as exc:
                raise AssertionError(f"timed out: {args!r}\n{output()}") from exc
            out, err = output()
        if check:
            assert rc == 0, f"{args!r} exited {rc}\nstdout: {out}\nstderr: {err}"
        return rc, out, err

    def check_foreign_process(self, report, wait_for, ready):
        # Even the installed binary and a matching PID file cannot confer ownership.
        with self.command(self.current / 'bin/mitiboxd', '--fake-runtime', '--socket', self.socket) as (child, out):
            wait_for(lambda: ready(self.socket), child, out, 'foreign process')
            (self.current.parent / 'manager.pid').write_text(str(child.pid))
            report(self, 'stop', outcome='error', state='conflict')
            assert child.poll() is None and ready(self.socket)
        self.socket.unlink(missing_ok=True)

    def cleanup(self):
        # A failed assertion may leave a detached daemon. Never signal a PID from an
        # install record: hold a pidfd and check the live executable is inside this fixture.
        for proc in Path("/proc").glob("[0-9]*"):
            exe = proc / "exe"
            with contextlib.suppress(FileNotFoundError, PermissionError, ProcessLookupError):
                path = exe.readlink()
                if path.name.removesuffix(' (deleted)') not in ('mitibox', 'mitiboxd') or not path.is_relative_to(self.root):
                    continue
                fd = os.pidfd_open(int(proc.name))
                try:
                    if exe.readlink() == path:
                        signal.pidfd_send_signal(fd, signal.SIGKILL)
                finally:
                    os.close(fd)
