#!/usr/bin/env python3
"""Run the installed ExecStart with a disposable user-manager and Podman stand-in."""

import json
import os
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
from manager_fixture import Fixture, host_tool  # noqa: E402

# Keep the systemctl boundary fake, but launch the actual installed CLI with the
# argv from its unit. The kernel supplies the PID observed through the Unix socket.
SYSTEMCTL = r'''
import os, shlex, signal, subprocess, sys
from pathlib import Path
home = Path.home()
unit = home / '.config/systemd/user/mitibox.service'
link = unit.parent / 'default.target.wants/mitibox.service'
record = home / 'main-pid'
pid = int(record.read_text()) if record.exists() else 0
args = sys.argv[4:]
if args[0] == '--job-mode=fail':
    args.pop(0)
if args[0] == 'show':
    if '--property=Version' in args:
        print('259')
        sys.exit(0)
    print('Id=mitibox.service\nSourcePath=\nTransient=no\nNeedDaemonReload=no')
    defaults = '/usr/lib/systemd/user/service.d/10-timeout-abort.conf'
    print('DropInPaths=' + (defaults if unit.exists() else ''))
    print('Type=exec\nKillMode=process\nRestart=no')
    print('MainPID=' + str(pid))
    exit_file = home / 'exited'
    if exit_file.exists():
        print('ActiveState=' + exit_file.read_text())
        if exit_file.read_text() == 'failed':
            print('Result=exit-code\nExecMainStatus=2')
    else:
        print('ActiveState=' + ('active' if pid else 'inactive'))
    if unit.exists() and (home / 'reloaded').exists():
        print('LoadState=loaded\nFragmentPath=' + str(unit))
        print('UnitFileState=' + ('enabled' if link.exists() else 'disabled'))
        argv = shlex.split(unit.read_text().split('ExecStart=')[1].splitlines()[0])
        argv[0] = argv[0].removeprefix(':')
        start = '{ path=' + argv[0] + ' ; argv[]=' + ' '.join(argv) + ' ; '
        print('ExecStart=' + start + 'ignore_errors=no ; start_time=[n/a] ; ... }')
        print('ExecStartEx=' + start + 'flags=no-env-expand ; start_time=[n/a] ; ... }')
    else:
        print('LoadState=not-found\nFragmentPath=\nUnitFileState=')
elif args[0] == 'enable':
    assert args[2] == str(unit)
    link.parent.mkdir(exist_ok=True)
    link.symlink_to(unit)
elif args[0] == 'start':
    assert not pid and link.resolve() == unit
    if (home / 'exit-on-start').exists():
        (home / 'exit-on-start').rename(home / 'exited')
        sys.exit(0)  # Type=exec job succeeded but the process has already exited.
    service = link.read_text()
    assert 'WantedBy=default.target' in service
    cmd = shlex.split(service.split('ExecStart=')[1].splitlines()[0])
    cmd[0] = cmd[0].removeprefix(':')
    assert cmd[0] == str(home / '.local/bin/mitibox')
    with (home / 'journal').open('a') as log:
        child = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                 start_new_session=True)
    if (home / 'pause-launcher').exists():
        child.send_signal(signal.SIGSTOP)
    record.write_text(str(child.pid))
elif args[0] == 'stop':
    fd = os.pidfd_open(pid)
    path = Path(f'/proc/{pid}/exe').readlink()
    paused = (home / 'pause-launcher').exists()
    assert path.is_relative_to(home) and path.name == ('mitibox' if paused else 'mitiboxd')
    signal.pidfd_send_signal(fd, signal.SIGKILL if paused else signal.SIGTERM)
    record.unlink()
else:
    assert args == ['daemon-reload']
    if (home / 'interrupt').exists():
        sys.exit(1)
    (home / 'reloaded').touch()
'''


def exercise(f):
    ctl = f.root / 'tools/systemctl'
    ctl.write_text(f'#!{host_tool("python3")}\n' + SYSTEMCTL)
    bundle, _ = f.bundle('login')

    def daemon(*args, success=True):
        code, out, err = f.invoke(f.cli, 'daemon', *args, '--json')
        assert (code == 0) == success, (out, err)
        return json.loads(out)

    def apply(*args):
        plan = daemon(*args)
        assert plan['plan']['mode'] == 'systemd', plan
        return daemon(*args, '--approve', plan['approval'])

    interrupt = f.home / 'interrupt'
    interrupt.touch()
    flags = ['setup', '--bundle', bundle]
    initial = daemon(*flags)
    daemon(*flags, '--approve', initial['approval'], success=False)
    assert (f.home / '.config/systemd/user/mitibox.service').is_file()
    interrupt.unlink()
    first = apply(*flags)
    assert first['state'] == 'healthy', first
    for directory in (f.prefix / 'bin', f.current.parent / 'versions'):
        assert not (directory.stat().st_mode & 0o022), directory
    assert daemon('repair')['outcome'] == 'unchanged'
    print('ok: setup and repair under umask 0002 with a distribution-wide service.d drop-in')
    assert daemon('setup')['outcome'] == 'unchanged'
    assert apply('stop')['state'] == 'stopped'
    for state in ('failed', 'inactive'):
        (f.home / 'exit-on-start').write_text(state)
        plan = daemon('start')
        started = time.monotonic()
        result = daemon('start', '--approve', plan['approval'], success=False)
        elapsed = time.monotonic() - started
        assert elapsed < 15 and result['state'] == 'stopped', (elapsed, result)
        assert 'journalctl --user -u mitibox.service' in result['error'], result
        assert ('exit status 2' if state == 'failed' else 'inactive') in result['error'], result
        (f.home / 'exited').unlink()
        print(f'ok: {state} after start reported in {elapsed:.2f} s with journal command')
    # At the next login the previous runtime directory is gone. Only the
    # persistent default.target.wants link and the installation remain.
    f.socket.parent.rmdir()
    f.invoke(ctl, '--user', '--no-pager', '--no-ask-password', 'start', check=True)
    deadline = time.monotonic() + 15
    while True:
        status = daemon('status')
        if status['state'] == 'healthy':
            break
        assert status['state'] == 'starting' and time.monotonic() < deadline, status
        time.sleep(0.1)
    assert status['pid'] != first['pid'] and status['runtime_ready']
    unit = f.home / '.config/systemd/user/mitibox.service'
    original = unit.read_text()
    unit.write_text(original + '# replacement\n')
    assert daemon('stop', success=False)['state'] == 'conflict'
    unit.write_text(original)
    assert daemon('status')['pid'] == status['pid']
    assert apply('stop')['state'] == 'stopped'
    print('ok: installed user unit, simulated next login, real daemon readiness and foreign unit refusal')

    # Simulate an interruption before the build switch. A login races the
    # approved repair during its image check, after the review of stop=false.
    record = f.current.parent / 'manager.json'
    cfg = json.loads(record.read_text())
    cfg['pending'] = dict(previous=cfg['release'], candidate=cfg['release'], was_running=False)
    record.write_text(json.dumps(cfg))
    planned = daemon('repair')
    assert not planned['plan']['stop']
    podman = f.root / 'tools/podman'
    source = podman.read_text()
    hook = '''
if (ROOT / 'login-now').exists():
    import subprocess
    (ROOT / 'login-now').unlink()
    subprocess.run([ROOT / 'tools/systemctl', '--user', '--no-pager', '--no-ask-password', 'start'],
                   check=True, timeout=5)
    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        status = subprocess.check_output([ROOT / 'stripped/mitibox', 'daemon', 'status', '--json'], timeout=5)
        if json.loads(status)['state'] == 'healthy':
            break
        time.sleep(.05)
    else:
        sys.exit('login failed')
'''
    podman.write_text(source.replace('args = sys.argv[1:]', hook + '\nargs = sys.argv[1:]'))
    (f.root / 'login-now').touch()
    refused = daemon('repair', '--approve', planned['approval'], success=False)
    assert refused['state'] == 'healthy', refused
    assert daemon('status')['pid'] == refused['pid']
    assert apply('repair')['state'] == 'stopped'
    print('ok: repair did not stop a daemon that started after approval')

    record.write_text(json.dumps(cfg))
    (f.home / 'pause-launcher').touch()
    f.invoke(ctl, '--user', '--no-pager', '--no-ask-password', 'start', check=True)
    waiting = daemon('status')
    assert waiting['state'] == 'starting', waiting
    assert Path(f"/proc/{waiting['pid']}/exe").readlink().name == 'mitibox'
    assert apply('repair')['state'] == 'stopped'
    assert not (f.home / 'main-pid').exists()
    print('ok: repair stopped the exact systemd launcher stalled before daemon exec')


if __name__ == '__main__':
    if not __debug__ or os.geteuid() == 0:
        sys.exit('Run as a non-root user with Python assertions enabled')
    os.umask(0o002)
    with tempfile.TemporaryDirectory(dir='/tmp') as directory:
        fixture = Fixture(Path(directory))
        try:
            exercise(fixture)
        except BaseException:
            journal = fixture.home / 'journal'
            if journal.exists():
                print(journal.read_text()[-4000:], file=sys.stderr)
            raise
        finally:
            fixture.cleanup()
