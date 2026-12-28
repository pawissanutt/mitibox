#!/usr/bin/env bash
set -euo pipefail

# Walk a packaged bundle through first use on a real host: install it into a disposable home,
# follow the doctor's own steps to load the image and start the daemon, run an environment, and
# find that daemon again from a second installation.
#
# Usage: scripts/verify-bundle.sh dist/mitibox-<version>-<arch>-linux.tar.gz
#
# Needs the host prerequisites in docs/install.md and about 1 GB in $TMPDIR. Your own home,
# sockets and Podman storage are not used.

ARCHIVE="$(readlink -f "${1:?usage: scripts/verify-bundle.sh <bundle.tar.gz>}")"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/mitibox-verify.XXXXXX")"
DAEMON=
mkdir -m 700 "$WORK/home" "$WORK/run"

# Named explicitly, because a system-wide storage.conf could point rootless Podman elsewhere.
STORAGE="$WORK/home/.local/share/containers/storage"
cat >"$WORK/storage.conf" <<EOF
[storage]
driver = "overlay"
graphroot = "$STORAGE"
runroot = "$WORK/run/containers"
EOF
IN_HOME=(
    env -i HOME="$WORK/home" XDG_RUNTIME_DIR="$WORK/run" USER="${USER:-$(id -un)}"
    CONTAINERS_STORAGE_CONF="$WORK/storage.conf"
    PATH="$WORK/home/.local/bin:/usr/local/bin:/usr/bin:/bin"
)

in_home() {
    "${IN_HOME[@]}" "$@"
}

stop_daemon() {
    [[ -n "$DAEMON" ]] || return 0
    kill "$DAEMON" 2>/dev/null || true
    wait "$DAEMON" 2>/dev/null || true
    DAEMON=
}

cleanup() {
    stop_daemon
    if [[ -d "$STORAGE" ]]; then
        in_home podman rm -af >/dev/null 2>&1 || true
        in_home podman rmi -af >/dev/null 2>&1 || true
        in_home podman unshare umount -l "$STORAGE/overlay" 2>/dev/null || true
    fi
    if [[ -f "$WORK/run/libpod/tmp/pause.pid" ]]; then
        kill "$(<"$WORK/run/libpod/tmp/pause.pid")" 2>/dev/null || true
    fi
    chmod -R u+w "$WORK"
    rm -rf "$WORK"
}
trap cleanup EXIT

# expect <status> <next step or None> <daemon code> [mitibox program]
expect() {
    in_home "${4:-mitibox}" doctor --json >"$WORK/report.json" || true
    python3 - "$WORK/report.json" "$1" "$2" "$3" <<'PY'
import json, sys
report = json.load(open(sys.argv[1]))
expected = tuple(sys.argv[2:5])
found = (
    report["status"],
    str((report["next_step"] or {}).get("id")),
    next(c["code"] for c in report["checks"] if c["id"] == "daemon"),
)
if found != expected:
    for check in report["checks"]:
        print(f'  {check["id"]}: {check["code"]}: {check["message"]}', file=sys.stderr)
    raise SystemExit(f"error: expected {expected}, got {found}")
print("ok: " + ", ".join(found))
PY
}

# Put the command of the last report's next step in ARGV.
next_argv() {
    mapfile -d '' ARGV < <(python3 -c '
import json, sys
print("\0".join(json.load(open(sys.argv[1]))["next_step"]["argv"]), end="\0")' "$WORK/report.json")
}

# List every file below the given directories of the disposable home.
files() {
    (cd "$WORK" && find "$@" | sort)
}

tar -xzf "$ARCHIVE" -C "$WORK"
BUNDLE="$(echo "$WORK"/mitibox-*-linux)"
in_home "$BUNDLE/install.sh"

before="$(files home run)"
expect action_required load_image daemon_not_running
[[ "$before" == "$(files home run)" ]] || {
    echo "error: the doctor changed a clean home" >&2
    exit 1
}

next_argv
in_home "${ARGV[@]}"
# Podman now runs, and keeps a cache of its own in the runtime directory.
before="$(files home)"
expect ready_to_start start_daemon daemon_not_running
[[ "$before" == "$(files home)" ]] || {
    echo "error: the doctor changed a prepared home" >&2
    exit 1
}

next_argv
# Not through the function, so that $! is the daemon itself.
"${IN_HOME[@]}" "${ARGV[@]}" 2>"$WORK/daemon.log" &
DAEMON=$!
for _ in $(seq 100); do
    [[ ! -S "$WORK/run/mitibox/mitiboxd.sock" ]] || break
    sleep 0.2
done
expect ready None daemon_running || {
    cat "$WORK/daemon.log" >&2
    exit 1
}

mkdir "$WORK/project"
echo hello >"$WORK/project/file"
ENV_ID="$(in_home mitibox --json env create --from-dir "$WORK/project" --memory-mib 128 |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["environment"]["env_id"])')"
in_home mitibox env start "$ENV_ID"
in_home mitibox env stop "$ENV_ID"
in_home mitibox env delete "$ENV_ID" --confirm "$ENV_ID"

in_home "$BUNDLE/install.sh" --prefix "$WORK/second" >/dev/null
expect ready None compatible_external_daemon "$WORK/second/bin/mitibox"

stop_daemon
expect ready_to_start start_daemon daemon_not_running
echo "The bundle works: $ARCHIVE"
