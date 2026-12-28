#!/bin/sh
# Install, inspect or roll back MitiBox for the current user from an unpacked bundle.
# Needs only a POSIX shell, coreutils, grep, sed and flock. Never uses root, the network or Podman, never starts or
# stops a daemon, and never touches the state directory. See INSTALL.md.
set -eu
# The daemon manager rejects group- or world-writable installation directories.
umask 022

usage() {
    cat <<'EOF'
Usage: ./install.sh [--prefix DIR] [--check | --rollback]

  (no option)    Verify this bundle, install it and make it the current version
  --check        Report what is installed and what installing would do; changes nothing
  --rollback     Make the previously installed version current again
  --prefix DIR   Install under DIR (default: ~/.local)
EOF
}

# Unlike echo, prints backslashes in paths as they are.
say() {
    printf '%s\n' "$*"
}

die() {
    say "error: $*" >&2
    exit 1
}

ACTION=install
PREFIX="${HOME:+$HOME/.local}"
while [ $# -gt 0 ]; do
    case "$1" in
        --check) ACTION=check ;;
        --rollback) ACTION=rollback ;;
        --prefix)
            [ $# -ge 2 ] || die "--prefix needs a directory"
            PREFIX="$2"
            shift
            ;;
        -h | --help)
            usage
            exit 0
            ;;
        *)
            usage >&2
            exit 2
            ;;
    esac
    shift
done
[ -n "$PREFIX" ] || die "HOME is not set; pass --prefix DIR"
case "$PREFIX" in
    /*) ;;
    *) PREFIX="$(pwd)/$PREFIX" ;;
esac

BUNDLE="$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd -P)"
LIB="$PREFIX/lib/mitibox"
BIN="$PREFIX/bin"
PROGRAMS="mitibox mitiboxd mitibox-quotafs"

# bundle.json is written one key per line, so no JSON tool is needed here.
manifest_value() {
    sed -n "s/^  \"$1\": \"\([^\"]*\)\",\{0,1\}\$/\1/p" "$BUNDLE/bundle.json"
}

verify_tree() {
    [ -f "$1/SHA256SUMS" ] && [ -f "$1/bundle.json" ] || return 1
    for name in $PROGRAMS; do
        [ -x "$1/bin/$name" ] || return 1
        grep -q "  bin/$name\$" "$1/SHA256SUMS" || return 1
    done
    grep -q '  bundle.json$' "$1/SHA256SUMS" || return 1
    # A shortened SHA256SUMS must not hide a missing file, so require what the manifest lists.
    sed -n -e 's/^ *"path": "\(.*\)",$/\1/p' -e 's/^ *"sha256": "\([0-9a-f]*\)",\{0,1\}$/\1/p' \
        "$1/bundle.json" | while IFS= read -r path && IFS= read -r sum; do
        grep -qxF "$sum  $path" "$1/SHA256SUMS" || exit 1
    done || return 1
    (cd "$1" && sha256sum --check --strict --quiet SHA256SUMS) >/dev/null 2>&1
}

# The manifest holds every binary and image checksum, so its digest identifies the build.
build_id() {
    # Read from stdin: sha256sum changes its output format for some file names.
    digest="$(sha256sum <"$1/bundle.json")"
    printf '%s-%.12s\n' "$(sed -n 's/^  "version": "\([^"]*\)",$/\1/p' "$1/bundle.json")" "$digest"
}

# True when installed version $1 is intact and really is the build it is named after.
verify_version() {
    verify_tree "$LIB/versions/$1" && [ "$(build_id "$LIB/versions/$1")" = "$1" ]
}

# Directories of installed version $1 that are links, so that writing a file into them would
# change something else, possibly another version.
linked_directories() {
    version="$LIB/versions/$1"
    if [ -L "$version" ]; then
        say "$version"
    elif [ -d "$version" ]; then
        sed -n 's/^[^ ]* [ *]\(.*\)\/[^/]*$/\1/p' "$BUNDLE/SHA256SUMS" | sort -u |
            while IFS= read -r dir; do
                while [ "$dir" != . ]; do
                    [ ! -L "$version/$dir" ] || say "$version/$dir"
                    dir="$(dirname "$dir")"
                done
            done
    fi
}

verify_bundle() {
    [ -f "$BUNDLE/bundle.json" ] || die "$BUNDLE is not an unpacked MitiBox bundle"
    schema="$(manifest_value schema)"
    [ "$schema" = "mitibox.bundle.v1" ] ||
        die "this installer does not support bundle format '$schema'"
    target="$(manifest_value target)"
    [ "$(uname -s)" = Linux ] && [ "$target" = "$(uname -m)-unknown-linux-gnu" ] ||
        die "this bundle is for $target, not $(uname -s) $(uname -m)"
    verify_tree "$BUNDLE" || die "the bundle is incomplete or damaged; unpack it again"
    ID="$(build_id "$BUNDLE")"
}

link_target() {
    [ -L "$LIB/$1" ] && basename -- "$(readlink "$LIB/$1")" || true
}

# Replace a symlink in one step, so a program lookup never sees it missing.
switch_link() {
    ln -s "$1" "$2.new.$$"
    mv -fT "$2.new.$$" "$2"
}

# Programs in the bin directory that this installer did not put there.
unmanaged_programs() {
    for name in $PROGRAMS; do
        if [ -e "$BIN/$name" ] || [ -L "$BIN/$name" ]; then
            [ "$(readlink "$BIN/$name" || true)" = "../lib/mitibox/current/bin/$name" ] ||
                say "$BIN/$name"
        fi
    done
}

programs_linked() {
    for name in $PROGRAMS; do
        [ -x "$BIN/$name" ] || return 1
    done
}

programs_on_path() {
    old_ifs="$IFS"
    IFS=:
    for dir in $PATH; do
        [ "$dir" != "$BIN" ] || continue
        for name in mitibox mitiboxd; do
            [ ! -x "$dir/$name" ] || say "$dir/$name"
        done
    done
    IFS="$old_ifs"
}

lock() {
    command -v flock >/dev/null 2>&1 || die "flock was not found; install the util-linux package"
    mkdir -p "$LIB/versions"
    exec 9>"$LIB/.lock"
    flock -n 9 || die "another MitiBox installation is in progress"
    # Left by an installation that was killed; nobody else can be using them now.
    rm -rf "$LIB"/versions/.staging.* "$LIB"/*.new.*
    # Finish or forget a switch that was interrupted; see switch_version.
    if [ -L "$LIB/switching-from" ]; then
        if [ "$(link_target switching-from)" = "$(link_target current)" ]; then
            rm -f "$LIB/switching-from"
        else
            mv -fT "$LIB/switching-from" "$LIB/previous"
        fi
    fi
}

# Make version $1 current and the version it replaces previous. `previous` keeps its old value
# until `current` has changed, and `switching-from` lets lock() finish the job after that.
switch_version() {
    switch_link "versions/$(link_target current)" "$LIB/switching-from"
    switch_link "versions/$1" "$LIB/current"
    mv -fT "$LIB/switching-from" "$LIB/previous"
}

check() {
    verify_bundle
    current="$(link_target current)"
    unmanaged="$(unmanaged_programs)"
    if [ -n "$unmanaged" ]; then
        state=unmanaged action=refuse
    elif [ -z "$current" ]; then
        state=none action=install
    elif ! verify_version "$current" || ! programs_linked; then
        state=damaged action=install
    elif [ "$current" = "$ID" ]; then
        state=installed action=none
    else
        state=installed action=switch
    fi
    linked=
    if [ "$action" != refuse ] && ! verify_version "$ID"; then
        linked="$(linked_directories "$ID")"
        [ -z "$linked" ] || action=refuse
    fi
    say "state=$state"
    say "action=$action"
    say "bundle=$ID"
    say "current=$current"
    previous="$(link_target previous)"
    # An interrupted switch is completed by the next change; report its outcome already.
    interrupted="$(link_target switching-from)"
    [ -z "$interrupted" ] || [ "$interrupted" = "$current" ] || previous="$interrupted"
    say "previous=$previous"
    printf '%s\n' "$unmanaged" | sed -n 's/^\(..*\)$/unmanaged=\1/p'
    printf '%s\n' "$linked" | sed -n 's/^\(..*\)$/linked=\1/p'
    programs_on_path | sed 's/^/also_on_path=/'
}

# Replace every file of the damaged version $dest with the verified copy in $STAGE. Each file
# changes in one step and both trees are the same build, so programs that still work keep working
# throughout, even if this is interrupted.
repair_version() {
    if [ ! -d "$dest" ]; then
        rm -f "$dest"
        mv -T "$STAGE" "$dest"
        return
    fi
    { sed 's/^[^ ]* [ *]//' "$STAGE/SHA256SUMS"; say SHA256SUMS; } | while IFS= read -r file; do
        if [ -d "$dest/$file" ] && [ ! -L "$dest/$file" ]; then
            rm -rf "${dest:?}/$file"
        fi
        dir="$(dirname "$dest/$file")"
        [ -d "$dir" ] || rm -f "$dir"
        mkdir -p "$dir"
        # Copied into the same directory first, so that the move is a rename even if that
        # directory is a mount of its own.
        rm -rf "$dir/.repair"
        cp -a "$STAGE/$file" "$dir/.repair"
        mv -fT "$dir/.repair" "$dest/$file"
    done
    verify_version "$ID" || die "$dest could not be repaired"
}

install_bundle() {
    verify_bundle
    unmanaged="$(unmanaged_programs)"
    [ -z "$unmanaged" ] || die "these files were not installed from a bundle and are left alone:
$unmanaged
Move them away, or choose another location with --prefix DIR."
    lock
    current="$(link_target current)"
    dest="$LIB/versions/$ID"
    if ! verify_version "$ID"; then
        linked="$(linked_directories "$ID")"
        [ -z "$linked" ] || die "this version is damaged, and repairing it would write through these links:
$linked
Delete the links (not what they point to), then run install.sh again."
        STAGE="$LIB/versions/.staging.$$"
        trap 'rm -rf "$STAGE"' EXIT
        trap 'exit 1' HUP INT TERM
        mkdir "$STAGE"
        cp -aL "$BUNDLE/." "$STAGE/"
        verify_tree "$STAGE" || die "the copy in $STAGE does not match the bundle"
        if [ -e "$dest" ] || [ -L "$dest" ]; then
            repair_version
        else
            mv -T "$STAGE" "$dest"
        fi
    fi
    if [ "$current" != "$ID" ]; then
        if [ -n "$current" ] && verify_version "$current"; then
            switch_version "$ID"
        else
            # A damaged version is not worth going back to, so `previous` stays as it is.
            switch_link "versions/$ID" "$LIB/current"
        fi
    fi
    mkdir -p "$BIN"
    for name in $PROGRAMS; do
        # Correct links stay as they are, and ln refuses to replace anything that appeared meanwhile.
        link="../lib/mitibox/current/bin/$name"
        [ "$(readlink "$BIN/$name" || true)" = "$link" ] || ln -sT "$link" "$BIN/$name"
    done
    say "Installed MitiBox $ID in $LIB"
    finish
}

rollback() {
    [ -d "$LIB" ] || die "MitiBox is not installed in $LIB"
    lock
    [ -L "$LIB/previous" ] || die "there is no previous version to go back to"
    current="$(link_target current)"
    previous="$(link_target previous)"
    [ "$previous" != "$current" ] || die "there is no previous version to go back to"
    verify_version "$previous" ||
        die "the previous version $previous is incomplete or damaged; the current one is unchanged"
    switch_version "$previous"
    say "MitiBox $previous is current again; run --rollback once more to return to $current"
    finish
}

finish() {
    say "A daemon that is already running keeps its old version until you restart it."
    if [ "$(command -v mitibox || true)" = "$BIN/mitibox" ]; then
        say "Next: mitibox doctor"
    else
        printf "Next: '%s' doctor\n" "$(printf %s "$BIN/mitibox" | sed "s/'/'\\\\''/g")"
    fi
}

case "$ACTION" in
    install) install_bundle ;;
    check) check ;;
    rollback) rollback ;;
esac
