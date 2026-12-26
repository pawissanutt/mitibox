#!/usr/bin/env bash
set -euo pipefail

# Offline reproducible builder for the minimal MitiBox shell + Node web OCI profile.
# Uses only locally installed binaries (no network, no image pulls) and builds from `scratch`
# with `--pull=never --network=none --no-cache --format=oci --timestamp=0`.

TAG="${1:-localhost/mitibox-node-shell:v1}"

for cmd in podman node ldd cp mkdir ln rm mktemp; do
    command -v "$cmd" >/dev/null 2>&1 || {
        echo "error: required host tool '$cmd' not found" >&2
        exit 1
    }
done

STAGE="$(mktemp -d "${TMPDIR:-/tmp}/mitibox-profile-build.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

ROOTFS="$STAGE/rootfs"
mkdir -p \
    "$ROOTFS/bin" \
    "$ROOTFS/usr/bin" \
    "$ROOTFS/lib" \
    "$ROOTFS/lib64" \
    "$ROOTFS/etc" \
    "$ROOTFS/tmp" \
    "$ROOTFS/run" \
    "$ROOTFS/var" \
    "$ROOTFS/workspace" \
    "$ROOTFS/home/mitibox" \
    "$ROOTFS/data"
chmod 1777 "$ROOTFS/tmp"
chmod 0755 "$ROOTFS/run" "$ROOTFS/workspace"
chmod 0700 "$ROOTFS/home/mitibox" "$ROOTFS/data"
ln -sfn /tmp "$ROOTFS/var/tmp"

copy_with_deps() {
    local bin="$1"
    local dst="${2:-$bin}"
    if [[ ! -e "$bin" ]]; then
        return 1
    fi
    local real_bin
    real_bin="$(readlink -f "$bin")"
    mkdir -p "$ROOTFS$(dirname "$dst")"
    cp -fL "$real_bin" "$ROOTFS$dst"
    chmod 0755 "$ROOTFS$dst"

    while IFS= read -r lib; do
        [[ -z "$lib" || ! -e "$lib" ]] && continue
        local real_lib
        real_lib="$(readlink -f "$lib")"
        mkdir -p "$ROOTFS$(dirname "$lib")"
        mkdir -p "$ROOTFS$(dirname "$real_lib")"
        cp -fL "$real_lib" "$ROOTFS$real_lib"
        if [[ "$lib" != "$real_lib" ]]; then
            ln -sfn "$real_lib" "$ROOTFS$lib"
        fi
    done < <(ldd "$real_bin" 2>/dev/null | awk '
        /=> \// { print $3 }
        /^[[:space:]]*\// { print $1 }
    ' | sort -u)
}

# Copy Node.js runtime (no host npm caches or user config), including any distro-externalized
# builtin modules referenced directly by libnode.
NODE_BIN="$(command -v node)"
copy_with_deps "$NODE_BIN" /usr/bin/node
while IFS= read -r libnode; do
    [[ -z "$libnode" || ! -f "$libnode" ]] && continue
    while IFS= read -r ext_js; do
        [[ -z "$ext_js" || ! -f "$ext_js" ]] && continue
        mkdir -p "$ROOTFS$(dirname "$ext_js")"
        cp -fL "$ext_js" "$ROOTFS$ext_js"
    done < <(grep -aoE '/usr/share/nodejs/[A-Za-z0-9._/@-]+\.js' "$libnode" 2>/dev/null | sort -u)
done < <(ldd "$(readlink -f "$NODE_BIN")" 2>/dev/null | awk '/libnode/ && /=> \// { print $3 }')

# Copy POSIX dash (/bin/sh) and bash.
if [[ -x /bin/dash ]]; then
    copy_with_deps /bin/dash /bin/dash
    ln -sfn /bin/dash "$ROOTFS/bin/sh"
elif [[ -x /bin/sh ]]; then
    copy_with_deps /bin/sh /bin/sh
fi
if [[ -x /bin/bash ]]; then
    copy_with_deps /bin/bash /bin/bash
fi

# Copy core POSIX utilities (handles Ubuntu uutils multicall coreutils cleanly).
COREUTILS_LIST=(
    ls cat cp mv rm mkdir rmdir touch chmod ln dd head tail wc tr tee sleep
    id env pwd echo true false stat df du sync truncate mktemp dirname basename
    readlink uname seq sha256sum cut sort uniq printf test "["
)

if [[ -x /usr/bin/coreutils ]]; then
    copy_with_deps /usr/bin/coreutils /usr/bin/coreutils
    for util in "${COREUTILS_LIST[@]}"; do
        # Ubuntu uutils coreutils validates the executable name via /proc/self/exe, so create
        # hardlinks (matching the host layout) instead of symlinks to /usr/bin/coreutils.
        ln -f "$ROOTFS/usr/bin/coreutils" "$ROOTFS/usr/bin/$util"
        ln -f "$ROOTFS/usr/bin/coreutils" "$ROOTFS/bin/$util" 2>/dev/null || true
    done
else
    for util in "${COREUTILS_LIST[@]}"; do
        if util_path="$(command -v "$util" 2>/dev/null)" && [[ -f "$util_path" ]]; then
            copy_with_deps "$util_path" "/usr/bin/$util"
        fi
    done
fi

for extra in ps grep sed; do
    if extra_path="$(command -v "$extra" 2>/dev/null)" && [[ -f "$extra_path" ]]; then
        copy_with_deps "$extra_path" "/usr/bin/$extra"
    fi
done

cat >"$ROOTFS/etc/passwd" <<'EOF'
root:x:0:0:root:/root:/bin/sh
mitibox:x:1000:1000:MitiBox:/home/mitibox:/bin/sh
EOF

cat >"$ROOTFS/etc/group" <<'EOF'
root:x:0:
mitibox:x:1000:
EOF

cat >"$ROOTFS/etc/nsswitch.conf" <<'EOF'
passwd: files
group: files
hosts: files
EOF

cat >"$ROOTFS/etc/hosts" <<'EOF'
127.0.0.1 localhost
::1 localhost
EOF

cat >"$ROOTFS/etc/os-release" <<'EOF'
NAME="MitiBox Node Shell Profile"
ID=mitibox-node-shell
VERSION_ID="1"
EOF

cat >"$STAGE/Containerfile" <<'EOF'
FROM scratch
COPY rootfs/ /
ENV HOME=/home/mitibox \
    USER=mitibox \
    LOGNAME=mitibox \
    SHELL=/bin/sh \
    PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \
    TMPDIR=/tmp \
    NPM_CONFIG_OFFLINE=true \
    NPM_CONFIG_CACHE=/home/mitibox/.npm \
    NPM_CONFIG_AUDIT=false \
    NPM_CONFIG_FUND=false \
    NPM_CONFIG_UPDATE_NOTIFIER=false
USER 1000:1000
WORKDIR /workspace
CMD ["/bin/sh"]
EOF

podman build \
    --pull=never \
    --network=none \
    --no-cache \
    --format=oci \
    --timestamp=0 \
    --tag "$TAG" \
    "$STAGE"

# Smoke-test built profile offline and read-only (including Node builtins).
podman run --rm --pull=never --network=none --read-only --read-only-tmpfs=false \
    --userns=keep-id:uid=1000,gid=1000 --user=1000:1000 \
    "$TAG" /bin/sh -c "id && node --version && node -e \"const http = require('node:http'); if (typeof http.createServer !== 'function') process.exit(1);\""

DIGEST="$(podman image inspect --format '{{.Digest}}' "$TAG")"
REPO="${TAG%%:*}"
echo "Built offline profile image:"
echo "  tag:    $TAG"
echo "  pinned: ${REPO}@${DIGEST}"
