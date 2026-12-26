#!/usr/bin/env bash
set -euo pipefail

# Offline reproducible builder for the MitiBox Rust shell OCI profile.
# Requires a locally staged digest-pinned Rust base image (never pulls from any registry)
# and builds with `--pull=never --network=none --no-cache --format=oci --timestamp=0`.

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
DEFAULT_BASE_IMAGE="docker.io/library/rust@sha256:0571742fdbe2bffe2064dbbcad9475471b77777589ea7d45f06a54670c96faa0"
TAG="${1:-${MITIBOX_RUST_PROFILE_TAG:-localhost/mitibox-rust-shell:v1}}"
BASE_IMAGE="${2:-${MITIBOX_RUST_BASE_IMAGE:-$DEFAULT_BASE_IMAGE}}"

command -v podman >/dev/null 2>&1 || {
    echo "error: required host tool 'podman' not found" >&2
    exit 1
}

if [[ ! "$BASE_IMAGE" =~ ^[^[:space:]@]+@sha256:[0-9a-f]{64}$ ]]; then
    echo "error: BASE_IMAGE '$BASE_IMAGE' must be digest-pinned (<repo>@sha256:<64 lowercase hex>)" >&2
    exit 1
fi

if ! podman image inspect "$BASE_IMAGE" >/dev/null 2>&1; then
    echo "error: base image '$BASE_IMAGE' is not present in local Podman storage; silent pulls are disabled" >&2
    exit 1
fi

WRAP_WIRE_SRC="$REPO_ROOT/crates/mitibox-runtime/src/rust_cache_wire.rs"
WRAP_BIN_SRC="$REPO_ROOT/crates/mitibox-runtime/src/bin/mitibox-rustc-wrap.rs"
if [[ ! -f "$WRAP_WIRE_SRC" || ! -f "$WRAP_BIN_SRC" ]]; then
    echo "error: compiler cache wrapper sources not found under crates/mitibox-runtime/src" >&2
    exit 1
fi

BUILD_CTX="$(mktemp -d -t mitibox-rust-profile-ctx-XXXXXX)"
cleanup() {
    rm -rf "$BUILD_CTX"
}
trap cleanup EXIT

mkdir -p "$BUILD_CTX/wrapper-src/bin"
cp "$SCRIPT_DIR/Containerfile" "$BUILD_CTX/Containerfile"
cp "$WRAP_WIRE_SRC" "$BUILD_CTX/wrapper-src/rust_cache_wire.rs"
cp "$WRAP_BIN_SRC" "$BUILD_CTX/wrapper-src/bin/mitibox-rustc-wrap.rs"

podman build \
    --pull=never \
    --network=none \
    --no-cache \
    --format=oci \
    --timestamp=0 \
    --build-arg "BASE_IMAGE=$BASE_IMAGE" \
    --tag "$TAG" \
    -f "$BUILD_CTX/Containerfile" \
    "$BUILD_CTX"

PROBE_OUTPUT="$(podman run --rm \
    --pull=never \
    --network=none \
    --read-only \
    --read-only-tmpfs=false \
    --tmpfs /tmp:rw,nosuid,nodev,size=16m \
    --userns=keep-id:uid=1000,gid=1000 \
    --user=1000:1000 \
    "$TAG" \
    /bin/sh -c '
        set -eu
        id_out="$(id)"
        case "$id_out" in
            *uid=1000*) ;;
            *) echo "unexpected uid: $id_out" >&2; exit 1 ;;
        esac
        for f in /usr/local/cargo/credentials /usr/local/cargo/credentials.toml /usr/local/cargo/config /usr/local/cargo/config.toml; do
            if [ -e "$f" ]; then
                echo "forbidden cargo file present in image: $f" >&2
                exit 1
            fi
        done
        if touch /mitibox/rust/deps/.rw-check 2>/dev/null; then
            echo "/mitibox/rust/deps must be read-only" >&2
            exit 1
        fi
        if touch /mitibox/rust/cache/.rw-check 2>/dev/null; then
            echo "/mitibox/rust/cache must be read-only" >&2
            exit 1
        fi
        if touch /.cargo/.rw-check 2>/dev/null; then
            echo "/.cargo must be read-only" >&2
            exit 1
        fi
        wrap_out="$(/usr/local/bin/mitibox-rustc-wrap --mitibox-self-check)"
        if [ "$wrap_out" != "mitibox-rustc-wrap v1" ]; then
            echo "unexpected wrapper self-check output: $wrap_out" >&2
            exit 1
        fi
        if [ -n "${RUSTC_WRAPPER:-}" ]; then
            echo "RUSTC_WRAPPER must be unset by default in image" >&2
            exit 1
        fi
        rustc_vv="$(rustc -Vv)"
        rustc_release="$(printf "%s\n" "$rustc_vv" | sed -n "s/^release: //p")"
        rustc_commit="$(printf "%s\n" "$rustc_vv" | sed -n "s/^commit-hash: //p")"
        cargo_ver="$(cargo -V)"
        toolchain="$(rustup show active-toolchain | awk "{print \$1}")"
        targets="$(rustup target list --installed | tr "\n" " " | sed "s/ $//")"
        cc --version >/dev/null
        printf "toolchain=%s\n" "$toolchain"
        printf "rustc_release=%s\n" "$rustc_release"
        printf "rustc_commit=%s\n" "$rustc_commit"
        printf "cargo_version=%s\n" "$cargo_ver"
        printf "targets=%s\n" "$targets"
    ')"

TOOLCHAIN="$(printf '%s\n' "$PROBE_OUTPUT" | sed -n 's/^toolchain=//p')"
RUSTC_RELEASE="$(printf '%s\n' "$PROBE_OUTPUT" | sed -n 's/^rustc_release=//p')"
RUSTC_COMMIT="$(printf '%s\n' "$PROBE_OUTPUT" | sed -n 's/^rustc_commit=//p')"
CARGO_VERSION="$(printf '%s\n' "$PROBE_OUTPUT" | sed -n 's/^cargo_version=//p')"
TARGETS="$(printf '%s\n' "$PROBE_OUTPUT" | sed -n 's/^targets=//p')"

DIGEST="$(podman image inspect --format '{{.Digest}}' "$TAG")"
REPO="${TAG%%:*}"
echo "Built offline Rust profile image:"
echo "  tag:           $TAG"
echo "  pinned:        ${REPO}@${DIGEST}"
echo "  base_image:    $BASE_IMAGE"
echo "  toolchain:     $TOOLCHAIN"
echo "  rustc_release: $RUSTC_RELEASE"
echo "  rustc_commit:  $RUSTC_COMMIT"
echo "  cargo_version: $CARGO_VERSION"
echo "  targets:       $TARGETS"