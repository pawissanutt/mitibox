#!/usr/bin/env bash
set -euo pipefail

# Build a standalone MitiBox bundle for this machine's architecture. Nothing is published.
# The binaries are statically linked, so they do not depend on the target's C library.
# The same commit, toolchain and images produce the same bytes, whatever the checkout path.

usage() {
    cat <<'EOF'
Usage: scripts/package-bundle.sh [options]

  --output DIR          Where to write the bundle (default: dist)
  --include-images SET  Image archives to put in the bundle: node-shell (default), all or none
  --node-image REF      node-shell image: a local tag, or a pinned <repo>@sha256:<digest>
  --rust-image REF      rust-shell image, likewise; 'none' leaves the Rust profile out
EOF
}

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
OUTPUT="$REPO_ROOT/dist"
INCLUDE_IMAGES=node-shell
NODE_IMAGE=localhost/mitibox-node-shell:v1
RUST_IMAGE=localhost/mitibox-rust-shell:v1

die() {
    echo "error: $*" >&2
    exit 1
}

while (($#)); do
    case "$1" in
        -h | --help)
            usage
            exit 0
            ;;
        --output | --include-images | --node-image | --rust-image)
            (($# >= 2)) || die "$1 needs a value"
            case "$1" in
                --output) OUTPUT="$2" ;;
                --include-images) INCLUDE_IMAGES="$2" ;;
                --node-image) NODE_IMAGE="$2" ;;
                --rust-image) RUST_IMAGE="$2" ;;
            esac
            shift 2
            ;;
        *)
            usage >&2
            exit 2
            ;;
    esac
done
[[ "$INCLUDE_IMAGES" =~ ^(node-shell|all|none)$ ]] || die "--include-images must be node-shell, all or none"
[[ "$NODE_IMAGE" != none ]] || die "the node-shell image is required"
[[ "$(uname -s)" == Linux ]] || die "bundles can only be built on Linux"

for cmd in cargo git gzip python3 sha256sum tar; do
    command -v "$cmd" >/dev/null 2>&1 || die "required tool '$cmd' not found"
done

# Read before writing any output, which may itself be inside the checkout.
REVISION="$(git -C "$REPO_ROOT" rev-parse HEAD)"
[[ -z "$(git -C "$REPO_ROOT" status --porcelain)" ]] || REVISION+="-modified"

mkdir -p "$OUTPUT"
OUTPUT="$(cd "$OUTPUT" && pwd)"
STAGE="$(mktemp -d "$OUTPUT/.bundle.XXXXXX")"
trap 'rm -rf "$STAGE"' EXIT

TARGET="$(uname -m)-unknown-linux-gnu"
CARGO_HOME_DIR="${CARGO_HOME:-$HOME/.cargo}"
BUILD_DIR="$REPO_ROOT/target/bundle"

# Encoded flags replace any personal rustflags, which would otherwise change the result.
RUSTFLAGS_LIST=(
    -Ctarget-feature=+crt-static
    -Cstrip=symbols
    "--remap-path-prefix=$REPO_ROOT=/mitibox"
    "--remap-path-prefix=$CARGO_HOME_DIR=/cargo"
)
CARGO_ENCODED_RUSTFLAGS="$(IFS=$'\x1f'; echo "${RUSTFLAGS_LIST[*]}")"
export CARGO_ENCODED_RUSTFLAGS
# Call the toolchain's own cargo: a build-cache shim or rustc wrapper would change the result.
CARGO_BIN="$(rustup which cargo 2>/dev/null || command -v cargo)"
RUSTC_VERSION="$(rustc --version)"
(
    cd "$REPO_ROOT"
    RUSTC_WRAPPER='' RUSTC_WORKSPACE_WRAPPER='' CARGO_INCREMENTAL=0 \
        "$CARGO_BIN" build --locked --release --target "$TARGET" --target-dir "$BUILD_DIR" \
        --bin mitibox --bin mitiboxd --bin mitibox-quotafs
)

ROOT="$STAGE/root"
mkdir -p "$ROOT/bin" "$ROOT/images"
for name in mitibox mitiboxd mitibox-quotafs; do
    install -m 0755 "$BUILD_DIR/$TARGET/release/$name" "$ROOT/bin/$name"
done
install -m 0755 "$REPO_ROOT/scripts/bundle/install.sh" "$ROOT/install.sh"
install -m 0644 "$REPO_ROOT/docs/install.md" "$ROOT/INSTALL.md"
install -m 0644 "$REPO_ROOT/docs/doctor.md" "$ROOT/DOCTOR.md"

# Print the pinned reference for a profile image, and archive the image if asked to.
stage_image() {
    local profile="$1" image="$2" archive="$ROOT/images/$1.tar" repo digest
    if [[ "$INCLUDE_IMAGES" != all && "$INCLUDE_IMAGES" != "$profile" ]]; then
        if [[ "$image" =~ ^[^[:space:]@]+@sha256:[0-9a-f]{64}$ ]]; then
            echo "$image"
            return
        fi
        digest="$(podman image inspect --format '{{.Digest}}' "$image" 2>/dev/null)" ||
            die "image '$image' is not in local Podman storage; run profiles/$profile/build-local-profile.sh or pass a pinned reference"
        echo "${image%:*}@$digest"
        return
    fi
    podman image exists "$image" ||
        die "image '$image' is not in local Podman storage; run profiles/$profile/build-local-profile.sh first"
    # Uncompressed layers keep the digest that a locally built image already has.
    podman save --quiet --uncompressed --format oci-dir --output "$STAGE/$profile" "$image" >&2
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=go=rX,u+rw \
        -C "$STAGE/$profile" -cf "$archive" .
    # The digest Podman will report after loading this archive.
    digest="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1]))["manifests"][0]["digest"])' \
        "$STAGE/$profile/index.json")"
    rm -rf "${STAGE:?}/$profile"
    repo="${image%@*}"
    [[ "${repo##*/}" != *:* ]] || repo="${repo%:*}"
    echo "$repo@$digest"
}
NODE_REF="$(stage_image node-shell "$NODE_IMAGE")"
RUST_REF=
if [[ "$RUST_IMAGE" != none ]]; then
    RUST_REF="$(stage_image rust-shell "$RUST_IMAGE")"
fi
rmdir --ignore-fail-on-non-empty "$ROOT/images"

python3 - "$REPO_ROOT" "$ROOT" "$TARGET" "$REVISION" "$RUSTC_VERSION" "$NODE_REF" "$RUST_REF" <<'PY'
import hashlib, json, re, sys, tomllib
from pathlib import Path

repo, root = Path(sys.argv[1]), Path(sys.argv[2])
target, revision, rustc, node_ref, rust_ref = sys.argv[3:]

def describe(path):
    with open(root / path, "rb") as f:
        digest = hashlib.file_digest(f, "sha256").hexdigest()
    return {"path": path, "sha256": digest, "size": (root / path).stat().st_size}

version_rs = (repo / "crates/mitibox-protocol/src/version.rs").read_text()
major, minor = (
    int(re.search(rf"pub const PROTOCOL_{part}: u16 = (\d+);", version_rs)[1])
    for part in ("MAJOR", "MINOR")
)
images = []
for profile, reference, required in (("node-shell", node_ref, True), ("rust-shell", rust_ref, False)):
    if reference:
        archive = f"images/{profile}.tar"
        images.append({
            "profile": profile,
            "reference": reference,
            "required": required,
            "archive": describe(archive) if (root / archive).exists() else None,
        })
manifest = {
    "schema": "mitibox.bundle.v1",
    "version": tomllib.loads((repo / "Cargo.toml").read_text())["workspace"]["package"]["version"],
    "target": target,
    "source_revision": revision,
    "rustc_version": rustc,
    "protocol_version": {"major": major, "minor": minor},
    "binaries": [
        {"name": name, **describe(f"bin/{name}")}
        for name in ("mitibox", "mitiboxd", "mitibox-quotafs")
    ],
    "images": images,
}
(root / "bundle.json").write_text(json.dumps(manifest, indent=2) + "\n")
PY

(
    cd "$ROOT"
    find . -type f ! -name SHA256SUMS -printf '%P\0' | LC_ALL=C sort -z | xargs -0 sha256sum >"$STAGE/SHA256SUMS"
    mv "$STAGE/SHA256SUMS" SHA256SUMS
)

VERSION="$("$ROOT/bin/mitibox" --version | cut -d' ' -f2)"
NAME="mitibox-$VERSION-$(uname -m)-linux"
mv "$ROOT" "$STAGE/$NAME"
tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner --mode=go=rX,u+rw \
    -C "$STAGE" -cf - "$NAME" | gzip -n >"$STAGE/$NAME.tar.gz"
(cd "$STAGE" && sha256sum "$NAME.tar.gz" >"$NAME.tar.gz.sha256")
mv -f "$STAGE/$NAME.tar.gz" "$STAGE/$NAME.tar.gz.sha256" "$OUTPUT/"

echo "Packaged a standalone MitiBox bundle (not published):"
echo "  archive:    $OUTPUT/$NAME.tar.gz"
echo "  checksum:   $OUTPUT/$NAME.tar.gz.sha256"
echo "  revision:   $REVISION"
echo "  node-shell: $NODE_REF"
echo "  rust-shell: ${RUST_REF:-not included}"
