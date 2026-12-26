#!/usr/bin/env bash
set -euo pipefail

# Build a reproducible local downstream client package and protocol fixture bundle
# with ZERO relative path dependencies and ZERO external publishing.
#
# Usage:
#   ./scripts/package-client.sh [output-dir]
#
# Output layout:
#   <output-dir>/
#     crates/mitibox-protocol-<ver>.crate
#     crates/mitibox-client-<ver>.crate
#     directory-source/mitibox-protocol-<ver>/   (unpacked Cargo directory-source entry)
#     directory-source/mitibox-client-<ver>/     (unpacked Cargo directory-source entry)
#     fixtures/protocol/v1/                      (versioned golden wire contract fixtures)
#     SHA256SUMS

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
VERSION="$(awk -F'"' '/^version = "/ { print $2; exit }' "$REPO_ROOT/Cargo.toml")"
OUT_DIR="${1:-$REPO_ROOT/dist/mitibox-client-v${VERSION}}"

for cmd in cargo tar sha256sum python3; do
    command -v "$cmd" >/dev/null 2>&1 || {
        echo "error: required tool '$cmd' not found" >&2
        exit 1
    }
done

rm -rf "$OUT_DIR"
mkdir -p "$OUT_DIR/crates" "$OUT_DIR/directory-source" "$OUT_DIR/fixtures/protocol"

(
    cd "$REPO_ROOT"
    cargo package \
        --locked \
        --offline \
        --no-verify \
        --no-metadata \
        --allow-dirty \
        --exclude-lockfile \
        -p mitibox-protocol \
        -p mitibox-client
)

for crate in mitibox-protocol mitibox-client; do
    crate_file="$REPO_ROOT/target/package/${crate}-${VERSION}.crate"
    if [[ ! -f "$crate_file" ]]; then
        echo "error: expected packaged crate archive not found: $crate_file" >&2
        exit 1
    fi
    cp -f "$crate_file" "$OUT_DIR/crates/${crate}-${VERSION}.crate"
    tar -xzf "$crate_file" -C "$OUT_DIR/directory-source"

    pkg_dir="$OUT_DIR/directory-source/${crate}-${VERSION}"
    # Verify packaged Cargo.toml contains zero path dependencies and write .cargo-checksum.json.
    python3 - "$pkg_dir" "$OUT_DIR/crates/${crate}-${VERSION}.crate" <<'PY'
import hashlib, json, os, sys, tomllib

pkg_dir, crate_archive = sys.argv[1], sys.argv[2]
with open(os.path.join(pkg_dir, "Cargo.toml"), "rb") as f:
    manifest = tomllib.load(f)

def assert_no_path_deps(table, prefix):
    if not isinstance(table, dict):
        return
    for dep_name, spec in table.items():
        if isinstance(spec, dict) and "path" in spec:
            raise SystemExit(
                f"error: packaged dependency {prefix}.{dep_name} contains a path dependency: {spec['path']}"
            )

for section in ("dependencies", "dev-dependencies", "build-dependencies"):
    assert_no_path_deps(manifest.get(section), section)
for target, cfg in (manifest.get("target") or {}).items():
    for section in ("dependencies", "dev-dependencies", "build-dependencies"):
        assert_no_path_deps(cfg.get(section), f"target.{target}.{section}")

with open(crate_archive, "rb") as f:
    pkg_sha = hashlib.sha256(f.read()).hexdigest()

files = {}
for root, _, filenames in os.walk(pkg_dir):
    for name in sorted(filenames):
        if name == ".cargo-checksum.json":
            continue
        full = os.path.join(root, name)
        rel = os.path.relpath(full, pkg_dir).replace(os.sep, "/")
        with open(full, "rb") as f:
            files[rel] = hashlib.sha256(f.read()).hexdigest()

with open(os.path.join(pkg_dir, ".cargo-checksum.json"), "w", encoding="utf-8") as f:
    json.dump({"files": files, "package": pkg_sha}, f, sort_keys=True)
PY
done

cp -R "$REPO_ROOT/fixtures/protocol/v1" "$OUT_DIR/fixtures/protocol/v1"

(
    cd "$OUT_DIR"
    find crates fixtures -type f | LC_ALL=C sort | xargs sha256sum > SHA256SUMS
)

echo "Packaged local MitiBox client bundle (not published externally):"
echo "  version:          $VERSION"
echo "  output_dir:       $OUT_DIR"
echo "  crates:           crates/mitibox-protocol-${VERSION}.crate, crates/mitibox-client-${VERSION}.crate"
echo "  directory_source: directory-source/"
echo "  fixtures:         fixtures/protocol/v1/"
echo "  checksums:        SHA256SUMS"
