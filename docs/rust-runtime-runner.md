# Compare Cargo and Forge inside MitiBox

**Blocked here.** The [shared-host refusal](rust-benchmark.md#end-to-end-isolation) applies to
preparation as well as builds. This is a procedure for the operator of a **separate, single-use
Linux x86-64 VM**, not a launcher. No VM or approval is supplied. If that operator requires a
single container too, or cannot attest to the boundary below, stop. Do not provision a runner,
use privileged nesting, substitute a host slice, forward a Podman socket or call the guarded
benchmark's runner methods.

## Before any work

Require written approval naming the VM, this trusted source and the **entire job**: staging,
release build, probes, driver, daemon, FUSE, rootless Podman, dependency preparation, producers,
trials and cleanup. Require a hypervisor cap of four vCPUs from boot through destruction, bounded
RAM and scratch, an external timeout and guaranteed destruction even on cancellation. Record the
limits and approval reference outside the VM. Use a fresh unprivileged account, local private
Podman storage, the VM's native `/dev/fuse`, cgroup v2 and an offline job. No owner home, live
state, remote sockets, credentials, implicit mounts, tool overrides or network pulls.

Check for the following staged inputs. Report every known missing item and leave unprobed items
unknown. No alternative image, plugin, full target copy or build-only run counts.

- The benchmark scripts from this checkout, Python 3.11+, Git, Bash, jq, GNU coreutils, local
  `/usr/bin/podman`, and the MitiBox source and offline locked dependencies for the release build.
- The manifest's exact Rust image **by digest** plus an operator-pinned local `node-shell` image
  (required by the daemon). Direct host Rust tools matching the image, and both [Forge files](rust-forge.md).
- A read-only full Kithyard clone containing the pinned revision and a separate, read-only offline
  Cargo home with just its crates.io sparse index and archives. No Git worktree edits or host cache writes.
- Space for a 32 GiB cache, one 24 GiB writable budget, images, releases, snapshots, temporary
  staging and logs. Check actual free blocks and inodes before each producer and trial. Do not
  reduce the workload to fit. A reservation for the next producer can evict an inactive seed.

## Run record and preflight

Use a supervised job with fail-fast commands, bounded waits and a cleanup handler installed **before**
starting probes. The snippets identify commands inside that job; they do not implement supervision.
Use fresh absolute paths without spaces: `R` is short private scratch, `BIN` is the release directory,
`TOOLS` is the direct Rust bin directory and `S` is this checkout's `scripts` directory. Use a private
`TMPDIR` on the same disk. Keep raw stdout, stderr, exits, command lines, timestamps and inspections
by run, row and variant; never publish ownership tokens. Use monotonic elapsed **integer microseconds**
for `*_us`. Don't turn an absent reading into zero. Keep the blank schedule separate from evidence.

```bash
set -euo pipefail
umask 077
report=(python3 -B "$S/bench_runtime_report.py")
"${report[@]}" manifest >"$R/pins.json"
"${report[@]}" template >"$R/plan.jsonl"
MITIBOX_BENCH_RUN_ID=$(head -1 "$R/plan.jsonl" | jq -er .run_id)
export MITIBOX_BENCH_RUN_ID
STATE=$R/state; SOCK=$R/d.sock; BASE=$R/base; TARGET=x86_64-unknown-linux-gnu
mkdir -m 700 "$STATE" "$R/probe"
RUST=$(jq -er .rust_image "$R/pins.json"); REV=$(jq -er .kithyard.revision "$R/pins.json")
jq -er '.build.argv[]' "$R/pins.json" >"$R/args"
mapfile -t argv <"$R/args"
mb=("$BIN/mitibox" --socket "$SOCK" --json)
profile=(--state-dir "$STATE" --image "$RUST" --podman-bin /usr/bin/podman)
```

1. In a clean checkout of `mitibox_revision` with its own staged offline Cargo home, build with
   `cargo build --release --locked --offline --bins -j 4`. Use its `target/release` as `BIN`.
   Record checkout, build log and `sha256sum` of `mitibox`, `mitiboxd` and `mitibox-quotafs`.
   Check `"$TOOLS/cargo" -V`, `"$TOOLS/rustc" -vV`, `podman --remote=false info --format json`,
   and `podman --remote=false image inspect` for each pinned reference (`NODE` and `RUST`).
   If digest lookup fails for a local OCI image, list `podman --remote=false images --format json`,
   match the exact repository in `Repository` or `Names` and inspect candidates by full ID. Require
   the exact reference in `RepoDigests` or matching manifest `Digest`. Never pull or trust a tag.
   Normalize local image IDs to `sha256:<64 lowercase hex>` (prefix bare IDs); retain Podman/kernel versions.
2. Require `podman unshare "$BIN/mitibox-quotafs" --probe --probe-dir "$R/probe"` to succeed.
   On that filesystem test a nonempty scratch file with `cp --reflink=always`, distinct inodes and
   an independent write. Otherwise require `podman unshare "$BIN/mitibox-quotafs" --probe-overlay
   --probe-dir "$R/probe"`. Record `reflink` or `kernel_overlay`; neither means blocked.
3. Set `REPO` and `CACHE` to the read-only inputs. Verify `build_only_tree_sha256` after removing
   root `.cargo`. **Do not import that tree.** The producer also skips `apps/kithyard-app/.cargo/`.
   Copy with the manifest's runtime exclusions before preparing dependencies, seeds or any candidate.
   Keep `umask 077` for extraction and production so directories are 0700 and files 0600 or 0700.

```bash
git init --bare "$R/archive.git"
GIT_OBJECT_DIRECTORY="$REPO/.git/objects" git -C "$R/archive.git" archive -o "$R/base.tar" "$REV"
mkdir "$R/export"; tar --no-same-permissions -xf "$R/base.tar" -C "$R/export"
python3 -I -B - "$S" "$R" "$CACHE" <<'PY'
import sys, json
from pathlib import Path
sys.path.insert(0, sys.argv[1])
from bench_runtime_inputs import copy_runtime_base, legacy, manifest
root, cache = map(Path, sys.argv[2:])
export, base = root / 'export', root / 'base'
pins = manifest()['kithyard']
meta = legacy.check_export_and_strip_dot_cargo(export)
if (meta['source_tree_sha256'], meta['cargo_lock_sha256']) != (pins['build_only_tree_sha256'], pins['lock_sha256']):
    raise SystemExit('wrong source or lock')
meta['runtime_tree_sha256'] = copy_runtime_base(export, base)
registry = legacy.stage_local_registry_from_cargo_home(cache, (base / 'Cargo.lock').read_text(), root / 'registry')
if registry['crate_count'] != pins['registry_crates']:
    raise SystemExit('incomplete registry')
print(json.dumps([meta, registry]))
PY
"${mb[@]}" rust forge prepare "${profile[@]}" --binary "$FORGE_BIN" --backend "$FORGE_BACKEND"
"${mb[@]}" rust forge verify "${profile[@]}" >"$R/forge.json"
```

Time export through the digest checks, registry staging and Forge preparation separately. Run this
daemon under the supervisor with the exported run ID. Measure spawn through the first successful
`"${mb[@]}" status` (30 s deadline). Start it **before** preparing dependencies so the producers
see persisted budgets. Never enable the mediated compiler cache or `forge-or-cargo`.

```bash
"$BIN/mitiboxd" --socket "$SOCK" --state-dir "$STATE" --quotafs-bin "$BIN/mitibox-quotafs" \
  --podman-bin /usr/bin/podman --image "$NODE" --rust-image "$RUST" \
  --rust-allow-project kithyard-bench --trusted-dev-project kithyard-bench --rust-trust-boundary local-trusted \
  --rust-cache-max-mib 32768 --rust-cache-project-max-mib 32768 --max-running-envs 1 \
  --max-total-cpu-millicores 4000 --max-total-memory-mib 6144 --max-total-pids 512 \
  --max-total-writable-disk-mib 24576
```

A FUSE probe alone does not prove quota enforcement. Create a disposable `node-shell` environment
from a directory containing one small file with `--writable-disk-mib 64 --cpu-millicores 500
--memory-mib 256 --pids-max 64`. Start it, resolve the owned container as below (Node image) and
use `node` inside it to write one byte to `/data/check`, then `fs.truncateSync('/data/check', 64<<20)`.
Require `ENOSPC` with free space on the backing disk and the original length unchanged. Stop and
delete the probe as below. Only then set `native_quota: true`; preserve the probe log under the run ID.

Fill the first plan row with **observed** values, including approval, destruction policy and the
printed `runtime_tree_sha256` (filtered file tree, not the ustar snapshot digest). Use `forge.json`
for `forge_verify`. Confirm the pins, append that row to `events.jsonl` with `jq -c` and check it:
`"${report[@]}" preflight <"$R/events.jsonl"`. Exit 3 means blocked; exit 0 (`ready`) checks the
supplied record only. It does not establish authorization, inspect the VM or start anything.

## One-time setup and seed producers

```bash
source_args=(--source "$BASE" --project kithyard-bench --trust-boundary local-trusted)
caps=(--cpu-millicores 4000 --memory-mib 6144 --pids-max 512 --writable-disk-mib 24576)
"${mb[@]}" rust prepare "${profile[@]}" "${source_args[@]}" --cargo-bin "$TOOLS/cargo" \
  --target "$TARGET" --local-registry "$R/registry" >"$R/deps.json"
BUNDLE=$(jq -er '.manifest.bundle_id' "$R/deps.json")
for engine in forge cargo; do
  "${mb[@]}" rust seed build "${profile[@]}" "${source_args[@]}" "${caps[@]}" \
    --quotafs-bin "$BIN/mitibox-quotafs" --dep-bundle "$BUNDLE" --base-rev "$REV" \
    --target "$TARGET" --rust-backend "$engine" --incremental on -- "${argv[@]}" >"$R/$engine.json"
  seed=$(jq -er .manifest.seed_id "$R/$engine.json")
  "${mb[@]}" rust seed verify "${profile[@]}" "${source_args[@]}" --dep-bundle "$BUNDLE" --seed "$seed"
done
"${mb[@]}" cache status >"$R/cache.json"
```

Append `setup` (including `rust prepare` wall time and bundle ID), both `producer` rows, then `cache`.
For `bundle_allocated_bytes` take `allocated_bytes` from the `dependencies` entry with `entry_id`
equal to `$BUNDLE` in `cache.json`. It counts regular files only, `st_blocks * 512` once per device
and inode. Do not use `du -s`: it includes directory blocks. Time each command.
Use Forge first to leave more headroom for the next reservation. These are **target** producers,
not `--forge-store`. Each adds JSON compiler diagnostics internally. For `result` use the seed
build JSON minus the large inventory (`jq 'del(.manifest.workspace_entries)'`); keep originals.
Put the corresponding `seed verify` JSON in `verification`. Confirm both seeds and the bundle are
`valid` in the complete `cache status` JSON (`status`); `scan_us` is outside trial timings.

## Each reference and trial

Follow the plan in order. First build three clean Cargo references (base, A, B), each in its own
empty environment. Then rotate the six backend/starting-state pairs by one place each round for
three rounds. **Cold means empty private target and Forge home**, not an empty registry. All arms
use the same verified bundle, dev profile, incremental on and no flags or feature overrides.

- Reference, cold and CoW: use a fresh private copy of `BASE` with the row's first variant. Time
  copying and editing as `edit_us`. For A or B use `legacy.apply_source_edit(copy, legacy.EDIT_A_MARKER)`
  or `EDIT_B_MARKER` from the data helpers above. Require one exact original and no existing marker.
- Retained: import a private base copy, build and verify it, then edit to A **in the running guest**.
  For every measured B replace A in that same guest. Use the manifest's exact `edit.file` and
  `original` → `a` → `b` strings. Check the old bytes occur once and the new bytes are absent;
  replace only that file atomically, preserving its mode. Time each edit. Never reimport for B.

For each row, set `DIR`, `engine`, `mode`, first `variant` and `COW` as above. Time commands separately:

```bash
extra=()
if [[ $mode == cow ]]; then
  seed=$(jq -er .manifest.seed_id "$R/$engine.json")
  digest=$(jq -er .manifest.base_snapshot_digest "$R/$engine.json")
  extra=(--rust-warm-seed "$seed" --rust-warm-seed-mode require --rust-require-cow "${COW//_/-}"
         --rust-base-rev "$REV" --rust-base-digest "$digest" --rust-incremental on)
  for arg in "${argv[@]}"; do extra+=("--rust-cargo-arg=$arg"); done
fi
imported=$("${mb[@]}" snapshot import --from-dir "$DIR" | jq -ec .snapshot)
snap=$(jq -er .snapshot_id <<<"$imported")
if [[ $mode == reference && $variant == base ]]; then
  base_digest=$(jq -er .digest <<<"$imported")
  jq -es --arg d "$base_digest" 'length == 2 and all(.[]; .manifest.base_snapshot_digest == $d)' \
    "$R/cargo.json" "$R/forge.json"
fi
id=$("${mb[@]}" env create --snapshot "$snap" --profile rust-shell --project kithyard-bench \
  --trusted-dev-project kithyard-bench --rust-bundle "$BUNDLE" --rust-backend "$engine" \
  --rust-target "$TARGET" "${caps[@]}" "${extra[@]}" | jq -er .environment.env_id)
"${mb[@]}" env start "$id"
shid=$("${mb[@]}" shell open "$id" --detach | jq -er .shell_id)
"${mb[@]}" env inspect "$id" >"$R/$id.json"
"${mb[@]}" shell close "$id" "$shid"
```

Record import, create, start and shell-open wall times. Put `imported` in `snapshot` and the full
inspection in `inspect`. The initial snapshot must match the clean reference digest for that variant;
use identical file and directory modes for each copy. Retained rows start from base, CoW and cold from A.
`development.timings.first_shell_us` measures PTY spawn, not prompt readiness. Snapshot validation
and seed `restore_us` are within creation; start validation and quota mount are within start. Don't
add nested times again. A `cloned` hit proves private storage reuse, not compiler hits. Require the
requested **active** backend, no fallback, and exactly one modified file on CoW. On refusal record
an `abort` row with `run_id`, `event: "abort"`, `stage`, `seed_id` and the actual `reason`; never retry cold.

Resolve one running full container ID with `podman ps --no-trunc -q` filtered by both labels
`mitibox.bench_run_id=$MITIBOX_BENCH_RUN_ID` and `mitibox.env_id=$id`. Recheck both labels,
generation 1 and image ID via inspect. In `container`, record the full bare `id`, normalized `image_id`
and the values of `mitibox.env_id`, `mitibox.bench_run_id` and `mitibox.generation` as `env_id`,
`run_id` and `generation` (strings). Before each build check the guest `cargo --version` and
`command -v cargo`: Forge must use `/mitibox/rust/forge/cargo` with `FORGE_NO_LLVM_FALLBACK=1`;
plain Cargo must be the pinned tool. Record `guest_cargo_version` (first line) and `forge_no_llvm_fallback`
(guest variable string, null for Cargo). Keep compiler stderr and fresh Cargo timings. Time only
`podman exec -e CARGO_INCREMENTAL=1 "$cid" cargo "${argv[@]}"` as `compile_us`. Record cgroup
`memory.events` deltas (`max` as `memory_max_events`, `oom`, `oom_kill`) per build. Fail on nonzero exit, OOM, quota error,
backend mismatch or target-code fallback. Build scripts and the prebuilt standard library can use LLVM.

For each build, run `/data/cargo-target/debug/kithyard --help`, then `--version`, then
`/data/cargo-target/debug/kithyard-daemon --version` in the guest with an empty temporary HOME,
`LC_ALL=C TERM=dumb NO_COLOR=1`. Require exit 0, nonempty stdout and exactly the expected help
marker (none for base). Compare both streams byte-for-byte against the corresponding clean reference.
For `output_sha256` hash the concatenation of the six raw 32-byte SHA-256 digests, stdout then stderr
per command. Keep verification time separate. Record allocated file blocks (`st_blocks * 512`, once
per device/inode) under `$STATE/envs/$id/backing`, plus `ovl/upper` for overlay, outside the guest
mount namespace. Include private Forge data; don't traverse merged lower trees or sum reflink blocks
with shared seeds as exclusive bytes. Record quota errors, not just the configured limit.

## Cleanup and acceptance

Stop then delete each recorded ID with `"${mb[@]}" env stop "$id"` and `"${mb[@]}" env delete
"$id" --confirm "$id"`. Record teardown time and deletion, then append the trial. On any failure,
timeout or signal, preserve partial events and logs and run the same cleanup with `aborted: true`.
Check the private daemon's environment list, stop and reap only that daemon and owned helpers,
check mount tables in the job's namespaces and query all container states by exact run label.
Only remove full IDs after verifying that label. Recheck; query failures are not zero counts.
Never prune globally or delete live backing trees. Export evidence, destroy the VM regardless of
outcome and have the external supervisor append `cleanup` with matching VM identity and confirmed
destruction. Missing, aborted or dirty cleanup invalidates every timing.

Check `python3 -B scripts/bench_runtime_report.py report <events.jsonl` after collection. Exit 1
means discard the run. Exit 0 (`complete`) means the supplied records passed consistency checks,
not that the checker witnessed the job. Retain the raw records and approval alongside the verdict.
Compare per-backend medians and ranges of A setup plus compile (edit + import + create + start +
shell + compile; retained excludes everything through its base prime) and B edit plus compile.
Report verification, telemetry, cache scans, teardown and one-time preparation separately. Do not
infer whole-gate performance, invalidation safety or eviction behavior from these timings.
