# Reproducible Opt-In Rust Build Benchmark (Kithyard Workload)

Use [`bench-kithyard-build.py`](../scripts/bench-kithyard-build.py) for a **build-only** Cargo versus
Prism Forge comparison. It runs without a MitiBox daemon. The [end-to-end benchmark](#end-to-end-isolation)
includes MitiBox setup and is **blocked on the shared host**. Neither measures a whole Kithyard gate.

## Build-only comparison

Use Linux x86-64, rootless `/usr/bin/podman` with cgroup v2, a full Kithyard clone containing
`dd25b3f047c3412a4731e6f4ea7301ccc2216c2e`, and an offline crates.io sparse index and archive cache.
The local T-2759 image must be available as
`localhost/mitibox-rust-shell@sha256:e8df40785f58dceebc98a2965bd74c41f8aa626aa6921321e1bc3b7e19ceff3d`.
Use the Linux x86-64 [Forge v0.2.4 release](https://github.com/0xtlt/forge/releases/tag/v0.2.4)
with its **1.100.1** backend, not the default 1.101.0 plugin. The guest checks both binary SHA-256
pins in [`bench_build_guest.py`](../scripts/bench_build_guest.py) before executing Forge, runs
`forge doctor`, and requires `--no-llvm-fallback`. The individually mounted plugin has no setup
marker; the doctor warning is preserved in the report. No installation or downloads are attempted.

```bash
inputs=(--kithyard-repo /path/to/kithyard --cargo-home "$HOME/.cargo"
        --forge-bin "$HOME/.forge/bin/forge"
        --forge-backend "$HOME/.forge/backend/1.100.1/librustc_codegen_forge.so")
python3 -B scripts/bench-kithyard-build.py "${inputs[@]}" --check-prereqs
# A measurement rechecks the inputs in its own container. Allow space for a full
# dev build plus its store in Podman's writable layer, and time for all rounds.
python3 -B scripts/bench-kithyard-build.py "${inputs[@]}" --trials 3 >build-only.json
```

Each command uses one `--rm` container with no network, no capabilities, no new privileges,
UID 1000, four CPUs, 6 GiB of memory, no swap and 512 PIDs. The launcher uses Podman's built-in
container defaults and refuses hosts with a system or user `containers/mounts.conf` file. The
guest checks the effective caps before exporting, hashing or staging. Only Git objects, the
crates.io index and archives, the two Forge
files and the benchmark scripts are mounted, all read-only. `git archive` runs against a new bare
repository. The guest checks the sanitized tree and lockfile digests, verifies all 629 archives
and their index entries, and uses a private local registry. Cargo and rustc come directly from
the image's Rust 1.100.1 toolchain, not rustup or a host wrapper. The host checks for leftovers
by the invocation's random label before publishing results.

Three clean Cargo builds establish the base and both edits' references. Each round rotates the
starting mode through `cold-cargo`, `cold-forge`, `primed-forge-fresh-target`, `retained-cargo`
and `retained-forge`. Cold trials start empty. Retained trials build the unedited base first.
The primed trial keeps **only** that base's Forge store, recreating even the project and Cargo
home. Each trial applies `edit-a`, then replaces it with `edit-b` on the same private target.
No edited output survives into another trial. The shared OS page cache is not flushed.

Read the JSON `mode` and `status` as well as the process exit code:

| Command | Exit | Meaning |
| --- | ---: | --- |
| Build-only preflight | 0 | `ready`: inputs and limits checked, no trials |
| Build-only measurement | 0 | `complete`: all rounds verified and cleaned up |
| Build-only | 3 | `blocked`: prerequisite missing or incompatible |
| Build-only | 1 | `failed`: execution, verification or cleanup failed; discard timings |
| End-to-end preflight or run here | 2 | `blocked`: no supported single-container runtime isolation |

`build-only.json` records `inputs`, `caps`, `toolchain`, `cargo_args`, clean `references`, and
`trials` in execution order. For each `round` and `mode`, keep `prime` separate from the two
`observations`. `build_s` times the build command only, including any unpacking and store reuse;
`prepare_s` is outside that interval. Compare `edit-a` across modes and `edit-b` as the next edit.
Check `verification.matches_clean_reference` for exact help and both versions. `forge_diagnostics`
contains Forge's own store summary; a primed store does not guarantee hits. Disk figures use
inode-deduplicated bytes per tree; `private_disk_including_store` already includes the project,
home, store and target. Do not sum overlapping trees or infer exclusive extents on reflink storage.
These results omit MitiBox preparation, snapshot import, quota, daemon and cache mediation.

## End-to-end isolation

**The shared host cannot run the native comparison.** Its policy requires the entire job inside
one disposable unprivileged container with at most four CPUs. Export, hashing, the daemon,
rootless Podman, FUSE quota mounts, dependency preparation, cache accounting and seed sealing
include work outside the guest. A systemd slice is not this boundary. Do not forward an engine
socket, pass through FUSE, relax privileges or invoke individual runner methods to skip the guard.

Both preflight and ordinary execution of [the guarded harness](../scripts/bench-kithyard-rust.py)
exit 2 with `single_capped_container_isolation_unavailable` before reading inputs or starting Podman.
This also holds inside a VM. To inspect the blocker and run the small offline fixtures:

```bash
python3 -B scripts/bench-kithyard-rust.py --kithyard-repo /not-accessed --check-prereqs
python3 -B -m unittest discover -s scripts -p 'test_bench*.py' -v
```

### Approved isolated runner route

Follow the [native Cargo and Forge procedure](rust-runtime-runner.md) **only** on a separately
approved, single-use Linux VM outside this host. It uses the release CLI, daemon and quota helper,
not the guarded harness. Without that boundary and staged inputs, report the missing prerequisites
and stop. Build-only copies and Forge store hits are not runtime evidence.

The [offline evidence checker](../scripts/bench_runtime_report.py) prints the fixed input manifest
and a blank JSONL schedule without starting anything. It checks supplied records, not the runner
or the operator's authority. Neither a file nor an option can enable a workload.

```bash
python3 -B scripts/bench_runtime_report.py manifest
python3 -B scripts/bench_runtime_report.py template >blank.jsonl
```

## Guarded Cargo harness (historical design)

The six modes and artifacts below describe the original Cargo experiment **behind the refusal**,
not outputs available here or requirements for the matched native comparison. The runtime now
supports both [Cargo and Forge target seeds](rust-warm-seeds.md). The native comparison holds
vendored dependencies constant and measures empty, retained and copy-on-write targets separately
for each backend. It does not reproduce the raw-registry `cold-private` or mediated-cache arms.

### Workload & Scope
Replays Kithyard's standalone candidate-binaries build command (`scripts/gate.sh`, currently the
non-Linux branch; this Linux replay is **not** the Linux nextest compilation phase or a whole gate):

```sh
cargo build -j <jobs> --offline --locked \
  -p kithyard-cli -p kithyard-daemon \
  --bin kithyard --bin kithyard-daemon --timings
```

- Uses Kithyard's unmodified `dev` profile (clean container environment with `RUSTFLAGS` /
  `CARGO_ENCODED_RUSTFLAGS` unset so consumer builds match `mitibox rust seed-cache` and
  `mitibox rust seed build` keys, no feature overrides).
- Note that `--rust-compiler-cache` disables incremental compilation (`CARGO_INCREMENTAL=0`), so
  `compiler-cache` and `combined` measurements reflect **both** compiler result caching and
  incremental-off effects rather than compiler caching in isolation.
- Strips Kithyard's host-only `.cargo/` directory (`rustc-wrapper = ""` for host `sccache`) from the
  disposable export before packing snapshots, matching `copy_sanitized_project` and avoiding a
  spurious `toolchain_or_build_config_changed` warm-seed fallback (recorded in `setup.json`).

### Six Matched Modes

| Mode | Shared stores used | Private per-env state | What it isolates |
| :--- | :--- | :--- | :--- |
| `cold-private` | None (raw `local-registry` mounted `ro=true`) | Private `CARGO_HOME` (unpacks all locked `.crate`s) + empty `CARGO_TARGET_DIR` via `mitibox-quotafs` | Full cold baseline with identical FUSE3/Podman caps |
| `dep-only` | `dependencies` (`rust_offline_deps_v1`, `ro=true`) | Empty `CARGO_TARGET_DIR` (`0` unpacked crates) | Wall time & private disk saved by immutable vendored deps alone |
| `compiler-cache` | `dependencies` + `compiler_cache` (`mediated_rustc_v1`) | Empty `CARGO_TARGET_DIR` (private verified artifact copies; `CARGO_INCREMENTAL=0`) | Host-mediated compiler artifact restores + incremental-off |
| `warm-seed` | `dependencies` + `warm_seeds` (`rust_warm_seed_v1`, CoW `kernel_overlay` / `reflink`) | Private CoW delta (`ovl/upper/...` on `kernel_overlay`) | Copy-on-write warm Cargo target cloning |
| `combined` | `dependencies` + `compiler_cache` + `warm_seeds` | Private CoW delta + read-only mediator socket (`CARGO_INCREMENTAL=0`) | Interaction of warm CoW seed + compiler cache |
| `warm-private` | `dependencies` | Retained pre-warmed private `CARGO_TARGET_DIR` | In-place incremental baseline for the same edit |

### Variants, Controls & Verification
1. **`edit-a` (primary real source edit, repeated matched trials with rotated mode order)**:
   Modifies the CLI `about` string in `crates/kithyard-cli/src/args.rs` (`[mitibox-bench-edit-a]`).
   A clean empty-target reference is established before non-clean modes run; every trial's
   `kithyard --help`, `--version`, and `kithyard-daemon --version` are verified verbatim. Unverified
   trials (`matches_clean_reference: null`) are never reported as verified.
2. **`unchanged` control**: Builds the unmodified base export across modes to separate no-op
   overhead from real edit rebuilds (never used to set rollout thresholds).
3. **`invalidating` change**: Passes `RUSTFLAGS="-C debug-assertions=on"` (semantically identical
   in `dev`, but changes compiler flags) to measure full invalidation & safe fallback:
   - `compiler-cache`: asserts `hits == 0`
   - `warm-seed` / `combined`: asserts `outcome == "fallback_private"` with `build_settings_mismatch`
   - `warm-private`: Cargo invalidates and rebuilds in place
4. **Two-candidate independence (`edit-a` vs `edit-b`)**: Establishes clean references for both
   `edit-a` and `edit-b`, builds Candidate A (`[mitibox-bench-edit-a]`), retains it stopped
   (`--max-running-envs 1`), builds Candidate B (`[mitibox-bench-edit-b]`) against the same shared
   dependency bundle, warm seed, and consumer compiler cache, then resumes Candidate A to prove its
   binary SHA-256 and output are unchanged, verifies warm-seed integrity via
   `mitibox rust seed verify`, and confirms `rust cache-stats` `action_count`/`blob_count` are
   unmutated by the consumer build.

---

### Guarded workload settings

This invocation documents the runtime settings. It exits `2` under the current isolation guard.

```bash
python3 scripts/bench-kithyard-rust.py \
  --kithyard-repo /path/to/kithyard \
  --kithyard-rev dd25b3f047c3412a4731e6f4ea7301ccc2216c2e \
  --output-dir ./bench-results/kithyard-run-1 \
  --cpu-millicores 4000 \
  --memory-mib 6144 \
  --pids-max 512 \
  --writable-disk-mib 24576 \
  --cache-max-mib 32768 \
  --jobs 4 \
  --trials 3 \
  --control-trials 1 \
  --invalidating-trials 1
```

If using a non-default Podman installation, pass `--podman-bin /path/to/podman`; the harness
forwards it consistently to `mitiboxd` and every `mitibox rust ...` command.

### Output Artifacts

The guarded code describes these files. The refusal creates none of them:
- `setup.json`: pinned revisions, full `source_tree_sha256`, `Cargo.lock` SHA-256, images,
  toolchain, host/FS/CoW/cgroup facts, host+guest caps, edits, commands.
- `seeds.json`: one-time seed durations, allocated bytes, and `mitibox cache status` after seeding.
- `trials.jsonl`: individual per-trial observations with separated `create_s`, `start_s`, `setup_s`,
  `restore_s`, `build_s`, Cargo `--timings` (`available`, `cargo_fingerprint_s`,
  `non_bin_compile_s`, `bin_codegen_and_link_s`, `link_tail_s`, `units_compiled` — explicitly
  `available: false` with `null` fields if unreadable, unparseable, or an unsupported `UNIT_DATA`
  schema rather than aborting or fabricating a 0-unit no-op), `verify_s`, `teardown_s`,
  `fresh_task_e2e_s`, disk accounting, reuse diagnostics, and 2-second host `load_per_cpu` samples.
- `independence.json`: two-candidate `edit-a` vs `edit-b` verification evidence.
- `summary.json` & `summary.md`: medians, spreads, verification counts, warm-vs-cold distance
  metrics, and physical storage comparisons.
- `logs/*.stderr` & `daemon.log`: raw per-trial Cargo stderr and disposable `mitiboxd` log.

---

### Storage accounting for the guarded modes

- **Physical storage accounting by CoW backend**:
  - Non-CoW modes (`private_backing_exact`) and `kernel_overlay` (`overlay_upperdir_exact`) report
    exact exclusive private `st_blocks * 512` bytes, which safely add to shared store blocks for
    multi-task totals (`shared + N * private`).
  - On `reflink` filesystems (`btrfs` / `xfs`), cloned files have distinct inodes that share
    physical extents with the warm seed; `st_blocks` cannot separate exclusive from shared extents
    without extent-level (`FIEMAP`) accounting, so the harness records `exclusive_allocated_bytes:
    null` and omits additive `shared + N * private` totals rather than double-counting shared blocks.
- **Seed order matters today**: `mitibox rust seed-cache` currently invokes `reserve_budget ->
  scan_all_entries` on every stored compiler action, which re-hashes existing stores. Always seed
  `compiler_cache` **before** building a large `warm_seeds` entry (the harness enforces
  `dependencies -> compiler_cache -> warm_seeds`).
- **Disk budgets for Kithyard `dev` profile**: Full debuginfo builds of `kithyard` + `kithyard-daemon`
  allocate ~9.9 GiB in `/data/cargo-target` (or ~11.6 GiB in a sealed warm seed after breaking
  Cargo-internal binary hardlinks). This exceeds the standalone seed builder's 512 MiB default,
  `env create`'s 2,048 MiB default and the 4 GiB project cache default. [Check the actual quotas](rust-cache-storage.md#plan-a-rust-build)
  before comparing modes. A retained `warm-private` target undergoing an invalidating
  `RUSTFLAGS` change accumulates both artifact sets (~16.0 GiB total) because Cargo keeps prior
  hashed artifacts in `target/`. Pass explicit `--writable-disk-mib 24576` and `--cache-max-mib 32768`.
- **Do not extrapolate beyond the measured scope**: This benchmark measures the standalone Kithyard
  candidate binary build command under a 4-CPU total cap. Do not infer a whole-gate wall-time
  reduction, Linux nextest compilation gain, or rollout threshold from unchanged no-ops.
