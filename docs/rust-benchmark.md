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

[`bench-kithyard-rust.py`](../scripts/bench-kithyard-rust.py) compares a fresh isolated MitiBox
container with warm incremental and cold private builds.

This benchmark is strictly opt-in and read-only with respect to Kithyard:
- **Never modifies Kithyard**, its worktree, its `scripts/gate.sh` policy, or any live Cargo/MitiBox
  cache. Directory/tarball exports are validated before editing to reject escaping symlinks,
  absolute symlinks, special files, and symlinked or hardlinked edit targets.
- **Never changes MitiBox defaults**, automatic placement, or cache opt-in behavior.
- **Strict single-capped-container isolation gate (`<= 4` CPUs, zero host load, no weakened
  privileges):**
  - MitiBox's current runtime architecture executes its trusted control plane on the host outside
    the guest container: `mitiboxd` (`crates/mitibox-daemon`), `mitibox-quotafs` (`/dev/fuse` +
    `podman unshare`), `mitibox rust prepare` (host `cargo vendor` in
    `crates/mitibox-runtime/src/rust_deps.rs`), `mitibox rust seed-cache` (host
    `RustCacheMediator` + store hashing in `crates/mitibox-runtime/src/rust_cache.rs`), and
    `mitibox rust seed build` (host warm-seed auditing/sealing in
    `crates/mitibox-runtime/src/rust_warm_seed.rs`), plus the benchmark driver's export copying and
    hashing.
  - A systemd user cgroup v2 CPU slice does **not** contain host-side work inside a single
    container boundary, and nesting `mitiboxd` + `/dev/fuse` + rootless Podman inside an outer
    container would require loosening container isolation (`--device /dev/fuse`, relaxed
    seccomp/capabilities, `setuid newuidmap`), which is forbidden.
  - Therefore, [`scripts/bench-kithyard-rust.py`](../scripts/bench-kithyard-rust.py) **stops
    immediately before generating any host load** (both with `--check-prereqs` and on normal runs),
    reports `"prerequisites_ok": false` / `"single_container_isolation_available": false` with the
    full list of host-bound components, and exits `2` rather than claiming a pass or running load
    directly on the shared host.
- **Positive invocation-only container ownership & fail-closed teardown:** every container created
  by a run (cold, daemon-owned, image probes, `compiler_cache` producer, and `warm_seed` producer)
  carries `mitibox.bench_run_id=<id>` (and both Rust CLI image probes enforce
  `--cpu-period=100000 --cpu-quota=100000 --memory=256m --pids-limit=32`). Both Rust producers
  (`rust_cache.rs` and `rust_warm_seed.rs`) fail closed via `force_remove_container_checked`, and
  the harness's `cleanup()` and `assert_no_leaked_resources()` restrict removal and leak detection
  **strictly to containers positively identified as belonging to this invocation** (`mitibox.bench_run_id`
  equal to this run's ID, run-ID-prefixed names, or `created_env_ids` without a conflicting run ID)
  — never touching unrelated containers or another run's containers.
- **Kithyard is a workload reference only**, not a MitiBox build or runtime dependency.

---

## 1. Prerequisites

The harness enforces all prerequisites at preflight and reports any gap explicitly (never claiming a
pass when a prerequisite is missing):

1. **Single-capped-container isolation (currently a reported gap in MitiBox):** Running the full
   MitiBox benchmark (`mitiboxd` + `mitibox-quotafs` + `mitibox rust prepare` + `rust seed-cache` +
   `rust seed build`) inside one unprivileged `<= 4`-CPU container without host load or weakened
   isolation is not currently supported by MitiBox's host control-plane architecture. `--check-prereqs`
   exits `2` and prints the exact structured gap until those host-bound components can run inside
   an unweakened single-container boundary.
2. **MitiBox release binaries** (`mitibox`, `mitiboxd`, `mitibox-quotafs`), built inside a capped
   offline container (`<= 4` CPUs, removed in the same command — never run uncapped host builds):
   ```bash
   podman run --rm --pull=never --network=none --cap-drop=ALL --security-opt=no-new-privileges:true \
     --cpu-period=100000 --cpu-quota=400000 --memory=6144m --pids-limit=512 \
     -v "$PWD:/workspace:rw" -w /workspace localhost/mitibox-rust-shell:v1 \
     cargo build --release --bins --offline --locked -j 4
   ```
   Use `--release` binaries so `mitibox-quotafs` FUSE3 I/O and SHA-256 verification reflect real
   production overhead rather than unoptimized debug builds.
3. **Offline digest-pinned MitiBox container images** staged locally without network pulls
   (`localhost/mitibox-node-shell:v1`, `localhost/mitibox-rust-shell:v1`).
4. **Rootless Podman + cgroup v2 + `/dev/fuse`** (CoW modes additionally enforce that either
   `reflink` or `kernel_overlay` succeeds on the backing filesystem).
5. **Host `cargo` binary matching the pinned `rust-shell` image version** (required by
   `mitibox rust prepare`).
6. **Pinned Kithyard source export**:
   - `--kithyard-repo <path> --kithyard-rev <sha>` (read-only via `git archive`), OR
   - `--kithyard-export <dir-or-tar>` (records a deterministic content-addressed full-tree SHA-256
     including executable mode bits, `dir-tree:<sha256>` / `tar:<archive_sha256>:<tree_sha256>`,
     alongside `Cargo.lock` SHA-256).
7. **Complete offline Cargo registry inputs**: either a pre-staged `--local-registry <dir>` (every
   locked `.crate` SHA-256 and `index/` entry is validated against `Cargo.lock` at preflight), or
   read-only staging from a locally populated Cargo cache (`--stage-local-registry-from ~/.cargo`).
8. **Sufficient `/tmp` disk space** (~36 GiB free recommended when running all three stores plus an
   active 24 GiB-capped Kithyard `dev` container; `/tmp` also keeps per-environment Unix sockets
   strictly under Linux `SUN_LEN`).

Verify prerequisites and inspect the single-container isolation gap without generating any host load:

```bash
python3 -B scripts/bench-kithyard-rust.py \
  --kithyard-repo /path/to/kithyard \
  --kithyard-rev dd25b3f047c3412a4731e6f4ea7301ccc2216c2e \
  --check-prereqs
```
(Exits `2` with `"prerequisites_ok": false` and `"single_container_isolation_available": false`
listing each host-bound component.)

### Approved isolated runner route

The executable preflight above is authoritative for this checkout. It reports the components
outside the guest and stops **before** reading the repo or starting Podman. There is no approved
runner connected to this script. Moving it into a VM does not unlock the guard. Never use a flag,
environment variable, host cgroup alone, forwarded Podman socket or privileged nesting to bypass it.

For a complete measurement, use the native MitiBox CLI on a **separately provisioned, single-use
Linux VM** outside the shared host, only where the runner operator explicitly permits that boundary
for the entire job. If policy still requires one unprivileged container there, or approval or
isolation evidence is missing, report `blocked` and stop. Do not run a local substitute.

1. Have the runner allocate at most four vCPUs for the VM, including all control-plane work. Record
   approval, VM identity, enforced limits and destruction policy. Stage the pinned inputs, release
   binaries and digest-pinned images there. Use a fresh unprivileged account, private Podman storage,
   state, socket and scratch disk. Keep a 6 GiB, 512 PID guest limit and one running environment.
2. Before timing, verify rootless cgroup v2 (`podman info`), matching direct Cargo and image tools,
   `podman unshare mitibox-quotafs --probe --probe-dir <scratch>` and overlay or reflink support.
   Require working quotas, offline images, the verified locked registry and adequate disk. Use the
   VM's own kernel and FUSE, not a device passed through an outer container.
3. Inside that VM, time the export and registry preparation, `mitiboxd` startup and
   [dependency preparation](rust-offline-deps.md). Use the same run ID on all producers and guests.
   Record [cache seeding and mediation](rust-compiler-cache.md), budget scans and
   [warm seed build, verification and sealing](rust-warm-seeds.md) separately. Require the selected
   backend in the runtime profile. The current warm seed producer invokes Cargo, not Forge. Mark
   Forge runtime modes blocked until the runtime and producer both support the pinned backend.
   Never stack Forge with `--rust-compiler-cache`.
4. Use `mitibox env create` and `env start` for bundle-backed modes. `cold-private` has no bundle:
   follow `run_cold_private_trial` in `bench-kithyard-rust.py` inside the approved VM. Use a
   run-labeled rootless Podman guest with a read-only local registry and a private project, empty
   Cargo home and target under `mitibox-quotafs`. If that baseline is not permitted, mark the
   complete comparison blocked. Never invoke individual harness methods to skip the guard.
5. Time import, verification, restore, build and teardown. Check outputs
   against clean references and report setup plus build separately from one-time costs. Inspect
   cache and disk use, stop and delete only this job's environments, stop its daemon, verify no
   owned mounts or containers remain, collect logs and destroy the VM even on cancellation.

Run the fast fixture tests without running benchmarks:

```bash
python3 -B -m unittest discover -s scripts -p 'test_bench*.py' -v
```

---

## 2. Workload, Modes & Variants Compared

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

## 3. End-to-end workload settings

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

The new `--output-dir` contains:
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

## 4. Storage Accounting & Operational Notes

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
