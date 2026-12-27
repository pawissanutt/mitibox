# Reproducible Opt-In Rust Build Benchmark (Kithyard Workload)

MitiBox ships an **opt-in** benchmark harness ([`scripts/bench-kithyard-rust.py`](../scripts/bench-kithyard-rust.py))
for measuring how close a **fresh isolated MitiBox container** gets to an **existing warm private
incremental build** (versus a cold private build) on a real, pinned, disposable Kithyard source
export, and what actual disk allocation each acceleration layer saves or costs.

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
  --kithyard-rev <40-hex-commit-sha> \
  --check-prereqs
```
(Exits `2` with `"prerequisites_ok": false` and `"single_container_isolation_available": false`
listing each host-bound component.)

Run the fast zero-load harness regression suite:

```bash
python3 -B -m unittest scripts/test_bench_kithyard_rust.py -v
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

## 3. Running the Benchmark

```bash
python3 scripts/bench-kithyard-rust.py \
  --kithyard-repo /path/to/kithyard \
  --kithyard-rev <40-hex-commit-sha> \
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
  Cargo-internal binary hardlinks), exceeding MitiBox's default 512 MiB writable disk cap and
  4 GiB per-project cache ceiling. A retained `warm-private` target undergoing an invalidating
  `RUSTFLAGS` change accumulates both artifact sets (~16.0 GiB total) because Cargo keeps prior
  hashed artifacts in `target/`. Pass explicit `--writable-disk-mib 24576` and `--cache-max-mib 32768`.
- **Do not extrapolate beyond the measured scope**: This benchmark measures the standalone Kithyard
  candidate binary build command under a 4-CPU total cap. Do not infer a whole-gate wall-time
  reduction, Linux nextest compilation gain, or rollout threshold from unchanged no-ops.
