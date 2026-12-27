# Reproducible Opt-In Rust Build Benchmark (Kithyard Workload)

MitiBox ships an **opt-in** benchmark harness ([`scripts/bench-kithyard-rust.py`](../scripts/bench-kithyard-rust.py))
for measuring how close a **fresh isolated MitiBox container** gets to an **existing warm private
incremental build** (versus a cold private build) on a real, pinned, disposable Kithyard source
export, and what actual disk allocation each acceleration layer saves or costs.

This benchmark is strictly opt-in and read-only with respect to Kithyard:
- **Never modifies Kithyard**, its worktree, its `scripts/gate.sh` policy, or any live Cargo/MitiBox cache.
- **Never changes MitiBox defaults**, automatic placement, or cache opt-in behavior.
- **Never generates build load directly on the shared host** or loosens isolation: every Kithyard
  compilation runs inside **one capped rootless Podman container** (`--cpu-millicores <= 4000`,
  `--max-running-envs 1`, `--network=none`, `--read-only`, `--cap-drop=ALL`, `mitibox-quotafs`),
  and every container and disposable store is removed in the same command (including on error or
  `SIGINT`/`SIGTERM`).
- **Kithyard is a workload reference only**, not a MitiBox build or runtime dependency.

---

## 1. Prerequisites

The harness checks all prerequisites automatically and reports any gap explicitly (never claiming a
pass when a prerequisite is missing):

1. **MitiBox release binaries** (`mitibox`, `mitiboxd`, `mitibox-quotafs`):
   ```bash
   CARGO_BUILD_JOBS=4 cargo build --release --bins --offline --locked
   ```
   Use `--release` binaries so `mitibox-quotafs` FUSE3 I/O and SHA-256 verification reflect real
   production overhead rather than unoptimized debug builds.
2. **Offline digest-pinned MitiBox container images** built locally without network pulls:
   ```bash
   ./profiles/node-shell/build-local-profile.sh
   ./profiles/rust-shell/build-local-profile.sh
   ```
3. **Rootless Podman + cgroup v2 + `/dev/fuse`** (verified by `mitibox-quotafs --probe` and
   `--probe-overlay`).
4. **Host `cargo` binary matching the pinned `rust-shell` image version** (used strictly by
   `mitibox rust prepare` for offline `cargo vendor` on the trusted host path). The harness
   auto-discovers matching toolchains under `$RUSTUP_HOME/toolchains/` or accepts `--cargo-bin`.
5. **Pinned Kithyard source export** (via `--kithyard-repo <path> --kithyard-rev <sha>` using
   read-only `git archive`, or `--kithyard-export <dir-or-tar>`).
6. **Offline Cargo registry inputs**: either a pre-staged `--local-registry <dir>`, or read-only
   staging from a locally populated Cargo cache (`--stage-local-registry-from ~/.cargo`, default
   `$CARGO_HOME`) containing every `.crate` archive and sparse index entry locked in `Cargo.lock`.
7. **Sufficient `/tmp` disk space** (~32 GiB free recommended when running all three stores plus an
   active 16 GiB-capped Kithyard `dev` container; `/tmp` is also used for short Unix socket paths
   so per-environment cache mediator sockets stay strictly under Linux `SUN_LEN`).

Verify prerequisites without running any builds:

```bash
python3 scripts/bench-kithyard-rust.py \
  --kithyard-repo /path/to/kithyard \
  --kithyard-rev <40-hex-commit-sha> \
  --check-prereqs
```

---

## 2. Workload, Modes & Variants Compared

### Workload
Matches the candidate-binaries build phase in Kithyard's `scripts/gate.sh` (without running tests
or inferring a whole-gate gain):

```sh
cargo build -j 4 --offline --locked \
  -p kithyard-cli -p kithyard-daemon \
  --bin kithyard --bin kithyard-daemon --timings
```

- Uses Kithyard's unmodified `dev` profile (clean container environment with `RUSTFLAGS` / `CARGO_ENCODED_RUSTFLAGS` unset so consumer builds match `mitibox rust seed-cache` and `mitibox rust seed build` keys, no feature overrides).
- Strips Kithyard's host-only `.cargo/` directory (`rustc-wrapper = ""` for host `sccache`) from the
  disposable export before packing snapshots, matching `copy_sanitized_project` and avoiding a
  spurious `toolchain_or_build_config_changed` warm-seed fallback (recorded in `setup.json`).

### Six Matched Modes

| Mode | Shared stores used | Private per-env state | What it isolates |
| :--- | :--- | :--- | :--- |
| `cold-private` | None (raw `local-registry` mounted `ro=true`) | Private `CARGO_HOME` (unpacks all locked `.crate`s) + empty `CARGO_TARGET_DIR` via `mitibox-quotafs` | Full cold baseline with identical FUSE3/Podman caps |
| `dep-only` | `dependencies` (`rust_offline_deps_v1`, `ro=true`) | Empty `CARGO_TARGET_DIR` (`0` unpacked crates) | Wall time & private disk saved by immutable vendored deps alone |
| `compiler-cache` | `dependencies` + `compiler_cache` (`mediated_rustc_v1`) | Empty `CARGO_TARGET_DIR` (private verified artifact copies; `CARGO_INCREMENTAL=0`) | Host-mediated compiler artifact restores |
| `warm-seed` | `dependencies` + `warm_seeds` (`rust_warm_seed_v1`, CoW `kernel_overlay` / `reflink`) | Private CoW `upperdir` delta (`ovl/upper/...`) | Copy-on-write warm Cargo target cloning |
| `combined` | `dependencies` + `compiler_cache` + `warm_seeds` | Private CoW `upperdir` delta + read-only mediator socket | Interaction of warm CoW seed + compiler cache |
| `warm-private` | `dependencies` | Retained pre-warmed private `CARGO_TARGET_DIR` | In-place incremental baseline for the same edit |

### Variants & Controls
1. **`edit-a` (primary real source edit, repeated matched trials with rotated mode order)**:
   Modifies the CLI `about` string in `crates/kithyard-cli/src/args.rs` (`[mitibox-bench-edit-a]`).
   Every mode's built `/data/cargo-target/debug/kithyard --help`, `--version`, and
   `kithyard-daemon --version` are verified verbatim against the clean `cold-private` reference.
2. **`unchanged` control**: Builds the unmodified base export across modes to separate no-op
   overhead from real edit rebuilds (never used to set rollout thresholds).
3. **`invalidating` change**: Passes `RUSTFLAGS="-C debug-assertions=on"` (semantically identical
   in `dev`, but changes compiler flags) to measure full invalidation & safe fallback:
   - `compiler-cache`: asserts `hits == 0`
   - `warm-seed` / `combined`: asserts `outcome == "fallback_private"` with `build_settings_mismatch`
   - `warm-private`: Cargo invalidates and rebuilds in place
4. **Two-candidate independence (`edit-a` vs `edit-b`)**: Builds Candidate A (`[mitibox-bench-edit-a]`),
   retains it stopped (`--max-running-envs 1`), builds Candidate B (`[mitibox-bench-edit-b]`) against
   the same shared dependency bundle, warm seed, and consumer compiler cache, then resumes Candidate A
   to prove its binary SHA-256 and output are unchanged, verifies warm-seed integrity via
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
  --control-trials 2 \
  --invalidating-trials 1
```

### Output Artifacts

The new `--output-dir` contains:
- `setup.json`: pinned revisions, `Cargo.lock` SHA-256, images, toolchain, host/FS facts, caps, edits, commands.
- `seeds.json`: one-time seed durations, allocated bytes, and `mitibox cache status` after seeding.
- `trials.jsonl`: individual per-trial observations with separated `create_s`, `start_s`, `setup_s`,
  `restore_s`, `build_s`, Cargo `--timings` (`cargo_fingerprint_s`, `non_bin_compile_s`,
  `bin_codegen_and_link_s`, `link_tail_s`, `units_compiled`), `verify_s`, `teardown_s`,
  `fresh_task_e2e_s`, actual deduplicated disk allocation (`st_blocks * 512`), reuse diagnostics,
  and 2-second host `load_per_cpu` samples.
- `independence.json`: two-candidate `edit-a` vs `edit-b` verification evidence.
- `summary.json` & `summary.md`: medians, spreads, warm-vs-cold distance metrics, and wall-time
  saved per allocated GiB.
- `logs/*.stderr` & `daemon.log`: raw per-trial Cargo stderr and disposable `mitiboxd` log.

---

## 4. Operational Notes

- **Seed order matters today**: `mitibox rust seed-cache` currently invokes `reserve_budget -> scan_all_entries`
  on every stored compiler action, which re-hashes existing stores. Always seed `compiler_cache`
  **before** building a large `warm_seeds` entry (the harness enforces `dependencies -> compiler_cache -> warm_seeds`).
- **Disk budgets for Kithyard `dev` profile**: Full debuginfo builds of `kithyard` + `kithyard-daemon`
  allocate ~9.9 GiB in `/data/cargo-target` (or ~11.6 GiB in a sealed warm seed after breaking
  Cargo-internal binary hardlinks), exceeding MitiBox's default 512 MiB writable disk cap and
  4 GiB per-project cache ceiling. A retained `warm-private` target undergoing an invalidating
  `RUSTFLAGS` change accumulates both artifact sets (~20 GiB total) because Cargo keeps prior
  hashed artifacts in `target/`. Pass explicit `--writable-disk-mib 24576` and `--cache-max-mib 32768`.
- **Do not extrapolate beyond the measured scope**: This benchmark measures the Kithyard candidate
  binary build phase under a 4-CPU cap. Do not infer a whole-gate wall-time reduction or set a
  rollout threshold from unchanged no-ops.
