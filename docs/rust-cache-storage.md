# Bounded Rust Cache Storage, Governance & Recovery (`rust_cache_management_v1`)

MitiBox bounds and governs all three opt-in Rust cache stores under a single storage manager
(`RustCacheStoreManager`) so shared dependency bundles, compiler results, and warm Cargo and Forge seeds
remain bounded without weakening environment isolation, breaking active builds, or deleting
private source or retained environment data.

Default `node_shell` behavior and non-Rust daemon configurations are unchanged: cache management
(`rust_cache_management_v1`) is opt-in and only advertised when a Rust profile is configured.

---

## Plan a Rust build

Run `mitibox rust preflight` against the Rust-enabled daemon **before** preparing dependencies,
building a seed or starting copies. It reads the state filesystem, active cache policy, pins,
reservations and host writable capacity. It does not run Cargo, reserve space, change settings,
reap stale writers or evict entries. Use the same daemon and state directory for the build.

These are example planning inputs, not measurements of a particular project:

```bash
# Two private builds from a new bundle. Include old and new artifacts on invalidation.
mitibox rust preflight --project demo --mode cold --environments 2 \
  --dependency-mib 128 --staging-mib 256 --private-growth-mib 900 \
  --invalidation-mib 600 --quota-growth-mib 1600 --headroom-mib 1024

# One shared target producer, then a private clone. Unknown CoW growth stays unknown.
mitibox rust preflight --project demo --mode forge-target --seed-mib 6760 \
  --seed-build-mib 7270 --seed-quota-mib 7400 --dependency-mib 128 --staging-mib 256 --json

# Reuse a stopped environment. Take its quota from env inspect, not a new profile.
mitibox rust preflight --project demo --mode retained --retained-mib 1200 \
  --writable-disk-mib 2048 --private-growth-mib 40 --invalidation-mib 400 --quota-growth-mib 480
```

### Choose estimates and limits

CLI estimates use whole MiB (1,048,576 bytes). Round allocated blocks up. The typed
`MitiBoxClient::rust_storage_preflight` and `--json` use bytes except for `_mib` fields.
Pass the actual `writable_disk_mib` of the intended environment and of the seed producer.
The CLI uses `env create`'s `ResourceProfile` default (2,048 MiB) and `rust seed build`'s
separate default (512 MiB) unless overridden with `--writable-disk-mib` and
`--seed-writable-disk-mib`. For Kithyard or a benchmark, use the resources sent by that
caller, not an assumed Kithyard default. The persistent portion excludes `/run`, `/tmp`
and shared memory. Host reservations charge the whole environment quota at start.

- **Dependencies:** omit `--dependency-mib` to reuse a bundle. For new staging include the
  sealed bundle with manifests and give `--staging-mib` for the simultaneous temporary vendor
  tree, Cargo home and preparation workspace. The CLI checks free space in the caller's
  temporary directory (`TMPDIR` on Linux). API callers supply `scratch_free_bytes` from the
  preparation host. Missing scratch capacity prevents a pass. The state peak conservatively
  includes staging even if scratch is on another mount. Check separately mounted stores
  independently. A disabled dependency store blocks staging and reuse, including resume.
- **Seeds:** use `cargo-target`, `forge-target` or `forge-store` with `--seed-mib`. Supply
  `--seed-build-mib` for a new producer's peak workspace, including temporary target and store
  data and any hardlink expansion. If omitted, the sealed size is only a lower bound.
  Use `--reuse-seed` only for an already published seed. The preflight checks storage, not
  seed identity, trust or compatibility. The shared peak takes the larger of the build plus
  a 64 KiB manifest allowance and the sealed allocation. The shared reservation must also
  cover the producer's quota charge plus that allowance. A store-only seed can cost much
  more to produce than to keep.
- **Private storage:** include project, home, build outputs and scratch in `--private-growth-mib`
  for each copy. A Forge store is copied in full on top of that. For target seeds supply a
  private delta measured with the intended storage mechanism. The 6.60 GiB Forge and 9.83 GiB
  Cargo full-copy seed measurements are neither private growth estimates nor runtime timings.
- **Quota charges:** estimate `--seed-quota-mib` for a new producer and `--quota-growth-mib`
  per environment through invalidation, separately from physical disk growth. Include
  logical file lengths once per inode plus 4 KiB per directory entry. Include the whole
  Forge store copy or reflinked target even if extents are shared. For kernel overlay count
  the private upper layer, not the lower seed. Allow for initial snapshot and clone admission
  checks too. For `retained`, `--retained-mib` is existing quota usage, already on disk;
  give only the additional charge as growth. Missing quota estimates prevent a pass.
- **Invalidation:** give extra private growth with old artifacts still present, or explicitly
  pass `--invalidation-mib 0` to exclude a rebuild. To publish a replacement bundle or seed,
  count it as new; existing entries remain charged. Shared bytes count once, private growth
  once per concurrent start. Disk needs the largest phase peak plus active cache reservations
  and `--headroom-mib`, not the sum of all phases. Reserve margin for snapshots, other writers
  and filesystem overhead. Active host quotas are capacity commitments, not measured disk use.

### Act on the result

Exit 0 means the estimated bytes fit without counting any eviction. Exit 3 means `insufficient` or `uncertain`.
Known deficits take priority. Missing scratch, growth or invalidation estimates give lower
bounds, not zero-cost writes. Missing filesystem data or uncertain pins also prevent a pass.
An invalid request, unavailable daemon, older protocol or missing capability fails rather than
substituting default budgets. A preflight is not admission: space can change, estimates may be
low and real writers still reserve, evict or refuse under the policies below. A required seed
can fail validation. If using fallback, check `cold` separately before relying on it.

When only project or writable limits need changing, the report gives an optional minimum
preset. For a daemon that `mitibox daemon` manages, use
`mitibox daemon rust --cache-limit demo=BYTES`, and `--default-cache-limit demo` to undo it.
Otherwise add the reported `--rust-cache-project demo=BYTES` to the existing
`mitiboxd` startup arguments for that project and restart. Repeat for distinct project IDs.
Pass the indicated `--writable-disk-mib` separately to that project's `rust seed build` and
`env create` commands. Recheck with those quotas. To undo, restore the previous startup
arguments and restart, then omit the per-command overrides. This neither resizes existing
copies nor changes global or store limits. Never edit `budgets.json` by hand.

If a stricter global or store cap, disabled store, host capacity, fixed retained quota or free
space still blocks the plan, a project override alone won't help. Check `cache status` for
pins before considering cleanup. Prefer a smaller package set or fewer copies on a tight
host. For repeated edits, retaining a compatible private target avoids another producer and
clone. For a one-off build, a cold private target avoids paying for a seed.

## 1. Unified Store Layout, Versioning, Trust & Invalidation Rules

All three stores live under private `0700` directories inside `<state_dir>`, structurally separate
from private source trees, `<state_dir>/envs/`, `<state_dir>/snapshots/`, and `<state_dir>/daemon/`:

| Store (`RustCacheStoreKind`) | On-disk root (`<state_dir>/...`) | Schema version | Trust rule |
| :--- | :--- | :---: | :--- |
| `dependencies` | `rust-deps/bundles/<rdep_...>` | `1` | Host-trusted preparation only (`0500`/`0400` immutable vendored sources); mounted `ro=true` inside guests; verified by `project_id`, `trust_boundary`, `image_digest`, `toolchain`, `Cargo.lock`, and `tree_sha256`. |
| `compiler_cache` | `rust-cache/namespaces/<ns_id>` | `1` | Host-trusted producer writes only (`MediatorRole::TrustedProducer`); guests receive consumer-only `ro=true` socket access; every manifest and action authenticated by host-only `0400` HMAC-SHA256 key and artifact SHA-256. |
| `warm_seeds` | `rust-warm-seeds/seeds/<rseed_...>` | `1` | Host-trusted clean build publication only (`trusted_origin && clean_environment && build_succeeded`); outer `0500`/`0400` immutable payload cloned privately via CoW (never writable hard links); full tree verified before cloning. [Trusted first start](rust-warm-seeds.md) can reuse that verification only for unchanged inputs. |

[Forge unit seeds](rust-forge.md#prewarm-and-reuse-compiled-units) use the same `warm_seeds` budgets, active copy leases and cleanup modes. They need no retained pin after copying: cleanup can reclaim or repair a seed while private copies remain in use. Unlike Cargo and Forge target seeds, they contain no source tree or writable target. Each verified `payload/data/forge-store` is charged once to the shared budget, including the manifest in the entry total. Every environment gets a full private copy charged to its own disk quota. No blocks are credited as shared between copies, even on reflink-capable filesystems.

Governance metadata lives in `<state_dir>/rust-cache-meta/` (`0700`, never exposed over the wire):
- `governance.lock` (`0600`): exclusive `flock` serializing budget reservations, cleanup, reconciliation, and telemetry updates.
- `store-versions.json` (`0600`): persisted `governance_schema_version` (`1`) and expected per-store schema versions.
- `budgets.json` (`0600`): persisted active `RustCacheBudgetConfig` shared with host-side CLI prepare/build commands.
- `telemetry.json` (`0600`): durable counters for `budget_refusals`, `budget_bypasses`, and `fallback_reasons`.
- `leases/` (`0700`): kernel `flock(LOCK_SH)` per-entry lease locks and `flock(LOCK_EX)` holder metadata records.
- `reservations/` (`0700`): crash-safe `flock(LOCK_EX)` write-budget reservation files.
- `lru/` (`0700`): out-of-band last-used timestamps (so read-only `0500`/`0400` store entries never require `chmod` or write access to update LRU ordering).

### Common Invalidation Rules
Every store classifies entries into `Valid`, `VersionMismatch`, `Corrupt`, or `Incomplete`:
- **Dependencies**: invalidated by schema version mismatch, `project_id`/`trust_boundary` mismatch, `image_digest`/`toolchain`/`rustc_commit_hash`/`cargo_version`/`target` change, `Cargo.lock` SHA-256 change, or missing/corrupt manifest, writable mode, unexpected symlink/hardlink, or `tree_sha256` mismatch.
- **Compiler cache**: invalidated by schema version mismatch, namespace mismatch `(trust_boundary, project_id, image_digest, toolchain)`, primary/action key input change, invalid HMAC-SHA256 tag, corrupt JSON, missing/corrupt blob, or unsafe artifact filename.
- **Warm seeds**: invalidated by schema version mismatch, `project_id`/`trust_boundary` or trust-flag failure, base snapshot/revision, `dep_bundle_id`, `Cargo.lock`, image/toolchain, or `build_settings` mismatch, removed `Cargo.toml` or modified `.cargo/config*`/`rust-toolchain*`, or tampered payload/wrong mode/secret/special file/`tree_sha256` mismatch.

---

## 2. Shared-Block Accounting Model (No Double Counting, No Hidden Pressure)

Per-environment `writable_disk_mib` caps only private environment writes; shared cache storage is
accounted and bounded separately across all three cache stores. Both **logical bytes** (unique
regular-file `st_size`) and **actual allocated bytes** (unique regular-file `st_blocks * 512`,
deduplicated by `(st_dev, st_ino)`) are reported in `mitibox cache status`, and all budgets are
enforced against **allocated bytes** so filesystem block rounding and sparse/orphan artifacts cannot
hide real disk pressure.

### How Shared Blocks Are Charged by Backing Filesystem

| Backing filesystem | Shared-block accounting & storage pressure behavior |
| :--- | :--- |
| **`ext4`** (overlayfs `userxattr` + overlay-aware `mitibox-quotafs`) | **Dependency bundles**: immutable vendored files are counted once in `dependencies` (mounted `ro=true` across any number of environments with zero duplication). **Compiler cache**: content-addressed blobs under `namespaces/<ns_id>/blobs/` are scanned once per namespace (never multiplied per action referencing the same blob) and **include orphan blobs** so unreferenced artifacts cannot hide disk usage. **Warm seeds**: read-only `lowerdir` blocks are charged **once** to the `warm_seeds` cache budget regardless of how many clones mount that seed; per-clone copy-up deltas and whiteouts live in each environment's private `upperdir` and are charged separately to that environment's `writable_disk_mib` by `mitibox-quotafs`. |
| **`btrfs` / `xfs` / `bcachefs`** (`FICLONE` reflink capable) | Logical and allocated bytes inside each cache store are deduplicated by `(st_dev, st_ino)`, and compiler cache blobs are counted once per namespace including orphan blobs. When a warm seed is cloned via `ioctl(FICLONE)`, the clone receives private inodes that share physical extents with the seed until copy-on-write mutation. Because unlinking a seed on a reflink filesystem does **not** free shared extents until every clone referencing them is deleted, every running or retained CoW environment pins its target seed until `DeleteEnvironment` — preventing both hidden space retention and premature deletion. |
| **Other POSIX filesystems** | Deduplicates `(st_dev, st_ino)` for `st_size` and `st_blocks * 512`, counts compiler cache blobs once per namespace including orphan blobs, charges shared stores to the cache budgets, and charges private environment writes to `writable_disk_mib`. |

---

## 3. Budgets, Reservations, Safe Eviction & Refusal / Bypass Semantics

### Configured Limits
`RustCacheBudgetConfig` enforces three nested ceilings against allocated bytes + active reservations:
1. **Per-project budget**: `default_per_project_max_bytes` (default **4 GiB**) and optional per-project overrides (`per_project_max_bytes`), spanning all three stores for that project.
2. **Per-store budget**: optional `per_store_max_bytes` for `dependencies`, `compiler_cache`, or `warm_seeds`.
3. **Global budget**: `global_max_bytes` (default **10 GiB**) spanning all three stores combined.

### Crash-Safe Reservations
Before publishing a dependency bundle, compiler cache action, or warm seed, the writer acquires a
budget reservation under `governance.lock`:
1. Reaps unlocked `.res` files left behind by crashed writers (`flock(LOCK_EX | LOCK_NB)` succeeds).
2. Computes `allocated_bytes + active_reserved_bytes + estimated_bytes` against project, store, and global ceilings.
3. If over budget, runs safe eviction of **unpinned** inactive entries in deterministic priority order:
   1. `Incomplete` writes (`.staging-*`, `.build-*`, `.stage-*`, `.tmp-*`) and orphan compiler blobs
   2. `Corrupt` entries (including planted symlinks, which are unlinked via `O_NOFOLLOW` without traversal)
   3. `VersionMismatch` entries
   4. `Valid` inactive entries oldest-first (LRU from `<state_dir>/rust-cache-meta/lru/`), with fine-grained action-level eviction inside compiler cache namespaces whose sibling actions are pinned
4. Creates an `flock(LOCK_EX)` reservation file (`<state_dir>/rust-cache-meta/reservations/<res_id>.res`) so concurrent writers cannot overcommit remaining headroom. If a writer crashes (`SIGKILL`), the kernel releases its `flock` immediately and the next reservation, cleanup, or startup reconciliation reaps it.

### When Nothing Is Reclaimable
- **Dependency bundle preparation & warm seed publication**: returns structured `ErrorCode::ResourceLimitExceeded` (`reason: "cache_budget_exceeded"`) naming the exceeded `budget_scope` (`project` / `store` / `global`), `requested_bytes`, `current_allocated_bytes`, `active_reserved_bytes`, `budget_limit_bytes`, `pinned_count`, `pinned_bytes`, `reclaimable_bytes`, and remediation `action`. Records a `budget_refusal` in telemetry.
- **Compiler cache writes**: refuses the cache store with `cache_budget_exceeded` and **bypasses caching cleanly** so the private Rust build continues uninterrupted within remaining limits. Records a `budget_bypass` in telemetry.
- **Cleanup (`mitibox cache cleanup`)**: evicts every eligible unpinned entry, preserves all pinned entries untouched, reports `within_budget: false` with `skipped_pinned_entries` and a concrete `refusal_reason`, and (for non-`--dry-run` invocations) records `cleanup_nothing_reclaimable` once in telemetry.

---

## 4. Active Pin Protection & Restart Reconciliation

MitiBox protects active workflows across both single-step operations and multi-step compile-to-execution gaps:
- **Kernel `flock(LOCK_SH)` leases**: held by `active_reader` (bundle/seed verification, compiler cache lookup/fetch), `active_writer` (staging/build/store), `active_clone` (Cargo CoW setup or Forge store copy), `prebuilt_output` (compiler cache consumer / compile-to-execution workflow), and `running_environment` (live container mounts/sessions). Eviction checks `flock(LOCK_EX | LOCK_NB)` immediately before removing any entry and skips locked entries safely.
- **Durable environment pins**: `LifecycleManager` (and offline CLI inspection of `<state_dir>/daemon/state.json` and `<state_dir>/envs/*/.mitibox-profile.json`) pins:
  - Running, starting, stopping, creating, and `uncertain` environments on their dependency bundle, Cargo CoW seed, and compiler cache namespace.
  - Retained (`stopped`) environments on their dependency bundle and Cargo CoW seed so `mitibox env resume` never fails with a missing lowerdir or bundle. Once `mitibox env delete <env_id> --confirm <env_id>` completes, the durable pin is removed and the entries become reclaimable.
- **Startup crash reconciliation**: On every `mitiboxd` startup (after acquiring exclusive `daemon.lock` and `<socket>.lock` and before accepting client requests), `reconcile_on_startup` persists authoritative `budgets.json`, adopts live/retained environment pins (failing closed if durable ownership/profile markers are unreadable), reaps unlocked stale reservations, unlocked stale lease metadata and lock files, orphaned `.atime` files, abandoned unpinned incomplete staging/build/tmp directories, and unpinned orphan compiler blobs, and surfaces actionable reconciliation warnings for any remaining corrupt or version-mismatched entries.
- **Private data invariant**: Cache eviction and reconciliation operate exclusively inside the three store subdirectories using single-component child validation and `symlink_metadata` / `O_NOFOLLOW`. Private host source trees, `<state_dir>/envs/`, `<state_dir>/snapshots/`, and `<state_dir>/daemon/` are never modified or deleted.

---

## 5. Opt-In, Disabling & Recovery

### Opt-In & Budget Configuration (`mitiboxd`)
Rust cache storage management is enabled automatically when `mitiboxd` is started with a Rust profile (`--rust-image ...`). Configure budgets and disabled stores via CLI flags or environment variables:

```bash
mitiboxd \
  --image "$NODE_PINNED" \
  --rust-image "$RUST_PINNED" \
  --rust-compiler-cache \
  --state-dir "$HOME/.local/share/mitibox" \
  --rust-cache-max-mib 10240 \
  --rust-cache-project-max-mib 4096 \
  --rust-deps-max-mib 4096 \
  --rust-compiler-cache-max-mib 4096 \
  --rust-warm-seeds-max-mib 4096
```

Environment variable equivalents: `MITIBOX_RUST_CACHE_MAX_MIB`, `MITIBOX_RUST_CACHE_PROJECT_MAX_MIB` (byte-exact CLI overrides: `--rust-cache-max-bytes`, `--rust-cache-project-max-bytes`).

### Disabling Individual Stores
Pass `--rust-disable-store <store>` (repeatable for `dependencies`, `compiler-cache`, `warm-seeds`) to `mitiboxd`:
- Disabling `dependencies`: refuses new `mitibox rust deps prepare` writes with `cache_store_disabled` and marks the store disabled in `mitibox cache status`.
- Disabling `compiler-cache`: causes compiler cache lookups/stores to bypass cleanly with `cache_store_disabled` while private Cargo builds continue normally.
- Disabling `warm-seeds`: refuses new `mitibox rust seed build` publications with `cache_store_disabled`; `env create` with `--rust-warm-seed-mode fallback-to-private` falls back cleanly to a fresh empty private target (recording `fallback_reason = "cache_store_disabled"`), while `require` mode refuses explicitly.

### CLI Inspection, Cleanup & Offline Recovery

```bash
# Inspect status, allocated vs logical bytes, limits, reuse, fallback reasons, and active pins
mitibox cache status
mitibox cache status --store warm-seeds --project demo-app --json

# Dry-run cleanup (computes exact reclamation & pin-skip plan with zero disk or telemetry changes)
mitibox cache cleanup --mode inactive-over-budget --dry-run

# Reclaim inactive entries over configured budgets (safe; never deletes pinned entries)
mitibox cache cleanup --mode inactive-over-budget

# Recovery cleanups
mitibox cache cleanup --mode corrupt-and-incomplete
mitibox cache cleanup --mode version-mismatch
mitibox cache cleanup --mode targeted --store warm-seeds --entry rseed_...
mitibox cache cleanup --mode targeted --store compiler-cache --entry <ns_id>:<action_key>
mitibox cache cleanup --mode all-inactive --project demo-app

# Offline recovery when mitiboxd is stopped (still respects durable pins from daemon/state.json & envs/)
mitibox cache status --offline --state-dir "$HOME/.local/share/mitibox"
mitibox cache cleanup --offline --state-dir "$HOME/.local/share/mitibox" --mode corrupt-and-incomplete
```

### Recovery Playbook
1. **Cache over budget with refusal**: Run `mitibox cache status` to see which entries are pinned and why (`running_environment`, `retained_environment`, `active_reader`, `prebuilt_output`, etc.). Stop/delete unneeded environments (`mitibox env stop` + `mitibox env delete --confirm`), then re-run `mitibox cache cleanup --mode inactive-over-budget` or raise `--rust-cache-max-mib` / `--rust-cache-project-max-mib`.
2. **Corrupt or incomplete writes after host crash**: Restarting `mitiboxd` automatically reaps stale reservations, stale lease metadata, abandoned staging/tmp directories, and unpinned orphan blobs. Run `mitibox cache cleanup --mode corrupt-and-incomplete` (online or `--offline`) to remove any corrupt entries reported in startup warnings.
3. **Store schema version upgrade**: Existing entries with older schema versions are flagged as `version_mismatch` and ignored by new builds; reclaim them safely with `mitibox cache cleanup --mode version-mismatch`.

---

## 6. Focused Verification Commands (Disposable Stores Only)

```bash
# Storage governance: tiny global/project budgets, reservations, shared-blob accounting,
# concurrent restore + cleanup, deadlock-free pin refusal & release, symlink/private-data
# safety, crash recovery, version changes, and targeted eviction
cargo test -p mitibox-runtime --test rust_cache_storage -- --nocapture

# Daemon local API governance: opt-in capability, reuse/fallback reporting, dry-run,
# idempotent cleanup replay/conflict, restart reconciliation, active pins, disabled store
cargo test -p mitibox-daemon --test rust_cache_governance -- --nocapture

# CLI online & offline status/cleanup smoke tests
cargo test -p mitibox-cli --test cli_smoke cli_exercises_rust_cache_status_and_cleanup_online_and_offline
```
