use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Barrier, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mitibox_protocol::{
    ErrorCode, OperationId, ProjectId, RustCacheBudgetConfig, RustCacheCleanupMode,
    RustCacheCleanupRequest, RustCacheEntryHealth, RustCacheStatusRequest, RustCacheStoreKind,
    RustWarmBuildSettings, RustWarmSeedId, SnapshotDigest, TrustBoundaryId,
};
use mitibox_runtime::rust_cache_wire::{
    sha256_hex, WireArtifactPayload, RUST_CACHE_SCHEMA_VERSION,
};
use mitibox_runtime::{
    remove_readonly_tree, CacheNamespaceScope, CompilerCacheBackend, FetchResult, LeaseHolderKind,
    MediatedRustcCacheBackend, RustCacheStoreManager, RustDepBundleManifest, RustToolchainRecord,
    RustWarmSeedManifest, StoreActionInput, StoreVersionsRecord, TrustedProducerContext,
    RUST_DEP_BUNDLE_SCHEMA_VERSION, RUST_WARM_SEED_SCHEMA_VERSION,
};

fn make_disposable_state_dir() -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let state = dir.path().join("state");
    fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
    (dir, state)
}

fn sample_toolchain() -> RustToolchainRecord {
    RustToolchainRecord {
        toolchain: "1.100.1-x86_64-unknown-linux-gnu".to_string(),
        rustc_release: "1.100.1".to_string(),
        rustc_commit_hash: "deadbeef".to_string(),
        cargo_version: "cargo 1.100.1".to_string(),
        target: "x86_64-unknown-linux-gnu".to_string(),
    }
}

fn write_fake_dep_bundle(
    state_dir: &Path,
    bundle_id_str: &str,
    project: &str,
    schema_version: u32,
    payload_bytes: usize,
) -> std::path::PathBuf {
    let bundles = state_dir.join("rust-deps/bundles");
    fs::create_dir_all(&bundles).unwrap();
    fs::set_permissions(state_dir.join("rust-deps"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&bundles, fs::Permissions::from_mode(0o700)).unwrap();

    let dir = bundles.join(bundle_id_str);
    let ro = dir.join("readonly");
    fs::create_dir_all(ro.join("vendor")).unwrap();
    fs::write(ro.join("vendor/crate.bin"), vec![0x42u8; payload_bytes]).unwrap();
    let manifest = RustDepBundleManifest {
        schema_version,
        bundle_id: mitibox_protocol::RustDepBundleId::parse(bundle_id_str).unwrap(),
        project_id: ProjectId::parse(project).unwrap(),
        trust_boundary: TrustBoundaryId::parse("local-trusted").unwrap(),
        image_ref: format!("localhost/rust@sha256:{}", "a".repeat(64)),
        image_digest: format!("sha256:{}", "a".repeat(64)),
        toolchain: sample_toolchain(),
        lockfile_sha256: SnapshotDigest::from_bytes(b"lock"),
        sources: Vec::new(),
        config_sha256: SnapshotDigest::from_bytes(b"cfg"),
        tree_sha256: SnapshotDigest::from_bytes(b"tree"),
        total_files: 1,
        total_bytes: payload_bytes as u64,
    };
    fs::write(
        dir.join("bundle.manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    fs::set_permissions(
        dir.join("bundle.manifest.json"),
        fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    fs::set_permissions(&ro, fs::Permissions::from_mode(0o500)).unwrap();
    dir
}

fn write_fake_warm_seed(
    state_dir: &Path,
    seed_id_str: &str,
    project: &str,
    schema_version: u32,
    payload_bytes: usize,
) -> std::path::PathBuf {
    let seeds = state_dir.join("rust-warm-seeds/seeds");
    fs::create_dir_all(&seeds).unwrap();
    fs::set_permissions(
        state_dir.join("rust-warm-seeds"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    fs::set_permissions(&seeds, fs::Permissions::from_mode(0o700)).unwrap();

    let dir = seeds.join(seed_id_str);
    let proj = dir.join("payload/project");
    let tgt = dir.join("payload/data/cargo-target");
    fs::create_dir_all(&proj).unwrap();
    fs::create_dir_all(&tgt).unwrap();
    fs::write(proj.join("Cargo.toml"), b"[package]\nname=\"p\"\n").unwrap();
    fs::write(tgt.join("artifact.bin"), vec![0x7au8; payload_bytes]).unwrap();

    let bs = RustWarmBuildSettings::default_for_target("x86_64-unknown-linux-gnu");
    let bs_sha = bs.canonical_sha256();
    let manifest = RustWarmSeedManifest {
        schema_version,
        seed_id: RustWarmSeedId::parse(seed_id_str).unwrap(),
        project_id: ProjectId::parse(project).unwrap(),
        trust_boundary: TrustBoundaryId::parse("local-trusted").unwrap(),
        trusted_origin: true,
        clean_environment: true,
        build_succeeded: true,
        base_snapshot_digest: SnapshotDigest::from_bytes(b"base"),
        base_revision: Some("rev-1".to_string()),
        dep_bundle_id: mitibox_protocol::RustDepBundleId::parse("rdep_1111111111111111").unwrap(),
        lockfile_sha256: SnapshotDigest::from_bytes(b"lock"),
        image_ref: format!("localhost/rust@sha256:{}", "a".repeat(64)),
        image_digest: format!("sha256:{}", "a".repeat(64)),
        toolchain: sample_toolchain(),
        build_settings: bs,
        build_settings_sha256: bs_sha,
        max_seed_mtime_sec: 1,
        max_seed_mtime_nsec: 0,
        workspace_entries: Vec::new(),
        project_tree_sha256: SnapshotDigest::from_bytes(b"p"),
        target_tree_sha256: SnapshotDigest::from_bytes(b"t"),
        tree_sha256: SnapshotDigest::from_bytes(b"pt"),
        total_files: 2,
        total_bytes: payload_bytes as u64,
        allocated_bytes: payload_bytes as u64,
    };
    fs::write(
        dir.join("seed.manifest.json"),
        serde_json::to_vec(&manifest).unwrap(),
    )
    .unwrap();
    fs::set_permissions(
        dir.join("seed.manifest.json"),
        fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    fs::set_permissions(dir.join("payload/data"), fs::Permissions::from_mode(0o500)).unwrap();
    fs::set_permissions(dir.join("payload"), fs::Permissions::from_mode(0o500)).unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    dir
}

fn make_action_input(tag: &str, payload: Vec<u8>) -> (String, String, StoreActionInput) {
    let primary_key = sha256_hex(format!("primary-{tag}").as_bytes());
    let action_key = sha256_hex(format!("action-{tag}").as_bytes());
    let blob_sha = sha256_hex(&payload);
    let input = StoreActionInput {
        primary_key: primary_key.clone(),
        action_key: action_key.clone(),
        file_deps: Vec::new(),
        env_deps: Vec::new(),
        artifacts: vec![WireArtifactPayload {
            filename: format!("lib{tag}.rlib"),
            sha256: blob_sha,
            executable: false,
            bytes: payload,
        }],
        dep_info_filename: format!("lib{tag}.d"),
        dep_info_template: "out.rlib: src/lib.rs\n".to_string(),
        stdout: Vec::new(),
        stderr_template: Vec::new(),
    };
    (primary_key, action_key, input)
}

#[test]
fn tiny_global_and_per_project_budgets_with_reservations_lru_and_bypass() {
    let (_tmp, state) = make_disposable_state_dir();
    let proj_a = ProjectId::parse("proj-a").unwrap();
    let proj_b = ProjectId::parse("proj-b").unwrap();

    // Seed two dep bundles for proj-a (each ~16 KiB payload -> ~24 KiB allocated).
    let b1 = "rdep_1111111111111111";
    let b2 = "rdep_2222222222222222";
    let b3 = "rdep_3333333333333333";
    write_fake_dep_bundle(&state, b1, "proj-a", RUST_DEP_BUNDLE_SCHEMA_VERSION, 16 * 1024);
    write_fake_dep_bundle(&state, b2, "proj-a", RUST_DEP_BUNDLE_SCHEMA_VERSION, 16 * 1024);
    write_fake_dep_bundle(&state, b3, "proj-b", RUST_DEP_BUNDLE_SCHEMA_VERSION, 16 * 1024);

    // Inspect exact allocated footprint of one bundle.
    let probe_mgr = RustCacheStoreManager::open(&state, RustCacheBudgetConfig::default()).unwrap();
    probe_mgr
        .touch_entry_at(RustCacheStoreKind::Dependencies, b1, 100)
        .unwrap();
    probe_mgr
        .touch_entry_at(RustCacheStoreKind::Dependencies, b2, 200)
        .unwrap();
    probe_mgr
        .touch_entry_at(RustCacheStoreKind::Dependencies, b3, 300)
        .unwrap();
    let initial = probe_mgr
        .status(&RustCacheStatusRequest::default(), &[], None)
        .unwrap();
    let one_alloc = initial.stores[0]
        .entries
        .iter()
        .find(|e| e.entry_id == b1)
        .unwrap()
        .allocated_bytes;
    assert!(one_alloc >= 16 * 1024);

    // 1. Per-project budget: allow ~2 bundles for proj-a; reserving a 3rd evicts oldest (b1) LRU!
    let mut budgets = RustCacheBudgetConfig {
        global_max_bytes: Some(one_alloc * 5),
        per_store_max_bytes: BTreeMap::new(),
        default_per_project_max_bytes: Some(one_alloc * 2),
        per_project_max_bytes: BTreeMap::new(),
        disabled_stores: BTreeSet::new(),
    };
    let mgr = Arc::new(RustCacheStoreManager::open(&state, budgets.clone()).unwrap());
    let res1 = mgr
        .reserve_budget(
            RustCacheStoreKind::Dependencies,
            Some(&proj_a),
            one_alloc,
            "test-writer-1",
            &[],
        )
        .unwrap();
    // b1 (oldest, t=100) was evicted; b2 (t=200) and proj-b's b3 (t=300) remain intact!
    assert!(!state.join("rust-deps/bundles").join(b1).exists());
    assert!(state.join("rust-deps/bundles").join(b2).exists());
    assert!(state.join("rust-deps/bundles").join(b3).exists());

    // 2. Active reservation prevents concurrent overcommit: pinning b2 + holding res1 leaves ZERO
    //    reclaimable headroom in proj-a -> second writer gets structured BudgetExceeded refusal!
    let pin_b2 = mgr
        .acquire_lease(
            RustCacheStoreKind::Dependencies,
            b2,
            LeaseHolderKind::ActiveReader,
            "live-env",
        )
        .unwrap();
    let err = mgr
        .reserve_budget(
            RustCacheStoreKind::Dependencies,
            Some(&proj_a),
            one_alloc,
            "test-writer-2",
            &[],
        )
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceLimitExceeded);
    assert_eq!(
        err.details.get("reason").map(String::as_str),
        Some("cache_budget_exceeded")
    );
    assert_eq!(
        err.details.get("budget_scope").map(String::as_str),
        Some("project")
    );
    assert_eq!(err.details.get("pinned_count").map(String::as_str), Some("1"));
    assert_eq!(
        err.details.get("reclaimable_bytes").map(String::as_str),
        Some("0")
    );

    // Status exposes the live reservation while held and shows proj-b untouched.
    let status_with_res = mgr
        .status(&RustCacheStatusRequest::default(), &[], None)
        .unwrap();
    assert_eq!(status_with_res.total_reserved_bytes, one_alloc);
    assert_eq!(status_with_res.active_reservations.len(), 1);
    let proj_b_usage = status_with_res
        .projects
        .iter()
        .find(|p| p.project_id == proj_b)
        .expect("proj-b usage present");
    assert_eq!(proj_b_usage.entry_count, 1);
    assert_eq!(proj_b_usage.reserved_bytes, 0);
    drop(res1);
    drop(pin_b2);

    // 3. Compiler cache tiny budget: single action exceeding budget bypasses cleanly and increments
    //    telemetry `budget_bypasses` without breaking or corrupting existing entries.
    budgets.global_max_bytes = Some(4096); // Tiny 4 KiB global cap!
    budgets.default_per_project_max_bytes = Some(4096);
    let tiny_mgr = Arc::new(RustCacheStoreManager::open(&state, budgets).unwrap());
    let backend = MediatedRustcCacheBackend::open_with_governance(&state, tiny_mgr.clone()).unwrap();
    let scope = CacheNamespaceScope::new(
        TrustBoundaryId::parse("local-trusted").unwrap(),
        proj_a.clone(),
        format!("sha256:{}", "a".repeat(64)),
        "1.100.1-x86_64-unknown-linux-gnu",
    );
    let producer = TrustedProducerContext::new("test-prod", "tiny-budget");
    let (_pk, _ak, big_input) = make_action_input("big", vec![0x11u8; 32 * 1024]);
    let store_err = backend
        .store_action(&scope, &producer, big_input)
        .unwrap_err();
    assert_eq!(store_err.code, ErrorCode::ResourceLimitExceeded);
    assert_eq!(
        store_err.details.get("reason").map(String::as_str),
        Some("cache_budget_exceeded")
    );
    let after_bypass = tiny_mgr
        .status(&RustCacheStatusRequest::default(), &[], None)
        .unwrap();
    assert_eq!(after_bypass.reuse_summary.budget_bypasses, 1);

    // 4. Shared-blob accounting: storing two actions sharing the SAME 32 KiB blob counts the blob
    //    ONCE (no double counting!), and action-level eviction frees unpinned sibling actions!
    let generous_mgr = Arc::new(
        RustCacheStoreManager::open(
            &state,
            RustCacheBudgetConfig {
                global_max_bytes: Some(1024 * 1024),
                default_per_project_max_bytes: Some(1024 * 1024),
                ..RustCacheBudgetConfig::default()
            },
        )
        .unwrap(),
    );
    let backend2 =
        MediatedRustcCacheBackend::open_with_governance(&state, generous_mgr.clone()).unwrap();
    let shared_blob = vec![0x55u8; 32 * 1024];
    let (pk1, ak1, in1) = make_action_input("shared1", shared_blob.clone());
    let (_pk2, ak2, in2) = make_action_input("shared2", shared_blob);
    backend2.store_action(&scope, &producer, in1).unwrap();
    backend2.store_action(&scope, &producer, in2).unwrap();
    let cc_status = generous_mgr
        .status(
            &RustCacheStatusRequest {
                store: Some(RustCacheStoreKind::CompilerCache),
                project_id: Some(proj_a),
            },
            &[],
            None,
        )
        .unwrap();
    let cc_store = &cc_status.stores[0];
    // Shared 32 KiB blob + 2 small actions + 2 small manifests must be well under 64 KiB logical!
    assert!(
        cc_store.logical_bytes >= 32 * 1024 && cc_store.logical_bytes < 48 * 1024,
        "shared blob must be counted once, got logical={}",
        cc_store.logical_bytes
    );
    assert!(cc_store.allocated_bytes >= cc_store.logical_bytes);
    // Pinning ak1 and evicting ak2 preserves ak1 AND the shared blob!
    let ns_id = scope.namespace_id();
    let _pin_ak1 = generous_mgr
        .acquire_lease(
            RustCacheStoreKind::CompilerCache,
            &format!("{ns_id}:{ak1}"),
            LeaseHolderKind::PrebuiltOutput,
            "exec-phase",
        )
        .unwrap();
    let ev_ak2 = generous_mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_ev_ak2").unwrap(),
                mode: RustCacheCleanupMode::Targeted,
                store: Some(RustCacheStoreKind::CompilerCache),
                project_id: None,
                entry_id: Some(format!("{ns_id}:{ak2}")),
                target_free_bytes: None,
                dry_run: false,
            },
            &[],
        )
        .unwrap();
    assert_eq!(ev_ak2.reclaimed_entries.len(), 1);
    assert_eq!(ev_ak2.reclaimed_orphan_blobs, 0); // shared blob still referenced by ak1!
    assert!(matches!(
        backend2.fetch_action(&scope, &pk1, &ak1),
        FetchResult::Hit(_)
    ));
}

#[test]
fn concurrent_restore_and_cleanup_under_tiny_budget_protects_readers_and_prebuilt_outputs() {
    let (_tmp, state) = make_disposable_state_dir();
    let proj = ProjectId::parse("conc-app").unwrap();
    let scope = CacheNamespaceScope::new(
        TrustBoundaryId::parse("local-trusted").unwrap(),
        proj,
        format!("sha256:{}", "b".repeat(64)),
        "1.100.1-x86_64-unknown-linux-gnu",
    );

    // Seed with generous budget first.
    let seed_mgr =
        Arc::new(RustCacheStoreManager::open(&state, RustCacheBudgetConfig::default()).unwrap());
    let backend =
        Arc::new(MediatedRustcCacheBackend::open_with_governance(&state, seed_mgr.clone()).unwrap());
    let producer = TrustedProducerContext::new("seed-prod", "concurrent");
    let (pk1, ak1, in1) = make_action_input("pinned-work", vec![0xab; 16 * 1024]);
    let (pk2, ak2, in2) = make_action_input("unpinned-work", vec![0xcd; 16 * 1024]);
    backend.store_action(&scope, &producer, in1).unwrap();
    backend.store_action(&scope, &producer, in2).unwrap();

    // Switch governance to an extreme 1-byte budget and hold a workflow-wide PrebuiltOutput pin
    // on action 1 (simulating the compile -> execution gap from T-921!).
    let tiny_mgr = Arc::new(
        RustCacheStoreManager::open(
            &state,
            RustCacheBudgetConfig {
                global_max_bytes: Some(1),
                default_per_project_max_bytes: Some(1),
                ..RustCacheBudgetConfig::default()
            },
        )
        .unwrap(),
    );
    let ns_id = scope.namespace_id();
    let workflow_pin = tiny_mgr
        .acquire_lease(
            RustCacheStoreKind::CompilerCache,
            &format!("{ns_id}:{ak1}"),
            LeaseHolderKind::PrebuiltOutput,
            "compile-to-exec-workflow",
        )
        .unwrap();

    let start_barrier = Arc::new(Barrier::new(3));
    let done_signal = Arc::new((Mutex::new((0usize, 0usize)), Condvar::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let restore_hits = Arc::new(AtomicUsize::new(0));
    let cleanup_runs = Arc::new(AtomicUsize::new(0));
    const TARGET_HITS: usize = 10;
    const TARGET_CLEANUPS: usize = 5;

    // Reader thread continuously restores pinned action 1.
    let barrier_r = start_barrier.clone();
    let signal_r = done_signal.clone();
    let stop_r = stop.clone();
    let backend_r = backend.clone();
    let scope_r = scope.clone();
    let pk1_r = pk1.clone();
    let ak1_r = ak1.clone();
    let hits_r = restore_hits.clone();
    let reader = thread::spawn(move || {
        barrier_r.wait();
        while !stop_r.load(Ordering::Acquire) {
            match backend_r.fetch_action(&scope_r, &pk1_r, &ak1_r) {
                FetchResult::Hit(hit) => {
                    assert_eq!(hit.artifacts.len(), 1);
                    assert_eq!(hit.artifacts[0].bytes.len(), 16 * 1024);
                    let h = hits_r.fetch_add(1, Ordering::AcqRel) + 1;
                    if h == TARGET_HITS {
                        let (lock, cv) = &*signal_r;
                        let mut counts = lock.lock().unwrap();
                        counts.0 = h;
                        cv.notify_all();
                    }
                }
                other => {
                    panic!("pinned restore must NEVER fail under concurrent cleanup: {other:?}")
                }
            }
            thread::yield_now();
        }
    });

    // Aggressive cleaner thread continuously attempts InactiveOverBudget cleanup.
    let barrier_c = start_barrier.clone();
    let signal_c = done_signal.clone();
    let stop_c = stop.clone();
    let mgr_c = tiny_mgr.clone();
    let runs_c = cleanup_runs.clone();
    let cleaner = thread::spawn(move || {
        barrier_c.wait();
        let mut seq = 0u64;
        while !stop_c.load(Ordering::Acquire) {
            seq += 1;
            let resp = mgr_c
                .cleanup(
                    &RustCacheCleanupRequest {
                        operation_id: OperationId::parse(format!("op_conc_gc_{seq}")).unwrap(),
                        mode: RustCacheCleanupMode::InactiveOverBudget,
                        store: None,
                        project_id: None,
                        entry_id: None,
                        target_free_bytes: None,
                        dry_run: false,
                    },
                    &[],
                )
                .unwrap();
            // Because action 1 is pinned and budget is 1 byte, cleaner MUST refuse to delete it
            // and explain why!
            assert!(!resp.within_budget);
            assert!(resp.refusal_reason.is_some());
            assert!(!resp.skipped_pinned_entries.is_empty());
            let r = runs_c.fetch_add(1, Ordering::AcqRel) + 1;
            if r == TARGET_CLEANUPS {
                let (lock, cv) = &*signal_c;
                let mut counts = lock.lock().unwrap();
                counts.1 = r;
                cv.notify_all();
            }
            thread::yield_now();
        }
    });

    start_barrier.wait();
    let deadline = Instant::now() + Duration::from_secs(10);
    {
        let (lock, cv) = &*done_signal;
        let mut counts = lock.lock().unwrap();
        while counts.0 < TARGET_HITS || counts.1 < TARGET_CLEANUPS {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                stop.store(true, Ordering::Release);
                break;
            }
            let (guard, timeout) = cv.wait_timeout(counts, remaining).unwrap();
            counts = guard;
            if timeout.timed_out() {
                stop.store(true, Ordering::Release);
                break;
            }
        }
    }
    stop.store(true, Ordering::Release);
    reader.join().unwrap();
    cleaner.join().unwrap();

    assert!(
        restore_hits.load(Ordering::Acquire) >= TARGET_HITS,
        "expected >= {TARGET_HITS} concurrent restore hits before deadline"
    );
    assert!(
        cleanup_runs.load(Ordering::Acquire) >= TARGET_CLEANUPS,
        "expected >= {TARGET_CLEANUPS} concurrent cleanup passes before deadline"
    );

    // Run one deterministic cleanup pass while `workflow_pin` is still held (no transient reader
    // namespace lock) so unpinned sibling action 2 is guaranteed reclaimed while pinned action 1
    // survives intact.
    let deterministic_gc = tiny_mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_conc_gc_settle").unwrap(),
                mode: RustCacheCleanupMode::InactiveOverBudget,
                store: None,
                project_id: None,
                entry_id: None,
                target_free_bytes: None,
                dry_run: false,
            },
            &[],
        )
        .unwrap();
    assert!(!deterministic_gc.within_budget);
    assert!(deterministic_gc.refusal_reason.is_some());

    // Unpinned sibling action 2 was reclaimed, while pinned action 1 survived intact!
    assert!(matches!(
        backend.fetch_action(&scope, &pk2, &ak2),
        FetchResult::Miss
    ));
    assert!(matches!(
        backend.fetch_action(&scope, &pk1, &ak1),
        FetchResult::Hit(_)
    ));

    // Once the workflow finishes and releases its pin, cleanup reclaims action 1 down to 0 B!
    drop(workflow_pin);
    let final_gc = tiny_mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_final_gc").unwrap(),
                mode: RustCacheCleanupMode::AllInactive,
                store: None,
                project_id: None,
                entry_id: None,
                target_free_bytes: None,
                dry_run: false,
            },
            &[],
        )
        .unwrap();
    assert!(final_gc.within_budget);
    assert_eq!(final_gc.remaining_allocated_bytes, 0);
}

#[test]
fn pinned_entry_over_budget_cleanup_refuses_without_deadlock_and_releases_cleanly() {
    let (_tmp, state) = make_disposable_state_dir();
    let proj = ProjectId::parse("pin-lock-app").unwrap();
    let dep_id = "rdep_7777777777777777";
    let dep_dir = write_fake_dep_bundle(
        &state,
        dep_id,
        "pin-lock-app",
        RUST_DEP_BUNDLE_SCHEMA_VERSION,
        16 * 1024,
    );

    let tiny_mgr = Arc::new(
        RustCacheStoreManager::open(
            &state,
            RustCacheBudgetConfig {
                global_max_bytes: Some(1),
                default_per_project_max_bytes: Some(1),
                ..RustCacheBudgetConfig::default()
            },
        )
        .unwrap(),
    );

    // Pin the entry so over-budget cleanup cannot reclaim it.
    let pin = tiny_mgr
        .acquire_lease(
            RustCacheStoreKind::Dependencies,
            dep_id,
            LeaseHolderKind::PrebuiltOutput,
            "live-workflow",
        )
        .unwrap();

    // 1. Dry-run over-budget cleanup must return refusal without recording telemetry or deleting.
    let dry_resp = tiny_mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_pin_dry").unwrap(),
                mode: RustCacheCleanupMode::InactiveOverBudget,
                store: None,
                project_id: None,
                entry_id: None,
                target_free_bytes: None,
                dry_run: true,
            },
            &[],
        )
        .unwrap();
    assert!(dry_resp.dry_run);
    assert!(!dry_resp.within_budget);
    assert!(dry_resp.refusal_reason.is_some());
    assert_eq!(dry_resp.skipped_pinned_entries.len(), 1);
    assert!(dep_dir.exists());

    let after_dry = tiny_mgr
        .status(&RustCacheStatusRequest::default(), &[], None)
        .unwrap();
    assert_eq!(after_dry.reuse_summary.budget_refusals, 0);

    // 2. Real over-budget cleanup must return refusal without self-deadlocking on governance.lock,
    //    preserve the pinned entry, and record the refusal exactly once.
    let mgr_gc = tiny_mgr.clone();
    let (tx_gc, rx_gc) = mpsc::channel();
    let gc_thread = thread::spawn(move || {
        let resp = mgr_gc
            .cleanup(
                &RustCacheCleanupRequest {
                    operation_id: OperationId::parse("op_pin_real").unwrap(),
                    mode: RustCacheCleanupMode::InactiveOverBudget,
                    store: None,
                    project_id: None,
                    entry_id: None,
                    target_free_bytes: None,
                    dry_run: false,
                },
                &[],
            )
            .unwrap();
        let _ = tx_gc.send(resp);
    });
    let real_resp = rx_gc
        .recv_timeout(Duration::from_secs(5))
        .expect("over-budget cleanup with pinned entry must not self-deadlock");
    gc_thread.join().unwrap();

    assert!(!real_resp.dry_run);
    assert!(!real_resp.within_budget);
    assert!(real_resp.refusal_reason.is_some());
    assert_eq!(real_resp.skipped_pinned_entries.len(), 1);
    assert_eq!(real_resp.skipped_pinned_entries[0].entry_id, dep_id);
    assert!(dep_dir.exists());

    let after_real = tiny_mgr
        .status(&RustCacheStatusRequest::default(), &[], None)
        .unwrap();
    assert_eq!(after_real.reuse_summary.budget_refusals, 1);
    assert_eq!(
        after_real
            .reuse_summary
            .fallback_reasons
            .get("cleanup_nothing_reclaimable"),
        Some(&1)
    );

    // 3. Another governance-locked operation on a separate thread can acquire governance.lock
    //    immediately after cleanup returns.
    let mgr_other = tiny_mgr.clone();
    let proj_other = proj.clone();
    let (tx_other, rx_other) = mpsc::channel();
    let other_thread = thread::spawn(move || {
        mgr_other.record_budget_bypass("lock_probe");
        let rec = mgr_other.reconcile_on_startup(&[]).unwrap();
        let res_err = mgr_other
            .reserve_budget(
                RustCacheStoreKind::Dependencies,
                Some(&proj_other),
                4096,
                "lock-probe-writer",
                &[],
            )
            .unwrap_err();
        let _ = tx_other.send((rec, res_err));
    });
    let (_rec, res_err) = rx_other
        .recv_timeout(Duration::from_secs(5))
        .expect("another governance-locked operation must acquire governance.lock promptly");
    other_thread.join().unwrap();
    assert_eq!(res_err.code, ErrorCode::ResourceLimitExceeded);

    let after_other = tiny_mgr
        .status(&RustCacheStatusRequest::default(), &[], None)
        .unwrap();
    assert_eq!(after_other.reuse_summary.budget_refusals, 1);
    assert_eq!(after_other.reuse_summary.budget_bypasses, 1);

    // 4. Releasing the pin makes the entry reclaimable and brings cache back within budget.
    drop(pin);
    let after_release = tiny_mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_pin_after_release").unwrap(),
                mode: RustCacheCleanupMode::InactiveOverBudget,
                store: None,
                project_id: None,
                entry_id: None,
                target_free_bytes: None,
                dry_run: false,
            },
            &[],
        )
        .unwrap();
    assert!(after_release.within_budget);
    assert!(after_release.refusal_reason.is_none());
    assert_eq!(after_release.reclaimed_entries.len(), 1);
    assert_eq!(after_release.reclaimed_entries[0].entry_id, dep_id);
    assert_eq!(after_release.remaining_allocated_bytes, 0);
    assert!(!dep_dir.exists());
}

#[test]
fn active_pins_and_private_data_protection_never_follow_symlinks_or_touch_envs() {
    let (tmp, state) = make_disposable_state_dir();

    // Create private source directory and retained environment & snapshot directories outside stores.
    let private_source = tmp.path().join("private-source");
    let retained_env = state.join("envs/env_aaaaaaaaaaaaaaaa");
    let snapshots = state.join("snapshots");
    fs::create_dir_all(&private_source).unwrap();
    fs::create_dir_all(&retained_env).unwrap();
    fs::create_dir_all(&snapshots).unwrap();
    fs::write(private_source.join("secret.rs"), b"fn keep_me() {}\n").unwrap();
    fs::write(retained_env.join("user-edit.txt"), b"retained-work").unwrap();
    fs::write(snapshots.join("snap_1111111111111111.ustar"), b"snap-data").unwrap();

    let dep_id = "rdep_aaaaaaaaaaaaaaaa";
    let seed_id = "rseed_aaaaaaaaaaaaaaaa";
    write_fake_dep_bundle(&state, dep_id, "safe-proj", RUST_DEP_BUNDLE_SCHEMA_VERSION, 8192);
    write_fake_warm_seed(&state, seed_id, "safe-proj", RUST_WARM_SEED_SCHEMA_VERSION, 8192);

    // Plant malicious symlinks inside cache stores pointing to private source & retained env!
    let evil_dep_link = state.join("rust-deps/bundles/rdep_deadbeefdeadbeef");
    let evil_seed_link = state.join("rust-warm-seeds/seeds/rseed_deadbeefdeadbeef");
    symlink(&private_source, &evil_dep_link).unwrap();
    symlink(&retained_env, &evil_seed_link).unwrap();

    let mgr = RustCacheStoreManager::open(&state, RustCacheBudgetConfig::default()).unwrap();
    let _reader_pin = mgr
        .acquire_lease(
            RustCacheStoreKind::Dependencies,
            dep_id,
            LeaseHolderKind::ActiveReader,
            "reader-1",
        )
        .unwrap();
    let _clone_pin = mgr
        .acquire_lease(
            RustCacheStoreKind::WarmSeeds,
            seed_id,
            LeaseHolderKind::ActiveClone,
            "clone-1",
        )
        .unwrap();

    let resp = mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_safe_all").unwrap(),
                mode: RustCacheCleanupMode::AllInactive,
                store: None,
                project_id: None,
                entry_id: None,
                target_free_bytes: None,
                dry_run: false,
            },
            &[],
        )
        .unwrap();

    // Malicious symlinks were unlinked as Corrupt entries, while pinned entries were skipped.
    assert!(!evil_dep_link.exists() && fs::symlink_metadata(&evil_dep_link).is_err());
    assert!(!evil_seed_link.exists() && fs::symlink_metadata(&evil_seed_link).is_err());
    assert_eq!(resp.skipped_pinned_entries.len(), 2);
    assert!(state.join("rust-deps/bundles").join(dep_id).exists());
    assert!(state.join("rust-warm-seeds/seeds").join(seed_id).exists());

    // Private source, retained env, and snapshots are 100% untouched!
    assert_eq!(
        fs::read_to_string(private_source.join("secret.rs")).unwrap(),
        "fn keep_me() {}\n"
    );
    assert_eq!(
        fs::read_to_string(retained_env.join("user-edit.txt")).unwrap(),
        "retained-work"
    );
    assert_eq!(
        fs::read(snapshots.join("snap_1111111111111111.ustar")).unwrap(),
        b"snap-data"
    );
}

#[test]
fn crash_recovery_reaps_abandoned_incomplete_writes_stale_reservations_and_orphan_blobs() {
    let (_tmp, state) = make_disposable_state_dir();
    let mgr = Arc::new(RustCacheStoreManager::open(&state, RustCacheBudgetConfig::default()).unwrap());

    // 1. Seed a valid compiler cache action, then inject an orphan blob & `.tmp-*` file.
    let scope = CacheNamespaceScope::new(
        TrustBoundaryId::parse("local-trusted").unwrap(),
        ProjectId::parse("crash-app").unwrap(),
        format!("sha256:{}", "c".repeat(64)),
        "1.100.1-x86_64-unknown-linux-gnu",
    );
    let backend = MediatedRustcCacheBackend::open_with_governance(&state, mgr.clone()).unwrap();
    let producer = TrustedProducerContext::new("p", "crash-test");
    let (pk, ak, input) = make_action_input("keep", vec![0x33u8; 4096]);
    backend.store_action(&scope, &producer, input).unwrap();

    let ns_dir = backend.namespace_dir(&scope);
    let orphan_blob = ns_dir.join("blobs").join("f".repeat(64));
    let tmp_file = ns_dir.join("actions").join(".tmp-999999-123");
    fs::write(&orphan_blob, vec![0xeeu8; 8192]).unwrap();
    fs::write(&tmp_file, b"partial-json{").unwrap();

    // 2. Simulate crashed staging/build dirs in dep bundle & warm seed stores + one LIVE writer.
    let bundles_dir = state.join("rust-deps/bundles");
    let seeds_dir = state.join("rust-warm-seeds/seeds");
    fs::create_dir_all(&bundles_dir).unwrap();
    fs::create_dir_all(&seeds_dir).unwrap();
    fs::set_permissions(state.join("rust-deps"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&bundles_dir, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(
        state.join("rust-warm-seeds"),
        fs::Permissions::from_mode(0o700),
    )
    .unwrap();
    fs::set_permissions(&seeds_dir, fs::Permissions::from_mode(0o700)).unwrap();

    let dead_dep_stage = bundles_dir.join(".staging-999999-dead");
    let live_dep_stage = bundles_dir.join(".staging-live-writer");
    let dead_seed_build = seeds_dir.join(".build-999999-dead");
    let dead_seed_stage = seeds_dir.join(".stage-999999-dead");
    for d in [
        &dead_dep_stage,
        &live_dep_stage,
        &dead_seed_build,
        &dead_seed_stage,
    ] {
        fs::create_dir_all(d).unwrap();
        fs::write(d.join("partial.bin"), vec![0x99u8; 4096]).unwrap();
    }
    let _live_writer_pin = mgr
        .acquire_lease(
            RustCacheStoreKind::Dependencies,
            ".staging-live-writer",
            LeaseHolderKind::ActiveWriter,
            "active-prepare",
        )
        .unwrap();

    // 3. Simulate a crashed reservation file (unlocked .res) and stale lease metadata (unlocked .meta).
    let stale_res = state.join("rust-cache-meta/reservations/res_crashed_999.res");
    fs::write(
        &stale_res,
        br#"{"reservation_id":"res_crashed_999","store":"dependencies","project_id":"crash-app","reserved_bytes":1048576,"holder_kind":"crashed","pid":999999,"created_at_unix_secs":1}"#,
    )
    .unwrap();
    let stale_meta = state.join("rust-cache-meta/leases/deps-rdep_0000000000000000.crashed.meta");
    fs::write(&stale_meta, b"{}").unwrap();

    // Run startup crash reconciliation.
    let rec = mgr.reconcile_on_startup(&[]).unwrap();
    assert_eq!(rec.cleaned_stale_reservations, 1);
    assert!(rec.cleaned_incomplete_writes >= 4); // dead_dep_stage, dead_seed_build, dead_seed_stage, tmp_file
    assert_eq!(rec.cleaned_orphan_blobs, 1);

    // Dead artifacts are gone, while the live writer staging dir and valid compiler action remain!
    assert!(!stale_res.exists());
    assert!(!dead_dep_stage.exists());
    assert!(!dead_seed_build.exists());
    assert!(!dead_seed_stage.exists());
    assert!(!orphan_blob.exists());
    assert!(!tmp_file.exists());
    assert!(live_dep_stage.exists());
    assert!(matches!(
        backend.fetch_action(&scope, &pk, &ak),
        FetchResult::Hit(_)
    ));
}

#[test]
fn version_changes_corrupt_entries_and_targeted_eviction_across_three_stores() {
    let (_tmp, state) = make_disposable_state_dir();

    // Populate all 3 stores with valid v1 entries, version-mismatched v99 entries, and corrupt entries.
    let dep_v1 = "rdep_1111111111111111";
    let dep_v99 = "rdep_9999999999999999";
    let dep_corrupt = "rdep_cccccccccccccccc";
    write_fake_dep_bundle(&state, dep_v1, "proj-v", RUST_DEP_BUNDLE_SCHEMA_VERSION, 4096);
    write_fake_dep_bundle(&state, dep_v99, "proj-v", 99, 4096);
    let corrupt_dir = state.join("rust-deps/bundles").join(dep_corrupt);
    fs::create_dir_all(&corrupt_dir).unwrap();
    fs::write(corrupt_dir.join("bundle.manifest.json"), b"not-valid-json").unwrap();

    let seed_v1 = "rseed_1111111111111111";
    let seed_v99 = "rseed_9999999999999999";
    write_fake_warm_seed(&state, seed_v1, "proj-v", RUST_WARM_SEED_SCHEMA_VERSION, 4096);
    write_fake_warm_seed(&state, seed_v99, "proj-v", 99, 4096);

    let mgr = Arc::new(RustCacheStoreManager::open(&state, RustCacheBudgetConfig::default()).unwrap());
    let scope = CacheNamespaceScope::new(
        TrustBoundaryId::parse("local-trusted").unwrap(),
        ProjectId::parse("proj-v").unwrap(),
        format!("sha256:{}", "d".repeat(64)),
        "1.100.1-x86_64-unknown-linux-gnu",
    );
    let backend = MediatedRustcCacheBackend::open_with_governance(&state, mgr.clone()).unwrap();
    let (_pk, _ak, in1) = make_action_input("v1", vec![0x44u8; 4096]);
    backend
        .store_action(&scope, &TrustedProducerContext::new("p", "v1"), in1)
        .unwrap();

    // 1. Inspect status under v1 governance: sees exact version_mismatch & corrupt counts.
    let status = mgr
        .status(&RustCacheStatusRequest::default(), &[], None)
        .unwrap();
    let deps_st = status
        .stores
        .iter()
        .find(|s| s.store == RustCacheStoreKind::Dependencies)
        .unwrap();
    assert_eq!(deps_st.schema_version, RUST_DEP_BUNDLE_SCHEMA_VERSION);
    assert_eq!(deps_st.version_mismatch_count, 1);
    assert_eq!(deps_st.corrupt_entry_count, 1);
    let seeds_st = status
        .stores
        .iter()
        .find(|s| s.store == RustCacheStoreKind::WarmSeeds)
        .unwrap();
    assert_eq!(seeds_st.version_mismatch_count, 1);

    // 2. VersionMismatch cleanup removes ONLY v99 entries, leaving v1 & corrupt intact.
    let ver_gc = mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_ver_gc").unwrap(),
                mode: RustCacheCleanupMode::VersionMismatch,
                store: None,
                project_id: None,
                entry_id: None,
                target_free_bytes: None,
                dry_run: false,
            },
            &[],
        )
        .unwrap();
    assert_eq!(ver_gc.reclaimed_entries.len(), 2);
    assert!(ver_gc
        .reclaimed_entries
        .iter()
        .all(|e| e.health == RustCacheEntryHealth::VersionMismatch));
    assert!(!state.join("rust-deps/bundles").join(dep_v99).exists());
    assert!(!state.join("rust-warm-seeds/seeds").join(seed_v99).exists());
    assert!(state.join("rust-deps/bundles").join(dep_v1).exists());
    assert!(state.join("rust-warm-seeds/seeds").join(seed_v1).exists());
    assert!(corrupt_dir.exists());

    // 3. CorruptAndIncomplete cleanup removes ONLY the corrupt bundle, leaving v1 entries intact.
    let corrupt_gc = mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_corrupt_gc").unwrap(),
                mode: RustCacheCleanupMode::CorruptAndIncomplete,
                store: None,
                project_id: None,
                entry_id: None,
                target_free_bytes: None,
                dry_run: false,
            },
            &[],
        )
        .unwrap();
    assert_eq!(corrupt_gc.reclaimed_entries.len(), 1);
    assert_eq!(corrupt_gc.reclaimed_entries[0].entry_id, dep_corrupt);
    assert!(!corrupt_dir.exists());
    assert!(state.join("rust-deps/bundles").join(dep_v1).exists());

    // 4. Simulate a store format version bump (v1 -> v2 across all three stores!):
    //    all previously valid v1 entries are now cleanly classified as VersionMismatch!
    let mgr_v2 = RustCacheStoreManager::open_with_versions(
        &state,
        RustCacheBudgetConfig::default(),
        StoreVersionsRecord {
            governance_schema_version: 1,
            dependencies: RUST_DEP_BUNDLE_SCHEMA_VERSION + 1,
            compiler_cache: RUST_CACHE_SCHEMA_VERSION + 1,
            warm_seeds: RUST_WARM_SEED_SCHEMA_VERSION + 1,
        },
    )
    .unwrap();
    let status_v2 = mgr_v2
        .status(&RustCacheStatusRequest::default(), &[], None)
        .unwrap();
    for st in &status_v2.stores {
        assert_eq!(
            st.version_mismatch_count, 1,
            "store {} should mark v1 entry as VersionMismatch after bump to v2",
            st.store
        );
    }

    // 5. Targeted eviction of seed_v1 removes ONLY seed_v1, leaving dep_v1 and compiler cache intact.
    let target_gc = mgr_v2
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_target_seed").unwrap(),
                mode: RustCacheCleanupMode::Targeted,
                store: Some(RustCacheStoreKind::WarmSeeds),
                project_id: None,
                entry_id: Some(seed_v1.to_string()),
                target_free_bytes: None,
                dry_run: false,
            },
            &[],
        )
        .unwrap();
    assert_eq!(target_gc.reclaimed_entries.len(), 1);
    assert_eq!(target_gc.reclaimed_entries[0].entry_id, seed_v1);
    assert!(!state.join("rust-warm-seeds/seeds").join(seed_v1).exists());
    assert!(state.join("rust-deps/bundles").join(dep_v1).exists());

    // Clean up read-only test entries cleanly.
    let _ = remove_readonly_tree(&state.join("rust-deps/bundles").join(dep_v1));
}
