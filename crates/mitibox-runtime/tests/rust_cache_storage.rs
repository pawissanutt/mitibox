use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::os::unix::fs::{symlink, DirBuilderExt, MetadataExt, PermissionsExt};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{mpsc, Arc, Barrier, Condvar, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use mitibox_protocol::messages::ResponseOutcome;
use mitibox_protocol::{
    EnvironmentId, ErrorCode, Frame, OperationId, ProjectId, Response, ResponseEnvelope,
    RustCacheBudgetConfig, RustCacheCleanupMode, RustCacheCleanupRequest, RustCacheEntryHealth,
    RustCacheStatusRequest, RustCacheStoreKind, RustWarmBuildSettings, RustWarmSeedId,
    SnapshotDigest, TrustBoundaryId,
};
use mitibox_runtime::rust_cache_wire::{
    sha256_hex, WireArtifactPayload, RUST_CACHE_SCHEMA_VERSION,
};
use mitibox_runtime::{
    break_internal_target_hardlinks_with_budget, measure_disk_allocation, remove_readonly_tree,
    try_reuse_existing_warm_seed, CacheNamespaceScope, CompilerCacheBackend, EnvironmentCachePin,
    FetchResult, LeaseHolderKind, MediatedRustcCacheBackend, RustCacheStoreManager,
    RustDepBundleManifest, RustToolchainRecord, RustWarmSeedManifest, StoreActionInput,
    StoreVersionsRecord, TrustedProducerContext, RUST_DEP_BUNDLE_SCHEMA_VERSION,
    RUST_WARM_SEED_SCHEMA_VERSION,
};
use sha2::{Digest, Sha256};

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

fn compute_dep_tree_hash(crate_bytes: &[u8], cfg_bytes: &[u8]) -> (SnapshotDigest, u64, u64) {
    let mut records = vec![
        (
            "config.toml".to_string(),
            cfg_bytes.len() as u64,
            sha256_hex(cfg_bytes),
        ),
        (
            "vendor/crate.bin".to_string(),
            crate_bytes.len() as u64,
            sha256_hex(crate_bytes),
        ),
    ];
    records.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256::new();
    for (rel, len, digest) in &records {
        hasher.update(rel.as_bytes());
        hasher.update([0]);
        hasher.update(len.to_be_bytes());
        hasher.update(digest.as_bytes());
        hasher.update(b"\n");
    }
    let tree = SnapshotDigest::parse(format!("sha256:{}", hex::encode(hasher.finalize()))).unwrap();
    (
        tree,
        records.len() as u64,
        (crate_bytes.len() + cfg_bytes.len()) as u64,
    )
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
    let vendor = ro.join("vendor");
    let dot_cargo = ro.join("dot-cargo");
    fs::create_dir_all(&vendor).unwrap();
    fs::create_dir_all(&dot_cargo).unwrap();

    let crate_bytes = vec![0x42u8; payload_bytes];
    let cfg_bytes = b"[net]\noffline = true\n".to_vec();
    fs::write(vendor.join("crate.bin"), &crate_bytes).unwrap();
    fs::write(ro.join("config.toml"), &cfg_bytes).unwrap();
    fs::write(dot_cargo.join("config.toml"), &cfg_bytes).unwrap();
    fs::set_permissions(vendor.join("crate.bin"), fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(ro.join("config.toml"), fs::Permissions::from_mode(0o400)).unwrap();
    fs::set_permissions(
        dot_cargo.join("config.toml"),
        fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    fs::set_permissions(&vendor, fs::Permissions::from_mode(0o500)).unwrap();
    fs::set_permissions(&dot_cargo, fs::Permissions::from_mode(0o500)).unwrap();

    let (tree_sha256, total_files, total_bytes) = compute_dep_tree_hash(&crate_bytes, &cfg_bytes);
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
        config_sha256: SnapshotDigest::from_bytes(&cfg_bytes),
        tree_sha256,
        total_files,
        total_bytes,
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

fn hash_seed_subtree(root: &Path, label: &str) -> (SnapshotDigest, u64, u64) {
    let mut records = Vec::new();
    let mut files = 0u64;
    let mut bytes_total = 0u64;
    fn walk(
        base: &Path,
        cur: &Path,
        records: &mut Vec<(String, u64, String)>,
        files: &mut u64,
        bytes_total: &mut u64,
    ) {
        let mut ents: Vec<_> = fs::read_dir(cur).unwrap().map(|e| e.unwrap()).collect();
        ents.sort_by_key(|e| e.file_name());
        for ent in ents {
            let p = ent.path();
            let rel = p.strip_prefix(base).unwrap().to_str().unwrap();
            let m = fs::symlink_metadata(&p).unwrap();
            let mode = m.mode() & 0o0777;
            if m.is_dir() {
                records.push((format!("d:{rel}"), mode as u64, "dir".to_string()));
                walk(base, &p, records, files, bytes_total);
            } else {
                let data = fs::read(&p).unwrap();
                let h = hex::encode(Sha256::digest(&data));
                *files += 1;
                *bytes_total += data.len() as u64;
                records.push((
                    format!("f:{rel}"),
                    data.len() as u64,
                    format!("{mode:o}:{h}"),
                ));
            }
        }
    }
    walk(root, root, &mut records, &mut files, &mut bytes_total);
    records.sort_by(|a, b| a.0.cmp(&b.0));
    let mut hasher = Sha256::new();
    hasher.update(label.as_bytes());
    hasher.update(b"\0");
    for (r, l, d) in records {
        hasher.update(r.as_bytes());
        hasher.update([0]);
        hasher.update(l.to_be_bytes());
        hasher.update(d.as_bytes());
        hasher.update(b"\n");
    }
    (
        SnapshotDigest::parse(format!("sha256:{}", hex::encode(hasher.finalize()))).unwrap(),
        files,
        bytes_total,
    )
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

    let (proj_sha, pf, pb) = hash_seed_subtree(&proj, "project");
    let (tgt_sha, tf, tb) = hash_seed_subtree(&tgt, "target");
    let mut ch = Sha256::new();
    ch.update(proj_sha.as_str().as_bytes());
    ch.update(b"\n");
    ch.update(tgt_sha.as_str().as_bytes());
    let tree_sha = SnapshotDigest::parse(format!("sha256:{}", hex::encode(ch.finalize()))).unwrap();

    let bs = RustWarmBuildSettings::default_for_target("x86_64-unknown-linux-gnu");
    let bs_sha = bs.canonical_sha256();
    let manifest = RustWarmSeedManifest {
        forge: None,
        forge_target: None,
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
        project_tree_sha256: proj_sha,
        target_tree_sha256: tgt_sha,
        tree_sha256: tree_sha,
        total_files: pf + tf,
        total_bytes: pb + tb,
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
                ..Default::default()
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

    // 3. Simulate a crashed reservation file (unlocked .res), stale lease metadata (.meta) with NO
    //    matching store entry, abandoned lock file (.lock), and orphaned LRU file (.atime).
    let stale_res = state.join("rust-cache-meta/reservations/res_crashed_999.res");
    fs::write(
        &stale_res,
        br#"{"reservation_id":"res_crashed_999","store":"dependencies","project_id":"crash-app","reserved_bytes":1048576,"holder_kind":"crashed","pid":999999,"created_at_unix_secs":1}"#,
    )
    .unwrap();
    let stale_meta = state.join("rust-cache-meta/leases/deps-rdep_0000000000000000.crashed.meta");
    fs::write(&stale_meta, b"{}").unwrap();
    let stale_lock = state.join("rust-cache-meta/leases/deps-rdep_0000000000000000.lock");
    fs::write(&stale_lock, b"").unwrap();
    let stale_atime = state.join("rust-cache-meta/lru/deps-rdep_0000000000000000.atime");
    fs::write(&stale_atime, b"1").unwrap();

    // Run startup crash reconciliation.
    let rec = mgr.reconcile_on_startup(&[]).unwrap();
    assert_eq!(rec.cleaned_stale_reservations, 1);
    assert!(rec.cleaned_stale_lease_meta >= 1);
    assert!(rec.cleaned_incomplete_writes >= 4); // dead_dep_stage, dead_seed_build, dead_seed_stage, tmp_file
    assert_eq!(rec.cleaned_orphan_blobs, 1);

    // Dead artifacts AND abandoned governance metadata (even with no matching entry) are gone!
    assert!(!stale_res.exists());
    assert!(!stale_meta.exists(), "abandoned .meta must be reaped even without a matching entry");
    assert!(!stale_lock.exists(), "abandoned unlocked .lock must be reaped");
    assert!(!stale_atime.exists(), "orphaned .atime must be reaped");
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

#[test]
fn symlinked_subdirs_hardlink_modes_and_malformed_blob_names_never_touch_external_files() {
    let (tmp, state) = make_disposable_state_dir();
    let external_dir = tmp.path().join("external-private");
    fs::create_dir_all(&external_dir).unwrap();
    let secret_file = external_dir.join("keep.txt");
    fs::write(&secret_file, b"precious").unwrap();
    fs::set_permissions(&secret_file, fs::Permissions::from_mode(0o400)).unwrap();

    // 1. Symlinked `blobs` subdirectory inside a compiler cache namespace pointing outside store.
    let ns_name = "a".repeat(64);
    let cc_root = state.join("rust-cache");
    let ns_root = cc_root.join("namespaces");
    let ns_dir = ns_root.join(&ns_name);
    fs::create_dir_all(ns_dir.join("actions")).unwrap();
    fs::create_dir_all(ns_dir.join("manifests")).unwrap();
    fs::set_permissions(&cc_root, fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&ns_root, fs::Permissions::from_mode(0o700)).unwrap();
    symlink(&external_dir, ns_dir.join("blobs")).unwrap();

    let mgr = RustCacheStoreManager::open(&state, RustCacheBudgetConfig::default()).unwrap();
    let rec = mgr.reconcile_on_startup(&[]).unwrap();
    assert_eq!(rec.cleaned_orphan_blobs, 0);
    assert!(secret_file.exists(), "startup reconciliation must NEVER delete files in symlinked blobs target");

    let gc = mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_sym_blobs").unwrap(),
                mode: RustCacheCleanupMode::CorruptAndIncomplete,
                store: Some(RustCacheStoreKind::CompilerCache),
                project_id: None,
                entry_id: None,
                target_free_bytes: None,
                dry_run: false,
            },
            &[],
        )
        .unwrap();
    assert_eq!(gc.reclaimed_entries.len(), 1);
    assert!(!ns_dir.exists());
    assert!(secret_file.exists());
    assert_eq!(fs::symlink_metadata(&secret_file).unwrap().mode() & 0o777, 0o400);

    // 2. Symlink and hardlink inside a removed tree must NEVER chmod the external target file.
    let target_tree = tmp.path().join("tree-to-remove");
    fs::create_dir_all(&target_tree).unwrap();
    symlink(&secret_file, target_tree.join("sym_to_secret")).unwrap();
    fs::hard_link(&secret_file, target_tree.join("hard_to_secret")).unwrap();
    remove_readonly_tree(&target_tree).unwrap();
    assert!(!target_tree.exists());
    assert!(secret_file.exists());
    assert_eq!(
        fs::symlink_metadata(&secret_file).unwrap().mode() & 0o777,
        0o400,
        "remove_readonly_tree must NEVER chmod symlink or hardlink targets"
    );

    // 3. Malformed traversal `sha256` inside an action JSON alongside a pinned sibling must NEVER
    //    delete files outside the namespace blobs directory.
    let victim = tmp.path().join("victim.txt");
    fs::write(&victim, b"do-not-delete").unwrap();
    let scope = CacheNamespaceScope::new(
        TrustBoundaryId::parse("local-trusted").unwrap(),
        ProjectId::parse("safe-cc").unwrap(),
        format!("sha256:{}", "b".repeat(64)),
        "1.100.1-x86_64-unknown-linux-gnu",
    );
    let mgr_arc = Arc::new(RustCacheStoreManager::open(&state, RustCacheBudgetConfig::default()).unwrap());
    let backend = MediatedRustcCacheBackend::open_with_governance(&state, mgr_arc.clone()).unwrap();
    let (_pk, ak_good, in_good) = make_action_input("good", vec![0x11; 4096]);
    backend
        .store_action(&scope, &TrustedProducerContext::new("p", "t"), in_good)
        .unwrap();
    let ns_id = scope.namespace_id();
    let _pin_good = mgr_arc
        .acquire_lease(
            RustCacheStoreKind::CompilerCache,
            &format!("{ns_id}:{ak_good}"),
            LeaseHolderKind::PrebuiltOutput,
            "pinned",
        )
        .unwrap();
    let evil_ak = "e".repeat(64);
    let evil_json = serde_json::json!({
        "payload": {
            "artifacts": [{ "sha256": "../../../../../../victim.txt" }]
        },
        "hmac_sha256": "00"
    });
    fs::write(
        backend.namespace_dir(&scope).join("actions").join(format!("{evil_ak}.json")),
        serde_json::to_vec(&evil_json).unwrap(),
    )
    .unwrap();
    let tiny_mgr = RustCacheStoreManager::open(
        &state,
        RustCacheBudgetConfig {
            global_max_bytes: Some(1),
            default_per_project_max_bytes: Some(1),
            ..RustCacheBudgetConfig::default()
        },
    )
    .unwrap();
    let _ = tiny_mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_traversal_guard").unwrap(),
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
    assert!(victim.exists(), "malformed action sha256 must NEVER delete files outside blobs_dir");
}

#[test]
fn podman_profile_marker_interrupted_create_and_unreadable_ownership_preserve_pins() {
    let (_tmp, state) = make_disposable_state_dir();
    let seed_id = "rseed_22222222222222222222222222222222";
    write_fake_warm_seed(&state, seed_id, "marker-app", RUST_WARM_SEED_SCHEMA_VERSION, 8192);

    // 1. Real Podman `.mitibox-profile.json` marker pins the warm seed even without daemon state!
    let env_id = "env_1111111111111111";
    let env_dir = state.join("envs").join(env_id);
    fs::create_dir_all(&env_dir).unwrap();
    let marker = serde_json::json!({
        "profile": "rust_shell",
        "rust": {
            "project_id": "marker-app",
            "trust_boundary": "local-trusted",
            "dep_bundle_id": "rdep_1111111111111111",
            "compiler_cache": "off"
        },
        "warm_seed_storage": { "seed_id": seed_id }
    });
    fs::write(
        env_dir.join(".mitibox-profile.json"),
        serde_json::to_vec(&marker).unwrap(),
    )
    .unwrap();

    let mgr = RustCacheStoreManager::open(&state, RustCacheBudgetConfig::default()).unwrap();
    let st = mgr
        .status(&RustCacheStatusRequest::default(), &[], None)
        .unwrap();
    assert!(
        st.pinned_allocated_bytes > 0,
        "real Podman .mitibox-profile.json must pin warm seed"
    );

    // 2. Live overlay pin with `warm_seed_id: None` (simulating interrupted create recovered with
    //    `rust_status: None`) MUST merge with `.mitibox-profile.json` rather than dropping the pin!
    let live_pin_missing_seed = EnvironmentCachePin {
        env_id: EnvironmentId::parse(env_id).unwrap(),
        state_label: "retained_environment".to_string(),
        is_active: false,
        project_id: Some(ProjectId::parse("marker-app").unwrap()),
        trust_boundary: Some(TrustBoundaryId::parse("local-trusted").unwrap()),
        toolchain: None,
        dep_bundle_id: Some("rdep_1111111111111111".to_string()),
        warm_seed_id: None,
        compiler_cache_enabled: false,
        compiler_cache_namespace_id: None,
    };
    let st_merged = mgr
        .status(
            &RustCacheStatusRequest::default(),
            &[live_pin_missing_seed],
            None,
        )
        .unwrap();
    assert!(
        st_merged.pinned_allocated_bytes > 0,
        "live pin overlay must merge with .mitibox-profile.json instead of dropping warm_seed_id"
    );

    // 3. Corrupt/unreadable `.mitibox-profile.json` must fail closed (pin valid entries, never
    //    treat unreadable ownership state as proof that cache entries are unused).
    fs::write(env_dir.join(".mitibox-profile.json"), b"{not-valid-json").unwrap();
    let st_corrupt = mgr
        .status(&RustCacheStatusRequest::default(), &[], None)
        .unwrap();
    assert!(
        st_corrupt.pinned_allocated_bytes > 0,
        "unreadable ownership marker must conservatively pin valid entries"
    );
    let gc_corrupt = mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_uncertain_own").unwrap(),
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
    assert!(gc_corrupt.reclaimed_entries.is_empty());
    assert!(state.join("rust-warm-seeds/seeds").join(seed_id).exists());
}

#[test]
fn targeted_compiler_action_honors_scope_pins_project_filter_dry_run_parity_and_last_action() {
    let (_tmp, state) = make_disposable_state_dir();
    let proj_a = ProjectId::parse("proj-a").unwrap();
    let proj_b = ProjectId::parse("proj-b").unwrap();
    let boundary = TrustBoundaryId::parse("local-trusted").unwrap();
    let scope_a = CacheNamespaceScope::new(
        boundary.clone(),
        proj_a.clone(),
        format!("sha256:{}", "a".repeat(64)),
        "1.100.1-x86_64-unknown-linux-gnu",
    );

    let mgr = Arc::new(
        RustCacheStoreManager::open(
            &state,
            RustCacheBudgetConfig {
                global_max_bytes: Some(1024 * 1024),
                default_per_project_max_bytes: Some(4096),
                ..RustCacheBudgetConfig::default()
            },
        )
        .unwrap(),
    );
    let backend = MediatedRustcCacheBackend::open_with_governance(
        &state,
        Arc::new(RustCacheStoreManager::open(&state, RustCacheBudgetConfig::default()).unwrap()),
    )
    .unwrap();
    let (pk1, ak1, in1) = make_action_input("only-one", vec![0x22; 4096]);
    backend
        .store_action(&scope_a, &TrustedProducerContext::new("p", "t"), in1)
        .unwrap();
    let ns_id = scope_a.namespace_id();
    let target_id = format!("{ns_id}:{ak1}");

    // 1. Active scope-matched environment pin (`compiler_cache_namespace_id: None`) MUST protect
    //    targeted compiler action cleanup!
    let scope_pin = EnvironmentCachePin {
        env_id: EnvironmentId::parse("env_2222222222222222").unwrap(),
        state_label: "running_environment".to_string(),
        is_active: true,
        project_id: Some(proj_a.clone()),
        trust_boundary: Some(boundary),
        toolchain: Some("1.100.1-x86_64-unknown-linux-gnu".to_string()),
        dep_bundle_id: None,
        warm_seed_id: None,
        compiler_cache_enabled: true,
        compiler_cache_namespace_id: None,
    };
    let blocked = mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_scope_pin").unwrap(),
                mode: RustCacheCleanupMode::Targeted,
                store: Some(RustCacheStoreKind::CompilerCache),
                project_id: None,
                entry_id: Some(target_id.clone()),
                target_free_bytes: None,
                dry_run: false,
            },
            &[scope_pin],
        )
        .unwrap();
    assert!(blocked.reclaimed_entries.is_empty());
    assert_eq!(blocked.skipped_pinned_entries.len(), 1);
    assert!(matches!(backend.fetch_action(&scope_a, &pk1, &ak1), FetchResult::Hit(_)));

    // 2. Project filter (`proj-b`) MUST NOT evict `proj-a`'s action!
    let wrong_proj = mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_wrong_proj").unwrap(),
                mode: RustCacheCleanupMode::Targeted,
                store: Some(RustCacheStoreKind::CompilerCache),
                project_id: Some(proj_b),
                entry_id: Some(target_id.clone()),
                target_free_bytes: None,
                dry_run: false,
            },
            &[],
        )
        .unwrap();
    assert!(wrong_proj.reclaimed_entries.is_empty());
    assert!(wrong_proj.refusal_reason.is_some());
    assert!(matches!(backend.fetch_action(&scope_a, &pk1, &ak1), FetchResult::Hit(_)));

    // 3. Dry-run preview MUST match real reclamation bytes (including orphan blob AND residual
    //    empty namespace cleanup!) and evaluate per-project `within_budget` accurately!
    let before = mgr
        .status(&RustCacheStatusRequest::default(), &[], None)
        .unwrap()
        .total_allocated_bytes;
    let dry = mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_target_dry").unwrap(),
                mode: RustCacheCleanupMode::Targeted,
                store: Some(RustCacheStoreKind::CompilerCache),
                project_id: Some(proj_a.clone()),
                entry_id: Some(target_id.clone()),
                target_free_bytes: None,
                dry_run: true,
            },
            &[],
        )
        .unwrap();
    assert_eq!(dry.reclaimed_allocated_bytes, before);
    assert_eq!(dry.remaining_allocated_bytes, 0);
    assert!(dry.within_budget);
    assert!(matches!(backend.fetch_action(&scope_a, &pk1, &ak1), FetchResult::Hit(_)));

    let real = mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_target_real").unwrap(),
                mode: RustCacheCleanupMode::Targeted,
                store: Some(RustCacheStoreKind::CompilerCache),
                project_id: Some(proj_a),
                entry_id: Some(target_id),
                target_free_bytes: None,
                dry_run: false,
            },
            &[],
        )
        .unwrap();
    assert_eq!(real.reclaimed_allocated_bytes, dry.reclaimed_allocated_bytes);
    assert_eq!(real.remaining_allocated_bytes, 0);
    assert!(real.within_budget);
    assert_eq!(
        mgr.status(&RustCacheStatusRequest::default(), &[], None)
            .unwrap()
            .total_allocated_bytes,
        0
    );
}

#[test]
fn compiler_store_enforces_exact_metadata_and_evicted_shared_blob_budgets() {
    let (_tmp, state) = make_disposable_state_dir();
    let proj = ProjectId::parse("exact-budget").unwrap();
    let scope = CacheNamespaceScope::new(
        TrustBoundaryId::parse("local-trusted").unwrap(),
        proj,
        format!("sha256:{}", "c".repeat(64)),
        "1.100.1-x86_64-unknown-linux-gnu",
    );
    let producer = TrustedProducerContext::new("p", "exact");

    // 1. 10,200-byte dep-info template under a 12,288-byte budget MUST fail (never commit 20,480 B).
    let cap_12k = Arc::new(
        RustCacheStoreManager::open(
            &state,
            RustCacheBudgetConfig {
                global_max_bytes: Some(12_288),
                default_per_project_max_bytes: Some(12_288),
                ..RustCacheBudgetConfig::default()
            },
        )
        .unwrap(),
    );
    let backend1 = MediatedRustcCacheBackend::open_with_governance(&state, cap_12k.clone()).unwrap();
    let (_pk, _ak, mut big_meta) = make_action_input("big-depinfo", vec![0xaa; 2048]);
    big_meta.dep_info_template = "x".repeat(10_200);
    let err = backend1.store_action(&scope, &producer, big_meta).unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceLimitExceeded);
    assert_eq!(
        cap_12k
            .status(&RustCacheStatusRequest::default(), &[], None)
            .unwrap()
            .total_allocated_bytes,
        0
    );

    // 2. Reusing a 4,096-byte blob when reservation evicts the first action + blob under an
    //    8,192-byte cap MUST refuse (never commit 12,288 B under an 8,192 B cap!).
    let cap_gen = Arc::new(RustCacheStoreManager::open(&state, RustCacheBudgetConfig::default()).unwrap());
    let seed_backend = MediatedRustcCacheBackend::open_with_governance(&state, cap_gen).unwrap();
    let shared = vec![0x55; 4096];
    let (_pk1, _ak1, in1) = make_action_input("first", shared.clone());
    seed_backend.store_action(&scope, &producer, in1).unwrap();

    let cap_8k = Arc::new(
        RustCacheStoreManager::open(
            &state,
            RustCacheBudgetConfig {
                global_max_bytes: Some(8192),
                default_per_project_max_bytes: Some(8192),
                ..RustCacheBudgetConfig::default()
            },
        )
        .unwrap(),
    );
    let backend2 = MediatedRustcCacheBackend::open_with_governance(&state, cap_8k.clone()).unwrap();
    let (_pk2, _ak2, in2) = make_action_input("second", shared);
    let err2 = backend2.store_action(&scope, &producer, in2).unwrap_err();
    assert_eq!(err2.code, ErrorCode::ResourceLimitExceeded);
    assert!(
        cap_8k
            .status(&RustCacheStatusRequest::default(), &[], None)
            .unwrap()
            .total_allocated_bytes
            <= 8192
    );
}

#[test]
fn mixed_namespace_preserves_valid_action_payload_integrity_corrupt_budgets_disabled_and_wire_bounds() {
    let (_tmp, state) = make_disposable_state_dir();
    let mgr = Arc::new(RustCacheStoreManager::open(&state, RustCacheBudgetConfig::default()).unwrap());

    // 1. Mixed compiler namespace: 1 valid action + 1 corrupt sibling -> `corrupt-and-incomplete`
    //    removes ONLY the corrupt sibling and preserves the valid action!
    let scope = CacheNamespaceScope::new(
        TrustBoundaryId::parse("local-trusted").unwrap(),
        ProjectId::parse("mixed-app").unwrap(),
        format!("sha256:{}", "d".repeat(64)),
        "1.100.1-x86_64-unknown-linux-gnu",
    );
    let backend = MediatedRustcCacheBackend::open_with_governance(&state, mgr.clone()).unwrap();
    let (pk_v, ak_v, in_v) = make_action_input("valid", vec![0x33; 4096]);
    backend
        .store_action(&scope, &TrustedProducerContext::new("p", "m"), in_v)
        .unwrap();
    let bad_sibling = backend
        .namespace_dir(&scope)
        .join("actions")
        .join(format!("{}.json", "f".repeat(64)));
    fs::write(&bad_sibling, b"corrupt-json").unwrap();
    let mixed_gc = mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_mixed").unwrap(),
                mode: RustCacheCleanupMode::CorruptAndIncomplete,
                store: Some(RustCacheStoreKind::CompilerCache),
                project_id: None,
                entry_id: None,
                target_free_bytes: None,
                dry_run: false,
            },
            &[],
        )
        .unwrap();
    assert!(mixed_gc.reclaimed_allocated_bytes > 0);
    assert!(!bad_sibling.exists());
    assert!(
        matches!(backend.fetch_action(&scope, &pk_v, &ak_v), FetchResult::Hit(_)),
        "valid action in mixed namespace must be preserved when cleaning corrupt sibling"
    );

    // 2. Payload integrity: tampering with a vendored dep file or warm seed artifact makes status
    //    mark BOTH as Corrupt so `corrupt-and-incomplete` reclaims them!
    let dep_id = "rdep_4444444444444444";
    let dep_dir = write_fake_dep_bundle(&state, dep_id, "tamper-app", RUST_DEP_BUNDLE_SCHEMA_VERSION, 4096);
    fs::set_permissions(dep_dir.join("readonly/vendor"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(
        dep_dir.join("readonly/vendor/crate.bin"),
        fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    fs::write(dep_dir.join("readonly/vendor/crate.bin"), b"tampered!").unwrap();
    fs::set_permissions(
        dep_dir.join("readonly/vendor/crate.bin"),
        fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    fs::set_permissions(dep_dir.join("readonly/vendor"), fs::Permissions::from_mode(0o500)).unwrap();

    let seed_id = "rseed_44444444444444444444444444444444";
    let seed_dir = write_fake_warm_seed(&state, seed_id, "tamper-app", RUST_WARM_SEED_SCHEMA_VERSION, 4096);
    fs::write(seed_dir.join("payload/data/cargo-target/artifact.bin"), b"tampered!").unwrap();

    let st_tamper = mgr
        .status(&RustCacheStatusRequest::default(), &[], None)
        .unwrap();
    assert_eq!(
        st_tamper
            .stores
            .iter()
            .find(|s| s.store == RustCacheStoreKind::Dependencies)
            .unwrap()
            .corrupt_entry_count,
        1
    );
    assert_eq!(
        st_tamper
            .stores
            .iter()
            .find(|s| s.store == RustCacheStoreKind::WarmSeeds)
            .unwrap()
            .corrupt_entry_count,
        1
    );
    let reclaim_tamper = mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_reclaim_tamper").unwrap(),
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
    assert_eq!(reclaim_tamper.reclaimed_entries.len(), 2);
    assert!(!dep_dir.exists());
    assert!(!seed_dir.exists());

    // 3. Disabled compiler cache lookup returns `FetchResult::Bypassed("cache_store_disabled")`
    //    and records bypass telemetry ONCE!
    let mut dis_cfg = RustCacheBudgetConfig::default();
    dis_cfg.disabled_stores.insert(RustCacheStoreKind::CompilerCache);
    let dis_mgr = Arc::new(RustCacheStoreManager::open(&state, dis_cfg).unwrap());
    let dis_backend = MediatedRustcCacheBackend::open_with_governance(&state, dis_mgr.clone()).unwrap();
    assert_eq!(
        dis_backend.lookup_manifest(&scope, &pk_v),
        FetchResult::Bypassed("cache_store_disabled".to_string())
    );
    let dis_status = dis_mgr
        .status(&RustCacheStatusRequest::default(), &[], None)
        .unwrap();
    assert_eq!(dis_status.reuse_summary.budget_bypasses, 1);
    assert_eq!(
        dis_status.reuse_summary.fallback_reasons.get("cache_store_disabled"),
        Some(&1)
    );

    // 4. Corrupt persisted `budgets.json` MUST fail closed (never silently fall back to defaults).
    fs::write(state.join("rust-cache-meta/budgets.json"), b"{corrupt").unwrap();
    let open_err = RustCacheStoreManager::open_with_persisted_budgets(&state).unwrap_err();
    assert_eq!(open_err.code, ErrorCode::Conflict);
    let _ = fs::remove_file(state.join("rust-cache-meta/budgets.json"));

    // 5. Bounded wire payload: 2,500 entries MUST fit inside `Frame::control_json` (< 256 KiB)!
    let (_tmp_big, state_big) = make_disposable_state_dir();
    let bundles_big = state_big.join("rust-deps/bundles");
    fs::create_dir_all(&bundles_big).unwrap();
    fs::set_permissions(state_big.join("rust-deps"), fs::Permissions::from_mode(0o700)).unwrap();
    fs::set_permissions(&bundles_big, fs::Permissions::from_mode(0o700)).unwrap();
    for i in 0..2500u32 {
        let d = bundles_big.join(format!("rdep_{i:016x}"));
        fs::create_dir_all(&d).unwrap();
    }
    let big_mgr = RustCacheStoreManager::open(&state_big, RustCacheBudgetConfig::default()).unwrap();
    let big_report = big_mgr
        .status(&RustCacheStatusRequest::default(), &[], None)
        .unwrap();
    assert!(big_report.details_truncated);
    assert_eq!(big_report.stores[0].entry_count, 2500);
    assert!(big_report.stores[0].entries_truncated);
    assert!(big_report.stores[0].omitted_entry_count > 0);
    let env = ResponseEnvelope {
        request_id: 1,
        outcome: ResponseOutcome::Ok {
            response: Response::RustCacheStatus(Box::new(big_report)),
        },
    };
    Frame::control_json(&env).expect("bounded status report MUST always fit in a protocol frame");

    let big_gc = big_mgr
        .cleanup(
            &RustCacheCleanupRequest {
                operation_id: OperationId::parse("op_big_gc").unwrap(),
                mode: RustCacheCleanupMode::AllInactive,
                store: Some(RustCacheStoreKind::Dependencies),
                project_id: None,
                entry_id: None,
                target_free_bytes: None,
                dry_run: true,
            },
            &[],
        )
        .unwrap();
    assert_eq!(big_gc.reclaimed_entry_count, 2500);
    assert!(big_gc.details_truncated);
    // Dry-run MUST NOT create lock files in `leases/`.
    let lock_count = fs::read_dir(state_big.join("rust-cache-meta/leases"))
        .unwrap()
        .count();
    assert_eq!(lock_count, 0, "dry-run must not create permanent .lock files");
    let gc_env = ResponseEnvelope {
        request_id: 2,
        outcome: ResponseOutcome::Ok {
            response: Response::RustCacheCleanup(big_gc),
        },
    };
    Frame::control_json(&gc_env).expect("bounded cleanup response MUST always fit in a protocol frame");
}

#[test]
fn unreadable_ownership_pins_older_version_seeds_authenticated_scope_lock_gc_and_dup_blob_dedup() {
    // 1. Unreadable ownership state MUST protect VersionMismatch retained seeds and dep bundles!
    {
        let (_tmp, state) = make_disposable_state_dir();
        let seed_id = "rseed_55555555555555555555555555555555";
        let dep_id = "rdep_5555555555555555";
        write_fake_warm_seed(&state, seed_id, "v1-app", RUST_WARM_SEED_SCHEMA_VERSION, 8192);
        write_fake_dep_bundle(&state, dep_id, "v1-app", RUST_DEP_BUNDLE_SCHEMA_VERSION, 8192);

        let env_dir = state.join("envs/env_5555555555555555");
        fs::create_dir_all(&env_dir).unwrap();
        fs::write(env_dir.join(".mitibox-profile.json"), b"{corrupt").unwrap();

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
        let st = mgr_v2
            .status(&RustCacheStatusRequest::default(), &[], None)
            .unwrap();
        assert_eq!(
            st.pinned_allocated_bytes, st.total_allocated_bytes,
            "unreadable ownership must pin ALL retained v1 entries regardless of schema version"
        );
        let gc = mgr_v2
            .cleanup(
                &RustCacheCleanupRequest {
                    operation_id: OperationId::parse("op_v2_unreadable").unwrap(),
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
        assert!(gc.reclaimed_entries.is_empty());
        assert!(state.join("rust-warm-seeds/seeds").join(seed_id).exists());
        assert!(state.join("rust-deps/bundles").join(dep_id).exists());
    }

    // 2. Misplaced sibling from project B inside project A's namespace MUST NOT spoof scope or
    //    allow a project-B filtered targeted cleanup to delete project A's valid action!
    {
        let (_tmp, state) = make_disposable_state_dir();
        let proj_a = ProjectId::parse("proj-a").unwrap();
        let proj_b = ProjectId::parse("proj-b").unwrap();
        let boundary = TrustBoundaryId::parse("local-trusted").unwrap();
        let scope_a = CacheNamespaceScope::new(
            boundary.clone(),
            proj_a.clone(),
            format!("sha256:{}", "a".repeat(64)),
            "1.100.1-x86_64-unknown-linux-gnu",
        );
        let scope_b = CacheNamespaceScope::new(
            boundary,
            proj_b.clone(),
            format!("sha256:{}", "a".repeat(64)),
            "1.100.1-x86_64-unknown-linux-gnu",
        );
        let mgr = Arc::new(RustCacheStoreManager::open(&state, RustCacheBudgetConfig::default()).unwrap());
        let backend = MediatedRustcCacheBackend::open_with_governance(&state, mgr.clone()).unwrap();
        let producer = TrustedProducerContext::new("p", "spoof");
        let (pk_a, ak_a, in_a) = make_action_input("a-work", vec![0x11; 4096]);
        let (_pk_b, ak_b, in_b) = make_action_input("b-work", vec![0x22; 4096]);
        backend.store_action(&scope_a, &producer, in_a).unwrap();
        backend.store_action(&scope_b, &producer, in_b).unwrap();

        // Copy project B's signed action JSON into project A's actions dir with a filename sorting
        // FIRST (`0000...json`) so it is scanned before project A's real action!
        let b_action_bytes = fs::read(
            backend
                .namespace_dir(&scope_b)
                .join("actions")
                .join(format!("{ak_b}.json")),
        )
        .unwrap();
        let misplaced_path = backend
            .namespace_dir(&scope_a)
            .join("actions")
            .join(format!("{}.json", "0".repeat(64)));
        fs::write(&misplaced_path, &b_action_bytes).unwrap();

        let ns_a = scope_a.namespace_id();
        let st = mgr
            .status(&RustCacheStatusRequest::default(), &[], None)
            .unwrap();
        let cc_st = st
            .stores
            .iter()
            .find(|s| s.store == RustCacheStoreKind::CompilerCache)
            .unwrap();
        let ns_a_entry = cc_st.entries.iter().find(|e| e.entry_id == ns_a).unwrap();
        assert_eq!(
            ns_a_entry.project_id,
            Some(proj_a),
            "misplaced project B sibling must NEVER overwrite project A's authenticated namespace scope"
        );

        let gc_b = mgr
            .cleanup(
                &RustCacheCleanupRequest {
                    operation_id: OperationId::parse("op_spoof_b").unwrap(),
                    mode: RustCacheCleanupMode::Targeted,
                    store: Some(RustCacheStoreKind::CompilerCache),
                    project_id: Some(proj_b),
                    entry_id: Some(format!("{ns_a}:{ak_a}")),
                    target_free_bytes: None,
                    dry_run: false,
                },
                &[],
            )
            .unwrap();
        assert!(gc_b.reclaimed_entries.is_empty());
        assert!(
            matches!(backend.fetch_action(&scope_a, &pk_a, &ak_a), FetchResult::Hit(_)),
            "project B cleanup must NEVER delete project A's valid action"
        );
    }

    // 3. Normal reservations & automatic eviction MUST reap abandoned `.lock` files so `leases/`
    //    stays bounded O(1) across repeated writes under a tight budget!
    {
        let (_tmp, state) = make_disposable_state_dir();
        let mgr = Arc::new(
            RustCacheStoreManager::open(
                &state,
                RustCacheBudgetConfig {
                    global_max_bytes: Some(12_288),
                    default_per_project_max_bytes: Some(12_288),
                    ..RustCacheBudgetConfig::default()
                },
            )
            .unwrap(),
        );
        let backend = MediatedRustcCacheBackend::open_with_governance(&state, mgr.clone()).unwrap();
        let scope = CacheNamespaceScope::new(
            TrustBoundaryId::parse("local-trusted").unwrap(),
            ProjectId::parse("lock-gc-app").unwrap(),
            format!("sha256:{}", "e".repeat(64)),
            "1.100.1-x86_64-unknown-linux-gnu",
        );
        let producer = TrustedProducerContext::new("p", "lock-gc");
        let leases_dir = state.join("rust-cache-meta/leases");

        for i in 1..=8u32 {
            let (_pk, _ak, inp) = make_action_input(&format!("iter-{i}"), vec![i as u8; 2048]);
            backend.store_action(&scope, &producer, inp).unwrap();
            let count = fs::read_dir(&leases_dir).unwrap().count();
            assert!(
                count <= 2,
                "leases dir must stay O(1) bounded after write {i}, found {count} files"
            );
        }
    }

    // 4. Deduplicate artifact digests within an action: dry-run and real fine-grained eviction
    //    MUST select the exact same actions and credit each blob once!
    {
        let (_tmp, state) = make_disposable_state_dir();
        let mgr = Arc::new(RustCacheStoreManager::open(&state, RustCacheBudgetConfig::default()).unwrap());
        let backend = MediatedRustcCacheBackend::open_with_governance(&state, mgr.clone()).unwrap();
        let scope = CacheNamespaceScope::new(
            TrustBoundaryId::parse("local-trusted").unwrap(),
            ProjectId::parse("dup-blob-app").unwrap(),
            format!("sha256:{}", "f".repeat(64)),
            "1.100.1-x86_64-unknown-linux-gnu",
        );
        let producer = TrustedProducerContext::new("p", "dup-blob");

        // Action 1 has TWO artifact filenames referencing the EXACT SAME 4,096-byte blob!
        let blob1 = vec![0x91; 4096];
        let sha1 = sha256_hex(&blob1);
        let ak1 = sha256_hex(b"dup-ak-1");
        let in1 = StoreActionInput {
            primary_key: sha256_hex(b"dup-pk-1"),
            action_key: ak1.clone(),
            file_deps: Vec::new(),
            env_deps: Vec::new(),
            artifacts: vec![
                WireArtifactPayload {
                    filename: "libfirst.rlib".to_string(),
                    sha256: sha1.clone(),
                    executable: false,
                    bytes: blob1.clone(),
                },
                WireArtifactPayload {
                    filename: "libsecond.rlib".to_string(),
                    sha256: sha1,
                    executable: false,
                    bytes: blob1,
                },
            ],
            dep_info_filename: "libfirst.d".to_string(),
            dep_info_template: "out: src/lib.rs\n".to_string(),
            stdout: Vec::new(),
            stderr_template: Vec::new(),
        };
        let (_pk2, ak2, in2) = make_action_input("dup-2", vec![0x92; 4096]);
        backend.store_action(&scope, &producer, in1).unwrap();
        backend.store_action(&scope, &producer, in2).unwrap();

        let ns_id = scope.namespace_id();
        mgr.touch_entry_at(RustCacheStoreKind::CompilerCache, &format!("{ns_id}:{ak1}"), 100)
            .unwrap();
        mgr.touch_entry_at(RustCacheStoreKind::CompilerCache, &format!("{ns_id}:{ak2}"), 200)
            .unwrap();

        // Request 12,288 B freed: action 1 alone is only 8,192 B (1 action + 1 unique blob), so
        // BOTH dry-run and real cleanup must select BOTH actions (not 1 in dry-run vs 2 in real)!
        let dry = mgr
            .cleanup(
                &RustCacheCleanupRequest {
                    operation_id: OperationId::parse("op_dup_dry").unwrap(),
                    mode: RustCacheCleanupMode::InactiveOverBudget,
                    store: Some(RustCacheStoreKind::CompilerCache),
                    project_id: None,
                    entry_id: None,
                    target_free_bytes: Some(12_288),
                    dry_run: true,
                },
                &[],
            )
            .unwrap();
        let real = mgr
            .cleanup(
                &RustCacheCleanupRequest {
                    operation_id: OperationId::parse("op_dup_real").unwrap(),
                    mode: RustCacheCleanupMode::InactiveOverBudget,
                    store: Some(RustCacheStoreKind::CompilerCache),
                    project_id: None,
                    entry_id: None,
                    target_free_bytes: Some(12_288),
                    dry_run: false,
                },
                &[],
            )
            .unwrap();
        assert_eq!(dry.reclaimed_entry_count, 2);
        assert_eq!(real.reclaimed_entry_count, dry.reclaimed_entry_count);
        assert_eq!(real.reclaimed_allocated_bytes, dry.reclaimed_allocated_bytes);
        assert_eq!(real.remaining_allocated_bytes, dry.remaining_allocated_bytes);
    }

    // 5. `reserve_up_to_budget` caps in-progress warm-seed build reservation strictly to remaining
    //    shared headroom and refuses when remaining headroom is below `min_bytes`.
    {
        let (_tmp, state) = make_disposable_state_dir();
        let proj = ProjectId::parse("bound-build").unwrap();
        let mgr = RustCacheStoreManager::open(
            &state,
            RustCacheBudgetConfig {
                global_max_bytes: Some(64 * 1024),
                default_per_project_max_bytes: Some(32 * 1024),
                ..RustCacheBudgetConfig::default()
            },
        )
        .unwrap();
        let res = mgr
            .reserve_up_to_budget(
                RustCacheStoreKind::WarmSeeds,
                Some(&proj),
                8 * 1024,
                512 * 1024 * 1024, // 512 MiB desired environment disk limit
                "warm_seed_build_quota",
                &[],
            )
            .unwrap();
        assert_eq!(
            res.reserved_bytes(),
            32 * 1024,
            "in-progress warm build reservation must be capped by project/global shared headroom"
        );
        // Second concurrent builder sees 0 headroom and is refused immediately before writing!
        let err = mgr
            .reserve_up_to_budget(
                RustCacheStoreKind::WarmSeeds,
                Some(&proj),
                8 * 1024,
                64 * 1024,
                "warm_seed_build_quota_2",
                &[],
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ResourceLimitExceeded);
        drop(res);
    }
}

#[test]
fn warm_seed_cross_scope_reservation_reuse_protection_and_hardlink_budget() {
    // 1. Cross-scope `reserve_up_to_budget`: with 1 MiB global limit, 32 KiB per-project limit,
    //    and 16 KiB existing seed in another project, requesting 512 MiB desired for `proj-small`
    //    MUST grant 32 KiB WITHOUT evicting `other-project`'s 16 KiB seed (1,008 KiB already free).
    {
        let (_tmp, state) = make_disposable_state_dir();
        let mgr = RustCacheStoreManager::open(
            &state,
            RustCacheBudgetConfig {
                global_max_bytes: Some(1024 * 1024),
                default_per_project_max_bytes: Some(32 * 1024),
                ..RustCacheBudgetConfig::default()
            },
        )
        .unwrap();
        let other_seed = write_fake_warm_seed(
            &state,
            "rseed_71111111111111111111111111111111",
            "other-project",
            RUST_WARM_SEED_SCHEMA_VERSION,
            8192,
        );
        assert!(other_seed.exists());

        let proj_small = ProjectId::parse("proj-small").unwrap();
        let res = mgr
            .reserve_up_to_budget(
                RustCacheStoreKind::WarmSeeds,
                Some(&proj_small),
                8 * 1024,
                512 * 1024 * 1024,
                "warm_seed_build_quota",
                &[],
            )
            .unwrap();
        assert_eq!(res.reserved_bytes(), 32 * 1024);
        assert!(
            other_seed.exists(),
            "global eviction must NOT remove another project's seed when project ceiling already caps reservation"
        );
        drop(res);

        // Also verify impossible per-project headroom (due to a pinned entry) fails cleanly
        // without evicting unrelated entries in other projects!
        let pinned_seed_id = "rseed_72222222222222222222222222222222";
        let pinned_seed = write_fake_warm_seed(
            &state,
            pinned_seed_id,
            "proj-pinned",
            RUST_WARM_SEED_SCHEMA_VERSION,
            20 * 1024,
        );
        let _pin = mgr
            .acquire_lease(
                RustCacheStoreKind::WarmSeeds,
                pinned_seed_id,
                LeaseHolderKind::ActiveReader,
                "proj-pinned",
            )
            .unwrap();
        let proj_pinned = ProjectId::parse("proj-pinned").unwrap();
        let err = mgr
            .reserve_up_to_budget(
                RustCacheStoreKind::WarmSeeds,
                Some(&proj_pinned),
                16 * 1024,
                512 * 1024 * 1024,
                "warm_seed_build_quota",
                &[],
            )
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::ResourceLimitExceeded);
        assert!(pinned_seed.exists());
        assert!(
            other_seed.exists(),
            "impossible project reservation must not evict other projects' entries"
        );
    }

    // 2. Existing reusable seed check & lease protection before requesting build quota.
    {
        let (_tmp, state) = make_disposable_state_dir();
        let proj = ProjectId::parse("warm-project").unwrap();
        let boundary = TrustBoundaryId::parse("local-trusted").unwrap();
        let mgr = RustCacheStoreManager::open(
            &state,
            RustCacheBudgetConfig {
                global_max_bytes: Some(1024 * 1024),
                default_per_project_max_bytes: Some(1024 * 1024),
                ..RustCacheBudgetConfig::default()
            },
        )
        .unwrap();
        let seed_id_str = "rseed_73333333333333333333333333333333";
        let seed_dir = write_fake_warm_seed(
            &state,
            seed_id_str,
            "warm-project",
            RUST_WARM_SEED_SCHEMA_VERSION,
            8192,
        );
        let seed_id = RustWarmSeedId::parse(seed_id_str).unwrap();
        let seed_alloc = measure_disk_allocation(&seed_dir).unwrap().allocated_bytes;

        let reused =
            try_reuse_existing_warm_seed(&state, &mgr, &seed_id, &proj, &boundary).unwrap();
        let (manifest, reused_dir, reuse_lease) = reused.expect("valid seed must be reused");
        assert_eq!(manifest.seed_id, seed_id);
        assert_eq!(reused_dir, seed_dir);
        assert!(seed_dir.exists());

        // While the reuse lease is active, even a concurrent full-budget reservation must NOT
        // evict the reused seed; it can only claim the remaining headroom.
        let concurrent_res = mgr
            .reserve_up_to_budget(
                RustCacheStoreKind::WarmSeeds,
                Some(&proj),
                32 * 1024,
                512 * 1024 * 1024,
                "warm_seed_build_quota",
                &[],
            )
            .unwrap();
        assert!(seed_dir.exists(), "active reuse lease must protect existing seed");
        assert_eq!(
            concurrent_res.reserved_bytes(),
            (1024 * 1024u64).saturating_sub(seed_alloc)
        );
        drop(concurrent_res);
        drop(reuse_lease);
    }

    // 3. Hardlink-breaking during warm-seed sealing MUST reserve the additional blocks BEFORE
    //    copying any extra link (reproducing the 700 KiB Cargo binary + hardlink case).
    {
        let (_tmp, state) = make_disposable_state_dir();
        let proj = ProjectId::parse("hardlink-project").unwrap();
        let mgr_1m = RustCacheStoreManager::open(
            &state,
            RustCacheBudgetConfig {
                global_max_bytes: Some(1024 * 1024),
                default_per_project_max_bytes: Some(1024 * 1024),
                ..RustCacheBudgetConfig::default()
            },
        )
        .unwrap();

        let pre_res = mgr_1m
            .reserve_up_to_budget(
                RustCacheStoreKind::WarmSeeds,
                Some(&proj),
                32 * 1024,
                512 * 1024 * 1024,
                "warm_seed_build_quota",
                &[],
            )
            .unwrap();
        assert_eq!(pre_res.reserved_bytes(), 1024 * 1024);

        let build_name = ".build-hardlink-fixture";
        let build_root = state.join("rust-warm-seeds/seeds").join(build_name);
        let backing = build_root.join("backing");
        let tgt = backing.join("data/cargo-target");
        fs::create_dir_all(tgt.join("debug/deps")).unwrap();
        fs::create_dir_all(backing.join("project")).unwrap();
        fs::write(backing.join("project/Cargo.toml"), b"[package]\n").unwrap();
        let bin_a = tgt.join("debug/deps/app-abcd");
        let bin_b = tgt.join("debug/app");
        fs::write(&bin_a, vec![0x44u8; 700 * 1024]).unwrap();
        fs::hard_link(&bin_a, &bin_b).unwrap();

        let alloc_before = measure_disk_allocation(&build_root).unwrap().allocated_bytes;
        assert!(alloc_before <= 1024 * 1024);
        assert_eq!(fs::symlink_metadata(&bin_a).unwrap().nlink(), 2);

        // Under 1 MiB budget, breaking the 700 KiB hardlink would expand to ~1.4 MiB -> MUST
        // refuse BEFORE writing a single extra copy!
        let mut res_opt = Some(pre_res);
        let err = break_internal_target_hardlinks_with_budget(
            &tgt,
            &build_root,
            &mgr_1m,
            &proj,
            Some(build_name),
            &mut res_opt,
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::ResourceLimitExceeded);
        let alloc_after_refusal = measure_disk_allocation(&build_root).unwrap().allocated_bytes;
        assert_eq!(
            alloc_after_refusal, alloc_before,
            "hardlink-break refusal must NOT copy any bytes before budget reservation succeeds"
        );
        assert!(alloc_after_refusal <= 1024 * 1024);
        assert_eq!(fs::symlink_metadata(&bin_a).unwrap().nlink(), 2);

        // Under a 2 MiB budget, re-reserving succeeds BEFORE copying and both files become
        // independent (`nlink == 1`) strictly within the updated reservation!
        let mgr_2m = RustCacheStoreManager::open(
            &state,
            RustCacheBudgetConfig {
                global_max_bytes: Some(2 * 1024 * 1024),
                default_per_project_max_bytes: Some(2 * 1024 * 1024),
                ..RustCacheBudgetConfig::default()
            },
        )
        .unwrap();
        let initial_1m = mgr_2m
            .reserve_budget_excluding(
                RustCacheStoreKind::WarmSeeds,
                Some(&proj),
                1024 * 1024,
                "warm_seed_build_quota",
                &[],
                Some(build_name),
            )
            .unwrap();
        let mut res_2m = Some(initial_1m);
        break_internal_target_hardlinks_with_budget(
            &tgt,
            &build_root,
            &mgr_2m,
            &proj,
            Some(build_name),
            &mut res_2m,
        )
        .unwrap();
        let alloc_after_ok = measure_disk_allocation(&build_root).unwrap().allocated_bytes;
        let updated_res = res_2m.expect("updated reservation must be held after hardlink break");
        assert!(
            updated_res.reserved_bytes() >= alloc_after_ok,
            "reservation ({}) must cover actual post-break allocation ({})",
            updated_res.reserved_bytes(),
            alloc_after_ok
        );
        assert!(alloc_after_ok <= 2 * 1024 * 1024);
        assert_eq!(fs::symlink_metadata(&bin_a).unwrap().nlink(), 1);
        assert_eq!(fs::symlink_metadata(&bin_b).unwrap().nlink(), 1);
        assert_ne!(
            fs::symlink_metadata(&bin_a).unwrap().ino(),
            fs::symlink_metadata(&bin_b).unwrap().ino()
        );
        drop(updated_res);
        remove_readonly_tree(&build_root).unwrap();
    }
}
