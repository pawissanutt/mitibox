use super::*;
use crate::rust_forge;
use mitibox_protocol::{
    OperationId, RustCacheBudgetConfig, RustCacheCleanupMode, RustCacheCleanupRequest,
    RustCacheStatusRequest, RustWarmSeedConfig,
};

const KIND: RustCacheStoreKind = RustCacheStoreKind::WarmSeeds;

fn fixture(state: &Path) -> (RustWarmSeedManifest, PathBuf, Vec<u8>) {
    let pins = rust_forge::pinned_report();
    let tc = RustToolchainRecord {
        toolchain: pins.toolchain.clone(),
        rustc_release: pins.rustc_release.clone(),
        rustc_commit_hash: pins.rustc_commit_hash.clone(),
        cargo_version: pins.cargo_version.clone(),
        target: pins.target.clone(),
    };
    let (mut m, cargo, archive) = tests::make_synthetic_seed(
        state,
        "demo",
        "local-trusted",
        &RustDepBundleId::parse("rdep_0123456789abcdef").unwrap(),
        &format!("sha256:{}", "2".repeat(64)),
        &tc,
        RustWarmBuildSettings::default_for_target(&tc.target),
        true,
        None,
    );
    let id = derive_seed_id(
        &m.project_id,
        &m.trust_boundary,
        &m.base_snapshot_digest,
        &m.dep_bundle_id,
        &m.image_digest,
        &tc,
        &forge::settings_key(&m.build_settings_sha256, &pins),
    );
    assert_ne!(m.seed_id, id);
    m.seed_id = id;
    m.forge = Some(Box::new(pins));
    let mut config = hash_and_audit_seed_tree(&cargo.join("payload/project"), "project", true).unwrap();
    forge::config_only(&mut config);
    remove_readonly_tree(&cargo).unwrap();
    let seed = warm_seed_dir_path(state, &m.seed_id);
    let data = seed.join("payload/data");
    let src = data.join("forge/store/v2");
    for dir in ["blobs", "units"] {
        fs::create_dir_all(src.join(dir)).unwrap();
        fs::write(src.join(dir).join("item"), b"compiled").unwrap();
    }
    fs::write(src.join("stats.log"), b"put").unwrap();
    let store = data.join(forge::STORE);
    let audit = forge::stage_store(&data, &data).unwrap();
    fs::remove_dir(data.join("forge")).unwrap();
    assert!(!store.join("v2/stats.log").exists());
    m.workspace_entries = config.workspace_entries;
    m.project_tree_sha256 = config.digest;
    m.target_tree_sha256 = audit.digest;
    m.tree_sha256 = combine_seed_tree_digest(&m.project_tree_sha256, &m.target_tree_sha256);
    m.total_files = audit.total_files;
    m.total_bytes = audit.total_bytes;
    m.allocated_bytes = measure_disk_allocation(&store).unwrap().allocated_bytes;
    write_file_atomic(&seed.join(SEED_MANIFEST_FILE), &serde_json::to_vec(&m).unwrap(), 0o400).unwrap();
    for path in [&data, &seed.join("payload"), &seed] {
        fs::set_permissions(path, fs::Permissions::from_mode(0o500)).unwrap();
    }
    (m, store, archive)
}

#[test]
fn nested_configuration_affects_forge_compatibility() {
    assert!(forge::is_config("member/.cargo/config.toml"));
    assert!(forge::is_config("member/rust-toolchain"));
    assert!(!forge::is_config("member/src/main.rs"));
}

#[test]
fn forge_identity_private_quota_and_opt_out() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let (m, store, archive) = fixture(&state);
    let tc = &m.toolchain;
    let image = VerifiedImageToolchain {
        toolchain: tc.toolchain.clone(),
        rustc_release: tc.rustc_release.clone(),
        rustc_commit_hash: tc.rustc_commit_hash.clone(),
        cargo_version: tc.cargo_version.clone(),
        installed_targets: vec![tc.target.clone()],
    };
    let policy = RustDependencyPolicy::with_allowed_projects(
        m.trust_boundary.clone(),
        [m.project_id.clone(), ProjectId::parse("other").unwrap()],
    );
    let caps = CowCapabilities::select_preferred("ext4".into(), false, None, false, None);
    let cfg = RustEnvironmentConfig {
        project_id: m.project_id.clone(),
        trust_boundary: m.trust_boundary.clone(),
        dep_bundle_id: Some(m.dep_bundle_id.clone()),
        toolchain: None,
        target: None,
        backend: RustBuildBackend::Forge,
        compiler_cache: RustCompilerCacheMode::Off,
        warm_seed: Some(Box::new(RustWarmSeedConfig {
            seed_id: m.seed_id.clone(),
            mode: RustWarmSeedMode::Require,
            expected_base_revision: None,
            expected_base_snapshot_digest: None,
            build_settings: Some(m.build_settings.clone()),
            require_cow_mechanism: None,
        })),
    };
    let snapshot = validate_ustar_snapshot(&archive, None, &SnapshotLimits::default()).unwrap();
    let check = |c: &RustEnvironmentConfig| {
        verify_rust_warm_seed_for_clone(
            &state,
            &policy,
            &m.image_digest,
            &image,
            &caps,
            c,
            &snapshot,
            &archive,
            "version = 4\n",
        )
    };
    cfg.validate().unwrap();
    assert!(
        matches!(check(&cfg).unwrap(), WarmSeedValidationOutcome::ForgeStore { store: path, .. } if path == store)
    );
    let mut other = cfg.clone();
    other.trust_boundary = TrustBoundaryId::parse("unrelated").unwrap();
    assert_eq!(check(&other).unwrap_err().details["reason"], "project_or_trust_boundary_denied");
    other = cfg.clone();
    other.project_id = ProjectId::parse("other").unwrap();
    assert_eq!(check(&other).unwrap_err().details["reason"], "project_or_trust_boundary_denied");
    other = cfg.clone();
    other.backend = RustBuildBackend::Cargo;
    assert_eq!(check(&other).unwrap_err().details["reason"], "seed_backend_mismatch");
    other.backend = RustBuildBackend::ForgeOrCargo;
    assert!(other.validate().is_err());
    other = cfg.clone();
    other.target = Some("wasm32-unknown-unknown".into());
    assert!(
        matches!(check(&other).unwrap(), WarmSeedValidationOutcome::Incompatible {reason, ..} if reason == "toolchain_or_image_mismatch")
    );
    other = cfg.clone();
    other.warm_seed.as_mut().unwrap().build_settings.as_mut().unwrap().rustflags =
        Some("-C opt-level=2".into());
    assert!(
        matches!(check(&other).unwrap(), WarmSeedValidationOutcome::Incompatible {reason, ..} if reason == "build_settings_mismatch")
    );
    let backing = tmp.path().join("backing");
    fs::create_dir_all(backing.join("data/cargo-target")).unwrap();
    let restore =
        |budget| rust_forge::restore(&backing, &store, &m, RustWarmSeedMode::Require, "ext4", budget);
    assert_eq!(restore(8192).unwrap_err().code, ErrorCode::ResourceLimitExceeded);
    assert!(!backing.join("data/forge").exists());
    let report = restore(1 << 20).unwrap();
    assert_eq!(report.seed_logical_bytes, 16);
    assert_eq!(report.clone_initial_allocated_bytes, m.allocated_bytes);
    assert!(report.cow_mechanism.is_none());
    assert_eq!(fs::read_dir(backing.join("data/cargo-target")).unwrap().count(), 0);
    fs::write(backing.join("data/forge/store/v2/blobs/item"), "edited").unwrap();
    assert_eq!(fs::read(store.join("v2/blobs/item")).unwrap(), b"compiled");
    let mgr = RustCacheStoreManager::open_with_persisted_budgets(&state).unwrap();
    let mut budgets = mgr.budgets();
    budgets.disabled_stores.insert(KIND);
    mgr.save_budgets(&budgets).unwrap();
    assert!(
        matches!(check(&cfg).unwrap(), WarmSeedValidationOutcome::Incompatible {reason, ..} if reason == "cache_store_disabled")
    );
    remove_readonly_tree(&state).unwrap();
}

#[test]
fn forge_cleanup_lease_restart_eviction_and_corruption() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let (m, store, _) = fixture(&state);
    let mgr = RustCacheStoreManager::open(&state, RustCacheBudgetConfig::default()).unwrap();
    let status = mgr.status(&RustCacheStatusRequest::default(), &[], None).unwrap();
    assert_eq!(status.total_allocated_bytes, status.reclaimable_allocated_bytes);
    assert!(status.reclaimable_allocated_bytes > m.allocated_bytes); // manifest too
    let lease = mgr.acquire_lease(KIND, m.seed_id.as_str(), LeaseHolderKind::ActiveClone, "demo").unwrap();
    let tiny = RustCacheBudgetConfig { global_max_bytes: Some(4096), ..Default::default() };
    mgr.set_budgets(tiny).unwrap();
    let restarted = RustCacheStoreManager::open_with_persisted_budgets(&state).unwrap();
    restarted.reconcile_on_startup(&[]).unwrap();
    let cleanup = |mode| {
        restarted
            .cleanup(
                &RustCacheCleanupRequest {
                    operation_id: OperationId::parse("op_forge_test").unwrap(),
                    mode,
                    store: Some(KIND),
                    project_id: Some(m.project_id.clone()),
                    entry_id: None,
                    target_free_bytes: None,
                    dry_run: false,
                },
                &[],
            )
            .unwrap()
    };
    assert!(cleanup(RustCacheCleanupMode::InactiveOverBudget).reclaimed_entries.is_empty());
    let env = state.join("envs/env_1111111111111111");
    fs::create_dir_all(&env).unwrap();
    fs::write(
        env.join(".mitibox-profile.json"),
        serde_json::to_vec(&serde_json::json!({
            "profile":"rust_shell", "rust": {"project_id":"demo", "trust_boundary":"local-trusted",
            "backend":"forge", "warm_seed":{"seed_id":m.seed_id}}
        }))
        .unwrap(),
    )
    .unwrap();
    let backing = env.join("backing");
    fs::create_dir_all(backing.join("data/cargo-target")).unwrap();
    rust_forge::restore(&backing, &store, &m, RustWarmSeedMode::Require, "ext4", 1 << 20).unwrap();
    drop(lease);
    restarted.reconcile_on_startup(&[]).unwrap();
    assert_eq!(cleanup(RustCacheCleanupMode::InactiveOverBudget).reclaimed_entries.len(), 1);
    assert!(!store.exists());
    let (_, store, _) = fixture(&state);
    let blob = store.join("v2/blobs/item");
    fs::set_permissions(&blob, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&blob, "tampered").unwrap();
    fs::set_permissions(&blob, fs::Permissions::from_mode(0o400)).unwrap();
    assert_eq!(
        verify_rust_warm_seed_integrity(&state, &m.seed_id).unwrap_err().details["reason"],
        "corrupt_warm_seed"
    );
    assert_eq!(cleanup(RustCacheCleanupMode::CorruptAndIncomplete).reclaimed_entries.len(), 1);
    fixture(&state);
    verify_rust_warm_seed_integrity(&state, &m.seed_id).unwrap();
    assert_eq!(fs::read(backing.join("data/forge/store/v2/blobs/item")).unwrap(), b"compiled");
    remove_readonly_tree(&state).unwrap();
}

#[test]
fn forge_summary_is_not_inferred_from_a_populated_store() {
    assert!(forge::build_report(b"Finished").is_err());
    let r = forge::build_report(b"forge: 1 unit from the store (8.0 kB copied; 0.0 s of rustc skipped), 1 compiled (1 added to the store)\n").unwrap();
    assert_eq!((r.hits, r.misses), (1, 1));
}
