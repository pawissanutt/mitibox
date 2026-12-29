use super::*;
use mitibox_protocol::RustCacheStoreKind::{CompilerCache, Dependencies, WarmSeeds};

const MIB: u64 = 1024 * 1024;

fn request() -> Request {
    Request {
        project_id: ProjectId::parse("demo").unwrap(),
        mode: Mode::Cold,
        environments: 2,
        writable_disk_mib: 64,
        seed_writable_disk_mib: 64,
        dependency_bytes: 2 * MIB,
        staging_bytes: Some(6 * MIB),
        scratch_free_bytes: Some(6 * MIB),
        quota_growth_bytes: Some(4 * MIB),
        seed_quota_bytes: None,
        seed_bytes: 0,
        reuse_seed: false,
        seed_build_bytes: None,
        retained_bytes: 0,
        private_growth_bytes: Some(3 * MIB),
        invalidation_bytes: Some(MIB),
        headroom_bytes: MIB,
    }
}

fn fixture() -> (tempfile::TempDir, RustCacheStoreManager) {
    let dir = tempfile::tempdir().unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let manager = RustCacheStoreManager::open(dir.path(), Default::default()).unwrap();
    (dir, manager)
}

#[test]
fn cold_then_retained_count_only_new_disk_but_charge_existing_private_usage() {
    let (_dir, m) = fixture();
    let mut r = request();
    let plan = |req: &Request| m.plan_storage(req, &[], 160, 32, Some(11 * MIB)).unwrap();
    let cold = plan(&r);
    assert_eq!(cold.verdict, StorageVerdict::Fits);
    assert_eq!(cold.peaks.dependency_staging_bytes, 8 * MIB);
    assert_eq!(cold.peaks.environments_bytes, 8 * MIB);
    assert_eq!(cold.peaks.peak_bytes, 10 * MIB);
    assert_eq!(cold.persistent_bytes, 50 * MIB);
    assert_eq!(cold.project.additional_bytes, 2 * MIB);
    r.mode = Mode::Retained;
    r.dependency_bytes = 0;
    r.staging_bytes = None;
    r.retained_bytes = 47 * MIB;
    let retained = plan(&r);
    assert_eq!(retained.peaks.peak_bytes, 8 * MIB);
    assert_eq!(retained.private_shortfall_bytes, MIB);
    assert_eq!(retained.verdict, StorageVerdict::Insufficient);
    assert!(retained.preset.is_none());
}

#[test]
fn store_copies_are_private_but_target_growth_is_not_inferred_from_a_full_copy() {
    let (_dir, m) = fixture();
    let mut r = request();
    r.mode = Mode::ForgeStore;
    r.seed_bytes = 5 * MIB;
    r.seed_build_bytes = Some(12 * MIB);
    r.seed_quota_bytes = Some(12 * MIB);
    r.quota_growth_bytes = Some(9 * MIB);
    let plan = |req: &Request| m.plan_storage(req, &[], 160, 0, Some(100 * MIB)).unwrap();
    let store = plan(&r);
    assert_eq!(store.peaks.environments_bytes, 23 * MIB);
    assert_eq!(store.peaks.peak_bytes, 25 * MIB);
    assert_eq!(store.project.additional_bytes, 14 * MIB + 65536);
    assert_eq!(store.private_peak_bytes, 9 * MIB);
    // The sealed allocation includes a manifest not copied into the environment.
    r.quota_growth_bytes = Some(5 * MIB - 4096);
    assert_eq!(plan(&r).private_peak_bytes, 5 * MIB - 4096);
    for mode in [Mode::CargoTarget, Mode::ForgeTarget] {
        r.mode = mode;
        r.quota_growth_bytes = Some(4 * MIB);
        r.private_growth_bytes = None;
        let lower = plan(&r);
        assert_eq!(lower.verdict, StorageVerdict::Uncertain);
        assert!(lower.preset.is_none());
        assert_eq!(lower.private_peak_bytes, 4 * MIB);
        r.private_growth_bytes = Some(3 * MIB);
        let target = plan(&r);
        assert_eq!(target.peaks.peak_bytes, 15 * MIB);
        assert_eq!(target.private_peak_bytes, 4 * MIB);
    }
    r.seed_build_bytes = None;
    assert_eq!(plan(&r).verdict, StorageVerdict::Uncertain);
    assert_eq!(plan(&r).warm_seeds.additional_bytes, 12 * MIB + 65536);
    r.seed_quota_bytes = None;
    assert_eq!(plan(&r).warm_seeds.additional_bytes, 5 * MIB);
    r.reuse_seed = true;
    assert_eq!(plan(&r).peaks.peak_bytes, 10 * MIB);
}

#[test]
fn effective_limits_and_reversible_minimums_respect_concurrent_host_capacity() {
    let (_dir, m) = fixture();
    let mut r = request();
    r.mode = Mode::CargoTarget;
    r.seed_bytes = 30 * MIB;
    r.seed_build_bytes = Some(60 * MIB);
    r.invalidation_bytes = Some(55 * MIB);
    r.seed_quota_bytes = Some(60 * MIB);
    r.quota_growth_bytes = Some(58 * MIB);
    let mut limits = m.budgets();
    limits
        .per_project_max_bytes
        .insert(r.project_id.clone(), MIB);
    m.set_budgets(limits.clone()).unwrap();
    let plan = |reserved| {
        m.plan_storage(&r, &[], 160, reserved, Some(200 * MIB))
            .unwrap()
    };
    let p = plan(0);
    assert_eq!(p.verdict, StorageVerdict::Insufficient);
    let preset = p.preset.unwrap();
    assert_eq!(preset.project_max_bytes, Some(62 * MIB + 65536));
    assert_eq!(preset.writable_disk_mib, Some(73));
    assert_eq!(preset.seed_writable_disk_mib, Some(75));
    assert_eq!(m.budgets(), limits);
    let mut selected = limits.clone();
    selected
        .per_project_max_bytes
        .insert(r.project_id.clone(), preset.project_max_bytes.unwrap());
    let mut resized = r.clone();
    resized.writable_disk_mib = preset.writable_disk_mib.unwrap();
    resized.seed_writable_disk_mib = preset.seed_writable_disk_mib.unwrap();
    m.set_budgets(selected).unwrap();
    let recheck = m
        .plan_storage(&resized, &[], 160, 0, Some(200 * MIB))
        .unwrap();
    assert_eq!(recheck.verdict, StorageVerdict::Fits);
    assert!(recheck.preset.is_none());
    m.set_budgets(limits.clone()).unwrap();
    assert_eq!(plan(0).project.limit_bytes, Some(MIB));
    assert!(plan(15).preset.is_none()); // two suggested starts need 146 MiB
    assert_eq!(plan(33).host_shortfall_mib, 1);
    limits.global_max_bytes = Some(40 * MIB);
    limits.per_store_max_bytes.insert(WarmSeeds, 50 * MIB);
    m.set_budgets(limits).unwrap();
    let blocked = plan(0);
    assert_eq!(blocked.global.shortfall_bytes, 22 * MIB + 65536);
    assert_eq!(blocked.warm_seeds.shortfall_bytes, 10 * MIB + 65536);
    assert!(blocked.preset.is_none());
}

#[test]
fn active_writers_and_pins_are_not_reaped_or_treated_as_free_space() {
    let (dir, m) = fixture();
    let r = request();
    let other = ProjectId::parse("other").unwrap();
    let _a = m
        .reserve_budget(Dependencies, Some(&r.project_id), MIB, "a", &[])
        .unwrap();
    let _b = m
        .reserve_budget(CompilerCache, Some(&other), 2 * MIB, "b", &[])
        .unwrap();
    let root = dir.path().join("rust-deps/bundles");
    let pinned = root.join(".staging-active");
    fs::create_dir_all(&pinned).unwrap();
    fs::write(pinned.join("part"), [7; 4096]).unwrap();
    let _pin = m
        .acquire_lease(
            Dependencies,
            ".staging-active",
            LeaseHolderKind::ActiveWriter,
            "demo",
        )
        .unwrap();
    let inactive = root.join(".staging-inactive");
    fs::create_dir(&inactive).unwrap();
    fs::write(inactive.join("part"), [1; 4096]).unwrap();
    let mut limits = m.budgets();
    limits.global_max_bytes = Some(5 * MIB);
    m.set_budgets(limits.clone()).unwrap();
    let before = m.status(&Default::default(), &[], None).unwrap();
    let p = m.plan_storage(&r, &[], 200, 0, Some(14 * MIB - 1)).unwrap();
    assert_eq!(p.disk_shortfall_bytes, Some(1));
    assert_eq!(p.global.reserved_bytes, 3 * MIB);
    assert_eq!(p.project.reserved_bytes, MIB);
    assert!(p.global.pinned_bytes > 0);
    assert_eq!(p.global.shortfall_bytes, before.total_allocated_bytes);
    assert!(p.preset.is_none());
    assert_eq!(before, m.status(&Default::default(), &[], None).unwrap());
    assert_eq!(m.budgets(), limits);
    assert!(inactive.join("part").exists());
}

#[test]
fn a_small_reflink_delta_can_exceed_quota_and_scratch_has_its_own_limit() {
    let (_dir, m) = fixture();
    let mut r = request();
    let plan = |r: &Request| m.plan_storage(r, &[], 200, 0, Some(20 * MIB)).unwrap();
    r.scratch_free_bytes = Some(6 * MIB - 1);
    assert_eq!(plan(&r).scratch_shortfall_bytes, Some(1));
    assert_eq!(plan(&r).verdict, StorageVerdict::Insufficient);
    r.scratch_free_bytes = None;
    assert_eq!(plan(&r).verdict, StorageVerdict::Uncertain);
    r.scratch_free_bytes = Some(6 * MIB);
    r.mode = Mode::CargoTarget;
    r.seed_bytes = 55 * MIB;
    r.reuse_seed = true;
    r.quota_growth_bytes = None;
    assert_eq!(plan(&r).verdict, StorageVerdict::Uncertain);
    r.quota_growth_bytes = Some(60 * MIB);
    let report = plan(&r);
    assert_eq!(report.disk_shortfall_bytes, Some(0));
    assert_eq!(report.private_shortfall_bytes, 10 * MIB);
    assert_eq!(report.verdict, StorageVerdict::Insufficient);
}

#[test]
fn missing_data_disabled_stores_and_impossible_inputs_never_pass() {
    let (_dir, m) = fixture();
    let mut r = request();
    let plan = |req: &Request| m.plan_storage(req, &[], 200, 0, Some(200 * MIB));
    assert_eq!(
        m.plan_storage(&r, &[], 200, 0, None).unwrap().verdict,
        StorageVerdict::Uncertain
    );
    r.staging_bytes = None;
    assert_eq!(plan(&r).unwrap().verdict, StorageVerdict::Uncertain);
    let mut limits = m.budgets();
    limits.disabled_stores.insert(Dependencies);
    m.set_budgets(limits).unwrap();
    assert_eq!(plan(&r).unwrap().verdict, StorageVerdict::Insufficient);
    r.dependency_bytes = 0;
    assert_eq!(plan(&r).unwrap().verdict, StorageVerdict::Insufficient);
    r.private_growth_bytes = Some(u64::MAX);
    assert_eq!(plan(&r).unwrap_err().code, ErrorCode::InvalidRequest);
    r = request();
    r.environments = 0;
    assert!(plan(&r).is_err());
    r = request();
    r.writable_disk_mib = 65537;
    assert!(plan(&r).is_err());
}
