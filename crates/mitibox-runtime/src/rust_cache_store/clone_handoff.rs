use super::*;

#[test]
fn eviction_rechecks_published_lowerdir_after_stale_scan() {
    let temp = tempfile::tempdir().unwrap();
    let state = temp.path().join("state");
    let manager = RustCacheStoreManager::open(&state, RustCacheBudgetConfig::default()).unwrap();
    let id = "rseed_0123456789abcdef";
    let seed = state.join("rust-warm-seeds/seeds").join(id);
    fs::create_dir_all(&seed).unwrap();
    // Pin protection also applies to a seed awaiting repair.
    fs::write(seed.join("seed.manifest.json"), "invalid").unwrap();
    let (mut entries, _, _) = manager.scan_all_entries(&[], false);
    assert!(entries.iter().any(|e| e.entry_id == id && !e.pinned));

    // Complete an entire clone between the cleanup scan and its exclusive lock.
    let lease = manager
        .acquire_lease(
            RustCacheStoreKind::WarmSeeds,
            id,
            LeaseHolderKind::ActiveClone,
            "demo",
        )
        .unwrap();
    let dir = state.join("envs/env_0123456789abcdef");
    fs::create_dir_all(&dir).unwrap();
    let marker = serde_json::json!({
        "profile": "rust_shell",
        "rust": {"project_id":"demo", "trust_boundary":"local-trusted", "backend":"forge"},
        "warm_seed_storage": {"seed_id": id}
    });
    fs::write(
        dir.join(".mitibox-profile.json"),
        serde_json::to_vec(&marker).unwrap(),
    )
    .unwrap();
    drop(lease);
    let result = manager.evict_to_free(&mut entries, 1, |e| e.entry_id == id, false);
    assert_eq!(result.skipped.len(), 1);
    assert!(seed.exists());
    fs::remove_dir_all(&dir).unwrap();
    let result = manager.evict_to_free(&mut entries, 1, |e| e.entry_id == id, false);
    assert_eq!(result.reclaimed.len(), 1);
    assert!(!seed.exists());
}
