use super::*;
use crate::{validate_ustar_snapshot, UstarBuilder};
use mitibox_protocol::{
    OperationId, SnapshotCleanupRequest, SnapshotCleanupResponse, SnapshotDigest,
    SnapshotProtection,
};
use std::os::unix::fs::{symlink, DirBuilderExt, PermissionsExt};

fn setup() -> (tempfile::TempDir, Store) {
    let temp = tempfile::tempdir().unwrap();
    fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
    for name in ["envs", "snapshots"] {
        fs::DirBuilder::new()
            .mode(0o700)
            .create(temp.path().join(name))
            .unwrap();
    }
    let store = Store::open(temp.path()).unwrap();
    (temp, store)
}

fn publish(store: &Store, content: &[u8]) -> SnapshotId {
    let mut tar = UstarBuilder::new();
    tar.add_file("main.rs", 0o644, content).unwrap();
    publish_bytes(store, tar.finish())
}

fn publish_bytes(store: &Store, bytes: Vec<u8>) -> SnapshotId {
    let valid = validate_ustar_snapshot(&bytes, None, &SnapshotLimits::default()).unwrap();
    let id = SnapshotId::parse(format!("snap_{}", &valid.digest.as_str()[7..39])).unwrap();
    let meta = valid.to_metadata(id.clone());
    for (suffix, data) in [
        ("ustar", bytes),
        ("meta.json", serde_json::to_vec(&meta).unwrap()),
    ] {
        let path = store.path(&id, suffix);
        fs::write(&path, data).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }
    id
}

fn cleanup(
    store: &Store,
    id: &SnapshotId,
    confirm: Option<SnapshotDigest>,
) -> Result<SnapshotCleanupResponse, ApiError> {
    let req = SnapshotCleanupRequest {
        operation_id: OperationId::parse("cleanup").unwrap(),
        snapshot_ids: vec![id.clone()],
        dry_run: confirm.is_none(),
        confirm,
    };
    match store.run(
        SnapshotPins::default(),
        SnapshotQuery::Cleanup(req),
        &SnapshotLimits::default(),
        |_| {},
    )? {
        Response::SnapshotCleanup(r) => Ok(r),
        _ => panic!(),
    }
}

#[test]
fn counts_only_the_confirmed_pairs_allocated_blocks_and_rejects_replacements() {
    let (_temp, store) = setup();
    let id = publish(&store, b"one");
    let other = publish(&store, b"two");
    let expected: u64 = ["ustar", "meta.json"]
        .iter()
        .map(|suffix| fs::metadata(store.path(&id, suffix)).unwrap().blocks() * 512)
        .sum();
    let preview = cleanup(&store, &id, None).unwrap();
    assert_eq!(preview.candidates, std::slice::from_ref(&id));
    assert_eq!(preview.freed_bytes, 0);
    let result = cleanup(&store, &id, preview.confirmation.clone()).unwrap();
    assert_eq!(result.deleted, std::slice::from_ref(&id));
    assert_eq!(result.freed_bytes, expected);
    assert_eq!(store.ids().unwrap(), BTreeSet::from([other.clone()]));
    store.published(&other).unwrap();
    publish(&store, b"one");
    assert_eq!(
        cleanup(&store, &id, preview.confirmation).unwrap_err().code,
        ErrorCode::Conflict
    );
    store.published(&id).unwrap();
}

#[test]
fn interrupted_import_can_only_resume_with_the_same_archive() {
    let (_temp, store) = setup();
    let id = publish(&store, b"source");
    let meta = store.published(&id).unwrap();
    fs::remove_file(store.path(&id, "meta.json")).unwrap();
    assert!(cleanup(&store, &id, None).unwrap().confirmation.is_none());
    assert!(!store.needs_archive(&meta).unwrap());
    fs::write(store.path(&id, "ustar"), b"foreign").unwrap();
    assert!(store.needs_archive(&meta).is_err());
    assert_eq!(fs::read(store.path(&id, "ustar")).unwrap(), b"foreign");
}

#[test]
fn interrupted_cleanup_is_visible_and_needs_fresh_confirmation_after_reopen() {
    for archive_left in [true, false] {
        let (temp, store) = setup();
        let id = publish(&store, b"source");
        let old = cleanup(&store, &id, None).unwrap();
        fs::rename(store.path(&id, "meta.json"), store.path(&id, "deleting")).unwrap();
        if !archive_left {
            fs::remove_file(store.path(&id, "ustar")).unwrap();
        }
        drop(store);
        let store = Store::open(temp.path()).unwrap();
        assert!(store.published(&id).is_err());
        assert!(cleanup(&store, &id, old.confirmation).is_err());
        let token = cleanup(&store, &id, None).unwrap().confirmation.unwrap();
        assert!(store.path(&id, "deleting").exists());
        cleanup(&store, &id, Some(token)).unwrap();
        assert!(store.ids().unwrap().is_empty());
    }
}

#[test]
fn seed_publication_is_serialized_and_protects_only_its_base() {
    use mitibox_protocol::{RustDepBundleId, RustWarmBuildSettings};
    let (temp, store) = setup();
    let other = publish(&store, b"different project");
    let token = cleanup(&store, &other, None).unwrap().confirmation.unwrap();
    drop(store); // Each daemon request closes its directory lock on return.
    let guard = crate::retention::seed_publish_guard(temp.path()).unwrap();
    let store = Store::open(temp.path()).unwrap();
    // Even after the build workspace disappears, the unpublished base stays pinned.
    assert_eq!(
        cleanup(&store, &other, Some(token)).unwrap_err().code,
        ErrorCode::Conflict
    );
    let tc = crate::RustToolchainRecord {
        toolchain: "1.100.1".into(),
        rustc_release: "1.100.1".into(),
        rustc_commit_hash: "deadbeef".into(),
        cargo_version: "cargo 1.100.1".into(),
        target: "x86_64-unknown-linux-gnu".into(),
    };
    let (seed, dir, bytes) = crate::rust_warm_seed::tests::make_synthetic_seed(
        temp.path(),
        "alpha",
        "local-trusted",
        &RustDepBundleId::parse("rdep_0123456789abcdef").unwrap(),
        &format!("sha256:{}", "1".repeat(64)),
        &tc,
        RustWarmBuildSettings::default_for_target(&tc.target),
        true,
        None,
    );
    let id = publish_bytes(&store, bytes);
    assert_eq!(
        cleanup(&store, &id, None).unwrap_err().code,
        ErrorCode::Conflict
    );
    drop(guard);
    let protected = cleanup(&store, &id, None).unwrap().protected.remove(0);
    assert_eq!(protected.seed_ids, [seed.seed_id]);
    assert_eq!(protected.project_ids, [seed.project_id]);
    assert_eq!(
        protected.protected_reasons,
        [SnapshotProtection::DependentSeed]
    );
    assert_eq!(cleanup(&store, &other, None).unwrap().candidates, [other]);
    crate::remove_readonly_tree(&dir).unwrap();
}

#[test]
fn interrupted_seed_build_does_not_block_an_unrelated_snapshot() {
    let (temp, store) = setup();
    let id = publish(&store, b"unrelated project");
    let seeds = temp.path().join("rust-warm-seeds/seeds");
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&seeds)
        .unwrap();
    for name in [
        ".build-1-2",
        ".stage-1-2",
        ".staging-1",
        ".tmp-1-2",
        ".evicting-abc",
    ] {
        fs::create_dir(seeds.join(name)).unwrap();
    }
    let token = cleanup(&store, &id, None).unwrap().confirmation.unwrap();
    let unknown = seeds.join(".unknown-1-2");
    fs::create_dir(&unknown).unwrap();
    let blocked = cleanup(&store, &id, None).unwrap();
    assert_eq!(
        blocked.protected[0].protected_reasons,
        [SnapshotProtection::UncertainOwnership]
    );
    assert!(cleanup(&store, &id, Some(token.clone())).is_err());
    fs::remove_dir(unknown).unwrap();
    assert_eq!(cleanup(&store, &id, Some(token)).unwrap().deleted, [id]);
    assert_eq!(fs::read_dir(seeds).unwrap().count(), 5);
}

#[test]
fn links_malformed_pairs_and_orphan_storage_fail_closed() {
    let (temp, store) = setup();
    let id = publish(&store, b"source");
    let old = cleanup(&store, &id, None).unwrap();
    let archive = store.path(&id, "ustar");
    let outside = temp.path().join("unmanaged");
    fs::rename(&archive, &outside).unwrap();
    let original = fs::read(&outside).unwrap();
    let protected = || {
        let preview = cleanup(&store, &id, None).unwrap();
        assert!(preview.confirmation.is_none());
        assert_eq!(
            preview.protected[0].protected_reasons,
            [SnapshotProtection::UncertainOwnership]
        );
        assert!(cleanup(&store, &id, old.confirmation.clone()).is_err());
    };
    symlink(&outside, &archive).unwrap();
    protected();
    fs::remove_file(&archive).unwrap();
    fs::hard_link(&outside, &archive).unwrap();
    protected();
    fs::remove_file(&archive).unwrap();
    protected();
    assert_eq!(fs::read(&outside).unwrap(), original);
    fs::rename(&outside, &archive).unwrap();
    fs::create_dir(temp.path().join("envs/untracked")).unwrap();
    protected();
    fs::remove_dir(temp.path().join("envs/untracked")).unwrap();
    symlink(temp.path(), temp.path().join("rust-warm-seeds")).unwrap();
    protected();
    fs::remove_file(temp.path().join("rust-warm-seeds")).unwrap();
    let mut changed = original;
    changed[512] ^= 1;
    fs::write(&archive, changed).unwrap();
    protected();
    fs::rename(temp.path().join("snapshots"), temp.path().join("elsewhere")).unwrap();
    symlink(temp.path().join("elsewhere"), temp.path().join("snapshots")).unwrap();
    assert!(Store::open(temp.path()).is_err());
}
