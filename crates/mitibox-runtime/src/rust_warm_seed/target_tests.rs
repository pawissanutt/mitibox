use super::*;
use mitibox_protocol::RustWarmSeedConfig;

#[test]
fn private_target_has_distinct_immutable_inputs_and_requires_cow() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let pins = crate::rust_forge::pinned_report();
    let image = VerifiedImageToolchain {
        toolchain: pins.toolchain.clone(),
        rustc_release: pins.rustc_release.clone(),
        rustc_commit_hash: pins.rustc_commit_hash.clone(),
        cargo_version: pins.cargo_version.clone(),
        installed_targets: vec![pins.target.clone()],
    };
    let tc = image.to_record(None).unwrap();
    let mut settings = RustWarmBuildSettings::default_for_target(&tc.target);
    settings.incremental = Some(true);
    assert_eq!(build_env(&settings)["CARGO_INCREMENTAL"], "1");
    let (mut m, old, archive) = tests::make_synthetic_seed(
        &state,
        "demo",
        "local-trusted",
        &RustDepBundleId::parse("rdep_0123456789abcdef").unwrap(),
        &format!("sha256:{}", "1".repeat(64)),
        &tc,
        settings.clone(),
        true,
        Some("release"),
    );
    let key = |backend| {
        target::settings_key(
            &m.build_settings_sha256,
            &tc,
            backend,
            m.base_revision.as_deref(),
            &m.lockfile_sha256,
        )
    };
    assert_ne!(key(Some(&pins)), key(None));
    assert_ne!(
        key(Some(&pins)),
        forge::settings_key(&m.build_settings_sha256, &pins)
    );
    m.seed_id = derive_seed_id(
        &m.project_id,
        &m.trust_boundary,
        &m.base_snapshot_digest,
        &m.dep_bundle_id,
        &m.image_digest,
        &tc,
        &key(Some(&pins)),
    );
    m.forge_target = Some(Box::new(pins));
    let dir = warm_seed_dir_path(&state, &m.seed_id);
    fs::rename(old, &dir).unwrap();
    let target = dir.join("payload/data/cargo-target");
    m.target_tree_sha256 = hash_and_audit_seed_tree(&target, target::LABEL, false)
        .unwrap()
        .digest;
    m.tree_sha256 = combine_seed_tree_digest(&m.project_tree_sha256, &m.target_tree_sha256);
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();
    write_file_atomic(
        &dir.join(SEED_MANIFEST_FILE),
        &serde_json::to_vec(&m).unwrap(),
        0o400,
    )
    .unwrap();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    let policy = RustDependencyPolicy::with_allowed_projects(
        m.trust_boundary.clone(),
        [m.project_id.clone()],
    );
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
            expected_base_snapshot_digest: Some(m.base_snapshot_digest.clone()),
            expected_base_revision: Some("release".into()),
            build_settings: Some(settings),
            require_cow_mechanism: Some(CowMechanism::KernelOverlay),
        })),
    };
    let snap = validate_ustar_snapshot(&archive, None, &SnapshotLimits::default()).unwrap();
    let check = |cfg: &RustEnvironmentConfig, overlay| {
        let caps = CowCapabilities::select_preferred("ext4".into(), false, None, overlay, None);
        verify_rust_warm_seed_for_clone(
            &state,
            &policy,
            &m.image_digest,
            &image,
            &caps,
            cfg,
            &snap,
            &archive,
            "version = 4\n",
        )
    };
    cfg.validate().unwrap();
    assert_eq!(
        crate::rust_cache_store::retained_seed_pin(Some(&cfg), None, true),
        Some(m.seed_id.to_string()),
        "an in-progress Forge creation has not established that it is a unit copy"
    );
    let WarmSeedValidationOutcome::Compatible(verified) = check(&cfg, true).unwrap() else {
        panic!("expected a Forge target")
    };
    assert_eq!(verified.target_payload_dir, target);
    assert!(
        matches!(check(&cfg, false).unwrap(), WarmSeedValidationOutcome::Incompatible {reason, ..} if reason == "cow_storage_unsupported")
    );
    let mut other = cfg.clone();
    other.backend = RustBuildBackend::Cargo;
    assert_eq!(
        check(&other, true).unwrap_err().details["reason"],
        "seed_backend_mismatch"
    );
    other.compiler_cache = RustCompilerCacheMode::ReadOnly;
    assert!(other.validate().is_err());
    for change in ["incremental", "features", "rustflags"] {
        let mut other = cfg.clone();
        let settings = other
            .warm_seed
            .as_mut()
            .unwrap()
            .build_settings
            .as_mut()
            .unwrap();
        match change {
            "incremental" => settings.incremental = Some(false),
            "features" => settings.features.push("extra".into()),
            _ => settings.rustflags = Some("-C debuginfo=0".into()),
        }
        assert!(
            matches!(check(&other, true).unwrap(), WarmSeedValidationOutcome::Incompatible {reason, detail} if reason == "build_settings_mismatch" && detail.contains(change))
        );
    }
    let mut changed = m.clone();
    changed.forge_target.as_mut().unwrap().forge_version = Some("another".into());
    assert!(verify_warm_seed_payload_integrity(&dir, &changed).is_err());
    changed.forge_target = None;
    assert!(verify_warm_seed_payload_integrity(&dir, &changed).is_err());
    let artifact = target.join("artifact.bin");
    fs::File::open(artifact)
        .unwrap()
        .set_modified(UNIX_EPOCH)
        .unwrap();
    assert_eq!(
        check(&cfg, true).unwrap_err().details["reason"],
        "corrupt_warm_seed"
    );
    remove_readonly_tree(&state).unwrap();
}

#[test]
fn legacy_cargo_target_with_build_env_overrides_survives_resume_validation() {
    let tmp = tempfile::tempdir().unwrap();
    let state = tmp.path().join("state");
    let settings: RustWarmBuildSettings = serde_json::from_value(serde_json::json!({
        "cargo_profile":"dev", "target":"x86_64-unknown-linux-gnu",
        "build_env":{"CARGO_INCREMENTAL":"1", "CARGO_BUILD_TARGET":"x86_64-unknown-linux-gnu"}
    }))
    .unwrap();
    let tc = RustToolchainRecord {
        toolchain: "old".into(),
        rustc_release: "old".into(),
        rustc_commit_hash: "old".into(),
        cargo_version: "cargo".into(),
        target: settings.target.clone(),
    };
    let (manifest, _, _) = tests::make_synthetic_seed(
        &state,
        "demo",
        "local-trusted",
        &RustDepBundleId::parse("rdep_0123456789abcdef").unwrap(),
        &format!("sha256:{}", "1".repeat(64)),
        &tc,
        settings.clone(),
        true,
        None,
    );
    let saved: RustEnvironmentConfig = serde_json::from_value(serde_json::json!({
        "project_id":"demo", "trust_boundary":"local-trusted", "dep_bundle_id":manifest.dep_bundle_id,
        "warm_seed":{"mode":"require", "seed_id":manifest.seed_id, "build_settings":settings}
    })).unwrap();
    saved.validate_retained().unwrap();
    let mut combined = saved.clone();
    combined.compiler_cache = RustCompilerCacheMode::ReadOnly;
    combined.validate_retained().unwrap();
    assert!(combined.validate().is_err());
    let (_, verified) = verify_rust_warm_seed_integrity(&state, &manifest.seed_id).unwrap();
    assert_eq!(verified.build_settings.incremental_override(), Some(true));
    assert_eq!(build_env(&verified.build_settings), settings.build_env);
    let mut wrong = settings;
    wrong.cargo_args = vec!["build".into(), "--target=another".into()];
    assert!(target::validate_producer(&wrong).is_err());
    remove_readonly_tree(&state).unwrap();
}
