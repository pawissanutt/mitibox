//! Identity and build inputs shared by the two private target producers.
use super::*;
use mitibox_protocol::RustBackendReport;

pub(super) const LABEL: &str = "private-target-v2";

pub(super) fn settings_key(
    settings: &SnapshotDigest,
    toolchain: &RustToolchainRecord,
    forge: Option<&RustBackendReport>,
    revision: Option<&str>,
    lock: &SnapshotDigest,
) -> SnapshotDigest {
    SnapshotDigest::from_bytes(
        &serde_json::to_vec(&(LABEL, settings, toolchain, forge, revision, lock))
            .expect("serializable target inputs"),
    )
}

/// Legacy Cargo payloads use a different tree digest. They cannot be relabelled
/// as Forge targets, even if the manifest includes the current Forge pins.
pub(super) fn audit_label(m: &RustWarmSeedManifest) -> Result<&'static str, String> {
    m.build_settings.validate().map_err(|e| e.to_string())?;
    let settings = m.build_settings.canonical_sha256();
    if settings != m.build_settings_sha256 || m.build_settings.target != m.toolchain.target {
        return Err("warm target settings mismatch".into());
    }
    let pins = m.forge_target.as_deref();
    let key = settings_key(
        &settings,
        &m.toolchain,
        pins,
        m.base_revision.as_deref(),
        &m.lockfile_sha256,
    );
    let expected = derive_seed_id(
        &m.project_id,
        &m.trust_boundary,
        &m.base_snapshot_digest,
        &m.dep_bundle_id,
        &m.image_digest,
        &m.toolchain,
        &key,
    );
    if expected == m.seed_id {
        Ok(LABEL)
    } else if pins.is_none() && m.build_settings.incremental.is_none() {
        Ok("target")
    } else {
        Err("warm target inputs do not match the seed ID".into())
    }
}

/// Validate producer overrides separately from deserialization of retained v1 environments.
pub(super) fn validate_producer(settings: &RustWarmBuildSettings) -> Result<(), ApiError> {
    let args = &settings.cargo_args;
    let targets = args.iter().enumerate().filter_map(|(index, arg)| {
        if arg == "--target" {
            Some(args.get(index + 1).map_or("", String::as_str))
        } else {
            arg.strip_prefix("--target=")
        }
    });
    if targets
        .chain(
            settings
                .build_env
                .get("CARGO_BUILD_TARGET")
                .map(String::as_str),
        )
        .any(|value| value != settings.target)
    {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            "Cargo target overrides must match the pinned target",
        ));
    }
    Ok(())
}

pub(crate) fn build_env(settings: &RustWarmBuildSettings) -> BTreeMap<String, String> {
    let mut env = settings.build_env.clone();
    if let Some(enabled) = settings.incremental {
        env.insert("CARGO_INCREMENTAL".into(), u8::from(enabled).to_string());
    }
    env
}

pub(super) fn pack_base(
    source: &Path,
    limits: &SnapshotLimits,
) -> Result<(Vec<u8>, ValidatedSnapshot, Vec<u8>), ApiError> {
    struct TempDir(PathBuf);
    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = remove_readonly_tree(&self.0);
        }
    }
    let path = std::env::temp_dir().join(format!("mitibox-seed-src-{}", generate_random_hex_16()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&path)
        .map_err(|e| {
            ApiError::new(
                ErrorCode::Internal,
                format!("cannot stage seed source: {e}"),
            )
        })?;
    let temp = TempDir(path);
    copy_sanitized_project(source, &temp.0)?;
    let (archive, snapshot) = pack_directory_snapshot(&temp.0, limits)?;
    let lock = read_file_nofollow(&temp.0.join("Cargo.lock")).map_err(|_| {
        ApiError::new(
            ErrorCode::InvalidRequest,
            "base source is missing Cargo.lock; warm seeds require a locked dependency graph",
        )
        .with_detail("reason", "missing_offline_rust_inputs")
    })?;
    Ok((archive, snapshot, lock))
}

/// `seed verify` checks the producer's base, not an edited candidate snapshot.
pub fn verify_seed_source(source: &Path, manifest: &RustWarmSeedManifest) -> Result<(), ApiError> {
    let (_, snapshot, lock) = pack_base(source, &SnapshotLimits::default())?;
    if SnapshotDigest::from_bytes(&lock) != manifest.lockfile_sha256 {
        return Err(
            ApiError::new(ErrorCode::Conflict, "warm seed Cargo.lock digest mismatch")
                .with_detail("reason", "lockfile_mismatch"),
        );
    }
    if snapshot.digest != manifest.base_snapshot_digest {
        return Err(
            ApiError::new(ErrorCode::Conflict, "warm seed base source mismatch")
                .with_detail("reason", "base_mismatch"),
        );
    }
    Ok(())
}
