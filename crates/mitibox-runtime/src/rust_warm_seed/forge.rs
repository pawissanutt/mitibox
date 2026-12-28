use super::*;
use mitibox_protocol::{RustBackendReport, RustBuildBackend};

pub(super) const STORE: &str = "forge-store";

pub(super) fn settings_key(
    settings: &SnapshotDigest,
    backend: &RustBackendReport,
) -> SnapshotDigest {
    SnapshotDigest::from_bytes(
        &serde_json::to_vec(&("forge-store-v2", settings, backend)).expect("serializable pins"),
    )
}

pub(super) fn build_report(stderr: &[u8]) -> Result<RustCompilerReuseReport, ApiError> {
    // A Cargo compiler-artifact with fresh=false can still be a Forge hit. Only count
    // the pinned wrapper's final summary, not directory entries or Cargo fingerprints.
    let output = String::from_utf8_lossy(stderr);
    let counts = output.lines().rev().find_map(|line| {
        let (units, rest) = line
            .strip_prefix("forge: ")?
            .split_once(" from the store")?;
        let (hits, label) = units.split_once(' ')?;
        if !matches!(label, "unit" | "units") {
            return None;
        }
        let (before, _) = rest.split_once(" compiled")?;
        let (_, misses) = before.rsplit_once(", ")?;
        Some((hits.parse::<u32>().ok()?, misses.parse::<u32>().ok()?))
    });
    let (hits, misses) = counts.ok_or_else(|| {
        ApiError::new(ErrorCode::Conflict, "Forge did not report any build units")
    })?;
    let mut report = RustCompilerReuseReport::enabled_empty("forge");
    report.hits = hits;
    report.misses = misses;
    report.compiled_fresh = misses;
    Ok(report)
}

pub(super) fn stage_store(data: &Path, destination: &Path) -> Result<SeedTreeAudit, ApiError> {
    let home = data.join("forge");
    if !home.symlink_metadata().is_ok_and(|m| m.is_dir()) {
        return Err(corrupt_seed_err("missing or unsafe Forge home"));
    }
    let store = destination.join(STORE);
    // Moving a directory across parents updates `..` and needs write permission on
    // that directory. Seal only after moving it into the private staging tree.
    fs::rename(home.join("store"), &store).map_err(|e| {
        ApiError::new(
            ErrorCode::Internal,
            format!("failed to stage Forge units: {e}"),
        )
    })?;
    crate::rust_forge::seal_store(&store)?;
    hash_and_audit_seed_tree(&store, STORE, false)
}

pub(super) fn is_config(path: &str) -> bool {
    [
        "Cargo.toml",
        ".cargo/config",
        ".cargo/config.toml",
        "rust-toolchain",
        "rust-toolchain.toml",
    ]
    .iter()
    .any(|suffix| Path::new(path).ends_with(suffix))
}

// Keep just the inventory needed for compatibility checks. No producer source or target
// is stored or applied to the guest's snapshot.
pub(super) fn config_only(audit: &mut SeedTreeAudit) {
    audit
        .workspace_entries
        .retain(|entry| is_config(&entry.path));
    audit.digest = config_digest(&audit.workspace_entries);
    audit.total_files = 0;
    audit.total_bytes = 0;
}

fn config_digest(entries: &[SeedWorkspaceEntry]) -> SnapshotDigest {
    SnapshotDigest::from_bytes(&serde_json::to_vec(entries).expect("serializable inventory"))
}

pub(super) fn verify(
    data: &Path,
    manifest: &RustWarmSeedManifest,
    backend: &RustBackendReport,
) -> Result<(), String> {
    let settings = manifest.build_settings.canonical_sha256();
    let id = derive_seed_id(
        &manifest.project_id,
        &manifest.trust_boundary,
        &manifest.base_snapshot_digest,
        &manifest.dep_bundle_id,
        &manifest.image_digest,
        &manifest.toolchain,
        &settings_key(&settings, backend),
    );
    if id != manifest.seed_id
        || settings != manifest.build_settings_sha256
        || backend.active != RustBuildBackend::Forge
        || backend.requested != RustBuildBackend::Forge
        || backend.target != manifest.toolchain.target
        || backend.rustc_commit_hash != manifest.toolchain.rustc_commit_hash
        || backend.toolchain != manifest.toolchain.toolchain
        || backend.cargo_version != manifest.toolchain.cargo_version
        || backend.rustc_release != manifest.toolchain.rustc_release
        || manifest.build_settings.target != manifest.toolchain.target
        || !manifest.build_settings.build_env.is_empty()
    {
        return Err("Forge store identity mismatch".into());
    }
    let audit = hash_and_audit_seed_tree(&data.join(STORE), STORE, false).map_err(|e| e.message)?;
    let config = config_digest(&manifest.workspace_entries);
    if config != manifest.project_tree_sha256
        || audit.digest != manifest.target_tree_sha256
        || combine_seed_tree_digest(&config, &audit.digest) != manifest.tree_sha256
        || audit.total_files == 0
        || audit.total_files != manifest.total_files
        || audit.total_bytes != manifest.total_bytes
    {
        return Err("Forge store failed integrity verification".into());
    }
    Ok(())
}
