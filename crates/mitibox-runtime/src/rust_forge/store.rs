//! Only the pinned Forge unit store crosses the trusted producer boundary. Neither the
//! producer's target nor any environment's writable store is a source for another task.

use std::fs::{self, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;

use mitibox_protocol::{
    ApiError, ErrorCode, RustWarmSeedMode, RustWarmSeedOutcome, RustWarmSeedReport,
};

use crate::cow::measure_disk_allocation;
use crate::quotafs::{QuotaTracker, ENTRY_OVERHEAD_BYTES};
use crate::rust_deps::remove_readonly_tree;
use crate::rust_warm_seed::RustWarmSeedManifest;

fn invalid(error: impl std::fmt::Display) -> ApiError {
    ApiError::new(ErrorCode::Conflict, format!("invalid Forge store: {error}"))
        .with_detail("reason", "corrupt_warm_seed")
}

fn require_dir(path: &Path) -> Result<(), ApiError> {
    if !path.symlink_metadata().map_err(invalid)?.is_dir() {
        return Err(invalid("expected a directory, not a file or link"));
    }
    Ok(())
}

/// Called after the single-use builder and quota filesystem have stopped.
pub(crate) fn seal_store(store: &Path) -> Result<(), ApiError> {
    require_dir(store)?;
    let v2 = store.join("v2");
    require_dir(&v2)?;
    if fs::read_dir(store).map_err(invalid)?.count() != 1 {
        return Err(invalid("unexpected Forge store version"));
    }
    // Do not carry over producer statistics, in-flight locks, scratch or incremental packs.
    for item in fs::read_dir(&v2).map_err(invalid)? {
        let item = item.map_err(invalid)?;
        if !matches!(item.file_name().to_str(), Some("units" | "blobs" | "keys")) {
            remove_readonly_tree(&item.path()).map_err(invalid)?;
        }
    }
    for name in ["units", "blobs"] {
        let path = v2.join(name);
        require_dir(&path)?;
        if fs::read_dir(path).map_err(invalid)?.next().is_none() {
            return Err(invalid("build did not produce reusable units"));
        }
    }
    seal_tree(store)
}

fn seal_tree(path: &Path) -> Result<(), ApiError> {
    let meta = path.symlink_metadata().map_err(invalid)?;
    let mode = if meta.is_dir() {
        for child in fs::read_dir(path).map_err(invalid)? {
            seal_tree(&child.map_err(invalid)?.path())?;
        }
        0o500
    } else if meta.is_file() && meta.nlink() == 1 {
        0o400
    } else {
        return Err(invalid("links and special files cannot be published"));
    };
    fs::set_permissions(path, Permissions::from_mode(mode)).map_err(invalid)
}

fn copy_error(error: io::Error) -> ApiError {
    ApiError::new(
        ErrorCode::Internal,
        format!("could not copy Forge units: {error}"),
    )
}

// Use read/write rather than hard links or copy_file_range (which can share extents).
// A private store stays independent even when a guest overrides FORGE_STORE_LINK_MODE.
fn copy_tree(src: &Path, dst: &Path, buf: &mut [u8]) -> Result<(), ApiError> {
    require_dir(src)?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(dst)
        .map_err(copy_error)?;
    for entry in fs::read_dir(src).map_err(copy_error)? {
        let entry = entry.map_err(copy_error)?;
        let path = entry.path();
        let dest = dst.join(entry.file_name());
        let meta = path.symlink_metadata().map_err(copy_error)?;
        if meta.is_dir() {
            copy_tree(&path, &dest, buf)?;
        } else if meta.is_file() && meta.nlink() == 1 {
            let mut source = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(path)
                .map_err(copy_error)?;
            let mut target = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(dest)
                .map_err(copy_error)?;
            loop {
                let n = source.read(buf).map_err(copy_error)?;
                if n == 0 {
                    break;
                }
                target.write_all(&buf[..n]).map_err(copy_error)?;
            }
        } else {
            return Err(invalid("unexpected link or special file"));
        }
    }
    Ok(())
}

pub(crate) fn copy_store(src: &Path, dst: &Path, budget: u64) -> Result<(), ApiError> {
    require_dir(src)?;
    let usage = QuotaTracker::scan_backing_dir(src, budget).map_err(copy_error)?;
    if usage.used_bytes().saturating_add(ENTRY_OVERHEAD_BYTES) > budget {
        return Err(ApiError::new(
            ErrorCode::ResourceLimitExceeded,
            "private Forge store would exceed the environment disk budget",
        )
        .with_detail("reason", "forge_store_too_large"));
    }
    copy_tree(src, dst, &mut vec![0; 64 * 1024])
}

/// The caller holds the active-clone lease and owns a new, unmounted staging tree.
pub(crate) fn restore(
    backing: &Path,
    src: &Path,
    manifest: &RustWarmSeedManifest,
    mode: RustWarmSeedMode,
    filesystem: &str,
    budget: u64,
) -> Result<RustWarmSeedReport, ApiError> {
    let quota = QuotaTracker::scan_backing_dir(backing, budget).map_err(copy_error)?;
    let home = backing.join("data/forge");
    let store = home.join("store");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&home)
        .map_err(copy_error)?;
    if let Err(err) = copy_store(
        src,
        &store,
        quota.remaining_bytes().saturating_sub(ENTRY_OVERHEAD_BYTES),
    ) {
        remove_readonly_tree(&home).map_err(copy_error)?;
        return Err(err);
    }
    Ok(RustWarmSeedReport {
        restore_us: None,
        incremental: None,
        seed_id: manifest.seed_id.clone(),
        schema_version: manifest.schema_version,
        outcome: RustWarmSeedOutcome::Cloned,
        mode,
        cow_mechanism: None,
        backing_filesystem: filesystem.into(),
        base_snapshot_digest: Some(manifest.base_snapshot_digest.clone()),
        base_revision: manifest.base_revision.clone(),
        fallback_reason: None,
        fallback_detail: None,
        unchanged_files: 0,
        modified_files: 0,
        added_files: 0,
        deleted_files: 0,
        seed_logical_bytes: manifest.total_bytes,
        seed_allocated_bytes: manifest.allocated_bytes,
        clone_initial_allocated_bytes: measure_disk_allocation(&store)?.allocated_bytes,
        private_target_verified: true,
    })
}
