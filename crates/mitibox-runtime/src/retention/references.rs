use super::SnapshotPins;
use crate::{RustWarmSeedManifest, RUST_WARM_SEED_SCHEMA_VERSION};
use mitibox_protocol::{ApiError, ErrorCode, RustWarmSeedId};
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Resolve exactly one component at a time against the open directory, even if renamed.
pub(super) fn anchored(dir: &File) -> PathBuf {
    PathBuf::from(format!("/proc/self/fd/{}", dir.as_raw_fd()))
}

pub(super) fn private_dir(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(path)?;
    let stat = file.metadata()?;
    if stat.uid() != unsafe { libc::geteuid() } || stat.mode() & 0o077 != 0 {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    Ok(file)
}

fn lock(root: &File, mode: libc::c_int) -> Result<(), ApiError> {
    // SAFETY: the directory descriptor stays open until after the guarded operation.
    if unsafe { libc::flock(root.as_raw_fd(), mode) } != 0 {
        if io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock {
            return Err(ApiError::new(ErrorCode::Conflict, "snapshot store is busy")
                .with_detail("reason", "snapshot_store_busy")
                .with_retryable(true));
        }
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "cannot lock snapshot storage",
        ));
    }
    Ok(())
}

/// A standalone publisher cannot insert a new seed after cleanup has sampled the manifests.
pub(crate) fn seed_publish_guard(root: &Path) -> Result<File, ApiError> {
    let file = private_dir(root)
        .map_err(|_| ApiError::new(ErrorCode::Conflict, "invalid seed state directory"))?;
    lock(&file, libc::LOCK_SH)?;
    Ok(file)
}

impl SnapshotPins {
    pub(crate) fn check_store(&mut self, root: &File) -> Result<(), ApiError> {
        lock(root, libc::LOCK_EX | libc::LOCK_NB)?;
        self.uncertain |= self.read_seeds(root).is_err();
        Ok(())
    }

    pub(super) fn check_environment_dirs(&self, root: &File) -> io::Result<()> {
        let envs = private_dir(&anchored(root).join("envs"))?;
        for entry in fs::read_dir(anchored(&envs))? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().ok_or(io::ErrorKind::InvalidData)?;
            let id = name.strip_prefix(".staging-").unwrap_or(name);
            if !entry.file_type()?.is_dir()
                || !self
                    .environments
                    .iter()
                    .any(|(e, _)| e.env_id.as_str() == id)
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Ok(())
    }

    fn read_seeds(&mut self, root: &File) -> io::Result<()> {
        let mut dir = root.try_clone()?;
        for component in ["rust-warm-seeds", "seeds"] {
            dir = match private_dir(&anchored(&dir).join(component)) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                other => other?,
            };
        }
        for entry in fs::read_dir(anchored(&dir))? {
            let entry = entry?;
            let name = entry.file_name();
            let name = name.to_str().ok_or(io::ErrorKind::InvalidData)?;
            if crate::rust_cache_store::is_incomplete_seed(name) {
                continue;
            }
            let id = RustWarmSeedId::parse(name).map_err(|_| io::ErrorKind::InvalidData)?;
            let seed = private_dir(&entry.path())?;
            let file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(anchored(&seed).join("seed.manifest.json"))?;
            let stat = file.metadata()?;
            if seed.metadata()?.mode() & 0o222 != 0
                || !stat.is_file()
                || stat.nlink() != 1
                || stat.len() > 64 * 1024 * 1024
                || stat.uid() != unsafe { libc::geteuid() }
                || stat.mode() & 0o222 != 0
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let manifest: RustWarmSeedManifest =
                serde_json::from_reader(io::BufReader::new(file.take(64 * 1024 * 1024)))?;
            if manifest.seed_id != id || manifest.schema_version != RUST_WARM_SEED_SCHEMA_VERSION {
                return Err(io::ErrorKind::InvalidData.into());
            }
            let digest = manifest.base_snapshot_digest;
            self.projects
                .entry(digest.clone())
                .or_default()
                .insert(manifest.project_id);
            self.seeds.entry(digest).or_default().insert(id);
        }
        Ok(())
    }
}
