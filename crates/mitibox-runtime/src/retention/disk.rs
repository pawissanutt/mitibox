//! Only canonical, private pairs are eligible. A renamed metadata file is a durable
//! deletion intent: a later, explicitly confirmed cleanup can finish either remaining step.
use super::references::{anchored, private_dir};
use super::{manage, CopyInfo, SnapshotPins, SnapshotQuery};
use mitibox_protocol::{
    ApiError, ErrorCode, Response, SnapshotId, SnapshotLimits, SnapshotMetadata,
};
use std::collections::BTreeSet;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

#[cfg(test)]
mod tests;

pub(crate) struct Store {
    root: File,
    dir: File,
}

fn conflict() -> ApiError {
    ApiError::new(
        ErrorCode::Conflict,
        "cannot verify snapshot storage; check ownership and retry with a new preview",
    )
}

fn private_file(path: &Path, limit: u64) -> Result<(File, Metadata), ApiError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| conflict())?;
    let m = file.metadata().map_err(|_| conflict())?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7777 != 0o600
        || m.nlink() != 1
        || m.len() > limit
    {
        return Err(conflict());
    }
    Ok((file, m))
}

fn absent(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(e) if e.kind() == io::ErrorKind::NotFound)
}

fn stamp(m: &Metadata) -> String {
    format!(
        "{}:{}:{}:{}:{}:{}",
        m.dev(),
        m.ino(),
        m.ctime(),
        m.ctime_nsec(),
        m.len(),
        m.blocks()
    )
}

impl Store {
    pub(crate) fn open(state: &Path) -> Result<Self, ApiError> {
        let root = private_dir(state).map_err(|_| conflict())?;
        let dir = private_dir(&anchored(&root).join("snapshots")).map_err(|_| conflict())?;
        Ok(Self { root, dir })
    }

    pub(crate) fn path(&self, id: &SnapshotId, suffix: &str) -> PathBuf {
        anchored(&self.dir).join(format!("{id}.{suffix}"))
    }

    pub(crate) fn ids(&self) -> Result<BTreeSet<SnapshotId>, ApiError> {
        let mut ids = BTreeSet::new();
        for entry in fs::read_dir(anchored(&self.dir)).map_err(|_| conflict())? {
            let name = entry.map_err(|_| conflict())?.file_name();
            let Some(name) = name.to_str() else { continue };
            for suffix in [".ustar", ".meta.json", ".deleting"] {
                if let Some(raw) = name.strip_suffix(suffix) {
                    if let Ok(id) = SnapshotId::parse(raw) {
                        ids.insert(id);
                    }
                }
            }
        }
        Ok(ids)
    }

    fn metadata(
        &self,
        id: &SnapshotId,
        pending: bool,
    ) -> Result<(SnapshotMetadata, Metadata), ApiError> {
        let (path, other) = if pending {
            ("deleting", "meta.json")
        } else {
            ("meta.json", "deleting")
        };
        if !absent(&self.path(id, other)) {
            return Err(conflict());
        }
        let (file, stat) = private_file(&self.path(id, path), 4096)?;
        let meta: SnapshotMetadata =
            serde_json::from_reader(io::BufReader::new(file.take(4096))).map_err(|_| conflict())?;
        if &meta.snapshot_id != id || *id != super::snapshot_id(&meta.digest) {
            return Err(conflict());
        }
        Ok((meta, stat))
    }

    pub(crate) fn published(&self, id: &SnapshotId) -> Result<SnapshotMetadata, ApiError> {
        let (meta, _) = self.metadata(id, false)?;
        let (_, stat) = private_file(&self.path(id, "ustar"), meta.archive_bytes)?;
        if stat.len() != meta.archive_bytes {
            return Err(conflict());
        }
        Ok(meta)
    }

    pub(crate) fn sync(&self) -> Result<(), ApiError> {
        self.dir.sync_all().map_err(|_| conflict())
    }

    /// Never overwrite foreign entries. An interrupted import may have committed
    /// the matching archive but not yet published metadata.
    pub(crate) fn needs_archive(&self, meta: &SnapshotMetadata) -> Result<bool, ApiError> {
        let id = &meta.snapshot_id;
        if !absent(&self.path(id, "deleting")) || !absent(&self.path(id, "meta.json")) {
            return Err(conflict());
        }
        if absent(&self.path(id, "ustar")) {
            return Ok(true);
        }
        let bytes = self.bytes(meta)?;
        if crate::compute_snapshot_digest(&bytes) != meta.digest {
            return Err(conflict());
        }
        Ok(false)
    }

    pub(crate) fn bytes(&self, meta: &SnapshotMetadata) -> Result<Vec<u8>, ApiError> {
        let (file, _) = private_file(&self.path(&meta.snapshot_id, "ustar"), meta.archive_bytes)?;
        let mut bytes = Vec::new();
        file.take(meta.archive_bytes.saturating_add(1))
            .read_to_end(&mut bytes)
            .map_err(|_| conflict())?;
        if bytes.len() as u64 != meta.archive_bytes {
            return Err(conflict());
        }
        Ok(bytes)
    }

    fn inspect(&self, id: &SnapshotId, limits: &SnapshotLimits) -> CopyInfo {
        let pending = !absent(&self.path(id, "deleting"));
        let mut info = CopyInfo {
            digest: None,
            allocated: 0,
            incarnation: None,
        };
        for suffix in ["meta.json", "ustar", "deleting"] {
            if let Ok(m) = fs::symlink_metadata(self.path(id, suffix)) {
                if m.is_file() && m.nlink() == 1 {
                    info.allocated += m.blocks() * 512;
                }
            }
        }
        let Ok((meta, m)) = self.metadata(id, pending) else {
            return info;
        };
        info.digest = Some(meta.digest.clone());
        let mut identity = format!("{pending}:{}", stamp(&m));
        if !pending || !absent(&self.path(id, "ustar")) {
            let Ok((_, a)) = private_file(&self.path(id, "ustar"), limits.max_archive_bytes) else {
                return info;
            };
            if a.len() != meta.archive_bytes {
                return info;
            }
            let Ok(bytes) = self.bytes(&meta) else {
                return info;
            };
            let Ok(validated) = crate::validate_ustar_snapshot(&bytes, Some(&meta.digest), limits)
            else {
                return info;
            };
            if validated.to_metadata(id.clone()) != meta {
                return info;
            }
            identity.push_str(&format!(":{}", stamp(&a)));
        }
        info.incarnation = Some(identity);
        info
    }

    fn remove(
        &self,
        id: &SnapshotId,
        expected: &str,
        limits: &SnapshotLimits,
        unpublish: &mut impl FnMut(&SnapshotId),
    ) -> Result<u64, ApiError> {
        let current = self.inspect(id, limits);
        if current.incarnation.as_deref() != Some(expected) {
            return Err(conflict());
        }
        let marker = self.path(id, "deleting");
        if absent(&marker) {
            fs::rename(self.path(id, "meta.json"), &marker).map_err(|_| conflict())?;
            unpublish(id);
            self.sync()?;
        }
        let archive = self.path(id, "ustar");
        if !absent(&archive) {
            fs::remove_file(archive).map_err(|_| conflict())?;
            self.sync()?;
        }
        fs::remove_file(marker).map_err(|_| conflict())?;
        self.sync()?;
        Ok(current.allocated)
    }

    pub(crate) fn run(
        &self,
        mut pins: SnapshotPins,
        query: SnapshotQuery,
        limits: &SnapshotLimits,
        mut unpublish: impl FnMut(&SnapshotId),
    ) -> Result<Response, ApiError> {
        pins.check_store(&self.root)?;
        pins.uncertain |= pins.check_environment_dirs(&self.root).is_err();
        manage(
            &pins,
            query,
            self.ids()?,
            |id| self.inspect(id, limits),
            |id, expected| self.remove(id, expected, limits, &mut unpublish),
        )
    }
}
