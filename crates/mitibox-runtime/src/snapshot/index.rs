use std::sync::{Arc, Mutex};

use super::{
    compute_snapshot_digest, extract_entries, snapshot_err, validate_ustar_snapshot, ApiError,
    Path, SnapshotDigest, SnapshotLimits, ValidatedSnapshot,
};

/// One bounded, process-local index. Never cache archive bytes or private output files.
#[derive(Default)]
pub(crate) struct SnapshotIndex(Mutex<Option<(SnapshotLimits, Arc<ValidatedSnapshot>)>>);

/// Keep the verified bytes and their offsets together until extraction finishes.
pub(crate) struct CheckedArchive<'a> {
    bytes: &'a [u8],
    pub metadata: Arc<ValidatedSnapshot>,
    pub reused: bool,
}

impl CheckedArchive<'_> {
    pub fn extract(&self, dest: &Path) -> Result<(), ApiError> {
        extract_entries(self.bytes, &self.metadata, dest)
    }
}

impl SnapshotIndex {
    pub fn remember(&self, limits: &SnapshotLimits, metadata: Arc<ValidatedSnapshot>) {
        *self.0.lock().expect("snapshot index lock") = Some((limits.clone(), metadata));
    }

    pub fn check<'a>(
        &self,
        bytes: &'a [u8],
        digest: &SnapshotDigest,
        limits: &SnapshotLimits,
        trusted: bool,
    ) -> Result<CheckedArchive<'a>, ApiError> {
        if trusted {
            let cached = self.0.lock().expect("snapshot index lock").clone();
            if let Some((policy, metadata)) = cached {
                if policy == *limits && metadata.digest == *digest {
                    if metadata.archive_bytes != bytes.len() as u64
                        || compute_snapshot_digest(bytes) != *digest
                    {
                        return Err(snapshot_err("stored snapshot digest mismatch"));
                    }
                    return Ok(CheckedArchive {
                        bytes,
                        metadata,
                        reused: true,
                    });
                }
            }
        }
        let metadata = Arc::new(validate_ustar_snapshot(bytes, Some(digest), limits)?);
        if trusted {
            self.remember(limits, metadata.clone());
        }
        Ok(CheckedArchive {
            bytes,
            metadata,
            reused: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::UstarBuilder;

    #[test]
    fn only_identical_verified_inputs_reuse_a_parse() {
        let cache = SnapshotIndex::default();
        let mut builder = UstarBuilder::new();
        builder.add_file("a", 0o644, b"x").unwrap();
        let mut bytes = builder.finish();
        let digest = compute_snapshot_digest(&bytes);
        let mut limits = SnapshotLimits::default();
        let first = cache.check(&bytes, &digest, &limits, true).unwrap();
        let again = cache.check(&bytes, &digest, &limits, true).unwrap();
        assert!(Arc::ptr_eq(&first.metadata, &again.metadata));
        assert!(!cache.check(&bytes, &digest, &limits, false).unwrap().reused);
        assert!(
            !SnapshotIndex::default()
                .check(&bytes, &digest, &limits, true)
                .unwrap()
                .reused
        );
        limits.max_entry_count = 0;
        assert!(cache.check(&bytes, &digest, &limits, true).is_err());
        limits.max_entry_count = 1;
        assert!(!cache.check(&bytes, &digest, &limits, true).unwrap().reused);
        bytes[512] = b'y';
        assert!(cache.check(&bytes, &digest, &limits, true).is_err());
        let changed = compute_snapshot_digest(&bytes);
        assert!(!cache.check(&bytes, &changed, &limits, true).unwrap().reused);
    }
}
