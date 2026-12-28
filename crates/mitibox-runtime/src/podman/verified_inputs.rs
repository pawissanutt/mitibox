//! One bounded, in-memory digest index for trusted warm create → first start.
//! Always reopen and check the entire tree. A digest is reusable only after exact
//! comparison with the bytes hashed at creation, never based on timestamps or events.
use super::*;
use std::cell::RefCell;
use std::sync::MutexGuard;

const MAX_BYTES: usize = 128 << 20;
const MAX_FILES: usize = 32_768;

#[derive(Default)]
pub(super) struct Index {
    files: BTreeMap<PathBuf, (Vec<u8>, String)>,
    bytes: usize,
}

impl Index {
    fn digest(&mut self, path: &Path, bytes: &[u8], recording: bool) -> String {
        if !recording {
            if let Some((original, digest)) = self.files.remove(path) {
                if original == bytes {
                    return digest;
                }
            }
        }
        let digest = crate::rust_deps::sha256_hex(bytes);
        let cost = bytes.len().saturating_add(path.as_os_str().len());
        if recording && self.files.len() < MAX_FILES && cost <= MAX_BYTES - self.bytes {
            self.bytes += cost;
            self.files
                .insert(path.to_owned(), (bytes.to_vec(), digest.clone()));
        }
        digest
    }
}

// The synchronous Podman adapter runs each operation on one blocking thread. Scope
// only the immutable payload hash calls, without changing standalone verification,
// cache cleanup, producer builds or the public verifier APIs.
thread_local! {
    static ACTIVE: RefCell<Option<(Index, bool)>> = const { RefCell::new(None) };
}

pub(crate) fn active() -> bool {
    ACTIVE.with(|slot| slot.borrow().is_some())
}

pub(crate) fn digest(path: &Path, bytes: &[u8]) -> String {
    ACTIVE.with(|slot| match slot.borrow_mut().as_mut() {
        Some((index, recording)) => index.digest(path, bytes, *recording),
        None => crate::rust_deps::sha256_hex(bytes),
    })
}

pub(super) struct Audit<'a> {
    slot: MutexGuard<'a, Option<(EnvironmentId, Index)>>,
    env: &'a EnvironmentId,
}

impl Audit<'_> {
    pub(super) fn remember(mut self) {
        if let Some((index, true)) = ACTIVE.with(|slot| slot.take()) {
            *self.slot = Some((self.env.clone(), index));
        }
    }
}

impl Drop for Audit<'_> {
    fn drop(&mut self) {
        // On failure or after first use, release every byte, including unmatched files.
        ACTIVE.with(|slot| slot.take());
    }
}

impl PodmanRuntime {
    pub(super) fn audit<'a>(
        &'a self,
        env: &'a EnvironmentId,
        recording: bool,
    ) -> Option<Audit<'a>> {
        // A concurrent warm operation simply performs ordinary verification. Holding
        // the slot limits retained memory to one index even with concurrent creates.
        let mut slot = self.verified_inputs.try_lock().ok()?;
        let index = if recording {
            *slot = None;
            Index::default()
        } else if slot.as_ref().is_some_and(|(id, _)| id == env) {
            slot.take()?.1
        } else {
            return None;
        };
        if active() {
            return None;
        }
        ACTIVE.with(|active| active.replace(Some((index, recording))));
        Some(Audit { slot, env })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn consumes_only_byte_identical_digests_and_bounds_storage() {
        let mut index = Index::default();
        let path = Path::new("artifact");
        let first = index.digest(path, b"abc", true);
        assert_eq!(index.digest(path, b"abc", false), first);
        assert!(index.files.is_empty());
        index.digest(path, b"abc", true);
        let changed = index.digest(path, b"abd", false);
        assert_ne!(first, changed);
        assert_eq!(changed, crate::rust_deps::sha256_hex(b"abd"));
        index.bytes = MAX_BYTES;
        assert_eq!(index.digest(path, b"abc", true), first);
        assert!(index.files.is_empty());
    }
}
