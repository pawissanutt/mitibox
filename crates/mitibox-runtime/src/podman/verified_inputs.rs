//! A one-use receipt for the last trusted warm creation. Never persisted or used on resume.
//! Only immutable host inputs are covered. The guest's files (especially Cargo.lock),
//! authorizations, cache policy and profile marker must still be checked on every start.
use super::*;
use std::ffi::CString;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;

// Bound both inotify resources and retained paths. A miss only costs a normal audit.
const MAX_DIRS: usize = 4096;
const MAX_ENTRIES: usize = 65536;
const MAX_PATH_BYTES: usize = 8 << 20;

pub(super) struct Receipt {
    pub env: EnvironmentId,
    pub marker: SnapshotDigest,
    pub inputs: Inputs,
}

pub(super) struct Inputs {
    events: fs::File,
    dirs: usize,
    path_bytes: usize,
    entries: Vec<(PathBuf, fs::Metadata)>,
}

impl Inputs {
    // Install before the first audit, never after it: mutations during verification
    // must invalidate the result too. Only use local filesystems with native watches.
    pub fn begin(state: &Path, config: &RustEnvironmentConfig, fs_type: &str) -> Option<Self> {
        if !matches!(fs_type, "ext4" | "xfs" | "btrfs") {
            return None;
        }
        let seed = &config.warm_seed.as_ref()?.seed_id;
        let bundle = config.dep_bundle_id.as_ref()?;
        let mut inputs = Self::new()?;
        let dev = fs::symlink_metadata(state).ok()?.dev();
        let deps = state.join("rust-deps/bundles").join(bundle.as_str());
        let seed = crate::rust_warm_seed::warm_seed_dir_path(state, seed);
        for root in [deps, seed] {
            if !root.starts_with(state)
                || root
                    .ancestors()
                    .take_while(|p| *p != state)
                    .any(|p| !fs::symlink_metadata(p).is_ok_and(|m| m.is_dir() && m.dev() == dev))
            {
                return None;
            }
            inputs.watch(root, dev)?;
        }
        if !config.backend.is_cargo() {
            inputs.watch(state.join("rust-forge"), dev)?;
        }
        Some(inputs)
    }

    fn new() -> Option<Self> {
        // SAFETY: no pointer arguments. On success this is a new owned descriptor.
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return None;
        }
        Some(Self {
            // SAFETY: the descriptor has not been transferred elsewhere.
            events: unsafe { fs::File::from_raw_fd(fd) },
            dirs: 0,
            path_bytes: 0,
            entries: Vec::new(),
        })
    }

    fn watch(&mut self, path: PathBuf, dev: u64) -> Option<()> {
        self.path_bytes += path.as_os_str().len();
        if self.entries.len() >= MAX_ENTRIES || self.path_bytes > MAX_PATH_BYTES {
            return None;
        }
        let meta = fs::symlink_metadata(&path).ok()?;
        if meta.dev() != dev || !(meta.is_dir() || meta.is_file() && meta.nlink() == 1) {
            return None;
        }
        let dir = meta.is_dir();
        self.entries.push((path.clone(), meta));
        if !dir {
            return Some(());
        }
        self.dirs += 1;
        if self.dirs > MAX_DIRS {
            return None;
        }
        let name = CString::new(path.as_os_str().as_bytes()).ok()?;
        let mask = libc::IN_ONLYDIR
            | libc::IN_DONT_FOLLOW
            | libc::IN_ATTRIB
            | libc::IN_MODIFY
            | libc::IN_CLOSE_WRITE
            | libc::IN_CREATE
            | libc::IN_DELETE
            | libc::IN_DELETE_SELF
            | libc::IN_MOVE
            | libc::IN_MOVE_SELF;
        // SAFETY: name is NUL-terminated and the descriptor remains open for this call.
        if unsafe { libc::inotify_add_watch(self.events.as_raw_fd(), name.as_ptr(), mask) } < 0 {
            return None;
        }
        for child in fs::read_dir(path).ok()? {
            self.watch(child.ok()?.path(), dev)?;
        }
        Some(())
    }

    fn unchanged(mut self) -> bool {
        // Check every inode too: replacing a parent, or writing through a different
        // path, need not generate a child notification on the original directory.
        for (path, old) in self.entries {
            let Ok(now) = fs::symlink_metadata(path) else {
                return false;
            };
            if old.dev() != now.dev()
                || old.ino() != now.ino()
                || old.mode() != now.mode()
                || old.uid() != now.uid()
                || old.gid() != now.gid()
                || old.nlink() != now.nlink()
                || old.len() != now.len()
                || old.ctime() != now.ctime()
                || old.ctime_nsec() != now.ctime_nsec()
                || old.mtime() != now.mtime()
                || old.mtime_nsec() != now.mtime_nsec()
            {
                return false;
            }
        }
        // Any event (including overflow or watch removal) or unexpected error is a miss.
        matches!(self.events.read(&mut [0; 4096]), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
    }
}

impl PodmanRuntime {
    pub(super) fn take_receipt(&self, run: &RunOwnership, marker: &[u8]) -> bool {
        if run.generation.value() != 1 {
            return false;
        }
        let receipt = {
            let mut slot = self.verified_inputs.lock().expect("verified inputs");
            if !slot.as_ref().is_some_and(|r| r.env == run.env_id) {
                return false;
            }
            slot.take().unwrap()
        };
        receipt.marker == SnapshotDigest::from_bytes(marker) && receipt.inputs.unchanged()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_nested_edits_even_with_restored_mtime_and_content() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().join("nested");
        fs::create_dir(&dir).unwrap();
        let file = dir.join("input");
        fs::write(&file, "foo").unwrap();
        let watch = || {
            let mut inputs = Inputs::new().unwrap();
            inputs
                .watch(tmp.path().to_owned(), tmp.path().metadata().unwrap().dev())
                .unwrap();
            inputs
        };
        assert!(watch().unchanged());
        let changed = watch();
        let before = file.metadata().unwrap().modified().unwrap();
        fs::write(&file, "bar").unwrap();
        fs::File::open(&file).unwrap().set_modified(before).unwrap();
        assert!(!changed.unchanged());
        let replaced = watch();
        fs::remove_file(&file).unwrap();
        fs::write(&file, "bar").unwrap();
        assert!(!replaced.unchanged());
        let added = watch();
        fs::write(dir.join("new"), "added").unwrap();
        assert!(!added.unchanged());
    }
}
