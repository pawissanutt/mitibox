//! Pure-Rust quota-enforcing FUSE3 passthrough filesystem (`mitibox-quotafs`).
//!
//! Runs inside `podman unshare` so unprivileged Linux user namespaces (>= 4.18) can enforce a
//! combined persistent writable byte budget across `project`, `home`, and `data` on any backing
//! filesystem (ext4, xfs, btrfs, tmpfs) without root privileges, host XFS project quotas, or
//! `/etc/fuse.conf` edits.

use std::collections::{BTreeSet, HashMap};
use std::ffi::{CStr, CString, OsStr};
use std::fs::{self, OpenOptions};
use std::io::{self, Write};
use std::mem;
use std::os::fd::RawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};

use serde::{Deserialize, Serialize};

/// Composite inode identity `(st_dev, st_ino)` required so files on distinct mounted
/// filesystems (such as kernel overlayfs `merged` mounts inside `backing/`) never collide.
pub type InodeKey = (u64, u64);

/// Fixed metadata charge per directory entry (file, directory, or symlink) so an environment
/// cannot exhaust host inodes/blocks using millions of zero-byte entries.
pub const ENTRY_OVERHEAD_BYTES: u64 = 4096;

const FUSE_KERNEL_VERSION: u32 = 7;
const FUSE_KERNEL_MINOR_VERSION: u32 = 31;
const FUSE_ROOT_ID: u64 = 1;
const FUSE_MAX_WRITE: u32 = 128 * 1024;
const FUSE_READ_BUF_SIZE: usize = 256 * 1024;

// FUSE opcodes (from /usr/include/linux/fuse.h)
const FUSE_LOOKUP: u32 = 1;
const FUSE_FORGET: u32 = 2;
const FUSE_GETATTR: u32 = 3;
const FUSE_SETATTR: u32 = 4;
const FUSE_READLINK: u32 = 5;
const FUSE_SYMLINK: u32 = 6;
const FUSE_MKNOD: u32 = 8;
const FUSE_MKDIR: u32 = 9;
const FUSE_UNLINK: u32 = 10;
const FUSE_RMDIR: u32 = 11;
const FUSE_RENAME: u32 = 12;
const FUSE_LINK: u32 = 13;
const FUSE_OPEN: u32 = 14;
const FUSE_READ: u32 = 15;
const FUSE_WRITE: u32 = 16;
const FUSE_STATFS: u32 = 17;
const FUSE_RELEASE: u32 = 18;
const FUSE_FSYNC: u32 = 20;
const FUSE_SETXATTR: u32 = 21;
const FUSE_GETXATTR: u32 = 22;
const FUSE_LISTXATTR: u32 = 23;
const FUSE_REMOVEXATTR: u32 = 24;
const FUSE_FLUSH: u32 = 25;
const FUSE_INIT: u32 = 26;
const FUSE_OPENDIR: u32 = 27;
const FUSE_READDIR: u32 = 28;
const FUSE_RELEASEDIR: u32 = 29;
const FUSE_FSYNCDIR: u32 = 30;
const FUSE_ACCESS: u32 = 34;
const FUSE_CREATE: u32 = 35;
const FUSE_INTERRUPT: u32 = 36;
const FUSE_DESTROY: u32 = 38;
const FUSE_IOCTL: u32 = 39;
const FUSE_BATCH_FORGET: u32 = 42;
const FUSE_FALLOCATE: u32 = 43;
const FUSE_READDIRPLUS: u32 = 44;
const FUSE_RENAME2: u32 = 45;
const FUSE_LSEEK: u32 = 46;
const FUSE_COPY_FILE_RANGE: u32 = 47;
const FUSE_SYNCFS: u32 = 50;
const FUSE_TMPFILE: u32 = 51;
const FUSE_STATX: u32 = 52;

// FUSE INIT flags
const FUSE_ATOMIC_O_TRUNC: u32 = 1 << 3;
const FUSE_BIG_WRITES: u32 = 1 << 5;
const FUSE_DONT_MASK: u32 = 1 << 6;

// FUSE SETATTR valid bitmask
const FATTR_MODE: u32 = 1 << 0;
const FATTR_UID: u32 = 1 << 1;
const FATTR_GID: u32 = 1 << 2;
const FATTR_SIZE: u32 = 1 << 3;
const FATTR_ATIME: u32 = 1 << 4;
const FATTR_MTIME: u32 = 1 << 5;
const FATTR_FH: u32 = 1 << 6;
const FATTR_ATIME_NOW: u32 = 1 << 7;
const FATTR_MTIME_NOW: u32 = 1 << 8;

const FUSE_ATTR_VALID_SECS: u64 = 0;
const FUSE_ENTRY_VALID_SECS: u64 = 0;

static SHUTDOWN_REQUESTED: AtomicBool = AtomicBool::new(false);

extern "C" fn handle_shutdown_signal(_sig: libc::c_int) {
    SHUTDOWN_REQUESTED.store(true, Ordering::SeqCst);
}

#[derive(Debug, Clone, Copy)]
struct InodeUsage {
    size: u64,
    nlink: u64,
    open_count: u64,
    is_regular: bool,
}

/// Pure-Rust byte quota accounting tracker enforcing a single persistent disk budget.
///
/// Tracks open-unlinked files and composite `(st_dev, st_ino)` keys so kernel overlayfs
/// copy-up, whiteouts, and open-unlinked files cannot bypass the disk cap.
#[derive(Debug)]
pub struct QuotaTracker {
    budget_bytes: u64,
    used_bytes: u64,
    inodes: HashMap<InodeKey, InodeUsage>,
}

/// Specification of one kernel overlayfs mount composed inside an environment's `backing/` dir.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OverlayMountSpec {
    pub rel_subdir: String,
    pub lower_dir: PathBuf,
    pub upper_dir: PathBuf,
    pub work_dir: PathBuf,
}

/// Mounted overlayfs metadata used during initial quota scanning.
#[derive(Debug, Clone)]
pub struct MountedOverlayInfo {
    pub dev: u64,
    pub upper_dir: PathBuf,
    pub merged_dir: PathBuf,
}

impl QuotaTracker {
    pub fn new(budget_bytes: u64) -> Self {
        Self {
            budget_bytes,
            used_bytes: 0,
            inodes: HashMap::new(),
        }
    }

    pub fn budget_bytes(&self) -> u64 {
        self.budget_bytes
    }

    pub fn used_bytes(&self) -> u64 {
        self.used_bytes
    }

    pub fn remaining_bytes(&self) -> u64 {
        self.budget_bytes.saturating_sub(self.used_bytes)
    }

    pub fn is_tracked(&self, key: InodeKey) -> bool {
        self.inodes.contains_key(&key)
    }

    /// Recursively scan `backing_root` without following symlinks and account all existing
    /// persisted entries and regular file sizes against `budget_bytes`.
    pub fn scan_backing_dir(backing_root: &Path, budget_bytes: u64) -> io::Result<Self> {
        Self::scan_backing_with_overlays(backing_root, &[], budget_bytes)
    }

    /// Scan `backing_root` while skipping kernel overlayfs mountpoints and instead accounting
    /// only each overlay's private `upper_dir` entries (including whiteouts).
    ///
    /// Read-only `lowerdir` seed bytes are intentionally NOT charged to the clone's writable
    /// delta budget, while every copy-up, new file, or whiteout IS registered under its
    /// `(merged_dev, merged_ino)` key so subsequent mutations are charged accurately.
    pub fn scan_backing_with_overlays(
        backing_root: &Path,
        overlays: &[MountedOverlayInfo],
        budget_bytes: u64,
    ) -> io::Result<Self> {
        let mut tracker = Self::new(budget_bytes);
        let mut seen_regular_inodes = BTreeSet::new();
        let skip_devs: BTreeSet<u64> = overlays.iter().map(|o| o.dev).collect();
        scan_dir_recursive(
            backing_root,
            &skip_devs,
            &mut tracker,
            &mut seen_regular_inodes,
        )?;
        for ovl in overlays {
            let mut seen_upper_regular = BTreeSet::new();
            scan_overlay_upper_recursive(
                &ovl.upper_dir,
                &ovl.merged_dir,
                Path::new(""),
                ovl.dev,
                &mut tracker,
                &mut seen_upper_regular,
            )?;
        }
        Ok(tracker)
    }

    /// Charge metadata overhead for a newly created overlayfs whiteout entry hiding a lower file.
    pub fn charge_whiteout(&mut self) {
        self.used_bytes = self.used_bytes.saturating_add(ENTRY_OVERHEAD_BYTES);
    }

    /// Check whether creating one new directory entry (+ optional payload bytes) fits in budget.
    pub fn try_reserve_entry(&self, extra_bytes: u64) -> Result<(), i32> {
        let needed = self
            .used_bytes
            .checked_add(ENTRY_OVERHEAD_BYTES)
            .and_then(|v| v.checked_add(extra_bytes))
            .ok_or(libc::ENOSPC)?;
        if needed > self.budget_bytes {
            return Err(libc::ENOSPC);
        }
        Ok(())
    }

    /// Record a newly created (or newly copied-up) inode.
    pub fn register_new_inode(&mut self, key: InodeKey, size: u64, is_regular: bool, open: bool) {
        self.used_bytes = self
            .used_bytes
            .saturating_add(ENTRY_OVERHEAD_BYTES)
            .saturating_add(if is_regular { size } else { 0 });
        self.inodes.insert(
            key,
            InodeUsage {
                size: if is_regular { size } else { 0 },
                nlink: 1,
                open_count: if open { 1 } else { 0 },
                is_regular,
            },
        );
    }

    /// Ensure an inode discovered on lookup/open is tracked and increment its open reference count.
    pub fn on_open(&mut self, key: InodeKey, size: u64, nlink: u64, is_regular: bool) {
        let entry = self.inodes.entry(key).or_insert(InodeUsage {
            size: if is_regular { size } else { 0 },
            nlink: nlink.max(1),
            open_count: 0,
            is_regular,
        });
        entry.open_count = entry.open_count.saturating_add(1);
    }

    /// Decrement open reference count; reclaim bytes only if the inode is also unlinked.
    pub fn on_release(&mut self, key: InodeKey) {
        let mut reclaim = None;
        if let Some(entry) = self.inodes.get_mut(&key) {
            entry.open_count = entry.open_count.saturating_sub(1);
            if entry.nlink == 0 && entry.open_count == 0 {
                reclaim = Some(if entry.is_regular {
                    entry.size
                } else {
                    0
                });
            }
        }
        if let Some(size) = reclaim {
            self.inodes.remove(&key);
            self.used_bytes = self.used_bytes.saturating_sub(size);
        }
    }

    /// Decrement link count on unlink/overwrite. Always releases the directory-entry overhead
    /// immediately; releases regular file payload bytes only when both `nlink == 0` and
    /// `open_count == 0`.
    pub fn on_unlink(&mut self, key: InodeKey, fallback_size: u64, is_regular: bool) {
        self.used_bytes = self.used_bytes.saturating_sub(ENTRY_OVERHEAD_BYTES);
        let mut reclaim = None;
        if let Some(entry) = self.inodes.get_mut(&key) {
            entry.nlink = entry.nlink.saturating_sub(1);
            if entry.nlink == 0 && entry.open_count == 0 {
                reclaim = Some(if entry.is_regular {
                    entry.size
                } else {
                    0
                });
            }
        } else if is_regular {
            reclaim = Some(fallback_size);
        }
        if let Some(size) = reclaim {
            self.inodes.remove(&key);
            self.used_bytes = self.used_bytes.saturating_sub(size);
        }
    }

    /// Release overhead for a removed empty directory.
    pub fn on_rmdir(&mut self, key: InodeKey) {
        self.inodes.remove(&key);
        self.used_bytes = self.used_bytes.saturating_sub(ENTRY_OVERHEAD_BYTES);
    }

    /// Charge overhead for a new hardlink to an existing inode.
    pub fn on_link(&mut self, key: InodeKey, current_size: u64, nlink_before: u64) -> Result<(), i32> {
        self.try_reserve_entry(0)?;
        self.used_bytes = self.used_bytes.saturating_add(ENTRY_OVERHEAD_BYTES);
        let entry = self.inodes.entry(key).or_insert(InodeUsage {
            size: current_size,
            nlink: nlink_before,
            open_count: 0,
            is_regular: true,
        });
        entry.nlink = entry.nlink.saturating_add(1);
        Ok(())
    }

    /// Compute how many bytes of a write at `(offset, requested_len)` fit inside the budget.
    ///
    /// Overwrites wholly inside `current_size` are always allowed even when the quota is full.
    /// When a growing write partially fits, returns the truncated length (POSIX short write).
    /// When zero growth fits, returns `Err(ENOSPC)`.
    pub fn allowed_write_len(
        &self,
        _key: InodeKey,
        current_size: u64,
        offset: u64,
        requested_len: usize,
    ) -> Result<usize, i32> {
        if requested_len == 0 {
            return Ok(0);
        }
        let new_end = offset
            .checked_add(requested_len as u64)
            .ok_or(libc::EFBIG)?;
        if new_end <= current_size {
            return Ok(requested_len);
        }
        let delta = new_end - current_size;
        let remaining = self.remaining_bytes();
        if delta <= remaining {
            return Ok(requested_len);
        }
        if remaining == 0 {
            return Err(libc::ENOSPC);
        }
        let max_end = current_size.saturating_add(remaining);
        if max_end <= offset {
            return Err(libc::ENOSPC);
        }
        let allowed = max_end - offset;
        Ok(allowed.min(requested_len as u64) as usize)
    }

    /// Check whether resizing a regular file from `old_size` to `new_size` fits inside the budget.
    pub fn check_resize(&self, old_size: u64, new_size: u64) -> Result<(), i32> {
        if new_size <= old_size {
            return Ok(());
        }
        let delta = new_size - old_size;
        if delta > self.remaining_bytes() {
            return Err(libc::ENOSPC);
        }
        Ok(())
    }

    /// Update accounting after a regular file's size changed from `old_size` to `new_size`.
    pub fn commit_size_change(&mut self, key: InodeKey, old_size: u64, new_size: u64) {
        if new_size > old_size {
            self.used_bytes = self.used_bytes.saturating_add(new_size - old_size);
        } else if old_size > new_size {
            self.used_bytes = self.used_bytes.saturating_sub(old_size - new_size);
        }
        if let Some(entry) = self.inodes.get_mut(&key) {
            entry.size = new_size;
        } else {
            self.inodes.insert(
                key,
                InodeUsage {
                    size: new_size,
                    nlink: 1,
                    open_count: 0,
                    is_regular: true,
                },
            );
        }
    }
}

fn scan_dir_recursive(
    dir: &Path,
    skip_devs: &BTreeSet<u64>,
    tracker: &mut QuotaTracker,
    seen_regular: &mut BTreeSet<InodeKey>,
) -> io::Result<()> {
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        let ft = meta.file_type();
        let key: InodeKey = (meta.dev(), meta.ino());
        if ft.is_dir() && skip_devs.contains(&meta.dev()) {
            continue;
        }
        tracker.used_bytes = tracker.used_bytes.saturating_add(ENTRY_OVERHEAD_BYTES);
        if ft.is_dir() {
            tracker.inodes.insert(
                key,
                InodeUsage {
                    size: 0,
                    nlink: meta.nlink(),
                    open_count: 0,
                    is_regular: false,
                },
            );
            scan_dir_recursive(&path, skip_devs, tracker, seen_regular)?;
        } else if ft.is_file() {
            let size = meta.len();
            if seen_regular.insert(key) {
                tracker.used_bytes = tracker.used_bytes.saturating_add(size);
            }
            tracker.inodes.insert(
                key,
                InodeUsage {
                    size,
                    nlink: meta.nlink(),
                    open_count: 0,
                    is_regular: true,
                },
            );
        } else {
            tracker.inodes.insert(
                key,
                InodeUsage {
                    size: 0,
                    nlink: meta.nlink(),
                    open_count: 0,
                    is_regular: false,
                },
            );
        }
    }
    Ok(())
}

fn scan_overlay_upper_recursive(
    upper_dir: &Path,
    merged_dir: &Path,
    rel: &Path,
    merged_dev: u64,
    tracker: &mut QuotaTracker,
    seen_upper_regular: &mut BTreeSet<InodeKey>,
) -> io::Result<()> {
    let entries = match fs::read_dir(upper_dir) {
        Ok(it) => it,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    for entry in entries {
        let entry = entry?;
        let name = entry.file_name();
        let upper_path = entry.path();
        let rel_path = if rel.as_os_str().is_empty() {
            PathBuf::from(&name)
        } else {
            rel.join(&name)
        };
        let upper_meta = fs::symlink_metadata(&upper_path)?;
        let mode = upper_meta.mode();
        // Overlayfs whiteout: character device with rdev (0, 0).
        if (mode & libc::S_IFMT) == libc::S_IFCHR && upper_meta.rdev() == 0 {
            tracker.used_bytes = tracker.used_bytes.saturating_add(ENTRY_OVERHEAD_BYTES);
            continue;
        }
        let merged_path = merged_dir.join(&rel_path);
        let merged_key: InodeKey = match fs::symlink_metadata(&merged_path) {
            Ok(mm) => (mm.dev(), mm.ino()),
            Err(_) => (merged_dev, upper_meta.ino()),
        };
        let ft = upper_meta.file_type();
        tracker.used_bytes = tracker.used_bytes.saturating_add(ENTRY_OVERHEAD_BYTES);
        if ft.is_dir() {
            tracker.inodes.insert(
                merged_key,
                InodeUsage {
                    size: 0,
                    nlink: upper_meta.nlink(),
                    open_count: 0,
                    is_regular: false,
                },
            );
            scan_overlay_upper_recursive(
                &upper_path,
                merged_dir,
                &rel_path,
                merged_dev,
                tracker,
                seen_upper_regular,
            )?;
        } else if ft.is_file() {
            let size = upper_meta.len();
            let upper_key = (upper_meta.dev(), upper_meta.ino());
            if seen_upper_regular.insert(upper_key) {
                tracker.used_bytes = tracker.used_bytes.saturating_add(size);
            }
            tracker.inodes.insert(
                merged_key,
                InodeUsage {
                    size,
                    nlink: upper_meta.nlink(),
                    open_count: 0,
                    is_regular: true,
                },
            );
        } else {
            tracker.inodes.insert(
                merged_key,
                InodeUsage {
                    size: 0,
                    nlink: upper_meta.nlink(),
                    open_count: 0,
                    is_regular: false,
                },
            );
        }
    }
    Ok(())
}

// --- Linux FUSE 7.x ABI structs (verified against /usr/include/linux/fuse.h) ---

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseInHeader {
    len: u32,
    opcode: u32,
    unique: u64,
    nodeid: u64,
    uid: u32,
    gid: u32,
    pid: u32,
    total_extlen: u16,
    padding: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseOutHeader {
    len: u32,
    error: i32,
    unique: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseAttr {
    ino: u64,
    size: u64,
    blocks: u64,
    atime: u64,
    mtime: u64,
    ctime: u64,
    atimensec: u32,
    mtimensec: u32,
    ctimensec: u32,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    rdev: u32,
    blksize: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseEntryOut {
    nodeid: u64,
    generation: u64,
    entry_valid: u64,
    attr_valid: u64,
    entry_valid_nsec: u32,
    attr_valid_nsec: u32,
    attr: FuseAttr,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseAttrOut {
    attr_valid: u64,
    attr_valid_nsec: u32,
    dummy: u32,
    attr: FuseAttr,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseInitIn {
    major: u32,
    minor: u32,
    max_readahead: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseInitOut {
    major: u32,
    minor: u32,
    max_readahead: u32,
    flags: u32,
    max_background: u16,
    congestion_threshold: u16,
    max_write: u32,
    time_gran: u32,
    max_pages: u16,
    map_alignment: u16,
    flags2: u32,
    max_stack_depth: u32,
    request_timeout: u16,
    unused: [u16; 11],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseOpenIn {
    flags: u32,
    open_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseCreateIn {
    flags: u32,
    mode: u32,
    umask: u32,
    open_flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseOpenOut {
    fh: u64,
    open_flags: u32,
    backing_id: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseReadIn {
    fh: u64,
    offset: u64,
    size: u32,
    read_flags: u32,
    lock_owner: u64,
    flags: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseWriteIn {
    fh: u64,
    offset: u64,
    size: u32,
    write_flags: u32,
    lock_owner: u64,
    flags: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseWriteOut {
    size: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseSetattrIn {
    valid: u32,
    padding: u32,
    fh: u64,
    size: u64,
    lock_owner: u64,
    atime: u64,
    mtime: u64,
    ctime: u64,
    atimensec: u32,
    mtimensec: u32,
    ctimensec: u32,
    mode: u32,
    unused4: u32,
    uid: u32,
    gid: u32,
    unused5: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseReleaseIn {
    fh: u64,
    flags: u32,
    release_flags: u32,
    lock_owner: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseFsyncIn {
    fh: u64,
    fsync_flags: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseMkdirIn {
    mode: u32,
    umask: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseMknodIn {
    mode: u32,
    rdev: u32,
    umask: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseRenameIn {
    newdir: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseRename2In {
    newdir: u64,
    flags: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseLinkIn {
    oldnodeid: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseFallocateIn {
    fh: u64,
    offset: u64,
    length: u64,
    mode: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseLseekIn {
    fh: u64,
    offset: u64,
    whence: u32,
    padding: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseLseekOut {
    offset: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseKstatfs {
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    bsize: u32,
    namelen: u32,
    frsize: u32,
    padding: u32,
    spare: [u32; 6],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseForgetIn {
    nlookup: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseBatchForgetIn {
    count: u32,
    dummy: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseForgetOne {
    nodeid: u64,
    nlookup: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseDirent {
    ino: u64,
    off: u64,
    namelen: u32,
    dtype: u32,
}

fn read_struct<T: Copy>(bytes: &[u8]) -> Result<T, i32> {
    let size = mem::size_of::<T>();
    if bytes.len() < size {
        return Err(libc::EINVAL);
    }
    let mut val = mem::MaybeUninit::<T>::uninit();
    // SAFETY: `bytes.len() >= size` and `T` is a plain `#[repr(C)]` Copy struct.
    unsafe {
        ptr::copy_nonoverlapping(bytes.as_ptr(), val.as_mut_ptr() as *mut u8, size);
        Ok(val.assume_init())
    }
}

fn as_bytes<T: Copy>(val: &T) -> &[u8] {
    // SAFETY: `T` is a plain `#[repr(C)]` Copy struct with no padding references.
    unsafe { std::slice::from_raw_parts((val as *const T) as *const u8, mem::size_of::<T>()) }
}

fn validate_single_name(raw: &[u8]) -> Result<CString, i32> {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    let slice = &raw[..end];
    if slice.is_empty() || slice == b"." || slice == b".." || slice.contains(&b'/') {
        return Err(libc::EINVAL);
    }
    CString::new(slice).map_err(|_| libc::EINVAL)
}

fn parse_cstr_slice(raw: &[u8]) -> Result<(CString, usize), i32> {
    let pos = raw.iter().position(|&b| b == 0).ok_or(libc::EINVAL)?;
    let cstr = CString::new(&raw[..pos]).map_err(|_| libc::EINVAL)?;
    Ok((cstr, pos + 1))
}

fn stat_to_fuse_attr(st: &libc::stat) -> FuseAttr {
    FuseAttr {
        ino: st.st_ino,
        size: st.st_size.max(0) as u64,
        blocks: st.st_blocks.max(0) as u64,
        atime: st.st_atime.max(0) as u64,
        mtime: st.st_mtime.max(0) as u64,
        ctime: st.st_ctime.max(0) as u64,
        atimensec: st.st_atime_nsec.max(0) as u32,
        mtimensec: st.st_mtime_nsec.max(0) as u32,
        ctimensec: st.st_ctime_nsec.max(0) as u32,
        mode: st.st_mode,
        nlink: st.st_nlink as u32,
        uid: st.st_uid,
        gid: st.st_gid,
        rdev: st.st_rdev as u32,
        blksize: st.st_blksize.max(4096) as u32,
        flags: 0,
    }
}

fn fstat_fd(fd: RawFd) -> Result<libc::stat, i32> {
    let mut st = mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `fd` is a valid open descriptor (including `O_PATH`) and `st` is valid memory.
    let rc = unsafe { libc::fstat(fd, st.as_mut_ptr()) };
    if rc != 0 {
        return Err(last_errno());
    }
    // SAFETY: `fstat` succeeded and initialized `st`.
    Ok(unsafe { st.assume_init() })
}

fn fstatat_nofollow(dir_fd: RawFd, name: &CStr) -> Result<libc::stat, i32> {
    let mut st = mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: valid dir fd and NUL-terminated `name`.
    let rc = unsafe { libc::fstatat(dir_fd, name.as_ptr(), st.as_mut_ptr(), libc::AT_SYMLINK_NOFOLLOW) };
    if rc != 0 {
        return Err(last_errno());
    }
    // SAFETY: `fstatat` succeeded.
    Ok(unsafe { st.assume_init() })
}

fn last_errno() -> i32 {
    io::Error::last_os_error().raw_os_error().unwrap_or(libc::EIO)
}

fn open_proc_fd_path(fd: RawFd) -> CString {
    CString::new(format!("/proc/self/fd/{fd}")).expect("numeric fd path has no NUL")
}

fn is_regular_mode(mode: u32) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFREG
}

fn is_dir_mode(mode: u32) -> bool {
    (mode & libc::S_IFMT) == libc::S_IFDIR
}

fn stat_key(st: &libc::stat) -> InodeKey {
    (st.st_dev, st.st_ino)
}

fn validate_overlay_path(p: &Path, label: &str) -> Result<CString, String> {
    if !p.is_absolute() {
        return Err(format!("overlay {label} path must be absolute: {}", p.display()));
    }
    let bytes = p.as_os_str().as_bytes();
    if bytes.contains(&0) || bytes.contains(&b',') || bytes.contains(&b':') {
        return Err(format!(
            "overlay {label} path contains forbidden ',', ':', or NUL character: {}",
            p.display()
        ));
    }
    CString::new(bytes).map_err(|_| format!("overlay {label} path contains NUL"))
}

fn validate_rel_subdir(rel: &str) -> Result<(), String> {
    if rel.is_empty() || rel.starts_with('/') {
        return Err(format!("invalid overlay rel_subdir '{rel}'"));
    }
    for comp in Path::new(rel).components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(format!(
                "overlay rel_subdir '{rel}' contains non-normal path component"
            ));
        }
    }
    Ok(())
}

/// Mount an unprivileged kernel `overlayfs` using `userxattr` and return the mounted `st_dev`.
pub fn mount_kernel_overlay(
    lower: &Path,
    upper: &Path,
    work: &Path,
    target: &Path,
) -> Result<u64, String> {
    validate_overlay_path(lower, "lowerdir")?;
    validate_overlay_path(upper, "upperdir")?;
    validate_overlay_path(work, "workdir")?;
    let target_cstr = validate_overlay_path(target, "target")?;

    let opts = format!(
        "userxattr,lowerdir={},upperdir={},workdir={}",
        lower.display(),
        upper.display(),
        work.display()
    );
    let opts_cstr =
        CString::new(opts).map_err(|_| "overlay mount options contain NUL byte".to_string())?;
    // SAFETY: valid NUL-terminated strings for kernel overlayfs mount inside user namespace.
    let rc = unsafe {
        libc::mount(
            c"overlay".as_ptr(),
            target_cstr.as_ptr(),
            c"overlay".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            opts_cstr.as_ptr() as *const libc::c_void,
        )
    };
    if rc != 0 {
        return Err(format!(
            "mount -t overlay (userxattr) failed at '{}': {}",
            target.display(),
            io::Error::last_os_error()
        ));
    }
    let meta = fs::symlink_metadata(target).map_err(|e| {
        // SAFETY: clean up mount if stat fails.
        unsafe {
            libc::umount2(target_cstr.as_ptr(), libc::MNT_DETACH);
        }
        format!("failed to stat mounted overlay '{}': {e}", target.display())
    })?;
    Ok(meta.dev())
}

/// Unmount a previously mounted overlayfs path lazily.
pub fn unmount_overlay_path(target: &Path) {
    if let Ok(c) = CString::new(target.as_os_str().as_bytes()) {
        // SAFETY: valid NUL-terminated path string.
        unsafe {
            libc::umount2(c.as_ptr(), libc::MNT_DETACH);
        }
    }
}

/// Probe unprivileged kernel `overlayfs` (`userxattr`) inside `podman unshare` for exact
/// unchanged mtime preservation, copy-up isolation, whiteout deletion, and opaque dir recreation.
pub fn probe_kernel_overlay(probe_dir: &Path) -> Result<(), String> {
    let lower = probe_dir.join("lower");
    let upper = probe_dir.join("upper");
    let work = probe_dir.join("work");
    let merged = probe_dir.join("merged");
    let sub_lower = lower.join("sub");
    for d in [&sub_lower, &upper, &work, &merged] {
        fs::create_dir_all(d).map_err(|e| format!("overlay probe mkdir failed: {e}"))?;
    }
    let keep = sub_lower.join("keep.txt");
    let edit = sub_lower.join("edit.txt");
    let del = sub_lower.join("del.txt");
    fs::write(&keep, b"keep-seed").map_err(|e| format!("overlay probe write failed: {e}"))?;
    fs::write(&edit, b"edit-seed").map_err(|e| format!("overlay probe write failed: {e}"))?;
    fs::write(&del, b"del-seed").map_err(|e| format!("overlay probe write failed: {e}"))?;
    let keep_lower_meta =
        fs::symlink_metadata(&keep).map_err(|e| format!("overlay probe stat failed: {e}"))?;

    let probe_res = (|| -> Result<(), String> {
        mount_kernel_overlay(&lower, &upper, &work, &merged)?;
        let ops_res = (|| -> Result<(), String> {
            let keep_merged_meta = fs::symlink_metadata(merged.join("sub/keep.txt"))
                .map_err(|e| format!("merged keep stat failed: {e}"))?;
            if keep_merged_meta.mtime() != keep_lower_meta.mtime()
                || keep_merged_meta.mtime_nsec() != keep_lower_meta.mtime_nsec()
            {
                return Err("overlayfs did not preserve exact nanosecond mtime".to_string());
            }
            fs::write(merged.join("sub/edit.txt"), b"edited")
                .map_err(|e| format!("overlay copy-up write failed: {e}"))?;
            if fs::read(&edit).map_err(|e| e.to_string())? != b"edit-seed" {
                return Err("overlay copy-up mutated lowerdir".to_string());
            }
            fs::remove_file(merged.join("sub/del.txt"))
                .map_err(|e| format!("overlay whiteout unlink failed: {e}"))?;
            if merged.join("sub/del.txt").exists() {
                return Err("overlay whiteout failed to hide deleted file".to_string());
            }
            if fs::read(&del).map_err(|e| e.to_string())? != b"del-seed" {
                return Err("overlay whiteout mutated lowerdir".to_string());
            }
            fs::remove_dir_all(merged.join("sub"))
                .map_err(|e| format!("overlay rmdir failed: {e}"))?;
            fs::create_dir(merged.join("sub"))
                .map_err(|e| format!("overlay opaque mkdir failed: {e}"))?;
            if merged.join("sub/keep.txt").exists() {
                return Err("overlay opaque dir leaked lower entry".to_string());
            }
            Ok(())
        })();
        unmount_overlay_path(&merged);
        ops_res
    })();

    let _ = crate::rust_deps::remove_readonly_tree(&upper);
    let _ = crate::rust_deps::remove_readonly_tree(&work);
    let _ = crate::rust_deps::remove_readonly_tree(&lower);
    let _ = fs::remove_dir(&merged);
    probe_res
}

struct NodeEntry {
    path_fd: RawFd,
    backing_key: InodeKey,
    nlookup: u64,
    generation: u64,
}

struct OpenFile {
    fd: RawFd,
    backing_key: InodeKey,
    is_regular: bool,
    tracked: bool,
}

struct CachedDirEntry {
    ino: u64,
    dtype: u32,
    name: Vec<u8>,
}

/// Probe whether the current user namespace can mount and unmount a `fuse.mitibox` filesystem.
pub fn probe_fuse_mount(probe_dir: &Path) -> Result<(), String> {
    let mnt_cstr = CString::new(probe_dir.as_os_str().as_bytes())
        .map_err(|_| "probe mountpoint contains NUL byte".to_string())?;
    // SAFETY: opening `/dev/fuse` with O_RDWR | O_CLOEXEC.
    let fuse_fd = unsafe { libc::open(c"/dev/fuse".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fuse_fd < 0 {
        return Err(format!("failed to open /dev/fuse: {}", io::Error::last_os_error()));
    }
    let opts = format!(
        "fd={fuse_fd},rootmode=040000,user_id=0,group_id=0,allow_other,default_permissions"
    );
    let opts_cstr = CString::new(opts).expect("options contain no NUL");
    // SAFETY: valid C strings and open `/dev/fuse` descriptor.
    let rc = unsafe {
        libc::mount(
            c"mitibox-quotafs".as_ptr(),
            mnt_cstr.as_ptr(),
            c"fuse.mitibox".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            opts_cstr.as_ptr() as *const libc::c_void,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        // SAFETY: valid open fd.
        unsafe {
            libc::close(fuse_fd);
        }
        return Err(format!(
            "unprivileged FUSE mount probe failed (requires Linux >= 4.18 userns FUSE support and /dev/fuse): {err}"
        ));
    }
    // SAFETY: immediately detach probe mount and close fd.
    unsafe {
        libc::umount2(mnt_cstr.as_ptr(), libc::MNT_DETACH);
        libc::close(fuse_fd);
    }
    Ok(())
}

/// Like [`probe_fuse_mount`], but creates no directory: the mount covers an existing one inside a
/// mount namespace that belongs to this process alone and disappears with it.
pub fn probe_fuse_mount_privately() -> Result<(), String> {
    // SAFETY: `unshare` takes no pointers; the `mount` arguments are valid C strings or null,
    // which `MS_REC | MS_PRIVATE` permits.
    let private = unsafe {
        libc::unshare(libc::CLONE_NEWNS) == 0
            && libc::mount(
                std::ptr::null(),
                c"/".as_ptr(),
                std::ptr::null(),
                libc::MS_REC | libc::MS_PRIVATE,
                std::ptr::null(),
            ) == 0
    };
    if !private {
        return Err(format!(
            "could not create a private mount namespace: {}",
            io::Error::last_os_error()
        ));
    }
    probe_fuse_mount(Path::new("/proc"))
}

/// Persisted process identity for a detached `mitibox-quotafs` helper so a restarted daemon can
/// verify PID reuse safety before sending termination signals.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QuotaFsMeta {
    pub pid: u32,
    pub start_time_ticks: u64,
    pub mountpoint: String,
    /// Actual limit installed in the serving tracker. Absent on pre-1.1 helpers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budget_bytes: Option<u64>,
    #[serde(default)]
    pub extra_mountpoints: Vec<String>,
}

/// Options controlling `mitibox-quotafs` lifetime and metadata persistence.
#[derive(Debug, Clone, Default)]
pub struct QuotaFsOptions {
    /// When true, ignore stdin EOF so the mount stays alive across daemon shutdown/restart.
    pub persist: bool,
    /// Optional metadata file path written atomically (`0600`) after `mount(2)` succeeds and
    /// before emitting `READY\n`.
    pub pid_file: Option<PathBuf>,
    /// Optional JSON file containing `Vec<OverlayMountSpec>` to mount inside `backing/` before
    /// starting FUSE and unmount in reverse order after FUSE exits.
    pub overlay_spec: Option<PathBuf>,
}

/// Parse field 22 (`starttime` in clock ticks since boot) from `/proc/<pid>/stat`,
/// correctly handling process names (`comm`) containing spaces or parentheses.
pub fn parse_proc_stat_starttime(stat_contents: &str) -> Option<u64> {
    let close_paren = stat_contents.rfind(')')?;
    let rest = stat_contents.get(close_paren + 1..)?;
    // Fields after `(comm)` start at field 3 (`state` = index 0), so field 22 is index 19.
    rest.split_ascii_whitespace().nth(19)?.parse::<u64>().ok()
}

/// Read field 22 (`starttime`) from `/proc/<pid>/stat` for a live process.
pub fn read_proc_starttime(pid: u32) -> Option<u64> {
    let contents = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_proc_stat_starttime(&contents)
}

fn write_quotafs_meta_atomic(path: &Path, meta: &QuotaFsMeta) -> Result<(), String> {
    let parent = path
        .parent()
        .ok_or_else(|| "quotafs pid-file has no parent directory".to_string())?;
    let tmp = parent.join(format!(".quotafs-meta.tmp.{}", std::process::id()));
    let encoded = serde_json::to_vec(meta)
        .map_err(|e| format!("failed to encode quotafs metadata: {e}"))?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| format!("failed to create temp quotafs metadata file: {e}"))?;
    if let Err(e) = file.write_all(&encoded).and_then(|_| file.sync_all()) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to write quotafs metadata file: {e}"));
    }
    drop(file);
    if let Err(e) = fs::rename(&tmp, path) {
        let _ = fs::remove_file(&tmp);
        return Err(format!("failed to commit quotafs metadata file: {e}"));
    }
    Ok(())
}

/// Mount `backing_dir` at `mountpoint` enforcing `budget_bytes`, emit `READY\n` on stdout,
/// and serve FUSE requests until EOF on stdin, `SIGTERM`/`SIGINT`, or kernel unmount.
pub fn run_quotafs(backing_dir: &Path, mountpoint: &Path, budget_bytes: u64) -> Result<(), String> {
    run_quotafs_with_options(backing_dir, mountpoint, budget_bytes, &QuotaFsOptions::default())
}

/// Mount `backing_dir` at `mountpoint` enforcing `budget_bytes` with explicit persistence and
/// PID metadata options.
pub fn run_quotafs_with_options(
    backing_dir: &Path,
    mountpoint: &Path,
    budget_bytes: u64,
    opts: &QuotaFsOptions,
) -> Result<(), String> {
    if budget_bytes == 0 {
        return Err("budget_bytes must be > 0".to_string());
    }
    let backing_cstr = CString::new(backing_dir.as_os_str().as_bytes())
        .map_err(|_| "backing directory contains NUL byte".to_string())?;
    let mnt_cstr = CString::new(mountpoint.as_os_str().as_bytes())
        .map_err(|_| "mountpoint contains NUL byte".to_string())?;

    // Mount any requested kernel overlayfs layers inside `backing_dir` BEFORE scanning quota
    // and opening the FUSE mount, so `crun` and FUSE share the exact same mounted overlays.
    let mut mounted_overlays: Vec<MountedOverlayInfo> = Vec::new();
    let mut extra_mountpoints_str: Vec<String> = Vec::new();
    let mut extra_mountpoints_cstr: Vec<CString> = Vec::new();
    if let Some(ref spec_path) = opts.overlay_spec {
        let raw = fs::read(spec_path).map_err(|e| {
            format!(
                "failed to read overlay spec '{}': {e}",
                spec_path.display()
            )
        })?;
        let specs: Vec<OverlayMountSpec> = serde_json::from_slice(&raw)
            .map_err(|e| format!("failed to parse overlay spec JSON: {e}"))?;
        for spec in specs {
            if let Err(err) = validate_rel_subdir(&spec.rel_subdir) {
                for mp in extra_mountpoints_cstr.iter().rev() {
                    unsafe {
                        libc::umount2(mp.as_ptr(), libc::MNT_DETACH);
                    }
                }
                return Err(err);
            }
            let merged_dir = backing_dir.join(&spec.rel_subdir);
            let target_cstr = match validate_overlay_path(&merged_dir, "merged") {
                Ok(c) => c,
                Err(err) => {
                    for mp in extra_mountpoints_cstr.iter().rev() {
                        unsafe {
                            libc::umount2(mp.as_ptr(), libc::MNT_DETACH);
                        }
                    }
                    return Err(err);
                }
            };
            match mount_kernel_overlay(&spec.lower_dir, &spec.upper_dir, &spec.work_dir, &merged_dir)
            {
                Ok(dev) => {
                    extra_mountpoints_str.push(merged_dir.to_string_lossy().into_owned());
                    extra_mountpoints_cstr.push(target_cstr);
                    mounted_overlays.push(MountedOverlayInfo {
                        dev,
                        upper_dir: spec.upper_dir,
                        merged_dir,
                    });
                }
                Err(err) => {
                    for mp in extra_mountpoints_cstr.iter().rev() {
                        unsafe {
                            libc::umount2(mp.as_ptr(), libc::MNT_DETACH);
                        }
                    }
                    return Err(err);
                }
            }
        }
    }

    let unmount_overlays = |mps: &[CString]| {
        for mp in mps.iter().rev() {
            // SAFETY: valid NUL-terminated path strings.
            unsafe {
                libc::umount2(mp.as_ptr(), libc::MNT_DETACH);
            }
        }
    };

    let overlay_devs: BTreeSet<u64> = mounted_overlays.iter().map(|o| o.dev).collect();
    let quota = match QuotaTracker::scan_backing_with_overlays(
        backing_dir,
        &mounted_overlays,
        budget_bytes,
    ) {
        Ok(q) => q,
        Err(e) => {
            unmount_overlays(&extra_mountpoints_cstr);
            return Err(format!(
                "failed to scan backing directory {}: {e}",
                backing_dir.display()
            ));
        }
    };

    // SAFETY: opening backing root with O_PATH | O_DIRECTORY | O_CLOEXEC.
    let root_fd = unsafe {
        libc::open(
            backing_cstr.as_ptr(),
            libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC,
        )
    };
    if root_fd < 0 {
        let err = io::Error::last_os_error();
        unmount_overlays(&extra_mountpoints_cstr);
        return Err(format!(
            "failed to open backing directory {}: {err}",
            backing_dir.display()
        ));
    }
    let root_st = fstat_fd(root_fd).map_err(|errno| {
        unsafe {
            libc::close(root_fd);
        }
        unmount_overlays(&extra_mountpoints_cstr);
        format!("failed to stat backing root: errno {errno}")
    })?;

    // SAFETY: install async-signal-safe shutdown handlers and ignore SIGPIPE so a detached
    // persistent helper survives daemon stdout closure.
    unsafe {
        libc::signal(libc::SIGTERM, handle_shutdown_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGINT, handle_shutdown_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGPIPE, libc::SIG_IGN);
    }

    // SAFETY: open `/dev/fuse`.
    let fuse_fd = unsafe { libc::open(c"/dev/fuse".as_ptr(), libc::O_RDWR | libc::O_CLOEXEC) };
    if fuse_fd < 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(root_fd);
        }
        unmount_overlays(&extra_mountpoints_cstr);
        return Err(format!("failed to open /dev/fuse: {err}"));
    }

    let opts_str = format!(
        "fd={fuse_fd},rootmode=040000,user_id=0,group_id=0,allow_other,default_permissions"
    );
    let opts_cstr = CString::new(opts_str).expect("mount options contain no NUL");
    // SAFETY: valid C strings and open `/dev/fuse` fd.
    let rc = unsafe {
        libc::mount(
            c"mitibox-quotafs".as_ptr(),
            mnt_cstr.as_ptr(),
            c"fuse.mitibox".as_ptr(),
            libc::MS_NOSUID | libc::MS_NODEV,
            opts_cstr.as_ptr() as *const libc::c_void,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        unsafe {
            libc::close(fuse_fd);
            libc::close(root_fd);
        }
        unmount_overlays(&extra_mountpoints_cstr);
        return Err(format!("failed to mount fuse.mitibox at {}: {err}", mountpoint.display()));
    }

    let mut server = QuotaFsServer::new(
        fuse_fd,
        root_fd,
        stat_key(&root_st),
        quota,
        overlay_devs,
        extra_mountpoints_cstr,
    );

    if let Some(ref pid_file) = opts.pid_file {
        let pid = std::process::id();
        let start_time_ticks = match read_proc_starttime(pid) {
            Some(t) => t,
            None => {
                server.cleanup_and_unmount(&mnt_cstr);
                return Err("failed to read /proc/self/stat starttime for quotafs metadata".to_string());
            }
        };
        let meta = QuotaFsMeta {
            pid,
            start_time_ticks,
            mountpoint: mountpoint.to_string_lossy().into_owned(),
            budget_bytes: Some(server.quota.budget_bytes()),
            extra_mountpoints: extra_mountpoints_str,
        };
        if let Err(err) = write_quotafs_meta_atomic(pid_file, &meta) {
            server.cleanup_and_unmount(&mnt_cstr);
            return Err(err);
        }
    }

    // Signal readiness to parent daemon only after mount(2) and metadata commit succeeded.
    {
        let mut stdout = io::stdout().lock();
        let _ = stdout.write_all(b"READY\n").and_then(|_| stdout.flush());
        if !opts.persist {
            // In non-persistent mode, failing to notify the parent must abort cleanly.
            if let Err(err) = stdout.flush() {
                server.cleanup_and_unmount(&mnt_cstr);
                return Err(format!("failed to write READY signal: {err}"));
            }
        }
    }

    server.serve_loop(!opts.persist);
    server.cleanup_and_unmount(&mnt_cstr);
    Ok(())
}

struct QuotaFsServer {
    fuse_fd: RawFd,
    nodes: HashMap<u64, NodeEntry>,
    key_to_nodeid: HashMap<InodeKey, u64>,
    next_nodeid: u64,
    next_generation: u64,
    files: HashMap<u64, OpenFile>,
    dirs: HashMap<u64, Vec<CachedDirEntry>>,
    next_fh: u64,
    quota: QuotaTracker,
    overlay_devs: BTreeSet<u64>,
    extra_mountpoints: Vec<CString>,
    dont_mask: bool,
    cleaned_up: bool,
}

impl QuotaFsServer {
    fn new(
        fuse_fd: RawFd,
        root_fd: RawFd,
        root_key: InodeKey,
        quota: QuotaTracker,
        overlay_devs: BTreeSet<u64>,
        extra_mountpoints: Vec<CString>,
    ) -> Self {
        let mut nodes = HashMap::new();
        nodes.insert(
            FUSE_ROOT_ID,
            NodeEntry {
                path_fd: root_fd,
                backing_key: root_key,
                nlookup: 1,
                generation: 1,
            },
        );
        let mut key_to_nodeid = HashMap::new();
        key_to_nodeid.insert(root_key, FUSE_ROOT_ID);
        Self {
            fuse_fd,
            nodes,
            key_to_nodeid,
            next_nodeid: FUSE_ROOT_ID + 1,
            next_generation: 2,
            files: HashMap::new(),
            dirs: HashMap::new(),
            next_fh: 1,
            quota,
            overlay_devs,
            extra_mountpoints,
            dont_mask: false,
            cleaned_up: false,
        }
    }

    fn is_overlay_dev(&self, dev: u64) -> bool {
        self.overlay_devs.contains(&dev)
    }

    fn serve_loop(&mut self, watch_stdin: bool) {
        let mut buf = vec![0u8; FUSE_READ_BUF_SIZE];
        let mut pfds = [
            libc::pollfd {
                fd: self.fuse_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN | libc::POLLHUP,
                revents: 0,
            },
        ];
        let nfds: libc::nfds_t = if watch_stdin { 2 } else { 1 };

        while !SHUTDOWN_REQUESTED.load(Ordering::SeqCst) {
            pfds[0].revents = 0;
            pfds[1].revents = 0;
            // SAFETY: valid pollfd array with length `nfds <= 2`.
            let ready = unsafe { libc::poll(pfds.as_mut_ptr(), nfds, 250) };
            if ready < 0 {
                let errno = last_errno();
                if errno == libc::EINTR {
                    continue;
                }
                break;
            }
            if ready == 0 {
                continue;
            }
            if watch_stdin {
                if pfds[1].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                    break;
                }
                if pfds[1].revents & libc::POLLIN != 0 {
                    let mut drain = [0u8; 64];
                    // SAFETY: reading from stdin to detect EOF (parent closed pipe).
                    let n = unsafe {
                        libc::read(
                            libc::STDIN_FILENO,
                            drain.as_mut_ptr() as *mut libc::c_void,
                            drain.len(),
                        )
                    };
                    if n <= 0 {
                        break;
                    }
                }
            }
            if pfds[0].revents & libc::POLLIN != 0 {
                // SAFETY: reading one FUSE request from `/dev/fuse`.
                let n = unsafe {
                    libc::read(
                        self.fuse_fd,
                        buf.as_mut_ptr() as *mut libc::c_void,
                        buf.len(),
                    )
                };
                if n < 0 {
                    let errno = last_errno();
                    if errno == libc::EINTR || errno == libc::ENOENT {
                        continue;
                    }
                    if errno == libc::ENODEV {
                        break;
                    }
                    break;
                }
                let n = n as usize;
                if n < mem::size_of::<FuseInHeader>() {
                    continue;
                }
                self.dispatch(&buf[..n]);
            }
        }
    }

    fn cleanup_and_unmount(&mut self, mnt_cstr: &CStr) {
        if self.cleaned_up {
            return;
        }
        self.cleaned_up = true;
        for (_, open_file) in self.files.drain() {
            // SAFETY: closing owned backing file descriptor.
            unsafe {
                libc::close(open_file.fd);
            }
        }
        self.dirs.clear();
        for (_, node) in self.nodes.drain() {
            // SAFETY: closing owned O_PATH descriptor.
            unsafe {
                libc::close(node.path_fd);
            }
        }
        // SAFETY: lazily detach FUSE mountpoint first, then underlying overlayfs mounts in reverse
        // order, and close `/dev/fuse`.
        unsafe {
            libc::umount2(mnt_cstr.as_ptr(), libc::MNT_DETACH);
            for mp in self.extra_mountpoints.iter().rev() {
                libc::umount2(mp.as_ptr(), libc::MNT_DETACH);
            }
            libc::close(self.fuse_fd);
        }
    }

    fn reply_bytes(&self, unique: u64, error: i32, payload: &[u8]) {
        let total_len = mem::size_of::<FuseOutHeader>() + payload.len();
        let header = FuseOutHeader {
            len: total_len as u32,
            error,
            unique,
        };
        let mut out = Vec::with_capacity(total_len);
        out.extend_from_slice(as_bytes(&header));
        out.extend_from_slice(payload);
        // SAFETY: writing one complete FUSE response message to `/dev/fuse`.
        // ENOENT occurs if the kernel interrupted the request before reply.
        unsafe {
            libc::write(
                self.fuse_fd,
                out.as_ptr() as *const libc::c_void,
                out.len(),
            );
        }
    }

    fn reply_ok(&self, unique: u64, payload: &[u8]) {
        self.reply_bytes(unique, 0, payload);
    }

    fn reply_err(&self, unique: u64, errno: i32) {
        let err = if errno > 0 { -errno } else { errno };
        self.reply_bytes(unique, err, &[]);
    }

    fn node_fd(&self, nodeid: u64) -> Result<RawFd, i32> {
        self.nodes
            .get(&nodeid)
            .map(|n| n.path_fd)
            .ok_or(libc::ENOENT)
    }

    fn register_or_lookup_child(&mut self, parent_fd: RawFd, name: &CStr) -> Result<FuseEntryOut, i32> {
        // SAFETY: open child with O_PATH | O_NOFOLLOW | O_CLOEXEC.
        let child_fd = unsafe {
            libc::openat(
                parent_fd,
                name.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        };
        if child_fd < 0 {
            return Err(last_errno());
        }
        let st = match fstat_fd(child_fd) {
            Ok(s) => s,
            Err(errno) => {
                unsafe {
                    libc::close(child_fd);
                }
                return Err(errno);
            }
        };

        let key = stat_key(&st);
        let (nodeid, generation) = if let Some(&existing_id) = self.key_to_nodeid.get(&key) {
            // Keep existing nodeid and bump lookup count; close duplicate path_fd.
            unsafe {
                libc::close(child_fd);
            }
            let node = self.nodes.get_mut(&existing_id).expect("node exists");
            node.nlookup = node.nlookup.saturating_add(1);
            (existing_id, node.generation)
        } else {
            let nodeid = self.next_nodeid;
            self.next_nodeid += 1;
            let generation = self.next_generation;
            self.next_generation += 1;
            self.key_to_nodeid.insert(key, nodeid);
            self.nodes.insert(
                nodeid,
                NodeEntry {
                    path_fd: child_fd,
                    backing_key: key,
                    nlookup: 1,
                    generation,
                },
            );
            (nodeid, generation)
        };

        Ok(FuseEntryOut {
            nodeid,
            generation,
            entry_valid: FUSE_ENTRY_VALID_SECS,
            attr_valid: FUSE_ATTR_VALID_SECS,
            entry_valid_nsec: 0,
            attr_valid_nsec: 0,
            attr: stat_to_fuse_attr(&st),
        })
    }

    fn forget_node(&mut self, nodeid: u64, nlookup: u64) {
        if nodeid == FUSE_ROOT_ID {
            return;
        }
        let remove = if let Some(node) = self.nodes.get_mut(&nodeid) {
            node.nlookup = node.nlookup.saturating_sub(nlookup);
            node.nlookup == 0
        } else {
            false
        };
        if remove {
            if let Some(node) = self.nodes.remove(&nodeid) {
                self.key_to_nodeid.remove(&node.backing_key);
                // SAFETY: closing dropped node's O_PATH fd.
                unsafe {
                    libc::close(node.path_fd);
                }
            }
        }
    }

    fn sanitize_open_flags(raw: u32) -> libc::c_int {
        let mut flags = (raw as libc::c_int) & !(libc::O_CREAT | libc::O_EXCL | libc::O_NOCTTY);
        // Strip O_APPEND, O_DIRECT, and O_TRUNC: kernel computes append offsets and we handle
        // O_TRUNC explicitly so QuotaTracker always stays exact.
        flags &= !(libc::O_APPEND | libc::O_DIRECT | libc::O_TRUNC);
        flags |= libc::O_CLOEXEC;
        flags
    }

    fn sanitize_mode(&self, mode: u32, umask: u32) -> libc::mode_t {
        let mut cleaned = mode & !0o6000; // Strip setuid/setgid.
        if !self.dont_mask {
            cleaned &= !umask;
        }
        cleaned as libc::mode_t
    }

    fn dispatch(&mut self, packet: &[u8]) {
        let Ok(hdr) = read_struct::<FuseInHeader>(packet) else {
            return;
        };
        let body = &packet[mem::size_of::<FuseInHeader>()..];
        let u = hdr.unique;

        match hdr.opcode {
            FUSE_INIT => self.op_init(u, body),
            FUSE_DESTROY => self.reply_ok(u, &[]),
            FUSE_INTERRUPT => {} // Single-threaded synchronous loop completes quickly.
            FUSE_FORGET => {
                if let Ok(req) = read_struct::<FuseForgetIn>(body) {
                    self.forget_node(hdr.nodeid, req.nlookup);
                }
            }
            FUSE_BATCH_FORGET => {
                if let Ok(req) = read_struct::<FuseBatchForgetIn>(body) {
                    let mut off = mem::size_of::<FuseBatchForgetIn>();
                    for _ in 0..req.count {
                        if off + mem::size_of::<FuseForgetOne>() > body.len() {
                            break;
                        }
                        if let Ok(item) = read_struct::<FuseForgetOne>(&body[off..]) {
                            self.forget_node(item.nodeid, item.nlookup);
                        }
                        off += mem::size_of::<FuseForgetOne>();
                    }
                }
            }
            FUSE_LOOKUP => self.op_lookup(u, hdr.nodeid, body),
            FUSE_GETATTR => self.op_getattr(u, hdr.nodeid),
            FUSE_SETATTR => self.op_setattr(u, hdr.nodeid, body),
            FUSE_READLINK => self.op_readlink(u, hdr.nodeid),
            FUSE_SYMLINK => self.op_symlink(u, hdr.nodeid, body),
            FUSE_MKNOD => self.op_mknod(u, hdr.nodeid, body),
            FUSE_MKDIR => self.op_mkdir(u, hdr.nodeid, body),
            FUSE_UNLINK => self.op_unlink(u, hdr.nodeid, body),
            FUSE_RMDIR => self.op_rmdir(u, hdr.nodeid, body),
            FUSE_RENAME => self.op_rename(u, hdr.nodeid, body, false),
            FUSE_RENAME2 => self.op_rename(u, hdr.nodeid, body, true),
            FUSE_LINK => self.op_link(u, hdr.nodeid, body),
            FUSE_OPEN => self.op_open(u, hdr.nodeid, body),
            FUSE_CREATE => self.op_create(u, hdr.nodeid, body),
            FUSE_READ => self.op_read(u, body),
            FUSE_WRITE => self.op_write(u, body),
            FUSE_FLUSH => self.reply_ok(u, &[]),
            FUSE_FSYNC | FUSE_FSYNCDIR => self.op_fsync(u, body),
            FUSE_RELEASE => self.op_release(u, body),
            FUSE_OPENDIR => self.op_opendir(u, hdr.nodeid),
            FUSE_READDIR => self.op_readdir(u, body),
            FUSE_RELEASEDIR => self.op_releasedir(u, body),
            FUSE_STATFS => self.op_statfs(u),
            FUSE_FALLOCATE => self.op_fallocate(u, body),
            FUSE_LSEEK => self.op_lseek(u, body),
            FUSE_SYNCFS => self.reply_ok(u, &[]),
            FUSE_SETXATTR | FUSE_GETXATTR | FUSE_LISTXATTR | FUSE_REMOVEXATTR => {
                self.reply_err(u, libc::EOPNOTSUPP);
            }
            FUSE_ACCESS | FUSE_READDIRPLUS | FUSE_IOCTL | FUSE_COPY_FILE_RANGE | FUSE_TMPFILE
            | FUSE_STATX => {
                self.reply_err(u, libc::ENOSYS);
            }
            _ => self.reply_err(u, libc::ENOSYS),
        }
    }

    fn op_init(&mut self, unique: u64, body: &[u8]) {
        let req = match read_struct::<FuseInitIn>(body) {
            Ok(r) => r,
            Err(e) => return self.reply_err(unique, e),
        };
        let wanted = FUSE_BIG_WRITES | FUSE_ATOMIC_O_TRUNC | FUSE_DONT_MASK;
        let flags = req.flags & wanted;
        self.dont_mask = (flags & FUSE_DONT_MASK) != 0;
        let out = FuseInitOut {
            major: FUSE_KERNEL_VERSION,
            minor: req.minor.min(FUSE_KERNEL_MINOR_VERSION),
            max_readahead: req.max_readahead,
            flags,
            max_background: 0,
            congestion_threshold: 0,
            max_write: FUSE_MAX_WRITE,
            time_gran: 1,
            max_pages: (FUSE_MAX_WRITE / 4096) as u16,
            map_alignment: 0,
            flags2: 0,
            max_stack_depth: 0,
            request_timeout: 0,
            unused: [0; 11],
        };
        self.reply_ok(unique, as_bytes(&out));
    }

    fn op_lookup(&mut self, unique: u64, parent_id: u64, body: &[u8]) {
        let parent_fd = match self.node_fd(parent_id) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        let name = match validate_single_name(body) {
            Ok(n) => n,
            Err(e) => return self.reply_err(unique, e),
        };
        match self.register_or_lookup_child(parent_fd, &name) {
            Ok(entry) => self.reply_ok(unique, as_bytes(&entry)),
            Err(e) => self.reply_err(unique, e),
        }
    }

    fn op_getattr(&self, unique: u64, nodeid: u64) {
        let fd = match self.node_fd(nodeid) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        match fstat_fd(fd) {
            Ok(st) => {
                let out = FuseAttrOut {
                    attr_valid: FUSE_ATTR_VALID_SECS,
                    attr_valid_nsec: 0,
                    dummy: 0,
                    attr: stat_to_fuse_attr(&st),
                };
                self.reply_ok(unique, as_bytes(&out));
            }
            Err(e) => self.reply_err(unique, e),
        }
    }

    fn op_setattr(&mut self, unique: u64, nodeid: u64, body: &[u8]) {
        let req = match read_struct::<FuseSetattrIn>(body) {
            Ok(r) => r,
            Err(e) => return self.reply_err(unique, e),
        };
        let path_fd = match self.node_fd(nodeid) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        let proc_path = open_proc_fd_path(path_fd);

        let before = match fstat_fd(path_fd) {
            Ok(s) => s,
            Err(e) => return self.reply_err(unique, e),
        };
        let before_key = stat_key(&before);
        let is_lower_copy_up = self.is_overlay_dev(before_key.0) && !self.quota.is_tracked(before_key);
        let mut copy_up_registered = false;
        if is_lower_copy_up {
            let is_reg = is_regular_mode(before.st_mode);
            let target_size = if is_reg {
                if req.valid & FATTR_SIZE != 0 {
                    req.size
                } else {
                    before.st_size.max(0) as u64
                }
            } else {
                0
            };
            if let Err(e) = self.quota.try_reserve_entry(target_size) {
                return self.reply_err(unique, e);
            }
        }

        if req.valid & FATTR_MODE != 0 {
            let mode = (req.mode & !0o6000) as libc::mode_t;
            // SAFETY: chmod on `/proc/self/fd/<path_fd>` works for O_PATH fds.
            let rc = unsafe { libc::chmod(proc_path.as_ptr(), mode) };
            if rc != 0 {
                return self.reply_err(unique, last_errno());
            }
            if is_lower_copy_up && !copy_up_registered {
                let is_reg = is_regular_mode(before.st_mode);
                let sz = if is_reg { before.st_size.max(0) as u64 } else { 0 };
                self.quota.register_new_inode(before_key, sz, is_reg, false);
                copy_up_registered = true;
            }
        }

        if req.valid & (FATTR_UID | FATTR_GID) != 0 {
            let uid = if req.valid & FATTR_UID != 0 {
                req.uid
            } else {
                u32::MAX
            };
            let gid = if req.valid & FATTR_GID != 0 {
                req.gid
            } else {
                u32::MAX
            };
            // SAFETY: lchown/chown on `/proc/self/fd/<path_fd>`.
            let rc = unsafe { libc::chown(proc_path.as_ptr(), uid, gid) };
            if rc != 0 {
                return self.reply_err(unique, last_errno());
            }
            if is_lower_copy_up && !copy_up_registered {
                let is_reg = is_regular_mode(before.st_mode);
                let sz = if is_reg { before.st_size.max(0) as u64 } else { 0 };
                self.quota.register_new_inode(before_key, sz, is_reg, false);
                copy_up_registered = true;
            }
        }

        if req.valid & FATTR_SIZE != 0 {
            if !is_regular_mode(before.st_mode) {
                return self.reply_err(unique, libc::EINVAL);
            }
            let old_size = before.st_size.max(0) as u64;
            if !is_lower_copy_up || copy_up_registered {
                if let Err(e) = self.quota.check_resize(old_size, req.size) {
                    return self.reply_err(unique, e);
                }
            }
            let new_len = match i64::try_from(req.size) {
                Ok(n) => n,
                Err(_) => return self.reply_err(unique, libc::EFBIG),
            };
            let rc = if req.valid & FATTR_FH != 0 {
                if let Some(open_file) = self.files.get(&req.fh) {
                    // SAFETY: valid open writable file descriptor.
                    unsafe { libc::ftruncate(open_file.fd, new_len) }
                } else {
                    // SAFETY: truncate via `/proc/self/fd/<path_fd>`.
                    unsafe { libc::truncate(proc_path.as_ptr(), new_len) }
                }
            } else {
                // SAFETY: truncate via `/proc/self/fd/<path_fd>`.
                unsafe { libc::truncate(proc_path.as_ptr(), new_len) }
            };
            if rc != 0 {
                return self.reply_err(unique, last_errno());
            }
            if is_lower_copy_up && !copy_up_registered {
                self.quota.register_new_inode(before_key, req.size, true, false);
                copy_up_registered = true;
            } else {
                self.quota.commit_size_change(before_key, old_size, req.size);
            }
        }

        if req.valid & (FATTR_ATIME | FATTR_MTIME | FATTR_ATIME_NOW | FATTR_MTIME_NOW) != 0 {
            let atime = if req.valid & FATTR_ATIME_NOW != 0 {
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_NOW,
                }
            } else if req.valid & FATTR_ATIME != 0 {
                libc::timespec {
                    tv_sec: req.atime as libc::time_t,
                    tv_nsec: req.atimensec as libc::c_long,
                }
            } else {
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                }
            };
            let mtime = if req.valid & FATTR_MTIME_NOW != 0 {
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_NOW,
                }
            } else if req.valid & FATTR_MTIME != 0 {
                libc::timespec {
                    tv_sec: req.mtime as libc::time_t,
                    tv_nsec: req.mtimensec as libc::c_long,
                }
            } else {
                libc::timespec {
                    tv_sec: 0,
                    tv_nsec: libc::UTIME_OMIT,
                }
            };
            let times = [atime, mtime];
            // SAFETY: valid timespec pair and `/proc/self/fd/<path_fd>`.
            let rc = unsafe { libc::utimensat(libc::AT_FDCWD, proc_path.as_ptr(), times.as_ptr(), 0) };
            if rc != 0 {
                return self.reply_err(unique, last_errno());
            }
            if is_lower_copy_up && !copy_up_registered {
                let is_reg = is_regular_mode(before.st_mode);
                let sz = if is_reg { before.st_size.max(0) as u64 } else { 0 };
                self.quota.register_new_inode(before_key, sz, is_reg, false);
            }
        }

        match fstat_fd(path_fd) {
            Ok(st) => {
                let out = FuseAttrOut {
                    attr_valid: FUSE_ATTR_VALID_SECS,
                    attr_valid_nsec: 0,
                    dummy: 0,
                    attr: stat_to_fuse_attr(&st),
                };
                self.reply_ok(unique, as_bytes(&out));
            }
            Err(e) => self.reply_err(unique, e),
        }
    }

    fn op_readlink(&self, unique: u64, nodeid: u64) {
        let fd = match self.node_fd(nodeid) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        let mut buf = vec![0u8; 4096];
        // SAFETY: `readlinkat(fd, "", ...)` is documented Linux behavior for O_PATH symlink fds.
        let n = unsafe {
            libc::readlinkat(
                fd,
                c"".as_ptr(),
                buf.as_mut_ptr() as *mut libc::c_char,
                buf.len(),
            )
        };
        if n < 0 {
            return self.reply_err(unique, last_errno());
        }
        self.reply_ok(unique, &buf[..n as usize]);
    }

    fn op_symlink(&mut self, unique: u64, parent_id: u64, body: &[u8]) {
        let parent_fd = match self.node_fd(parent_id) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        let (name_raw, next) = match parse_cstr_slice(body) {
            Ok(p) => p,
            Err(e) => return self.reply_err(unique, e),
        };
        let name = match validate_single_name(name_raw.as_bytes()) {
            Ok(n) => n,
            Err(e) => return self.reply_err(unique, e),
        };
        let (target, _) = match parse_cstr_slice(&body[next..]) {
            Ok(p) => p,
            Err(e) => return self.reply_err(unique, e),
        };
        if let Err(e) = self.quota.try_reserve_entry(0) {
            return self.reply_err(unique, e);
        }
        // SAFETY: valid parent fd and C strings.
        let rc = unsafe { libc::symlinkat(target.as_ptr(), parent_fd, name.as_ptr()) };
        if rc != 0 {
            return self.reply_err(unique, last_errno());
        }
        match self.register_or_lookup_child(parent_fd, &name) {
            Ok(entry) => {
                let key = (self.node_dev(entry.nodeid), entry.attr.ino);
                self.quota.register_new_inode(key, 0, false, false);
                self.reply_ok(unique, as_bytes(&entry));
            }
            Err(e) => self.reply_err(unique, e),
        }
    }

    fn op_mknod(&mut self, unique: u64, parent_id: u64, body: &[u8]) {
        let req = match read_struct::<FuseMknodIn>(body) {
            Ok(r) => r,
            Err(e) => return self.reply_err(unique, e),
        };
        let ftype = req.mode & libc::S_IFMT;
        if ftype == libc::S_IFBLK || ftype == libc::S_IFCHR {
            return self.reply_err(unique, libc::EPERM);
        }
        let parent_fd = match self.node_fd(parent_id) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        let name = match validate_single_name(&body[mem::size_of::<FuseMknodIn>()..]) {
            Ok(n) => n,
            Err(e) => return self.reply_err(unique, e),
        };
        if let Err(e) = self.quota.try_reserve_entry(0) {
            return self.reply_err(unique, e);
        }
        let mode = self.sanitize_mode(req.mode, req.umask);
        // SAFETY: valid parent fd and name; block/char devices rejected above.
        let rc = unsafe { libc::mknodat(parent_fd, name.as_ptr(), mode, req.rdev as libc::dev_t) };
        if rc != 0 {
            return self.reply_err(unique, last_errno());
        }
        match self.register_or_lookup_child(parent_fd, &name) {
            Ok(entry) => {
                let key = (self.node_dev(entry.nodeid), entry.attr.ino);
                self.quota.register_new_inode(
                    key,
                    entry.attr.size,
                    is_regular_mode(entry.attr.mode),
                    false,
                );
                self.reply_ok(unique, as_bytes(&entry));
            }
            Err(e) => self.reply_err(unique, e),
        }
    }

    fn op_mkdir(&mut self, unique: u64, parent_id: u64, body: &[u8]) {
        let req = match read_struct::<FuseMkdirIn>(body) {
            Ok(r) => r,
            Err(e) => return self.reply_err(unique, e),
        };
        let parent_fd = match self.node_fd(parent_id) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        let name = match validate_single_name(&body[mem::size_of::<FuseMkdirIn>()..]) {
            Ok(n) => n,
            Err(e) => return self.reply_err(unique, e),
        };
        if let Err(e) = self.quota.try_reserve_entry(0) {
            return self.reply_err(unique, e);
        }
        let mode = self.sanitize_mode(req.mode, req.umask);
        // SAFETY: valid parent fd and name.
        let rc = unsafe { libc::mkdirat(parent_fd, name.as_ptr(), mode) };
        if rc != 0 {
            return self.reply_err(unique, last_errno());
        }
        match self.register_or_lookup_child(parent_fd, &name) {
            Ok(entry) => {
                let key = (self.node_dev(entry.nodeid), entry.attr.ino);
                self.quota.register_new_inode(key, 0, false, false);
                self.reply_ok(unique, as_bytes(&entry));
            }
            Err(e) => self.reply_err(unique, e),
        }
    }

    fn op_unlink(&mut self, unique: u64, parent_id: u64, body: &[u8]) {
        let parent_fd = match self.node_fd(parent_id) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        let name = match validate_single_name(body) {
            Ok(n) => n,
            Err(e) => return self.reply_err(unique, e),
        };
        let before = match fstatat_nofollow(parent_fd, &name) {
            Ok(s) => s,
            Err(e) => return self.reply_err(unique, e),
        };
        let before_key = stat_key(&before);
        let is_lower_whiteout =
            self.is_overlay_dev(before_key.0) && !self.quota.is_tracked(before_key);
        if is_lower_whiteout {
            if let Err(e) = self.quota.try_reserve_entry(0) {
                return self.reply_err(unique, e);
            }
        }
        // SAFETY: valid parent fd and name.
        let rc = unsafe { libc::unlinkat(parent_fd, name.as_ptr(), 0) };
        if rc != 0 {
            return self.reply_err(unique, last_errno());
        }
        if is_lower_whiteout {
            self.quota.charge_whiteout();
        } else {
            self.quota.on_unlink(
                before_key,
                before.st_size.max(0) as u64,
                is_regular_mode(before.st_mode),
            );
        }
        self.reply_ok(unique, &[]);
    }

    fn op_rmdir(&mut self, unique: u64, parent_id: u64, body: &[u8]) {
        let parent_fd = match self.node_fd(parent_id) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        let name = match validate_single_name(body) {
            Ok(n) => n,
            Err(e) => return self.reply_err(unique, e),
        };
        let before = match fstatat_nofollow(parent_fd, &name) {
            Ok(s) => s,
            Err(e) => return self.reply_err(unique, e),
        };
        let before_key = stat_key(&before);
        let is_lower_whiteout =
            self.is_overlay_dev(before_key.0) && !self.quota.is_tracked(before_key);
        if is_lower_whiteout {
            if let Err(e) = self.quota.try_reserve_entry(0) {
                return self.reply_err(unique, e);
            }
        }
        // SAFETY: valid parent fd and name with AT_REMOVEDIR.
        let rc = unsafe { libc::unlinkat(parent_fd, name.as_ptr(), libc::AT_REMOVEDIR) };
        if rc != 0 {
            return self.reply_err(unique, last_errno());
        }
        if is_lower_whiteout {
            self.quota.charge_whiteout();
        } else {
            self.quota.on_rmdir(before_key);
        }
        self.reply_ok(unique, &[]);
    }

    fn op_rename(&mut self, unique: u64, old_parent_id: u64, body: &[u8], is_v2: bool) {
        let (new_parent_id, flags, names_offset) = if is_v2 {
            let Ok(req) = read_struct::<FuseRename2In>(body) else {
                return self.reply_err(unique, libc::EINVAL);
            };
            (req.newdir, req.flags, mem::size_of::<FuseRename2In>())
        } else {
            let Ok(req) = read_struct::<FuseRenameIn>(body) else {
                return self.reply_err(unique, libc::EINVAL);
            };
            (req.newdir, 0, mem::size_of::<FuseRenameIn>())
        };
        // Only standard rename and RENAME_NOREPLACE are supported.
        const RENAME_NOREPLACE: u32 = 1;
        if flags & !RENAME_NOREPLACE != 0 {
            return self.reply_err(unique, libc::EINVAL);
        }

        let old_parent_fd = match self.node_fd(old_parent_id) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        let new_parent_fd = match self.node_fd(new_parent_id) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        let (old_raw, next) = match parse_cstr_slice(&body[names_offset..]) {
            Ok(p) => p,
            Err(e) => return self.reply_err(unique, e),
        };
        let old_name = match validate_single_name(old_raw.as_bytes()) {
            Ok(n) => n,
            Err(e) => return self.reply_err(unique, e),
        };
        let (new_raw, _) = match parse_cstr_slice(&body[names_offset + next..]) {
            Ok(p) => p,
            Err(e) => return self.reply_err(unique, e),
        };
        let new_name = match validate_single_name(new_raw.as_bytes()) {
            Ok(n) => n,
            Err(e) => return self.reply_err(unique, e),
        };

        let src_st = match fstatat_nofollow(old_parent_fd, &old_name) {
            Ok(s) => s,
            Err(e) => return self.reply_err(unique, e),
        };
        let src_key = stat_key(&src_st);
        let src_copy_up = self.is_overlay_dev(src_key.0)
            && !self.quota.is_tracked(src_key)
            && is_regular_mode(src_st.st_mode);
        let src_size = src_st.st_size.max(0) as u64;
        if src_copy_up {
            if let Err(e) = self.quota.try_reserve_entry(src_size) {
                return self.reply_err(unique, e);
            }
        }
        let dst_st = fstatat_nofollow(new_parent_fd, &new_name).ok();

        let rc = if flags == 0 {
            // SAFETY: valid directory fds and names.
            unsafe {
                libc::renameat(
                    old_parent_fd,
                    old_name.as_ptr(),
                    new_parent_fd,
                    new_name.as_ptr(),
                )
            }
        } else {
            // SAFETY: valid directory fds, names, and RENAME_NOREPLACE flag.
            unsafe {
                libc::syscall(
                    libc::SYS_renameat2,
                    old_parent_fd,
                    old_name.as_ptr(),
                    new_parent_fd,
                    new_name.as_ptr(),
                    flags,
                ) as libc::c_int
            }
        };
        if rc != 0 {
            return self.reply_err(unique, last_errno());
        }

        if src_copy_up {
            self.quota.register_new_inode(src_key, src_size, true, false);
        }

        if let Some(replaced) = dst_st {
            let replaced_key = stat_key(&replaced);
            if replaced_key != src_key && self.quota.is_tracked(replaced_key) {
                if is_dir_mode(replaced.st_mode) {
                    self.quota.on_rmdir(replaced_key);
                } else {
                    self.quota.on_unlink(
                        replaced_key,
                        replaced.st_size.max(0) as u64,
                        is_regular_mode(replaced.st_mode),
                    );
                }
            }
        }
        self.reply_ok(unique, &[]);
    }

    fn op_link(&mut self, unique: u64, new_parent_id: u64, body: &[u8]) {
        let req = match read_struct::<FuseLinkIn>(body) {
            Ok(r) => r,
            Err(e) => return self.reply_err(unique, e),
        };
        let old_fd = match self.node_fd(req.oldnodeid) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        let new_parent_fd = match self.node_fd(new_parent_id) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        let name = match validate_single_name(&body[mem::size_of::<FuseLinkIn>()..]) {
            Ok(n) => n,
            Err(e) => return self.reply_err(unique, e),
        };
        let st = match fstat_fd(old_fd) {
            Ok(s) => s,
            Err(e) => return self.reply_err(unique, e),
        };
        if is_dir_mode(st.st_mode) {
            return self.reply_err(unique, libc::EPERM);
        }
        let key = stat_key(&st);
        let size = st.st_size.max(0) as u64;
        let is_lower_copy_up = self.is_overlay_dev(key.0) && !self.quota.is_tracked(key);
        if is_lower_copy_up {
            // Reserve copy-up entry + payload plus the new hardlink directory entry.
            if let Err(e) = self
                .quota
                .try_reserve_entry(size.saturating_add(ENTRY_OVERHEAD_BYTES))
            {
                return self.reply_err(unique, e);
            }
        } else if let Err(e) = self.quota.on_link(key, size, st.st_nlink) {
            return self.reply_err(unique, e);
        }
        let proc_path = open_proc_fd_path(old_fd);
        // SAFETY: linkat with AT_SYMLINK_FOLLOW on `/proc/self/fd/<fd>` creates a hardlink to the inode.
        let rc = unsafe {
            libc::linkat(
                libc::AT_FDCWD,
                proc_path.as_ptr(),
                new_parent_fd,
                name.as_ptr(),
                libc::AT_SYMLINK_FOLLOW,
            )
        };
        if rc != 0 {
            if !is_lower_copy_up {
                self.quota.on_unlink(key, 0, false);
            }
            return self.reply_err(unique, last_errno());
        }
        if is_lower_copy_up {
            self.quota.register_new_inode(key, size, true, false);
            let _ = self.quota.on_link(key, size, st.st_nlink.max(1));
        }
        match self.register_or_lookup_child(new_parent_fd, &name) {
            Ok(entry) => self.reply_ok(unique, as_bytes(&entry)),
            Err(e) => self.reply_err(unique, e),
        }
    }

    fn reopen_file(path_fd: RawFd, flags: libc::c_int) -> Result<RawFd, i32> {
        // Lookup pinned the guest inode with O_PATH | O_NOFOLLOW. Reject a symlink
        // inode, but allow the kernel's own /proc link to that pinned file. Passing
        // O_NOFOLLOW through here makes Forge reject even regular store manifests.
        if !is_regular_mode(fstat_fd(path_fd)?.st_mode) {
            return Err(libc::ELOOP);
        }
        let proc_path = open_proc_fd_path(path_fd);
        // SAFETY: path_fd remains open throughout this synchronous operation. The caller
        // sanitized the flags for an existing file, not a name-based create.
        let fd = unsafe { libc::open(proc_path.as_ptr(), flags & !libc::O_NOFOLLOW) };
        if fd < 0 { Err(last_errno()) } else { Ok(fd) }
    }

    fn op_open(&mut self, unique: u64, nodeid: u64, body: &[u8]) {
        let req = match read_struct::<FuseOpenIn>(body) {
            Ok(r) => r,
            Err(e) => return self.reply_err(unique, e),
        };
        let path_fd = match self.node_fd(nodeid) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        let wants_trunc = (req.flags as libc::c_int) & libc::O_TRUNC != 0;
        let flags = Self::sanitize_open_flags(req.flags);
        let is_readonly = (flags & libc::O_ACCMODE) == libc::O_RDONLY && !wants_trunc;
        let pre_st = match fstat_fd(path_fd) {
            Ok(s) => s,
            Err(e) => return self.reply_err(unique, e),
        };
        let pre_key = stat_key(&pre_st);
        let is_lower_file = self.is_overlay_dev(pre_key.0) && !self.quota.is_tracked(pre_key);
        if is_lower_file && !is_readonly {
            let extra = if wants_trunc {
                0
            } else if is_regular_mode(pre_st.st_mode) {
                pre_st.st_size.max(0) as u64
            } else {
                0
            };
            if let Err(e) = self.quota.try_reserve_entry(extra) {
                return self.reply_err(unique, e);
            }
        }
        let fd = match Self::reopen_file(path_fd, flags) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        let st = match fstat_fd(fd) {
            Ok(s) => s,
            Err(e) => {
                unsafe {
                    libc::close(fd);
                }
                return self.reply_err(unique, e);
            }
        };
        let key = stat_key(&st);
        let is_reg = is_regular_mode(st.st_mode);
        let mut size = st.st_size.max(0) as u64;
        if wants_trunc && is_reg {
            // SAFETY: truncate opened file to 0 bytes and update quota ledger.
            let rc = unsafe { libc::ftruncate(fd, 0) };
            if rc != 0 {
                let e = last_errno();
                unsafe {
                    libc::close(fd);
                }
                return self.reply_err(unique, e);
            }
            if !is_lower_file {
                self.quota.commit_size_change(key, size, 0);
            }
            size = 0;
        }
        let tracked = if is_lower_file && is_readonly {
            false
        } else if is_lower_file {
            self.quota.register_new_inode(key, size, is_reg, true);
            true
        } else {
            self.quota.on_open(key, size, st.st_nlink, is_reg);
            true
        };
        let fh = self.next_fh;
        self.next_fh += 1;
        self.files.insert(
            fh,
            OpenFile {
                fd,
                backing_key: key,
                is_regular: is_reg,
                tracked,
            },
        );
        let out = FuseOpenOut {
            fh,
            open_flags: 0,
            backing_id: 0,
        };
        self.reply_ok(unique, as_bytes(&out));
    }

    fn op_create(&mut self, unique: u64, parent_id: u64, body: &[u8]) {
        let req = match read_struct::<FuseCreateIn>(body) {
            Ok(r) => r,
            Err(e) => return self.reply_err(unique, e),
        };
        let parent_fd = match self.node_fd(parent_id) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        let name = match validate_single_name(&body[mem::size_of::<FuseCreateIn>()..]) {
            Ok(n) => n,
            Err(e) => return self.reply_err(unique, e),
        };

        let existing = fstatat_nofollow(parent_fd, &name).ok();
        let existing_key = existing.as_ref().map(stat_key);
        let needs_reserve = match existing_key {
            None => true,
            Some(k) => self.is_overlay_dev(k.0) && !self.quota.is_tracked(k),
        };
        let wants_trunc = (req.flags as libc::c_int) & libc::O_TRUNC != 0;
        if needs_reserve {
            let extra = match (&existing, wants_trunc) {
                (Some(st), false) if is_regular_mode(st.st_mode) => st.st_size.max(0) as u64,
                _ => 0,
            };
            if let Err(e) = self.quota.try_reserve_entry(extra) {
                return self.reply_err(unique, e);
            }
        }

        let mut flags = Self::sanitize_open_flags(req.flags);
        flags |= libc::O_CREAT;
        if (req.flags as libc::c_int) & libc::O_EXCL != 0 {
            flags |= libc::O_EXCL;
        }
        let mode = self.sanitize_mode(req.mode, req.umask);

        // SAFETY: valid parent fd, name, sanitized flags and mode.
        let fd = unsafe { libc::openat(parent_fd, name.as_ptr(), flags, mode as libc::c_uint) };
        if fd < 0 {
            return self.reply_err(unique, last_errno());
        }
        let st = match fstat_fd(fd) {
            Ok(s) => s,
            Err(e) => {
                unsafe {
                    libc::close(fd);
                }
                return self.reply_err(unique, e);
            }
        };
        let entry = match self.register_or_lookup_child(parent_fd, &name) {
            Ok(e) => e,
            Err(e) => {
                unsafe {
                    libc::close(fd);
                }
                return self.reply_err(unique, e);
            }
        };

        let key = stat_key(&st);
        let is_reg = is_regular_mode(st.st_mode);
        let mut size = st.st_size.max(0) as u64;
        if needs_reserve {
            if wants_trunc && is_reg && existing.is_some() {
                // SAFETY: truncate existing file to 0 bytes.
                let rc = unsafe { libc::ftruncate(fd, 0) };
                if rc == 0 {
                    size = 0;
                }
            }
            self.quota.register_new_inode(key, size, is_reg, true);
        } else {
            if wants_trunc && is_reg {
                // SAFETY: truncate existing file to 0 bytes.
                let rc = unsafe { libc::ftruncate(fd, 0) };
                if rc == 0 {
                    self.quota.commit_size_change(key, size, 0);
                    size = 0;
                }
            }
            self.quota.on_open(key, size, st.st_nlink, is_reg);
        }

        let fh = self.next_fh;
        self.next_fh += 1;
        self.files.insert(
            fh,
            OpenFile {
                fd,
                backing_key: key,
                is_regular: is_reg,
                tracked: true,
            },
        );
        let open_out = FuseOpenOut {
            fh,
            open_flags: 0,
            backing_id: 0,
        };
        let mut entry_adj = entry;
        entry_adj.attr.size = size;
        let mut payload = Vec::with_capacity(mem::size_of::<FuseEntryOut>() + mem::size_of::<FuseOpenOut>());
        payload.extend_from_slice(as_bytes(&entry_adj));
        payload.extend_from_slice(as_bytes(&open_out));
        self.reply_ok(unique, &payload);
    }

    fn op_read(&self, unique: u64, body: &[u8]) {
        let req = match read_struct::<FuseReadIn>(body) {
            Ok(r) => r,
            Err(e) => return self.reply_err(unique, e),
        };
        let Some(open_file) = self.files.get(&req.fh) else {
            return self.reply_err(unique, libc::EBADF);
        };
        let size = (req.size as usize).min(FUSE_READ_BUF_SIZE);
        let mut buf = vec![0u8; size];
        let offset = match i64::try_from(req.offset) {
            Ok(o) => o,
            Err(_) => return self.reply_err(unique, libc::EINVAL),
        };
        // SAFETY: valid open fd and buffer.
        let n = unsafe {
            libc::pread(
                open_file.fd,
                buf.as_mut_ptr() as *mut libc::c_void,
                buf.len(),
                offset,
            )
        };
        if n < 0 {
            return self.reply_err(unique, last_errno());
        }
        self.reply_ok(unique, &buf[..n as usize]);
    }

    fn node_dev(&self, nodeid: u64) -> u64 {
        self.nodes
            .get(&nodeid)
            .map(|n| n.backing_key.0)
            .unwrap_or(0)
    }

    fn op_write(&mut self, unique: u64, body: &[u8]) {
        let req = match read_struct::<FuseWriteIn>(body) {
            Ok(r) => r,
            Err(e) => return self.reply_err(unique, e),
        };
        let data_start = mem::size_of::<FuseWriteIn>();
        let req_len = req.size as usize;
        if body.len() < data_start + req_len {
            return self.reply_err(unique, libc::EINVAL);
        }
        let Some(open_file) = self.files.get(&req.fh) else {
            return self.reply_err(unique, libc::EBADF);
        };
        let fd = open_file.fd;
        let key = open_file.backing_key;
        let is_reg = open_file.is_regular;

        let allowed = if is_reg {
            let st = match fstat_fd(fd) {
                Ok(s) => s,
                Err(e) => return self.reply_err(unique, e),
            };
            let current_size = st.st_size.max(0) as u64;
            let len = match self
                .quota
                .allowed_write_len(key, current_size, req.offset, req_len)
            {
                Ok(l) => l,
                Err(e) => return self.reply_err(unique, e),
            };
            (len, Some(current_size))
        } else {
            (req_len, None)
        };

        let offset = match i64::try_from(req.offset) {
            Ok(o) => o,
            Err(_) => return self.reply_err(unique, libc::EFBIG),
        };
        let slice = &body[data_start..data_start + allowed.0];
        // SAFETY: valid open fd and slice.
        let n = unsafe {
            libc::pwrite(
                fd,
                slice.as_ptr() as *const libc::c_void,
                slice.len(),
                offset,
            )
        };
        if n < 0 {
            return self.reply_err(unique, last_errno());
        }
        let written = n as u64;
        if let Some(old_size) = allowed.1 {
            let new_size = old_size.max(req.offset.saturating_add(written));
            if new_size != old_size {
                self.quota.commit_size_change(key, old_size, new_size);
            }
        }
        let out = FuseWriteOut {
            size: written as u32,
            padding: 0,
        };
        self.reply_ok(unique, as_bytes(&out));
    }

    fn op_fsync(&self, unique: u64, body: &[u8]) {
        let req = match read_struct::<FuseFsyncIn>(body) {
            Ok(r) => r,
            Err(e) => return self.reply_err(unique, e),
        };
        if let Some(open_file) = self.files.get(&req.fh) {
            let datasync = req.fsync_flags & 1 != 0;
            // SAFETY: valid open fd.
            let rc = unsafe {
                if datasync {
                    libc::fdatasync(open_file.fd)
                } else {
                    libc::fsync(open_file.fd)
                }
            };
            if rc != 0 {
                return self.reply_err(unique, last_errno());
            }
        }
        self.reply_ok(unique, &[]);
    }

    fn op_release(&mut self, unique: u64, body: &[u8]) {
        let req = match read_struct::<FuseReleaseIn>(body) {
            Ok(r) => r,
            Err(e) => return self.reply_err(unique, e),
        };
        if let Some(open_file) = self.files.remove(&req.fh) {
            // SAFETY: closing owned backing file descriptor.
            unsafe {
                libc::close(open_file.fd);
            }
            if open_file.tracked {
                self.quota.on_release(open_file.backing_key);
            }
        }
        self.reply_ok(unique, &[]);
    }

    fn read_dir_entries(path_fd: RawFd) -> Result<Vec<CachedDirEntry>, i32> {
        // SAFETY: open a real directory descriptor from O_PATH fd for fdopendir.
        let dir_fd = unsafe {
            libc::open(
                open_proc_fd_path(path_fd).as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if dir_fd < 0 {
            return Err(last_errno());
        }
        // SAFETY: `fdopendir` takes ownership of `dir_fd` on success.
        let dirp = unsafe { libc::fdopendir(dir_fd) };
        if dirp.is_null() {
            let e = last_errno();
            unsafe {
                libc::close(dir_fd);
            }
            return Err(e);
        }
        let mut entries = Vec::new();
        loop {
            // Clear errno before readdir to distinguish EOF from error.
            // SAFETY: `dirp` is a valid DIR* stream.
            let ent = unsafe { libc::readdir(dirp) };
            if ent.is_null() {
                break;
            }
            // SAFETY: `ent` is non-null and points to a valid dirent.
            let (ino, dtype, name) = unsafe {
                let c_name = CStr::from_ptr((*ent).d_name.as_ptr());
                ((*ent).d_ino, (*ent).d_type as u32, c_name.to_bytes().to_vec())
            };
            entries.push(CachedDirEntry { ino, dtype, name });
        }
        // SAFETY: closes `dirp` and its underlying `dir_fd`.
        unsafe {
            libc::closedir(dirp);
        }
        Ok(entries)
    }

    fn op_opendir(&mut self, unique: u64, nodeid: u64) {
        let path_fd = match self.node_fd(nodeid) {
            Ok(fd) => fd,
            Err(e) => return self.reply_err(unique, e),
        };
        let entries = match Self::read_dir_entries(path_fd) {
            Ok(e) => e,
            Err(err) => return self.reply_err(unique, err),
        };
        let fh = self.next_fh;
        self.next_fh += 1;
        self.dirs.insert(fh, entries);
        let out = FuseOpenOut {
            fh,
            open_flags: 0,
            backing_id: 0,
        };
        self.reply_ok(unique, as_bytes(&out));
    }

    fn op_readdir(&self, unique: u64, body: &[u8]) {
        let req = match read_struct::<FuseReadIn>(body) {
            Ok(r) => r,
            Err(e) => return self.reply_err(unique, e),
        };
        let Some(entries) = self.dirs.get(&req.fh) else {
            return self.reply_err(unique, libc::EBADF);
        };
        let max_size = req.size as usize;
        let mut out = Vec::new();
        let start = req.offset as usize;
        for (idx, ent) in entries.iter().enumerate().skip(start) {
            let hdr_size = mem::size_of::<FuseDirent>();
            let raw_size = hdr_size + ent.name.len();
            let aligned_size = (raw_size + 7) & !7;
            if out.len() + aligned_size > max_size {
                break;
            }
            let dirent = FuseDirent {
                ino: ent.ino,
                off: (idx + 1) as u64,
                namelen: ent.name.len() as u32,
                dtype: ent.dtype,
            };
            out.extend_from_slice(as_bytes(&dirent));
            out.extend_from_slice(&ent.name);
            out.resize(out.len() + (aligned_size - raw_size), 0);
        }
        self.reply_ok(unique, &out);
    }

    fn op_releasedir(&mut self, unique: u64, body: &[u8]) {
        let req = match read_struct::<FuseReleaseIn>(body) {
            Ok(r) => r,
            Err(e) => return self.reply_err(unique, e),
        };
        self.dirs.remove(&req.fh);
        self.reply_ok(unique, &[]);
    }

    fn op_statfs(&self, unique: u64) {
        let block = ENTRY_OVERHEAD_BYTES;
        let blocks = self.quota.budget_bytes() / block;
        let avail = self.quota.remaining_bytes() / block;
        let st = FuseKstatfs {
            blocks,
            bfree: avail,
            bavail: avail,
            files: blocks,
            ffree: avail,
            bsize: block as u32,
            namelen: 255,
            frsize: block as u32,
            padding: 0,
            spare: [0; 6],
        };
        self.reply_ok(unique, as_bytes(&st));
    }

    fn op_fallocate(&mut self, unique: u64, body: &[u8]) {
        let req = match read_struct::<FuseFallocateIn>(body) {
            Ok(r) => r,
            Err(e) => return self.reply_err(unique, e),
        };
        // Only standard preallocation (mode 0) is supported.
        if req.mode != 0 {
            return self.reply_err(unique, libc::EOPNOTSUPP);
        }
        let Some(open_file) = self.files.get(&req.fh) else {
            return self.reply_err(unique, libc::EBADF);
        };
        let st = match fstat_fd(open_file.fd) {
            Ok(s) => s,
            Err(e) => return self.reply_err(unique, e),
        };
        let old_size = st.st_size.max(0) as u64;
        let target_end = match req.offset.checked_add(req.length) {
            Some(v) => v,
            None => return self.reply_err(unique, libc::EFBIG),
        };
        let new_size = old_size.max(target_end);
        if let Err(e) = self.quota.check_resize(old_size, new_size) {
            return self.reply_err(unique, e);
        }
        // SAFETY: valid open fd and non-negative offset/length.
        let rc = unsafe {
            libc::posix_fallocate(open_file.fd, req.offset as libc::off_t, req.length as libc::off_t)
        };
        if rc != 0 {
            return self.reply_err(unique, rc);
        }
        self.quota
            .commit_size_change(open_file.backing_key, old_size, new_size);
        self.reply_ok(unique, &[]);
    }

    fn op_lseek(&self, unique: u64, body: &[u8]) {
        let req = match read_struct::<FuseLseekIn>(body) {
            Ok(r) => r,
            Err(e) => return self.reply_err(unique, e),
        };
        let Some(open_file) = self.files.get(&req.fh) else {
            return self.reply_err(unique, libc::EBADF);
        };
        let offset = match i64::try_from(req.offset) {
            Ok(o) => o,
            Err(_) => return self.reply_err(unique, libc::EINVAL),
        };
        // SAFETY: valid open fd.
        let rc = unsafe { libc::lseek(open_file.fd, offset, req.whence as libc::c_int) };
        if rc < 0 {
            return self.reply_err(unique, last_errno());
        }
        let out = FuseLseekOut { offset: rc as u64 };
        self.reply_ok(unique, as_bytes(&out));
    }
}

/// Convenience helper for converting a `&Path` to a validated UTF-8 or OS string in tests/CLI.
pub fn path_is_safe_absolute(path: &Path) -> bool {
    path.is_absolute() && !OsStr::as_bytes(path.as_os_str()).contains(&0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nofollow_reopens_only_the_pinned_regular_file() {
        use std::os::fd::{AsRawFd, FromRawFd};
        use std::os::unix::fs::{symlink, OpenOptionsExt};
        let tmp = tempfile::tempdir().unwrap();
        let name = tmp.path().join("manifest");
        fs::write(&name, b"unit").unwrap();
        let pin = || fs::File::options().read(true)
            .custom_flags(libc::O_PATH | libc::O_NOFOLLOW).open(&name).unwrap();
        let regular = pin();
        fs::remove_file(&name).unwrap();
        symlink("other", &name).unwrap();
        let flags = QuotaFsServer::sanitize_open_flags(libc::O_NOFOLLOW as u32);
        let fd = QuotaFsServer::reopen_file(regular.as_raw_fd(), flags).unwrap();
        // SAFETY: reopen_file returned a new, owned descriptor.
        let file = unsafe { fs::File::from_raw_fd(fd) };
        assert_eq!(file.metadata().unwrap().len(), 4);
        assert_eq!(QuotaFsServer::reopen_file(pin().as_raw_fd(), flags), Err(libc::ELOOP));
        assert_ne!(flags & libc::O_NOFOLLOW, 0); // Name-based creates still need it.
    }

    #[test]
    fn quota_tracker_enforces_exact_cap_short_writes_and_overwrites() {
        let budget = ENTRY_OVERHEAD_BYTES + 100;
        let mut q = QuotaTracker::new(budget);
        q.try_reserve_entry(0).unwrap();
        q.register_new_inode((1, 10), 0, true, true);
        assert_eq!(q.remaining_bytes(), 100);

        // Fit 60 bytes cleanly.
        assert_eq!(q.allowed_write_len((1, 10), 0, 0, 60).unwrap(), 60);
        q.commit_size_change((1, 10), 0, 60);
        assert_eq!(q.remaining_bytes(), 40);

        // Growing by 70 bytes truncates to exact remaining 40 bytes (POSIX short write).
        assert_eq!(q.allowed_write_len((1, 10), 60, 60, 70).unwrap(), 40);
        q.commit_size_change((1, 10), 60, 100);
        assert_eq!(q.remaining_bytes(), 0);

        // Any further growth fails with ENOSPC.
        assert_eq!(q.allowed_write_len((1, 10), 100, 100, 1), Err(libc::ENOSPC));
        assert_eq!(q.check_resize(100, 101), Err(libc::ENOSPC));

        // Overwriting wholly inside existing file size succeeds even at 100% full.
        assert_eq!(q.allowed_write_len((1, 10), 100, 20, 50).unwrap(), 50);

        // Shrinking releases quota for new writes.
        q.commit_size_change((1, 10), 100, 25);
        assert_eq!(q.remaining_bytes(), 75);
        assert_eq!(q.allowed_write_len((1, 10), 25, 25, 75).unwrap(), 75);
    }

    #[test]
    fn quota_tracker_separates_identical_inos_on_different_devices() {
        let mut q = QuotaTracker::new(100_000);
        q.register_new_inode((1, 7), 100, true, false);
        q.register_new_inode((2, 7), 250, true, false);
        assert!(q.is_tracked((1, 7)));
        assert!(q.is_tracked((2, 7)));
        assert_eq!(q.used_bytes(), 2 * ENTRY_OVERHEAD_BYTES + 350);

        q.on_unlink((1, 7), 100, true);
        assert!(q.is_tracked((2, 7)));
        assert_eq!(q.used_bytes(), ENTRY_OVERHEAD_BYTES + 250);
    }

    #[test]
    fn scan_backing_with_overlays_ignores_lower_and_counts_upper_only() {
        let dir = tempfile::tempdir().unwrap();
        let backing = dir.path().join("backing");
        let home = backing.join("home");
        let upper = dir.path().join("upper");
        let merged = dir.path().join("merged");
        fs::create_dir_all(&home).unwrap();
        fs::create_dir_all(&upper).unwrap();
        fs::create_dir_all(&merged).unwrap();

        fs::write(home.join("h.txt"), vec![b'h'; 20]).unwrap();
        let u1 = upper.join("u1.txt");
        fs::write(&u1, vec![b'u'; 50]).unwrap();
        fs::hard_link(&u1, upper.join("u2.txt")).unwrap();
        // Pretend merged has u1/u2 too with a distinct dev if mounted, otherwise same dev.
        fs::write(merged.join("u1.txt"), vec![b'u'; 50]).unwrap();
        fs::write(merged.join("u2.txt"), vec![b'u'; 50]).unwrap();

        let ovl = MountedOverlayInfo {
            dev: 999999,
            upper_dir: upper,
            merged_dir: merged,
        };
        let q = QuotaTracker::scan_backing_with_overlays(&backing, &[ovl], 1024 * 1024).unwrap();
        // home (dir) + home/h.txt (20) + u1.txt (50 once) + u2.txt (overhead only, hardlinked in upper)
        assert_eq!(q.used_bytes(), 4 * ENTRY_OVERHEAD_BYTES + 20 + 50);

        // Whiteout adds entry overhead and fails if over budget.
        let mut tight = QuotaTracker::new(ENTRY_OVERHEAD_BYTES);
        assert!(tight.try_reserve_entry(0).is_ok());
        tight.charge_whiteout();
        assert_eq!(tight.try_reserve_entry(0), Err(libc::ENOSPC));
    }

    #[test]
    fn open_unlinked_file_holds_quota_until_release() {
        let mut q = QuotaTracker::new(ENTRY_OVERHEAD_BYTES * 2 + 1000);
        q.register_new_inode((1, 42), 600, true, true);
        assert_eq!(q.used_bytes(), ENTRY_OVERHEAD_BYTES + 600);

        // Unlink releases directory entry overhead but retains payload while still open.
        q.on_unlink((1, 42), 600, true);
        assert_eq!(q.used_bytes(), 600);

        // Releasing final open handle reclaims payload bytes.
        q.on_release((1, 42));
        assert_eq!(q.used_bytes(), 0);
    }

    #[test]
    fn scan_backing_dir_deduplicates_hardlinks_and_ignores_symlink_targets() {
        let dir = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        let outside_file = outside.path().join("big.bin");
        fs::write(&outside_file, vec![b'x'; 50_000]).unwrap();

        let f1 = dir.path().join("a.txt");
        fs::write(&f1, b"hello").unwrap();
        fs::hard_link(&f1, dir.path().join("b.txt")).unwrap();
        std::os::unix::fs::symlink(&outside_file, dir.path().join("link")).unwrap();

        let q = QuotaTracker::scan_backing_dir(dir.path(), 1024 * 1024).unwrap();
        // 3 entries (a.txt, b.txt, link) * ENTRY_OVERHEAD_BYTES + 5 bytes once (not 50_000).
        assert_eq!(q.used_bytes(), 3 * ENTRY_OVERHEAD_BYTES + 5);
    }

    #[test]
    fn fuse_struct_sizes_match_linux_abi() {
        assert_eq!(mem::size_of::<FuseInHeader>(), 40);
        assert_eq!(mem::size_of::<FuseOutHeader>(), 16);
        assert_eq!(mem::size_of::<FuseAttr>(), 88);
        assert_eq!(mem::size_of::<FuseEntryOut>(), 128);
        assert_eq!(mem::size_of::<FuseAttrOut>(), 104);
        assert_eq!(mem::size_of::<FuseInitOut>(), 64);
        assert_eq!(mem::size_of::<FuseOpenOut>(), 16);
        assert_eq!(mem::size_of::<FuseWriteOut>(), 8);
        assert_eq!(mem::size_of::<FuseSetattrIn>(), 88);
        assert_eq!(mem::size_of::<FuseKstatfs>(), 80);
        assert_eq!(mem::size_of::<FuseDirent>(), 24);
    }

    #[test]
    fn parse_proc_stat_starttime_handles_spaces_and_parens() {
        let sample = "42 (my (weird) proc) S 1 42 42 0 -1 4194304 100 0 0 0 1 2 0 0 20 0 1 0 987654 12345 100";
        assert_eq!(parse_proc_stat_starttime(sample), Some(987654));
        assert_eq!(parse_proc_stat_starttime("malformed"), None);
        assert!(read_proc_starttime(std::process::id()).is_some());
    }
}
