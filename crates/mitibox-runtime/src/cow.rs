//! Copy-on-write storage probing, `FICLONE` reflink cloning, and actual disk allocation
//! measurement for trusted warm Cargo seeds.
//!
//! Security and honesty invariants:
//! - Never falls back to writable hard links or claims CoW savings on unsupported filesystems.
//! - `reflink_clone_tree` requires real `ioctl(FICLONE)` support and asserts distinct inodes;
//!   if `FICLONE` returns an error (such as `EOPNOTSUPP` on ext4), it fails explicitly.
//! - Disk allocation reports both logical bytes (`st_size`) and actual allocated bytes
//!   (`st_blocks * 512`), deduplicating hardlinks by `(st_dev, st_ino)`.

use std::collections::BTreeSet;
use std::ffi::CString;
use std::fs::{self, OpenOptions};
use std::io;
use std::mem;
use std::os::fd::AsRawFd;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use mitibox_protocol::{ApiError, CowMechanism, ErrorCode};

/// Linux `_IOW(0x94, 9, int)` ioctl for `FICLONE` (identical on x86_64 and aarch64).
#[cfg(target_os = "linux")]
const FICLONE: libc::c_ulong = 0x4004_9409;

// Filesystem magic constants from Linux `<linux/magic.h>`.
const EXT4_SUPER_MAGIC: i64 = 0xef53;
const BTRFS_SUPER_MAGIC: i64 = 0x9123_683e;
const XFS_SB_MAGIC: i64 = 0x5846_5342;
const TMPFS_MAGIC: i64 = 0x0102_1994;
const OVERLAYFS_SUPER_MAGIC: i64 = 0x794c_7630;
const FUSE_SUPER_MAGIC: i64 = 0x6573_5546;
const ZFS_SUPER_MAGIC: i64 = 0x2fc1_2fc1;
const BCACHEFS_SUPER_MAGIC: i64 = 0xca45_1a4e;

/// Probed copy-on-write capabilities for a specific state directory filesystem.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CowCapabilities {
    pub filesystem_type: String,
    pub reflink_supported: bool,
    pub reflink_reason: Option<String>,
    pub kernel_overlay_supported: bool,
    pub kernel_overlay_reason: Option<String>,
    pub selected: Option<CowMechanism>,
}

impl CowCapabilities {
    /// Select the preferred supported mechanism (`Reflink` first, then `KernelOverlay`).
    pub fn select_preferred(
        filesystem_type: String,
        reflink_supported: bool,
        reflink_reason: Option<String>,
        kernel_overlay_supported: bool,
        kernel_overlay_reason: Option<String>,
    ) -> Self {
        let selected = if reflink_supported {
            Some(CowMechanism::Reflink)
        } else if kernel_overlay_supported {
            Some(CowMechanism::KernelOverlay)
        } else {
            None
        };
        Self {
            filesystem_type,
            reflink_supported,
            reflink_reason,
            kernel_overlay_supported,
            kernel_overlay_reason,
            selected,
        }
    }

    pub fn supports(&self, mech: CowMechanism) -> bool {
        match mech {
            CowMechanism::Reflink => self.reflink_supported,
            CowMechanism::KernelOverlay => self.kernel_overlay_supported,
        }
    }

    pub fn unsupported_summary(&self, requested: Option<CowMechanism>) -> String {
        match requested {
            Some(CowMechanism::Reflink) => format!(
                "requested CoW mechanism 'reflink' (FICLONE) is unsupported on filesystem '{}': {}",
                self.filesystem_type,
                self.reflink_reason
                    .as_deref()
                    .unwrap_or("ioctl(FICLONE) unavailable")
            ),
            Some(CowMechanism::KernelOverlay) => format!(
                "requested CoW mechanism 'kernel_overlay' is unsupported on filesystem '{}': {}",
                self.filesystem_type,
                self.kernel_overlay_reason
                    .as_deref()
                    .unwrap_or("unprivileged overlayfs unavailable")
            ),
            None => format!(
                "no copy-on-write mechanism is supported on filesystem '{}' (reflink: {}; kernel_overlay: {})",
                self.filesystem_type,
                self.reflink_reason
                    .as_deref()
                    .unwrap_or("unsupported"),
                self.kernel_overlay_reason
                    .as_deref()
                    .unwrap_or("unsupported")
            ),
        }
    }
}

/// Statistics returned by `reflink_clone_tree`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ReflinkCloneStats {
    pub files_cloned: u64,
    pub dirs_created: u64,
    pub symlinks_created: u64,
    pub logical_bytes: u64,
}

/// Logical vs actual allocated disk usage measured from `st_size` and `st_blocks * 512`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DiskAllocationStats {
    pub logical_bytes: u64,
    pub allocated_bytes: u64,
    pub file_count: u64,
    pub dir_count: u64,
    pub whiteout_count: u64,
}

impl DiskAllocationStats {
    pub fn add(&mut self, other: &DiskAllocationStats) {
        self.logical_bytes = self.logical_bytes.saturating_add(other.logical_bytes);
        self.allocated_bytes = self.allocated_bytes.saturating_add(other.allocated_bytes);
        self.file_count = self.file_count.saturating_add(other.file_count);
        self.dir_count = self.dir_count.saturating_add(other.dir_count);
        self.whiteout_count = self.whiteout_count.saturating_add(other.whiteout_count);
    }
}

/// Determine the Linux backing filesystem type name via `statfs(2)`.
pub fn probe_filesystem_type(dir: &Path) -> Result<String, ApiError> {
    let c_path = CString::new(dir.as_os_str().as_bytes()).map_err(|_| {
        ApiError::new(
            ErrorCode::InvalidRequest,
            "directory path contains NUL byte",
        )
    })?;
    let mut stat = mem::MaybeUninit::<libc::statfs>::zeroed();
    // SAFETY: `c_path` is valid NUL-terminated UTF-8/bytes and `stat` is valid writable memory.
    let rc = unsafe { libc::statfs(c_path.as_ptr(), stat.as_mut_ptr()) };
    if rc != 0 {
        return Err(ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!(
                "statfs failed on '{}': {}",
                dir.display(),
                io::Error::last_os_error()
            ),
        ));
    }
    // SAFETY: `statfs` returned 0 and initialized `stat`.
    #[cfg_attr(target_pointer_width = "64", allow(clippy::unnecessary_cast))]
    let f_type = unsafe { stat.assume_init().f_type as i64 };
    let name = match f_type {
        EXT4_SUPER_MAGIC => "ext4".to_string(),
        BTRFS_SUPER_MAGIC => "btrfs".to_string(),
        XFS_SB_MAGIC => "xfs".to_string(),
        TMPFS_MAGIC => "tmpfs".to_string(),
        OVERLAYFS_SUPER_MAGIC => "overlay".to_string(),
        FUSE_SUPER_MAGIC => "fuse".to_string(),
        ZFS_SUPER_MAGIC => "zfs".to_string(),
        BCACHEFS_SUPER_MAGIC => "bcachefs".to_string(),
        other => format!("unknown(0x{other:x})"),
    };
    Ok(name)
}

/// Probe whether `ioctl(FICLONE)` reflink cloning works on the filesystem hosting `dir`.
///
/// Always verifies that the cloned destination has a distinct inode number (never hard links)
/// and removes its temporary probe files before returning.
pub fn probe_reflink_support(dir: &Path) -> (bool, Option<String>) {
    #[cfg(not(target_os = "linux"))]
    {
        let _ = dir;
        return (false, Some("FICLONE reflink requires Linux".to_string()));
    }
    #[cfg(target_os = "linux")]
    {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let pid = std::process::id();
        let src_path = dir.join(format!(".reflink-probe-src-{pid}-{nanos}"));
        let dst_path = dir.join(format!(".reflink-probe-dst-{pid}-{nanos}"));

        let src_file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&src_path)
        {
            Ok(f) => f,
            Err(e) => {
                return (
                    false,
                    Some(format!("failed to create reflink probe source file: {e}")),
                );
            }
        };
        let dst_file = match OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&dst_path)
        {
            Ok(f) => f,
            Err(e) => {
                let _ = fs::remove_file(&src_path);
                return (
                    false,
                    Some(format!(
                        "failed to create reflink probe destination file: {e}"
                    )),
                );
            }
        };

        let result = (|| -> Result<(), String> {
            use io::Write;
            let mut src_ref = &src_file;
            src_ref
                .write_all(&[0x5au8; 4096])
                .and_then(|_| src_ref.sync_data())
                .map_err(|e| format!("failed to write reflink probe source: {e}"))?;

            // SAFETY: both fds are open regular files on the probed directory's filesystem.
            let rc = unsafe {
                libc::ioctl(
                    dst_file.as_raw_fd(),
                    FICLONE as _,
                    src_file.as_raw_fd() as libc::c_int,
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                return Err(format!("ioctl(FICLONE) failed: {err}"));
            }
            let src_meta = src_file
                .metadata()
                .map_err(|e| format!("stat probe src failed: {e}"))?;
            let dst_meta = dst_file
                .metadata()
                .map_err(|e| format!("stat probe dst failed: {e}"))?;
            if src_meta.ino() == dst_meta.ino() {
                return Err(
                    "reflink probe unexpectedly produced identical inode (hard link)".to_string(),
                );
            }
            if dst_meta.len() != 4096 {
                return Err(format!(
                    "reflink probe destination size mismatch: expected 4096, got {}",
                    dst_meta.len()
                ));
            }
            Ok(())
        })();

        drop(dst_file);
        drop(src_file);
        let _ = fs::remove_file(&dst_path);
        let _ = fs::remove_file(&src_path);

        match result {
            Ok(()) => (true, None),
            Err(reason) => (false, Some(reason)),
        }
    }
}

fn set_fd_mtime(path: &Path, mtime_sec: i64, mtime_nsec: i64) -> io::Result<()> {
    let c_path = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "path contains NUL byte"))?;
    let ts = [
        libc::timespec {
            tv_sec: mtime_sec as libc::time_t,
            tv_nsec: mtime_nsec as libc::c_long,
        },
        libc::timespec {
            tv_sec: mtime_sec as libc::time_t,
            tv_nsec: mtime_nsec as libc::c_long,
        },
    ];
    // SAFETY: valid NUL-terminated path and two timespec structs; AT_SYMLINK_NOFOLLOW avoids
    // modifying symlink targets.
    let rc = unsafe {
        libc::utimensat(
            libc::AT_FDCWD,
            c_path.as_ptr(),
            ts.as_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Clone `src_root` into an empty `dst_root` exclusively using `ioctl(FICLONE)` reflinks.
///
/// Fails immediately if `FICLONE` is unsupported or fails on any regular file; NEVER falls back
/// to hard links or full byte copies. Preserves sanitized modes and exact nanosecond `mtime`
/// on files and directories, and rejects special files or hardlinks.
pub fn reflink_clone_tree(src_root: &Path, dst_root: &Path) -> Result<ReflinkCloneStats, ApiError> {
    let src_meta = fs::symlink_metadata(src_root).map_err(|e| {
        ApiError::new(
            ErrorCode::Conflict,
            format!("failed to stat reflink source '{}': {e}", src_root.display()),
        )
    })?;
    if src_meta.file_type().is_symlink() || !src_meta.is_dir() {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "reflink source must be a real directory",
        ));
    }
    let dst_meta = fs::symlink_metadata(dst_root).map_err(|e| {
        ApiError::new(
            ErrorCode::Conflict,
            format!(
                "failed to stat reflink destination '{}': {e}",
                dst_root.display()
            ),
        )
    })?;
    if dst_meta.file_type().is_symlink() || !dst_meta.is_dir() {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "reflink destination must be a real directory",
        ));
    }
    if fs::read_dir(dst_root)
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("read_dir failed: {e}")))?
        .next()
        .is_some()
    {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "reflink destination directory must be empty",
        ));
    }

    let mut stats = ReflinkCloneStats::default();
    reflink_clone_recursive(src_root, dst_root, &mut stats)?;
    let _ = set_fd_mtime(dst_root, src_meta.mtime(), src_meta.mtime_nsec());
    Ok(stats)
}

fn reflink_clone_recursive(
    src_dir: &Path,
    dst_dir: &Path,
    stats: &mut ReflinkCloneStats,
) -> Result<(), ApiError> {
    let mut entries: Vec<_> = fs::read_dir(src_dir)
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("read_dir failed: {e}")))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| ApiError::new(ErrorCode::Internal, format!("dir entry error: {e}")))?;
    entries.sort_by_key(|e| e.file_name());

    let mut dir_mtimes: Vec<(std::path::PathBuf, i64, i64, u32)> = Vec::new();
    for entry in entries {
        let name = entry.file_name();
        let src_path = entry.path();
        let dst_path = dst_dir.join(&name);
        let meta = fs::symlink_metadata(&src_path).map_err(|e| {
            ApiError::new(
                ErrorCode::Internal,
                format!("stat '{}' failed: {e}", src_path.display()),
            )
        })?;
        let ft = meta.file_type();
        if ft.is_dir() {
            let mode = (meta.mode() & 0o0777) | 0o0700;
            fs::DirBuilder::new()
                .mode(mode)
                .create(&dst_path)
                .map_err(|e| {
                    ApiError::new(
                        ErrorCode::Internal,
                        format!("mkdir '{}' failed: {e}", dst_path.display()),
                    )
                })?;
            stats.dirs_created += 1;
            reflink_clone_recursive(&src_path, &dst_path, stats)?;
            dir_mtimes.push((dst_path, meta.mtime(), meta.mtime_nsec(), mode));
        } else if ft.is_file() {
            if meta.nlink() > 1 {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    format!(
                        "refusing to reflink hardlinked file '{}' (nlink={})",
                        src_path.display(),
                        meta.nlink()
                    ),
                )
                .with_detail("reason", "corrupt_warm_seed"));
            }
            let src_file = OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&src_path)
                .map_err(|e| {
                    ApiError::new(
                        ErrorCode::Internal,
                        format!("open src '{}' failed: {e}", src_path.display()),
                    )
                })?;
            let mode = (meta.mode() & 0o0777) | 0o0600;
            let dst_file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(mode)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&dst_path)
                .map_err(|e| {
                    ApiError::new(
                        ErrorCode::Internal,
                        format!("create dst '{}' failed: {e}", dst_path.display()),
                    )
                })?;
            #[cfg(target_os = "linux")]
            {
                // SAFETY: both fds are open regular files.
                let rc = unsafe {
                    libc::ioctl(
                        dst_file.as_raw_fd(),
                        FICLONE as _,
                        src_file.as_raw_fd() as libc::c_int,
                    )
                };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    return Err(ApiError::new(
                        ErrorCode::RuntimeUnavailable,
                        format!(
                            "ioctl(FICLONE) failed while cloning '{}': {err}",
                            src_path.display()
                        ),
                    )
                    .with_detail("reason", "cow_storage_unsupported"));
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                return Err(ApiError::new(
                    ErrorCode::RuntimeUnavailable,
                    "FICLONE reflink cloning requires Linux",
                )
                .with_detail("reason", "cow_storage_unsupported"));
            }
            let dst_meta = dst_file.metadata().map_err(|e| {
                ApiError::new(ErrorCode::Internal, format!("stat dst failed: {e}"))
            })?;
            if dst_meta.ino() == meta.ino() {
                return Err(ApiError::new(
                    ErrorCode::Conflict,
                    "reflink clone produced identical inode (refusing writable hard link)",
                )
                .with_detail("reason", "cow_storage_unsupported"));
            }
            drop(dst_file);
            drop(src_file);
            fs::set_permissions(&dst_path, fs::Permissions::from_mode(mode)).map_err(|e| {
                ApiError::new(ErrorCode::Internal, format!("chmod dst failed: {e}"))
            })?;
            set_fd_mtime(&dst_path, meta.mtime(), meta.mtime_nsec()).map_err(|e| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("utimensat dst '{}' failed: {e}", dst_path.display()),
                )
            })?;
            stats.files_cloned += 1;
            stats.logical_bytes = stats.logical_bytes.saturating_add(meta.len());
        } else if ft.is_symlink() {
            let target = fs::read_link(&src_path).map_err(|e| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("readlink '{}' failed: {e}", src_path.display()),
                )
            })?;
            std::os::unix::fs::symlink(&target, &dst_path).map_err(|e| {
                ApiError::new(
                    ErrorCode::Internal,
                    format!("symlink '{}' failed: {e}", dst_path.display()),
                )
            })?;
            let _ = set_fd_mtime(&dst_path, meta.mtime(), meta.mtime_nsec());
            stats.symlinks_created += 1;
        } else {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("unsupported special file '{}' in warm seed", src_path.display()),
            )
            .with_detail("reason", "corrupt_warm_seed"));
        }
    }

    // Apply directory modes and mtimes after children have been populated.
    for (dir_path, sec, nsec, mode) in dir_mtimes {
        let _ = fs::set_permissions(&dir_path, fs::Permissions::from_mode(mode));
        let _ = set_fd_mtime(&dir_path, sec, nsec);
    }
    Ok(())
}

/// Measure logical bytes (`st_size`) and actual disk block allocation (`st_blocks * 512`) under
/// `root` without following symlinks, deduplicating regular files by `(st_dev, st_ino)`.
pub fn measure_disk_allocation(root: &Path) -> Result<DiskAllocationStats, ApiError> {
    let mut stats = DiskAllocationStats::default();
    let mut seen_regular = BTreeSet::new();
    match fs::symlink_metadata(root) {
        Ok(meta) => {
            if meta.file_type().is_symlink() || !meta.is_dir() {
                return Ok(stats);
            }
            measure_recursive(root, &mut stats, &mut seen_regular)?;
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(ApiError::new(
                ErrorCode::Internal,
                format!("failed to stat '{}': {e}", root.display()),
            ));
        }
    }
    Ok(stats)
}

fn measure_recursive(
    dir: &Path,
    stats: &mut DiskAllocationStats,
    seen_regular: &mut BTreeSet<(u64, u64)>,
) -> Result<(), ApiError> {
    let entries = match fs::read_dir(dir) {
        Ok(it) => it,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => {
            return Err(ApiError::new(
                ErrorCode::Internal,
                format!("failed to read directory '{}': {e}", dir.display()),
            ));
        }
    };
    for entry in entries {
        let entry = entry.map_err(|e| {
            ApiError::new(ErrorCode::Internal, format!("directory entry error: {e}"))
        })?;
        let path = entry.path();
        let meta = fs::symlink_metadata(&path).map_err(|e| {
            ApiError::new(
                ErrorCode::Internal,
                format!("failed to stat '{}': {e}", path.display()),
            )
        })?;
        let ft = meta.file_type();
        let mode = meta.mode();
        if (mode & libc::S_IFMT) == libc::S_IFCHR && meta.rdev() == 0 {
            stats.whiteout_count += 1;
            continue;
        }
        if ft.is_dir() {
            stats.dir_count += 1;
            measure_recursive(&path, stats, seen_regular)?;
        } else if ft.is_file() {
            stats.file_count += 1;
            if seen_regular.insert((meta.dev(), meta.ino())) {
                stats.logical_bytes = stats.logical_bytes.saturating_add(meta.len());
                stats.allocated_bytes = stats
                    .allocated_bytes
                    .saturating_add(meta.blocks().saturating_mul(512));
            }
        }
    }
    Ok(())
}

/// Measure private writable disk allocation owned by an environment (excluding read-only seed
/// lowerdirs and overlayfs internal `work/` directories).
pub fn measure_env_private_delta_allocation(
    env_dir: &Path,
    is_overlay: bool,
) -> Result<DiskAllocationStats, ApiError> {
    if !is_overlay {
        return measure_disk_allocation(&env_dir.join("backing"));
    }
    let mut total = DiskAllocationStats::default();
    total.add(&measure_disk_allocation(&env_dir.join("ovl/upper/project"))?);
    total.add(&measure_disk_allocation(
        &env_dir.join("ovl/upper/cargo-target"),
    )?);
    total.add(&measure_disk_allocation(&env_dir.join("backing/home"))?);
    let data_dir = env_dir.join("backing/data");
    if let Ok(entries) = fs::read_dir(&data_dir) {
        for entry in entries.flatten() {
            if entry.file_name() == "cargo-target" {
                continue;
            }
            let p = entry.path();
            if let Ok(meta) = fs::symlink_metadata(&p) {
                if meta.file_type().is_dir() {
                    total.add(&measure_disk_allocation(&p)?);
                } else if meta.file_type().is_file() {
                    total.file_count += 1;
                    total.logical_bytes = total.logical_bytes.saturating_add(meta.len());
                    total.allocated_bytes = total
                        .allocated_bytes
                        .saturating_add(meta.blocks().saturating_mul(512));
                }
            }
        }
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_filesystem_and_reflink_report_honestly() {
        let dir = tempfile::tempdir().unwrap();
        let fstype = probe_filesystem_type(dir.path()).unwrap();
        assert!(!fstype.is_empty());

        let (supported, reason) = probe_reflink_support(dir.path());
        if !supported {
            assert!(
                reason.is_some(),
                "unsupported reflink on '{fstype}' must explain why"
            );
            // Reflink clone must refuse explicitly rather than falling back to hardlinks/copies.
            let src = dir.path().join("src");
            let dst = dir.path().join("dst");
            fs::create_dir(&src).unwrap();
            fs::create_dir(&dst).unwrap();
            fs::write(src.join("a.txt"), b"hello").unwrap();
            let err = reflink_clone_tree(&src, &dst).unwrap_err();
            assert_eq!(err.code, ErrorCode::RuntimeUnavailable);
            assert_eq!(
                err.details.get("reason").map(String::as_str),
                Some("cow_storage_unsupported")
            );
        }
    }

    #[test]
    fn measure_disk_allocation_deduplicates_hardlinks() {
        let dir = tempfile::tempdir().unwrap();
        let f1 = dir.path().join("a.bin");
        fs::write(&f1, vec![b'z'; 8192]).unwrap();
        fs::hard_link(&f1, dir.path().join("b.bin")).unwrap();

        let stats = measure_disk_allocation(dir.path()).unwrap();
        assert_eq!(stats.file_count, 2);
        assert_eq!(stats.logical_bytes, 8192);
        assert!(stats.allocated_bytes >= 8192);
    }

    #[test]
    fn cow_capabilities_prefers_reflink_then_overlay_else_none() {
        let both = CowCapabilities::select_preferred("btrfs".into(), true, None, true, None);
        assert_eq!(both.selected, Some(CowMechanism::Reflink));

        let ovl_only = CowCapabilities::select_preferred(
            "ext4".into(),
            false,
            Some("EOPNOTSUPP".into()),
            true,
            None,
        );
        assert_eq!(ovl_only.selected, Some(CowMechanism::KernelOverlay));
        assert!(ovl_only
            .unsupported_summary(Some(CowMechanism::Reflink))
            .contains("ext4"));

        let none = CowCapabilities::select_preferred(
            "ext4".into(),
            false,
            Some("EOPNOTSUPP".into()),
            false,
            Some("no userxattr".into()),
        );
        assert_eq!(none.selected, None);
        assert!(none.unsupported_summary(None).contains("no userxattr"));
    }
}
