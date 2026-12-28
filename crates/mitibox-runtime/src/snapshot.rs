use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path};

use mitibox_protocol::{
    ApiError, ErrorCode, SnapshotDigest, SnapshotFormat, SnapshotLimits, SnapshotMetadata,
};
use sha2::{Digest, Sha256};

const TAR_BLOCK_SIZE: usize = 512;

/// Entry kind permitted inside a `mitibox.snapshot.v1` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SnapshotEntryKind {
    File { size: u64 },
    Directory,
    RelativeSymlink { target: String },
}

/// Validated archive entry metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedEntry {
    pub path: String,
    pub mode: u32,
    pub kind: SnapshotEntryKind,
    /// Byte offset of file payload inside the validated archive buffer (0 for non-files).
    pub data_offset: usize,
}

/// Result of validating a bounded `mitibox.snapshot.v1` archive.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedSnapshot {
    pub digest: SnapshotDigest,
    pub format: SnapshotFormat,
    pub archive_bytes: u64,
    pub entry_count: u32,
    pub total_file_bytes: u64,
    pub entries: Vec<ValidatedEntry>,
}

/// Compute the canonical `sha256:<hex>` digest for raw archive bytes.
pub fn compute_snapshot_digest(bytes: &[u8]) -> SnapshotDigest {
    let hex_digest = hex::encode(Sha256::digest(bytes));
    SnapshotDigest::parse(format!("sha256:{hex_digest}"))
        .expect("sha256 hex digest always matches format")
}

/// Validate a bounded uncompressed POSIX `ustar` archive (`mitibox.snapshot.v1`).
///
/// Enforces:
/// - Archive size <= `limits.max_archive_bytes` and aligned to 512-byte tar blocks
/// - Exact SHA-256 match against `expected_digest` (when provided)
/// - Valid POSIX header checksums and `ustar` magic
/// - Rejects path traversal (`..`), absolute paths, backslashes, NUL bytes, excessive depth/length
/// - Rejects hardlinks, device nodes, FIFOs, PAX/GNU extensions, and setuid/setgid/sticky bits
/// - Validates relative symlinks stay strictly inside the snapshot root
/// - Enforces entry count and per-entry byte ceilings
pub fn validate_ustar_snapshot(
    archive: &[u8],
    expected_digest: Option<&SnapshotDigest>,
    limits: &SnapshotLimits,
) -> Result<ValidatedSnapshot, ApiError> {
    let archive_bytes = archive.len() as u64;
    if archive_bytes == 0 {
        return Err(snapshot_err("snapshot archive is empty"));
    }
    if archive_bytes > limits.max_archive_bytes {
        return Err(snapshot_err(format!(
            "snapshot archive size {archive_bytes} exceeds limit {} bytes",
            limits.max_archive_bytes
        )));
    }
    if archive.len() % TAR_BLOCK_SIZE != 0 {
        return Err(snapshot_err(
            "snapshot archive length is not a multiple of 512-byte ustar blocks",
        ));
    }

    let digest = compute_snapshot_digest(archive);
    if let Some(expected) = expected_digest {
        if &digest != expected {
            return Err(snapshot_err(format!(
                "snapshot digest mismatch: declared={expected}, actual={digest}"
            )));
        }
    }

    let mut offset = 0usize;
    let mut entries = Vec::new();
    let mut seen_paths = BTreeSet::new();
    let mut file_paths = BTreeSet::new();
    let mut dir_paths = BTreeSet::new();
    let mut total_file_bytes = 0u64;
    let mut saw_end_marker = false;

    while offset < archive.len() {
        let block = &archive[offset..offset + TAR_BLOCK_SIZE];
        if block.iter().all(|&b| b == 0) {
            // Standard tar terminates with two consecutive zero blocks; verify trailing blocks are zero.
            if !archive[offset..].iter().all(|&b| b == 0) {
                return Err(snapshot_err(
                    "non-zero trailing data found after ustar end-of-archive marker",
                ));
            }
            saw_end_marker = true;
            break;
        }

        verify_tar_checksum(block)?;
        verify_ustar_magic(block)?;

        let name = extract_tar_string(&block[0..100])?;
        let prefix = extract_tar_string(&block[345..500])?;
        let raw_path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };

        let mode = parse_octal(&block[100..108], "mode")? as u32;
        if mode & 0o7000 != 0 {
            return Err(snapshot_err(format!(
                "entry '{raw_path}' contains forbidden special mode bits (0o{mode:o})"
            )));
        }

        let size = parse_octal(&block[124..136], "size")?;
        if size > limits.max_entry_bytes {
            return Err(snapshot_err(format!(
                "entry '{raw_path}' size {size} exceeds per-entry limit {} bytes",
                limits.max_entry_bytes
            )));
        }

        let typeflag = block[156];
        let normalized_path = normalize_and_validate_entry_path(
            &raw_path,
            typeflag == b'5',
            limits.max_path_bytes,
            limits.max_path_depth,
        )?;

        if !seen_paths.insert(normalized_path.clone()) {
            return Err(snapshot_err(format!(
                "duplicate archive path '{normalized_path}'"
            )));
        }

        // Prevent a file/symlink from shadowing a directory ancestor of a later entry,
        // or colliding with an implicit/explicit directory created by an earlier entry.
        let ancestors = ancestor_paths(&normalized_path);
        for ancestor in &ancestors {
            if file_paths.contains(ancestor) {
                return Err(snapshot_err(format!(
                    "path '{normalized_path}' conflicts with non-directory ancestor '{ancestor}'"
                )));
            }
        }

        let kind = match typeflag {
            b'0' | 0 => {
                if dir_paths.contains(&normalized_path) {
                    return Err(snapshot_err(format!(
                        "file path '{normalized_path}' conflicts with existing directory path"
                    )));
                }
                file_paths.insert(normalized_path.clone());
                total_file_bytes = total_file_bytes
                    .checked_add(size)
                    .ok_or_else(|| snapshot_err("total file byte count overflow"))?;
                SnapshotEntryKind::File { size }
            }
            b'5' => {
                if size != 0 {
                    return Err(snapshot_err(format!(
                        "directory entry '{normalized_path}' must have size 0, got {size}"
                    )));
                }
                if file_paths.contains(&normalized_path) {
                    return Err(snapshot_err(format!(
                        "directory path '{normalized_path}' conflicts with existing non-directory path"
                    )));
                }
                dir_paths.insert(normalized_path.clone());
                SnapshotEntryKind::Directory
            }
            b'2' => {
                if !limits.allow_relative_symlinks {
                    return Err(snapshot_err(format!(
                        "symlinks are disabled by snapshot policy (entry '{normalized_path}')"
                    )));
                }
                if size != 0 {
                    return Err(snapshot_err(format!(
                        "symlink entry '{normalized_path}' must have size 0, got {size}"
                    )));
                }
                if dir_paths.contains(&normalized_path) {
                    return Err(snapshot_err(format!(
                        "symlink path '{normalized_path}' conflicts with existing directory path"
                    )));
                }
                let linkname = extract_tar_string(&block[157..257])?;
                validate_relative_symlink(&normalized_path, &linkname, limits.max_path_bytes)?;
                file_paths.insert(normalized_path.clone());
                SnapshotEntryKind::RelativeSymlink { target: linkname }
            }
            b'1' => {
                return Err(snapshot_err(format!(
                    "hardlink entry '{raw_path}' is forbidden in mitibox.snapshot.v1"
                )));
            }
            b'3' | b'4' | b'6' => {
                return Err(snapshot_err(format!(
                    "special device/FIFO entry '{raw_path}' (type '{}') is forbidden",
                    typeflag as char
                )));
            }
            other => {
                return Err(snapshot_err(format!(
                    "unsupported tar entry type 0x{other:02x} for '{raw_path}'"
                )));
            }
        };

        for ancestor in ancestors {
            dir_paths.insert(ancestor);
        }

        let data_offset = offset + TAR_BLOCK_SIZE;
        entries.push(ValidatedEntry {
            path: normalized_path,
            mode: mode & 0o0777,
            kind,
            data_offset: if matches!(typeflag, b'0' | 0) {
                data_offset
            } else {
                0
            },
        });

        if entries.len() as u32 > limits.max_entry_count {
            return Err(snapshot_err(format!(
                "archive entry count exceeds limit {}",
                limits.max_entry_count
            )));
        }

        offset = data_offset;
        let padded_size = size
            .checked_add((TAR_BLOCK_SIZE - 1) as u64)
            .map(|n| (n / TAR_BLOCK_SIZE as u64) * TAR_BLOCK_SIZE as u64)
            .ok_or_else(|| snapshot_err("entry size overflow"))?;
        let padded_usize =
            usize::try_from(padded_size).map_err(|_| snapshot_err("entry size out of range"))?;
        let next_offset = offset
            .checked_add(padded_usize)
            .ok_or_else(|| snapshot_err("archive offset overflow"))?;
        if next_offset > archive.len() {
            return Err(snapshot_err(format!(
                "truncated archive: entry '{raw_path}' claims {size} bytes past end of archive"
            )));
        }
        offset = next_offset;
    }

    if !saw_end_marker {
        return Err(snapshot_err(
            "archive missing zero-block ustar end-of-archive marker",
        ));
    }

    Ok(ValidatedSnapshot {
        digest,
        format: SnapshotFormat::UstarV1,
        archive_bytes,
        entry_count: entries.len() as u32,
        total_file_bytes,
        entries,
    })
}

fn snapshot_err(msg: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::SnapshotInvalid, msg)
}

fn verify_tar_checksum(block: &[u8]) -> Result<(), ApiError> {
    let stored = parse_octal(&block[148..156], "checksum")?;
    let mut computed: u64 = 0;
    for (idx, &byte) in block.iter().enumerate() {
        if (148..156).contains(&idx) {
            computed += b' ' as u64;
        } else {
            computed += byte as u64;
        }
    }
    if stored != computed {
        return Err(snapshot_err(format!(
            "invalid ustar header checksum: stored=0o{stored:o}, computed=0o{computed:o}"
        )));
    }
    Ok(())
}

fn verify_ustar_magic(block: &[u8]) -> Result<(), ApiError> {
    let magic = &block[257..263];
    if magic != b"ustar\0" && magic != b"ustar " {
        return Err(snapshot_err(
            "archive header does not carry POSIX ustar magic",
        ));
    }
    Ok(())
}

fn extract_tar_string(field: &[u8]) -> Result<String, ApiError> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    std::str::from_utf8(&field[..end])
        .map(ToOwned::to_owned)
        .map_err(|_| snapshot_err("tar header contains non-UTF-8 path or linkname"))
}

fn parse_octal(field: &[u8], name: &str) -> Result<u64, ApiError> {
    let end = field.iter().position(|&b| b == 0).unwrap_or(field.len());
    let trimmed = std::str::from_utf8(&field[..end])
        .map_err(|_| snapshot_err(format!("tar field '{name}' is not valid UTF-8")))?
        .trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(trimmed, 8)
        .map_err(|_| snapshot_err(format!("tar field '{name}' is not valid octal: '{trimmed}'")))
}

fn normalize_and_validate_entry_path(
    raw: &str,
    is_dir: bool,
    max_path_bytes: u16,
    max_path_depth: u16,
) -> Result<String, ApiError> {
    if raw.is_empty() {
        return Err(snapshot_err("archive entry has empty path"));
    }
    if raw.len() > max_path_bytes as usize {
        return Err(snapshot_err(format!(
            "entry path length {} exceeds max {max_path_bytes} bytes",
            raw.len()
        )));
    }
    if raw.contains('\0') || raw.contains('\\') {
        return Err(snapshot_err(format!(
            "entry path '{raw}' contains forbidden NUL or backslash character"
        )));
    }
    if raw.starts_with('/') {
        return Err(snapshot_err(format!(
            "absolute entry path '{raw}' is forbidden"
        )));
    }

    let trimmed = if is_dir {
        raw.trim_end_matches('/')
    } else {
        if raw.ends_with('/') {
            return Err(snapshot_err(format!(
                "non-directory entry '{raw}' must not end with '/'"
            )));
        }
        raw
    };

    let mut components = Vec::new();
    for seg in trimmed.split('/') {
        match seg {
            "" => {
                return Err(snapshot_err(format!(
                    "entry path '{raw}' contains empty path component"
                )));
            }
            "." => {
                return Err(snapshot_err(format!(
                    "entry path '{raw}' contains non-canonical '.' component"
                )));
            }
            ".." => {
                return Err(snapshot_err(format!(
                    "path traversal component '..' in '{raw}' is forbidden"
                )));
            }
            other => components.push(other),
        }
    }

    if components.is_empty() {
        return Err(snapshot_err("entry path resolves to empty root"));
    }
    if components.len() > max_path_depth as usize {
        return Err(snapshot_err(format!(
            "entry path '{raw}' depth {} exceeds max {max_path_depth}",
            components.len()
        )));
    }

    Ok(components.join("/"))
}

fn validate_relative_symlink(
    entry_path: &str,
    target: &str,
    max_path_bytes: u16,
) -> Result<(), ApiError> {
    if target.is_empty() {
        return Err(snapshot_err(format!(
            "symlink '{entry_path}' has empty target"
        )));
    }
    if target.len() > max_path_bytes as usize {
        return Err(snapshot_err(format!(
            "symlink '{entry_path}' target exceeds max {max_path_bytes} bytes"
        )));
    }
    if target.contains('\0') || target.contains('\\') {
        return Err(snapshot_err(format!(
            "symlink '{entry_path}' target contains forbidden NUL or backslash"
        )));
    }
    if target.starts_with('/') {
        return Err(snapshot_err(format!(
            "symlink '{entry_path}' -> '{target}' escapes snapshot root (absolute target)"
        )));
    }

    // Resolve target relative to parent directory of `entry_path` and verify depth never goes negative.
    let mut stack: Vec<&str> = entry_path.split('/').collect();
    stack.pop(); // parent directory of symlink

    for seg in target.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(snapshot_err(format!(
                        "symlink '{entry_path}' -> '{target}' escapes snapshot root"
                    )));
                }
            }
            other => stack.push(other),
        }
    }

    Ok(())
}

fn ancestor_paths(path: &str) -> Vec<String> {
    let parts: Vec<&str> = path.split('/').collect();
    let mut ancestors = Vec::new();
    for i in 1..parts.len() {
        ancestors.push(parts[..i].join("/"));
    }
    ancestors
}

/// Deterministic builder for minimal POSIX `ustar` snapshot archives (`mitibox.snapshot.v1`).
///
/// Used by the CLI and test fixtures to package project files without relying on host bind mounts.
#[derive(Debug, Default)]
pub struct UstarBuilder {
    buf: Vec<u8>,
}

impl UstarBuilder {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn add_dir(&mut self, path: &str, mode: u32) -> Result<&mut Self, ApiError> {
        let dir_path = if path.ends_with('/') {
            path.to_string()
        } else {
            format!("{path}/")
        };
        self.write_raw_entry(&dir_path, b'5', mode & 0o0777, "", &[])?;
        Ok(self)
    }

    pub fn add_file(&mut self, path: &str, mode: u32, data: &[u8]) -> Result<&mut Self, ApiError> {
        self.write_raw_entry(path, b'0', mode & 0o0777, "", data)?;
        Ok(self)
    }

    pub fn add_symlink(
        &mut self,
        path: &str,
        target: &str,
    ) -> Result<&mut Self, ApiError> {
        self.write_raw_entry(path, b'2', 0o777, target, &[])?;
        Ok(self)
    }

    /// Low-level entry writer exposed for negative security tests (traversal, special files, etc.).
    pub fn write_raw_entry(
        &mut self,
        path: &str,
        typeflag: u8,
        mode: u32,
        linkname: &str,
        data: &[u8],
    ) -> Result<&mut Self, ApiError> {
        let mut header = [0u8; TAR_BLOCK_SIZE];
        let (prefix, name) = split_ustar_name(path)?;
        header[0..name.len()].copy_from_slice(name.as_bytes());
        write_octal(&mut header[100..108], mode as u64);
        write_octal(&mut header[108..116], 0); // uid
        write_octal(&mut header[116..124], 0); // gid
        write_octal(&mut header[124..136], data.len() as u64);
        write_octal(&mut header[136..148], 0); // deterministic mtime
        header[148..156].fill(b' ');
        header[156] = typeflag;
        if linkname.len() > 100 {
            return Err(snapshot_err("symlink target exceeds 100-byte ustar field"));
        }
        header[157..157 + linkname.len()].copy_from_slice(linkname.as_bytes());
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        header[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());

        let checksum: u64 = header.iter().map(|&b| b as u64).sum();
        let checksum_str = format!("{checksum:06o}\0 ");
        header[148..156].copy_from_slice(checksum_str.as_bytes());

        self.buf.extend_from_slice(&header);
        self.buf.extend_from_slice(data);
        let rem = data.len() % TAR_BLOCK_SIZE;
        if rem != 0 {
            self.buf.resize(self.buf.len() + (TAR_BLOCK_SIZE - rem), 0);
        }
        Ok(self)
    }

    pub fn finish(mut self) -> Vec<u8> {
        // Two 512-byte zero blocks terminate a POSIX tar archive.
        self.buf.resize(self.buf.len() + TAR_BLOCK_SIZE * 2, 0);
        self.buf
    }
}

fn split_ustar_name(path: &str) -> Result<(&str, &str), ApiError> {
    if path.len() <= 100 {
        return Ok(("", path));
    }
    // Try splitting at a '/' where prefix <= 155 and name <= 100.
    for (idx, ch) in path.char_indices().rev() {
        if ch == '/' && idx <= 155 && (path.len() - idx - 1) <= 100 {
            return Ok((&path[..idx], &path[idx + 1..]));
        }
    }
    Err(snapshot_err(format!(
        "path '{path}' does not fit in POSIX ustar name+prefix fields"
    )))
}

fn write_octal(field: &mut [u8], value: u64) {
    let width = field.len() - 1;
    let encoded = format!("{value:0width$o}");
    let bytes = encoded.as_bytes();
    let copy_len = bytes.len().min(width);
    field[..copy_len].copy_from_slice(&bytes[bytes.len() - copy_len..]);
    field[width] = 0;
}

/// Package a local directory into a validated bounded `mitibox.snapshot.v1` archive in memory.
///
/// Follows no symlinks during traversal; relative symlinks are archived as symlink entries and
/// validated against `limits`. Special files are rejected.
pub fn pack_directory_snapshot(
    root: &Path,
    limits: &SnapshotLimits,
) -> Result<(Vec<u8>, ValidatedSnapshot), ApiError> {
    let mut builder = UstarBuilder::new();
    pack_dir_recursive(root, Path::new(""), &mut builder, limits)?;
    let bytes = builder.finish();
    let validated = validate_ustar_snapshot(&bytes, None, limits)?;
    Ok((bytes, validated))
}

fn pack_dir_recursive(
    base: &Path,
    rel: &Path,
    builder: &mut UstarBuilder,
    limits: &SnapshotLimits,
) -> Result<(), ApiError> {
    let full = if rel.as_os_str().is_empty() {
        base.to_path_buf()
    } else {
        base.join(rel)
    };
    let mut entries: Vec<_> = fs::read_dir(&full)
        .map_err(|e| snapshot_err(format!("failed to read directory {}: {e}", full.display())))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| snapshot_err(format!("failed to read directory entry: {e}")))?;
    entries.sort_by_key(|e| e.file_name());

    for entry in entries {
        let name = entry.file_name();
        let rel_path = if rel.as_os_str().is_empty() {
            Path::new(&name).to_path_buf()
        } else {
            rel.join(&name)
        };
        let rel_str = rel_path
            .to_str()
            .ok_or_else(|| snapshot_err("non-UTF-8 filename in source directory"))?;
        let meta = fs::symlink_metadata(entry.path())
            .map_err(|e| snapshot_err(format!("failed to stat '{rel_str}': {e}")))?;
        let mode = meta.permissions().mode() & 0o0777;
        let ft = meta.file_type();

        if ft.is_dir() {
            builder.add_dir(rel_str, mode)?;
            pack_dir_recursive(base, &rel_path, builder, limits)?;
        } else if ft.is_file() {
            if meta.len() > limits.max_entry_bytes {
                return Err(snapshot_err(format!(
                    "file '{rel_str}' size {} exceeds max {} bytes",
                    meta.len(),
                    limits.max_entry_bytes
                )));
            }
            let data = fs::read(entry.path())
                .map_err(|e| snapshot_err(format!("failed to read '{rel_str}': {e}")))?;
            builder.add_file(rel_str, mode, &data)?;
        } else if ft.is_symlink() {
            let target = fs::read_link(entry.path())
                .map_err(|e| snapshot_err(format!("failed to read symlink '{rel_str}': {e}")))?;
            let target_str = target
                .to_str()
                .ok_or_else(|| snapshot_err("non-UTF-8 symlink target"))?;
            builder.add_symlink(rel_str, target_str)?;
        } else {
            return Err(snapshot_err(format!(
                "unsupported special file '{rel_str}' cannot be imported"
            )));
        }
    }
    Ok(())
}

/// Safely extract a validated `mitibox.snapshot.v1` archive into an empty directory.
///
/// Re-validates the archive and digest before touching the filesystem, never invokes external
/// `tar`, refuses symlinks as intermediate directory components, creates files with `O_NOFOLLOW`
/// and `O_EXCL` (`create_new`), and strips special permission bits.
pub fn extract_validated_ustar_snapshot(
    archive: &[u8],
    expected_digest: &SnapshotDigest,
    limits: &SnapshotLimits,
    dest_dir: &Path,
) -> Result<ValidatedSnapshot, ApiError> {
    let validated = validate_ustar_snapshot(archive, Some(expected_digest), limits)?;
    extract_entries(archive, &validated, dest_dir)?;
    Ok(validated)
}

fn extract_entries(
    archive: &[u8],
    validated: &ValidatedSnapshot,
    dest_dir: &Path,
) -> Result<(), ApiError> {
    let dest_meta = fs::symlink_metadata(dest_dir).map_err(|e| {
        snapshot_err(format!(
            "extraction destination '{}' cannot be stat'd: {e}",
            dest_dir.display()
        ))
    })?;
    if dest_meta.file_type().is_symlink() || !dest_meta.is_dir() {
        return Err(snapshot_err(
            "extraction destination must be a real directory, not a symlink or file",
        ));
    }
    if fs::read_dir(dest_dir)
        .map_err(|e| snapshot_err(format!("failed to inspect extraction destination: {e}")))?
        .next()
        .is_some()
    {
        return Err(snapshot_err(
            "extraction destination directory must be empty",
        ));
    }

    for entry in &validated.entries {
        let components = split_validated_components(&entry.path)?;
        let (parent_components, leaf) = components.split_at(components.len() - 1);
        let parent_dir = ensure_safe_subdirs(dest_dir, parent_components)?;
        let full_path = parent_dir.join(leaf[0]);

        match &entry.kind {
            SnapshotEntryKind::Directory => {
                match fs::symlink_metadata(&full_path) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() || !meta.is_dir() {
                            return Err(snapshot_err(format!(
                                "cannot create directory '{}': conflicting non-directory exists",
                                entry.path
                            )));
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        fs::DirBuilder::new()
                            .mode(0o755)
                            .create(&full_path)
                            .map_err(|e| {
                                snapshot_err(format!(
                                    "failed to create directory '{}': {e}",
                                    entry.path
                                ))
                            })?;
                    }
                    Err(e) => {
                        return Err(snapshot_err(format!(
                            "failed to stat directory '{}': {e}",
                            entry.path
                        )));
                    }
                }
                let dir_mode = (entry.mode & 0o0777) | 0o0700;
                fs::set_permissions(&full_path, fs::Permissions::from_mode(dir_mode)).map_err(
                    |e| {
                        snapshot_err(format!(
                            "failed to set permissions on directory '{}': {e}",
                            entry.path
                        ))
                    },
                )?;
            }
            SnapshotEntryKind::File { size } => {
                let size_usize = usize::try_from(*size)
                    .map_err(|_| snapshot_err("file entry size exceeds platform bounds"))?;
                let end = entry
                    .data_offset
                    .checked_add(size_usize)
                    .filter(|&e| e <= archive.len())
                    .ok_or_else(|| snapshot_err("file entry payload offset out of range"))?;
                let file_mode = (entry.mode & 0o0777) | 0o0600;
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(file_mode)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(&full_path)
                    .map_err(|e| {
                        snapshot_err(format!("failed to create file '{}': {e}", entry.path))
                    })?;
                file.write_all(&archive[entry.data_offset..end])
                    .map_err(|e| {
                        snapshot_err(format!("failed to write file '{}': {e}", entry.path))
                    })?;
                // Apply exact sanitized mode regardless of process umask.
                fs::set_permissions(&full_path, fs::Permissions::from_mode(file_mode)).map_err(
                    |e| {
                        snapshot_err(format!(
                            "failed to set permissions on file '{}': {e}",
                            entry.path
                        ))
                    },
                )?;
            }
            SnapshotEntryKind::RelativeSymlink { target } => {
                std::os::unix::fs::symlink(target, &full_path).map_err(|e| {
                    snapshot_err(format!("failed to create symlink '{}': {e}", entry.path))
                })?;
            }
        }
    }

    Ok(())
}

mod index;
pub(crate) use index::SnapshotIndex;

fn split_validated_components(rel: &str) -> Result<Vec<&str>, ApiError> {
    let mut parts = Vec::new();
    for component in Path::new(rel).components() {
        match component {
            Component::Normal(s) => {
                let text = s
                    .to_str()
                    .ok_or_else(|| snapshot_err("non-UTF-8 snapshot entry component"))?;
                parts.push(text);
            }
            _ => {
                return Err(snapshot_err(format!(
                    "non-normal path component in validated entry '{rel}'"
                )));
            }
        }
    }
    if parts.is_empty() {
        return Err(snapshot_err("validated snapshot entry has empty path"));
    }
    Ok(parts)
}

fn ensure_safe_subdirs(dest_dir: &Path, components: &[&str]) -> Result<std::path::PathBuf, ApiError> {
    let mut cur = dest_dir.to_path_buf();
    for seg in components {
        cur.push(seg);
        match fs::symlink_metadata(&cur) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.is_dir() {
                    return Err(snapshot_err(format!(
                        "intermediate path component '{seg}' is not a real directory"
                    )));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .mode(0o755)
                    .create(&cur)
                    .map_err(|e| {
                        snapshot_err(format!(
                            "failed to create intermediate directory '{seg}': {e}"
                        ))
                    })?;
            }
            Err(e) => {
                return Err(snapshot_err(format!(
                    "failed to stat intermediate directory '{seg}': {e}"
                )));
            }
        }
    }
    Ok(cur)
}

impl ValidatedSnapshot {
    pub fn to_metadata(&self, snapshot_id: mitibox_protocol::SnapshotId) -> SnapshotMetadata {
        SnapshotMetadata {
            snapshot_id,
            digest: self.digest.clone(),
            format: self.format,
            archive_bytes: self.archive_bytes,
            entry_count: self.entry_count,
            total_file_bytes: self.total_file_bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_valid_archive_with_in_tree_relative_symlink() {
        let mut b = UstarBuilder::new();
        b.add_dir("src", 0o755).unwrap();
        b.add_file("src/server.js", 0o644, b"console.log('hi');\n")
            .unwrap();
        b.add_symlink("src/latest.js", "server.js").unwrap();
        let archive = b.finish();
        let digest = compute_snapshot_digest(&archive);

        let validated =
            validate_ustar_snapshot(&archive, Some(&digest), &SnapshotLimits::default()).unwrap();
        assert_eq!(validated.entry_count, 3);
        assert_eq!(validated.total_file_bytes, 19);
        assert_eq!(validated.digest, digest);
    }

    #[test]
    fn rejects_path_traversal() {
        let mut b = UstarBuilder::new();
        b.write_raw_entry("../escape.txt", b'0', 0o644, "", b"bad")
            .unwrap();
        let archive = b.finish();
        let err = validate_ustar_snapshot(&archive, None, &SnapshotLimits::default()).unwrap_err();
        assert_eq!(err.code, ErrorCode::SnapshotInvalid);
        assert!(err.message.contains("traversal"));
    }

    #[test]
    fn rejects_escaping_symlink_and_absolute_symlink() {
        let mut b = UstarBuilder::new();
        b.add_dir("a", 0o755).unwrap();
        b.add_symlink("a/bad", "../../etc/passwd").unwrap();
        let err =
            validate_ustar_snapshot(&b.finish(), None, &SnapshotLimits::default()).unwrap_err();
        assert_eq!(err.code, ErrorCode::SnapshotInvalid);
        assert!(err.message.contains("escapes"));

        let mut b2 = UstarBuilder::new();
        b2.add_symlink("abs", "/etc/passwd").unwrap();
        let err2 =
            validate_ustar_snapshot(&b2.finish(), None, &SnapshotLimits::default()).unwrap_err();
        assert_eq!(err2.code, ErrorCode::SnapshotInvalid);
    }

    #[test]
    fn rejects_special_files_hardlinks_and_setuid() {
        for (typeflag, mode) in [(b'1', 0o644), (b'3', 0o644), (b'6', 0o644), (b'0', 0o4755)] {
            let mut b = UstarBuilder::new();
            b.write_raw_entry("bad", typeflag, mode, "target", b"")
                .unwrap();
            let err = validate_ustar_snapshot(&b.finish(), None, &SnapshotLimits::default())
                .unwrap_err();
            assert_eq!(err.code, ErrorCode::SnapshotInvalid);
        }
    }

    #[test]
    fn rejects_oversized_archive_and_digest_mismatch() {
        let mut b = UstarBuilder::new();
        b.add_file("app.txt", 0o644, b"hello world").unwrap();
        let archive = b.finish();

        let tiny = SnapshotLimits {
            max_archive_bytes: 512,
            ..SnapshotLimits::default()
        };
        let err = validate_ustar_snapshot(&archive, None, &tiny).unwrap_err();
        assert_eq!(err.code, ErrorCode::SnapshotInvalid);

        let wrong = SnapshotDigest::parse(format!("sha256:{}", "0".repeat(64))).unwrap();
        let err2 =
            validate_ustar_snapshot(&archive, Some(&wrong), &SnapshotLimits::default())
                .unwrap_err();
        assert_eq!(err2.code, ErrorCode::SnapshotInvalid);
        assert!(err2.message.contains("digest mismatch"));
    }

    #[test]
    fn packs_directory_without_host_paths() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("app")).unwrap();
        fs::write(dir.path().join("app/index.js"), b"export const x = 1;").unwrap();
        let (_bytes, validated) =
            pack_directory_snapshot(dir.path(), &SnapshotLimits::default()).unwrap();
        assert_eq!(validated.entry_count, 2);
        assert_eq!(validated.entries[0].path, "app");
        assert_eq!(validated.entries[1].path, "app/index.js");
    }

    #[test]
    fn rejects_file_or_symlink_colliding_with_earlier_ancestor_dir() {
        let mut b = UstarBuilder::new();
        b.add_file("a/b", 0o644, b"nested").unwrap();
        b.add_file("a", 0o644, b"collision").unwrap();
        let err =
            validate_ustar_snapshot(&b.finish(), None, &SnapshotLimits::default()).unwrap_err();
        assert_eq!(err.code, ErrorCode::SnapshotInvalid);
        assert!(err.message.contains("conflicts with existing directory"));

        let mut b2 = UstarBuilder::new();
        b2.add_file("a/b", 0o644, b"nested").unwrap();
        b2.add_symlink("a", "other").unwrap();
        let err2 =
            validate_ustar_snapshot(&b2.finish(), None, &SnapshotLimits::default()).unwrap_err();
        assert_eq!(err2.code, ErrorCode::SnapshotInvalid);
        assert!(err2.message.contains("conflicts with existing directory"));
    }

    #[test]
    fn extracts_validated_snapshot_safely_with_relative_symlink() {
        let mut b = UstarBuilder::new();
        b.add_file("scripts/run.sh", 0o755, b"#!/bin/sh\necho ok\n")
            .unwrap();
        b.add_symlink("scripts/current.sh", "run.sh").unwrap();
        b.add_dir("empty_dir", 0o750).unwrap();
        let archive = b.finish();
        let digest = compute_snapshot_digest(&archive);

        let dest = tempfile::tempdir().unwrap();
        let validated = extract_validated_ustar_snapshot(
            &archive,
            &digest,
            &SnapshotLimits::default(),
            dest.path(),
        )
        .unwrap();
        assert_eq!(validated.entry_count, 3);
        let run_path = dest.path().join("scripts/run.sh");
        assert_eq!(fs::read(&run_path).unwrap(), b"#!/bin/sh\necho ok\n");
        let run_mode = fs::symlink_metadata(&run_path).unwrap().permissions().mode() & 0o7777;
        assert_eq!(run_mode, 0o755);

        let link_path = dest.path().join("scripts/current.sh");
        assert!(fs::symlink_metadata(&link_path).unwrap().file_type().is_symlink());
        assert_eq!(
            fs::read_link(&link_path).unwrap().to_str().unwrap(),
            "run.sh"
        );
        assert!(dest.path().join("empty_dir").is_dir());

        // Extracting into a non-empty directory must be rejected.
        let err = extract_validated_ustar_snapshot(
            &archive,
            &digest,
            &SnapshotLimits::default(),
            dest.path(),
        )
        .unwrap_err();
        assert_eq!(err.code, ErrorCode::SnapshotInvalid);

        // Extracting an archive with wrong digest must be rejected without writing.
        let dest2 = tempfile::tempdir().unwrap();
        let bad_digest = SnapshotDigest::parse(format!("sha256:{}", "f".repeat(64))).unwrap();
        let err2 = extract_validated_ustar_snapshot(
            &archive,
            &bad_digest,
            &SnapshotLimits::default(),
            dest2.path(),
        )
        .unwrap_err();
        assert_eq!(err2.code, ErrorCode::SnapshotInvalid);
        assert!(fs::read_dir(dest2.path()).unwrap().next().is_none());
    }
}
