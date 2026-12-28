use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use sha2::{Digest, Sha256};

use super::manifest::{valid_hash, Files};
use crate::doctor::{facts::BINARY_NAMES, probe::sha256_reader};

pub(super) fn error(path: &Path, e: impl std::fmt::Display) -> String {
    format!("{}: {e}", path.display())
}

pub(super) fn metadata(path: &Path) -> Result<Option<Metadata>, String> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(error(path, e)),
    }
}

/// Resolve an ordinary directory without silently traversing or stripping a symlink.
pub(super) fn absolute_dir(path: &Path, allow_missing: bool) -> Result<PathBuf, String> {
    let path = std::path::absolute(path).map_err(|e| error(path, e))?;
    if path.as_os_str().as_bytes().iter().any(u8::is_ascii_control) {
        return Err(error(&path, "control character in path"));
    }
    let mut checked = PathBuf::from("/");
    for component in path.components() {
        match component {
            Component::RootDir | Component::CurDir => continue,
            Component::ParentDir => {
                checked.pop();
                continue;
            }
            Component::Normal(name) => checked.push(name),
            Component::Prefix(_) => return Err(error(&path, "expected a Unix path")),
        }
        check_dir(&checked, allow_missing)?;
    }
    Ok(checked)
}

pub(super) fn check_dir(path: &Path, allow_missing: bool) -> Result<(), String> {
    match metadata(path)? {
        Some(m) if m.is_dir() => Ok(()),
        None if allow_missing => Ok(()),
        _ => Err(error(
            path,
            "expected a directory, not a link or other file",
        )),
    }
}

pub(super) fn check_regular(path: &Path, m: &Metadata) -> Result<(), String> {
    if !m.is_file() || m.nlink() != 1 || m.mode() & 0o6000 != 0 {
        return Err(error(
            path,
            "expected a regular file without links or set-ID bits",
        ));
    }
    Ok(())
}

pub(super) fn open_regular(path: &Path) -> Result<(File, Metadata), String> {
    let listed = fs::symlink_metadata(path).map_err(|e| error(path, e))?;
    check_regular(path, &listed)?;
    // NOFOLLOW also catches a final component changed to a symlink between checks. NONBLOCK
    // ensures an unexpected FIFO will fail the type check rather than block while opening it.
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| error(path, e))?;
    let m = file.metadata().map_err(|e| error(path, e))?;
    check_regular(path, &m)?;
    Ok((file, m))
}

pub(super) fn read_small(path: &Path) -> Result<Vec<u8>, String> {
    const LIMIT: u64 = 128 * 1024;
    let (file, _) = open_regular(path)?;
    let mut raw = Vec::new();
    file.take(LIMIT + 1)
        .read_to_end(&mut raw)
        .map_err(|e| error(path, e))?;
    if raw.len() as u64 > LIMIT {
        return Err(error(path, "bundle metadata is too large"));
    }
    Ok(raw)
}

fn binary_path(path: &str) -> bool {
    path.strip_prefix("bin/")
        .is_some_and(|name| BINARY_NAMES.contains(&name))
}

fn archive_path(path: &str) -> bool {
    matches!(path, "images/node-shell.tar" | "images/rust-shell.tar")
}

fn known_path(path: &str) -> bool {
    matches!(
        path,
        "bundle.json" | "install.sh" | "INSTALL.md" | "DOCTOR.md"
    ) || binary_path(path)
        || archive_path(path)
}

pub(super) fn read_sums(root: &Path) -> Result<BTreeMap<String, String>, String> {
    let path = root.join("SHA256SUMS");
    let raw = read_small(&path)?;
    let text = std::str::from_utf8(&raw).map_err(|e| error(&path, e))?;
    let mut sums = BTreeMap::new();
    for (index, line) in text.split_terminator('\n').enumerate() {
        let Some((hash, file)) = line.split_once("  ") else {
            return Err(error(
                &path,
                format!("malformed checksum on line {}", index + 1),
            ));
        };
        if !valid_hash(hash) || !known_path(file) {
            return Err(error(
                &path,
                format!(
                    "invalid hash or unexpected path {file:?} on line {}",
                    index + 1
                ),
            ));
        }
        if sums.insert(file.to_owned(), hash.to_owned()).is_some() {
            return Err(error(&path, format!("duplicate checksum for {file}")));
        }
    }
    Ok(sums)
}

pub(super) fn list_files(root: &Path) -> Result<BTreeSet<String>, String> {
    let mut files = BTreeSet::new();
    for entry in fs::read_dir(root).map_err(|e| error(root, e))? {
        let entry = entry.map_err(|e| error(root, e))?;
        let name = entry.file_name();
        let path = entry.path();
        if matches!(name.to_str(), Some("bin" | "images")) {
            check_dir(&path, false)?;
            for child in fs::read_dir(&path).map_err(|e| error(&path, e))? {
                let child = child.map_err(|e| error(&path, e))?;
                let rel = format!(
                    "{}/{}",
                    name.to_string_lossy(),
                    child.file_name().to_string_lossy()
                );
                if !known_path(&rel) {
                    return Err(error(&child.path(), "unexpected bundle path"));
                }
                let m = fs::symlink_metadata(child.path()).map_err(|e| error(&child.path(), e))?;
                check_regular(&child.path(), &m)?;
                files.insert(rel);
            }
        } else {
            let Some(name) = name
                .to_str()
                .filter(|n| *n == "SHA256SUMS" || known_path(n))
            else {
                return Err(error(&path, "unexpected bundle path"));
            };
            let m = fs::symlink_metadata(&path).map_err(|e| error(&path, e))?;
            check_regular(&path, &m)?;
            files.insert(name.to_owned());
        }
    }
    Ok(files)
}

pub(super) fn verify(
    root: &Path,
    specs: &Files<'_>,
    manifest: &[u8],
    hash_archives: bool,
) -> Result<(), String> {
    let mut files = list_files(root)?;
    files.remove("SHA256SUMS");
    let sums = read_sums(root)?;
    for required in ["bundle.json", "install.sh"]
        .into_iter()
        .chain(specs.keys().copied())
    {
        if !sums.contains_key(required) {
            return Err(format!("SHA256SUMS does not cover {required}"));
        }
    }
    for (name, expected) in &sums {
        if !files.remove(name) {
            return Err(format!("missing checksummed file {name}"));
        }
        let path = root.join(name);
        let (file, m) = open_regular(&path)?;
        if binary_path(name) && m.mode() & 0o111 == 0 {
            return Err(error(&path, "binary is not executable"));
        }
        if let Some(&(sum, size)) = specs.get(name.as_str()) {
            if sum != expected || size != m.len() {
                return Err(error(
                    &path,
                    "size or SHA256SUMS entry does not match bundle.json",
                ));
            }
        } else if binary_path(name) || archive_path(name) {
            return Err(error(&path, "not listed in bundle.json"));
        }
        if archive_path(name) && !hash_archives {
            continue;
        }
        let digest = sha256_reader(file).map_err(|e| error(&path, e))?;
        if digest != *expected
            || (name == "bundle.json" && digest != hex::encode(Sha256::digest(manifest)))
        {
            return Err(error(&path, "SHA256 checksum mismatch"));
        }
    }
    if let Some(name) = files.first() {
        return Err(format!("SHA256SUMS does not cover {name}"));
    }
    Ok(())
}
