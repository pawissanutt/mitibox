//! Offline installation of the pinned Forge tools into private daemon state.

use std::ffi::CString;
use std::fs::{self, File, Metadata, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use mitibox_protocol::{ApiError, ErrorCode};
use sha2::{Digest, Sha256};

use crate::ownership::generate_random_hex_16;
use crate::rust_deps::{current_euid, remove_readonly_tree};

pub const FORGE_SHA256: &str = "f982c54762543413cf9784b7291b111abfc2ea1e39a75e544b3251046317f450";
pub const BACKEND_SHA256: &str = "0369abee353587acef0e7d22c306e2222a62a1e6b29951b8af8bcca628cde549";

type Tool = (&'static str, u32, u64, &'static str);
const FORGE: Tool = ("forge", 0o500, 60_524_704, FORGE_SHA256);
const BACKEND_NAME: &str = "librustc_codegen_forge.so";
const BACKEND: Tool = (BACKEND_NAME, 0o400, 29_324_696, BACKEND_SHA256);
const MISSING: &str = "missing_forge_tools";

fn missing() -> ApiError {
    ApiError::new(
        ErrorCode::RuntimeUnavailable,
        "Run `mitibox rust forge prepare` to install Forge",
    )
    .with_detail("reason", MISSING)
}

fn corrupt(error: impl std::fmt::Display) -> ApiError {
    ApiError::new(ErrorCode::Conflict, format!("invalid Forge tools: {error}"))
        .with_detail("reason", "corrupt_forge_tools")
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn owned_mode(meta: &Metadata, mode: u32) -> bool {
    meta.uid() == current_euid() && meta.mode() & 0o7777 == mode
}

fn mount_path(state: &Path, create: bool) -> Result<PathBuf, ApiError> {
    // Reject Podman mount syntax and paths that change meaning when normalized.
    let raw = state.to_str().and_then(|p| p.strip_prefix('/'));
    let raw = raw.ok_or_else(|| corrupt("bind source must be absolute and UTF-8"))?;
    let bad_char = |c: char| c.is_control() || ",:=\"'\\".contains(c);
    if raw.chars().any(bad_char) || raw.split('/').any(|c| matches!(c, "" | "." | "..")) {
        return Err(corrupt("unsafe Podman bind source path"));
    }
    let mut dir = PathBuf::from("/");
    for part in raw.split('/') {
        dir.push(part);
        if create && dir == state {
            match fs::DirBuilder::new().mode(0o700).create(&dir) {
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                result => result.map_err(corrupt)?,
            }
        }
        let meta = fs::symlink_metadata(&dir).map_err(inspect_error)?;
        if !meta.is_dir() || (dir == state && !owned_mode(&meta, 0o700)) {
            return Err(corrupt("unsafe state directory"));
        }
    }
    Ok(state.join("rust-forge"))
}

fn inspect_error(e: io::Error) -> ApiError {
    match e.kind() {
        io::ErrorKind::NotFound => missing(),
        _ => corrupt(e),
    }
}

fn open_regular(path: &Path, size: u64, mode: Option<u32>) -> io::Result<File> {
    if !fs::symlink_metadata(path)?.is_file() {
        return Err(invalid("Forge tool must be a regular file"));
    }
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.nlink() != 1
        || meta.len() != size
        || mode.is_some_and(|mode| !owned_mode(&meta, mode))
    {
        return Err(invalid(
            "expected a regular, single-link file with the pinned size and permissions",
        ));
    }
    Ok(file)
}

fn check_tool(
    path: &Path,
    (name, mode, size, digest): Tool,
    installed: bool,
    mut out: impl Write,
) -> io::Result<()> {
    let mut input = open_regular(path, size, installed.then_some(mode))?.take(size + 1);
    let mut hash = Sha256::new();
    let mut buf = [0; 16 * 1024];
    loop {
        let n = input.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hash.update(&buf[..n]);
        out.write_all(&buf[..n])?;
    }
    if input.limit() != 1 || hex::encode(hash.finalize()) != digest {
        return Err(invalid(format!("SHA-256 pin mismatch: {name}")));
    }
    Ok(())
}

fn verify_install(path: &Path, meta: Metadata) -> io::Result<()> {
    if !meta.is_dir() || !owned_mode(&meta, 0o500) {
        return Err(invalid("unsafe Forge install directory"));
    }
    let entries = fs::read_dir(path)?.take(4);
    let entries = entries.collect::<io::Result<Vec<_>>>()?;
    if entries.len() != 3 {
        return Err(invalid("expected exactly three Forge tool files"));
    }
    let size = super::LAUNCHER.len() as u64;
    let mut cargo = Vec::new();
    open_regular(&path.join("cargo"), size, Some(0o500))?
        .take(size + 1)
        .read_to_end(&mut cargo)?;
    if cargo != super::LAUNCHER {
        return Err(invalid("Forge cargo launcher mismatch"));
    }
    for tool in [FORGE, BACKEND] {
        let file = path.join(tool.0);
        if crate::podman::verified_inputs::active() {
            let (_, mode, size, pin) = tool;
            let mut bytes = Vec::with_capacity(size as usize + 1);
            open_regular(&file, size, Some(mode))?
                .take(size + 1)
                .read_to_end(&mut bytes)?;
            if bytes.len() as u64 != size
                || crate::podman::verified_inputs::digest(&file, &bytes) != pin
            {
                return Err(invalid(format!("SHA-256 pin mismatch: {}", tool.0)));
            }
        } else {
            check_tool(&file, tool, true, io::sink())?;
        }
    }
    Ok(())
}

/// Verify the contents and metadata before returning the host bind source.
/// Only an absent installation is eligible for fallback; partial installs are corrupt.
pub fn verify_files(state_dir: &Path) -> Result<PathBuf, ApiError> {
    verify_at(mount_path(state_dir, false)?)
}

fn verify_at(path: PathBuf) -> Result<PathBuf, ApiError> {
    let meta = fs::symlink_metadata(&path).map_err(inspect_error)?;
    verify_install(&path, meta).map_err(corrupt)?;
    Ok(path)
}

fn publish(src: &Path, dst: &Path) -> io::Result<()> {
    let src = CString::new(src.as_os_str().as_encoded_bytes())?;
    let dst = CString::new(dst.as_os_str().as_encoded_bytes())?;
    let (at, flags) = (libc::AT_FDCWD, libc::RENAME_NOREPLACE);
    // SAFETY: both strings are NUL-terminated and both paths are absolute.
    let rc = unsafe { libc::renameat2(at, src.as_ptr(), at, dst.as_ptr(), flags) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn seal(file: File, mode: u32) -> io::Result<()> {
    file.set_permissions(Permissions::from_mode(mode))?;
    file.sync_all()
}

/// Copy explicitly supplied, pinned artifacts without executing them or replacing an install.
pub fn prepare_files(state_dir: &Path, binary: &Path, backend: &Path) -> Result<PathBuf, ApiError> {
    let path = mount_path(state_dir, true)?;
    let inputs = [(binary, FORGE), (backend, BACKEND)];
    match verify_at(path.clone()) {
        Ok(path) => {
            for (src, tool) in inputs {
                check_tool(src, tool, false, io::sink()).map_err(corrupt)?;
            }
            return Ok(path);
        }
        Err(e) if e.details.get("reason").map(String::as_str) == Some(MISSING) => {}
        Err(e) => return Err(e),
    }
    let stage = state_dir.join(format!(".rust-forge-{}", generate_random_hex_16()));
    let mut dirs = fs::DirBuilder::new();
    dirs.mode(0o700).create(&stage).map_err(corrupt)?;
    let result = (|| {
        for (src, tool) in inputs {
            let mut file = File::create_new(stage.join(tool.0))?;
            check_tool(src, tool, false, &mut file)?;
            seal(file, tool.1)?;
        }
        let mut cargo = File::create_new(stage.join("cargo"))?;
        cargo.write_all(super::LAUNCHER)?;
        seal(cargo, 0o500)?;
        fs::set_permissions(&stage, Permissions::from_mode(0o500))?;
        File::open(&stage)?.sync_all()?;
        match publish(&stage, &path) {
            Ok(()) => File::open(state_dir)?.sync_all().map(|_| true),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(false),
            Err(e) => Err(e),
        }
    })();
    if !matches!(result, Ok(true)) {
        let _ = remove_readonly_tree(&stage);
    }
    match result.map_err(corrupt)? {
        true => Ok(path),
        false => verify_at(path),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn absent_install_is_missing_but_partial_install_is_corrupt() {
        let state = tempfile::tempdir().unwrap();
        fs::set_permissions(state.path(), Permissions::from_mode(0o700)).unwrap();
        let reason = || verify_files(state.path()).unwrap_err().details["reason"].clone();
        assert_eq!(reason(), MISSING);
        let install = state.path().join("rust-forge");
        fs::DirBuilder::new().mode(0o500).create(&install).unwrap();
        assert_eq!(reason(), "corrupt_forge_tools");
        fs::remove_dir(&install).unwrap();
        std::os::unix::fs::symlink("absent", install).unwrap();
        assert_eq!(reason(), "corrupt_forge_tools");
    }

    #[test]
    fn rejects_wrong_digest_and_leaves_no_partial_install() {
        let state = tempfile::tempdir().unwrap();
        fs::set_permissions(state.path(), Permissions::from_mode(0o700)).unwrap();
        let input = state.path().join("input");
        fs::write(&input, b"abd").unwrap();
        let abc_sha = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let tool = ("test", 0o500, 3, abc_sha);
        let err = check_tool(&input, tool, false, io::sink()).unwrap_err();
        assert!(err.to_string().contains("pin mismatch"));
        assert!(prepare_files(state.path(), &input, &input).is_err());
        assert_eq!(fs::read_dir(state.path()).unwrap().count(), 1);
    }
}
