use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use super::{inspect, manifest, require_same, tree, Bundle};
use crate::doctor::{facts::BINARY_NAMES, probe::run_command_until};

const INSTALLER: &str = include_str!("../../../../../scripts/bundle/install.sh");
// Copying and checking multiple image archives can take minutes on a slow disk.
const INSTALL_TIMEOUT: Duration = Duration::from_secs(30 * 60);

pub(super) fn install(bundle: &Bundle, prefix: &Path) -> Result<(), String> {
    let prefix = checked_prefix(prefix)?;
    let checked = inspect(&bundle.root)?;
    require_same(bundle, &checked)?;
    if prefix.starts_with(&bundle.root) {
        return Err("installation prefix cannot be inside the source bundle".into());
    }
    let lib = prefix.join("lib/mitibox");
    preflight(&lib, bundle)?;
    let mut command = Command::new("/bin/sh");
    command
        .arg("-c")
        .arg(INSTALLER)
        .arg(bundle.root.join("install.sh"))
        .arg("--prefix")
        .arg(&prefix)
        .env_clear()
        .env("PATH", "/usr/bin:/bin:/usr/sbin:/sbin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null());
    let output = run_command_until(command, Instant::now() + INSTALL_TIMEOUT)
        .map_err(|e| format!("embedded bundle installer: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "bundle installer failed ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    verify_installed(&prefix, &lib, bundle)
}

pub(super) fn checked_prefix(prefix: &Path) -> Result<PathBuf, String> {
    let prefix = tree::absolute_dir(prefix, true)?;
    let lib = prefix.join("lib/mitibox");
    check_layout(&prefix, &lib, true)?;
    check_bin_links(&prefix.join("bin"), true)?;
    for link in ["current", "previous", "switching-from"] {
        version_link(&lib, link)?;
    }
    Ok(prefix)
}

fn check_layout(prefix: &Path, lib: &Path, allow_missing: bool) -> Result<(), String> {
    for dir in [
        prefix.join("bin"),
        prefix.join("lib"),
        lib.to_owned(),
        lib.join("versions"),
    ] {
        tree::check_dir(&dir, allow_missing)?;
    }
    let lock = lib.join(".lock");
    if let Some(m) = tree::metadata(&lock)? {
        tree::check_regular(&lock, &m)?;
    }
    Ok(())
}

fn check_bin_links(bin: &Path, allow_missing: bool) -> Result<(), String> {
    for name in BINARY_NAMES {
        let path = bin.join(name);
        match tree::metadata(&path)? {
            None if allow_missing => continue,
            Some(m) if m.is_symlink() => {
                let expected = format!("../lib/mitibox/current/bin/{name}");
                let found = fs::read_link(&path).map_err(|e| tree::error(&path, e))?;
                if found.as_os_str() == Path::new(&expected).as_os_str() {
                    continue;
                }
            }
            _ => {}
        }
        return Err(tree::error(
            &path,
            "expected a managed program link; will not overwrite an unmanaged program",
        ));
    }
    Ok(())
}

fn version_link(lib: &Path, name: &str) -> Result<Option<PathBuf>, String> {
    let path = lib.join(name);
    let Some(m) = tree::metadata(&path)? else {
        return Ok(None);
    };
    if m.is_symlink() {
        let target = fs::read_link(&path).map_err(|e| tree::error(&path, e))?;
        if let Some((version, digest)) = target
            .to_str()
            .and_then(|s| s.strip_prefix("versions/"))
            .and_then(|s| s.rsplit_once('-'))
        {
            if manifest::valid_version(version)
                && digest.len() == 12
                && manifest::lowercase_hex(digest)
            {
                let version_dir = lib.join(target);
                tree::check_dir(&version_dir, true)?;
                return Ok(Some(version_dir));
            }
        }
    }
    Err(tree::error(
        &path,
        "expected a managed relative versions/<build> symlink",
    ))
}

fn preflight(lib: &Path, bundle: &Bundle) -> Result<(), String> {
    let current = version_link(lib, "current")?;
    let dest = lib.join("versions").join(&bundle.build);
    // The shell checks SHA256SUMS in both the old and the destination trees. Do not let that
    // check read through a link, a special file (which can block), or an arbitrary checksum path.
    check_shell_inputs(&dest)?;
    if let Some(current) = current.filter(|path| path != &dest) {
        check_shell_inputs(&current)?;
    }
    let existing_manifest = dest.join("bundle.json");
    if tree::metadata(&existing_manifest)?.is_some() {
        let digest = hex::encode(Sha256::digest(tree::read_small(&existing_manifest)?));
        if digest[..12] == bundle.digest[..12] && digest != bundle.digest {
            return Err(tree::error(
                &dest,
                "installed build ID matches but the full manifest digest differs",
            ));
        }
    }
    Ok(())
}

fn check_shell_inputs(root: &Path) -> Result<(), String> {
    tree::check_dir(root, true)?;
    if tree::metadata(root)?.is_some() {
        let files = tree::list_files(root)?;
        if files.contains("SHA256SUMS") {
            tree::read_sums(root)?;
        }
    }
    Ok(())
}

fn verify_installed(prefix: &Path, lib: &Path, bundle: &Bundle) -> Result<(), String> {
    tree::absolute_dir(prefix, false)?;
    check_layout(prefix, lib, false)?;
    let expected = lib.join("versions").join(&bundle.build);
    if version_link(lib, "current")?.as_deref() != Some(expected.as_path()) {
        return Err(tree::error(
            &lib.join("current"),
            format!("installer did not select {}", bundle.build),
        ));
    }
    version_link(lib, "previous")?;
    if version_link(lib, "switching-from")?.is_some() {
        return Err(tree::error(
            lib,
            "installer left an unfinished version switch",
        ));
    }
    check_bin_links(&prefix.join("bin"), false)?;
    let installed = inspect(&expected)?;
    if installed.digest != bundle.digest || installed.build != bundle.build {
        return Err(tree::error(
            &expected,
            "installed version does not match the approved bundle",
        ));
    }
    Ok(())
}
