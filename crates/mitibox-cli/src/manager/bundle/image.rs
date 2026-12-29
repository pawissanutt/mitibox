use std::io::{Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use mitibox_protocol::{ApiError, ErrorCode};
use mitibox_runtime::{find_local_pinned_image, PinnedImageRef};
use serde_json::Value;

use super::{inspect_installed, inspect_tree, require_same, tree, Bundle};
use crate::doctor::probe::{
    euid, find_program, podman_storage_exists, remote_podman, run_command_until, run_until,
    sha256_reader,
};

const PROBE_TIMEOUT: Duration = Duration::from_secs(15);
const LOAD_TIMEOUT: Duration = Duration::from_secs(30 * 60);
const LOCAL: &str = "--remote=false";

pub(super) fn prepare(bundle: &Bundle) -> Result<(), String> {
    let (checked, archive) = inspect_tree(&bundle.root, false)?;
    require_same(bundle, &checked)?;
    let pinned = PinnedImageRef::parse(&checked.image).map_err(|e| e.message)?;
    let podman = local_program()?;
    check_local_rootless(&podman)?;
    if present(&podman, &pinned)? {
        return Ok(());
    }
    let (path, spec) = checked.archive.as_deref().zip(archive).ok_or_else(|| {
        format!(
            "image {} is not in local rootless Podman storage and has no archive in this bundle",
            pinned.as_str()
        )
    })?;
    let (mut archive, m) = tree::open_regular(path)?;
    if m.len() != spec.size
        || sha256_reader(&mut archive).map_err(|e| tree::error(path, e))? != spec.sha256
    {
        return Err(tree::error(path, "archive does not match bundle.json"));
    }
    archive
        .seek(SeekFrom::Start(0))
        .map_err(|e| tree::error(path, e))?;
    // Give Podman the very file we checked, not a pathname it would open again. `load` from stdin
    // only imports local archive bytes; no build, pull, container start or remote service is used.
    let mut command = Command::new(&podman);
    command.args([LOCAL, "load"]).stdin(Stdio::from(archive));
    let output = run_command_until(command, Instant::now() + LOAD_TIMEOUT)
        .map_err(|e| format!("podman load: {e}"))?;
    succeed("load", &output)?;
    if !present(&podman, &pinned)? {
        return Err(format!(
            "podman load finished, but the approved image {} is not in local storage",
            pinned.as_str()
        ));
    }
    Ok(())
}

pub(super) fn is_present(bundle: &Bundle) -> Result<bool, String> {
    let checked = inspect_installed(&bundle.root)?;
    require_same(bundle, &checked)?;
    is_pinned_present(&checked.image)
}

pub(super) fn is_pinned_present(reference: &str) -> Result<bool, String> {
    let podman = local_program()?;
    // Even `podman info` creates storage on first use. Only the approved apply path may do that.
    if !podman_storage_exists() {
        return Ok(false);
    }
    check_local_rootless(&podman)?;
    let pinned = PinnedImageRef::parse(reference).map_err(|e| e.message)?;
    present(&podman, &pinned)
}

fn local_program() -> Result<PathBuf, String> {
    if euid() == 0 {
        return Err("image preparation requires a local rootless Podman user, not root".into());
    }
    let podman = find_program(Path::new("podman"))
        .ok_or_else(|| "podman was not found on PATH".to_string())?;
    let podman = std::path::absolute(&podman).map_err(|e| format!("cannot resolve podman: {e}"))?;
    if let Some(source) = remote_podman(&podman)? {
        return Err(format!(
            "Podman is configured for remote use ({source}); use local rootless Podman"
        ));
    }
    Ok(podman)
}

fn check_local_rootless(podman: &Path) -> Result<(), String> {
    let output = run_until(
        podman,
        &[LOCAL, "info", "--format", "json"],
        Instant::now() + PROBE_TIMEOUT,
    )
    .map_err(|e| format!("cannot run podman info: {e}"))?;
    succeed("info", &output)?;
    let info: Value =
        serde_json::from_slice(&output.stdout).map_err(|e| format!("invalid podman info: {e}"))?;
    let host = &info["host"];
    if host["serviceIsRemote"].as_bool() != Some(false)
        || host["security"]["rootless"].as_bool() != Some(true)
    {
        return Err("podman info did not confirm local rootless Podman".into());
    }
    Ok(())
}

fn present(podman: &Path, image: &PinnedImageRef) -> Result<bool, String> {
    let deadline = Instant::now() + PROBE_TIMEOUT;
    find_local_pinned_image(image, |args| {
        let argv: Vec<_> = std::iter::once(LOCAL).chain(args.iter().copied()).collect();
        run_until(podman, &argv, deadline)
            .map_err(|e| ApiError::new(ErrorCode::RuntimeUnavailable, e))
    })
    .map(|id| id.is_some())
    .map_err(|e| e.message)
}

fn succeed(action: &str, out: &Output) -> Result<(), String> {
    if out.status.success() {
        Ok(())
    } else {
        Err(format!(
            "podman {action} failed ({}): {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        ))
    }
}
