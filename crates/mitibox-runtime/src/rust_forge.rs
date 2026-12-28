//! Resolve the Rust build backend once, before the environment gets a writable target.

mod files;
mod guest;
#[cfg(test)]
mod live_store;
mod store;
#[cfg(test)]
mod tests;

#[cfg(test)]
pub(crate) use store::copy_store;
pub(crate) use store::{restore, seal_store};

use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use mitibox_protocol::{ApiError, ErrorCode, RustBackendReport, RustBuildBackend};

use crate::podman::{find_local_pinned_image, PinnedImageRef};
use crate::rust_deps::{probe_image_with_command, RustToolchainRecord};

pub use files::{prepare_files, verify_files, BACKEND_SHA256, FORGE_SHA256};
pub(crate) use guest::{add_guest_args, probe, verify_store};

const TARGET: &str = "x86_64-unknown-linux-gnu";
const TOOLCHAIN: &str = "1.100.1-x86_64-unknown-linux-gnu";
const COMMIT: &str = "20ddd01716a87c0fcf06ae4752d85a4abc15bcdf";
const CARGO: &str = "cargo 1.100.1 (3acc79c0c 2026-11-05)";
const LAUNCHER: &[u8] = b"#!/bin/sh\nexec /mitibox/rust/forge/forge \"$@\"\n";

// A remote engine would bind files from the server, not the paths we verified.
fn local_podman(bin: &Path) -> Command {
    let mut cmd = Command::new(bin);
    cmd.env_remove("CONTAINER_HOST")
        .env_remove("CONTAINER_CONNECTION")
        .arg("--remote=false")
        .stdin(Stdio::null());
    cmd
}

/// Check both staged files and the loader in the selected local image, without a daemon.
pub fn verify_for_image(
    state_dir: &Path,
    podman_bin: &Path,
    image: &PinnedImageRef,
) -> Result<RustBackendReport, ApiError> {
    let id = find_local_pinned_image(image, |args| {
        local_podman(podman_bin).args(args).output().map_err(|e| {
            ApiError::new(
                ErrorCode::RuntimeUnavailable,
                format!("Local Podman lookup failed: {e}"),
            )
        })
    })?
    .ok_or_else(|| {
        ApiError::new(
            ErrorCode::RuntimeUnavailable,
            format!("Rust image {} is not staged locally", image.as_str()),
        )
    })?;
    let toolchain =
        probe_image_with_command(local_podman(podman_bin), &id)?.to_record(Some(TARGET))?;
    let (report, tools) = resolve(state_dir, RustBuildBackend::Forge, &toolchain)?;
    probe(podman_bin, &id, &tools.expect("required Forge resolved"))?;
    Ok(*report)
}

fn compatible(tc: &RustToolchainRecord) -> bool {
    tc.toolchain == TOOLCHAIN
        && tc.rustc_release == "1.100.1"
        && tc.rustc_commit_hash == COMMIT
        && tc.cargo_version == CARGO
        && tc.target == TARGET
}

pub(crate) fn pinned_report() -> RustBackendReport {
    RustBackendReport {
        requested: RustBuildBackend::Forge,
        active: RustBuildBackend::Forge,
        toolchain: TOOLCHAIN.into(),
        rustc_release: "1.100.1".into(),
        rustc_commit_hash: COMMIT.into(),
        cargo_version: CARGO.into(),
        target: TARGET.into(),
        forge_version: Some("0.2.4".into()),
        forge_sha256: Some(FORGE_SHA256.into()),
        backend_sha256: Some(BACKEND_SHA256.into()),
        compatible: Some(true),
        llvm_fallback: false,
        fallback_reason: None,
    }
}

pub(crate) fn resolve(
    state: &Path,
    requested: RustBuildBackend,
    tc: &RustToolchainRecord,
) -> Result<(Box<RustBackendReport>, Option<PathBuf>), ApiError> {
    let mut report = Box::new(RustBackendReport {
        requested,
        active: RustBuildBackend::Cargo,
        toolchain: tc.toolchain.clone(),
        rustc_release: tc.rustc_release.clone(),
        rustc_commit_hash: tc.rustc_commit_hash.clone(),
        cargo_version: tc.cargo_version.clone(),
        target: tc.target.clone(),
        forge_version: None,
        forge_sha256: None,
        backend_sha256: None,
        compatible: None,
        llvm_fallback: false,
        fallback_reason: None,
    });
    if requested.is_cargo() {
        return Ok((report, None));
    }
    let tools = if compatible(tc) {
        verify_files(state)
    } else {
        Err(ApiError::new(
            ErrorCode::Conflict,
            format!(
                "Forge 0.2.4 requires {TOOLCHAIN} ({COMMIT}), {CARGO} and target {TARGET}; found {} ({}) with {} for {}",
                tc.toolchain, tc.rustc_commit_hash, tc.cargo_version, tc.target
            ),
        )
        .with_detail("reason", "incompatible_forge_toolchain"))
    };
    match tools {
        Ok(dir) => {
            *report = RustBackendReport { requested, ..pinned_report() };
            Ok((report, Some(dir)))
        }
        Err(err) => {
            let reason = err.details.get("reason").map(String::as_str);
            if requested != RustBuildBackend::ForgeOrCargo
                || !matches!(
                    reason,
                    Some("incompatible_forge_toolchain" | "missing_forge_tools")
                )
            {
                return Err(err);
            }
            report.compatible = Some(false);
            report.llvm_fallback = true;
            report.fallback_reason = reason.map(str::to_owned);
            Ok((report, None))
        }
    }
}

/// Never silently switch a retained target between LLVM and Forge on restart.
pub(crate) fn resume(
    state: &Path,
    requested: RustBuildBackend,
    tc: &RustToolchainRecord,
    saved: Option<&RustBackendReport>,
) -> Result<Option<PathBuf>, ApiError> {
    match saved {
        None if requested.is_cargo() => return Ok(None), // Pre-1.2 environment.
        Some(report) if report.requested == requested => {
            if requested == RustBuildBackend::ForgeOrCargo
                && report.llvm_fallback
                && report.active.is_cargo()
            {
                return Ok(None);
            }
            let (current, tools) = resolve(state, requested, tc)?;
            if current.as_ref() == report {
                return Ok(tools);
            }
        }
        _ => {}
    }
    Err(ApiError::new(
        ErrorCode::Conflict,
        "Rust backend changed since creation; restore the pinned tools or create a new environment",
    )
    .with_detail("reason", "rust_backend_changed"))
}
