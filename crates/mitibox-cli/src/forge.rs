use std::path::PathBuf;

use clap::{Args, Subcommand, ValueEnum};
use mitibox_protocol::{RustBackendReport, RustBuildBackend};
use mitibox_runtime::rust_forge::{prepare_files, verify_for_image};
use mitibox_runtime::PinnedImageRef;

use crate::error::format_api_error;

#[derive(Debug, Clone, Copy, ValueEnum)]
pub(crate) enum RustBackendArg {
    /// Use plain Cargo (default).
    Cargo,
    /// Require Forge. See `mitibox rust forge prepare`.
    Forge,
    /// Use Cargo if Forge is absent or incompatible.
    ForgeOrCargo,
}

impl From<RustBackendArg> for RustBuildBackend {
    fn from(backend: RustBackendArg) -> Self {
        match backend {
            RustBackendArg::Cargo => Self::Cargo,
            RustBackendArg::Forge => Self::Forge,
            RustBackendArg::ForgeOrCargo => Self::ForgeOrCargo,
        }
    }
}

#[derive(Debug, Subcommand)]
pub(crate) enum ForgeAction {
    /// Store local Forge tools and test them in the pinned image.
    Prepare {
        /// Path to the Linux x86-64 Forge 0.2.4 binary.
        #[arg(long)]
        binary: PathBuf,
        /// Path to the Forge plugin for Rust 1.100.1.
        #[arg(long)]
        backend: PathBuf,
        #[command(flatten)]
        image_args: ForgeImageArgs,
    },
    /// Check prepared Forge tools against the pinned image.
    Verify {
        #[command(flatten)]
        image_args: ForgeImageArgs,
    },
}

#[derive(Debug, Args)]
pub(crate) struct ForgeImageArgs {
    /// Absolute path to private daemon state (0700).
    #[arg(long, env = "MITIBOX_STATE_DIR")]
    state_dir: Option<PathBuf>,
    /// Rust image (<repo>@sha256:<digest>).
    #[arg(long)]
    image: String,
    /// Podman executable.
    #[arg(long, default_value = "podman")]
    podman_bin: PathBuf,
}

pub(crate) fn run(action: ForgeAction, json_output: bool) -> Result<(), String> {
    let (args, tools) = match action {
        ForgeAction::Prepare {
            binary,
            backend,
            image_args,
        } => (image_args, Some((binary, backend))),
        ForgeAction::Verify { image_args } => (image_args, None),
    };
    let image = PinnedImageRef::parse(args.image).map_err(|e| e.to_string())?;
    crate::doctor::require_local_podman(&args.podman_bin)?;
    let state_dir = match args.state_dir {
        Some(path) => path,
        None => crate::default_state_dir()?,
    };
    if let Some((binary, backend)) = tools {
        prepare_files(&state_dir, &binary, &backend)
            .map_err(|e| format!("could not prepare Forge tools: {}", format_api_error(&e)))?;
    }
    let report = verify_for_image(&state_dir, &args.podman_bin, &image)
        .map_err(|e| format!("could not verify Forge tools: {}", format_api_error(&e)))?;

    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        print_backend_report(&report);
    }
    Ok(())
}

pub(crate) fn print_backend_report(report: &RustBackendReport) {
    let compatible = match report.compatible {
        Some(true) => "true",
        Some(false) => "false",
        None => "not checked",
    };
    println!(
        "backend:    requested={} active={} compatible={} llvm_fallback={}",
        backend_name(&report.requested),
        backend_name(&report.active),
        compatible,
        report.llvm_fallback,
    );
    println!(
        "toolchain:  {} target={} rustc={}",
        report.toolchain, report.target, report.rustc_release,
    );
    println!("version:    {}", report.cargo_version);
    if let Some(version) = report.forge_version.as_deref() {
        println!("codegen:    Prism Forge {version}");
    } else {
        println!("codegen:    LLVM");
    }
    if let Some(reason) = report.fallback_reason.as_deref() {
        println!("fallback:   {reason}");
    }
}

fn backend_name(backend: &RustBuildBackend) -> &'static str {
    match backend {
        RustBuildBackend::Cargo => "cargo",
        RustBuildBackend::Forge => "forge",
        RustBuildBackend::ForgeOrCargo => "forge-or-cargo",
    }
}
