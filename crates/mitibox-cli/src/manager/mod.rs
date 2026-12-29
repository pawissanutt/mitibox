//! Per-user service control. A preview is read-only; approval names its exact inputs.
mod bundle;
#[cfg(test)]
mod fixtures;
mod plan;
mod probe;
mod process;
mod report;
mod rust;
mod store;
mod systemd;
mod transaction;

use std::path::PathBuf;

use clap::ValueEnum;
use serde::Serialize;

use plan::Operation;
use report::Report;

pub type Result<T> = std::result::Result<T, String>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum, Serialize)]
#[serde(rename_all = "snake_case")]
enum Action {
    /// Install a local bundle and start the daemon.
    Setup,
    /// Start the installed daemon.
    Start,
    /// Stop the daemon, leaving environments in place.
    Stop,
    /// Stop and start the daemon. Live sessions disconnect.
    Restart,
    /// Check ownership, the socket and runtime readiness.
    Status,
    /// Switch builds and roll back if the new daemon fails.
    Update,
    /// Recover an update or restore the installed build.
    Repair,
    /// Choose which projects may use Rust. Restarts a running daemon.
    Rust,
    #[value(hide = true)]
    Run,
}

#[derive(Debug, Clone, Copy, ValueEnum, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Mode {
    /// Start a detached process on request.
    Manual,
    /// Start a user service at login.
    Systemd,
}

#[derive(Debug, clap::Args)]
#[command(
    after_help = "Commands that make changes show a preview first. Check the paths and image,\nthen repeat with --approve HASH. Use an unpacked bundle you trust."
)]
pub struct Args {
    #[arg(value_enum)]
    action: Action,
    /// Unpacked bundle for setup, update or repair.
    #[arg(long, value_name = "DIR")]
    bundle: Option<PathBuf>,
    /// Install under this directory (default: ~/.local).
    #[arg(long, value_name = "DIR")]
    prefix: Option<PathBuf>,
    /// Private data directory for setup.
    #[arg(long, env = "MITIBOX_STATE_DIR", value_name = "DIR")]
    state_dir: Option<PathBuf>,
    /// Setup only. Defaults to systemd if available, otherwise manual.
    #[arg(long, value_enum)]
    mode: Option<Mode>,
    /// Apply the preview with this hash.
    #[arg(long, value_name = "HASH")]
    approve: Option<String>,
    /// With `rust`: let this project use the installed build's Rust image.
    #[arg(long, value_name = "PROJECT", conflicts_with = "withdraw")]
    allow: Option<String>,
    /// With `--allow`: also let it use Forge, as a trusted development project.
    #[arg(long, requires = "allow")]
    forge: bool,
    /// With `rust`: no longer let this project use Rust or Forge.
    #[arg(long, value_name = "PROJECT")]
    withdraw: Option<String>,
    /// With `rust`: let the Rust cache of this allowed project grow to so many bytes.
    #[arg(long, value_name = "PROJECT=BYTES", conflicts_with_all = ["allow", "withdraw"])]
    cache_limit: Option<String>,
    /// With `rust`: give this project the default cache limit again.
    #[arg(long, value_name = "PROJECT", conflicts_with_all = ["allow", "withdraw", "cache_limit"])]
    default_cache_limit: Option<String>,
    #[arg(long, hide = true)]
    id: Option<String>,
}

impl Args {
    fn prefix(&self) -> Result<PathBuf> {
        self.prefix
            .clone()
            .or_else(|| std::env::var_os("HOME").map(|p| PathBuf::from(p).join(".local")))
            .ok_or_else(|| "Set HOME or pass --prefix DIR".into())
    }
}

pub async fn run(args: Args, socket: Option<PathBuf>, json: bool) -> Result<i32> {
    if args.action == Action::Run {
        return process::run_unit(
            &args.prefix()?,
            args.id.as_deref().ok_or("Missing unit ID")?,
        )
        .await;
    }
    let mut report = Report::new(args.action);
    if let Err(e) = execute(&args, socket, &mut report).await {
        report.error = Some(e);
        report.approval = None;
        if report.outcome != "rolled_back" {
            report.outcome = "error";
        }
    }
    report.print(json)?;
    Ok(if report.error.is_some() { 1 } else { 0 })
}

async fn execute(args: &Args, socket: Option<PathBuf>, report: &mut Report) -> Result<()> {
    let Some(op) = Operation::preview(args, socket.clone(), report).await? else {
        return Ok(());
    };
    let Some(token) = args.approve.as_ref() else {
        return Ok(());
    };
    if report.approval.as_ref() != Some(token) {
        return Err(
            "Approval does not match. Nothing changed.\nRun without --approve for a new preview."
                .into(),
        );
    }
    let _guard = store::lock(&op.config.prefix)?;
    // The first preview must not create a prefix or a lock. Repeat under the
    // operation lock to catch a concurrent setup, restart or changed bundle.
    let mut locked = Report::new(args.action);
    let mut op = Operation::preview(args, socket, &mut locked)
        .await?
        .ok_or("No change remains to approve")?;
    if locked.approval.as_ref() != Some(token) {
        return Err("The plan changed. Review a fresh preview.".into());
    }
    report.approval = None;
    match op.apply(args.action, &locked.observation, report).await {
        Ok(observation) => {
            report.observation = observation;
            report.outcome = "applied";
            Ok(())
        }
        Err(e) => {
            if let Ok(Some(cfg)) = store::Config::read(&op.config.prefix) {
                report.observation = cfg.observe().await;
            }
            Err(e)
        }
    }
}
