//! `mitibox doctor`: a setup check that needs no daemon and changes nothing.

mod evaluate;
pub(crate) mod facts;
pub(crate) mod probe;
mod report;
#[cfg(test)]
mod scenarios;

use std::path::PathBuf;

use clap::Args;

pub(crate) use self::probe::require_local_podman;
use self::report::{CheckStatus, OverallStatus, Report, Step};

/// Distinct from 1 (the check itself could not run) and 2 (usage error).
const EXIT_ACTION_REQUIRED: i32 = 3;

#[derive(Debug, Args)]
pub struct DoctorArgs {
    /// Pinned node-shell image to look for (defaults to the one named by the installed bundle).
    #[arg(long, env = "MITIBOX_IMAGE")]
    pub image: Option<String>,
    /// Pinned rust-shell image to look for (defaults to the one named by the installed bundle).
    #[arg(long, env = "MITIBOX_RUST_IMAGE")]
    pub rust_image: Option<String>,
    /// State directory mitiboxd will use.
    #[arg(long, env = "MITIBOX_STATE_DIR")]
    pub state_dir: Option<PathBuf>,
    /// Podman program mitiboxd will use.
    #[arg(long, env = "MITIBOX_PODMAN_BIN", default_value = "podman")]
    pub podman_bin: PathBuf,
}

pub async fn run(
    args: DoctorArgs,
    socket_path: Option<PathBuf>,
    json: bool,
) -> Result<i32, String> {
    let state_dir = args
        .state_dir
        .clone()
        .or_else(|| crate::default_state_dir().ok());
    let facts = probe::collect(&args, socket_path, state_dir).await?;
    let report = evaluate::evaluate(&facts);
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        print_report(&report);
    }
    Ok(match report.status {
        OverallStatus::ActionRequired => EXIT_ACTION_REQUIRED,
        OverallStatus::Ready | OverallStatus::ReadyToStart => 0,
    })
}

fn print_report(report: &Report) {
    for check in &report.checks {
        let mark = match check.status {
            CheckStatus::Ok => "ok",
            CheckStatus::Warning => "warning",
            CheckStatus::Failed => "failed",
            CheckStatus::Skipped => "-",
        };
        println!("{mark:<8} {:<17} {}", check.id, check.message);
    }
    println!();
    match report.status {
        OverallStatus::Ready => println!("MitiBox is ready to use."),
        OverallStatus::ReadyToStart => println!("MitiBox is ready to start."),
        OverallStatus::ActionRequired => println!("MitiBox needs a step before it can start."),
    }
    if let Some(step) = &report.next_step {
        print_step(step);
    }
}

fn print_step(step: &Step) {
    let admin = if step.requires_admin {
        " (needs administrator rights)"
    } else {
        ""
    };
    println!("Next: {}{admin}", step.summary);
    if let Some(argv) = &step.argv {
        let quoted: Vec<String> = argv.iter().map(|a| shell_quote(a)).collect();
        println!("  {}", quoted.join(" "));
    }
}

fn shell_quote(arg: &str) -> String {
    let plain = |b: u8| b.is_ascii_alphanumeric() || b"/._-:@=+,".contains(&b);
    if !arg.is_empty() && arg.bytes().all(plain) {
        arg.to_string()
    } else {
        format!("'{}'", arg.replace('\'', "'\\''"))
    }
}
