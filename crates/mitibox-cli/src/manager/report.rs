use std::path::PathBuf;

use serde::Serialize;
use sha2::{Digest, Sha256};

use super::probe::Observation;
use super::rust::RustAccess;
use super::store::Release;
use super::{Action, Mode, Result};

#[derive(Serialize)]
pub struct Plan {
    pub prefix: PathBuf,
    pub state_dir: PathBuf,
    pub socket: PathBuf,
    pub unit: Option<PathBuf>,
    pub mode: Mode,
    pub enable_at_login: bool,
    pub downloads: Vec<String>,
    pub bundle: Option<PathBuf>,
    pub archive: Option<PathBuf>,
    pub installed: Option<Release>,
    pub target: Option<Release>,
    pub install: bool,
    pub start: bool,
    pub stop: bool,
    pub disconnect_sessions: bool,
    pub recover_update: bool,
    /// Which projects the registered daemon lets use Rust; null while Rust is off.
    pub rust: Option<RustAccess>,
    /// The same after this plan is applied.
    pub target_rust: Option<RustAccess>,
}

#[derive(Serialize)]
pub struct Report {
    schema: &'static str,
    action: Action,
    pub outcome: &'static str,
    #[serde(flatten)]
    pub observation: Observation,
    pub plan: Option<Plan>,
    pub approval: Option<String>,
    pub error: Option<String>,
}

fn names(rust: &Option<RustAccess>, forge: bool) -> String {
    let names: Vec<_> = rust
        .iter()
        .flat_map(|r| {
            if forge {
                &r.forge_projects
            } else {
                &r.projects
            }
        })
        .map(String::as_str)
        .collect();
    if names.is_empty() {
        "none".into()
    } else {
        names.join(", ")
    }
}

impl Report {
    pub fn new(action: Action) -> Self {
        Self {
            schema: "mitibox.daemon.v1",
            action,
            outcome: "status",
            observation: Observation::conflict("Cannot verify the installation"),
            plan: None,
            approval: None,
            error: None,
        }
    }
    pub fn preview(&mut self, id: &str) -> Result<()> {
        self.outcome = "preview";
        let encoded = serde_json::to_vec(&(&self, id)).map_err(|e| e.to_string())?;
        self.approval = Some(hex::encode(Sha256::digest(encoded)));
        Ok(())
    }
    pub fn print(&self, json: bool) -> Result<()> {
        if json {
            println!(
                "{}",
                serde_json::to_string_pretty(self).map_err(|e| e.to_string())?
            );
            return Ok(());
        }
        let obs = &self.observation;
        let state = serde_json::to_value(obs.state).map_err(|e| e.to_string())?;
        println!(
            "Daemon: {}{}",
            state.as_str().unwrap_or_default(),
            obs.pid.map_or(String::new(), |pid| format!(" (PID {pid})"))
        );
        if let Some(detail) = &obs.detail {
            if self.error.as_ref() != Some(detail) {
                println!("{detail}");
            }
        }
        if let Some(p) = &self.plan {
            if self.outcome == "preview" {
                println!("\nPreview only. No downloads.");
            }
            println!("Socket: {}", p.socket.display());
            println!("Data:   {}", p.state_dir.display());
            println!("Prefix: {}", p.prefix.display());
            if let Some(path) = &p.unit {
                println!("User service: {}", path.display());
            } else if p.installed.is_some() || p.install {
                println!("Startup: manual");
            }
            let build = if self.outcome == "applied" {
                &p.target
            } else {
                &p.installed
            };
            if let Some(current) = build {
                match &p.target {
                    Some(next) if self.outcome == "preview" && next != current => {
                        println!("Build:  {} -> {}", current.build, next.build)
                    }
                    _ => println!("Build:  {}", current.build),
                }
            }
            if p.recover_update && self.outcome == "status" {
                println!("Update interrupted. Run mitibox daemon repair.");
            }
            if self.outcome == "preview" {
                if p.recover_update {
                    println!("Restore the previous build and startup state.");
                }
                if let Some(dir) = &p.bundle {
                    println!("Bundle: {}", dir.display());
                }
                if let Some(target) = &p.target {
                    if p.install && p.installed.as_ref().map_or(true, |r| r == target) {
                        println!("Install {} under the prefix above.", target.build);
                    }
                    if let Some((repo, digest)) = target.image.split_once('@') {
                        println!("Image: {repo}\n       {digest}");
                    }
                }
                if let Some(path) = &p.archive {
                    println!("Load if missing: {}", path.display());
                }
                if p.enable_at_login {
                    println!("Enable the user service at login.");
                }
                if self.action == Action::Rust {
                    if let Some(rust) = &p.target_rust {
                        println!("Rust image: {}", rust.image);
                    }
                    println!(
                        "Projects that may use Rust: {}",
                        names(&p.target_rust, false)
                    );
                    println!(
                        "Of these, trusted and allowed Forge: {}",
                        names(&p.target_rust, true)
                    );
                    for (project, bytes) in p.target_rust.iter().flat_map(|r| &r.cache_limits) {
                        println!("Rust cache limit of {project}: {bytes} bytes");
                    }
                    println!("Rust environments of any other project cannot start again.");
                    println!("One that is running now may keep running until it stops.");
                    let image = |r: &Option<RustAccess>| r.as_ref().map(|r| r.image.clone());
                    if p.rust.is_some()
                        && p.target_rust.is_some()
                        && image(&p.rust) != image(&p.target_rust)
                    {
                        println!("The Rust image changes. Rust environments made with the previous one may not start again.");
                    }
                    println!("Build scripts run in each environment. Allow only code you trust.");
                }
                if p.disconnect_sessions {
                    println!(
                        "Stop the daemon. Live shells and service connections will disconnect."
                    );
                }
                if p.start {
                    println!("Start the daemon and check runtime readiness.");
                }
                if p.start && p.stop && !p.disconnect_sessions {
                    println!("Leave the daemon stopped after the check.");
                }
                if self.action == Action::Update {
                    println!(
                        "If the update fails, MitiBox will try to restore the previous build."
                    );
                }
                if let Some(n) = obs.running_environments {
                    println!("Running environments: {n}. They stay in place.");
                }
                println!("Stopped environments, data and caches stay in place.");
            }
        }
        match self.outcome {
            "unchanged" => println!("No changes needed."),
            "applied" => println!("Change applied."),
            "rolled_back" if self.action == Action::Rust => {
                println!("Change failed. Restored the previous Rust permission.")
            }
            "rolled_back" => println!("Update failed. Restored the previous build."),
            _ => {}
        }
        if let Some(e) = &self.error {
            println!("\nError: {e}");
        } else if let Some(hash) = &self.approval {
            println!("\nTo approve, repeat the command with:\n  --approve {hash}");
        }
        Ok(())
    }
}
