use std::fs;
use std::path::{Path, PathBuf};

use super::bundle::{self, Bundle};
use super::probe::{observe, Observation, State};
use super::report::{Plan, Report};
use super::store::{lib, Config, Release};
use super::{rust, systemd, Action, Args, Mode, Result};

pub struct Operation {
    pub config: Config,
    pub bundle: Option<Bundle>,
    pub fresh: bool,
    /// The permission that `daemon rust` puts in place.
    pub rust: Option<rust::RustAccess>,
}

fn source(args: &Args, installed: Option<&Config>) -> Result<Option<Bundle>> {
    let dir = match (args.action, args.bundle.as_ref()) {
        (Action::Setup | Action::Update | Action::Repair, Some(path)) => path.clone(),
        (_, Some(_)) => return Err("--bundle applies only to setup, update and repair".into()),
        (Action::Update, None) => return Err("Pass --bundle DIR to select the new build".into()),
        (Action::Setup | Action::Repair, None) => match installed {
            Some(c) => c.root(),
            None => std::env::current_exe()
                .map_err(|e| e.to_string())?
                .ancestors()
                .nth(2)
                .ok_or("Pass --bundle DIR")?
                .to_owned(),
        },
        _ => return Ok(None),
    };
    let root = fs::canonicalize(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    bundle::inspect(&root).map(Some)
}

fn check_selection(args: &Args, config: &Config) -> Result<()> {
    if args
        .mode
        .is_some_and(|m| (m == Mode::Systemd) != config.unit_path.is_some())
    {
        return Err("Startup mode differs from the registered service".into());
    }
    if config.claiming && args.action != Action::Setup {
        return Err("Setup was interrupted. Repeat daemon setup.".into());
    }
    if let Some(pending) = &config.pending {
        if args.action != Action::Repair || args.bundle.is_some() {
            return Err("Update interrupted. Run daemon repair without --bundle first.".into());
        }
        let link = fs::read_link(lib(&config.prefix).join("current")).map_err(|e| e.to_string())?;
        if ![&pending.previous, &pending.candidate]
            .iter()
            .any(|r| link == Path::new("versions").join(&r.build))
        {
            return Err("The current build is not part of the interrupted update".into());
        }
    } else if !config.current()
        && !(args.action == Action::Repair && !lib(&config.prefix).join("current").is_symlink())
    {
        return Err("The current link points to another installation".into());
    }
    Ok(())
}

impl Operation {
    pub async fn preview(
        args: &Args,
        socket: Option<PathBuf>,
        report: &mut Report,
    ) -> Result<Option<Self>> {
        let prefix = args.prefix()?;
        let old = Config::read(&prefix)?;
        let installed = old.as_ref();
        let socket = crate::resolve_socket(socket.or_else(|| installed.map(|c| c.socket.clone())))?;
        let state_dir = args
            .state_dir
            .clone()
            .or_else(|| installed.map(|c| c.state_dir.clone()))
            .map_or_else(crate::default_state_dir, Ok)?;
        if installed.is_some_and(|c| c.socket != socket || c.state_dir != state_dir) {
            return Err(
                "The selected socket or state directory differs from the registered service".into(),
            );
        }
        report.observation = observe(&socket, &state_dir, installed).await;
        let mut plan = Plan {
            prefix: prefix.clone(),
            state_dir: state_dir.clone(),
            socket: socket.clone(),
            unit: installed.and_then(|c| c.unit_path.clone()),
            mode: Mode::Manual,
            enable_at_login: false,
            downloads: vec![],
            bundle: None,
            archive: None,
            installed: installed.map(|c| c.release.clone()),
            target: None,
            install: false,
            start: false,
            stop: false,
            disconnect_sessions: false,
            recover_update: installed.is_some_and(|c| c.pending.is_some()),
            rust: installed.and_then(|c| c.rust.clone()),
            target_rust: installed.and_then(|c| c.rust.clone()),
        };
        if plan.unit.is_some() {
            plan.mode = Mode::Systemd;
        }
        if let Some(c) = installed {
            if !c.current() && c.pending.is_none() && args.action != Action::Repair {
                report.observation = Observation::conflict(
                    "The current link no longer selects the registered build",
                );
            }
        }
        if args.action != Action::Rust && rust::requested(args) {
            return Err(
                "--allow, --withdraw and the cache limits apply only to daemon rust".into(),
            );
        }
        if args.action == Action::Status {
            report.plan = Some(plan);
            if args.approve.is_some() || args.mode.is_some() || args.bundle.is_some() {
                return Err("Status accepts no changes".into());
            }
            return Ok(None);
        }
        let stalled = args.action == Action::Repair
            && installed.is_some_and(|c| c.stalled_candidate(&report.observation));
        if !stalled {
            report.observation.can_change()?;
        }
        if args.action != Action::Setup && (installed.is_none() || args.mode.is_some()) {
            return Err("Run daemon setup first. Only setup accepts --mode.".into());
        }
        if let Some(c) = installed {
            check_selection(args, c)?;
        }
        let bundle = if plan.recover_update {
            let c = installed.unwrap();
            let previous = &c.pending.as_ref().unwrap().previous;
            let b = bundle::inspect(&lib(&prefix).join("versions").join(&previous.build))?;
            if Release::from(&b) != *previous {
                return Err("Previous build no longer matches the recovery record".into());
            }
            Some(b)
        } else {
            source(args, installed)?
        };
        let target = bundle
            .as_ref()
            .map(Release::from)
            .or_else(|| plan.installed.clone())
            .ok_or("Missing build")?;
        let fresh = installed.is_none();
        let config = if let Some(c) = old {
            c
        } else {
            if state_dir.exists()
                && fs::read_dir(&state_dir)
                    .map_err(|e| e.to_string())?
                    .next()
                    .is_some()
            {
                report.observation = Observation::conflict(
                    "State directory is not empty and has no matching registration",
                );
                return Err(
                    "Choose a new private --state-dir. Existing data was not changed.".into(),
                );
            }
            let current = lib(&prefix).join("current");
            if current.is_symlink()
                && fs::read_link(current).ok() != Some(Path::new("versions").join(&target.build))
            {
                report.observation =
                    Observation::conflict("A different build is already installed");
                return Err("Run setup from the installed bundle first".into());
            }
            let systemd = match args.mode {
                Some(mode) => mode == Mode::Systemd,
                None => systemd::available(),
            };
            if systemd {
                plan.mode = Mode::Systemd;
                plan.unit = Some(systemd::unit_path()?);
            }
            Config {
                prefix,
                state_dir,
                socket,
                unit_path: plan.unit.clone(),
                // A new ID is allocated only after approval. Never match an existing unit.
                id: "0".repeat(32),
                claiming: true,
                release: target.clone(),
                pending: None,
                rust: None,
            }
        };
        let changed = config.release != target;
        if changed && !plan.recover_update && args.action != Action::Update {
            return Err("Use daemon update to change builds".into());
        }
        if !fresh && !matches!(args.action, Action::Repair | Action::Stop) {
            config.verify()?;
        }
        let running = report.observation.state == State::Healthy || stalled;
        if let Some(unit) = config.unit() {
            if fresh && (unit.path.is_symlink() || unit.path.exists()) {
                report.observation = Observation::conflict("User service already exists");
                return Err("Another installation owns the user service".into());
            }
            unit.inspect()
                .inspect_err(|e| report.observation = Observation::conflict(e))?;
            plan.enable_at_login = !plan.recover_update
                && matches!(args.action, Action::Setup | Action::Repair)
                && (fresh || !unit.enabled()?);
        }
        if args.action == Action::Rust {
            let build = bundle::inspect_installed(&config.root())?;
            let next = rust::change(config.rust.as_ref(), args, build.rust_image.as_deref())?;
            if let Some(access) = next.as_ref().filter(|_| args.allow.is_some()) {
                // Without it the daemon would refuse to start, for every environment.
                if !bundle::pinned_image_present(&access.image)? {
                    return Err(format!(
                        "Load the Rust image into local rootless Podman first: {}",
                        access.image
                    ));
                }
            }
            plan.target_rust = next;
        }
        let switch_rust = plan.target_rust != plan.rust;
        let repair = args.action == Action::Repair
            && (plan.recover_update
                || plan.enable_at_login
                || !config.intact()
                || !bundle::image_present(bundle.as_ref().ok_or("Missing repair bundle")?)?);
        let switch = args.action == Action::Update && changed;
        plan.install = fresh || switch || repair;
        plan.bundle = bundle.as_ref().map(|b| b.root.clone());
        plan.archive = bundle.as_ref().and_then(|b| b.archive.clone());
        plan.target = Some(target);
        plan.stop = switch
            || (running && switch_rust)
            || (running && (repair || matches!(args.action, Action::Stop | Action::Restart)));
        plan.start = match args.action {
            Action::Setup | Action::Start => !running,
            Action::Restart => true,
            Action::Update => switch,
            Action::Rust => running && switch_rust,
            Action::Repair => repair && config.pending.as_ref().map_or(running, |p| p.was_running),
            _ => false,
        };
        plan.disconnect_sessions = plan.stop && running;
        let unchanged =
            !plan.start && !plan.stop && !plan.enable_at_login && !plan.install && !switch_rust;
        let rust = plan.target_rust.clone();
        report.plan = Some(plan);
        if unchanged {
            report.outcome = "unchanged";
            return Ok(None);
        }
        report.preview(&config.id)?;
        Ok(Some(Self {
            config,
            bundle,
            fresh,
            rust,
        }))
    }
}
