//! The per-user service is managed only when both disk and systemd agree on its identity.

mod command;
mod file;
mod state;
#[cfg(test)]
mod tests;

use std::env;
use std::path::PathBuf;

use command::Systemctl;
use state::State;

const NAME: &str = "mitibox.service";
const JOURNAL: &str = "Check the log: journalctl --user -u mitibox.service";
const SYSTEMCTL: Systemctl<'static> = Systemctl("systemctl");

pub fn available() -> bool {
    available_with(&SYSTEMCTL)
}

fn available_with(systemctl: &Systemctl<'_>) -> bool {
    systemctl
        .query(&["show", "--property=Version", "--value"])
        .is_ok_and(|output| output.status.success() && !output.stdout.trim().is_empty())
}

pub fn unit_path() -> Result<PathBuf, String> {
    config_home(env::var_os("XDG_CONFIG_HOME"), env::var_os("HOME"))
        .map(|dir| dir.join("systemd/user").join(NAME))
}

fn config_home(
    xdg: Option<std::ffi::OsString>,
    home: Option<std::ffi::OsString>,
) -> Result<PathBuf, String> {
    let absolute =
        |value: Option<std::ffi::OsString>| value.map(PathBuf::from).filter(|p| p.is_absolute());
    absolute(xdg)
        .or_else(|| absolute(home).map(|home| home.join(".config")))
        .ok_or_else(|| "need an absolute XDG_CONFIG_HOME or HOME for the systemd user unit".into())
}

pub struct Unit {
    pub path: PathBuf,
    pub prefix: PathBuf,
    pub id: String,
}

impl Unit {
    pub fn inspect(&self) -> Result<Option<u32>, String> {
        self.inspect_with(&SYSTEMCTL)
    }

    pub fn ensure(&self) -> Result<(), String> {
        self.ensure_with(&SYSTEMCTL)
    }

    pub fn start(&self) -> Result<(), String> {
        self.start_with(&SYSTEMCTL)
            .map_err(|e| format!("{e}\n{JOURNAL}"))
    }

    // A synchronous Type=exec start job has already completed. If the process
    // disappeared before readiness, waiting for a socket cannot help.
    pub fn check_started(&self) -> Result<(), String> {
        match self.checked_state(&SYSTEMCTL)? {
            Some(state) if state.pid.is_some() => Ok(()),
            Some(state) => Err(format!("{}\n{JOURNAL}", state.startup_exit())),
            None => Err(format!("{NAME} is no longer loaded.\n{JOURNAL}")),
        }
    }

    pub fn stop(&self, expected_pid: u32) -> Result<(), String> {
        self.stop_with(&SYSTEMCTL, expected_pid)
    }

    pub fn enabled(&self) -> Result<bool, String> {
        self.enabled_with(&SYSTEMCTL)
    }

    fn inspect_with(&self, systemctl: &Systemctl<'_>) -> Result<Option<u32>, String> {
        Ok(self.checked_state(systemctl)?.and_then(|state| state.pid))
    }

    fn ensure_with(&self, systemctl: &Systemctl<'_>) -> Result<(), String> {
        let text = file::render(self)?;
        let present = file::matches(&self.path, &text)?;
        // Also refuse a stale or foreign persistent enable link before writing anything.
        if file::login_link(&self.path)? && !present {
            return Err(self.refuse("enable link exists without the managed unit"));
        }
        let before = State::read(systemctl)?;
        if before.absent()? {
            if !present {
                file::install(&self.path, &text)?;
            }
            // Recover an exact file left by an earlier setup that did not reach daemon-reload.
            systemctl.action(&["daemon-reload"])?;
        } else {
            before.check(self, present)?;
        }
        let state = self
            .checked_state(systemctl)?
            .ok_or_else(|| self.refuse("not loaded after setup"))?;
        if self.login_enabled(Some(&state))? {
            return Ok(());
        }
        let path = self.path.to_str().expect("validated unit path");
        // Pass the exact install source, not another search-path candidate. Do not force links,
        // enable at runtime only, or start the service. Normal enable also reloads the manager.
        systemctl.action(&["enable", "--", path])?;
        if !self.enabled_with(systemctl)? {
            return Err(self.refuse("not persistently enabled after setup"));
        }
        Ok(())
    }

    fn start_with(&self, systemctl: &Systemctl<'_>) -> Result<(), String> {
        let Some(state) = self.checked_state(systemctl)? else {
            return Err(self.refuse("not installed"));
        };
        if state.pid.is_none() {
            systemctl.action(&["--job-mode=fail", "start", "--", NAME])?;
        }
        Ok(())
    }

    fn stop_with(&self, systemctl: &Systemctl<'_>, expected_pid: u32) -> Result<(), String> {
        if self.inspect_with(systemctl)? != Some(expected_pid) {
            return Err(self.refuse(&format!(
                "MainPID does not match expected PID {expected_pid}"
            )));
        }
        // systemd has no conditional stop method. Check immediately before requesting the job
        // and never replace a conflicting queued job.
        systemctl.action(&["--job-mode=fail", "stop", "--", NAME])
    }

    fn enabled_with(&self, systemctl: &Systemctl<'_>) -> Result<bool, String> {
        self.login_enabled(self.checked_state(systemctl)?.as_ref())
    }

    fn login_enabled(&self, state: Option<&State>) -> Result<bool, String> {
        let linked = file::login_link(&self.path)?;
        if linked && !state.is_some_and(|state| state.enabled) {
            return Err(self.refuse("persistent login link disagrees with the user manager"));
        }
        Ok(linked)
    }

    fn checked_state(&self, systemctl: &Systemctl<'_>) -> Result<Option<State>, String> {
        let text = file::render(self)?;
        let state = State::read(systemctl)?;
        let present = file::matches(&self.path, &text)?;
        if state.absent()? {
            // An exact file can survive a crash before daemon-reload. It has no
            // MainPID and cannot be started until approved setup calls ensure.
            return Ok(None);
        }
        state.check(self, present)?;
        Ok(Some(state))
    }

    fn refuse(&self, reason: &str) -> String {
        format!("refusing systemd unit {}: {reason}", self.path.display())
    }
}
