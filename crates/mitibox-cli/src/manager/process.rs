use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use super::probe::{observe, Observation, State};
use super::store::{lib, Config, Release};
use super::{bundle, Result};
use crate::doctor::probe::{find_program, remote_podman};

impl Config {
    pub async fn observe(&self) -> Observation {
        observe(&self.socket, &self.state_dir, Some(self)).await
    }

    pub fn intact(&self) -> bool {
        self.current()
            && crate::doctor::facts::BINARY_NAMES
                .iter()
                .all(|name| self.prefix.join("bin").join(name).exists())
            && bundle::inspect(&self.root()).is_ok_and(|b| Release::from(&b) == self.release)
    }

    pub fn verify(&self) -> Result<()> {
        if !self.current()
            || Release::from(&bundle::inspect_installed(&self.root())?) != self.release
        {
            return Err(
                "The installed build changed. Check the installation before starting.".into(),
            );
        }
        Ok(())
    }

    // Type=exec first runs the CLI. It keeps the same MainPID when it execs mitiboxd.
    pub fn launching(&self, pid: u32) -> bool {
        let exe = self.prefix.join("bin/mitibox");
        let args = format!(
            "{}\0daemon\0run\0--prefix\0{}\0--id\0{}\0",
            exe.display(),
            self.prefix.display(),
            self.id
        );
        fs::read_link(format!("/proc/{pid}/exe")).ok() == Some(self.root().join("bin/mitibox"))
            && fs::read(format!("/proc/{pid}/cmdline")).ok().as_deref() == Some(args.as_bytes())
    }

    fn command(&self) -> Result<Command> {
        self.verify()?;
        let podman =
            find_program(Path::new("podman")).ok_or("Install local rootless Podman first")?;
        if let Some(source) = remote_podman(&podman)? {
            return Err(format!("Remote Podman is configured by {source}"));
        }
        let args = self.argv();
        let mut cmd = Command::new(self.executable());
        cmd.arg0(&args[0]).args(&args[1..]).current_dir("/");
        // A login manager and a terminal can have different MitiBox overrides. Neither
        // may grant extra trust or replace programs outside the approved bundle.
        for (name, _) in std::env::vars_os() {
            if name.as_encoded_bytes().starts_with(b"MITIBOX_") {
                cmd.env_remove(name);
            }
        }
        cmd.env(
            "MITIBOX_PODMAN_BIN",
            std::path::absolute(podman).map_err(|e| e.to_string())?,
        );
        Ok(cmd)
    }

    fn spawn(&self) -> Result<Child> {
        let log = self.state_dir.join("mitiboxd.log");
        let file = OpenOptions::new()
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .create(true)
            .append(true)
            .open(&log)
            .map_err(|e| e.to_string())?;
        let mut cmd = self.command()?;
        cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(file);
        // SAFETY: setsid is async-signal-safe and must run before exec.
        unsafe {
            cmd.pre_exec(|| {
                if libc::setsid() < 0 {
                    Err(std::io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
        }
        let child = cmd
            .spawn()
            .map_err(|e| format!("Cannot start mitiboxd: {e}"))?;
        // Only a preflight hint. Never signal a PID based on this file.
        let dir = lib(&self.prefix);
        let tmp = dir.join(format!(".pid-{}", child.id()));
        if OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .and_then(|mut f| write!(f, "{}", child.id()))
            .is_ok()
        {
            let _ = fs::rename(tmp, dir.join("manager.pid"));
        }
        Ok(child)
    }

    pub async fn start(&self) -> Result<Observation> {
        let before = self.observe().await;
        before.can_change()?;
        if before.state == State::Healthy {
            return Ok(before);
        }
        let unit = self.unit();
        let mut child = if let Some(unit) = &unit {
            self.verify()?;
            unit.start()?;
            None
        } else {
            Some(self.spawn()?)
        };
        let deadline = Instant::now() + Duration::from_secs(45);
        loop {
            if let Some(proc) = &mut child {
                if let Some(exit) = proc.try_wait().map_err(|e| e.to_string())? {
                    return Err(format!(
                        "mitiboxd exited ({exit}). See {}",
                        self.state_dir.join("mitiboxd.log").display()
                    ));
                }
            }
            let observed = self.observe().await;
            let same_child = child
                .as_ref()
                .map_or(true, |c| Some(c.id()) == observed.pid);
            if observed.state == State::Healthy && same_child {
                return Ok(observed);
            }
            if let Some(unit) = &unit {
                if matches!(observed.state, State::Stopped | State::Conflict) {
                    unit.check_started()?;
                }
            }
            if Instant::now() >= deadline
                || !matches!(observed.state, State::Starting | State::Stopped)
            {
                if let Some(mut child) = child {
                    // The unreaped child is exactly the attempt we just launched.
                    let _ = child.kill();
                    let _ = child.wait();
                } else if let (Some(unit), Some(pid)) = (&unit, observed.pid) {
                    if self.matches(pid) || self.launching(pid) {
                        unit.stop(pid)?;
                    }
                }
                return Err(format!(
                    "Daemon did not become ready: {}",
                    observed.detail.as_deref().unwrap_or("wrong process")
                ));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    pub fn stalled_candidate(&self, observed: &Observation) -> bool {
        observed.state == State::Starting
            && self
                .pending
                .as_ref()
                .is_some_and(|p| p.candidate == self.release)
            && observed.pid.is_some_and(|pid| {
                self.matches(pid) || (self.unit_path.is_some() && self.launching(pid))
            })
    }

    pub async fn stop(&self, expected: &Observation) -> Result<Observation> {
        if !self.stalled_candidate(expected) {
            expected.can_change()?;
        }
        let Some(pid) = expected.pid else {
            return self.confirm_stopped().await;
        };
        // Open before rechecking the peer, so PID reuse cannot redirect SIGTERM.
        let handle = if self.unit_path.is_none() {
            let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
            if fd < 0 {
                return Err(format!(
                    "Cannot safely stop this process: {}",
                    std::io::Error::last_os_error()
                ));
            }
            Some(unsafe { OwnedFd::from_raw_fd(fd as i32) })
        } else {
            None
        };
        if &self.observe().await != expected {
            return Err("The daemon changed. Preview the action again.".into());
        }
        if let Some(handle) = handle {
            let rc = unsafe {
                libc::syscall(
                    libc::SYS_pidfd_send_signal,
                    handle.as_raw_fd(),
                    libc::SIGTERM,
                    std::ptr::null::<libc::siginfo_t>(),
                    0,
                )
            };
            if rc != 0 {
                return Err(std::io::Error::last_os_error().to_string());
            }
        } else if let Some(unit) = self.unit() {
            unit.stop(pid)?;
        }
        let deadline = Instant::now() + Duration::from_secs(30);
        loop {
            let after = self.observe().await;
            if after.state == State::Stopped {
                return Ok(after);
            }
            if Instant::now() >= deadline || after.pid.is_some_and(|p| p != pid) {
                return Err("Cannot confirm that the managed daemon stopped".into());
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

/// The user service calls this entry point at login. Keep MainPID across exec.
pub async fn run_unit(prefix: &Path, id: &str) -> Result<i32> {
    let cfg = Config::read(prefix)?.ok_or("No managed installation")?;
    let unit = cfg.unit().ok_or("Not a user service")?;
    if cfg.claiming || cfg.id != id || unit.inspect()? != Some(std::process::id()) {
        return Err("Not the registered user service".into());
    }
    let before = observe(&cfg.socket, &cfg.state_dir, None).await;
    if before.state != State::Stopped {
        return Err("Socket or state directory already in use".into());
    }
    Err(cfg.command()?.exec().to_string())
}
