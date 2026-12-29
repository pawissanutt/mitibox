use std::fs;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

use mitibox_client::{ClientError, MitiBoxClient};
use mitibox_protocol::{DaemonStatus, ErrorCode, PROTOCOL_VERSION};
use serde::Serialize;

use super::store::{self, Config};
use super::Result;
use crate::doctor::probe::lock_holder;

#[derive(Clone, Copy, Debug, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum State {
    Stopped,
    Starting,
    Healthy,
    Incompatible,
    External,
    Conflict,
}

#[derive(Clone, Debug, Serialize, PartialEq, Eq)]
pub struct Observation {
    pub state: State,
    pub pid: Option<u32>,
    pub runtime_ready: bool,
    pub running_environments: Option<u32>,
    pub detail: Option<String>,
}

impl Observation {
    fn new(state: State, pid: Option<u32>, detail: impl Into<String>) -> Self {
        Self {
            state,
            pid,
            runtime_ready: false,
            running_environments: None,
            detail: Some(detail.into()),
        }
    }
    pub fn conflict(detail: impl Into<String>) -> Self {
        Self::new(State::Conflict, None, detail)
    }
    pub fn can_change(&self) -> Result<()> {
        match self.state {
            State::Healthy | State::Stopped => Ok(()),
            _ => Err(self
                .detail
                .clone()
                .unwrap_or_else(|| "Cannot verify this daemon".into())),
        }
    }
}

impl Config {
    pub fn executable(&self) -> PathBuf {
        self.root().join("bin/mitiboxd")
    }
    pub fn argv(&self) -> Vec<String> {
        let mut args = vec![
            format!("mitiboxd:{}", self.id),
            "--socket".into(),
            self.socket.display().to_string(),
            "--state-dir".into(),
            self.state_dir.display().to_string(),
            "--image".into(),
            self.release.image.clone(),
        ];
        args.extend(self.rust.iter().flat_map(|rust| rust.argv()));
        args
    }
    pub fn matches(&self, pid: u32) -> bool {
        let proc = PathBuf::from(format!("/proc/{pid}"));
        let exe = proc.join("exe");
        let Ok(actual) = fs::metadata(&exe) else {
            return false;
        };
        let Ok(expected) = fs::metadata(self.executable()) else {
            return false;
        };
        let mut args = self.argv().join("\0");
        args.push('\0');
        fs::read_link(exe).ok() == Some(self.executable())
            && (actual.dev(), actual.ino()) == (expected.dev(), expected.ino())
            && fs::read(proc.join("cmdline")).ok().as_deref() == Some(args.as_bytes())
    }
}

async fn query(path: &Path) -> std::result::Result<(u32, DaemonStatus), ClientError> {
    let mut client = MitiBoxClient::connect(path).await?;
    let status = client.status().await?;
    let hello = client.server_hello();
    if hello.server_version.major != PROTOCOL_VERSION.major
        || hello.negotiated_version != std::cmp::min(PROTOCOL_VERSION, hello.server_version)
        || hello.daemon_version != status.daemon_version
        || hello.server_version != status.protocol_version
        || hello.runtime.ready != status.runtime.ready
        || hello.runtime.is_test_runtime != status.runtime.is_test_runtime
    {
        return Err(ClientError::UnexpectedResponse {
            expected: "consistent Hello and Status",
        });
    }
    Ok((
        client.peer_pid().ok_or(ClientError::UnexpectedResponse {
            expected: "a peer PID",
        })?,
        status,
    ))
}

fn holder(path: &Path) -> Result<Option<u32>> {
    if let Some(m) = store::metadata(path)? {
        if !m.is_file() || m.uid() != unsafe { libc::geteuid() } {
            return Err(format!("Unsafe lock: {}", path.display()));
        }
        return Ok(lock_holder(path));
    }
    Ok(None)
}

pub async fn observe(socket: &Path, state_dir: &Path, cfg: Option<&Config>) -> Observation {
    inspect(socket, state_dir, cfg)
        .await
        .unwrap_or_else(Observation::conflict)
}

async fn inspect(socket: &Path, state_dir: &Path, cfg: Option<&Config>) -> Result<Observation> {
    store::validate_path(socket)?;
    if socket.as_os_str().as_bytes().len() > 107 {
        return Err("Unix socket path exceeds 107 bytes".into());
    }
    store::private_dir(socket.parent().unwrap())?;
    store::private_dir(state_dir)?;
    if let Some(m) = store::metadata(socket)? {
        if !m.file_type().is_socket() || m.uid() != unsafe { libc::geteuid() } {
            return Err("Another file occupies the socket path".into());
        }
    }
    let main = cfg
        .and_then(Config::unit)
        .map(|unit| unit.inspect())
        .transpose()?
        .flatten();
    let socket_owner = holder(Path::new(&format!("{}.lock", socket.display())))?;
    let state_owner = holder(&state_dir.join("daemon/daemon.lock"))?;
    let owners = [main, socket_owner, state_owner];
    let owner = owners.into_iter().flatten().next();
    let ours = |pid| {
        cfg.is_some_and(|c| {
            c.matches(pid)
                && (c.unit_path.is_none() || main == Some(pid))
                && owners.into_iter().flatten().all(|p| p == pid)
        })
    };
    let result = tokio::time::timeout(Duration::from_secs(3), query(socket)).await;
    match result {
        Ok(Ok((pid, s))) => {
            let mut observation = Observation {
                state: State::Healthy,
                pid: Some(pid),
                runtime_ready: s.runtime.ready,
                running_environments: Some(s.running_environment_count),
                detail: None,
            };
            if !ours(pid) {
                observation.state = if cfg.is_none() && state_owner.map_or(true, |p| p == pid) {
                    State::External
                } else {
                    State::Conflict
                };
                observation.detail = Some(
                    "Another daemon is listening. Manage it from its own installation.".into(),
                );
            } else if !s.runtime.ready
                || s.runtime.is_test_runtime
                || cfg.is_some_and(|c| c.release.version != s.daemon_version)
            {
                observation.state = State::Incompatible;
                observation.detail = Some(format!(
                    "Unexpected daemon version or runtime: {} ({})",
                    s.daemon_version, s.runtime.summary
                ));
            }
            Ok(observation)
        }
        Ok(Err(ClientError::Connect(e)))
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::ConnectionRefused
            ) =>
        {
            if let Some(pid) = owner {
                // Exec can replace the launcher with the daemon between these reads.
                if (main == Some(pid) && cfg.is_some_and(|c| c.launching(pid))) || ours(pid) {
                    return Ok(Observation::new(
                        State::Starting,
                        Some(pid),
                        "Waiting for the daemon socket",
                    ));
                }
                return Err("Another process holds a daemon lock or the user service".into());
            }
            if let Some(c) = cfg {
                let hint = store::lib(&c.prefix).join("manager.pid");
                if let Some(pid) = store::metadata(&hint)?
                    .filter(|m| m.is_file() && m.len() <= 10)
                    .and_then(|_| fs::read_to_string(hint).ok())
                    .and_then(|s| s.parse().ok())
                    .filter(|&p| ours(p))
                {
                    return Ok(Observation::new(
                        State::Starting,
                        Some(pid),
                        "Waiting for runtime preflight",
                    ));
                }
            }
            Ok(Observation::new(
                State::Stopped,
                None,
                if socket.exists() {
                    "Stale socket; start will check and replace it"
                } else {
                    "No daemon is listening"
                },
            ))
        }
        Ok(Err(ClientError::Api(e))) if e.code == ErrorCode::ProtocolVersionMismatch => {
            Ok(Observation::new(State::Incompatible, owner, e.message))
        }
        _ if owner.is_some_and(ours) => Ok(Observation::new(
            State::Starting,
            owner,
            "The managed daemon has not answered yet",
        )),
        Ok(Err(e)) => Err(format!("Cannot verify the daemon: {e}")),
        Err(_) => Err("The socket did not answer in time".into()),
    }
}
