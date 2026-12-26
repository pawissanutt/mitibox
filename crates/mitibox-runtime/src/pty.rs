//! Runtime PTY boundary and rootless Podman interactive container PTY bridge.
//!
//! Security and isolation invariants:
//! - Never falls back to spawning a host shell.
//! - Uses `posix_openpt` + thread-safe `ptsname_r` + raw slave termios so the container PTY
//!   provides terminal line discipline without double-processing on the host.
//! - Disables Podman's default detach key sequence (`--detach-keys=`) so interactive programs
//!   receive all control bytes unmodified.
//! - Uses `--preserve-fds=1` to read the exact container shell PID over FD 3 before `exec /bin/sh`
//!   (closing FD 3 inside the container) and never waits for EOF on FD 3.
//! - Parses `/proc/<pid>/stat` with pure POSIX `/bin/sh` parameter expansion (no `awk` required).
//! - Drains `POLLIN` before checking `POLLHUP` on Linux PTY master so trailing output before exit
//!   is never dropped, and treats `EIO` from `read(master_fd)` as clean EOF.

use std::ffi::CStr;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use mitibox_protocol::{ApiError, ErrorCode, ShellSignal};

use crate::ownership::RunOwnership;

const CONTAINER_HOME_DIR: &str = "/home/mitibox";
const CONTAINER_PROJECT_DIR: &str = "/workspace";
const CONTAINER_DATA_DIR: &str = "/data";
const PID_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_POLL_TIMEOUT_MS: i32 = 5_000;
const CLOSE_WAIT_TIMEOUT: Duration = Duration::from_secs(2);

/// Request to spawn an independent interactive PTY inside a verified running container.
#[derive(Debug, Clone)]
pub struct RuntimeSpawnPty {
    pub ownership: RunOwnership,
    pub cols: u16,
    pub rows: u16,
}

/// Final exit classification for a runtime PTY session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimePtyExit {
    Exited { code: i32 },
    Signaled { signal: i32 },
    Lost { reason: String },
}

/// Live bidirectional handle to a single container interactive PTY.
pub trait RuntimePty: Send + Sync {
    /// Blocking read of raw output bytes from the container PTY.
    ///
    /// Returns `Ok(0)` on clean EOF or after `close()`.
    fn read_output(&self, buf: &mut [u8]) -> io::Result<usize>;

    /// Write raw input bytes to the container PTY.
    fn write_input(&self, data: &[u8]) -> Result<(), ApiError>;

    /// Update terminal window dimensions (`cols`, `rows`) and notify the foreground process group.
    fn resize(&self, cols: u16, rows: u16) -> Result<(), ApiError>;

    /// Deliver a permitted signal (`Interrupt`, `Terminate`, `Hangup`) inside the container.
    fn signal(&self, signal: ShellSignal) -> Result<(), ApiError>;

    /// Terminate the shell session's process tree inside the container and reap the host bridge.
    fn close(&self) -> Result<(), ApiError>;

    /// Reap the PTY bridge (idempotent) and return the exit classification.
    fn wait_exit(&self) -> RuntimePtyExit;
}

/// Build the exact `podman exec -it` argument vector for launching an independent shell PTY
/// inside `/workspace` as unprivileged user `1000:1000`.
pub fn build_podman_exec_pty_args(container_id: &str) -> Vec<String> {
    vec![
        "exec".to_string(),
        "-it".to_string(),
        "--detach-keys=".to_string(),
        "--preserve-fds=1".to_string(),
        "--workdir".to_string(),
        CONTAINER_PROJECT_DIR.to_string(),
        "--user".to_string(),
        "1000:1000".to_string(),
        "-e".to_string(),
        "TERM=xterm-256color".to_string(),
        "-e".to_string(),
        format!("HOME={CONTAINER_HOME_DIR}"),
        "-e".to_string(),
        "USER=mitibox".to_string(),
        "-e".to_string(),
        "LOGNAME=mitibox".to_string(),
        "-e".to_string(),
        "SHELL=/bin/sh".to_string(),
        "-e".to_string(),
        format!("MITIBOX_PROJECT_DIR={CONTAINER_PROJECT_DIR}"),
        "-e".to_string(),
        format!("MITIBOX_DATA_DIR={CONTAINER_DATA_DIR}"),
        "-e".to_string(),
        format!("MITIBOX_HOME_DIR={CONTAINER_HOME_DIR}"),
        container_id.to_string(),
        "/bin/sh".to_string(),
        "-c".to_string(),
        "printf '%s\\n' \"$$\" >&3; exec 3>&-; exec /bin/sh".to_string(),
    ]
}

fn parse_container_shell_pid(raw: &[u8]) -> Option<u32> {
    let text = std::str::from_utf8(raw).ok()?;
    let line = text.lines().next()?.trim();
    let pid: u32 = line.parse().ok()?;
    if pid >= 2 {
        Some(pid)
    } else {
        None
    }
}

fn classify_pty_exit(
    exit_code: Option<i32>,
    host_signal: Option<i32>,
    container_running: bool,
) -> RuntimePtyExit {
    if host_signal.is_some() {
        return RuntimePtyExit::Lost {
            reason: "container PTY bridge terminated by host signal".to_string(),
        };
    }
    let Some(code) = exit_code else {
        return RuntimePtyExit::Lost {
            reason: "container PTY exited without a status code".to_string(),
        };
    };
    if code == 125 {
        return RuntimePtyExit::Lost {
            reason: "container runtime exec bridge failed".to_string(),
        };
    }
    if code != 0 && !container_running {
        return RuntimePtyExit::Lost {
            reason: "container stopped or died unexpectedly".to_string(),
        };
    }
    if (129..=159).contains(&code) && container_running {
        return RuntimePtyExit::Signaled { signal: code - 128 };
    }
    RuntimePtyExit::Exited { code }
}

fn make_winsize(cols: u16, rows: u16) -> libc::winsize {
    libc::winsize {
        ws_row: rows,
        ws_col: cols,
        ws_xpixel: 0,
        ws_ypixel: 0,
    }
}

fn set_winsize(fd: RawFd, cols: u16, rows: u16) -> io::Result<()> {
    let ws = make_winsize(cols, rows);
    // SAFETY: `fd` is an open PTY fd and `ws` points to a valid initialized `libc::winsize`.
    let rc = unsafe { libc::ioctl(fd, libc::TIOCSWINSZ, &ws) };
    if rc == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn set_raw_termios(fd: RawFd) -> io::Result<()> {
    // SAFETY: `termios` is initialized by `tcgetattr` before `cfmakeraw` and `tcsetattr`.
    unsafe {
        let mut attrs: libc::termios = std::mem::zeroed();
        if libc::tcgetattr(fd, &mut attrs) != 0 {
            return Err(io::Error::last_os_error());
        }
        libc::cfmakeraw(&mut attrs);
        if libc::tcsetattr(fd, libc::TCSANOW, &attrs) != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn open_pty_pair(cols: u16, rows: u16) -> Result<(OwnedFd, OwnedFd), ApiError> {
    let shell_err = |msg: &str, e: io::Error| {
        ApiError::new(ErrorCode::ShellUnavailable, format!("{msg}: {e}"))
    };
    // SAFETY: `posix_openpt` with `O_RDWR | O_NOCTTY | O_CLOEXEC` creates a fresh PTY master.
    let master_raw = unsafe { libc::posix_openpt(libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if master_raw < 0 {
        return Err(shell_err(
            "failed to allocate container PTY master",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: `master_raw` is a newly acquired unique fd.
    let master = unsafe { OwnedFd::from_raw_fd(master_raw) };

    // SAFETY: `master` is a valid PTY master fd.
    if unsafe { libc::grantpt(master.as_raw_fd()) } != 0 {
        return Err(shell_err(
            "failed to grant container PTY",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: `master` is a valid PTY master fd.
    if unsafe { libc::unlockpt(master.as_raw_fd()) } != 0 {
        return Err(shell_err(
            "failed to unlock container PTY",
            io::Error::last_os_error(),
        ));
    }

    let mut name_buf = [0 as libc::c_char; 256];
    // SAFETY: thread-safe `ptsname_r` writes a NUL-terminated slave device path into `name_buf`.
    if unsafe { libc::ptsname_r(master.as_raw_fd(), name_buf.as_mut_ptr(), name_buf.len()) } != 0 {
        return Err(shell_err(
            "failed to resolve container PTY slave path",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: `ptsname_r` succeeded, so `name_buf` contains a valid C string.
    let slave_cstr = unsafe { CStr::from_ptr(name_buf.as_ptr()) };

    // SAFETY: opening the slave PTY path returned by `ptsname_r` with `O_NOCTTY | O_CLOEXEC`.
    let slave_raw =
        unsafe { libc::open(slave_cstr.as_ptr(), libc::O_RDWR | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if slave_raw < 0 {
        return Err(shell_err(
            "failed to open container PTY slave",
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: `slave_raw` is a newly acquired unique fd.
    let slave = unsafe { OwnedFd::from_raw_fd(slave_raw) };

    set_raw_termios(slave.as_raw_fd())
        .map_err(|e| shell_err("failed to configure container PTY raw mode", e))?;
    set_winsize(slave.as_raw_fd(), cols, rows)
        .map_err(|e| shell_err("failed to set initial container PTY slave size", e))?;
    set_winsize(master.as_raw_fd(), cols, rows)
        .map_err(|e| shell_err("failed to set initial container PTY master size", e))?;

    Ok((master, slave))
}

fn create_pipe(flags: libc::c_int) -> io::Result<(OwnedFd, OwnedFd)> {
    let mut fds = [0 as libc::c_int; 2];
    // SAFETY: `fds` holds two integers and `pipe2` initializes both on success.
    if unsafe { libc::pipe2(fds.as_mut_ptr(), flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `pipe2` returned two newly opened unique fds.
    unsafe { Ok((OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1]))) }
}

fn dup_fd_for_stdio(fd: RawFd) -> io::Result<Stdio> {
    // SAFETY: `fcntl(F_DUPFD_CLOEXEC)` creates an independent fd owned by `Stdio`.
    let duped = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duped < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `duped` is a newly allocated unique fd.
    Ok(unsafe { Stdio::from_raw_fd(duped) })
}

fn read_pid_line(read_fd: RawFd, timeout: Duration) -> Option<u32> {
    let deadline = Instant::now() + timeout;
    let mut buf = Vec::with_capacity(32);

    loop {
        if buf.contains(&b'\n') {
            return parse_container_shell_pid(&buf);
        }
        if buf.len() >= 32 {
            return None;
        }
        let now = Instant::now();
        if now >= deadline {
            return None;
        }
        let remaining_ms = deadline
            .saturating_duration_since(now)
            .as_millis()
            .clamp(1, i32::MAX as u128) as i32;

        let mut pfd = libc::pollfd {
            fd: read_fd,
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: `pfd` points to a single valid `pollfd`.
        let rc = unsafe { libc::poll(&mut pfd, 1, remaining_ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return None;
        }
        if rc == 0 {
            return None;
        }
        if pfd.revents & libc::POLLIN != 0 {
            let mut chunk = [0u8; 32];
            let max_read = (32 - buf.len()).min(chunk.len());
            // SAFETY: `read_fd` is valid and `chunk[..max_read]` is writable.
            let n = unsafe { libc::read(read_fd, chunk.as_mut_ptr().cast(), max_read) };
            if n < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return None;
            }
            if n == 0 {
                return parse_container_shell_pid(&buf);
            }
            buf.extend_from_slice(&chunk[..n as usize]);
        } else if pfd.revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
            return parse_container_shell_pid(&buf);
        }
    }
}

fn build_signal_script(shell_pid: u32, signal: ShellSignal) -> String {
    match signal {
        ShellSignal::Interrupt => format!(
            "if [ -r /proc/{shell_pid}/stat ]; then \
               IFS= read -r st < /proc/{shell_pid}/stat || exit 0; \
               rest=${{st##*) }}; set -- $rest; tpgid=$6; \
               if [ \"${{tpgid:-0}}\" -gt 1 ] 2>/dev/null; then \
                 kill -INT -- \"-$tpgid\" 2>/dev/null || true; \
               else \
                 kill -INT -- \"-{shell_pid}\" 2>/dev/null || kill -INT {shell_pid} 2>/dev/null || true; \
               fi; \
             fi"
        ),
        ShellSignal::Terminate => format!(
            "if [ -r /proc/{shell_pid}/stat ]; then \
               IFS= read -r st < /proc/{shell_pid}/stat || exit 0; \
               rest=${{st##*) }}; set -- $rest; tpgid=$6; \
               if [ \"${{tpgid:-0}}\" -gt 1 ] 2>/dev/null && [ \"$tpgid\" != \"{shell_pid}\" ]; then \
                 kill -TERM -- \"-$tpgid\" 2>/dev/null || true; \
               else \
                 kill -TERM {shell_pid} 2>/dev/null || true; \
               fi; \
             fi"
        ),
        ShellSignal::Hangup => format!(
            "tpgid=0; \
             if [ -r /proc/{shell_pid}/stat ]; then \
               IFS= read -r st < /proc/{shell_pid}/stat || true; \
               rest=${{st##*) }}; set -- $rest; tpgid=${{6:-0}}; \
             fi; \
             targets=''; \
             for p in /proc/[0-9]*; do \
               pid=${{p#/proc/}}; \
               [ \"$pid\" -le 1 ] 2>/dev/null && continue; \
               IFS= read -r st < \"$p/stat\" 2>/dev/null || continue; \
               rest=${{st##*) }}; set -- $rest; sid=$4; \
               if [ \"$sid\" = \"{shell_pid}\" ]; then targets=\"$targets $pid\"; fi; \
             done; \
             if [ \"${{tpgid:-0}}\" -gt 1 ] 2>/dev/null; then kill -HUP -- \"-$tpgid\" 2>/dev/null || true; fi; \
             if [ -n \"$targets\" ]; then kill -HUP $targets 2>/dev/null || true; fi"
        ),
    }
}

fn build_close_script(shell_pid: u32) -> String {
    format!(
        "collect() {{ \
           targets=''; \
           for p in /proc/[0-9]*; do \
             pid=${{p#/proc/}}; \
             [ \"$pid\" -le 1 ] 2>/dev/null && continue; \
             IFS= read -r st < \"$p/stat\" 2>/dev/null || continue; \
             rest=${{st##*) }}; set -- $rest; sid=$4; \
             if [ \"$sid\" = \"{shell_pid}\" ]; then targets=\"$targets $pid\"; fi; \
           done; \
           printf '%s' \"$targets\"; \
         }}; \
         t=$(collect); [ -z \"$t\" ] && exit 0; \
         kill -HUP $t 2>/dev/null || true; \
         sleep 0.1 2>/dev/null || sleep 1; \
         t=$(collect); [ -z \"$t\" ] && exit 0; \
         kill -TERM $t 2>/dev/null || true; \
         sleep 0.1 2>/dev/null || sleep 1; \
         t=$(collect); [ -z \"$t\" ] && exit 0; \
         kill -KILL $t 2>/dev/null || true"
    )
}

/// Live PTY bridge backed by `podman exec -it` inside a verified running container.
pub struct PodmanPty {
    podman_bin: PathBuf,
    container_id: String,
    container_shell_pid: u32,
    master: OwnedFd,
    wake_read: OwnedFd,
    wake_write: OwnedFd,
    write_lock: Mutex<()>,
    child: Mutex<Option<Child>>,
    exit_status: Mutex<Option<RuntimePtyExit>>,
    closed: AtomicBool,
}

impl PodmanPty {
    /// Spawn a new independent interactive shell PTY inside the verified container.
    pub fn spawn(
        podman_bin: &Path,
        container_id: &str,
        cols: u16,
        rows: u16,
    ) -> Result<Self, ApiError> {
        let (master, slave) = open_pty_pair(cols, rows)?;
        let (pid_read, pid_write) = create_pipe(libc::O_CLOEXEC).map_err(|e| {
            ApiError::new(
                ErrorCode::ShellUnavailable,
                format!("failed to create container shell handshake pipe: {e}"),
            )
        })?;
        let (wake_read, wake_write) =
            create_pipe(libc::O_CLOEXEC | libc::O_NONBLOCK).map_err(|e| {
                ApiError::new(
                    ErrorCode::ShellUnavailable,
                    format!("failed to create PTY wake pipe: {e}"),
                )
            })?;

        let stdin_stdio = dup_fd_for_stdio(slave.as_raw_fd()).map_err(|e| {
            ApiError::new(
                ErrorCode::ShellUnavailable,
                format!("failed to configure PTY stdin: {e}"),
            )
        })?;
        let stdout_stdio = dup_fd_for_stdio(slave.as_raw_fd()).map_err(|e| {
            ApiError::new(
                ErrorCode::ShellUnavailable,
                format!("failed to configure PTY stdout: {e}"),
            )
        })?;
        let stderr_stdio = dup_fd_for_stdio(slave.as_raw_fd()).map_err(|e| {
            ApiError::new(
                ErrorCode::ShellUnavailable,
                format!("failed to configure PTY stderr: {e}"),
            )
        })?;

        let pid_write_raw = pid_write.as_raw_fd();
        let args = build_podman_exec_pty_args(container_id);
        let mut cmd = Command::new(podman_bin);
        cmd.args(&args)
            .stdin(stdin_stdio)
            .stdout(stdout_stdio)
            .stderr(stderr_stdio);

        // SAFETY: `pre_exec` invokes only async-signal-safe POSIX syscalls (`setsid`, `ioctl`,
        // `dup2`, `close`, `fcntl`) with no allocations or locking.
        unsafe {
            cmd.pre_exec(move || {
                if libc::setsid() == -1 {
                    return Err(io::Error::last_os_error());
                }
                if libc::ioctl(0, libc::TIOCSCTTY as _, 0) == -1 {
                    return Err(io::Error::last_os_error());
                }
                if pid_write_raw != 3 {
                    if libc::dup2(pid_write_raw, 3) == -1 {
                        return Err(io::Error::last_os_error());
                    }
                    libc::close(pid_write_raw);
                } else {
                    let flags = libc::fcntl(3, libc::F_GETFD);
                    if flags == -1 {
                        return Err(io::Error::last_os_error());
                    }
                    if libc::fcntl(3, libc::F_SETFD, flags & !libc::FD_CLOEXEC) == -1 {
                        return Err(io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }

        let mut child = cmd.spawn().map_err(|_| {
            ApiError::new(
                ErrorCode::ShellUnavailable,
                "failed to start container interactive shell",
            )
        })?;

        // Close slave and handshake write end immediately in parent.
        drop(slave);
        drop(pid_write);

        let container_shell_pid = read_pid_line(pid_read.as_raw_fd(), PID_HANDSHAKE_TIMEOUT);
        drop(pid_read);

        let Some(shell_pid) = container_shell_pid else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(ApiError::new(
                ErrorCode::ShellUnavailable,
                "failed to start container interactive shell",
            ));
        };

        Ok(Self {
            podman_bin: podman_bin.to_path_buf(),
            container_id: container_id.to_string(),
            container_shell_pid: shell_pid,
            master,
            wake_read,
            wake_write,
            write_lock: Mutex::new(()),
            child: Mutex::new(Some(child)),
            exit_status: Mutex::new(None),
            closed: AtomicBool::new(false),
        })
    }

    fn wake(&self) {
        let byte: u8 = 1;
        // SAFETY: `wake_write` is non-blocking and valid for the lifetime of `self`.
        unsafe {
            let _ = libc::write(self.wake_write.as_raw_fd(), (&byte as *const u8).cast(), 1);
        }
    }

    fn run_container_helper(&self, script: &str) -> Result<(), ApiError> {
        let out = Command::new(&self.podman_bin)
            .args([
                "exec",
                "--user",
                "1000:1000",
                &self.container_id,
                "/bin/sh",
                "-c",
                script,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()
            .map_err(|_| {
                ApiError::new(
                    ErrorCode::ShellLost,
                    "failed to deliver control action to container shell",
                )
            })?;
        if out.success() {
            Ok(())
        } else {
            Err(ApiError::new(
                ErrorCode::ShellLost,
                "container shell control action failed",
            ))
        }
    }

    fn is_container_running(&self) -> bool {
        let Ok(out) = Command::new(&self.podman_bin)
            .args(["inspect", "--format", "{{.State.Running}}", &self.container_id])
            .stdin(Stdio::null())
            .output()
        else {
            return false;
        };
        out.status.success() && String::from_utf8_lossy(&out.stdout).trim() == "true"
    }
}

impl RuntimePty for PodmanPty {
    fn read_output(&self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        loop {
            let mut pfds = [
                libc::pollfd {
                    fd: self.master.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.wake_read.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: `pfds` references two open fds owned by `self`.
            let rc = unsafe { libc::poll(pfds.as_mut_ptr(), pfds.len() as libc::nfds_t, -1) };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(err);
            }

            // Always drain POLLIN on master BEFORE inspecting POLLHUP so trailing output
            // produced right before exit is never dropped.
            if pfds[0].revents & libc::POLLIN != 0 {
                // SAFETY: `master` is open and `buf` is valid writable memory.
                let n = unsafe {
                    libc::read(
                        self.master.as_raw_fd(),
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    if err.raw_os_error() == Some(libc::EIO) {
                        return Ok(0);
                    }
                    return Err(err);
                }
                return Ok(n as usize);
            }

            if pfds[0].revents & (libc::POLLHUP | libc::POLLERR | libc::POLLNVAL) != 0 {
                return Ok(0);
            }
            if pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) != 0 {
                return Ok(0);
            }
        }
    }

    fn write_input(&self, data: &[u8]) -> Result<(), ApiError> {
        let _guard = self.write_lock.lock().expect("pty write lock");
        if self.closed.load(Ordering::Acquire) {
            return Err(ApiError::new(
                ErrorCode::ShellLost,
                "interactive shell is closed",
            ));
        }

        let mut offset = 0usize;
        while offset < data.len() {
            if self.closed.load(Ordering::Acquire) {
                return Err(ApiError::new(
                    ErrorCode::ShellLost,
                    "interactive shell closed during write",
                ));
            }
            let mut pfds = [
                libc::pollfd {
                    fd: self.master.as_raw_fd(),
                    events: libc::POLLOUT,
                    revents: 0,
                },
                libc::pollfd {
                    fd: self.wake_read.as_raw_fd(),
                    events: libc::POLLIN,
                    revents: 0,
                },
            ];
            // SAFETY: `pfds` references two open fds owned by `self`.
            let rc = unsafe {
                libc::poll(
                    pfds.as_mut_ptr(),
                    pfds.len() as libc::nfds_t,
                    WRITE_POLL_TIMEOUT_MS,
                )
            };
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(ApiError::new(
                    ErrorCode::ShellLost,
                    format!("failed to poll container PTY for write: {err}"),
                ));
            }
            if rc == 0 {
                return Err(ApiError::new(
                    ErrorCode::Timeout,
                    "timed out writing input to container PTY",
                ));
            }
            if pfds[1].revents & libc::POLLIN != 0 {
                return Err(ApiError::new(
                    ErrorCode::ShellLost,
                    "interactive shell closed during write",
                ));
            }
            if pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                return Err(ApiError::new(
                    ErrorCode::ShellLost,
                    "interactive shell disconnected during write",
                ));
            }
            if pfds[0].revents & libc::POLLOUT != 0 {
                let remaining = &data[offset..];
                // SAFETY: `master` is valid and `remaining` points to initialized bytes.
                let n = unsafe {
                    libc::write(
                        self.master.as_raw_fd(),
                        remaining.as_ptr().cast(),
                        remaining.len(),
                    )
                };
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(ApiError::new(
                        ErrorCode::ShellLost,
                        format!("failed to write to container PTY: {err}"),
                    ));
                }
                offset += n as usize;
            }
        }
        Ok(())
    }

    fn resize(&self, cols: u16, rows: u16) -> Result<(), ApiError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(ApiError::new(
                ErrorCode::ShellLost,
                "interactive shell is closed",
            ));
        }
        set_winsize(self.master.as_raw_fd(), cols, rows).map_err(|e| {
            ApiError::new(
                ErrorCode::ShellLost,
                format!("failed to resize container PTY: {e}"),
            )
        })?;
        let child_guard = self.child.lock().expect("pty child lock");
        if let Some(ref child) = *child_guard {
            // SAFETY: `child` has not been reaped yet while held under `self.child`.
            unsafe {
                let _ = libc::kill(child.id() as libc::pid_t, libc::SIGWINCH);
            }
        }
        Ok(())
    }

    fn signal(&self, signal: ShellSignal) -> Result<(), ApiError> {
        if self.closed.load(Ordering::Acquire) {
            return Err(ApiError::new(
                ErrorCode::ShellLost,
                "interactive shell is closed",
            ));
        }
        let script = build_signal_script(self.container_shell_pid, signal);
        self.run_container_helper(&script)
    }

    fn close(&self) -> Result<(), ApiError> {
        let already_closed = self.closed.swap(true, Ordering::AcqRel);
        self.wake();

        if !already_closed && self.is_container_running() {
            let script = build_close_script(self.container_shell_pid);
            let _ = self.run_container_helper(&script);
        }

        let deadline = Instant::now() + CLOSE_WAIT_TIMEOUT;
        let mut child_guard = self.child.lock().expect("pty child lock");
        if let Some(mut child) = child_guard.take() {
            loop {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        let running = self.is_container_running();
                        let exit = classify_pty_exit(status.code(), status.signal(), running);
                        let mut exit_guard = self.exit_status.lock().expect("pty exit lock");
                        if exit_guard.is_none() {
                            *exit_guard = Some(exit);
                        }
                        break;
                    }
                    Ok(None) if Instant::now() < deadline => {
                        thread::sleep(Duration::from_millis(25));
                    }
                    _ => {
                        let _ = child.kill();
                        let status = child.wait().ok();
                        let exit = match status {
                            Some(s) => {
                                classify_pty_exit(s.code(), s.signal(), self.is_container_running())
                            }
                            None => RuntimePtyExit::Lost {
                                reason: "failed to wait for container PTY bridge".to_string(),
                            },
                        };
                        let mut exit_guard = self.exit_status.lock().expect("pty exit lock");
                        if exit_guard.is_none() {
                            *exit_guard = Some(exit);
                        }
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    fn wait_exit(&self) -> RuntimePtyExit {
        if let Some(cached) = self.exit_status.lock().expect("pty exit lock").clone() {
            return cached;
        }
        let child_opt = self.child.lock().expect("pty child lock").take();
        let exit = match child_opt {
            Some(mut child) => match child.wait() {
                Ok(status) => {
                    classify_pty_exit(status.code(), status.signal(), self.is_container_running())
                }
                Err(e) => RuntimePtyExit::Lost {
                    reason: format!("failed to reap container PTY bridge: {e}"),
                },
            },
            None => RuntimePtyExit::Lost {
                reason: "container PTY bridge already terminated".to_string(),
            },
        };
        let mut guard = self.exit_status.lock().expect("pty exit lock");
        if guard.is_none() {
            *guard = Some(exit.clone());
        }
        guard.clone().unwrap_or(exit)
    }
}

impl Drop for PodmanPty {
    fn drop(&mut self) {
        self.closed.store(true, Ordering::Release);
        self.wake();
        if let Ok(mut guard) = self.child.lock() {
            if let Some(mut child) = guard.take() {
                if matches!(child.try_wait(), Ok(None)) {
                    let _ = child.kill();
                    let _ = child.wait();
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn podman_exec_pty_args_enforce_isolation_and_detach_keys() {
        let cid = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let args = build_podman_exec_pty_args(cid);

        for required in [
            "exec",
            "-it",
            "--detach-keys=",
            "--preserve-fds=1",
            "--workdir",
            "/workspace",
            "--user",
            "1000:1000",
            "TERM=xterm-256color",
            "HOME=/home/mitibox",
            cid,
        ] {
            assert!(
                args.iter().any(|a| a == required),
                "missing required arg '{required}' in {args:?}"
            );
        }

        for forbidden in ["--privileged", "--env-host", "podman.sock", "SSH_AUTH_SOCK"] {
            assert!(
                !args.iter().any(|a| a.contains(forbidden)),
                "unexpected forbidden arg '{forbidden}' in {args:?}"
            );
        }

        let script = args.last().unwrap();
        assert!(script.contains(">&3"));
        assert!(script.contains("exec 3>&-"));
        assert!(script.contains("exec /bin/sh"));
    }

    #[test]
    fn parse_container_shell_pid_validates_bounds() {
        assert_eq!(parse_container_shell_pid(b"4\n"), Some(4));
        assert_eq!(parse_container_shell_pid(b"123\r\n"), Some(123));
        assert_eq!(parse_container_shell_pid(b"1\n"), None);
        assert_eq!(parse_container_shell_pid(b"0\n"), None);
        assert_eq!(parse_container_shell_pid(b"abc\n"), None);
        assert_eq!(parse_container_shell_pid(b""), None);
    }

    #[test]
    fn classify_pty_exit_maps_exit_signal_and_loss() {
        assert_eq!(
            classify_pty_exit(Some(0), None, true),
            RuntimePtyExit::Exited { code: 0 }
        );
        assert_eq!(
            classify_pty_exit(Some(42), None, true),
            RuntimePtyExit::Exited { code: 42 }
        );
        assert_eq!(
            classify_pty_exit(Some(137), None, true),
            RuntimePtyExit::Signaled { signal: 9 }
        );
        assert_eq!(
            classify_pty_exit(Some(129), None, true),
            RuntimePtyExit::Signaled { signal: 1 }
        );
        assert!(matches!(
            classify_pty_exit(Some(125), None, true),
            RuntimePtyExit::Lost { .. }
        ));
        assert!(matches!(
            classify_pty_exit(Some(137), None, false),
            RuntimePtyExit::Lost { .. }
        ));
        assert!(matches!(
            classify_pty_exit(None, Some(9), true),
            RuntimePtyExit::Lost { .. }
        ));
    }

    #[test]
    fn signal_and_close_scripts_avoid_awk_and_protect_pid_one() {
        let int_s = build_signal_script(42, ShellSignal::Interrupt);
        assert!(!int_s.contains("awk"));
        assert!(int_s.contains("kill -INT"));
        assert!(int_s.contains("/proc/42/stat"));

        let term_s = build_signal_script(42, ShellSignal::Terminate);
        assert!(!term_s.contains("awk"));
        assert!(term_s.contains("kill -TERM"));

        let hup_s = build_signal_script(42, ShellSignal::Hangup);
        assert!(!hup_s.contains("awk"));
        assert!(hup_s.contains("kill -HUP"));
        assert!(hup_s.contains("-le 1"));

        let close_s = build_close_script(42);
        assert!(!close_s.contains("awk"));
        assert!(close_s.contains("-le 1"));
        assert!(close_s.contains("kill -HUP"));
        assert!(close_s.contains("kill -TERM"));
        assert!(close_s.contains("kill -KILL"));
    }
}
