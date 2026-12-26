use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use clap::{Subcommand, ValueEnum};
use mitibox_client::{MitiBoxClient, ShellEvent, ShellSession};
use mitibox_protocol::{
    EnvironmentId, EnvironmentState, OpenShellRequest, RunGeneration, ShellCloseReason, ShellId,
    ShellMode, ShellSignal,
};
use tokio::sync::mpsc;

use crate::error::format_client_error;

const DEFAULT_DETACH_BYTE: u8 = 0x1d; // Ctrl-]

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum CliShellSignal {
    Interrupt,
    Terminate,
    Hangup,
}

impl From<CliShellSignal> for ShellSignal {
    fn from(sig: CliShellSignal) -> Self {
        match sig {
            CliShellSignal::Interrupt => ShellSignal::Interrupt,
            CliShellSignal::Terminate => ShellSignal::Terminate,
            CliShellSignal::Hangup => ShellSignal::Hangup,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum ShellAction {
    /// Open a new interactive container PTY shell inside a running environment.
    ///
    /// In an interactive terminal, press Ctrl-] to detach while leaving the container shell running.
    Open {
        env_id: String,
        /// Pin a specific run generation (defaults to the environment's current running generation).
        #[arg(long)]
        generation: Option<u64>,
        /// Attach as a read-only observer (writes, resize, signal, and close are rejected).
        #[arg(long)]
        read_only: bool,
        /// Terminal columns (1..=1000; auto-detected from TTY or defaults to 80).
        #[arg(long)]
        cols: Option<u16>,
        /// Terminal rows (1..=500; auto-detected from TTY or defaults to 24).
        #[arg(long)]
        rows: Option<u16>,
        /// Open the container shell and detach immediately, printing its opaque shell_id.
        #[arg(long)]
        detach: bool,
        /// When stdin is non-interactive and reaches EOF, detach cleanly instead of waiting for shell exit.
        #[arg(long)]
        detach_on_eof: bool,
        /// Milliseconds to drain output after stdin EOF before detaching (used with --detach-on-eof).
        #[arg(long, default_value_t = 150)]
        drain_ms: u64,
        /// Disable the Ctrl-] local detach escape byte (pass all bytes verbatim to the PTY).
        #[arg(long)]
        no_detach_key: bool,
    },
    /// Reconnect to an existing container PTY shell by opaque shell_id (with optional bounded replay).
    Attach {
        env_id: String,
        shell_id: String,
        /// Pin a specific run generation (defaults to the environment's current running generation).
        #[arg(long)]
        generation: Option<u64>,
        /// Attach as a read-only observer (allows observing while another writer owns the shell).
        #[arg(long)]
        read_only: bool,
        /// Terminal columns (1..=1000; auto-detected from TTY or defaults to 80).
        #[arg(long)]
        cols: Option<u16>,
        /// Terminal rows (1..=500; auto-detected from TTY or defaults to 24).
        #[arg(long)]
        rows: Option<u16>,
        /// Request up to N bytes of bounded in-memory output replay on reconnect.
        #[arg(long, default_value_t = 8192)]
        replay_bytes: u32,
        /// When stdin is non-interactive and reaches EOF, detach cleanly after draining output.
        #[arg(long)]
        detach_on_eof: bool,
        /// Milliseconds to drain output after stdin EOF before detaching (used with --detach-on-eof).
        #[arg(long, default_value_t = 150)]
        drain_ms: u64,
        /// Disable the Ctrl-] local detach escape byte.
        #[arg(long)]
        no_detach_key: bool,
    },
    /// Resize an active container PTY shell.
    Resize {
        env_id: String,
        shell_id: String,
        #[arg(long)]
        cols: u16,
        #[arg(long)]
        rows: u16,
        #[arg(long)]
        generation: Option<u64>,
    },
    /// Send an explicit signal (interrupt, terminate, hangup) to a container shell.
    Signal {
        env_id: String,
        shell_id: String,
        #[arg(value_enum)]
        signal: CliShellSignal,
        #[arg(long)]
        generation: Option<u64>,
    },
    /// Detach the active attachment from a container shell while leaving the PTY running.
    Detach {
        env_id: String,
        shell_id: String,
        #[arg(long)]
        generation: Option<u64>,
    },
    /// Close a container shell session and terminate its process tree.
    Close {
        env_id: String,
        shell_id: String,
        #[arg(long)]
        generation: Option<u64>,
    },
}

pub async fn resolve_generation(
    client: &mut MitiBoxClient,
    env_id: &EnvironmentId,
    explicit: Option<u64>,
    socket_path: &Path,
) -> Result<RunGeneration, String> {
    if let Some(g) = explicit {
        return Ok(RunGeneration::new(g));
    }
    let detail = client
        .inspect_environment(env_id.clone())
        .await
        .map_err(|e| format_client_error(&e, socket_path))?;
    if detail.state != EnvironmentState::Running || !detail.run_generation.is_started() {
        return Err(format!(
            "environment {} is currently {:?} (generation {}); cannot attach until it is Running\n\
             hint: run `mitibox env start {}` or `mitibox env resume {}` first",
            detail.env_id, detail.state, detail.run_generation, detail.env_id, detail.env_id
        ));
    }
    Ok(detail.run_generation)
}

pub async fn handle_shell(
    client: &mut MitiBoxClient,
    action: ShellAction,
    json: bool,
    socket_path: &Path,
) -> Result<i32, String> {
    match action {
        ShellAction::Open {
            env_id,
            generation,
            read_only,
            cols,
            rows,
            detach,
            detach_on_eof,
            drain_ms,
            no_detach_key,
        } => {
            let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
            let run_gen = resolve_generation(client, &env_id, generation, socket_path).await?;
            let (det_cols, det_rows) = detect_terminal_size();
            let mode = if read_only {
                ShellMode::ReadOnly
            } else {
                ShellMode::ReadWrite
            };
            let session = client
                .attach_shell(OpenShellRequest {
                    env_id: env_id.clone(),
                    expected_generation: run_gen,
                    shell_id: None,
                    mode,
                    cols: cols.unwrap_or(det_cols),
                    rows: rows.unwrap_or(det_rows),
                    replay_bytes: 0,
                })
                .await
                .map_err(|e| format_client_error(&e, socket_path))?;

            if detach {
                let gen_val = session.run_generation();
                let meta = serde_json::json!({
                    "env_id": session.env_id().as_str(),
                    "run_generation": gen_val,
                    "shell_id": session.shell_id().as_str(),
                    "mode": if read_only { "read_only" } else { "read_write" },
                    "detached": true,
                });
                let shell_id = session.shell_id().clone();
                session
                    .detach()
                    .await
                    .map_err(|e| format_client_error(&e, socket_path))?;
                if json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&meta).map_err(|e| e.to_string())?
                    );
                } else {
                    println!("shell_id={shell_id} env_id={env_id} generation={gen_val} detached=true");
                }
                return Ok(0);
            }

            run_shell_session(
                session,
                detach_on_eof,
                Duration::from_millis(drain_ms),
                !no_detach_key,
                socket_path,
            )
            .await
        }
        ShellAction::Attach {
            env_id,
            shell_id,
            generation,
            read_only,
            cols,
            rows,
            replay_bytes,
            detach_on_eof,
            drain_ms,
            no_detach_key,
        } => {
            let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
            let shell_id = ShellId::parse(shell_id).map_err(|e| e.to_string())?;
            let run_gen = resolve_generation(client, &env_id, generation, socket_path).await?;
            let (det_cols, det_rows) = detect_terminal_size();
            let mode = if read_only {
                ShellMode::ReadOnly
            } else {
                ShellMode::ReadWrite
            };
            let session = client
                .attach_shell(OpenShellRequest {
                    env_id,
                    expected_generation: run_gen,
                    shell_id: Some(shell_id),
                    mode,
                    cols: cols.unwrap_or(det_cols),
                    rows: rows.unwrap_or(det_rows),
                    replay_bytes,
                })
                .await
                .map_err(|e| format_client_error(&e, socket_path))?;

            run_shell_session(
                session,
                detach_on_eof,
                Duration::from_millis(drain_ms),
                !no_detach_key,
                socket_path,
            )
            .await
        }
        ShellAction::Resize {
            env_id,
            shell_id,
            cols,
            rows,
            generation,
        } => {
            let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
            let shell_id = ShellId::parse(shell_id).map_err(|e| e.to_string())?;
            let run_gen = resolve_generation(client, &env_id, generation, socket_path).await?;
            client
                .resize_shell(env_id.clone(), run_gen, shell_id.clone(), cols, rows)
                .await
                .map_err(|e| format_client_error(&e, socket_path))?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "env_id": env_id.as_str(),
                        "run_generation": run_gen,
                        "shell_id": shell_id.as_str(),
                        "cols": cols,
                        "rows": rows,
                        "resized": true
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!("resized shell_id={shell_id} env_id={env_id} generation={run_gen} size={cols}x{rows}");
            }
            Ok(0)
        }
        ShellAction::Signal {
            env_id,
            shell_id,
            signal,
            generation,
        } => {
            let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
            let shell_id = ShellId::parse(shell_id).map_err(|e| e.to_string())?;
            let run_gen = resolve_generation(client, &env_id, generation, socket_path).await?;
            let proto_sig: ShellSignal = signal.into();
            client
                .signal_shell(env_id.clone(), run_gen, shell_id.clone(), proto_sig)
                .await
                .map_err(|e| format_client_error(&e, socket_path))?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "env_id": env_id.as_str(),
                        "run_generation": run_gen,
                        "shell_id": shell_id.as_str(),
                        "signal": proto_sig,
                        "signaled": true
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!("signaled shell_id={shell_id} env_id={env_id} generation={run_gen} signal={proto_sig:?}");
            }
            Ok(0)
        }
        ShellAction::Detach {
            env_id,
            shell_id,
            generation,
        } => {
            let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
            let shell_id = ShellId::parse(shell_id).map_err(|e| e.to_string())?;
            let run_gen = resolve_generation(client, &env_id, generation, socket_path).await?;
            client
                .detach_shell(env_id.clone(), run_gen, shell_id.clone())
                .await
                .map_err(|e| format_client_error(&e, socket_path))?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "env_id": env_id.as_str(),
                        "run_generation": run_gen,
                        "shell_id": shell_id.as_str(),
                        "detached": true
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!("detached shell_id={shell_id} env_id={env_id} generation={run_gen}");
            }
            Ok(0)
        }
        ShellAction::Close {
            env_id,
            shell_id,
            generation,
        } => {
            let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
            let shell_id = ShellId::parse(shell_id).map_err(|e| e.to_string())?;
            let run_gen = resolve_generation(client, &env_id, generation, socket_path).await?;
            client
                .close_shell(env_id.clone(), run_gen, shell_id.clone())
                .await
                .map_err(|e| format_client_error(&e, socket_path))?;
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "env_id": env_id.as_str(),
                        "run_generation": run_gen,
                        "shell_id": shell_id.as_str(),
                        "closed": true
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!("closed shell_id={shell_id} env_id={env_id} generation={run_gen}");
            }
            Ok(0)
        }
    }
}

enum StdinMsg {
    Data(Vec<u8>),
    Eof,
    Error(io::Error),
}

struct RawModeGuard {
    fd: libc::c_int,
    original: libc::termios,
}

impl RawModeGuard {
    fn enter(fd: libc::c_int) -> Option<Self> {
        // SAFETY: `isatty` and `tcgetattr`/`tcsetattr` operate on a valid stdio fd.
        unsafe {
            if libc::isatty(fd) != 1 {
                return None;
            }
            let mut orig: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(fd, &mut orig) != 0 {
                return None;
            }
            let mut raw = orig;
            libc::cfmakeraw(&mut raw);
            if libc::tcsetattr(fd, libc::TCSANOW, &raw) != 0 {
                return None;
            }
            Some(Self { fd, original: orig })
        }
    }
}

impl Drop for RawModeGuard {
    fn drop(&mut self) {
        // SAFETY: restores the saved termios attributes captured for `self.fd`.
        unsafe {
            let _ = libc::tcsetattr(self.fd, libc::TCSANOW, &self.original);
        }
    }
}

fn is_stdin_tty() -> bool {
    // SAFETY: `isatty(STDIN_FILENO)` has no safety preconditions.
    unsafe { libc::isatty(libc::STDIN_FILENO) == 1 }
}

fn detect_terminal_size() -> (u16, u16) {
    // SAFETY: `ioctl(TIOCGWINSZ)` fills `winsize` when fd is a TTY.
    unsafe {
        let mut ws: libc::winsize = std::mem::zeroed();
        for fd in [libc::STDOUT_FILENO, libc::STDIN_FILENO] {
            if libc::isatty(fd) == 1 && libc::ioctl(fd, libc::TIOCGWINSZ, &mut ws) == 0 {
                let cols = ws.ws_col.clamp(1, 1000);
                let rows = ws.ws_row.clamp(1, 500);
                if ws.ws_col > 0 && ws.ws_row > 0 {
                    return (cols, rows);
                }
            }
        }
    }
    (80, 24)
}

fn spawn_stdin_reader(stop: Arc<AtomicBool>) -> (mpsc::Receiver<StdinMsg>, std::thread::JoinHandle<()>) {
    let (tx, rx) = mpsc::channel::<StdinMsg>(32);
    let handle = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        loop {
            if stop.load(Ordering::Acquire) {
                break;
            }
            let mut pfd = libc::pollfd {
                fd: libc::STDIN_FILENO,
                events: libc::POLLIN,
                revents: 0,
            };
            // SAFETY: valid single-element pollfd pointing at STDIN_FILENO.
            let rc = unsafe { libc::poll(&mut pfd, 1, 50) };
            if rc == 0 {
                continue;
            }
            if rc < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                let _ = tx.blocking_send(StdinMsg::Error(err));
                break;
            }
            if (pfd.revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0 {
                // SAFETY: `buf` is valid writable memory of length `buf.len()`.
                let n = unsafe {
                    libc::read(
                        libc::STDIN_FILENO,
                        buf.as_mut_ptr().cast::<libc::c_void>(),
                        buf.len(),
                    )
                };
                if n == 0 {
                    let _ = tx.blocking_send(StdinMsg::Eof);
                    break;
                }
                if n < 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    let _ = tx.blocking_send(StdinMsg::Error(err));
                    break;
                }
                if tx.blocking_send(StdinMsg::Data(buf[..n as usize].to_vec())).is_err() {
                    break;
                }
            }
        }
    });
    (rx, handle)
}

async fn run_shell_session(
    mut session: ShellSession,
    detach_on_eof: bool,
    drain_after_eof: Duration,
    enable_detach_key: bool,
    socket_path: &Path,
) -> Result<i32, String> {
    let tty = is_stdin_tty();
    let mode_label = match session.mode() {
        ShellMode::ReadWrite => "read_write",
        ShellMode::ReadOnly => "read_only",
    };

    if tty {
        if enable_detach_key {
            eprintln!(
                "[mitibox] attached shell={} env={} gen={} mode={} (press Ctrl-] to detach; container shell keeps running)",
                session.shell_id(),
                session.env_id(),
                session.run_generation(),
                mode_label
            );
        } else {
            eprintln!(
                "[mitibox] attached shell={} env={} gen={} mode={}",
                session.shell_id(),
                session.env_id(),
                session.run_generation(),
                mode_label
            );
        }
    } else {
        eprintln!(
            "shell_id={} env_id={} generation={} mode={} replay_truncated={}",
            session.shell_id(),
            session.env_id(),
            session.run_generation(),
            mode_label,
            session.replay_truncated()
        );
    }
    if session.replay_truncated() && tty {
        eprintln!("[mitibox] replay truncated: older terminal output exceeded the replay window");
    }

    let raw_guard = if tty {
        RawModeGuard::enter(libc::STDIN_FILENO)
    } else {
        None
    };

    let stop = Arc::new(AtomicBool::new(false));
    let (mut stdin_rx, stdin_thread) = spawn_stdin_reader(stop.clone());
    let mut stdin_closed = false;
    let mut detach_deadline: Option<tokio::time::Instant> = None;

    let mut sigwinch = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::window_change())
        .ok();
    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    let mut sigint = if !tty {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::interrupt()).ok()
    } else {
        None
    };

    let mut stdout = io::stdout();
    let result_code: Result<i32, String>;

    loop {
        let sleep_fut = async {
            match detach_deadline {
                Some(deadline) => tokio::time::sleep_until(deadline).await,
                None => std::future::pending::<()>().await,
            }
        };

        tokio::select! {
            ev = session.next_event() => {
                match ev {
                    Ok(Some(ShellEvent::Output(bytes))) => {
                        if let Err(err) = stdout.write_all(&bytes).and_then(|()| stdout.flush()) {
                            result_code = Err(format!("failed writing terminal output: {err}"));
                            break;
                        }
                    }
                    Ok(Some(ShellEvent::Closed(reason))) => {
                        drop(raw_guard);
                        result_code = report_close_reason(&reason, tty);
                        stop.store(true, Ordering::Release);
                        let _ = stdin_thread.join();
                        return result_code;
                    }
                    Ok(None) => {
                        result_code = Ok(0);
                        break;
                    }
                    Err(err) => {
                        result_code = Err(format_client_error(&err, socket_path));
                        break;
                    }
                }
            }
            msg = stdin_rx.recv(), if !stdin_closed => {
                match msg {
                    Some(StdinMsg::Data(bytes)) => {
                        if tty && enable_detach_key {
                            if let Some(pos) = bytes.iter().position(|&b| b == DEFAULT_DETACH_BYTE) {
                                if pos > 0 && session.mode() == ShellMode::ReadWrite {
                                    let _ = session.write(&bytes[..pos]).await;
                                }
                                drop(raw_guard);
                                stop.store(true, Ordering::Release);
                                let shell_id = session.shell_id().clone();
                                let detach_res = session
                                    .detach()
                                    .await
                                    .map_err(|e| format_client_error(&e, socket_path));
                                let _ = stdin_thread.join();
                                detach_res?;
                                eprintln!(
                                    "\r\n[mitibox] detached from shell {shell_id}; container shell remains running"
                                );
                                return Ok(0);
                            }
                        }
                        if session.mode() == ShellMode::ReadOnly {
                            // In read-only observer mode, ignore input bytes unless user detaches.
                            continue;
                        }
                        if let Err(err) = session.write(&bytes).await {
                            result_code = Err(format_client_error(&err, socket_path));
                            break;
                        }
                    }
                    Some(StdinMsg::Eof) | None => {
                        stdin_closed = true;
                        if detach_on_eof {
                            detach_deadline = Some(tokio::time::Instant::now() + drain_after_eof);
                        }
                    }
                    Some(StdinMsg::Error(err)) => {
                        result_code = Err(format!("failed reading stdin: {err}"));
                        break;
                    }
                }
            }
            _ = sleep_fut => {
                drop(raw_guard);
                stop.store(true, Ordering::Release);
                let detach_res = session
                    .detach()
                    .await
                    .map_err(|e| format_client_error(&e, socket_path));
                let _ = stdin_thread.join();
                detach_res?;
                return Ok(0);
            }
            _ = async {
                match sigwinch.as_mut() {
                    Some(s) => s.recv().await,
                    None => std::future::pending().await,
                }
            }, if tty && session.mode() == ShellMode::ReadWrite => {
                let (c, r) = detect_terminal_size();
                let _ = session.resize(c, r).await;
            }
            _ = async {
                match sigterm.as_mut() {
                    Some(s) => s.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                drop(raw_guard);
                stop.store(true, Ordering::Release);
                let _ = session.detach().await;
                let _ = stdin_thread.join();
                return Ok(0);
            }
            _ = async {
                match sigint.as_mut() {
                    Some(s) => s.recv().await,
                    None => std::future::pending().await,
                }
            } => {
                drop(raw_guard);
                stop.store(true, Ordering::Release);
                let _ = session.detach().await;
                let _ = stdin_thread.join();
                return Ok(0);
            }
        }
    }

    drop(raw_guard);
    stop.store(true, Ordering::Release);
    let _ = stdin_thread.join();
    result_code
}

fn report_close_reason(reason: &ShellCloseReason, tty: bool) -> Result<i32, String> {
    let prefix = if tty { "\r\n[mitibox] " } else { "[mitibox] " };
    match reason {
        ShellCloseReason::Exited { code } => {
            if tty || *code != 0 {
                eprintln!("{prefix}shell exited with status {code}");
            }
            Ok((*code).clamp(0, 255))
        }
        ShellCloseReason::Signaled { signal } => {
            eprintln!("{prefix}shell terminated by signal {signal}");
            Ok((128 + *signal).clamp(1, 255))
        }
        ShellCloseReason::Detached => {
            if tty {
                eprintln!("{prefix}shell detached");
            }
            Ok(0)
        }
        ShellCloseReason::EnvironmentStopped => Err(
            "shell disconnected because the environment was stopped\n\
             hint: start or resume the environment (`mitibox env resume <env_id>`) and open a fresh shell"
                .to_string(),
        ),
        ShellCloseReason::GenerationChanged => Err(
            "shell disconnected because the environment run generation changed\n\
             hint: open a fresh shell for the new generation (`mitibox shell open <env_id>`)"
                .to_string(),
        ),
        ShellCloseReason::SlowReaderDropped => Err(
            "shell attachment dropped because output was not consumed fast enough (slow reader)\n\
             hint: re-attach with `mitibox shell attach <env_id> <shell_id> --replay-bytes 8192`"
                .to_string(),
        ),
        ShellCloseReason::ShellLost => Err(
            "container shell was lost unexpectedly (never silently replaced)\n\
             hint: open a new shell with `mitibox shell open <env_id>`"
                .to_string(),
        ),
        ShellCloseReason::Cancelled => Ok(0),
    }
}
