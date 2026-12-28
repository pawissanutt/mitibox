use std::io::{self, Read};
use std::os::fd::AsRawFd;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const QUERY_TIMEOUT: Duration = Duration::from_secs(5);
const ACTION_TIMEOUT: Duration = Duration::from_secs(30);
const OUTPUT_LIMIT: usize = 64 * 1024;

pub(super) struct Systemctl<'a>(pub(super) &'a str);

pub(super) struct Output {
    pub(super) status: ExitStatus,
    pub(super) stdout: String,
    stderr: String,
}

impl Output {
    pub(super) fn failure(&self, operation: &str) -> String {
        let stderr = self.stderr.trim();
        if stderr.is_empty() {
            format!("systemctl --user {operation}: {}", self.status)
        } else {
            format!("systemctl --user {operation}: {stderr}")
        }
    }
}

impl Systemctl<'_> {
    pub(super) fn query(&self, args: &[&str]) -> Result<Output, String> {
        self.run(args, QUERY_TIMEOUT)
    }

    pub(super) fn action(&self, args: &[&str]) -> Result<(), String> {
        let output = self.run(args, ACTION_TIMEOUT)?;
        if output.status.success() {
            Ok(())
        } else {
            Err(output.failure(&args.join(" ")))
        }
    }

    pub(super) fn run(&self, args: &[&str], timeout: Duration) -> Result<Output, String> {
        let operation = args.join(" ");
        let error = |e: io::Error| format!("systemctl --user {operation}: {e}");
        let mut child = Command::new(self.0)
            .args(["--user", "--no-pager", "--no-ask-password"])
            .args(args)
            .env("LC_ALL", "C")
            .env("SYSTEMD_COLORS", "0")
            .env("SYSTEMD_URLIFY", "0")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(error)?;
        let (status, stdout, stderr) = match collect(&mut child, timeout) {
            Ok(result) => result,
            Err(e) => {
                // Kill only the client. A previously queued systemd job may still complete.
                let _ = child.kill();
                let _ = child.wait();
                return Err(error(e));
            }
        };
        Ok(Output {
            status,
            stdout: String::from_utf8(stdout)
                .map_err(|_| format!("systemctl --user {operation}: non-UTF-8 output"))?,
            stderr: String::from_utf8_lossy(&stderr).into_owned(),
        })
    }
}

fn nonblocking(fd: &impl AsRawFd) -> io::Result<()> {
    let fd = fd.as_raw_fd();
    // SAFETY: both operations act on our live pipe descriptor with the required arguments.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags == -1 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } == -1 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn collect(child: &mut Child, timeout: Duration) -> io::Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    let mut stdout = child.stdout.take().expect("piped stdout");
    let mut stderr = child.stderr.take().expect("piped stderr");
    nonblocking(&stdout)?;
    nonblocking(&stderr)?;
    let mut out = Vec::new();
    let mut err = Vec::new();
    let mut out_done = false;
    let mut err_done = false;
    let deadline = Instant::now() + timeout;
    loop {
        if !out_done {
            out_done = read_pipe(&mut stdout, &mut out)?;
        }
        if !err_done {
            err_done = read_pipe(&mut stderr, &mut err)?;
        }
        if let Some(status) = child.try_wait()? {
            if out_done && err_done {
                return Ok((status, out, err));
            }
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(io::Error::new(io::ErrorKind::TimedOut, "timed out"));
        }
        thread::sleep(Duration::from_millis(5).min(remaining));
    }
}

fn read_pipe(pipe: &mut impl Read, output: &mut Vec<u8>) -> io::Result<bool> {
    let mut buf = [0; 8192];
    loop {
        match pipe.read(&mut buf) {
            Ok(0) => return Ok(true),
            Ok(n) if output.len() + n <= OUTPUT_LIMIT => output.extend_from_slice(&buf[..n]),
            Ok(_) => return Err(io::Error::other("too much command output")),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}
