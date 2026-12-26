//! Namespace-local Linux connector for rootless Podman offline containers.
//!
//! Security and isolation invariants:
//! - Connects **exclusively** to IPv4 loopback `127.0.0.1:<internal_port>` inside the verified
//!   target container's network namespace. Arbitrary hostnames, IP addresses, and URLs are never
//!   accepted.
//! - Verifies both the target PID's `/proc/<pid>/stat` starttime ticks and the target
//!   `/proc/<pid>/ns/net` `(dev, ino)` identity before and after namespace inspection/entry.
//! - Refuses to dial whenever the target network namespace matches the host/daemon network
//!   namespace (`/proc/self/ns/net`), preventing any accidental fallback to host loopback.
//! - Performs `setns(CLONE_NEWUSER)` (using the netns's owning user namespace via `NS_GET_USERNS`
//!   with `/proc/<pid>/ns/user` fallback) and `setns(CLONE_NEWNET)` inside a short-lived `fork()`
//!   child running strictly POSIX async-signal-safe raw `libc` syscalls, then passes the connected
//!   kernel TCP socket back over `SCM_RIGHTS` and exits immediately. No container PIDs are consumed
//!   and no lingering proxy processes stay running.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::CString;
use std::fs;
use std::mem;
use std::net::TcpStream;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::time::Duration;

use mitibox_protocol::{ApiError, ErrorCode, ServiceStatus};

use crate::quotafs::read_proc_starttime;

/// Linux ioctl returning an FD referencing the user namespace that owns a namespace FD.
const NS_GET_USERNS: libc::c_ulong = 0xb701;

const STATUS_OK: u8 = 0;
const STATUS_SETNS_USER_ERR: u8 = 1;
const STATUS_SETNS_NET_ERR: u8 = 2;
const STATUS_VERIFY_NET_ERR: u8 = 3;
const STATUS_SOCKET_ERR: u8 = 4;
const STATUS_CONNECT_ERR: u8 = 5;
const STATUS_TIMEOUT: u8 = 6;
const STATUS_SEND_ERR: u8 = 7;

const CMSG_BUF_LEN: usize = 64;

#[repr(C)]
union CmsgBuf {
    buf: [u8; CMSG_BUF_LEN],
    _align: libc::cmsghdr,
}

/// Kernel `(st_dev, st_ino)` identity of a Linux namespace file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamespaceId {
    pub dev: u64,
    pub ino: u64,
}

/// Verified runtime network-namespace target for one running container process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ContainerNetnsTarget {
    pub pid: u32,
    pub pid_starttime_ticks: u64,
    pub netns: NamespaceId,
}

fn unavailable_err(msg: impl Into<String>) -> ApiError {
    ApiError::new(ErrorCode::ServiceUnavailable, msg)
}

fn stat_fd_ns(fd: RawFd) -> Result<NamespaceId, std::io::Error> {
    let mut st: libc::stat = unsafe { mem::zeroed() };
    // SAFETY: `fd` is open and `st` is valid writable memory.
    let rc = unsafe { libc::fstat(fd, &mut st) };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(NamespaceId {
        dev: st.st_dev,
        ino: st.st_ino,
    })
}

fn open_readonly_cloexec(path: &CString) -> Result<OwnedFd, std::io::Error> {
    // SAFETY: `path` is a valid NUL-terminated C string.
    let fd = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `fd` is a newly opened valid file descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn stat_path_ns(path: &CString) -> Result<NamespaceId, ApiError> {
    let fd = open_readonly_cloexec(path)
        .map_err(|e| unavailable_err(format!("failed to open namespace '{}': {e}", path.to_string_lossy())))?;
    stat_fd_ns(fd.as_raw_fd())
        .map_err(|e| unavailable_err(format!("failed to stat namespace '{}': {e}", path.to_string_lossy())))
}

/// Return the `(dev, ino)` identity of the current daemon/host network namespace.
pub fn host_net_namespace() -> Result<NamespaceId, ApiError> {
    let path = CString::new("/proc/self/ns/net").expect("static path");
    stat_path_ns(&path)
}

fn self_user_namespace() -> Result<NamespaceId, ApiError> {
    let path = CString::new("/proc/self/ns/user").expect("static path");
    stat_path_ns(&path)
}

/// Capture and verify a container's private network namespace identity from its init PID.
///
/// Rejects PIDs that share the daemon/host network namespace or exit/reuse during inspection.
pub fn inspect_process_netns(pid: u32) -> Result<ContainerNetnsTarget, ApiError> {
    if pid == 0 {
        return Err(unavailable_err("container process has invalid PID 0"));
    }
    let host_net = host_net_namespace()?;
    let start_before = read_proc_starttime(pid)
        .ok_or_else(|| unavailable_err("container process exited before namespace inspection"))?;
    let net_path = CString::new(format!("/proc/{pid}/ns/net"))
        .map_err(|_| unavailable_err("invalid container namespace path"))?;
    let netns = stat_path_ns(&net_path)?;
    if netns == host_net {
        return Err(unavailable_err(
            "refusing to connect to a container sharing the host network namespace",
        ));
    }
    let start_after = read_proc_starttime(pid)
        .ok_or_else(|| unavailable_err("container process exited during namespace inspection"))?;
    if start_before != start_after {
        return Err(unavailable_err(
            "container process identity changed during namespace inspection",
        ));
    }
    Ok(ContainerNetnsTarget {
        pid,
        pid_starttime_ticks: start_after,
        netns,
    })
}

/// Build an IPv4 sockaddr hardcoded strictly to `127.0.0.1:<internal_port>`.
pub fn build_loopback_sockaddr(internal_port: u16) -> libc::sockaddr_in {
    let loopback_ne = u32::from_ne_bytes([127, 0, 0, 1]);
    libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: internal_port.to_be(),
        sin_addr: libc::in_addr {
            s_addr: loopback_ne,
        },
        sin_zero: [0; 8],
    }
}

/// Parse `/proc/<pid>/net/tcp` and optional `/proc/<pid>/net/tcp6` contents and return the set
/// of ports actively in `TCP_LISTEN` (`0A`) on loopback or wildcard addresses.
pub fn parse_proc_net_listening_ports(tcp: &str, tcp6: Option<&str>) -> BTreeSet<u16> {
    let mut ports = BTreeSet::new();
    for line in tcp.lines().skip(1) {
        if let Some(port) = parse_proc_net_listen_line(line, false) {
            ports.insert(port);
        }
    }
    if let Some(v6) = tcp6 {
        for line in v6.lines().skip(1) {
            if let Some(port) = parse_proc_net_listen_line(line, true) {
                ports.insert(port);
            }
        }
    }
    ports
}

fn parse_proc_net_listen_line(line: &str, ipv6: bool) -> Option<u16> {
    let mut cols = line.split_ascii_whitespace();
    let _slot = cols.next()?;
    let local_addr = cols.next()?;
    let _remote_addr = cols.next()?;
    let state = cols.next()?;
    if state != "0A" {
        return None;
    }
    let (ip_hex, port_hex) = local_addr.split_once(':')?;
    let port = u16::from_str_radix(port_hex, 16).ok()?;
    if port == 0 {
        return None;
    }
    let matches_addr = if !ipv6 {
        // `/proc/net/tcp` encodes IPv4 addresses in host byte order as 8 hex digits.
        let addr_ne = u32::from_str_radix(ip_hex, 16).ok()?;
        let octets = addr_ne.to_ne_bytes();
        octets == [127, 0, 0, 1] || octets == [0, 0, 0, 0]
    } else {
        if ip_hex.len() != 32 {
            return None;
        }
        let mut bytes = [0u8; 16];
        for i in 0..4 {
            let word = u32::from_str_radix(&ip_hex[i * 8..(i + 1) * 8], 16).ok()?;
            bytes[i * 4..(i + 1) * 4].copy_from_slice(&word.to_ne_bytes());
        }
        // Match `::` and IPv4-mapped `::ffff:127.0.0.1` / `::ffff:0.0.0.0`.
        let is_any_v6 = bytes == [0u8; 16];
        let is_v4_mapped_prefix =
            bytes[..10] == [0u8; 10] && bytes[10] == 0xff && bytes[11] == 0xff;
        let tail = [bytes[12], bytes[13], bytes[14], bytes[15]];
        let is_mapped_loopback_or_any =
            is_v4_mapped_prefix && (tail == [127, 0, 0, 1] || tail == [0, 0, 0, 0]);
        is_any_v6 || is_mapped_loopback_or_any
    };
    if matches_addr {
        Some(port)
    } else {
        None
    }
}

fn verify_target_matches(target: &ContainerNetnsTarget) -> Result<(NamespaceId, OwnedFd), ApiError> {
    let host_net = host_net_namespace()?;
    if target.netns == host_net {
        return Err(unavailable_err(
            "refusing to access host network namespace instead of container namespace",
        ));
    }
    let start_before = read_proc_starttime(target.pid)
        .ok_or_else(|| unavailable_err("container process is no longer running"))?;
    if start_before != target.pid_starttime_ticks {
        return Err(unavailable_err(
            "container process identity changed (stale PID); refusing namespace access",
        ));
    }
    let net_path = CString::new(format!("/proc/{}/ns/net", target.pid))
        .map_err(|_| unavailable_err("invalid container namespace path"))?;
    let net_fd = open_readonly_cloexec(&net_path)
        .map_err(|e| unavailable_err(format!("failed to open container netns: {e}")))?;
    let observed = stat_fd_ns(net_fd.as_raw_fd())
        .map_err(|e| unavailable_err(format!("failed to stat container netns: {e}")))?;
    if observed != target.netns || observed == host_net {
        return Err(unavailable_err(
            "container network namespace mismatch; refusing namespace access",
        ));
    }
    let start_after = read_proc_starttime(target.pid)
        .ok_or_else(|| unavailable_err("container process exited during namespace verification"))?;
    if start_after != target.pid_starttime_ticks {
        return Err(unavailable_err(
            "container process identity changed during namespace verification",
        ));
    }
    Ok((host_net, net_fd))
}

/// Passively inspect which of `ports` are actively listening on container loopback inside
/// `target`'s private network namespace.
pub fn probe_loopback_listening_ports(
    target: &ContainerNetnsTarget,
    ports: &[u16],
) -> Result<BTreeMap<u16, ServiceStatus>, ApiError> {
    let (_host_net, _net_fd_before) = verify_target_matches(target)?;
    let tcp_path = format!("/proc/{}/net/tcp", target.pid);
    let tcp = fs::read_to_string(&tcp_path)
        .map_err(|e| unavailable_err(format!("failed to inspect container TCP sockets: {e}")))?;
    let tcp6_path = format!("/proc/{}/net/tcp6", target.pid);
    let tcp6 = fs::read_to_string(&tcp6_path).ok();
    let (_host_net_after, _net_fd_after) = verify_target_matches(target)?;

    let listening = parse_proc_net_listening_ports(&tcp, tcp6.as_deref());
    let mut out = BTreeMap::new();
    for &port in ports {
        let status = if listening.contains(&port) {
            ServiceStatus::Listening
        } else {
            ServiceStatus::NotListening
        };
        out.insert(port, status);
    }
    Ok(out)
}

fn obtain_owning_userns(pid: u32, net_fd: RawFd) -> Result<OwnedFd, ApiError> {
    // SAFETY: `net_fd` is an open `/proc/<pid>/ns/net` FD and `NS_GET_USERNS` takes no pointer arg.
    let raw = unsafe { libc::ioctl(net_fd, NS_GET_USERNS as _) };
    if raw >= 0 {
        // Ensure CLOEXEC is set on the returned descriptor.
        // SAFETY: `raw` is a newly created valid FD.
        unsafe {
            libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC);
            return Ok(OwnedFd::from_raw_fd(raw));
        }
    }
    let err = std::io::Error::last_os_error();
    match err.raw_os_error() {
        Some(libc::ENOTTY) | Some(libc::ENOSYS) => {
            let user_path = CString::new(format!("/proc/{pid}/ns/user"))
                .map_err(|_| unavailable_err("invalid container user namespace path"))?;
            open_readonly_cloexec(&user_path)
                .map_err(|e| unavailable_err(format!("failed to open container userns: {e}")))
        }
        _ => Err(unavailable_err(format!(
            "failed to query container owning user namespace: {err}"
        ))),
    }
}

/// Dial `127.0.0.1:<internal_port>` strictly inside `target`'s private network namespace and
/// return the connected native kernel `TcpStream`.
///
/// Maps `ECONNREFUSED` inside the container namespace to `ErrorCode::ServiceNotListening` and
/// namespace/process/timeout failures to `ErrorCode::ServiceUnavailable`.
pub fn dial_container_loopback(
    target: &ContainerNetnsTarget,
    internal_port: u16,
    timeout: Duration,
) -> Result<TcpStream, ApiError> {
    if internal_port == 0 {
        return Err(ApiError::new(
            ErrorCode::InvalidRequest,
            "internal_port must be in 1..=65535",
        ));
    }

    let (host_net, net_fd) = verify_target_matches(target)?;
    let self_user_ns = self_user_namespace()?;
    let user_fd = obtain_owning_userns(target.pid, net_fd.as_raw_fd())?;
    let target_user_ns = stat_fd_ns(user_fd.as_raw_fd())
        .map_err(|e| unavailable_err(format!("failed to stat container userns: {e}")))?;
    let need_userns_setns = target_user_ns != self_user_ns;

    // Re-verify starttime after opening both namespace FDs to close PID-reuse TOCTOU windows.
    let start_check = read_proc_starttime(target.pid)
        .ok_or_else(|| unavailable_err("container process exited before dial"))?;
    if start_check != target.pid_starttime_ticks {
        return Err(unavailable_err(
            "container process identity changed before dial",
        ));
    }

    let mut pair = [0 as RawFd; 2];
    // SAFETY: `pair` is valid writable storage for two FDs.
    if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0, pair.as_mut_ptr()) } != 0 {
        let err = std::io::Error::last_os_error();
        return Err(unavailable_err(format!("failed to create connector socketpair: {err}")));
    }
    // SAFETY: both descriptors were just returned by `socketpair`.
    let parent_sock = unsafe { OwnedFd::from_raw_fd(pair[0]) };
    let child_sock = unsafe { OwnedFd::from_raw_fd(pair[1]) };

    let timeout_ms = timeout.as_millis().min(i32::MAX as u128).max(1) as i32;
    let self_net_path = c"/proc/self/ns/net";
    let user_raw = user_fd.as_raw_fd();
    let net_raw = net_fd.as_raw_fd();
    let parent_raw = parent_sock.as_raw_fd();
    let child_raw = child_sock.as_raw_fd();
    let sockaddr = build_loopback_sockaddr(internal_port);

    // SAFETY: `child_dial_in_netns` performs strictly POSIX async-signal-safe raw `libc`
    // syscalls only (zero allocations, zero locks, zero formatting, zero Rust std I/O) and
    // always terminates with `libc::_exit`.
    let child_pid = unsafe { libc::fork() };
    if child_pid < 0 {
        let err = std::io::Error::last_os_error();
        return Err(unavailable_err(format!("failed to fork namespace connector: {err}")));
    }
    if child_pid == 0 {
        unsafe {
            child_dial_in_netns(
                parent_raw,
                child_raw,
                user_raw,
                net_raw,
                need_userns_setns,
                self_net_path.as_ptr(),
                target.netns,
                host_net,
                sockaddr,
                timeout_ms,
            );
        }
    }

    // Parent no longer needs the child socket endpoint or namespace FDs.
    drop(child_sock);
    drop(user_fd);
    drop(net_fd);

    let recv_timeout_ms = timeout_ms.saturating_add(1_000);
    let recv_res = recv_connected_fd(parent_sock.as_raw_fd(), recv_timeout_ms);
    drop(parent_sock);
    reap_child(child_pid);

    let owned_fd = recv_res?;
    Ok(TcpStream::from(owned_fd))
}

fn recv_connected_fd(sock: RawFd, timeout_ms: i32) -> Result<OwnedFd, ApiError> {
    let mut deadline = monotonic_now_ms().saturating_add(timeout_ms as i64);
    loop {
        let remaining = deadline.saturating_sub(monotonic_now_ms());
        if remaining <= 0 {
            return Err(unavailable_err("timed out waiting for namespace connector"));
        }
        let mut pfd = libc::pollfd {
            fd: sock,
            events: libc::POLLIN,
            revents: 0,
        };
        let poll_ms = remaining.min(i32::MAX as i64) as i32;
        // SAFETY: `pfd` is valid for 1 descriptor.
        let rc = unsafe { libc::poll(&mut pfd, 1, poll_ms) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(unavailable_err(format!("connector poll failed: {err}")));
        }
        if rc == 0 {
            deadline = 0;
            continue;
        }

        let mut status_buf = [0u8; 8];
        let mut iov = libc::iovec {
            iov_base: status_buf.as_mut_ptr() as *mut libc::c_void,
            iov_len: status_buf.len(),
        };
        let mut cmsg = CmsgBuf {
            buf: [0u8; CMSG_BUF_LEN],
        };
        // SAFETY: zeroed `msghdr` is valid before setting fields.
        let mut msg: libc::msghdr = unsafe { mem::zeroed() };
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = unsafe { cmsg.buf.as_mut_ptr() as *mut libc::c_void };
        msg.msg_controllen = mem::size_of::<CmsgBuf>() as _;

        // SAFETY: `msg`, `iov`, and `cmsg` are valid writable buffers.
        let n = unsafe { libc::recvmsg(sock, &mut msg, libc::MSG_CMSG_CLOEXEC) };
        if n < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(unavailable_err(format!("connector recvmsg failed: {err}")));
        }
        if n != 8 {
            return Err(unavailable_err(
                "namespace connector exited without reporting status",
            ));
        }

        // Extract any SCM_RIGHTS FD immediately so it is never leaked on unexpected errors.
        let received_fd = unsafe { extract_scm_rights_fd(&msg) };
        let code = status_buf[0];
        let errno_val = i32::from_le_bytes([
            status_buf[4],
            status_buf[5],
            status_buf[6],
            status_buf[7],
        ]);

        if code == STATUS_OK {
            return received_fd.ok_or_else(|| {
                unavailable_err("namespace connector succeeded without passing a socket FD")
            });
        }

        // Close any unexpected FD before returning error.
        drop(received_fd);
        let os_err = std::io::Error::from_raw_os_error(errno_val);
        return match code {
            STATUS_CONNECT_ERR if errno_val == libc::ECONNREFUSED => Err(ApiError::new(
                ErrorCode::ServiceNotListening,
                "service port inside environment refused the connection (not listening)",
            )),
            STATUS_SETNS_USER_ERR => Err(unavailable_err(format!(
                "failed to enter container user namespace: {os_err}"
            ))),
            STATUS_SETNS_NET_ERR => Err(unavailable_err(format!(
                "failed to enter container network namespace: {os_err}"
            ))),
            STATUS_VERIFY_NET_ERR => Err(unavailable_err(
                "post-setns network namespace verification failed; refused host fallback",
            )),
            STATUS_SOCKET_ERR => Err(unavailable_err(format!(
                "failed to create socket inside container network namespace: {os_err}"
            ))),
            STATUS_TIMEOUT => Err(unavailable_err(
                "timed out connecting to loopback service inside environment",
            )),
            STATUS_CONNECT_ERR => Err(unavailable_err(format!(
                "failed to connect to loopback service inside environment: {os_err}"
            ))),
            STATUS_SEND_ERR => Err(unavailable_err(format!(
                "namespace connector failed to pass socket descriptor: {os_err}"
            ))),
            _ => Err(unavailable_err(format!(
                "namespace connector failed with code {code}: {os_err}"
            ))),
        };
    }
}

unsafe fn extract_scm_rights_fd(msg: &libc::msghdr) -> Option<OwnedFd> {
    let mut found: Option<OwnedFd> = None;
    let mut hdr = libc::CMSG_FIRSTHDR(msg);
    while !hdr.is_null() {
        let ch = &*hdr;
        if ch.cmsg_level == libc::SOL_SOCKET && ch.cmsg_type == libc::SCM_RIGHTS {
            let data_len = ch.cmsg_len.saturating_sub(libc::CMSG_LEN(0) as _);
            let fd_count = data_len as usize / mem::size_of::<RawFd>();
            let data_ptr = libc::CMSG_DATA(hdr) as *const RawFd;
            for i in 0..fd_count {
                let fd = std::ptr::read_unaligned(data_ptr.add(i));
                if fd >= 0 {
                    let owned = OwnedFd::from_raw_fd(fd);
                    if found.is_none() {
                        found = Some(owned);
                    }
                    // Any extra FD drops cleanly here.
                }
            }
        }
        hdr = libc::CMSG_NXTHDR(msg, hdr);
    }
    found
}

fn reap_child(pid: libc::pid_t) {
    let mut status: libc::c_int = 0;
    for _ in 0..50 {
        // SAFETY: valid child PID from `fork()`.
        let rc = unsafe { libc::waitpid(pid, &mut status, libc::WNOHANG) };
        if rc == pid || (rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::ECHILD))
        {
            return;
        }
        if rc < 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
            continue;
        }
        std::thread::sleep(Duration::from_millis(2));
    }
    // SAFETY: child did not exit promptly after closing socketpair; terminate and reap it.
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        loop {
            let rc = libc::waitpid(pid, &mut status, 0);
            if rc == pid || rc < 0 && *libc::__errno_location() != libc::EINTR {
                break;
            }
        }
    }
}

fn monotonic_now_ms() -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: `ts` is valid writable memory.
    unsafe {
        libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    }
    ts.tv_sec
        .saturating_mul(1_000)
        .saturating_add(ts.tv_nsec / 1_000_000)
}

#[inline]
unsafe fn raw_errno() -> i32 {
    *libc::__errno_location()
}

#[inline]
unsafe fn raw_monotonic_ms() -> i64 {
    let mut ts = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut ts);
    ts.tv_sec
        .saturating_mul(1_000)
        .saturating_add(ts.tv_nsec / 1_000_000)
}

unsafe fn send_status_and_exit(sock: RawFd, code: u8, errno_val: i32, pass_fd: Option<RawFd>) -> ! {
    let mut status_buf = [0u8; 8];
    status_buf[0] = code;
    let eb = errno_val.to_le_bytes();
    status_buf[4..8].copy_from_slice(&eb);

    let mut iov = libc::iovec {
        iov_base: status_buf.as_mut_ptr() as *mut libc::c_void,
        iov_len: status_buf.len(),
    };
    let mut cmsg = CmsgBuf {
        buf: [0u8; CMSG_BUF_LEN],
    };
    let mut msg: libc::msghdr = mem::zeroed();
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;

    if let Some(fd) = pass_fd {
        let space = libc::CMSG_SPACE(mem::size_of::<RawFd>() as u32) as usize;
        if space <= CMSG_BUF_LEN {
            msg.msg_control = cmsg.buf.as_mut_ptr() as *mut libc::c_void;
            msg.msg_controllen = space as _;
            let hdr = libc::CMSG_FIRSTHDR(&msg);
            if !hdr.is_null() {
                (*hdr).cmsg_level = libc::SOL_SOCKET;
                (*hdr).cmsg_type = libc::SCM_RIGHTS;
                (*hdr).cmsg_len = libc::CMSG_LEN(mem::size_of::<RawFd>() as u32) as _;
                let data_ptr = libc::CMSG_DATA(hdr) as *mut RawFd;
                std::ptr::write_unaligned(data_ptr, fd);
            }
        }
    }

    let _ = libc::sendmsg(sock, &msg, libc::MSG_NOSIGNAL);
    if let Some(fd) = pass_fd {
        libc::close(fd);
    }
    libc::close(sock);
    libc::_exit(if code == STATUS_OK { 0 } else { 1 });
}

/// Strictly async-signal-safe child routine executed immediately after `fork()`.
///
/// MUST NOT allocate, lock, panic, format, or invoke any Rust std I/O.
#[allow(clippy::too_many_arguments)]
unsafe fn child_dial_in_netns(
    parent_sock: RawFd,
    child_sock: RawFd,
    user_ns_fd: RawFd,
    net_ns_fd: RawFd,
    need_userns_setns: bool,
    self_net_path: *const libc::c_char,
    expected_netns: NamespaceId,
    host_netns: NamespaceId,
    addr: libc::sockaddr_in,
    timeout_ms: i32,
) -> ! {
    libc::close(parent_sock);

    if need_userns_setns && libc::setns(user_ns_fd, libc::CLONE_NEWUSER) != 0 {
        let e = raw_errno();
        libc::close(user_ns_fd);
        libc::close(net_ns_fd);
        send_status_and_exit(child_sock, STATUS_SETNS_USER_ERR, e, None);
    }
    libc::close(user_ns_fd);

    if libc::setns(net_ns_fd, libc::CLONE_NEWNET) != 0 {
        let e = raw_errno();
        libc::close(net_ns_fd);
        send_status_and_exit(child_sock, STATUS_SETNS_NET_ERR, e, None);
    }
    libc::close(net_ns_fd);

    // Post-setns invariant check: verify we are inside the expected container netns and NOT host.
    let verify_fd = libc::open(self_net_path, libc::O_RDONLY | libc::O_CLOEXEC);
    if verify_fd < 0 {
        send_status_and_exit(child_sock, STATUS_VERIFY_NET_ERR, raw_errno(), None);
    }
    let mut st: libc::stat = mem::zeroed();
    let fstat_rc = libc::fstat(verify_fd, &mut st);
    let fstat_err = raw_errno();
    libc::close(verify_fd);
    if fstat_rc != 0 {
        send_status_and_exit(child_sock, STATUS_VERIFY_NET_ERR, fstat_err, None);
    }
    if st.st_dev != expected_netns.dev
        || st.st_ino != expected_netns.ino
        || (st.st_dev == host_netns.dev && st.st_ino == host_netns.ino)
    {
        send_status_and_exit(child_sock, STATUS_VERIFY_NET_ERR, libc::EPERM, None);
    }

    let tcp_fd = libc::socket(
        libc::AF_INET,
        libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
        0,
    );
    if tcp_fd < 0 {
        send_status_and_exit(child_sock, STATUS_SOCKET_ERR, raw_errno(), None);
    }

    let one: libc::c_int = 1;
    let _ = libc::setsockopt(
        tcp_fd,
        libc::IPPROTO_TCP,
        libc::TCP_NODELAY,
        (&one as *const libc::c_int).cast(),
        mem::size_of::<libc::c_int>() as libc::socklen_t,
    );

    let rc = libc::connect(
        tcp_fd,
        (&addr as *const libc::sockaddr_in).cast(),
        mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
    );
    if rc == 0 {
        send_status_and_exit(child_sock, STATUS_OK, 0, Some(tcp_fd));
    }

    let err = raw_errno();
    if err != libc::EINPROGRESS {
        libc::close(tcp_fd);
        send_status_and_exit(child_sock, STATUS_CONNECT_ERR, err, None);
    }

    let deadline = raw_monotonic_ms().saturating_add(timeout_ms as i64);
    loop {
        let remaining = deadline.saturating_sub(raw_monotonic_ms());
        if remaining <= 0 {
            libc::close(tcp_fd);
            send_status_and_exit(child_sock, STATUS_TIMEOUT, libc::ETIMEDOUT, None);
        }
        let mut pfd = libc::pollfd {
            fd: tcp_fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let wait_ms = remaining.min(i32::MAX as i64) as i32;
        let prc = libc::poll(&mut pfd, 1, wait_ms);
        if prc < 0 {
            let pe = raw_errno();
            if pe == libc::EINTR {
                continue;
            }
            libc::close(tcp_fd);
            send_status_and_exit(child_sock, STATUS_CONNECT_ERR, pe, None);
        }
        if prc == 0 {
            libc::close(tcp_fd);
            send_status_and_exit(child_sock, STATUS_TIMEOUT, libc::ETIMEDOUT, None);
        }
        let mut so_err: libc::c_int = 0;
        let mut len = mem::size_of::<libc::c_int>() as libc::socklen_t;
        let grc = libc::getsockopt(
            tcp_fd,
            libc::SOL_SOCKET,
            libc::SO_ERROR,
            (&mut so_err as *mut libc::c_int).cast(),
            &mut len,
        );
        if grc != 0 {
            let ge = raw_errno();
            libc::close(tcp_fd);
            send_status_and_exit(child_sock, STATUS_CONNECT_ERR, ge, None);
        }
        if so_err != 0 {
            libc::close(tcp_fd);
            send_status_and_exit(child_sock, STATUS_CONNECT_ERR, so_err, None);
        }
        send_status_and_exit(child_sock, STATUS_OK, 0, Some(tcp_fd));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn loopback_sockaddr_is_strictly_ipv4_127_0_0_1() {
        let addr = build_loopback_sockaddr(3000);
        assert_eq!(addr.sin_family, libc::AF_INET as libc::sa_family_t);
        assert_eq!(u16::from_be(addr.sin_port), 3000);
        assert_eq!(addr.sin_addr.s_addr.to_ne_bytes(), [127, 0, 0, 1]);
        assert_eq!(addr.sin_zero, [0; 8]);
    }

    #[test]
    fn parse_proc_net_tcp_and_tcp6_filters_loopback_and_listen_state() {
        let tcp = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:0BB8 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 101 1 0 100 0 0 10 0
   1: 00000000:0BB9 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 102 1 0 100 0 0 10 0
   2: 0100007F:0BBA 00000000:0000 01 00000000:00000000 00:00000000 00000000  1000        0 103 1 0 100 0 0 10 0
   3: 0200000A:0BBB 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 104 1 0 100 0 0 10 0
";
        let tcp6 = "\
  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000000000000:0BBC 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 201 1 0 100 0
   1: 0000000000000000FFFF00000100007F:0BBD 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 202 1 0 100 0
   2: 00000000000000000000000001000000:0BBE 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000  1000 0 203 1 0 100 0
";
        let ports = parse_proc_net_listening_ports(tcp, Some(tcp6));
        assert!(ports.contains(&3000)); // 127.0.0.1 LISTEN
        assert!(ports.contains(&3001)); // 0.0.0.0 LISTEN
        assert!(!ports.contains(&3002)); // ESTABLISHED, not LISTEN
        assert!(!ports.contains(&3003)); // 10.0.0.2, not loopback/wildcard
        assert!(ports.contains(&3004)); // :: LISTEN
        assert!(ports.contains(&3005)); // ::ffff:127.0.0.1 LISTEN
        assert!(!ports.contains(&3006)); // ::1 only (IPv4 dial targets 127.0.0.1)
    }

    #[test]
    fn dial_refuses_host_net_namespace_without_connecting() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        listener.set_nonblocking(true).unwrap();

        let host_net = host_net_namespace().unwrap();
        let pid = std::process::id();
        let ticks = read_proc_starttime(pid).unwrap();
        let target = ContainerNetnsTarget {
            pid,
            pid_starttime_ticks: ticks,
            netns: host_net,
        };

        let err = dial_container_loopback(&target, port, Duration::from_secs(1)).unwrap_err();
        assert_eq!(err.code, ErrorCode::ServiceUnavailable);

        // Confirm the host listener never received a connection.
        assert!(matches!(
            listener.accept(),
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock
        ));
    }

    #[test]
    fn dial_returns_service_unavailable_for_mismatched_pid_starttime() {
        let fake_target = ContainerNetnsTarget {
            pid: std::process::id(),
            pid_starttime_ticks: 1,
            netns: NamespaceId {
                dev: 99999,
                ino: 99999,
            },
        };
        let err = dial_container_loopback(&fake_target, 3000, Duration::from_secs(1)).unwrap_err();
        assert_eq!(err.code, ErrorCode::ServiceUnavailable);
    }
}
