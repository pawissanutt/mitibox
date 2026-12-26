//! Local Unix-socket daemon for MitiBox.
//!
//! Serves exclusively over a private Unix domain socket with restrictive permissions
//! (`0700` parent dir, `0600` socket), `SO_PEERCRED` same-user peer verification, safe
//! stale-socket cleanup guarded by an exclusive lockfile, and zero TCP listeners.

pub mod operations;
pub mod server;
pub mod socket;

pub use server::{DaemonConfig, DaemonHandle, MitiBoxDaemon};
pub use socket::{
    current_euid, default_socket_path, verify_peer_uid, PrivateUnixSocket, SocketError,
};
