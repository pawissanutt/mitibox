//! Local Unix-socket daemon for MitiBox.
//!
//! Serves exclusively over a private Unix domain socket with restrictive permissions
//! (`0700` parent dir, `0600` socket), `SO_PEERCRED` same-user peer verification, safe
//! stale-socket cleanup guarded by an exclusive lockfile, durable lifecycle state persistence,
//! bounded host capacity reservations, ownership verification, crash reconciliation, and zero
//! TCP listeners.

pub mod access;
pub mod capacity;
pub mod lifecycle;
pub mod operations;
pub mod pty;
pub mod server;
pub mod services;
pub mod socket;
pub mod store;

pub use access::{AccessLease, AccessRegistry, InvalidationReason};
pub use capacity::{CapacityLedger, CapacityUsage, HostCapacityLimits};
pub use lifecycle::{AuthorizedShellTarget, DaemonError, LifecycleManager};
pub use pty::{ShellLimits, ShellManager};
pub use server::{DaemonConfig, DaemonHandle, MitiBoxDaemon};
pub use services::{OpenedServiceStream, ServiceStreamLimiter, ServiceStreamPermit};
pub use socket::{
    current_euid, default_socket_path, verify_peer_uid, PrivateUnixSocket, SocketError,
};
pub use store::{
    DaemonStateStore, PendingOpKind, PendingOperation, PersistedEnvRecord, PersistedState,
    StoreError, UncertainKind, STATE_SCHEMA_VERSION,
};
