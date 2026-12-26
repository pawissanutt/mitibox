use std::fs::{self, File, OpenOptions};
use std::io::ErrorKind;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream as StdUnixStream;
use std::path::{Path, PathBuf};

use mitibox_protocol::{ApiError, ErrorCode};
use thiserror::Error;
use tokio::net::UnixListener;

/// Errors raised while validating, binding, or protecting the private Unix socket.
#[derive(Debug, Error)]
pub enum SocketError {
    #[error("socket path '{0}' has no parent directory")]
    MissingParentDir(PathBuf),

    #[error("XDG_RUNTIME_DIR is not set; pass --socket inside a private 0700 directory")]
    MissingRuntimeDir,

    #[error("parent directory '{path}' is not owned by current user (owner uid={owner_uid}, expected uid={expected_uid})")]
    ParentDirWrongOwner {
        path: PathBuf,
        owner_uid: u32,
        expected_uid: u32,
    },

    #[error("parent directory '{path}' has overly permissive mode 0o{mode:04o} (must be 0700, no group/other access)")]
    ParentDirInsecurePermissions { path: PathBuf, mode: u32 },

    #[error("parent path '{0}' is not a directory")]
    ParentNotDirectory(PathBuf),

    #[error("refusing to overwrite existing non-socket path '{0}'")]
    ExistingNonSocket(PathBuf),

    #[error("existing socket '{path}' is owned by uid {owner_uid}, not current uid {expected_uid}")]
    ExistingSocketWrongOwner {
        path: PathBuf,
        owner_uid: u32,
        expected_uid: u32,
    },

    #[error("another daemon is already active on socket '{0}'")]
    SocketInUse(PathBuf),

    #[error("refusing to remove existing socket '{path}': connect probe returned unexpected error: {source}")]
    AmbiguousExistingSocket {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("I/O error on '{path}': {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

/// Return the effective UID of the current process.
pub fn current_euid() -> u32 {
    // SAFETY: `geteuid` has no preconditions and never fails on POSIX/Linux.
    unsafe { libc::geteuid() }
}

/// Verify that the peer's kernel-authenticated UID (`SO_PEERCRED`) matches the expected UID.
pub fn verify_peer_uid(expected_uid: u32, peer_uid: u32) -> Result<(), ApiError> {
    if peer_uid != expected_uid {
        return Err(ApiError::new(
            ErrorCode::UnauthorizedPeer,
            format!(
                "peer uid {peer_uid} does not match daemon user uid {expected_uid}"
            ),
        ));
    }
    Ok(())
}

/// Default private Unix socket path under `$XDG_RUNTIME_DIR/mitibox/mitiboxd.sock`.
///
/// Intentionally refuses to fall back to shared world-writable `/tmp`.
pub fn default_socket_path() -> Result<PathBuf, SocketError> {
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .ok_or(SocketError::MissingRuntimeDir)?;
    Ok(PathBuf::from(runtime_dir)
        .join("mitibox")
        .join("mitiboxd.sock"))
}

/// Bound private Unix domain socket with restrictive permissions, lockfile ownership,
/// and inode-verified cleanup on drop.
pub struct PrivateUnixSocket {
    listener: UnixListener,
    socket_path: PathBuf,
    lock_path: PathBuf,
    _lock_file: File,
    bound_dev_ino: (u64, u64),
}

impl PrivateUnixSocket {
    /// Bind a private Unix domain socket safely:
    /// 1. Ensures parent directory exists with mode `0700` and is owned by current euid.
    /// 2. Acquires an exclusive non-blocking `flock` on `<socket_path>.lock` (`0600`).
    /// 3. Inspects any existing path via `symlink_metadata` (never following symlinks):
    ///    - Refuses symlinks, regular files, directories, or sockets owned by other users.
    ///    - Probes with `connect()` to distinguish a live listener (`SocketInUse`) from a
    ///      genuinely stale socket (`ConnectionRefused`) before unlinking.
    /// 4. Binds the `UnixListener` and sets socket permissions to `0600`.
    pub fn bind(socket_path: impl AsRef<Path>) -> Result<Self, SocketError> {
        let socket_path = socket_path.as_ref().to_path_buf();
        let parent = socket_path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| SocketError::MissingParentDir(socket_path.clone()))?;

        let euid = current_euid();
        ensure_private_parent_dir(parent, euid)?;

        let lock_path = derive_lock_path(&socket_path);
        let lock_file = acquire_socket_lock(&lock_path)?;

        // Check existing path safely without following symlinks.
        match fs::symlink_metadata(&socket_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                    return Err(SocketError::ExistingNonSocket(socket_path));
                }
                if meta.uid() != euid {
                    return Err(SocketError::ExistingSocketWrongOwner {
                        path: socket_path,
                        owner_uid: meta.uid(),
                        expected_uid: euid,
                    });
                }
                // Probe whether a live daemon is still listening.
                match StdUnixStream::connect(&socket_path) {
                    Ok(_) => return Err(SocketError::SocketInUse(socket_path)),
                    Err(err) if err.kind() == ErrorKind::ConnectionRefused => {
                        // Confirmed stale socket owned by current user while we hold the lock.
                        fs::remove_file(&socket_path).map_err(|source| SocketError::Io {
                            path: socket_path.clone(),
                            source,
                        })?;
                    }
                    Err(source) => {
                        return Err(SocketError::AmbiguousExistingSocket {
                            path: socket_path,
                            source,
                        });
                    }
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(source) => {
                return Err(SocketError::Io {
                    path: socket_path,
                    source,
                });
            }
        }

        let listener = UnixListener::bind(&socket_path).map_err(|source| SocketError::Io {
            path: socket_path.clone(),
            source,
        })?;

        fs::set_permissions(&socket_path, fs::Permissions::from_mode(0o600)).map_err(|source| {
            SocketError::Io {
                path: socket_path.clone(),
                source,
            }
        })?;

        let bound_meta =
            fs::symlink_metadata(&socket_path).map_err(|source| SocketError::Io {
                path: socket_path.clone(),
                source,
            })?;

        Ok(Self {
            listener,
            socket_path,
            lock_path,
            _lock_file: lock_file,
            bound_dev_ino: (bound_meta.dev(), bound_meta.ino()),
        })
    }

    pub fn listener(&self) -> &UnixListener {
        &self.listener
    }

    pub fn path(&self) -> &Path {
        &self.socket_path
    }
}

impl Drop for PrivateUnixSocket {
    fn drop(&mut self) {
        // Only unlink if the socket file still refers to the exact inode we bound.
        if let Ok(meta) = fs::symlink_metadata(&self.socket_path) {
            if meta.file_type().is_socket()
                && !meta.file_type().is_symlink()
                && (meta.dev(), meta.ino()) == self.bound_dev_ino
            {
                let _ = fs::remove_file(&self.socket_path);
            }
        }
        let _ = fs::remove_file(&self.lock_path);
    }
}

fn ensure_private_parent_dir(parent: &Path, expected_uid: u32) -> Result<(), SocketError> {
    if !parent.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|source| SocketError::Io {
                path: parent.to_path_buf(),
                source,
            })?;
    }

    let meta = fs::metadata(parent).map_err(|source| SocketError::Io {
        path: parent.to_path_buf(),
        source,
    })?;
    if !meta.is_dir() {
        return Err(SocketError::ParentNotDirectory(parent.to_path_buf()));
    }
    if meta.uid() != expected_uid {
        return Err(SocketError::ParentDirWrongOwner {
            path: parent.to_path_buf(),
            owner_uid: meta.uid(),
            expected_uid,
        });
    }
    let mode = meta.mode() & 0o7777;
    if mode & 0o077 != 0 {
        return Err(SocketError::ParentDirInsecurePermissions {
            path: parent.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

fn derive_lock_path(socket_path: &Path) -> PathBuf {
    let mut os = socket_path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

fn acquire_socket_lock(lock_path: &Path) -> Result<File, SocketError> {
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .mode(0o600)
        .open(lock_path)
        .map_err(|source| SocketError::Io {
            path: lock_path.to_path_buf(),
            source,
        })?;

    // SAFETY: `flock` on a valid open file descriptor with non-blocking exclusive lock.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc != 0 {
        let err = std::io::Error::last_os_error();
        if err.kind() == ErrorKind::WouldBlock {
            return Err(SocketError::SocketInUse(lock_path.to_path_buf()));
        }
        return Err(SocketError::Io {
            path: lock_path.to_path_buf(),
            source: err,
        });
    }
    Ok(file)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::symlink;
    use std::os::unix::net::UnixListener as StdUnixListener;

    use super::*;

    #[tokio::test]
    async fn binds_private_socket_with_0600_mode_and_cleans_up_on_drop() {
        let dir = tempfile::tempdir().unwrap();
        let sock_path = dir.path().join("private/mitiboxd.sock");

        {
            let bound = PrivateUnixSocket::bind(&sock_path).unwrap();
            let dir_meta = fs::metadata(sock_path.parent().unwrap()).unwrap();
            assert_eq!(dir_meta.mode() & 0o777, 0o700);
            let meta = fs::symlink_metadata(bound.path()).unwrap();
            assert!(meta.file_type().is_socket());
            assert_eq!(meta.mode() & 0o777, 0o600);
        }

        assert!(!sock_path.exists());
    }

    #[tokio::test]
    async fn refuses_insecure_parent_dir_permissions() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("open");
        fs::create_dir(&sub).unwrap();
        fs::set_permissions(&sub, fs::Permissions::from_mode(0o755)).unwrap();

        let err = PrivateUnixSocket::bind(sub.join("mitiboxd.sock"))
            .err()
            .unwrap();
        assert!(matches!(
            err,
            SocketError::ParentDirInsecurePermissions { .. }
        ));
    }

    #[tokio::test]
    async fn refuses_regular_file_and_symlink_at_socket_path() {
        let dir = tempfile::tempdir().unwrap();
        let priv_dir = dir.path().join("private");
        fs::DirBuilder::new().mode(0o700).create(&priv_dir).unwrap();
        let file_path = priv_dir.join("not-a-socket");
        fs::write(&file_path, b"important data").unwrap();

        let err = PrivateUnixSocket::bind(&file_path).err().unwrap();
        assert!(matches!(err, SocketError::ExistingNonSocket(_)));
        // Confirm the regular file was never touched.
        assert_eq!(fs::read(&file_path).unwrap(), b"important data");

        let link_path = priv_dir.join("link.sock");
        symlink(&file_path, &link_path).unwrap();
        let link_err = PrivateUnixSocket::bind(&link_path).err().unwrap();
        assert!(matches!(link_err, SocketError::ExistingNonSocket(_)));
        assert!(fs::symlink_metadata(&link_path).is_ok());
    }

    #[tokio::test]
    async fn recovers_from_stale_socket_but_refuses_active_listener() {
        let dir = tempfile::tempdir().unwrap();
        let priv_dir = dir.path().join("private");
        fs::DirBuilder::new().mode(0o700).create(&priv_dir).unwrap();
        let sock_path = priv_dir.join("mitiboxd.sock");

        // Create a live listener without lockfile -> must refuse with SocketInUse.
        let active = StdUnixListener::bind(&sock_path).unwrap();
        let err = PrivateUnixSocket::bind(&sock_path).err().unwrap();
        assert!(matches!(err, SocketError::SocketInUse(_)));

        // Drop the live listener leaving a stale socket file behind.
        drop(active);
        assert!(fs::symlink_metadata(&sock_path)
            .unwrap()
            .file_type()
            .is_socket());

        // Now binding must safely clean up the stale socket and succeed.
        let bound = PrivateUnixSocket::bind(&sock_path).unwrap();

        // A second bind while `bound` holds lock + listener must refuse.
        let second_err = PrivateUnixSocket::bind(&sock_path).err().unwrap();
        assert!(matches!(second_err, SocketError::SocketInUse(_)));
        drop(bound);
    }

    #[test]
    fn peer_uid_verification_rejects_other_users() {
        let me = current_euid();
        assert!(verify_peer_uid(me, me).is_ok());
        let err = verify_peer_uid(me, me.wrapping_add(1)).unwrap_err();
        assert_eq!(err.code, ErrorCode::UnauthorizedPeer);
    }
}
