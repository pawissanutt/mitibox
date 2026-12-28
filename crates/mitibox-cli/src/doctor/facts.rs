//! What the probes observed. Kept apart from the verdict so every scenario can be tested without
//! breaking a real host.

use std::path::PathBuf;

use mitibox_protocol::ProtocolVersion;
use serde::Deserialize;

pub const BUNDLE_SCHEMA: &str = "mitibox.bundle.v1";
pub const BINARY_NAMES: [&str; 3] = ["mitibox", "mitiboxd", "mitibox-quotafs"];

/// `bundle.json`, written by `scripts/package-bundle.sh`. Unknown fields are ignored.
#[derive(Debug, Clone, Deserialize)]
pub struct BundleManifest {
    pub version: String,
    pub target: String,
    pub source_revision: String,
    pub protocol_version: BundleProtocol,
    pub binaries: Vec<BundleBinary>,
    pub images: Vec<BundleImage>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BundleProtocol {
    pub major: u16,
    pub minor: u16,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BundleBinary {
    pub name: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BundleImage {
    pub profile: String,
    pub reference: String,
    pub archive: Option<BundleArchive>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BundleArchive {
    pub path: String,
    pub sha256: String,
    pub size: u64,
}

/// Longest path a Unix socket address can hold.
pub const MAX_SOCKET_PATH_BYTES: usize = 107;

#[derive(Debug, Clone)]
pub enum ManifestFacts {
    Absent,
    Invalid(String),
    UnsupportedSchema(String),
    Loaded(BundleManifest),
}

#[derive(Debug, Clone)]
pub enum BinaryState {
    Missing,
    NotExecutable,
    Unreadable,
    /// `version` is only collected when there is no manifest to compare checksums against.
    Present {
        sha256: String,
        version: Option<String>,
    },
}

#[derive(Debug, Clone)]
pub struct BinaryFacts {
    pub name: &'static str,
    pub path: PathBuf,
    pub state: BinaryState,
}

#[derive(Debug, Clone)]
pub struct PodmanInfo {
    pub version: String,
    pub remote: bool,
    pub rootless: bool,
    pub oci_runtime: String,
    pub cgroup_version: String,
    pub cgroup_controllers: Vec<String>,
    pub subordinate_uids: bool,
    pub subordinate_gids: bool,
}

#[derive(Debug, Clone)]
pub enum PodmanState {
    /// This user has no Podman storage yet. Running Podman would create it, so it was not run.
    NeverUsed,
    /// Set to use a remote service by this variable, file or program, so it was not run.
    RemoteConfigured(String),
    Answered(PodmanInfo),
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct PodmanFacts {
    /// The `--podman-bin` value, which `mitiboxd` needs too when it is not the default.
    pub requested: String,
    pub path: Option<PathBuf>,
    pub crun: Option<PathBuf>,
    pub newuidmap: bool,
    /// `/etc/subuid` and `/etc/subgid` entries; Podman's own answer wins when it is available.
    pub subuid_file: bool,
    pub subgid_file: bool,
    pub running_as_root: bool,
    pub state: PodmanState,
}

#[derive(Debug, Clone)]
pub struct CgroupFacts {
    pub v2: bool,
    pub controllers: Vec<String>,
}

#[derive(Debug, Clone)]
pub enum FuseFacts {
    Accessible,
    Missing,
    Inaccessible(String),
}

#[derive(Debug, Clone)]
pub enum StateDir {
    Unresolved,
    /// Not created yet; `writable` describes the closest existing parent.
    Absent {
        writable: bool,
    },
    Private,
    NotADirectory,
    WrongOwner(u32),
    InsecureMode(u32),
    Unusable(String),
}

#[derive(Debug, Clone)]
pub enum QuotaProbe {
    NotRun,
    Passed,
    Failed(String),
}

#[derive(Debug, Clone)]
pub struct StorageFacts {
    pub path: Option<PathBuf>,
    pub state: StateDir,
    /// Set when `state` describes a directory inside the state directory.
    pub problem_path: Option<PathBuf>,
    pub filesystem: Option<String>,
    pub available_bytes: Option<u64>,
    pub quota_probe: QuotaProbe,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// The default profile. `mitiboxd` does not start without its image.
    NodeShell,
    /// Opt-in.
    RustShell,
}

impl Profile {
    pub const ALL: [Self; 2] = [Self::NodeShell, Self::RustShell];

    pub fn name(self) -> &'static str {
        match self {
            Self::NodeShell => "node-shell",
            Self::RustShell => "rust-shell",
        }
    }

    pub fn option(self) -> &'static str {
        match self {
            Self::NodeShell => "--image",
            Self::RustShell => "--rust-image",
        }
    }

    pub fn environment(self) -> &'static str {
        match self {
            Self::NodeShell => "MITIBOX_IMAGE",
            Self::RustShell => "MITIBOX_RUST_IMAGE",
        }
    }
}

#[derive(Debug, Clone)]
pub enum ImageState {
    Present,
    Missing,
    InvalidReference(String),
    /// Podman works, but could not answer for this image.
    LookupFailed(String),
    /// Podman itself is not usable, which its own check reports.
    NotChecked,
}

#[derive(Debug, Clone)]
pub enum ArchiveFacts {
    Intact(PathBuf),
    /// Missing, or different from the bundle manifest.
    Damaged(PathBuf),
}

#[derive(Debug, Clone)]
pub struct ImageFacts {
    pub profile: Profile,
    /// Named by an option or variable, which `mitiboxd` would then insist on.
    pub requested: bool,
    pub reference: String,
    /// Only looked at when the image is missing.
    pub archive: Option<ArchiveFacts>,
    pub state: ImageState,
}

#[derive(Debug, Clone)]
pub enum SocketState {
    Unresolved,
    Absent,
    /// The socket directory is accessible by other users, so `mitiboxd` refuses to use it.
    InsecureDirectory(u32),
    PathTooLong,
    Occupied,
    WrongOwner(u32),
    Inaccessible(String),
    /// No daemon answers, but this process holds the daemon's lock (0 if it cannot be seen).
    Locked(u32),
    Stale,
    Connected(DaemonFacts),
}

#[derive(Debug, Clone)]
pub struct DaemonFacts {
    pub pid: Option<u32>,
    pub executable: Option<PathBuf>,
    pub answer: DaemonAnswer,
}

#[derive(Debug, Clone)]
pub enum DaemonAnswer {
    Compatible {
        version: String,
        protocol: ProtocolVersion,
        runtime_ready: bool,
        test_runtime: bool,
        runtime_summary: String,
    },
    Incompatible(String),
    Unresponsive(String),
}

#[derive(Debug, Clone)]
pub struct Facts {
    pub cli_version: String,
    pub protocol: ProtocolVersion,
    pub arch: String,
    pub bin_dir: PathBuf,
    pub manifest: ManifestFacts,
    pub binaries: Vec<BinaryFacts>,
    pub others_on_path: Vec<PathBuf>,
    pub podman: PodmanFacts,
    pub cgroup: CgroupFacts,
    pub fuse: FuseFacts,
    pub storage: StorageFacts,
    pub images: Vec<ImageFacts>,
    pub socket_path: Option<PathBuf>,
    pub socket: SocketState,
}
