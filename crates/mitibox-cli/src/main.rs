mod development;
mod doctor;
mod error;
mod forge;
mod manager;
mod service_cmd;
mod shell_cmd;
mod snapshot_cmd;
mod storage;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Args, Parser, Subcommand, ValueEnum};
use mitibox_client::MitiBoxClient;
use mitibox_protocol::{
    CowMechanism, CreateEnvironmentRequest, DeclaredService, EnvironmentId, EnvironmentProfile,
    EnvironmentState, OperationId, ProjectId, ResourceProfile, RunGeneration, RustBuildBackend,
    RustCacheCleanupMode, RustCacheCleanupRequest, RustCacheCleanupResponse, RustCacheStatusReport,
    RustCacheStatusRequest, RustCacheStoreKind, RustCompilerCacheMode, RustDepBundleId,
    RustEnvironmentConfig, RustEnvironmentStatus, RustWarmBuildSettings, RustWarmSeedConfig,
    RustWarmSeedId, RustWarmSeedMode, RustWarmSeedOutcome, SnapshotDigest, SnapshotFormat,
    SnapshotId, SnapshotLimits, TrustBoundaryId,
};
use mitibox_runtime::rust_warm_seed::{
    build_forge_store_seed, build_forge_target_seed, verify_seed_source, RustWarmSeedManifest,
};
use mitibox_runtime::{
    build_rust_warm_seed, inspect_rust_warm_seed, list_rust_dep_bundles, list_rust_warm_seeds,
    pack_directory_snapshot, prepare_rust_dependency_bundle, probe_rust_image_toolchain,
    seed_rust_compiler_cache_in_podman, verify_rust_dep_bundle, verify_rust_warm_seed_integrity,
    BuildRustWarmSeedRequest, CacheNamespaceScope, CompilerCacheBackend, MediatedRustcCacheBackend,
    PinnedImageRef, PrepareRustDepsRequest, RustCacheStoreManager, RustDependencyPolicy,
    SeedRustCacheRequest,
};

use crate::doctor::DoctorArgs;
use crate::error::format_client_error;
use crate::forge::{ForgeAction, RustBackendArg};
use crate::service_cmd::{handle_service, print_service_list, ServiceAction};
use crate::shell_cmd::{handle_shell, resolve_generation, ShellAction};

#[derive(Debug, Parser)]
#[command(
    name = "mitibox",
    version,
    about = "Standalone CLI for local MitiBox Linux development environments",
    long_about = "Standalone CLI for MitiBox over a private local Unix socket.\n\n\
        Create isolated copies of a local project from immutable snapshots (never mounting your source tree),\n\
        run interactive container shells, and reach private internal loopback web services without opening\n\
        any host TCP listener or installing Kithyard.",
    after_help = "Examples:\n  \
        mitibox doctor\n  \
        mitibox daemon setup --bundle .\n  \
        mitibox daemon status\n  \
        mitibox status\n  \
        mitibox env create --from-dir ./examples/offline-node-web --name copy-a --service web:3000\n  \
        mitibox env start <env_id>\n  \
        mitibox shell open <env_id>\n  \
        mitibox service list <env_id>\n  \
        mitibox service http <env_id> --name web --path /\n  \
        mitibox service ws <env_id> --name web --path /ws --send hello\n  \
        mitibox cache status\n  \
        mitibox cache cleanup --mode inactive-over-budget --dry-run\n  \
        mitibox snapshot list\n  \
        mitibox snapshot cleanup --snapshot <snapshot_id> --dry-run\n  \
        mitibox env stop <env_id> && mitibox env delete <env_id> --confirm <env_id>"
)]
struct Cli {
    /// Private socket (default: $XDG_RUNTIME_DIR/mitibox/mitiboxd.sock).
    #[arg(long, global = true, env = "MITIBOX_SOCKET")]
    socket: Option<PathBuf>,

    /// Print machine-readable JSON for supported commands.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Negotiate with the local daemon and display health, version, and capabilities.
    Status,
    /// Check the installation and host prerequisites; works before the daemon starts.
    ///
    /// Installs, starts and repairs nothing. Exits 0 when MitiBox is ready or ready to start, and
    /// 3 when a step is required first.
    Doctor(DoctorArgs),
    /// Set up, update or control your MitiBox daemon.
    Daemon(manager::Args),
    /// Display supported and explicitly unsupported capabilities advertised by the daemon.
    Capabilities,
    /// Import, list and clean up immutable project snapshots.
    Snapshot {
        #[command(subcommand)]
        action: SnapshotAction,
    },
    /// Environment lifecycle operations (create, list, inspect, start, resume, stop, confirmed delete).
    Env {
        #[command(subcommand)]
        action: EnvAction,
    },
    /// Manage interactive container PTY shells (open, attach, resize, signal, detach, close).
    Shell {
        #[command(subcommand)]
        action: ShellAction,
    },
    /// Inspect and access private internal loopback services (no host TCP listeners).
    Service {
        #[command(subcommand)]
        action: ServiceAction,
    },
    /// Shorthand alias for `mitibox service list <env_id>`.
    Services {
        env_id: String,
        #[arg(long)]
        generation: Option<u64>,
    },
    /// Manage offline Rust dependencies, build seeds, and Forge tools.
    Rust {
        #[command(subcommand)]
        action: Box<RustAction>,
    },
    /// Inspect bounded Rust cache storage, limits, reuse, active pins, and run safe cleanup.
    Cache {
        #[command(subcommand)]
        action: CacheAction,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CacheStoreArg {
    Dependencies,
    CompilerCache,
    WarmSeeds,
}

impl From<CacheStoreArg> for RustCacheStoreKind {
    fn from(v: CacheStoreArg) -> Self {
        match v {
            CacheStoreArg::Dependencies => Self::Dependencies,
            CacheStoreArg::CompilerCache => Self::CompilerCache,
            CacheStoreArg::WarmSeeds => Self::WarmSeeds,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CacheCleanupModeArg {
    InactiveOverBudget,
    CorruptAndIncomplete,
    VersionMismatch,
    Targeted,
    AllInactive,
}

impl From<CacheCleanupModeArg> for RustCacheCleanupMode {
    fn from(v: CacheCleanupModeArg) -> Self {
        match v {
            CacheCleanupModeArg::InactiveOverBudget => Self::InactiveOverBudget,
            CacheCleanupModeArg::CorruptAndIncomplete => Self::CorruptAndIncomplete,
            CacheCleanupModeArg::VersionMismatch => Self::VersionMismatch,
            CacheCleanupModeArg::Targeted => Self::Targeted,
            CacheCleanupModeArg::AllInactive => Self::AllInactive,
        }
    }
}

#[derive(Debug, Subcommand)]
enum CacheAction {
    /// Inspect status, allocated vs logical bytes, limits, reuse, fallback reasons, and pins.
    Status {
        /// Optional store filter (`dependencies`, `compiler-cache`, `warm-seeds`).
        #[arg(long, value_enum)]
        store: Option<CacheStoreArg>,
        /// Optional project identifier filter.
        #[arg(long)]
        project: Option<String>,
        /// Inspect directly against `--state-dir` when `mitiboxd` is stopped (recovery mode).
        #[arg(long, default_value_t = false)]
        offline: bool,
        /// Private 0700 MitiBox state directory (used with `--offline`).
        #[arg(long, env = "MITIBOX_STATE_DIR")]
        state_dir: Option<PathBuf>,
    },
    /// Safely reclaim inactive, corrupt, incomplete, version-mismatched, or targeted cache entries.
    Cleanup {
        /// Cleanup policy mode.
        #[arg(long, value_enum, default_value_t = CacheCleanupModeArg::InactiveOverBudget)]
        mode: CacheCleanupModeArg,
        /// Optional store filter (`dependencies`, `compiler-cache`, `warm-seeds`).
        #[arg(long, value_enum)]
        store: Option<CacheStoreArg>,
        /// Optional project identifier filter.
        #[arg(long)]
        project: Option<String>,
        /// Optional exact opaque entry ID (`rdep_...`, `rseed_...`, `<ns_id>`, or `<ns_id>:<action>`).
        #[arg(long)]
        entry: Option<String>,
        /// Optional target allocated bytes to reclaim.
        #[arg(long)]
        target_free_bytes: Option<u64>,
        /// Compute the exact reclamation and pin-skip plan without deleting anything.
        #[arg(long, default_value_t = false)]
        dry_run: bool,
        /// Explicit idempotency operation ID for daemon cleanup calls.
        #[arg(long)]
        op_id: Option<String>,
        /// Run safe recovery cleanup directly against `--state-dir` when `mitiboxd` is stopped.
        #[arg(long, default_value_t = false)]
        offline: bool,
        /// Private 0700 MitiBox state directory (used with `--offline`).
        #[arg(long, env = "MITIBOX_STATE_DIR")]
        state_dir: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProfileArg {
    NodeShell,
    RustShell,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum WarmSeedModeArg {
    FallbackToPrivate,
    Require,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CowMechanismArg {
    Reflink,
    KernelOverlay,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RustSeedBackendArg {
    Cargo,
    Forge,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum IncrementalArg {
    On,
    Off,
}

impl From<IncrementalArg> for bool {
    fn from(value: IncrementalArg) -> Self {
        matches!(value, IncrementalArg::On)
    }
}

#[derive(Debug, Subcommand)]
enum RustSeedAction {
    /// Build and publish a trusted Cargo or Forge seed.
    Build {
        /// Compiler for the copy-on-write target.
        #[arg(long, value_enum, default_value_t = RustSeedBackendArg::Cargo)]
        rust_backend: RustSeedBackendArg,
        /// Override incremental compilation (default: Cargo profile).
        #[arg(long, value_enum)]
        incremental: Option<IncrementalArg>,
        /// Save a Forge unit store instead of a target. Omit --rust-backend
        /// and --incremental. Requires prepared Forge tools.
        #[arg(long, conflicts_with_all = ["rust_backend", "incremental"])]
        forge_store: bool,
        #[arg(long)]
        source: PathBuf,
        #[arg(long)]
        project: String,
        #[arg(long, default_value = "local-trusted")]
        trust_boundary: String,
        #[arg(long)]
        dep_bundle: String,
        #[arg(long)]
        image: String,
        #[arg(long)]
        base_rev: Option<String>,
        #[arg(long, default_value = "dev")]
        cargo_profile: String,
        #[arg(long = "feature")]
        features: Vec<String>,
        #[arg(long)]
        all_features: bool,
        #[arg(long)]
        no_default_features: bool,
        #[arg(long)]
        rustflags: Option<String>,
        #[arg(long = "build-env")]
        build_env: Vec<String>,
        #[arg(long)]
        target: Option<String>,
        #[arg(long, default_value_t = 1000)]
        cpu_millicores: u32,
        #[arg(long, default_value_t = 512)]
        memory_mib: u32,
        #[arg(long, default_value_t = 64)]
        pids_max: u32,
        #[arg(long, default_value_t = storage::SEED_DISK_MIB)]
        writable_disk_mib: u32,
        #[arg(long, env = "MITIBOX_STATE_DIR")]
        state_dir: Option<PathBuf>,
        #[arg(long, default_value = "podman")]
        podman_bin: PathBuf,
        #[arg(long, env = "MITIBOX_QUOTAFS_BIN")]
        quotafs_bin: Option<PathBuf>,
        /// Cargo subcommand args executed inside the seed container (default: `build --offline --locked`).
        #[arg(last = true)]
        cargo_args: Vec<String>,
    },
    /// List published Rust seeds.
    List {
        #[arg(long, env = "MITIBOX_STATE_DIR")]
        state_dir: Option<PathBuf>,
    },
    /// Inspect a Rust seed manifest.
    Inspect {
        #[arg(long)]
        seed: String,
        #[arg(long, env = "MITIBOX_STATE_DIR")]
        state_dir: Option<PathBuf>,
    },
    /// Check a Rust seed's integrity, permissions, and pinned inputs.
    Verify {
        #[arg(long)]
        seed: String,
        #[arg(long)]
        project: String,
        #[arg(long, default_value = "local-trusted")]
        trust_boundary: String,
        #[arg(long)]
        image: String,
        #[arg(long)]
        dep_bundle: String,
        /// Source directory to check against the seed's sanitized base.
        #[arg(long)]
        source: PathBuf,
        #[arg(long, env = "MITIBOX_STATE_DIR")]
        state_dir: Option<PathBuf>,
        #[arg(long, default_value = "podman")]
        podman_bin: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum RustAction {
    /// Check disk space and cache limits before a Rust build. Changes nothing.
    Preflight(storage::Plan),
    /// Prepare and verify Forge tools for a pinned Rust image.
    Forge {
        #[command(subcommand)]
        action: ForgeAction,
    },
    /// Manage immutable Cargo and Forge seeds.
    Seed {
        #[command(subcommand)]
        action: RustSeedAction,
    },
    /// Prepare an immutable, checksum-verified Rust dependency bundle on the trusted host path.
    Prepare {
        /// Path to the locked Rust project directory (must contain Cargo.toml and Cargo.lock).
        #[arg(long)]
        source: PathBuf,
        /// Authorized project identifier scoping this dependency bundle.
        #[arg(long)]
        project: String,
        /// Host-enforced trust boundary identifier.
        #[arg(long, default_value = "local-trusted")]
        trust_boundary: String,
        /// Digest-pinned Rust profile image reference (<repo>@sha256:<64 lowercase hex>).
        #[arg(long)]
        image: String,
        /// Private 0700 MitiBox state directory (defaults to $MITIBOX_STATE_DIR / $XDG_DATA_HOME/mitibox).
        #[arg(long, env = "MITIBOX_STATE_DIR")]
        state_dir: Option<PathBuf>,
        /// Target triple (defaults to the pinned image's primary installed target).
        #[arg(long)]
        target: Option<String>,
        /// Optional local Cargo registry mirror directory for offline preparation.
        #[arg(long)]
        local_registry: Option<PathBuf>,
        /// Explicitly allow network fetches during trusted host-side preparation (disabled by default).
        #[arg(long)]
        allow_network: bool,
        /// Path to podman binary used for offline image toolchain inspection.
        #[arg(long, default_value = "podman")]
        podman_bin: PathBuf,
        /// Optional explicit direct cargo binary path (defaults to rustc sysroot cargo).
        #[arg(long)]
        cargo_bin: Option<PathBuf>,
    },
    /// Verify an immutable Rust dependency bundle against host policy, image, toolchain, and Cargo.lock.
    Verify {
        /// Bundle ID (`rdep_...`) to verify.
        #[arg(long)]
        bundle: String,
        /// Project identifier expected to own the bundle.
        #[arg(long)]
        project: String,
        /// Trust boundary expected to own the bundle.
        #[arg(long, default_value = "local-trusted")]
        trust_boundary: String,
        /// Digest-pinned Rust profile image reference (<repo>@sha256:<64 lowercase hex>).
        #[arg(long)]
        image: String,
        /// Project source directory containing Cargo.lock.
        #[arg(long)]
        source: PathBuf,
        /// Private 0700 MitiBox state directory.
        #[arg(long, env = "MITIBOX_STATE_DIR")]
        state_dir: Option<PathBuf>,
        /// Path to podman binary used for offline image toolchain inspection.
        #[arg(long, default_value = "podman")]
        podman_bin: PathBuf,
    },
    /// List prepared immutable Rust dependency bundles in the local private store.
    List {
        /// Private 0700 MitiBox state directory.
        #[arg(long, env = "MITIBOX_STATE_DIR")]
        state_dir: Option<PathBuf>,
    },
    /// Seed a project's opt-in compiler cache namespace via a clean, capped offline Podman build.
    SeedCache {
        /// Path to the locked Rust project directory.
        #[arg(long)]
        source: PathBuf,
        /// Authorized project identifier scoping this cache namespace.
        #[arg(long)]
        project: String,
        /// Host-enforced trust boundary identifier.
        #[arg(long, default_value = "local-trusted")]
        trust_boundary: String,
        /// Prepared immutable Rust dependency bundle ID (`rdep_...`).
        #[arg(long)]
        rust_bundle: String,
        /// Digest-pinned Rust profile image reference (<repo>@sha256:<64 lowercase hex>).
        #[arg(long)]
        image: String,
        /// Private 0700 MitiBox state directory.
        #[arg(long, env = "MITIBOX_STATE_DIR")]
        state_dir: Option<PathBuf>,
        /// Path to podman binary used for the isolated producer build.
        #[arg(long, default_value = "podman")]
        podman_bin: PathBuf,
        /// CPU budget in millicores for the producer container.
        #[arg(long, default_value_t = 2000)]
        cpu_millicores: u32,
        /// Memory ceiling in MiB for the producer container.
        #[arg(long, default_value_t = 1024)]
        memory_mib: u32,
        /// PID ceiling for the producer container.
        #[arg(long, default_value_t = 128)]
        pids_max: u32,
        /// Human-readable label recorded in trusted producer provenance.
        #[arg(long, default_value = "cli-seed")]
        producer_label: String,
        /// Cargo subcommand args executed inside the seed container (default: `build --offline --locked`).
        #[arg(last = true)]
        cargo_args: Vec<String>,
    },
    /// Inspect logical and allocated storage usage for one project's compiler cache namespace.
    CacheStats {
        /// Authorized project identifier scoping this cache namespace.
        #[arg(long)]
        project: String,
        /// Host-enforced trust boundary identifier.
        #[arg(long, default_value = "local-trusted")]
        trust_boundary: String,
        /// Digest-pinned Rust profile image reference (<repo>@sha256:<64 lowercase hex>).
        #[arg(long)]
        image: String,
        /// Optional pinned target toolchain override (defaults to the image's active toolchain).
        #[arg(long)]
        toolchain: Option<String>,
        /// Private 0700 MitiBox state directory.
        #[arg(long, env = "MITIBOX_STATE_DIR")]
        state_dir: Option<PathBuf>,
        /// Path to podman binary used for offline image toolchain inspection.
        #[arg(long, default_value = "podman")]
        podman_bin: PathBuf,
    },
}

#[derive(Debug, Subcommand)]
enum SnapshotAction {
    /// Import a ustar archive or a directory with --from-dir.
    ///
    /// Never mounts host directories into the daemon or container.
    Import {
        path: PathBuf,
        /// Package a local directory into a bounded mitibox.snapshot.v1 ustar archive client-side.
        #[arg(long)]
        from_dir: bool,
        #[arg(long)]
        op_id: Option<String>,
    },
    /// List stored snapshots, their size and what protects them.
    List,
    /// Preview or delete selected snapshots. Cleanup is never automatic.
    ///
    /// For multiple IDs, repeat the flag: --snapshot ID1 --snapshot ID2.
    #[command(override_usage = "mitibox snapshot cleanup --snapshot <ID> --dry-run [OPTIONS]\n       mitibox snapshot cleanup --snapshot <ID> --confirm <VALUE> [OPTIONS]")]
    Cleanup(snapshot_cmd::CleanupArgs),
}

#[derive(Debug, Subcommand)]
enum EnvAction {
    /// List environments known to the daemon.
    List,
    /// Inspect one environment by opaque ID (state, generation, limits, shells, services, recovery).
    Inspect { env_id: String },
    /// Create a stopped environment from an imported snapshot ID or directly from a local snapshot path.
    ///
    /// Exactly one of --snapshot, --from-dir, or --from-archive must be supplied.
    /// Local directories are packed into an immutable snapshot client-side and never bind-mounted.
    Create(Box<EnvCreateArgs>),
    /// Start a stopped environment (advances its run generation).
    Start {
        env_id: String,
        #[arg(long)]
        op_id: Option<String>,
    },
    /// Resume a stopped environment at a new run generation (retains files; does not resurrect processes).
    Resume {
        env_id: String,
        #[arg(long)]
        op_id: Option<String>,
    },
    /// Stop a running environment (retains persistent files; invalidates active shells and service streams).
    Stop {
        env_id: String,
        #[arg(long)]
        generation: Option<u64>,
        #[arg(long)]
        op_id: Option<String>,
    },
    /// Permanently delete a stopped environment and its private storage (requires --confirm <env_id>).
    Delete {
        env_id: String,
        /// Must exactly match <env_id> to confirm irreversible removal of private environment storage.
        #[arg(long)]
        confirm: String,
        #[arg(long)]
        generation: Option<u64>,
        #[arg(long)]
        op_id: Option<String>,
    },
}

#[derive(Debug, Args)]
struct EnvCreateArgs {
    /// Existing daemon snapshot ID (snap_...).
    #[arg(
        long,
        conflicts_with_all = ["from_dir", "from_archive"],
        required_unless_present_any = ["from_dir", "from_archive"]
    )]
    snapshot: Option<String>,
    /// Pack and import a local project directory into an immutable snapshot before creating the env.
    #[arg(
        long,
        conflicts_with_all = ["snapshot", "from_archive"],
        required_unless_present_any = ["snapshot", "from_archive"]
    )]
    from_dir: Option<PathBuf>,
    /// Import a local mitibox.snapshot.v1 ustar archive before creating the env.
    #[arg(
        long,
        conflicts_with_all = ["snapshot", "from_dir"],
        required_unless_present_any = ["snapshot", "from_dir"]
    )]
    from_archive: Option<PathBuf>,
    #[arg(long)]
    name: Option<String>,
    /// Container profile (`node-shell` default, or opt-in `rust-shell`).
    #[arg(long, value_enum, default_value_t = ProfileArg::NodeShell)]
    profile: ProfileArg,
    /// Request trusted development for a project allowed by mitiboxd.
    #[arg(long, value_name = "PROJECT")]
    trusted_dev_project: Option<String>,
    /// Authorized project identifier (required for `--profile rust-shell`).
    #[arg(long)]
    project: Option<String>,
    /// Host-enforced trust boundary identifier (used with `--profile rust-shell`).
    #[arg(long, default_value = "local-trusted")]
    trust_boundary: String,
    /// Prepared immutable Rust dependency bundle ID (`rdep_...`).
    #[arg(long)]
    rust_bundle: Option<String>,
    /// Optional pinned Rust toolchain override checked against bundle and image.
    #[arg(long)]
    rust_toolchain: Option<String>,
    /// Optional pinned Rust target triple override checked against bundle and image.
    #[arg(long)]
    rust_target: Option<String>,
    /// Rust build backend (`rust-shell` only).
    #[arg(long, value_enum)]
    rust_backend: Option<RustBackendArg>,
    /// Use the Cargo-only compiler cache (disables incremental builds).
    #[arg(long, default_value_t = false)]
    rust_compiler_cache: bool,
    /// Cargo or Forge seed ID. Forge requires --trusted-dev-project.
    #[arg(long)]
    rust_warm_seed: Option<String>,
    /// Fallback or refuse mode when warm seed validation or CoW storage fails.
    #[arg(long, value_enum, default_value_t = WarmSeedModeArg::FallbackToPrivate)]
    rust_warm_seed_mode: WarmSeedModeArg,
    /// Optional expected base snapshot digest (`sha256:...`) verified against the warm seed.
    #[arg(long)]
    rust_base_digest: Option<String>,
    /// Optional expected base revision string verified against the warm seed.
    #[arg(long)]
    rust_base_rev: Option<String>,
    /// Optional Cargo profile verified against the warm seed (default `dev` when settings passed).
    #[arg(long)]
    rust_cargo_profile: Option<String>,
    /// Match the seed's incremental setting (default: Cargo profile).
    /// Requires --rust-warm-seed and --rust-target.
    #[arg(long, value_enum)]
    rust_incremental: Option<IncrementalArg>,
    /// Optional Cargo features verified against the warm seed (repeatable).
    #[arg(long = "rust-feature")]
    rust_features: Vec<String>,
    /// Verify `--all-features` against the warm seed.
    #[arg(long)]
    rust_all_features: bool,
    /// Verify `--no-default-features` against the warm seed.
    #[arg(long)]
    rust_no_default_features: bool,
    /// Optional RUSTFLAGS verified against the warm seed.
    #[arg(long)]
    rust_flags: Option<String>,
    /// Optional build environment `KEY=VALUE` verified against the warm seed (repeatable).
    #[arg(long = "rust-build-env")]
    rust_build_env: Vec<String>,
    /// Optional Cargo args verified against the warm seed (repeatable, matching `rust seed build -- ...`).
    #[arg(long = "rust-cargo-arg", allow_hyphen_values = true)]
    rust_cargo_args: Vec<String>,
    /// Require a specific copy-on-write mechanism for target seeds.
    #[arg(long, value_enum)]
    rust_require_cow: Option<CowMechanismArg>,
    /// Declare an internal loopback service port as `<name>:<port>` (repeatable).
    #[arg(long = "service")]
    services: Vec<String>,
    /// CPU budget in millicores (100..=16000).
    #[arg(long)]
    cpu_millicores: Option<u32>,
    /// Memory ceiling in MiB (64..=32768).
    #[arg(long)]
    memory_mib: Option<u32>,
    /// Maximum processes/threads (16..=4096).
    #[arg(long)]
    pids_max: Option<u32>,
    /// Total writable disk budget including persistent data in MiB (64..=65536).
    #[arg(long)]
    writable_disk_mib: Option<u32>,
    /// Maximum concurrent interactive shells (1..=16).
    #[arg(long)]
    max_shells: Option<u16>,
    /// Maximum concurrent private service streams (1..=64).
    #[arg(long)]
    max_service_streams: Option<u16>,
    #[arg(long)]
    op_id: Option<String>,
}

impl EnvCreateArgs {
    fn validate_rust_options(&self) -> Result<(), String> {
        self.validate_rust_backend()?;
        if self.rust_warm_seed.is_none()
            && (matches!(self.rust_warm_seed_mode, WarmSeedModeArg::Require)
                || self.rust_require_cow.is_some())
        {
            return Err("A required warm build or CoW mechanism needs --rust-warm-seed".into());
        }
        if let Some(incremental) = self.rust_incremental {
            if matches!(self.profile, ProfileArg::NodeShell) {
                return Err("--rust-incremental is only valid with --profile rust-shell".into());
            }
            if self.rust_warm_seed.is_none() || self.rust_target.is_none() {
                return Err(
                    "--rust-incremental requires --rust-warm-seed and --rust-target".into(),
                );
            }
            if bool::from(incremental) && self.rust_compiler_cache {
                return Err(
                    "--rust-incremental on cannot be used with --rust-compiler-cache".into(),
                );
            }
        }
        Ok(())
    }

    fn validate_rust_backend(&self) -> Result<(), String> {
        match (self.profile, self.rust_backend) {
            (_, None) | (ProfileArg::RustShell, Some(RustBackendArg::Cargo)) => Ok(()),
            (ProfileArg::NodeShell, Some(_)) => {
                Err("--rust-backend is only valid with --profile rust-shell".to_string())
            }
            (ProfileArg::RustShell, Some(RustBackendArg::Forge | RustBackendArg::ForgeOrCargo)) => {
                if self.rust_compiler_cache {
                    return Err("--rust-compiler-cache requires --rust-backend cargo".to_string());
                }
                if self.rust_warm_seed.is_some() {
                    if matches!(self.rust_backend, Some(RustBackendArg::ForgeOrCargo)) {
                        return Err(
                            "--rust-warm-seed requires --rust-backend cargo or forge".into()
                        );
                    }
                    if self.trusted_dev_project.is_none() {
                        return Err("Forge seed reuse requires --trusted-dev-project".into());
                    }
                }
                Ok(())
            }
        }
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli).await {
        Ok(code) => ExitCode::from(code.clamp(0, 255) as u8),
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(1)
        }
    }
}

fn resolve_socket(explicit: Option<PathBuf>) -> Result<PathBuf, String> {
    if let Some(p) = explicit {
        return Ok(p);
    }
    let runtime_dir = std::env::var_os("XDG_RUNTIME_DIR")
        .filter(|v| !v.is_empty())
        .ok_or_else(|| {
            "XDG_RUNTIME_DIR is not set; pass --socket <path> or set MITIBOX_SOCKET".to_string()
        })?;
    Ok(PathBuf::from(runtime_dir)
        .join("mitibox")
        .join("mitiboxd.sock"))
}

fn make_op_id(prefix: &str, explicit: Option<String>) -> Result<OperationId, String> {
    if let Some(raw) = explicit {
        return OperationId::parse(raw).map_err(|e| e.to_string());
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id();
    OperationId::parse(format!("op_{prefix}_{pid}_{nanos}")).map_err(|e| e.to_string())
}

fn parse_service_spec(spec: &str) -> Result<DeclaredService, String> {
    let (name, port_str) = spec
        .split_once(':')
        .ok_or_else(|| format!("invalid --service '{spec}': expected <name>:<port> (e.g., web:3000)"))?;
    let internal_port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in --service '{spec}': expected 1..=65535"))?;
    let svc = DeclaredService {
        name: name.to_string(),
        internal_port,
    };
    svc.validate().map_err(|e| e.to_string())?;
    Ok(svc)
}

async fn import_local_snapshot(
    client: &mut MitiBoxClient,
    path: &Path,
    from_dir: bool,
    op_id: Option<String>,
    socket_path: &Path,
) -> Result<mitibox_protocol::ImportSnapshotResponse, String> {
    let limits = client.server_hello().limits.snapshot.clone();
    let archive_bytes = if from_dir {
        let (bytes, _validated) = pack_directory_snapshot(path, &limits).map_err(|e| {
            format!(
                "failed to pack snapshot from directory {}: {e}\n\
                 hint: ensure the path is a readable directory with no escaping symlinks or special files",
                path.display()
            )
        })?;
        bytes
    } else {
        fs::read(path)
            .map_err(|e| format!("failed to read snapshot archive {}: {e}", path.display()))?
    };
    let operation_id = make_op_id("snap", op_id)?;
    client
        .import_snapshot(operation_id, SnapshotFormat::UstarV1, &archive_bytes)
        .await
        .map_err(|e| format_client_error(&e, socket_path))
}

fn default_state_dir() -> Result<PathBuf, String> {
    if let Some(data_home) = std::env::var_os("XDG_DATA_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(data_home).join("mitibox"));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(home).join(".local/share/mitibox"));
    }
    Err("neither XDG_DATA_HOME nor HOME is set; pass --state-dir <path>".to_string())
}

fn resolve_local_image_id(podman_bin: &std::path::Path, image: &PinnedImageRef) -> Result<String, String> {
    let out = std::process::Command::new(podman_bin)
        .args(["image", "inspect", "--format", "{{.Id}}", image.as_str()])
        .output()
        .map_err(|e| format!("failed to run '{}': {e}", podman_bin.display()))?;
    if out.status.success() {
        let id = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !id.is_empty() {
            return Ok(id);
        }
    }
    let list_out = std::process::Command::new(podman_bin)
        .args(["images", "--format", "json"])
        .output()
        .map_err(|e| format!("failed to run '{} images': {e}", podman_bin.display()))?;
    if !list_out.status.success() {
        return Err(format!(
            "failed to list local Podman images: {}",
            String::from_utf8_lossy(&list_out.stderr).trim()
        ));
    }
    let entries: Vec<serde_json::Value> = serde_json::from_slice(&list_out.stdout)
        .map_err(|e| format!("failed to parse podman images JSON: {e}"))?;
    for entry in entries {
        let Some(id) = entry.get("Id").and_then(serde_json::Value::as_str) else {
            continue;
        };
        let insp = std::process::Command::new(podman_bin)
            .args(["image", "inspect", "--format", "json", id])
            .output()
            .map_err(|e| format!("failed to inspect image: {e}"))?;
        if !insp.status.success() {
            continue;
        }
        if let Ok(arr) = serde_json::from_slice::<Vec<serde_json::Value>>(&insp.stdout) {
            if let Some(item) = arr.first() {
                let d_ok = item
                    .get("Digest")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|d| d == image.digest());
                let rd_ok = item
                    .get("RepoDigests")
                    .and_then(serde_json::Value::as_array)
                    .is_some_and(|rd| rd.iter().filter_map(serde_json::Value::as_str).any(|x| x == image.as_str()));
                if d_ok || rd_ok {
                    return Ok(id.to_string());
                }
            }
        }
    }
    Err(format!(
        "pinned image '{}' is not present in local Podman storage; silent pulls are disabled",
        image.as_str()
    ))
}

async fn run(cli: Cli) -> Result<i32, String> {
    if let Command::Daemon(args) = cli.command {
        return manager::run(args, cli.socket, cli.json).await;
    }
    if let Command::Doctor(args) = cli.command {
        return doctor::run(args, resolve_socket(cli.socket).ok(), cli.json).await;
    }
    if let Command::Rust { action } = cli.command {
        if let RustAction::Preflight(plan) = *action {
            return storage::run(plan, resolve_socket(cli.socket)?, cli.json).await;
        }
        return run_rust_local_command(*action, cli.json).map(|()| 0);
    }
    if let Command::Cache { ref action } = cli.command {
        let is_offline = match action {
            CacheAction::Status { offline, .. } => *offline,
            CacheAction::Cleanup { offline, .. } => *offline,
        };
        if is_offline {
            if let Command::Cache { action } = cli.command {
                return run_cache_offline_command(action, cli.json).map(|()| 0);
            }
        }
    }
    if let Command::Env {
        action: EnvAction::Create(args),
    } = &cli.command
    {
        args.validate_rust_options()?;
    }
    if let Command::Snapshot {
        action: SnapshotAction::Cleanup(args),
    } = cli.command
    {
        let socket_path = resolve_socket(cli.socket)?;
        return snapshot_cmd::cleanup(args, &socket_path, cli.json)
            .await
            .map(|()| 0);
    }
    let socket_path = resolve_socket(cli.socket)?;
    let mut client = MitiBoxClient::connect(&socket_path)
        .await
        .map_err(|e| format_client_error(&e, &socket_path))?;

    match cli.command {
        Command::Status => {
            let status = client
                .status()
                .await
                .map_err(|e| format_client_error(&e, &socket_path))?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&status).map_err(|e| e.to_string())?
                );
            } else {
                println!("protocol:     {}", status.protocol_version);
                println!("daemon:       {}", status.daemon_version);
                println!(
                    "runtime:      {} (ready={}, test_runtime={})",
                    status.runtime.summary, status.runtime.ready, status.runtime.is_test_runtime
                );
                println!(
                    "environments: {} total ({} running)",
                    status.environment_count, status.running_environment_count
                );
                println!("snapshots:    {}", status.snapshot_count);
                let supported: Vec<String> = status
                    .capabilities
                    .supported
                    .iter()
                    .map(ToString::to_string)
                    .collect();
                println!("supported:    {}", supported.join(", "));
                if !status.capabilities.unsupported.is_empty() {
                    println!("unsupported:");
                    for u in &status.capabilities.unsupported {
                        println!("  - {}: {}", u.capability, u.reason);
                    }
                }
            }
            Ok(0)
        }
        Command::Capabilities => {
            let caps = client.capabilities().clone();
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&caps).map_err(|e| e.to_string())?
                );
            } else {
                println!("supported:");
                for c in &caps.supported {
                    println!("  - {c}");
                }
                println!("unsupported:");
                for u in &caps.unsupported {
                    println!("  - {}: {}", u.capability, u.reason);
                }
            }
            Ok(0)
        }
        Command::Snapshot {
            action:
                SnapshotAction::Import {
                    path,
                    from_dir,
                    op_id,
                },
        } => {
            let resp =
                import_local_snapshot(&mut client, &path, from_dir, op_id, &socket_path).await?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                );
            } else {
                println!(
                    "snapshot={} digest={} entries={} bytes={} replayed={}",
                    resp.snapshot.snapshot_id,
                    resp.snapshot.digest,
                    resp.snapshot.entry_count,
                    resp.snapshot.archive_bytes,
                    resp.replayed
                );
            }
            Ok(0)
        }
        Command::Snapshot {
            action: SnapshotAction::List,
        } => {
            snapshot_cmd::list(&mut client, cli.json, &socket_path).await?;
            Ok(0)
        }
        Command::Snapshot {
            action: SnapshotAction::Cleanup(_),
        } => unreachable!("handled before daemon connect"),
        Command::Env { action } => match action {
            EnvAction::List => {
                let envs = client
                    .list_environments()
                    .await
                    .map_err(|e| format_client_error(&e, &socket_path))?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&envs).map_err(|e| e.to_string())?
                    );
                } else if envs.is_empty() {
                    println!("(no environments)");
                } else {
                    for env in envs {
                        println!(
                            "{}  name={}  state={:?}  gen={}  snapshot={}",
                            env.env_id,
                            env.name.as_deref().unwrap_or("-"),
                            env.state,
                            env.run_generation,
                            env.snapshot_id
                        );
                    }
                }
                Ok(0)
            }
            EnvAction::Inspect { env_id } => {
                let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
                let detail = client
                    .inspect_environment(env_id)
                    .await
                    .map_err(|e| format_client_error(&e, &socket_path))?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&detail).map_err(|e| e.to_string())?
                    );
                } else {
                    println!("env_id:     {}", detail.env_id);
                    println!("name:       {}", detail.name.as_deref().unwrap_or("-"));
                    println!("profile:    {:?}", detail.profile);
                    match &detail.state {
                        EnvironmentState::Uncertain { reason } => {
                            println!("state:      Uncertain");
                            println!("recovery:   {reason}");
                        }
                        EnvironmentState::Failed { reason } => {
                            println!("state:      Failed");
                            println!("reason:     {reason}");
                        }
                        other => {
                            println!("state:      {other:?}");
                        }
                    }
                    println!("generation: {}", detail.run_generation);
                    println!("snapshot:   {} ({})", detail.snapshot_id, detail.snapshot_digest);
                    println!(
                        "resources:  cpu={}m mem={}MiB pids={} disk={}MiB max_shells={} max_streams={} net={:?}",
                        detail.resources.cpu_millicores,
                        detail.resources.memory_mib,
                        detail.resources.pids_max,
                        detail.resources.writable_disk_mib,
                        detail.resources.max_shells,
                        detail.resources.max_service_streams,
                        detail.resources.network,
                    );
                    development::print_development(&detail);
                    println!("shells:     {} active shell(s)", detail.active_shells);
                    println!(
                        "streams:    {} active service stream(s)",
                        detail.active_service_streams
                    );
                    if !detail.declared_services.is_empty() {
                        let list: Vec<String> = detail
                            .declared_services
                            .iter()
                            .map(|s| format!("{}:{}", s.name, s.internal_port))
                            .collect();
                        println!("services:   {}", list.join(", "));
                    }
                    if let Some(ref rust) = detail.rust {
                        if let Some(backend) = rust.backend.as_deref() {
                            forge::print_backend_report(backend);
                        }
                        let dr = &rust.dependency_reuse;
                        let cc = &rust.compiler_cache;
                        println!(
                            "deps:       bundle={} project={} boundary={} reused={} (registry={}, git={}) fetched={} unpacked_in_guest={} immutable_bytes={} ro_verified={}",
                            dr.bundle_id,
                            dr.project_id,
                            dr.trust_boundary,
                            dr.reused_crates,
                            dr.registry_crates,
                            dr.git_crates,
                            dr.fetched_crates,
                            dr.unpacked_in_guest,
                            dr.immutable_store_bytes,
                            dr.immutable_mount_verified
                        );
                        let bypass_suffix = if cc.bypass_reasons.is_empty() {
                            String::new()
                        } else {
                            let pairs: Vec<String> = cc
                                .bypass_reasons
                                .iter()
                                .map(|(k, v)| format!("{k}={v}"))
                                .collect();
                            format!(" bypass_reasons={{{}}}", pairs.join(","))
                        };
                        println!(
                            "compiler:   enabled={} backend={} hits={} misses={} bypasses={} rejected={} restore_bytes={} restore_us={} compiled_fresh={} target_fresh={}{}",
                            cc.enabled,
                            cc.backend.as_deref().unwrap_or("none"),
                            cc.hits,
                            cc.misses,
                            cc.bypasses,
                            cc.rejected_restores,
                            cc.restore_bytes,
                            cc.restore_duration_us,
                            cc.compiled_fresh,
                            cc.target_fresh,
                            bypass_suffix
                        );
                        println!(
                            "paths:      workspace={} cargo_home={} target={} deps={} config={} rustup={}",
                            rust.internal_paths.workspace_dir,
                            rust.internal_paths.cargo_home,
                            rust.internal_paths.target_dir,
                            rust.internal_paths.deps_dir,
                            rust.internal_paths.cargo_config_path,
                            rust.internal_paths.rustup_home
                        );
                        print_warm_seed(rust);
                        if let Some(ws) = rust
                            .warm_seed
                            .as_ref()
                            .filter(|ws| ws.cow_mechanism.is_some())
                        {
                            println!(
                                "warm_diff:  unchanged={} modified={} added={} deleted={}\nseed_disk:  {} B on {}; private target verified={}",
                                ws.unchanged_files,
                                ws.modified_files,
                                ws.added_files,
                                ws.deleted_files,
                                ws.seed_allocated_bytes,
                                ws.backing_filesystem,
                                ws.private_target_verified
                            );
                        }
                    }
                }
                Ok(0)
            }
            EnvAction::Create(args) => {
                let EnvCreateArgs {
                    snapshot,
                    from_dir,
                    from_archive,
                    name,
                    trusted_dev_project,
                    profile,
                    project,
                    trust_boundary,
                    rust_bundle,
                    rust_toolchain,
                    rust_target,
                    rust_backend,
                    rust_compiler_cache,
                    rust_warm_seed,
                    rust_warm_seed_mode,
                    rust_base_digest,
                    rust_base_rev,
                    rust_cargo_profile,
                    rust_incremental,
                    rust_features,
                    rust_all_features,
                    rust_no_default_features,
                    rust_flags,
                    rust_build_env,
                    rust_cargo_args,
                    rust_require_cow,
                    services,
                    cpu_millicores,
                    memory_mib,
                    pids_max,
                    writable_disk_mib,
                    max_shells,
                    max_service_streams,
                    op_id,
                } = *args;
                let trusted_project = trusted_dev_project.map(ProjectId::parse)
                    .transpose().map_err(|e| e.to_string())?;
                if let Some(id) = &trusted_project {
                    if project.as_deref().is_some_and(|p| p != id.as_str()) {
                        return Err("--project and --trusted-dev-project must match".to_string());
                    }
                    let cap = mitibox_protocol::Capability::TrustedDevelopmentV1;
                    if !cap.is_defined_in(client.server_hello().negotiated_version)
                        || (op_id.is_none() && !client.capabilities().supports(cap))
                    {
                        return Err(client.capabilities().unsupported_reason(cap)
                            .unwrap_or("this daemon does not support trusted development").to_string());
                    }
                }
                let snapshot_id = if let Some(raw_snap) = snapshot {
                    SnapshotId::parse(raw_snap).map_err(|e| e.to_string())?
                } else if let Some(dir_path) = from_dir {
                    let snap_op = op_id.as_ref().map(|o| format!("{o}_snap"));
                    let imported = import_local_snapshot(
                        &mut client,
                        &dir_path,
                        true,
                        snap_op,
                        &socket_path,
                    )
                    .await?;
                    imported.snapshot.snapshot_id
                } else if let Some(archive_path) = from_archive {
                    let snap_op = op_id.as_ref().map(|o| format!("{o}_snap"));
                    let imported = import_local_snapshot(
                        &mut client,
                        &archive_path,
                        false,
                        snap_op,
                        &socket_path,
                    )
                    .await?;
                    imported.snapshot.snapshot_id
                } else {
                    return Err(
                        "specify one of --snapshot <snap_id>, --from-dir <dir>, or --from-archive <file>"
                            .to_string(),
                    );
                };

                let operation_id = make_op_id("create", op_id)?;
                let declared_services = services
                    .iter()
                    .map(|s| parse_service_spec(s))
                    .collect::<Result<Vec<_>, _>>()?;
                let mut resources = ResourceProfile::default();
                if let Some(v) = cpu_millicores {
                    resources.cpu_millicores = v;
                }
                if let Some(v) = memory_mib {
                    resources.memory_mib = v;
                }
                if let Some(v) = pids_max {
                    resources.pids_max = v;
                }
                if let Some(v) = writable_disk_mib {
                    resources.writable_disk_mib = v;
                }
                if let Some(v) = max_shells {
                    resources.max_shells = v;
                }
                if let Some(v) = max_service_streams {
                    resources.max_service_streams = v;
                }
                let (env_profile, rust_cfg) = match profile {
                    ProfileArg::NodeShell => {
                        if rust_compiler_cache {
                            return Err(
                                "--rust-compiler-cache is only valid with --profile rust-shell"
                                    .to_string(),
                            );
                        }
                        if rust_warm_seed.is_some() {
                            return Err(
                                "--rust-warm-seed is only valid with --profile rust-shell"
                                    .to_string(),
                            );
                        }
                        (EnvironmentProfile::NodeShell, None)
                    }
                    ProfileArg::RustShell => {
                        let raw_project = project.ok_or_else(|| {
                            "--project <id> is required when --profile rust-shell".to_string()
                        })?;
                        let project_id = ProjectId::parse(raw_project).map_err(|e| e.to_string())?;
                        let boundary =
                            TrustBoundaryId::parse(trust_boundary).map_err(|e| e.to_string())?;
                        let dep_bundle_id = match rust_bundle {
                            Some(raw) => {
                                Some(RustDepBundleId::parse(raw).map_err(|e| e.to_string())?)
                            }
                            None => None,
                        };
                        let compiler_cache = if rust_compiler_cache {
                            RustCompilerCacheMode::ReadOnly
                        } else {
                            RustCompilerCacheMode::Off
                        };
                        let warm_seed = match rust_warm_seed {
                            Some(raw_seed) => {
                                let seed_id =
                                    RustWarmSeedId::parse(raw_seed).map_err(|e| e.to_string())?;
                                let mode = match rust_warm_seed_mode {
                                    WarmSeedModeArg::FallbackToPrivate => {
                                        RustWarmSeedMode::FallbackToPrivate
                                    }
                                    WarmSeedModeArg::Require => RustWarmSeedMode::Require,
                                };
                                let expected_base_snapshot_digest = match rust_base_digest {
                                    Some(raw) => Some(
                                        SnapshotDigest::parse(raw).map_err(|e| e.to_string())?,
                                    ),
                                    None => None,
                                };
                                let require_cow_mechanism = rust_require_cow.map(|c| match c {
                                    CowMechanismArg::Reflink => CowMechanism::Reflink,
                                    CowMechanismArg::KernelOverlay => CowMechanism::KernelOverlay,
                                });
                                let has_settings = rust_cargo_profile.is_some()
                                    || rust_incremental.is_some()
                                    || !rust_features.is_empty()
                                    || rust_all_features
                                    || rust_no_default_features
                                    || rust_flags.is_some()
                                    || !rust_build_env.is_empty()
                                    || !rust_cargo_args.is_empty();
                                let build_settings = if has_settings {
                                    let target = rust_target.clone().ok_or_else(|| {
                                        "--rust-target is required when specifying warm-seed build settings flags"
                                            .to_string()
                                    })?;
                                    let mut settings =
                                        RustWarmBuildSettings::default_for_target(target);
                                    if let Some(p) = rust_cargo_profile {
                                        settings.cargo_profile = p;
                                    }
                                    settings.incremental = rust_incremental.map(bool::from);
                                    settings.features = rust_features;
                                    settings.all_features = rust_all_features;
                                    settings.no_default_features = rust_no_default_features;
                                    settings.rustflags = rust_flags;
                                    settings.build_env = parse_build_env_pairs(&rust_build_env)?;
                                    settings.cargo_args = rust_cargo_args;
                                    settings.validate().map_err(|e| e.to_string())?;
                                    Some(settings)
                                } else {
                                    None
                                };
                                Some(Box::new(RustWarmSeedConfig {
                                    seed_id,
                                    mode,
                                    expected_base_snapshot_digest,
                                    expected_base_revision: rust_base_rev,
                                    build_settings,
                                    require_cow_mechanism,
                                }))
                            }
                            None => None,
                        };
                        (
                            EnvironmentProfile::RustShell,
                            Some(RustEnvironmentConfig {
                                project_id,
                                trust_boundary: boundary,
                                dep_bundle_id,
                                toolchain: rust_toolchain,
                                target: rust_target,
                                backend: rust_backend.map_or(RustBuildBackend::Cargo, Into::into),
                                compiler_cache,
                                warm_seed,
                            }),
                        )
                    }
                };
                let create = CreateEnvironmentRequest {
                    operation_id,
                    snapshot_id,
                    name,
                    resources,
                    declared_services,
                    profile: env_profile,
                    rust: rust_cfg,
                };
                let resp = match trusted_project {
                    Some(project) => client.create_development_environment(create, project).await,
                    None => client.create_environment(create).await,
                }.map_err(|e| format_client_error(&e, &socket_path))?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "created env_id={} state={:?} snapshot={} replayed={}",
                        resp.environment.env_id,
                        resp.environment.state,
                        resp.environment.snapshot_id,
                        resp.replayed
                    );
                    if let Some(rust) = &resp.environment.rust {
                        print_warm_seed(rust);
                        if let Some(report) =
                            rust.backend.as_deref().filter(|r| !r.requested.is_cargo())
                        {
                            forge::print_backend_report(report);
                        }
                    }
                    development::print_requested_development(&resp.environment);
                }
                Ok(0)
            }
            EnvAction::Start { env_id, op_id } => {
                let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
                let operation_id = make_op_id("start", op_id)?;
                let resp = client
                    .start_environment(operation_id, env_id)
                    .await
                    .map_err(|e| format_client_error(&e, &socket_path))?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "started env_id={} generation={} replayed={}",
                        resp.environment.env_id, resp.environment.run_generation, resp.replayed
                    );
                    development::print_requested_development(&resp.environment);
                }
                Ok(0)
            }
            EnvAction::Resume { env_id, op_id } => {
                let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
                let operation_id = make_op_id("resume", op_id)?;
                let resp = client
                    .resume_environment(operation_id, env_id)
                    .await
                    .map_err(|e| format_client_error(&e, &socket_path))?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "resumed env_id={} generation={} replayed={}",
                        resp.environment.env_id, resp.environment.run_generation, resp.replayed
                    );
                    development::print_requested_development(&resp.environment);
                }
                Ok(0)
            }
            EnvAction::Stop {
                env_id,
                generation,
                op_id,
            } => {
                let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
                let operation_id = make_op_id("stop", op_id)?;
                let resp = client
                    .stop_environment(operation_id, env_id, generation.map(RunGeneration::new))
                    .await
                    .map_err(|e| format_client_error(&e, &socket_path))?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "stopped env_id={} generation={} replayed={}",
                        resp.environment.env_id, resp.environment.run_generation, resp.replayed
                    );
                }
                Ok(0)
            }
            EnvAction::Delete {
                env_id,
                confirm,
                generation,
                op_id,
            } => {
                let parsed_env_id = EnvironmentId::parse(&env_id).map_err(|e| e.to_string())?;
                if confirm != env_id {
                    return Err(format!(
                        "deletion confirmation mismatch: --confirm '{confirm}' does not match target '{env_id}'\n\
                         hint: re-run with `mitibox env delete {env_id} --confirm {env_id}` to permanently delete its private storage"
                    ));
                }
                let confirm_env_id = EnvironmentId::parse(confirm).map_err(|e| e.to_string())?;
                let operation_id = make_op_id("delete", op_id)?;
                let resp = client
                    .delete_environment(
                        operation_id,
                        parsed_env_id,
                        confirm_env_id,
                        generation.map(RunGeneration::new),
                    )
                    .await
                    .map_err(|e| format_client_error(&e, &socket_path))?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "deleted env_id={} replayed={}",
                        resp.env_id, resp.replayed
                    );
                }
                Ok(0)
            }
        },
        Command::Shell { action } => {
            handle_shell(&mut client, action, cli.json, &socket_path).await
        }
        Command::Service { action } => {
            handle_service(&mut client, action, cli.json, &socket_path).await?;
            Ok(0)
        }
        Command::Services { env_id, generation } => {
            let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
            let run_gen = resolve_generation(&mut client, &env_id, generation, &socket_path).await?;
            let services = client
                .list_services(env_id, run_gen)
                .await
                .map_err(|e| format_client_error(&e, &socket_path))?;
            print_service_list(&services, cli.json)?;
            Ok(0)
        }
        Command::Rust { .. } => unreachable!("handled before daemon connect"),
        Command::Doctor(_) | Command::Daemon(_) => unreachable!("handled before daemon connect"),
        Command::Cache { action } => match action {
            CacheAction::Status {
                store,
                project,
                offline: _,
                state_dir: _,
            } => {
                let project_id = match project {
                    Some(p) => Some(ProjectId::parse(p).map_err(|e| e.to_string())?),
                    None => None,
                };
                let report = client
                    .rust_cache_status(RustCacheStatusRequest {
                        store: store.map(Into::into),
                        project_id,
                        ..Default::default()
                    })
                    .await
                    .map_err(|e| format_client_error(&e, &socket_path))?;
                print_cache_status(&report, cli.json)?;
                Ok(0)
            }
            CacheAction::Cleanup {
                mode,
                store,
                project,
                entry,
                target_free_bytes,
                dry_run,
                op_id,
                offline: _,
                state_dir: _,
            } => {
                let project_id = match project {
                    Some(p) => Some(ProjectId::parse(p).map_err(|e| e.to_string())?),
                    None => None,
                };
                let operation_id = make_op_id("cache_cleanup", op_id)?;
                let req = RustCacheCleanupRequest {
                    operation_id,
                    mode: mode.into(),
                    store: store.map(Into::into),
                    project_id,
                    entry_id: entry,
                    target_free_bytes,
                    dry_run,
                };
                req.validate().map_err(|e| e.to_string())?;
                let resp = client
                    .rust_cache_cleanup(req)
                    .await
                    .map_err(|e| format_client_error(&e, &socket_path))?;
                print_cache_cleanup(&resp, cli.json)?;
                Ok(0)
            }
        },
    }
}

fn run_cache_offline_command(action: CacheAction, json_output: bool) -> Result<(), String> {
    match action {
        CacheAction::Status {
            store,
            project,
            offline: _,
            state_dir,
        } => {
            let state_dir = match state_dir {
                Some(p) => p,
                None => default_state_dir()?,
            };
            let project_id = match project {
                Some(p) => Some(ProjectId::parse(p).map_err(|e| e.to_string())?),
                None => None,
            };
            let mgr = RustCacheStoreManager::open_with_persisted_budgets(&state_dir)
                .map_err(|e| e.to_string())?;
            let report = mgr
                .status(
                    &RustCacheStatusRequest {
                        store: store.map(Into::into),
                        project_id,
                        ..Default::default()
                    },
                    &[],
                    None,
                )
                .map_err(|e| e.to_string())?;
            print_cache_status(&report, json_output)
        }
        CacheAction::Cleanup {
            mode,
            store,
            project,
            entry,
            target_free_bytes,
            dry_run,
            op_id,
            offline: _,
            state_dir,
        } => {
            let state_dir = match state_dir {
                Some(p) => p,
                None => default_state_dir()?,
            };
            let project_id = match project {
                Some(p) => Some(ProjectId::parse(p).map_err(|e| e.to_string())?),
                None => None,
            };
            let operation_id = make_op_id("cache_cleanup_offline", op_id)?;
            let req = RustCacheCleanupRequest {
                operation_id,
                mode: mode.into(),
                store: store.map(Into::into),
                project_id,
                entry_id: entry,
                target_free_bytes,
                dry_run,
            };
            req.validate().map_err(|e| e.to_string())?;
            let mgr = RustCacheStoreManager::open_with_persisted_budgets(&state_dir)
                .map_err(|e| e.to_string())?;
            let resp = mgr.cleanup(&req, &[]).map_err(|e| e.to_string())?;
            print_cache_cleanup(&resp, json_output)
        }
    }
}

fn cli_store_name(store: RustCacheStoreKind) -> &'static str {
    match store {
        RustCacheStoreKind::Dependencies => "dependencies",
        RustCacheStoreKind::CompilerCache => "compiler-cache",
        RustCacheStoreKind::WarmSeeds => "warm-seeds",
    }
}

fn cli_cleanup_mode_name(mode: RustCacheCleanupMode) -> &'static str {
    match mode {
        RustCacheCleanupMode::InactiveOverBudget => "inactive-over-budget",
        RustCacheCleanupMode::CorruptAndIncomplete => "corrupt-and-incomplete",
        RustCacheCleanupMode::VersionMismatch => "version-mismatch",
        RustCacheCleanupMode::Targeted => "targeted",
        RustCacheCleanupMode::AllInactive => "all-inactive",
    }
}

fn print_cache_status(report: &RustCacheStatusReport, json_output: bool) -> Result<(), String> {
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(report).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!("governance_version: {}", report.governance_schema_version);
    println!("filesystem:         {}", report.backing_filesystem);
    println!("accounting:         {}", report.shared_block_accounting_model);
    println!(
        "totals:             allocated={} B  logical={} B  reserved={} B  reclaimable={} B  pinned={} B",
        report.total_allocated_bytes,
        report.total_logical_bytes,
        report.total_reserved_bytes,
        report.reclaimable_allocated_bytes,
        report.pinned_allocated_bytes
    );
    println!(
        "limits:             global={:?} B  default_per_project={:?} B",
        report.limits.global_max_bytes, report.limits.default_per_project_max_bytes
    );
    let modes: Vec<&'static str> = report
        .supported_cleanup_modes
        .iter()
        .copied()
        .map(cli_cleanup_mode_name)
        .collect();
    println!("cleanup_modes:      {}", modes.join(", "));
    let r = &report.reuse_summary;
    println!(
        "reuse:              dep_envs={}  compiler_envs={} (hits={} misses={} bypasses={} rejected={} restore={}B)  warm_cloned={} warm_fallback={}  budget_refusals={} budget_bypasses={}",
        r.dep_bundles_reused_envs,
        r.compiler_cache_enabled_envs,
        r.compiler_cache_hits,
        r.compiler_cache_misses,
        r.compiler_cache_bypasses,
        r.compiler_cache_rejected_restores,
        r.compiler_cache_restore_bytes,
        r.warm_seed_cloned_envs,
        r.warm_seed_fallback_envs,
        r.budget_refusals,
        r.budget_bypasses
    );
    if !r.bypass_reasons.is_empty() {
        println!("bypass_reasons:     {:?}", r.bypass_reasons);
    }
    if !r.fallback_reasons.is_empty() {
        println!("fallback_reasons:   {:?}", r.fallback_reasons);
    }
    if report.details_truncated {
        println!(
            "details_truncated:  true (omitted_projects={} omitted_reservations={}; pass --store/--project to narrow)",
            report.omitted_project_count, report.omitted_reservation_count
        );
    }
    for st in &report.stores {
        println!(
            "store {}: v{} enabled={} allocated={}B logical={}B reserved={}B reclaimable={}B pinned={}B entries={} (pinned={} corrupt={} version_mismatch={} incomplete={})",
            cli_store_name(st.store),
            st.schema_version,
            st.enabled,
            st.allocated_bytes,
            st.logical_bytes,
            st.reserved_bytes,
            st.reclaimable_allocated_bytes,
            st.pinned_allocated_bytes,
            st.entry_count,
            st.pinned_entry_count,
            st.corrupt_entry_count,
            st.version_mismatch_count,
            st.incomplete_write_count
        );
        for e in &st.entries {
            println!(
                "  - {}  project={}  health={}  alloc={}B  logical={}B  pinned={}  pins=[{}]",
                e.entry_id,
                e.project_id
                    .as_ref()
                    .map(ProjectId::as_str)
                    .unwrap_or("-"),
                e.health,
                e.allocated_bytes,
                e.logical_bytes,
                e.pinned,
                e.pin_reasons.join(", ")
            );
        }
        if st.entries_truncated {
            println!(
                "  ... ({} additional entry(ies) omitted to fit response frame)",
                st.omitted_entry_count
            );
        }
    }
    if !report.projects.is_empty() {
        println!("projects:");
        for p in &report.projects {
            println!(
                "  - {}  budget={:?}B  allocated={}B  logical={}B  reserved={}B  reclaimable={}B  pinned={}B  entries={}",
                p.project_id,
                p.budget_bytes,
                p.allocated_bytes,
                p.logical_bytes,
                p.reserved_bytes,
                p.reclaimable_allocated_bytes,
                p.pinned_allocated_bytes,
                p.entry_count
            );
        }
    }
    Ok(())
}

fn print_cache_cleanup(resp: &RustCacheCleanupResponse, json_output: bool) -> Result<(), String> {
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(resp).map_err(|e| e.to_string())?
        );
        return Ok(());
    }
    println!(
        "cleanup:            mode={} dry_run={} replayed={} within_budget={}",
        cli_cleanup_mode_name(resp.mode),
        resp.dry_run,
        resp.replayed,
        resp.within_budget
    );
    let reclaimed_total = resp
        .reclaimed_entry_count
        .max(resp.reclaimed_entries.len() as u32);
    println!(
        "reclaimed:          entries={} allocated={}B logical={}B incomplete_writes={} orphan_blobs={}",
        reclaimed_total,
        resp.reclaimed_allocated_bytes,
        resp.reclaimed_logical_bytes,
        resp.reclaimed_incomplete_writes,
        resp.reclaimed_orphan_blobs
    );
    println!("remaining_alloc:    {} B", resp.remaining_allocated_bytes);
    let skipped_total = resp
        .skipped_pinned_count
        .max(resp.skipped_pinned_entries.len() as u32);
    if skipped_total > 0 {
        println!("skipped_pinned:     {skipped_total}");
        for s in &resp.skipped_pinned_entries {
            println!(
                "  - {} {} ({}B): {}",
                cli_store_name(s.store),
                s.entry_id,
                s.allocated_bytes,
                s.pin_reasons.join(", ")
            );
        }
    }
    if resp.details_truncated {
        println!("details_truncated:  true (some entry rows omitted to fit response frame)");
    }
    if let Some(ref reason) = resp.refusal_reason {
        println!("refusal_reason:     {reason}");
    }
    Ok(())
}

fn incremental_name(incremental: Option<bool>) -> &'static str {
    match incremental {
        Some(true) => "on",
        Some(false) => "off",
        None => "Cargo profile",
    }
}

fn seed_kind(manifest: &RustWarmSeedManifest) -> &'static str {
    if manifest.forge.is_some() {
        "Forge store"
    } else if manifest.forge_target.is_some() {
        "Forge target"
    } else {
        "Cargo target"
    }
}

fn print_warm_seed(rust: &RustEnvironmentStatus) {
    let Some(ws) = &rust.warm_seed else {
        return;
    };
    let restore = ws.restore_us.map_or_else(
        || "not measured".to_owned(), |us| format!("{:.3} ms", us as f64 / 1000.0),
    );
    if ws.outcome == RustWarmSeedOutcome::FallbackPrivate {
        println!(
            "warm_seed:  rejected {}; private build",
            ws.seed_id
        );
        if let Some(detail) = ws
            .fallback_detail
            .as_deref()
            .or(ws.fallback_reason.as_deref())
        {
            println!("warm_reason: {detail}");
        }
        println!("warm_stats: restore={restore}; incremental={}", incremental_name(ws.incremental));
        return;
    }

    let is_forge = rust
        .backend
        .as_ref()
        .is_some_and(|report| report.active == RustBuildBackend::Forge);
    let kind = match (is_forge, ws.cow_mechanism) {
        (true, Some(_)) => "Forge target",
        (true, None) => "Forge store",
        (false, _) => "Cargo target",
    };
    let storage = match ws.cow_mechanism {
        Some(CowMechanism::Reflink) => "reflink",
        Some(CowMechanism::KernelOverlay) => "overlay",
        None => "private copy",
    };
    println!("warm_seed:  hit {} ({kind}, {storage})", ws.seed_id);
    let allocation = if ws.cow_mechanism.is_some() {
        "private delta"
    } else {
        "private copy"
    };
    println!(
        "warm_stats: restore={restore}; {allocation}={} B; incremental={}",
        ws.clone_initial_allocated_bytes,
        incremental_name(ws.incremental),
    );
}

fn parse_build_env_pairs(pairs: &[String]) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    for item in pairs {
        let (k, v) = item
            .split_once('=')
            .ok_or_else(|| format!("invalid build env '{item}': expected KEY=VALUE"))?;
        map.insert(k.to_string(), v.to_string());
    }
    Ok(map)
}

fn run_rust_local_command(action: RustAction, json_output: bool) -> Result<(), String> {
    match action {
        RustAction::Preflight(_) => unreachable!("handled by the daemon"),
        RustAction::Forge { action } => forge::run(action, json_output),
        RustAction::Seed { action } => match action {
            RustSeedAction::Build {
                rust_backend,
                incremental,
                forge_store,
                source,
                project,
                trust_boundary,
                dep_bundle,
                image,
                base_rev,
                cargo_profile,
                features,
                all_features,
                no_default_features,
                rustflags,
                build_env,
                target,
                cpu_millicores,
                memory_mib,
                pids_max,
                writable_disk_mib,
                state_dir,
                podman_bin,
                quotafs_bin,
                cargo_args,
            } => {
                let state_dir = match state_dir {
                    Some(p) => p,
                    None => default_state_dir()?,
                };
                let project_id = ProjectId::parse(project).map_err(|e| e.to_string())?;
                let boundary =
                    TrustBoundaryId::parse(trust_boundary).map_err(|e| e.to_string())?;
                let dep_bundle_id =
                    RustDepBundleId::parse(dep_bundle).map_err(|e| e.to_string())?;
                let pinned_image = PinnedImageRef::parse(image).map_err(|e| e.to_string())?;
                if forge_store || matches!(rust_backend, RustSeedBackendArg::Forge) {
                    doctor::require_local_podman(&podman_bin)?;
                }
                let build = match (forge_store, rust_backend) {
                    (true, _) => build_forge_store_seed,
                    (false, RustSeedBackendArg::Forge) => build_forge_target_seed,
                    (false, RustSeedBackendArg::Cargo) => build_rust_warm_seed,
                };
                let image_id = resolve_local_image_id(&podman_bin, &pinned_image)?;
                let image_tc = probe_rust_image_toolchain(&podman_bin, &image_id)
                    .map_err(|e| e.to_string())?;
                let selected_target = match target {
                    Some(t) => t,
                    None => image_tc.default_target().map_err(|e| e.to_string())?.to_string(),
                };
                let mut build_settings = RustWarmBuildSettings::default_for_target(selected_target);
                build_settings.cargo_profile = cargo_profile;
                build_settings.incremental = incremental.map(bool::from);
                build_settings.features = features;
                build_settings.all_features = all_features;
                build_settings.no_default_features = no_default_features;
                build_settings.rustflags = rustflags;
                build_settings.build_env = parse_build_env_pairs(&build_env)?;
                build_settings.cargo_args = cargo_args;
                let policy = RustDependencyPolicy::with_allowed_projects(
                    boundary.clone(),
                    [project_id.clone()],
                );
                let resources = ResourceProfile {
                    cpu_millicores,
                    memory_mib,
                    pids_max,
                    writable_disk_mib,
                    ..ResourceProfile::default()
                };
                let built = build(&BuildRustWarmSeedRequest {
                    state_dir,
                    base_source_dir: source,
                    project_id,
                    trust_boundary: boundary,
                    policy,
                    trusted_producer: true,
                    dep_bundle_id,
                    image: pinned_image,
                    base_revision: base_rev,
                    build_settings,
                    resources,
                    snapshot_limits: SnapshotLimits::default(),
                    podman_bin,
                    quotafs_bin,
                })
                .map_err(|e| e.to_string())?;

                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "manifest": built.manifest,
                            "reused_existing": built.reused_existing,
                            "build_report": built.build_report,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else {
                    println!("seed_id:        {}", built.manifest.seed_id);
                    println!("kind:           {}", seed_kind(&built.manifest));
                    println!(
                        "incremental:    {}",
                        incremental_name(built.manifest.build_settings.incremental_override())
                    );
                    println!("project:        {}", built.manifest.project_id);
                    println!("trust_boundary: {}", built.manifest.trust_boundary);
                    println!("base_digest:    {}", built.manifest.base_snapshot_digest);
                    println!(
                        "base_revision:  {}",
                        built.manifest.base_revision.as_deref().unwrap_or("-")
                    );
                    println!("dep_bundle:     {}", built.manifest.dep_bundle_id);
                    println!("toolchain:      {}", built.manifest.toolchain.toolchain);
                    println!("logical_bytes:  {}", built.manifest.total_bytes);
                    println!("alloc_bytes:    {}", built.manifest.allocated_bytes);
                    println!("files:          {}", built.manifest.total_files);
                    println!("reused:         {}", built.reused_existing);
                }
                Ok(())
            }
            RustSeedAction::List { state_dir } => {
                let state_dir = match state_dir {
                    Some(p) => p,
                    None => default_state_dir()?,
                };
                let seeds = list_rust_warm_seeds(&state_dir).map_err(|e| e.to_string())?;
                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&seeds).map_err(|e| e.to_string())?
                    );
                } else if seeds.is_empty() {
                    println!("(no published Rust seeds)");
                } else {
                    for s in seeds {
                        println!(
                            "{}  {}  incremental={}\n  project={}  boundary={}  base={}\n  toolchain={}  alloc={}B",
                            s.seed_id,
                            seed_kind(&s),
                            incremental_name(s.build_settings.incremental_override()),
                            s.project_id,
                            s.trust_boundary,
                            s.base_revision.as_deref().unwrap_or("-"),
                            s.toolchain.toolchain,
                            s.allocated_bytes
                        );
                    }
                }
                Ok(())
            }
            RustSeedAction::Inspect { seed, state_dir } => {
                let state_dir = match state_dir {
                    Some(p) => p,
                    None => default_state_dir()?,
                };
                let seed_id = RustWarmSeedId::parse(seed).map_err(|e| e.to_string())?;
                let manifest =
                    inspect_rust_warm_seed(&state_dir, &seed_id).map_err(|e| e.to_string())?;
                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())?
                    );
                } else {
                    println!("seed_id:        {}", manifest.seed_id);
                    println!("kind:           {}", seed_kind(&manifest));
                    println!(
                        "incremental:    {}",
                        incremental_name(manifest.build_settings.incremental_override())
                    );
                    println!("schema_version: {}", manifest.schema_version);
                    println!("project:        {}", manifest.project_id);
                    println!("trust_boundary: {}", manifest.trust_boundary);
                    println!("trusted_origin: {}", manifest.trusted_origin);
                    println!("base_digest:    {}", manifest.base_snapshot_digest);
                    println!(
                        "base_revision:  {}",
                        manifest.base_revision.as_deref().unwrap_or("-")
                    );
                    println!("dep_bundle:     {}", manifest.dep_bundle_id);
                    println!("toolchain:      {}", manifest.toolchain.toolchain);
                    println!("target:         {}", manifest.toolchain.target);
                    println!("tree_sha256:    {}", manifest.tree_sha256);
                    println!("logical_bytes:  {}", manifest.total_bytes);
                    println!("alloc_bytes:    {}", manifest.allocated_bytes);
                }
                Ok(())
            }
            RustSeedAction::Verify {
                seed,
                project,
                trust_boundary,
                image,
                dep_bundle,
                source,
                state_dir,
                podman_bin,
            } => {
                let state_dir = match state_dir {
                    Some(p) => p,
                    None => default_state_dir()?,
                };
                let seed_id = RustWarmSeedId::parse(seed).map_err(|e| e.to_string())?;
                let project_id = ProjectId::parse(project).map_err(|e| e.to_string())?;
                let boundary =
                    TrustBoundaryId::parse(trust_boundary).map_err(|e| e.to_string())?;
                let dep_bundle_id =
                    RustDepBundleId::parse(dep_bundle).map_err(|e| e.to_string())?;
                let pinned_image = PinnedImageRef::parse(image).map_err(|e| e.to_string())?;
                let (_, manifest) = verify_rust_warm_seed_integrity(&state_dir, &seed_id)
                    .map_err(|e| e.to_string())?;
                if manifest.project_id != project_id || manifest.trust_boundary != boundary {
                    return Err(
                        "warm seed is not authorized for this project or trust boundary"
                            .to_string(),
                    );
                }
                if manifest.image_digest != pinned_image.digest() {
                    return Err("warm seed image digest mismatch".to_string());
                }
                if manifest.dep_bundle_id != dep_bundle_id {
                    return Err("warm seed dependency bundle mismatch".to_string());
                }
                verify_seed_source(&source, &manifest).map_err(|e| e.to_string())?;
                let forge_pin = manifest
                    .forge
                    .as_deref()
                    .or(manifest.forge_target.as_deref());
                if let Some(expected) = forge_pin {
                    doctor::require_local_podman(&podman_bin)?;
                    let actual = mitibox_runtime::rust_forge::verify_for_image(
                        &state_dir,
                        &podman_bin,
                        &pinned_image,
                    )
                    .map_err(|e| format!("could not verify Forge tools: {e}"))?;
                    if &actual != expected {
                        return Err("warm seed Forge pin mismatch".to_string());
                    }
                } else {
                    let image_id = resolve_local_image_id(&podman_bin, &pinned_image)?;
                    let image_tc = probe_rust_image_toolchain(&podman_bin, &image_id)
                        .and_then(|tc| tc.to_record(Some(&manifest.toolchain.target)))
                        .map_err(|e| e.to_string())?;
                    if manifest.toolchain != image_tc {
                        return Err("warm seed toolchain mismatch".to_string());
                    }
                }
                if json_output {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&serde_json::json!({
                            "verified": true,
                            "seed_id": manifest.seed_id,
                            "tree_sha256": manifest.tree_sha256,
                            "allocated_bytes": manifest.allocated_bytes,
                        }))
                        .map_err(|e| e.to_string())?
                    );
                } else {
                    println!("verified:       true");
                    println!("seed_id:        {}", manifest.seed_id);
                    println!("tree_sha256:    {}", manifest.tree_sha256);
                    println!("alloc_bytes:    {}", manifest.allocated_bytes);
                }
                Ok(())
            }
        },
        RustAction::Prepare {
            source,
            project,
            trust_boundary,
            image,
            state_dir,
            target,
            local_registry,
            allow_network,
            podman_bin,
            cargo_bin,
        } => {
            let state_dir = match state_dir {
                Some(p) => p,
                None => default_state_dir()?,
            };
            let project_id = ProjectId::parse(project).map_err(|e| e.to_string())?;
            let boundary = TrustBoundaryId::parse(trust_boundary).map_err(|e| e.to_string())?;
            let pinned_image = PinnedImageRef::parse(image).map_err(|e| e.to_string())?;
            let image_id = resolve_local_image_id(&podman_bin, &pinned_image)?;
            let image_tc =
                probe_rust_image_toolchain(&podman_bin, &image_id).map_err(|e| e.to_string())?;
            let expected_toolchain = image_tc
                .to_record(target.as_deref())
                .map_err(|e| e.to_string())?;

            let prepared = prepare_rust_dependency_bundle(&PrepareRustDepsRequest {
                state_dir,
                source_dir: source,
                project_id,
                trust_boundary: boundary,
                image: pinned_image,
                expected_toolchain,
                local_registry_dir: local_registry,
                allow_network,
                cargo_bin,
                git_bin: None,
            })
            .map_err(|e| e.to_string())?;

            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&serde_json::json!({
                        "manifest": prepared.manifest,
                        "reused_existing": prepared.reused_existing,
                    }))
                    .map_err(|e| e.to_string())?
                );
            } else {
                println!("bundle_id:      {}", prepared.manifest.bundle_id);
                println!("project:        {}", prepared.manifest.project_id);
                println!("trust_boundary: {}", prepared.manifest.trust_boundary);
                println!("image_digest:   {}", prepared.manifest.image_digest);
                println!("toolchain:      {}", prepared.manifest.toolchain.toolchain);
                println!("target:         {}", prepared.manifest.toolchain.target);
                println!("lockfile:       {}", prepared.manifest.lockfile_sha256);
                println!("crates:         {}", prepared.manifest.sources.len());
                println!("tree_sha256:    {}", prepared.manifest.tree_sha256);
                println!("reused:         {}", prepared.reused_existing);
            }
            Ok(())
        }
        RustAction::Verify {
            bundle,
            project,
            trust_boundary,
            image,
            source,
            state_dir,
            podman_bin,
        } => {
            let state_dir = match state_dir {
                Some(p) => p,
                None => default_state_dir()?,
            };
            let bundle_id = RustDepBundleId::parse(bundle).map_err(|e| e.to_string())?;
            let project_id = ProjectId::parse(project).map_err(|e| e.to_string())?;
            let boundary = TrustBoundaryId::parse(trust_boundary).map_err(|e| e.to_string())?;
            let pinned_image = PinnedImageRef::parse(image).map_err(|e| e.to_string())?;
            let image_id = resolve_local_image_id(&podman_bin, &pinned_image)?;
            let image_tc =
                probe_rust_image_toolchain(&podman_bin, &image_id).map_err(|e| e.to_string())?;
            let lockfile = fs::read_to_string(source.join("Cargo.lock"))
                .map_err(|e| format!("failed to read Cargo.lock: {e}"))?;
            let policy =
                RustDependencyPolicy::with_allowed_projects(boundary.clone(), [project_id.clone()]);
            let verified = verify_rust_dep_bundle(
                &state_dir,
                &policy,
                pinned_image.digest(),
                &image_tc,
                &RustEnvironmentConfig {
                    project_id,
                    trust_boundary: boundary,
                    dep_bundle_id: Some(bundle_id),
                    toolchain: None,
                    target: None,
                    backend: RustBuildBackend::Cargo,
                    compiler_cache: RustCompilerCacheMode::Off,
                    warm_seed: None,
                },
                &lockfile,
            )
            .map_err(|e| e.to_string())?;

            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&verified.reuse_report)
                        .map_err(|e| e.to_string())?
                );
            } else {
                let r = &verified.reuse_report;
                println!("verified:       true");
                println!("bundle_id:      {}", r.bundle_id);
                println!("project:        {}", r.project_id);
                println!("trust_boundary: {}", r.trust_boundary);
                println!("toolchain:      {}", r.toolchain);
                println!("target:         {}", r.target);
                println!(
                    "crates:         {} (registry={}, git={})",
                    r.total_vendored_crates, r.registry_crates, r.git_crates
                );
                println!("bytes:          {}", r.immutable_store_bytes);
            }
            Ok(())
        }
        RustAction::List { state_dir } => {
            let state_dir = match state_dir {
                Some(p) => p,
                None => default_state_dir()?,
            };
            let bundles = list_rust_dep_bundles(&state_dir).map_err(|e| e.to_string())?;
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&bundles).map_err(|e| e.to_string())?
                );
            } else if bundles.is_empty() {
                println!("(no prepared Rust dependency bundles)");
            } else {
                for b in bundles {
                    println!(
                        "{}  project={}  boundary={}  toolchain={}  target={}  crates={}  bytes={}",
                        b.bundle_id,
                        b.project_id,
                        b.trust_boundary,
                        b.toolchain.toolchain,
                        b.toolchain.target,
                        b.sources.len(),
                        b.total_bytes
                    );
                }
            }
            Ok(())
        }
        RustAction::SeedCache {
            source,
            project,
            trust_boundary,
            rust_bundle,
            image,
            state_dir,
            podman_bin,
            cpu_millicores,
            memory_mib,
            pids_max,
            producer_label,
            cargo_args,
        } => {
            let state_dir = match state_dir {
                Some(p) => p,
                None => default_state_dir()?,
            };
            let project_id = ProjectId::parse(project).map_err(|e| e.to_string())?;
            let boundary = TrustBoundaryId::parse(trust_boundary).map_err(|e| e.to_string())?;
            let dep_bundle_id = RustDepBundleId::parse(rust_bundle).map_err(|e| e.to_string())?;
            let pinned_image = PinnedImageRef::parse(image).map_err(|e| e.to_string())?;
            let image_id = resolve_local_image_id(&podman_bin, &pinned_image)?;
            let image_tc =
                probe_rust_image_toolchain(&podman_bin, &image_id).map_err(|e| e.to_string())?;
            let policy =
                RustDependencyPolicy::with_allowed_projects(boundary.clone(), [project_id.clone()]);
            let report = seed_rust_compiler_cache_in_podman(&SeedRustCacheRequest {
                state_dir,
                source_dir: source,
                project_id,
                trust_boundary: boundary,
                dep_bundle_id,
                image: pinned_image,
                resolved_image_id: image_id,
                toolchain: image_tc,
                policy,
                podman_bin,
                cargo_args,
                cpu_millicores,
                memory_mib,
                pids_max,
                producer_label,
            })
            .map_err(|e| e.to_string())?;
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
                );
            } else {
                println!("namespace_id:    {}", report.namespace_id);
                println!("backend:         {}", report.stats.backend);
                println!("duration_ms:     {}", report.duration_ms);
                println!("manifests:       {}", report.stats.manifest_count);
                println!("actions:         {}", report.stats.action_count);
                println!("blobs:           {}", report.stats.blob_count);
                println!("logical_bytes:   {}", report.stats.logical_bytes);
                println!("allocated_bytes: {}", report.stats.allocated_bytes);
                println!(
                    "compiler:        hits={} misses={} bypasses={} rejected={} restore_bytes={} restore_us={}",
                    report.compiler_report.hits,
                    report.compiler_report.misses,
                    report.compiler_report.bypasses,
                    report.compiler_report.rejected_restores,
                    report.compiler_report.restore_bytes,
                    report.compiler_report.restore_duration_us,
                );
            }
            Ok(())
        }
        RustAction::CacheStats {
            project,
            trust_boundary,
            image,
            toolchain,
            state_dir,
            podman_bin,
        } => {
            let state_dir = match state_dir {
                Some(p) => p,
                None => default_state_dir()?,
            };
            let project_id = ProjectId::parse(project).map_err(|e| e.to_string())?;
            let boundary = TrustBoundaryId::parse(trust_boundary).map_err(|e| e.to_string())?;
            let pinned_image = PinnedImageRef::parse(image).map_err(|e| e.to_string())?;
            let tc = match toolchain {
                Some(t) => t,
                None => {
                    let image_id = resolve_local_image_id(&podman_bin, &pinned_image)?;
                    probe_rust_image_toolchain(&podman_bin, &image_id)
                        .map_err(|e| e.to_string())?
                        .toolchain
                }
            };
            let backend = MediatedRustcCacheBackend::open_for_state_dir(&state_dir)
                .map_err(|e| e.to_string())?;
            let scope = CacheNamespaceScope::new(boundary, project_id, pinned_image.digest(), tc);
            let stats = backend.namespace_stats(&scope).map_err(|e| e.to_string())?;
            if json_output {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&stats).map_err(|e| e.to_string())?
                );
            } else {
                println!("namespace_id:    {}", stats.namespace_id);
                println!("backend:         {}", stats.backend);
                println!("schema_version:  {}", stats.schema_version);
                println!("project:         {}", stats.project_id);
                println!("trust_boundary:  {}", stats.trust_boundary);
                println!("toolchain:       {}", stats.toolchain);
                println!("manifests:       {}", stats.manifest_count);
                println!("actions:         {}", stats.action_count);
                println!("blobs:           {}", stats.blob_count);
                println!("logical_bytes:   {}", stats.logical_bytes);
                println!("allocated_bytes: {}", stats.allocated_bytes);
            }
            Ok(())
        }
    }
}
