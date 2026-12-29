use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Parser, ValueEnum};
use mitibox_daemon::{default_socket_path, DaemonConfig, HostCapacityLimits, MitiBoxDaemon};
use mitibox_protocol::{ProjectId, RustCacheBudgetConfig, RustCacheStoreKind, TrustBoundaryId};
use mitibox_runtime::{
    FakeRuntime, PinnedImageRef, PodmanRuntime, PodmanRuntimeConfig, RuntimeAdapter,
    RustDependencyPolicy, RustProfileConfig,
};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum RustStoreArg {
    Dependencies,
    CompilerCache,
    WarmSeeds,
}

impl From<RustStoreArg> for RustCacheStoreKind {
    fn from(v: RustStoreArg) -> Self {
        match v {
            RustStoreArg::Dependencies => Self::Dependencies,
            RustStoreArg::CompilerCache => Self::CompilerCache,
            RustStoreArg::WarmSeeds => Self::WarmSeeds,
        }
    }
}

#[derive(Debug, Parser)]
#[command(
    name = "mitiboxd",
    version,
    about = "MitiBox local Unix-socket daemon (no TCP listener)"
)]
struct Cli {
    /// Path to the private Unix domain socket (defaults to $XDG_RUNTIME_DIR/mitibox/mitiboxd.sock).
    #[arg(long, env = "MITIBOX_SOCKET")]
    socket: Option<PathBuf>,

    /// Run using the in-memory fake runtime (Podman not required).
    #[arg(long)]
    fake_runtime: bool,

    /// Pinned approved OCI image reference (<repo>@sha256:<64 hex>) for rootless Podman.
    #[arg(long, env = "MITIBOX_IMAGE")]
    image: Option<String>,

    /// Private 0700 state directory for durable daemon state, snapshots, and environment storage
    /// (defaults to $XDG_DATA_HOME/mitibox or $HOME/.local/share/mitibox in Podman mode).
    #[arg(long, env = "MITIBOX_STATE_DIR")]
    state_dir: Option<PathBuf>,

    /// Path to the mitibox-quotafs helper binary (optional; auto-discovered next to mitiboxd).
    #[arg(long, env = "MITIBOX_QUOTAFS_BIN")]
    quotafs_bin: Option<PathBuf>,

    /// Path to the podman binary for rootless Podman mode.
    #[arg(long, env = "MITIBOX_PODMAN_BIN", default_value = "podman")]
    podman_bin: PathBuf,

    /// Allow trusted development for this project (repeat for each project).
    #[arg(long = "trusted-dev-project")]
    trusted_dev_projects: Vec<String>,

    /// Opt-in digest-pinned offline Rust profile image (<repo>@sha256:<64 hex>).
    #[arg(long, env = "MITIBOX_RUST_IMAGE")]
    rust_image: Option<String>,

    /// Host-enforced trust boundary scoping private Rust dependency bundles.
    #[arg(long, env = "MITIBOX_RUST_TRUST_BOUNDARY", default_value = "local-trusted")]
    rust_trust_boundary: String,

    /// Authorized project ID allowed to consume this daemon's Rust dependency store (repeatable).
    #[arg(long = "rust-allow-project")]
    rust_allow_projects: Vec<String>,

    /// Opt-in host-mediated read-only Rust compiler result cache (requires --rust-image).
    #[arg(long, env = "MITIBOX_RUST_COMPILER_CACHE", default_value_t = false)]
    rust_compiler_cache: bool,

    /// Maximum total allocated MiB across all three Rust cache stores combined.
    #[arg(long, env = "MITIBOX_RUST_CACHE_MAX_MIB")]
    rust_cache_max_mib: Option<u64>,

    /// Maximum total allocated bytes across all three Rust cache stores (overrides --rust-cache-max-mib).
    #[arg(long)]
    rust_cache_max_bytes: Option<u64>,

    /// Default per-project Rust cache ceiling in MiB across all three stores.
    #[arg(long, env = "MITIBOX_RUST_CACHE_PROJECT_MAX_MIB")]
    rust_cache_project_max_mib: Option<u64>,

    /// Default per-project Rust cache ceiling in bytes (overrides --rust-cache-project-max-mib).
    #[arg(long)]
    rust_cache_project_max_bytes: Option<u64>,

    /// Override one project's cache ceiling in bytes. Repeat for other projects.
    #[arg(long, value_name = "PROJECT=BYTES", value_parser = project_budget, requires = "rust_image", conflicts_with = "fake_runtime")]
    rust_cache_project: Vec<(ProjectId, u64)>,

    /// Optional per-store cap in MiB for the Rust dependency bundle store.
    #[arg(long)]
    rust_deps_max_mib: Option<u64>,

    /// Optional per-store cap in MiB for the Rust compiler cache store.
    #[arg(long)]
    rust_compiler_cache_max_mib: Option<u64>,

    /// Optional per-store cap in MiB for the Rust warm seed store.
    #[arg(long)]
    rust_warm_seeds_max_mib: Option<u64>,

    /// Explicitly disable one or more Rust cache stores (`dependencies`, `compiler-cache`, `warm-seeds`).
    #[arg(long = "rust-disable-store", value_enum)]
    rust_disable_stores: Vec<RustStoreArg>,

    /// Maximum concurrently reserved environments on this host.
    #[arg(long)]
    max_running_envs: Option<u32>,

    /// Maximum total reserved CPU in millicores.
    #[arg(long)]
    max_total_cpu_millicores: Option<u64>,

    /// Maximum total reserved memory in MiB.
    #[arg(long)]
    max_total_memory_mib: Option<u64>,

    /// Maximum total reserved PIDs budget.
    #[arg(long)]
    max_total_pids: Option<u64>,

    /// Maximum total reserved writable disk budget in MiB.
    #[arg(long)]
    max_total_writable_disk_mib: Option<u64>,
}

fn project_budget(raw: &str) -> Result<(ProjectId, u64), String> {
    let (project, bytes) = raw.split_once('=').ok_or("expected PROJECT=BYTES")?;
    Ok((
        ProjectId::parse(project).map_err(|e| e.to_string())?,
        bytes.parse().map_err(|_| "expected a nonnegative byte count")?,
    ))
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

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    let socket_path = match cli.socket {
        Some(path) => path,
        None => match default_socket_path() {
            Ok(path) => path,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(2);
            }
        },
    };

    let (runtime, mode_label, state_dir_for_daemon): (
        Arc<dyn RuntimeAdapter>,
        &'static str,
        Option<PathBuf>,
    ) = if cli.fake_runtime {
        if !cli.trusted_dev_projects.is_empty() {
            eprintln!("error: --trusted-dev-project requires rootless Podman");
            return ExitCode::from(2);
        }
        (
            Arc::new(FakeRuntime::default_fake()),
            "fake-runtime",
            cli.state_dir.clone(),
        )
    } else {
        let Some(raw_image) = cli.image else {
            eprintln!(
                "error: --image <repo>@sha256:<64-hex> (or MITIBOX_IMAGE) is required for rootless Podman mode; \
                 pass --fake-runtime to run against the in-memory fake runtime"
            );
            return ExitCode::from(2);
        };
        let pinned_image = match PinnedImageRef::parse(raw_image) {
            Ok(img) => img,
            Err(err) => {
                eprintln!("error: {err}");
                return ExitCode::from(2);
            }
        };
        let state_dir = match cli.state_dir {
            Some(p) => p,
            None => match default_state_dir() {
                Ok(p) => p,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::from(2);
                }
            },
        };
        let mut cfg = PodmanRuntimeConfig::new(&state_dir, pinned_image);
        for raw in cli.trusted_dev_projects {
            match ProjectId::parse(raw) {
                Ok(project) => { cfg.trusted_dev_projects.insert(project); }
                Err(err) => {
                    eprintln!("error: invalid --trusted-dev-project: {err}");
                    return ExitCode::from(2);
                }
            }
        }
        cfg.podman_bin = cli.podman_bin;
        cfg.quotafs_bin = cli.quotafs_bin;
        let mut cache_budgets = RustCacheBudgetConfig::default();
        if let Some(mib) = cli.rust_cache_max_mib {
            cache_budgets.global_max_bytes = Some(mib.saturating_mul(1024 * 1024));
        }
        if let Some(bytes) = cli.rust_cache_max_bytes {
            cache_budgets.global_max_bytes = Some(bytes);
        }
        if let Some(mib) = cli.rust_cache_project_max_mib {
            cache_budgets.default_per_project_max_bytes = Some(mib.saturating_mul(1024 * 1024));
        }
        if let Some(bytes) = cli.rust_cache_project_max_bytes {
            cache_budgets.default_per_project_max_bytes = Some(bytes);
        }
        for (project, bytes) in cli.rust_cache_project {
            if cache_budgets.per_project_max_bytes.insert(project.clone(), bytes).is_some() {
                eprintln!("error: duplicate --rust-cache-project for {project}");
                return ExitCode::from(2);
            }
        }
        if let Some(mib) = cli.rust_deps_max_mib {
            cache_budgets
                .per_store_max_bytes
                .insert(RustCacheStoreKind::Dependencies, mib.saturating_mul(1024 * 1024));
        }
        if let Some(mib) = cli.rust_compiler_cache_max_mib {
            cache_budgets.per_store_max_bytes.insert(
                RustCacheStoreKind::CompilerCache,
                mib.saturating_mul(1024 * 1024),
            );
        }
        if let Some(mib) = cli.rust_warm_seeds_max_mib {
            cache_budgets
                .per_store_max_bytes
                .insert(RustCacheStoreKind::WarmSeeds, mib.saturating_mul(1024 * 1024));
        }
        for s in cli.rust_disable_stores {
            cache_budgets.disabled_stores.insert(s.into());
        }
        cfg.cache_budgets = cache_budgets;
        if let Some(raw_rust_image) = cli.rust_image {
            let rust_image = match PinnedImageRef::parse(raw_rust_image) {
                Ok(img) => img,
                Err(err) => {
                    eprintln!("error: {err}");
                    return ExitCode::from(2);
                }
            };
            let boundary = match TrustBoundaryId::parse(cli.rust_trust_boundary) {
                Ok(b) => b,
                Err(err) => {
                    eprintln!("error: invalid --rust-trust-boundary: {err}");
                    return ExitCode::from(2);
                }
            };
            let mut allowed_projects = Vec::with_capacity(cli.rust_allow_projects.len());
            for raw_proj in cli.rust_allow_projects {
                match ProjectId::parse(raw_proj) {
                    Ok(p) => allowed_projects.push(p),
                    Err(err) => {
                        eprintln!("error: invalid --rust-allow-project: {err}");
                        return ExitCode::from(2);
                    }
                }
            }
            let policy = RustDependencyPolicy::with_allowed_projects(boundary, allowed_projects);
            cfg.rust_profile = Some(RustProfileConfig {
                image: rust_image,
                policy,
                compiler_cache_enabled: cli.rust_compiler_cache,
            });
        } else if cli.rust_compiler_cache {
            eprintln!(
                "error: --rust-compiler-cache requires --rust-image <repo>@sha256:<64-hex>"
            );
            return ExitCode::from(2);
        }
        match PodmanRuntime::new(cfg) {
            Ok(rt) => (Arc::new(rt), "rootless-podman", Some(state_dir)),
            Err(err) => {
                eprintln!("error: rootless Podman preflight failed (no host fallback): {err}");
                return ExitCode::from(2);
            }
        }
    };

    let mut host_capacity = HostCapacityLimits::default();
    if let Some(v) = cli.max_running_envs {
        host_capacity.max_running_environments = v;
    }
    if let Some(v) = cli.max_total_cpu_millicores {
        host_capacity.max_total_cpu_millicores = v;
    }
    if let Some(v) = cli.max_total_memory_mib {
        host_capacity.max_total_memory_mib = v;
    }
    if let Some(v) = cli.max_total_pids {
        host_capacity.max_total_pids = v;
    }
    if let Some(v) = cli.max_total_writable_disk_mib {
        host_capacity.max_total_writable_disk_mib = v;
    }

    let mut daemon_cfg = DaemonConfig::new(&socket_path);
    daemon_cfg.state_dir = state_dir_for_daemon;
    daemon_cfg.host_capacity = host_capacity;

    let handle = match MitiBoxDaemon::start(daemon_cfg, runtime).await {
        Ok(handle) => handle,
        Err(err) => {
            eprintln!("error: failed to start mitiboxd: {err}");
            return ExitCode::from(1);
        }
    };

    for warning in handle.reconciliation_warnings().await {
        eprintln!("warning: {warning}");
    }

    eprintln!(
        "mitiboxd listening on unix://{} ({mode_label}, same-user SO_PEERCRED enforced)",
        handle.socket_path().display()
    );

    let mut sigterm =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
    tokio::select! {
        res = tokio::signal::ctrl_c() => {
            if let Err(err) = res {
                eprintln!("warning: signal listener error: {err}");
            }
        }
        _ = async {
            match sigterm.as_mut() {
                Some(s) => s.recv().await,
                None => std::future::pending().await,
            }
        } => {}
    }

    eprintln!("mitiboxd shutting down");
    handle.shutdown().await;
    ExitCode::SUCCESS
}
