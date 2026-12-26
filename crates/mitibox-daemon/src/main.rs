use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use mitibox_daemon::{default_socket_path, DaemonConfig, HostCapacityLimits, MitiBoxDaemon};
use mitibox_runtime::{
    FakeRuntime, PinnedImageRef, PodmanRuntime, PodmanRuntimeConfig, RuntimeAdapter,
};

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
        cfg.quotafs_bin = cli.quotafs_bin;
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
