use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;

use clap::Parser;
use mitibox_daemon::{default_socket_path, DaemonConfig, MitiBoxDaemon};
use mitibox_runtime::FakeRuntime;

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
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();

    if !cli.fake_runtime {
        eprintln!(
            "error: no production rootless Podman runtime is configured yet; \
             pass --fake-runtime to run the local API daemon against the fake runtime"
        );
        return ExitCode::from(2);
    }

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

    let runtime = Arc::new(FakeRuntime::default_fake());
    let handle = match MitiBoxDaemon::start(DaemonConfig::new(&socket_path), runtime).await {
        Ok(handle) => handle,
        Err(err) => {
            eprintln!("error: failed to bind private Unix socket: {err}");
            return ExitCode::from(1);
        }
    };

    eprintln!(
        "mitiboxd listening on unix://{} (fake-runtime, same-user SO_PEERCRED enforced)",
        handle.socket_path().display()
    );

    if let Err(err) = tokio::signal::ctrl_c().await {
        eprintln!("warning: signal listener error: {err}");
    }

    eprintln!("mitiboxd shutting down");
    handle.shutdown().await;
    ExitCode::SUCCESS
}
