mod error;
mod service_cmd;
mod shell_cmd;

use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use mitibox_client::MitiBoxClient;
use mitibox_protocol::{
    CreateEnvironmentRequest, DeclaredService, EnvironmentId, EnvironmentState, OperationId,
    ResourceProfile, RunGeneration, SnapshotFormat, SnapshotId,
};
use mitibox_runtime::pack_directory_snapshot;

use crate::error::format_client_error;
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
        mitibox status\n  \
        mitibox env create --from-dir ./examples/offline-node-web --name copy-a --service web:3000\n  \
        mitibox env start <env_id>\n  \
        mitibox shell open <env_id>\n  \
        mitibox service list <env_id>\n  \
        mitibox service http <env_id> --name web --path /\n  \
        mitibox service ws <env_id> --name web --path /ws --send hello\n  \
        mitibox env stop <env_id> && mitibox env delete <env_id> --confirm <env_id>"
)]
struct Cli {
    /// Path to the MitiBox Unix domain socket (defaults to $XDG_RUNTIME_DIR/mitibox/mitiboxd.sock).
    #[arg(long, global = true, env = "MITIBOX_SOCKET")]
    socket: Option<PathBuf>,

    /// Emit machine-readable JSON output for control-plane, inspect, HTTP, and WebSocket commands.
    #[arg(long, global = true)]
    json: bool,

    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Negotiate with the local daemon and display health, version, and capabilities.
    Status,
    /// Display supported and explicitly unsupported capabilities advertised by the daemon.
    Capabilities,
    /// Import immutable project snapshots (ustar archives or packed local directories).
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
}

#[derive(Debug, Subcommand)]
enum SnapshotAction {
    /// Import a local ustar archive (or package a local directory with --from-dir) over the socket.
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
    Create {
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
    },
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

async fn run(cli: Cli) -> Result<i32, String> {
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
                }
                Ok(0)
            }
            EnvAction::Create {
                snapshot,
                from_dir,
                from_archive,
                name,
                services,
                cpu_millicores,
                memory_mib,
                pids_max,
                writable_disk_mib,
                max_shells,
                max_service_streams,
                op_id,
            } => {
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
                let resp = client
                    .create_environment(CreateEnvironmentRequest {
                        operation_id,
                        snapshot_id,
                        name,
                        resources,
                        declared_services,
                    })
                    .await
                    .map_err(|e| format_client_error(&e, &socket_path))?;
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
    }
}
