use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use mitibox_client::MitiBoxClient;
use mitibox_protocol::{
    CreateEnvironmentRequest, DeclaredService, EnvironmentId, OperationId, ResourceProfile,
    RunGeneration, SnapshotFormat, SnapshotId,
};
use mitibox_runtime::pack_directory_snapshot;

#[derive(Debug, Parser)]
#[command(
    name = "mitibox",
    version,
    about = "Minimal standalone CLI for the local MitiBox daemon"
)]
struct Cli {
    /// Path to the MitiBox Unix domain socket (defaults to $XDG_RUNTIME_DIR/mitibox/mitiboxd.sock).
    #[arg(long, global = true, env = "MITIBOX_SOCKET")]
    socket: Option<PathBuf>,

    /// Emit machine-readable JSON output.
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
    /// Snapshot import operations.
    Snapshot {
        #[command(subcommand)]
        action: SnapshotAction,
    },
    /// Environment lifecycle operations.
    Env {
        #[command(subcommand)]
        action: EnvAction,
    },
    /// Inspect declared internal services for a running environment generation.
    Services {
        env_id: String,
        #[arg(long)]
        generation: u64,
    },
}

#[derive(Debug, Subcommand)]
enum SnapshotAction {
    /// Import a local ustar archive (or package a local directory with --from-dir) over the socket.
    /// Never mounts host directories into the daemon.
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
    /// Inspect one environment by opaque ID.
    Inspect { env_id: String },
    /// Create a stopped environment from an imported snapshot ID.
    Create {
        #[arg(long)]
        snapshot: String,
        #[arg(long)]
        name: Option<String>,
        /// Declare an internal service port as `<name>:<port>` (repeatable).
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
    /// Stop a running environment.
    Stop {
        env_id: String,
        #[arg(long)]
        generation: Option<u64>,
        #[arg(long)]
        op_id: Option<String>,
    },
    /// Delete a stopped environment (requires explicit --confirm <env_id>).
    Delete {
        env_id: String,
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
        Ok(()) => ExitCode::SUCCESS,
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
        .ok_or_else(|| format!("invalid --service '{spec}': expected <name>:<port>"))?;
    let internal_port: u16 = port_str
        .parse()
        .map_err(|_| format!("invalid port in --service '{spec}'"))?;
    let svc = DeclaredService {
        name: name.to_string(),
        internal_port,
    };
    svc.validate().map_err(|e| e.to_string())?;
    Ok(svc)
}

async fn run(cli: Cli) -> Result<(), String> {
    let socket_path = resolve_socket(cli.socket)?;
    let mut client = MitiBoxClient::connect(&socket_path)
        .await
        .map_err(|e| e.to_string())?;

    match cli.command {
        Command::Status => {
            let status = client.status().await.map_err(|e| e.to_string())?;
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
        }
        Command::Snapshot {
            action:
                SnapshotAction::Import {
                    path,
                    from_dir,
                    op_id,
                },
        } => {
            let limits = client.server_hello().limits.snapshot.clone();
            let archive_bytes = if from_dir {
                let (bytes, _validated) =
                    pack_directory_snapshot(&path, &limits).map_err(|e| e.to_string())?;
                bytes
            } else {
                fs::read(&path)
                    .map_err(|e| format!("failed to read snapshot archive {}: {e}", path.display()))?
            };
            let operation_id = make_op_id("snap", op_id)?;
            let resp = client
                .import_snapshot(operation_id, SnapshotFormat::UstarV1, &archive_bytes)
                .await
                .map_err(|e| e.to_string())?;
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
        }
        Command::Env { action } => match action {
            EnvAction::List => {
                let envs = client.list_environments().await.map_err(|e| e.to_string())?;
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
            }
            EnvAction::Inspect { env_id } => {
                let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
                let detail = client
                    .inspect_environment(env_id)
                    .await
                    .map_err(|e| e.to_string())?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&detail).map_err(|e| e.to_string())?
                    );
                } else {
                    println!("env_id:     {}", detail.env_id);
                    println!("name:       {}", detail.name.as_deref().unwrap_or("-"));
                    match &detail.state {
                        mitibox_protocol::EnvironmentState::Uncertain { reason } => {
                            println!("state:      Uncertain");
                            println!("recovery:   {reason}");
                        }
                        mitibox_protocol::EnvironmentState::Failed { reason } => {
                            println!("state:      Failed");
                            println!("reason:     {reason}");
                        }
                        other => {
                            println!("state:      {other:?}");
                        }
                    }
                    println!("generation: {}", detail.run_generation);
                    println!("snapshot:   {} ({})", detail.snapshot_id, detail.snapshot_digest);
                    println!("streams:    {} active service stream(s)", detail.active_service_streams);
                    if !detail.declared_services.is_empty() {
                        let list: Vec<String> = detail
                            .declared_services
                            .iter()
                            .map(|s| format!("{}:{}", s.name, s.internal_port))
                            .collect();
                        println!("services:   {}", list.join(", "));
                    }
                }
            }
            EnvAction::Create {
                snapshot,
                name,
                services,
                cpu_millicores,
                memory_mib,
                pids_max,
                writable_disk_mib,
                op_id,
            } => {
                let snapshot_id = SnapshotId::parse(snapshot).map_err(|e| e.to_string())?;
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
                let resp = client
                    .create_environment(CreateEnvironmentRequest {
                        operation_id,
                        snapshot_id,
                        name,
                        resources,
                        declared_services,
                    })
                    .await
                    .map_err(|e| e.to_string())?;
                if cli.json {
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&resp).map_err(|e| e.to_string())?
                    );
                } else {
                    println!(
                        "created env_id={} state={:?} replayed={}",
                        resp.environment.env_id, resp.environment.state, resp.replayed
                    );
                }
            }
            EnvAction::Start { env_id, op_id } => {
                let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
                let operation_id = make_op_id("start", op_id)?;
                let resp = client
                    .start_environment(operation_id, env_id)
                    .await
                    .map_err(|e| e.to_string())?;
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
            }
            EnvAction::Resume { env_id, op_id } => {
                let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
                let operation_id = make_op_id("resume", op_id)?;
                let resp = client
                    .resume_environment(operation_id, env_id)
                    .await
                    .map_err(|e| e.to_string())?;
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
                    .map_err(|e| e.to_string())?;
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
            }
            EnvAction::Delete {
                env_id,
                confirm,
                generation,
                op_id,
            } => {
                let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
                let confirm_env_id = EnvironmentId::parse(confirm).map_err(|e| e.to_string())?;
                let operation_id = make_op_id("delete", op_id)?;
                let resp = client
                    .delete_environment(
                        operation_id,
                        env_id,
                        confirm_env_id,
                        generation.map(RunGeneration::new),
                    )
                    .await
                    .map_err(|e| e.to_string())?;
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
            }
        },
        Command::Services { env_id, generation } => {
            let env_id = EnvironmentId::parse(env_id).map_err(|e| e.to_string())?;
            let services = client
                .list_services(env_id, RunGeneration::new(generation))
                .await
                .map_err(|e| e.to_string())?;
            if cli.json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&services).map_err(|e| e.to_string())?
                );
            } else if services.is_empty() {
                println!("(no declared services)");
            } else {
                for svc in services {
                    println!("{}  127.0.0.1:{}  {:?}", svc.name, svc.internal_port, svc.status);
                }
            }
        }
    }

    Ok(())
}
