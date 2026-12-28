use std::path::Path;

use mitibox_client::ClientError;
use mitibox_protocol::ErrorCode;

/// Format a `ClientError` into a clear, actionable CLI error message with concrete next steps.
pub fn format_client_error(err: &ClientError, socket_path: &Path) -> String {
    match err {
        ClientError::Connect(io_err) => {
            let mut msg = format!(
                "could not connect to MitiBox daemon at {}: {io_err}",
                socket_path.display()
            );
            msg.push_str(
                "\nhint: ensure `mitiboxd` is running for your user, or pass `--socket <path>` / `MITIBOX_SOCKET`",
            );
            msg
        }
        ClientError::PeerUidMismatch {
            expected_uid,
            peer_uid,
        } => format!(
            "refused daemon at {}: peer UID {peer_uid} does not match your UID {expected_uid}\n\
             hint: MitiBox enforces same-user SO_PEERCRED isolation; start `mitiboxd` under your own user",
            socket_path.display()
        ),
        ClientError::ConnectionClosed => format!(
            "connection to MitiBox daemon ({}) closed unexpectedly\n\
             hint: check `mitiboxd` logs and re-run `mitibox status`",
            socket_path.display()
        ),
        ClientError::Frame(frame_err) => format!(
            "wire framing error: {frame_err}\n\
             hint: verify CLI and daemon are compatible v1 binaries (`mitibox status`)"
        ),
        ClientError::InvalidJson(json_err) => {
            format!("invalid JSON response from daemon: {json_err}")
        }
        ClientError::UnexpectedResponse { expected } => {
            format!("unexpected response from daemon (expected {expected})")
        }
        ClientError::Api(api) => format_api_error(api),
    }
}

pub fn format_api_error(api: &mitibox_protocol::ApiError) -> String {
    let code_str = serde_json::to_value(api.code)
        .ok()
        .and_then(|v| v.as_str().map(ToString::to_string))
        .unwrap_or_else(|| format!("{:?}", api.code));

    let mut out = format!("[{code_str}] {}", api.message);

    if let Some(ref op_id) = api.operation_id {
        out.push_str(&format!("\noperation_id: {op_id}"));
    }
    if let Some(recovery) = api.details.get("recovery") {
        out.push_str(&format!("\nrecovery: {recovery}"));
    }
    for (k, v) in &api.details {
        if k == "recovery" || k == "shell_close_reason" {
            continue;
        }
        out.push_str(&format!("\n  {k}: {v}"));
    }

    if let Some(hint) = hint_for_error(api) {
        out.push_str(&format!("\nhint: {hint}"));
    }
    out
}

fn hint_for_error(api: &mitibox_protocol::ApiError) -> Option<&'static str> {
    match api.details.get("reason").map(String::as_str) {
        Some("corrupt_forge_tools") => return Some("check both release files and the private state directory with `mitibox rust forge verify`"),
        Some("incompatible_forge_toolchain") => return Some("use the pinned Rust 1.100.1 Linux x86-64 profile or select `--rust-backend cargo`"),
        Some("missing_forge_tools" | "forge_probe_failed") => return None,
        _ => {}
    }
    match api.code {
        ErrorCode::ProtocolVersionMismatch => {
            Some("upgrade or match your `mitibox` CLI and `mitiboxd` daemon major protocol version")
        }
        ErrorCode::UnsupportedCapability => Some(
            "run `mitibox capabilities` to inspect what this daemon supports; start `mitiboxd --image <pinned-ref>` for full rootless Podman shells and service streams",
        ),
        ErrorCode::StaleGeneration => Some(
            "run `mitibox env inspect <env_id>` to see the current run generation and re-run with `--generation <current>`",
        ),
        ErrorCode::Conflict => {
            if api.details.get("reason").is_some_and(|r| r == "project_not_authorized") {
                Some("check the project ID. To allow it, restart mitiboxd with\n      --trusted-dev-project <PROJECT>. Omit the flag for standard startup.")
            } else if api.details.contains_key("recovery") {
                Some("inspect the environment with `mitibox env inspect <env_id>` and follow the recovery guidance above")
            } else {
                Some("inspect the environment state with `mitibox env inspect <env_id>` (stop running environments with `mitibox env stop <env_id>` before deleting)")
            }
        }
        ErrorCode::InvalidStateTransition => Some(
            "check current state with `mitibox env inspect <env_id>`; use `env start`/`env resume` when stopped or `env stop` when running",
        ),
        ErrorCode::DuplicateOperationConflict => Some(
            "reuse an `--op-id` only for exact retries of the same request; omit `--op-id` or supply a fresh value for a different request",
        ),
        ErrorCode::ResourceLimitExceeded => Some(
            "stop unused environments (`mitibox env list`), reduce per-environment budgets on `env create`, or raise `mitiboxd` host capacity flags",
        ),
        ErrorCode::SnapshotInvalid => Some(
            "verify the source directory has no escaping symlinks, special files, setuid bits, or oversized archives (`mitibox.snapshot.v1` bounds)",
        ),
        ErrorCode::WriterConflict => Some(
            "only one read-write attachment is allowed per shell; attach with `--read-only` or detach the current writer first (`mitibox shell detach`)",
        ),
        ErrorCode::ShellLost => Some(
            "the previous container shell exited or was lost and is never silently replaced; open a fresh shell with `mitibox shell open <env_id>`",
        ),
        ErrorCode::ShellUnavailable => Some(
            "ensure the environment is running (`mitibox env inspect <env_id>`) and open a new shell with `mitibox shell open <env_id>`",
        ),
        ErrorCode::ServiceNotListening => Some(
            "the container is running but nothing is listening on that internal loopback port; start your app inside a shell and check `mitibox service list <env_id>`",
        ),
        ErrorCode::ServiceUnavailable => Some(
            "ensure the environment is running at the target generation (`mitibox env inspect <env_id>`)",
        ),
        ErrorCode::RuntimeUnavailable => Some(
            "check rootless Podman prerequisites, cgroup v2 delegation, `/dev/fuse`, `mitibox-quotafs`, and the pinned `--image` digest (see docs/runtime-podman.md)",
        ),
        ErrorCode::NotFound => Some(
            "verify the ID with `mitibox env list` or `mitibox service list <env_id>`",
        ),
        ErrorCode::Timeout => Some("retry the operation or inspect daemon health with `mitibox status`"),
        _ => None,
    }
}
