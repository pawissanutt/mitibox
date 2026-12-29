//! `mitibox snapshot list` and `mitibox snapshot cleanup`.

use std::path::Path;

use clap::{ArgGroup, Args};
use mitibox_client::{ClientError, MitiBoxClient};
use mitibox_protocol::{
    ErrorCode, ProjectId, SnapshotCleanupRequest, SnapshotCleanupResponse, SnapshotDigest,
    SnapshotId, SnapshotItem, SnapshotProtection,
};

use crate::error::format_client_error;

#[derive(Debug, Args)]
#[command(group(ArgGroup::new("mode").required(true).args(["dry_run", "confirm"])))]
pub struct CleanupArgs {
    /// Snapshot to clean up. Repeat for more (1 to 128, no duplicates).
    #[arg(long = "snapshot", value_name = "SNAPSHOT_ID", required = true)]
    snapshot_ids: Vec<SnapshotId>,
    /// Preview the deletion and print a confirmation value.
    #[arg(long)]
    dry_run: bool,
    /// Delete only the eligible snapshots from the matching dry run.
    #[arg(long, value_name = "sha256:...")]
    confirm: Option<SnapshotDigest>,
    /// Reuse this operation ID to retry the same confirmed cleanup.
    #[arg(long)]
    op_id: Option<String>,
}

pub async fn list(
    client: &mut MitiBoxClient,
    json: bool,
    socket_path: &Path,
) -> Result<(), String> {
    let inventory = client
        .list_snapshots()
        .await
        .map_err(|e| format_snapshot_error(&e, socket_path))?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&inventory).map_err(|e| e.to_string())?
        );
    } else if inventory.snapshots.is_empty() {
        println!("(no snapshots)");
    } else {
        for item in &inventory.snapshots {
            print_item(item);
        }
    }
    Ok(())
}

/// Validates the request before connecting, so argument errors do not need a daemon.
pub async fn cleanup(args: CleanupArgs, socket_path: &Path, json: bool) -> Result<(), String> {
    let request = SnapshotCleanupRequest {
        operation_id: crate::make_op_id("snapshot_cleanup", args.op_id)?,
        snapshot_ids: args.snapshot_ids,
        dry_run: args.dry_run,
        confirm: args.confirm,
    };
    request.validate().map_err(|e| e.to_string())?;
    let mut client = MitiBoxClient::connect(socket_path)
        .await
        .map_err(|e| format_client_error(&e, socket_path))?;
    let response = client
        .snapshot_cleanup(request)
        .await
        .map_err(|e| format_snapshot_error(&e, socket_path))?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&response).map_err(|e| e.to_string())?
        );
    } else {
        print_cleanup(&response);
    }
    Ok(())
}

/// The shared hints for these codes refer to environments, so replace them.
fn format_snapshot_error(err: &ClientError, socket_path: &Path) -> String {
    let mut message = format_client_error(err, socket_path);
    let hint = match err {
        ClientError::Api(api) if api.code == ErrorCode::NotFound => {
            "run `mitibox snapshot list` to see stored snapshot IDs"
        }
        ClientError::Api(api) if api.code == ErrorCode::Conflict => {
            match api.details.get("reason").map(String::as_str) {
                Some("snapshot_store_busy") => "wait for the seed build to finish, then retry",
                Some("snapshot_confirmation_mismatch") => {
                    "review the selection with `--dry-run` before confirming again"
                }
                _ => "check the state directory's ownership and permissions, then retry",
            }
        }
        _ => return message,
    };
    if let Some(start) = message.rfind("\nhint: ") {
        message.truncate(start);
    }
    message.push_str("\nhint: ");
    message.push_str(hint);
    message
}

fn print_cleanup(response: &SnapshotCleanupResponse) {
    if response.dry_run {
        println!("dry run:      nothing was deleted");
        print_ids("eligible", &response.candidates);
    } else {
        if response.replayed {
            println!("replayed:     yes (result of the original run; nothing more was deleted)");
        }
        print_ids("deleted", &response.deleted);
        println!(
            "removed:      {} B of snapshot storage",
            response.freed_bytes
        );
    }
    println!("protected:    {}", response.protected.len());
    for item in &response.protected {
        print_item(item);
    }
    if let Some(confirmation) = &response.confirmation {
        println!("Save a new --op-id for the deletion. If the reply is lost, retry unchanged.");
        println!("Keep all --snapshot IDs. Replace --dry-run with --confirm and this value:");
        println!("{confirmation}");
    } else if response.dry_run {
        println!("No snapshots are eligible. There is nothing to confirm.");
    }
}

fn print_ids(label: &str, ids: &[SnapshotId]) {
    println!("{:<14}{}", format!("{label}:"), ids.len());
    for id in ids {
        println!("  - {id}");
    }
}

fn print_item(item: &SnapshotItem) {
    let digest = item
        .digest
        .as_ref()
        .map_or("unknown", SnapshotDigest::as_str);
    println!("{}  allocated={} B", item.snapshot_id, item.allocated_bytes);
    println!("  digest={digest}");
    if !item.project_ids.is_empty() {
        let projects: Vec<&str> = item.project_ids.iter().map(ProjectId::as_str).collect();
        println!("  projects:    {}", projects.join(", "));
    }
    for env in &item.environments {
        println!(
            "  environment: {}  {:?} (generation {})\n  name:        {}",
            env.env_id,
            env.state,
            env.run_generation,
            env.name.as_deref().unwrap_or("-")
        );
    }
    for seed_id in &item.seed_ids {
        println!("  seed:        {seed_id}");
    }
    if item.protected_reasons.is_empty() {
        println!("  cleanup:     eligible");
    } else {
        let reasons: Vec<&str> = item
            .protected_reasons
            .iter()
            .copied()
            .map(protection_text)
            .collect();
        println!("  cleanup:     protected: {}", reasons.join("; "));
    }
}

fn protection_text(reason: SnapshotProtection) -> &'static str {
    match reason {
        SnapshotProtection::Environment => "used by an environment",
        SnapshotProtection::InFlightImport => "an import is in progress",
        SnapshotProtection::InFlightCreate => "an environment is being created from it",
        SnapshotProtection::DependentSeed => "a Rust seed depends on it",
        SnapshotProtection::UncertainOwnership => "ownership is uncertain",
    }
}
