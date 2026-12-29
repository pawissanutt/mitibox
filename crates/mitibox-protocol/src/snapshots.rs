use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::error::ValidationError;
use crate::ids::{OperationId, ProjectId, RustWarmSeedId, SnapshotDigest, SnapshotId};
use crate::types::EnvironmentSummary;

/// Inventory of snapshots and their known references.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotInventory {
    pub schema_version: u32,
    pub snapshots: Vec<SnapshotItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_after: Option<SnapshotId>,
}

/// A stored snapshot and the references that may protect it from cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotItem {
    pub snapshot_id: SnapshotId,
    pub digest: Option<SnapshotDigest>,
    pub project_ids: Vec<ProjectId>,
    pub allocated_bytes: u64,
    pub environments: Vec<EnvironmentSummary>,
    pub seed_ids: Vec<RustWarmSeedId>,
    pub protected_reasons: Vec<SnapshotProtection>,
}

/// Why a snapshot cannot be removed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotProtection {
    Environment,
    InFlightImport,
    InFlightCreate,
    DependentSeed,
    UncertainOwnership,
}

/// Preview or apply cleanup for an explicit set of snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotCleanupRequest {
    pub operation_id: OperationId,
    pub snapshot_ids: Vec<SnapshotId>,
    pub dry_run: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confirm: Option<SnapshotDigest>,
}

impl SnapshotCleanupRequest {
    pub fn validate(&self) -> Result<(), ValidationError> {
        if !(1..=128).contains(&self.snapshot_ids.len()) {
            return Err(ValidationError::OutOfBounds {
                field: "snapshot_ids",
                reason: "must contain 1..=128 snapshot IDs".to_string(),
            });
        }
        let mut seen = BTreeSet::new();
        for id in &self.snapshot_ids {
            if !seen.insert(id) {
                return Err(ValidationError::OutOfBounds {
                    field: "snapshot_ids",
                    reason: format!("duplicate snapshot ID '{id}'"),
                });
            }
        }
        let reason = match (self.dry_run, self.confirm.is_some()) {
            (true, true) => "must not be supplied for dry run",
            (false, false) => "required when applying cleanup",
            _ => return Ok(()),
        };
        Err(ValidationError::OutOfBounds {
            field: "confirm",
            reason: reason.to_string(),
        })
    }
}

/// Cleanup preview or the result of a journaled cleanup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotCleanupResponse {
    pub schema_version: u32,
    pub dry_run: bool,
    pub candidates: Vec<SnapshotId>,
    pub protected: Vec<SnapshotItem>,
    pub confirmation: Option<SnapshotDigest>,
    pub deleted: Vec<SnapshotId>,
    pub freed_bytes: u64,
    pub replayed: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Request, Response};

    #[test]
    fn cleanup_validates_explicit_unique_ids_and_bounds() {
        let mut req = SnapshotCleanupRequest {
            operation_id: OperationId::parse("cleanup-preview").unwrap(),
            snapshot_ids: (0..128)
                .map(|i| SnapshotId::parse(format!("snap_{i:016x}")).unwrap())
                .collect(),
            dry_run: true,
            confirm: None,
        };
        assert_eq!(req.validate(), Ok(()));
        req.snapshot_ids
            .push(SnapshotId::parse("snap_0000000000000080").unwrap());
        assert!(req.validate().is_err());

        let id = req.snapshot_ids.pop().unwrap();
        req.snapshot_ids = vec![id.clone()];
        assert_eq!(req.validate(), Ok(()));
        req.snapshot_ids.push(id);
        assert!(req.validate().is_err());
        req.snapshot_ids.clear();
        assert!(req.validate().is_err());
    }

    #[test]
    fn cleanup_requires_confirmation_only_on_apply() {
        let mut req = SnapshotCleanupRequest {
            operation_id: OperationId::parse("cleanup").unwrap(),
            snapshot_ids: vec![SnapshotId::parse("snap_0123456789abcdef").unwrap()],
            dry_run: true,
            confirm: None,
        };
        assert_eq!(req.validate(), Ok(()));
        assert_eq!(Request::SnapshotCleanup(req.clone()).operation_id(), None);
        req.dry_run = false;
        assert!(req.validate().is_err());
        req.confirm = Some(SnapshotDigest::from_bytes(b"token"));
        assert_eq!(req.validate(), Ok(()));
        assert_eq!(
            Request::SnapshotCleanup(req.clone()).operation_id(),
            Some(&req.operation_id)
        );
        req.dry_run = true;
        assert!(req.validate().is_err());
    }

    #[test]
    fn protections_have_stable_wire_names() {
        let inventory = SnapshotInventory {
            schema_version: 1,
            next_after: None,
            snapshots: vec![SnapshotItem {
                snapshot_id: SnapshotId::parse("snap_0123456789abcdef").unwrap(),
                digest: None,
                project_ids: vec![],
                allocated_bytes: 0,
                environments: vec![],
                seed_ids: vec![],
                protected_reasons: vec![
                    SnapshotProtection::Environment,
                    SnapshotProtection::InFlightImport,
                    SnapshotProtection::InFlightCreate,
                    SnapshotProtection::DependentSeed,
                    SnapshotProtection::UncertainOwnership,
                ],
            }],
        };
        let resp = Response::ListSnapshots(inventory);
        let wire = serde_json::to_value(&resp).unwrap();
        assert_eq!(
            wire["data"]["snapshots"][0]["protected_reasons"],
            serde_json::json!([
                "environment",
                "in_flight_import",
                "in_flight_create",
                "dependent_seed",
                "uncertain_ownership"
            ])
        );
        assert_eq!(serde_json::from_value::<Response>(wire).unwrap(), resp);
    }
}
