//! Shared decision for the in-memory and on-disk snapshot stores.
use std::collections::{BTreeMap, BTreeSet};

use mitibox_protocol::{
    ApiError, EnvironmentState, EnvironmentSummary, ErrorCode, ProjectId, Response, RustWarmSeedId,
    SnapshotCleanupRequest, SnapshotCleanupResponse, SnapshotDigest, SnapshotId, SnapshotInventory,
    SnapshotItem, SnapshotProtection as Reason, MAX_FRAME_PAYLOAD_BYTES,
};

pub(crate) mod disk;
mod references;
pub(crate) use references::seed_publish_guard;

pub(crate) fn check_seeds(
    pins: &mut SnapshotPins,
    state: &std::path::Path,
) -> Result<std::fs::File, ApiError> {
    let root = references::private_dir(state)
        .map_err(|_| ApiError::new(ErrorCode::Conflict, "invalid seed store"))?;
    pins.check_store(&root)?;
    Ok(root)
}

/// The immutable archive name is shared by both runtime adapters and store recovery.
pub fn snapshot_id(digest: &SnapshotDigest) -> SnapshotId {
    let hex = digest
        .as_str()
        .strip_prefix("sha256:")
        .expect("validated digest");
    SnapshotId::parse(format!("snap_{}", &hex[..32])).expect("derived snapshot id is valid")
}

#[derive(Default)]
pub struct SnapshotPins {
    pub instance: String,
    pub projects: BTreeMap<SnapshotDigest, BTreeSet<ProjectId>>,
    pub environments: Vec<(EnvironmentSummary, SnapshotDigest)>,
    pub imports: BTreeSet<SnapshotDigest>,
    pub creates: BTreeSet<SnapshotId>,
    pub seeds: BTreeMap<SnapshotDigest, BTreeSet<RustWarmSeedId>>,
    pub uncertain: bool,
}

pub enum SnapshotQuery {
    List(Option<SnapshotId>),
    Cleanup(SnapshotCleanupRequest),
}

pub(crate) struct CopyInfo {
    pub digest: Option<SnapshotDigest>,
    pub allocated: u64,
    // None for unknown ownership, incomplete imports and damaged copies.
    pub incarnation: Option<String>,
}

impl SnapshotPins {
    fn describe(&self, snapshot_id: SnapshotId, copy: CopyInfo) -> SnapshotItem {
        let mut reasons = BTreeSet::new();
        let mut projects = BTreeSet::new();
        let mut seeds = BTreeSet::new();
        if self.uncertain || copy.incarnation.is_none() || copy.digest.is_none() {
            reasons.insert(Reason::UncertainOwnership);
        }
        let mut environments = Vec::new();
        for (env, digest) in &self.environments {
            if env.snapshot_id == snapshot_id || copy.digest.as_ref() == Some(digest) {
                reasons.insert(Reason::Environment);
                if matches!(env.state, EnvironmentState::Creating) {
                    reasons.insert(Reason::InFlightCreate);
                }
                if matches!(env.state, EnvironmentState::Uncertain { .. })
                    || env.snapshot_id != snapshot_id
                    || copy.digest.as_ref() != Some(digest)
                {
                    reasons.insert(Reason::UncertainOwnership);
                }
                environments.push(env.clone());
            }
        }
        if self.creates.contains(&snapshot_id) {
            reasons.insert(Reason::InFlightCreate);
        }
        if let Some(digest) = &copy.digest {
            if self.imports.contains(digest) {
                reasons.insert(Reason::InFlightImport);
            }
            if let Some(ids) = self.seeds.get(digest) {
                seeds.clone_from(ids);
                reasons.insert(Reason::DependentSeed);
            }
            if let Some(ids) = self.projects.get(digest) {
                projects.clone_from(ids);
            }
        }
        SnapshotItem {
            snapshot_id,
            digest: copy.digest,
            allocated_bytes: copy.allocated,
            project_ids: projects.into_iter().collect(),
            environments,
            seed_ids: seeds.into_iter().collect(),
            protected_reasons: reasons.into_iter().collect(),
        }
    }
}

const RESPONSE_BUDGET: usize = MAX_FRAME_PAYLOAD_BYTES as usize - 1024;

fn too_large() -> ApiError {
    ApiError::new(
        ErrorCode::ResourceLimitExceeded,
        "snapshot references exceed the response limit",
    )
}

/// Both closures run under the store lock. Validate the entire selection before the first unlink.
pub(crate) fn manage(
    pins: &SnapshotPins,
    query: SnapshotQuery,
    ids: BTreeSet<SnapshotId>,
    mut inspect: impl FnMut(&SnapshotId) -> CopyInfo,
    mut delete: impl FnMut(&SnapshotId, &str) -> Result<u64, ApiError>,
) -> Result<Response, ApiError> {
    let mut req = match query {
        SnapshotQuery::List(after) => {
            let mut page = SnapshotInventory {
                schema_version: 1,
                snapshots: vec![],
                next_after: None,
            };
            let mut size = 0;
            for id in ids
                .into_iter()
                .filter(|id| after.as_ref().map_or(true, |a| id > a))
            {
                let item = pins.describe(id.clone(), inspect(&id));
                size += serde_json::to_vec(&item)
                    .expect("serializable snapshot")
                    .len()
                    + 1;
                if page.snapshots.len() == 128 || size > RESPONSE_BUDGET {
                    page.next_after = Some(
                        page.snapshots
                            .last()
                            .ok_or_else(too_large)?
                            .snapshot_id
                            .clone(),
                    );
                    break;
                }
                page.snapshots.push(item);
            }
            return Ok(Response::ListSnapshots(page));
        }
        SnapshotQuery::Cleanup(req) => req,
    };
    req.validate()?;
    req.snapshot_ids.sort();
    let mut selected = BTreeMap::new();
    let mut protected = vec![];
    for id in &req.snapshot_ids {
        if !ids.contains(id) {
            return Err(ApiError::new(
                ErrorCode::NotFound,
                format!("snapshot '{id}' was not found"),
            ));
        }
        let copy = inspect(id);
        let incarnation = copy.incarnation.clone();
        let item = pins.describe(id.clone(), copy);
        if item.protected_reasons.is_empty() {
            selected.insert(
                id.clone(),
                (item.digest, incarnation.expect("verified copy")),
            );
        } else {
            protected.push(item);
        }
    }
    let token = SnapshotDigest::from_bytes(
        &serde_json::to_vec(&(
            "mitibox.snapshot.cleanup.v1",
            &pins.instance,
            &req.snapshot_ids,
            &selected,
        ))
        .expect("serializable selection"),
    );
    if !req.dry_run && (selected.is_empty() || req.confirm.as_ref() != Some(&token)) {
        return Err(ApiError::new(
            ErrorCode::Conflict,
            "confirmation no longer matches; nothing was deleted",
        )
        .with_detail("reason", "snapshot_confirmation_mismatch"));
    }
    let mut result = SnapshotCleanupResponse {
        schema_version: 1,
        dry_run: req.dry_run,
        candidates: selected.keys().cloned().collect(),
        protected,
        confirmation: (req.dry_run && !selected.is_empty()).then_some(token),
        deleted: vec![],
        freed_bytes: 0,
        replayed: false,
    };
    if serde_json::to_vec(&result)
        .expect("serializable cleanup")
        .len()
        + selected.len() * 80
        > RESPONSE_BUDGET
    {
        return Err(too_large());
    }
    if !req.dry_run {
        for (id, (_, incarnation)) in selected {
            result.freed_bytes += delete(&id, &incarnation)?;
            result.deleted.push(id);
        }
    }
    Ok(Response::SnapshotCleanup(result))
}
