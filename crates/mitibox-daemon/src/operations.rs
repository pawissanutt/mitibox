use std::collections::{HashMap, VecDeque};

use mitibox_protocol::{ApiError, ErrorCode, OperationId, Response};
use serde::{Deserialize, Serialize};

/// Persisted entry inside `state.json` representing a completed mutating operation.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PersistedOperationRecord {
    pub operation_id: OperationId,
    pub fingerprint: String,
    pub response: Response,
}

#[derive(Debug, Clone)]
struct JournalEntry {
    fingerprint: String,
    response: Response,
}

/// Bounded durable idempotency journal mapping `OperationId -> (fingerprint, Response)`.
///
/// - Identical `OperationId` + identical fingerprint returns the cached response marked `replayed = true`.
/// - Identical `OperationId` + different fingerprint returns `ErrorCode::DuplicateOperationConflict`.
/// - Evicts the oldest completed entry once `max_entries` is exceeded to keep state bounded.
#[derive(Debug)]
pub struct OperationJournal {
    max_entries: usize,
    order: VecDeque<OperationId>,
    entries: HashMap<OperationId, JournalEntry>,
}

impl OperationJournal {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(1),
            order: VecDeque::new(),
            entries: HashMap::new(),
        }
    }

    /// Reconstruct a bounded journal from persisted records in completion order.
    pub fn from_persisted(max_entries: usize, records: Vec<PersistedOperationRecord>) -> Self {
        let mut journal = Self::new(max_entries);
        for rec in records {
            journal.record(rec.operation_id, rec.fingerprint, rec.response);
        }
        journal
    }

    /// Export completed operations in FIFO order for atomic persistence.
    pub fn to_persisted(&self) -> Vec<PersistedOperationRecord> {
        self.order
            .iter()
            .filter_map(|op_id| {
                self.entries.get(op_id).map(|entry| PersistedOperationRecord {
                    operation_id: op_id.clone(),
                    fingerprint: entry.fingerprint.clone(),
                    response: entry.response.clone(),
                })
            })
            .collect()
    }

    /// Check whether `op_id` has already completed.
    ///
    /// Returns:
    /// - `Ok(None)` if unseen.
    /// - `Ok(Some(replayed_response))` if seen with identical fingerprint.
    /// - `Err(ApiError(DuplicateOperationConflict))` if seen with a conflicting fingerprint.
    pub fn check(
        &self,
        op_id: &OperationId,
        fingerprint: &str,
    ) -> Result<Option<Response>, ApiError> {
        let Some(entry) = self.entries.get(op_id) else {
            return Ok(None);
        };
        if entry.fingerprint != fingerprint {
            return Err(ApiError::new(
                ErrorCode::DuplicateOperationConflict,
                format!(
                    "operation_id '{op_id}' was already used with different request parameters"
                ),
            )
            .with_operation_id(op_id.clone()));
        }
        Ok(Some(mark_replayed(entry.response.clone())))
    }

    /// A reclaimed import must accept another upload, not replay a nonexistent copy.
    pub fn retain_imports(&mut self, keep: impl Fn(&mitibox_protocol::SnapshotMetadata) -> bool) {
        self.entries.retain(|_, entry| match &entry.response {
            Response::ImportSnapshot(r) => keep(&r.snapshot),
            _ => true,
        });
        self.order.retain(|op| self.entries.contains_key(op));
    }

    /// Record a completed mutating operation outcome.
    pub fn record(&mut self, op_id: OperationId, fingerprint: String, response: Response) {
        if self.entries.contains_key(&op_id) {
            return;
        }
        if self.entries.len() >= self.max_entries {
            if let Some(oldest) = self.order.pop_front() {
                self.entries.remove(&oldest);
            }
        }
        self.order.push_back(op_id.clone());
        self.entries.insert(
            op_id,
            JournalEntry {
                fingerprint,
                response,
            },
        );
    }
}

/// Mark a cached `Response` as replayed for idempotent retries.
pub fn mark_replayed(response: Response) -> Response {
    match response {
        Response::ImportSnapshot(mut r) => {
            r.replayed = true;
            Response::ImportSnapshot(r)
        }
        Response::CreateEnvironment(mut r) => {
            r.replayed = true;
            Response::CreateEnvironment(r)
        }
        Response::StartEnvironment(mut r) => {
            r.replayed = true;
            Response::StartEnvironment(r)
        }
        Response::StopEnvironment(mut r) => {
            r.replayed = true;
            Response::StopEnvironment(r)
        }
        Response::DeleteEnvironment(mut r) => {
            r.replayed = true;
            Response::DeleteEnvironment(r)
        }
        Response::SnapshotCleanup(mut r) => {
            r.replayed = true;
            Response::SnapshotCleanup(r)
        }
        Response::RustCacheCleanup(mut r) => {
            r.replayed = true;
            Response::RustCacheCleanup(r)
        }
        other => other,
    }
}
