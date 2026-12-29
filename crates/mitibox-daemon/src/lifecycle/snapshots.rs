use super::*;
use mitibox_protocol::{SnapshotCleanupRequest, SnapshotDigest, SnapshotId};
use mitibox_runtime::retention::{SnapshotPins, SnapshotQuery};
use std::sync::Weak;

pub(crate) enum Pin {
    Upload(SnapshotDigest),
    Create(SnapshotId),
}

#[derive(Default)]
pub(super) struct SnapshotGate(Mutex<Vec<Weak<Pin>>>);

impl LifecycleManager {
    // Upload cancellation or disconnect releases the pin without waiting on an async lock.
    pub(crate) async fn pin_upload(&self, digest: SnapshotDigest) -> Arc<Pin> {
        self.pin_snapshot(Pin::Upload(digest)).await
    }

    pub(super) async fn pin_snapshot(&self, pin: Pin) -> Arc<Pin> {
        let mut pins = self.snapshot_gate.0.lock().await;
        pins.retain(|p| p.strong_count() != 0);
        let pin = Arc::new(pin);
        pins.push(Arc::downgrade(&pin));
        pin
    }

    pub(crate) async fn list_snapshots(&self, after: Option<SnapshotId>) -> OpResult {
        self.snapshot_query(SnapshotQuery::List(after), None).await
    }

    pub(crate) async fn snapshot_cleanup(
        &self,
        req: SnapshotCleanupRequest,
        fingerprint: String,
    ) -> OpResult {
        req.validate()?;
        if req.dry_run {
            return self.snapshot_query(SnapshotQuery::Cleanup(req), None).await;
        }
        let id = req.operation_id.clone();
        let ticket = match self.begin_operation(&id, &fingerprint).await? {
            BeginOp::Completed(r) => {
                // An earlier unlink can succeed even if its receipt could not be saved.
                self.core.lock().await.ensure_durable()?;
                return Ok(r);
            }
            BeginOp::AwaitInFlight(rx) => return Self::await_in_flight(rx).await,
            BeginOp::Proceed(t) => t,
        };
        let res = self
            .snapshot_query(SnapshotQuery::Cleanup(req), Some((id.clone(), fingerprint)))
            .await
            .map_err(|e| e.with_operation_id(id));
        ticket.finish(&self.core, &res).await;
        res
    }

    async fn snapshot_query(
        &self,
        query: SnapshotQuery,
        operation: Option<(OperationId, String)>,
    ) -> OpResult {
        // No new upload or create can acquire a reference between this scan and unlink.
        // Existing pins may expire, but the sampled set only overprotects in that case.
        let gate = self.snapshot_gate.0.lock().await;
        // Sample temporary pins first. A create can hand its pin to a durable
        // record while this task waits for the core, never the other way around.
        let active: Vec<_> = gate.iter().filter_map(Weak::upgrade).collect();
        let mut pins = {
            let mut core = self.core.lock().await;
            if operation.is_some() {
                // Fail closed if a preceding environment deletion could not be made durable.
                core.ensure_durable()?;
            }
            let state = &core.persisted;
            let mut pins = SnapshotPins {
                instance: state.instance_id.to_string(),
                projects: state.snapshot_projects.clone(),
                ..Default::default()
            };
            for rec in state.environments.values() {
                pins.environments
                    .push((rec.to_summary(), rec.snapshot_digest.clone()));
                if let Some(seed) = rec.rust_status.as_ref().and_then(|r| r.warm_seed.as_ref()) {
                    if let Some(base) = &seed.base_snapshot_digest {
                        pins.seeds
                            .entry(base.clone())
                            .or_default()
                            .insert(seed.seed_id.clone());
                    }
                }
                if let Some(seed) = rec.rust_config.as_ref().and_then(|r| r.warm_seed.as_ref()) {
                    if let Some(base) = &seed.expected_base_snapshot_digest {
                        pins.seeds
                            .entry(base.clone())
                            .or_default()
                            .insert(seed.seed_id.clone());
                    }
                }
            }
            pins
        };
        for pin in active {
            match &*pin {
                Pin::Upload(digest) => {
                    pins.imports.insert(digest.clone());
                }
                Pin::Create(id) => {
                    pins.creates.insert(id.clone());
                }
            }
        }
        let response = match self
            .call_runtime(move |rt| rt.manage_snapshots(pins, query))
            .await
        {
            Ok(response) => response,
            Err(error) => {
                // A disk error can occur after some pairs were already unpublished.
                // Do not replay an import for a copy that now needs a new upload.
                if operation.is_some() && error.code == ErrorCode::Conflict {
                    let live = self.call_runtime(|rt| rt.list_snapshots()).await?;
                    self.core
                        .lock()
                        .await
                        .journal
                        .retain_imports(|meta| live.contains(meta));
                }
                return Err(error);
            }
        };
        if let (Some((op, fingerprint)), Response::SnapshotCleanup(result)) = (operation, &response)
        {
            let mut core = self.core.lock().await;
            core.journal
                .retain_imports(|meta| !result.deleted.contains(&meta.snapshot_id));
            core.persisted.snapshot_projects.retain(|digest, _| {
                !result
                    .deleted
                    .contains(&mitibox_runtime::retention::snapshot_id(digest))
            });
            core.record_and_save(op, fingerprint, response.clone())?;
        }
        Ok(response)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mitibox_protocol::{SnapshotFormat, SnapshotProtection};
    use mitibox_runtime::{FakeRuntime, UstarBuilder};

    #[tokio::test]
    async fn create_pin_precedes_the_creating_record_and_invalidates_confirmation() {
        let rt = Arc::new(FakeRuntime::default_fake());
        let mut b = UstarBuilder::new();
        b.add_file("source", 0o644, b"test").unwrap();
        let archive_bytes = b.finish();
        let meta = rt
            .import_snapshot(RuntimeImportSnapshot {
                format: SnapshotFormat::UstarV1,
                declared_digest: SnapshotDigest::from_bytes(&archive_bytes),
                archive_bytes,
            })
            .unwrap();
        let lifecycle =
            LifecycleManager::open("test".into(), None, HostCapacityLimits::default(), 8, 8, rt)
                .unwrap();
        let mut req = SnapshotCleanupRequest {
            operation_id: OperationId::parse("apply").unwrap(),
            snapshot_ids: vec![meta.snapshot_id.clone()],
            dry_run: true,
            confirm: None,
        };
        let Response::SnapshotCleanup(preview) = lifecycle
            .snapshot_cleanup(req.clone(), String::new())
            .await
            .unwrap()
        else {
            panic!()
        };
        req.confirm = preview.confirmation;
        req.dry_run = false;
        let pin = lifecycle.pin_snapshot(Pin::Create(meta.snapshot_id)).await;
        let Response::ListSnapshots(page) = lifecycle.list_snapshots(None).await.unwrap() else {
            panic!()
        };
        assert_eq!(
            page.snapshots[0].protected_reasons,
            [SnapshotProtection::InFlightCreate]
        );
        assert_eq!(
            lifecycle
                .snapshot_cleanup(req, String::new())
                .await
                .unwrap_err()
                .code,
            ErrorCode::Conflict
        );
        drop(pin);
        let Response::ListSnapshots(page) = lifecycle.list_snapshots(None).await.unwrap() else {
            panic!()
        };
        assert!(page.snapshots[0].protected_reasons.is_empty());
    }
}
