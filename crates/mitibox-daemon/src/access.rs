//! Active per-`(env_id, run_generation)` access lease tracking and invalidation.
//!
//! Client socket disconnects leave environments running and active leases valid.
//! `StopEnvironment`, generation advances, and deletion invalidate active leases immediately
//! before tearing down container processes so downstream shell/service attachments cannot reuse
//! stale generations.

use std::collections::BTreeMap;
use std::sync::Mutex;

use mitibox_protocol::{EnvironmentId, RunGeneration};
use tokio::sync::watch;

/// Reason an active environment-generation access lease was invalidated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InvalidationReason {
    EnvironmentStopped,
    GenerationChanged,
    EnvironmentDeleted,
}

/// Watchable lease bound strictly to one `(env_id, run_generation)`.
#[derive(Debug, Clone)]
pub struct AccessLease {
    env_id: EnvironmentId,
    generation: RunGeneration,
    rx: watch::Receiver<Option<InvalidationReason>>,
}

impl AccessLease {
    pub fn env_id(&self) -> &EnvironmentId {
        &self.env_id
    }

    pub fn generation(&self) -> RunGeneration {
        self.generation
    }

    pub fn is_valid(&self) -> bool {
        self.rx.borrow().is_none()
    }

    pub fn invalidation_reason(&self) -> Option<InvalidationReason> {
        *self.rx.borrow()
    }

    /// Wait until this lease is invalidated (or the registry drops its sender).
    pub async fn wait_invalidated(&mut self) -> Option<InvalidationReason> {
        loop {
            if let Some(reason) = *self.rx.borrow() {
                return Some(reason);
            }
            if self.rx.changed().await.is_err() {
                return None;
            }
        }
    }
}

type AccessChannelMap = BTreeMap<(EnvironmentId, RunGeneration), watch::Sender<Option<InvalidationReason>>>;

/// Tracks active invalidation channels keyed by `(EnvironmentId, RunGeneration)`.
#[derive(Debug, Default)]
pub struct AccessRegistry {
    channels: Mutex<AccessChannelMap>,
}

impl AccessRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Activate a fresh lease channel for `(env_id, generation)`, invalidating any older
    /// active generations for the same environment.
    pub fn activate(&self, env_id: &EnvironmentId, generation: RunGeneration) {
        let mut map = self.channels.lock().expect("access registry lock");
        let stale_keys: Vec<(EnvironmentId, RunGeneration)> = map
            .keys()
            .filter(|(id, gen)| id == env_id && *gen != generation)
            .cloned()
            .collect();
        for key in stale_keys {
            if let Some(tx) = map.remove(&key) {
                let _ = tx.send(Some(InvalidationReason::GenerationChanged));
            }
        }
        let key = (env_id.clone(), generation);
        map.entry(key).or_insert_with(|| watch::channel(None).0);
    }

    /// Subscribe to the currently active access lease for `(env_id, generation)`.
    pub fn subscribe(
        &self,
        env_id: &EnvironmentId,
        generation: RunGeneration,
    ) -> Option<AccessLease> {
        let map = self.channels.lock().expect("access registry lock");
        let tx = map.get(&(env_id.clone(), generation))?;
        if tx.borrow().is_some() {
            return None;
        }
        Some(AccessLease {
            env_id: env_id.clone(),
            generation,
            rx: tx.subscribe(),
        })
    }

    /// Immediately invalidate active access for `(env_id, generation)`.
    pub fn invalidate(
        &self,
        env_id: &EnvironmentId,
        generation: RunGeneration,
        reason: InvalidationReason,
    ) {
        let mut map = self.channels.lock().expect("access registry lock");
        if let Some(tx) = map.remove(&(env_id.clone(), generation)) {
            let _ = tx.send(Some(reason));
        }
    }

    /// Immediately invalidate all active access channels for `env_id`.
    pub fn invalidate_all_for_env(&self, env_id: &EnvironmentId, reason: InvalidationReason) {
        let mut map = self.channels.lock().expect("access registry lock");
        let keys: Vec<(EnvironmentId, RunGeneration)> = map
            .keys()
            .filter(|(id, _)| id == env_id)
            .cloned()
            .collect();
        for key in keys {
            if let Some(tx) = map.remove(&key) {
                let _ = tx.send(Some(reason));
            }
        }
    }
}
