//! Bounded host-level capacity reservation ledger.
//!
//! Capacity is reserved atomically BEFORE starting an environment and released ONLY after
//! verified container exit (or verified cleanup of a failed start).

use std::collections::BTreeMap;

use mitibox_protocol::{ApiError, EnvironmentId, ErrorCode, ResourceProfile};
use serde::{Deserialize, Serialize};

/// Bounded host-level limits for concurrently reserved environments.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostCapacityLimits {
    pub max_running_environments: u32,
    pub max_total_cpu_millicores: u64,
    pub max_total_memory_mib: u64,
    pub max_total_pids: u64,
    pub max_total_writable_disk_mib: u64,
}

impl Default for HostCapacityLimits {
    fn default() -> Self {
        Self {
            max_running_environments: 8,
            max_total_cpu_millicores: 8_000,
            max_total_memory_mib: 4_096,
            max_total_pids: 2_048,
            max_total_writable_disk_mib: 16_384,
        }
    }
}

/// Snapshot of currently reserved host capacity.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CapacityUsage {
    pub running_environments: u32,
    pub cpu_millicores: u64,
    pub memory_mib: u64,
    pub pids: u64,
    pub writable_disk_mib: u64,
}

/// Tracks per-environment reservations against `HostCapacityLimits`.
#[derive(Debug, Clone)]
pub struct CapacityLedger {
    limits: HostCapacityLimits,
    reservations: BTreeMap<EnvironmentId, ResourceProfile>,
    used: CapacityUsage,
}

impl CapacityLedger {
    pub fn new(limits: HostCapacityLimits) -> Self {
        Self {
            limits,
            reservations: BTreeMap::new(),
            used: CapacityUsage::default(),
        }
    }

    pub fn limits(&self) -> &HostCapacityLimits {
        &self.limits
    }

    pub fn usage(&self) -> CapacityUsage {
        self.used.clone()
    }

    pub fn is_reserved(&self, env_id: &EnvironmentId) -> bool {
        self.reservations.contains_key(env_id)
    }

    /// Reserve capacity for `env_id` if every bounded host dimension has headroom.
    pub fn try_reserve(
        &mut self,
        env_id: &EnvironmentId,
        resources: &ResourceProfile,
    ) -> Result<(), ApiError> {
        if self.reservations.contains_key(env_id) {
            return Err(ApiError::new(
                ErrorCode::Conflict,
                format!("capacity is already reserved for environment '{env_id}'"),
            ));
        }

        let check = |name: &str, req: u64, cur: u64, limit: u64| -> Result<(), ApiError> {
            let avail = limit.saturating_sub(cur);
            if cur.saturating_add(req) > limit {
                return Err(ApiError::new(
                    ErrorCode::ResourceLimitExceeded,
                    format!(
                        "insufficient host capacity for '{name}': requested {req}, available {avail}, limit {limit}"
                    ),
                )
                .with_detail("capacity_resource", name)
                .with_detail("requested", req.to_string())
                .with_detail("available", avail.to_string())
                .with_detail("limit", limit.to_string()));
            }
            Ok(())
        };

        check(
            "running_environments",
            1,
            self.used.running_environments as u64,
            self.limits.max_running_environments as u64,
        )?;
        check(
            "cpu_millicores",
            resources.cpu_millicores as u64,
            self.used.cpu_millicores,
            self.limits.max_total_cpu_millicores,
        )?;
        check(
            "memory_mib",
            resources.memory_mib as u64,
            self.used.memory_mib,
            self.limits.max_total_memory_mib,
        )?;
        check(
            "pids",
            resources.pids_max as u64,
            self.used.pids,
            self.limits.max_total_pids,
        )?;
        check(
            "writable_disk_mib",
            resources.writable_disk_mib as u64,
            self.used.writable_disk_mib,
            self.limits.max_total_writable_disk_mib,
        )?;

        self.add_reservation(env_id.clone(), resources.clone());
        Ok(())
    }

    /// Record capacity unconditionally during startup reconciliation for an adopted running or
    /// uncertain environment that already holds host resources.
    pub fn force_reserve(&mut self, env_id: &EnvironmentId, resources: &ResourceProfile) {
        if self.reservations.contains_key(env_id) {
            return;
        }
        self.add_reservation(env_id.clone(), resources.clone());
    }

    /// Release capacity previously reserved for `env_id` (call ONLY after verified exit/cleanup).
    pub fn release(&mut self, env_id: &EnvironmentId) -> bool {
        let Some(prev) = self.reservations.remove(env_id) else {
            return false;
        };
        self.used.running_environments = self.used.running_environments.saturating_sub(1);
        self.used.cpu_millicores = self
            .used
            .cpu_millicores
            .saturating_sub(prev.cpu_millicores as u64);
        self.used.memory_mib = self.used.memory_mib.saturating_sub(prev.memory_mib as u64);
        self.used.pids = self.used.pids.saturating_sub(prev.pids_max as u64);
        self.used.writable_disk_mib = self
            .used
            .writable_disk_mib
            .saturating_sub(prev.writable_disk_mib as u64);
        true
    }

    fn add_reservation(&mut self, env_id: EnvironmentId, resources: ResourceProfile) {
        self.used.running_environments = self.used.running_environments.saturating_add(1);
        self.used.cpu_millicores = self
            .used
            .cpu_millicores
            .saturating_add(resources.cpu_millicores as u64);
        self.used.memory_mib = self
            .used
            .memory_mib
            .saturating_add(resources.memory_mib as u64);
        self.used.pids = self.used.pids.saturating_add(resources.pids_max as u64);
        self.used.writable_disk_mib = self
            .used
            .writable_disk_mib
            .saturating_add(resources.writable_disk_mib as u64);
        self.reservations.insert(env_id, resources);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env_id(hex_char: char) -> EnvironmentId {
        EnvironmentId::parse(format!("env_{}", hex_char.to_string().repeat(16))).unwrap()
    }

    fn profile(cpu: u32, mem: u32, pids: u32, disk: u32) -> ResourceProfile {
        ResourceProfile {
            cpu_millicores: cpu,
            memory_mib: mem,
            pids_max: pids,
            writable_disk_mib: disk,
            ..ResourceProfile::default()
        }
    }

    #[test]
    fn enforces_every_host_capacity_dimension_and_releases_cleanly() {
        let mut ledger = CapacityLedger::new(HostCapacityLimits {
            max_running_environments: 2,
            max_total_cpu_millicores: 1000,
            max_total_memory_mib: 512,
            max_total_pids: 128,
            max_total_writable_disk_mib: 256,
        });

        let a = env_id('a');
        let b = env_id('b');
        let c = env_id('c');

        ledger.try_reserve(&a, &profile(500, 256, 64, 128)).unwrap();
        assert!(ledger.is_reserved(&a));
        // Double reserve rejected
        assert_eq!(
            ledger.try_reserve(&a, &profile(100, 64, 16, 64)).unwrap_err().code,
            ErrorCode::Conflict
        );

        // Over CPU
        let cpu_err = ledger.try_reserve(&b, &profile(600, 64, 16, 64)).unwrap_err();
        assert_eq!(cpu_err.code, ErrorCode::ResourceLimitExceeded);
        assert_eq!(
            cpu_err.details.get("capacity_resource").map(String::as_str),
            Some("cpu_millicores")
        );
        // Over memory
        assert_eq!(
            ledger.try_reserve(&b, &profile(100, 300, 16, 64)).unwrap_err().details["capacity_resource"],
            "memory_mib"
        );
        // Over pids
        assert_eq!(
            ledger.try_reserve(&b, &profile(100, 64, 80, 64)).unwrap_err().details["capacity_resource"],
            "pids"
        );
        // Over disk
        assert_eq!(
            ledger.try_reserve(&b, &profile(100, 64, 16, 150)).unwrap_err().details["capacity_resource"],
            "writable_disk_mib"
        );

        // Fits exactly
        ledger.try_reserve(&b, &profile(500, 256, 64, 128)).unwrap();
        // Over max_running_environments
        let env_err = ledger.try_reserve(&c, &profile(100, 64, 16, 64)).unwrap_err();
        assert_eq!(env_err.details["capacity_resource"], "running_environments");

        // Release frees capacity
        assert!(ledger.release(&a));
        assert!(!ledger.release(&a));
        assert_eq!(ledger.usage().running_environments, 1);
        assert_eq!(ledger.usage().cpu_millicores, 500);
        ledger.try_reserve(&c, &profile(500, 256, 64, 128)).unwrap();
        assert_eq!(ledger.usage().running_environments, 2);
    }
}
