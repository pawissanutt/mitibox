//! A snapshot, not a dry-run reservation: never reap, acquire leases or plan evictions.
use super::*;
use crate::{rust_warm_seed::MANIFEST_HEADROOM_BYTES, WritableBudgetSplit};
use mitibox_protocol::{
    RustStorageMode as Mode, RustStoragePreflightReport as Report,
    RustStoragePreflightRequest as Request, StorageBudget, StoragePeaks, StorageVerdict,
};
use std::{ffi::CString, os::unix::ffi::OsStrExt};

mod advice;
mod estimate;
use estimate::{estimate, Estimate};
#[cfg(test)]
mod tests;

fn free_bytes(path: &Path) -> Option<u64> {
    let path = CString::new(path.as_os_str().as_bytes()).ok()?;
    let mut stat = std::mem::MaybeUninit::<libc::statvfs>::zeroed();
    // SAFETY: the path is NUL-terminated and statvfs initializes stat on success.
    let stat = unsafe {
        if libc::statvfs(path.as_ptr(), stat.as_mut_ptr()) != 0 {
            return None;
        }
        stat.assume_init()
    };
    stat.f_bavail.checked_mul(stat.f_frsize)
}

fn invalid(message: &str) -> ApiError {
    ApiError::new(ErrorCode::InvalidRequest, message)
}

fn overflow() -> ApiError {
    invalid("storage estimate exceeds the supported byte range")
}

fn add(a: u64, b: u64) -> Result<u64, ApiError> {
    a.checked_add(b).ok_or_else(overflow)
}

impl RustCacheStoreManager {
    pub fn storage_preflight(
        &self,
        req: &Request,
        pins: &[EnvironmentCachePin],
        host_limit_mib: u64,
        host_reserved_mib: u64,
    ) -> Result<Report, ApiError> {
        self.plan_storage(
            req,
            pins,
            host_limit_mib,
            host_reserved_mib,
            free_bytes(&self.state_dir),
        )
    }

    fn plan_storage(
        &self,
        r: &Request,
        pins: &[EnvironmentCachePin],
        host_limit_mib: u64,
        host_reserved_mib: u64,
        free_bytes: Option<u64>,
    ) -> Result<Report, ApiError> {
        let persistent_bytes =
            WritableBudgetSplit::from_total_mib(r.writable_disk_mib)?.persistent_bytes();
        let seed_persistent_bytes =
            WritableBudgetSplit::from_total_mib(r.seed_writable_disk_mib)?.persistent_bytes();
        let Estimate {
            peaks,
            private_peak,
            seed_peak,
            mut unknowns,
        } = estimate(r)?;
        let limits = self.effective_budgets()?;
        // Use unpaginated accounting, including compiler entries and other projects.
        let (reservations, _) = self.scan_reservations(false);
        let (entries, _, uncertain) = self.scan_all_entries(pins, false);
        if uncertain {
            unknowns.push("Some environment pins could not be verified.".into());
        }
        if free_bytes.is_none() {
            unknowns.push("Free space on the state filesystem is unavailable.".into());
        }
        let budget = |store: Option<RustCacheStoreKind>,
                      project: Option<&ProjectId>,
                      limit_bytes: Option<u64>,
                      additional_bytes| {
            let matches = |kind, id: Option<&ProjectId>| {
                store.map_or(true, |s| s == kind) && (project.is_none() || id == project)
            };
            let (pinned_bytes, _, inactive) =
                summarize_scope(&entries, |e| matches(e.store, e.project_id.as_ref()));
            let allocated_bytes = add(pinned_bytes, inactive)?;
            let reserved_bytes = reservations
                .iter()
                .filter(|a| matches(a.store, a.project_id.as_ref()))
                .try_fold(0, |n, a| add(n, a.reserved_bytes))?;
            let required = add(add(allocated_bytes, reserved_bytes)?, additional_bytes)?;
            let shortfall_bytes = if additional_bytes == 0 {
                0
            } else {
                required.saturating_sub(limit_bytes.unwrap_or(u64::MAX))
            };
            Ok::<_, ApiError>(StorageBudget {
                limit_bytes,
                allocated_bytes,
                reserved_bytes,
                pinned_bytes,
                additional_bytes,
                shortfall_bytes,
            })
        };
        use RustCacheStoreKind::{Dependencies, WarmSeeds};
        let shared_peak = add(r.dependency_bytes, seed_peak)?;
        let project = budget(
            None,
            Some(&r.project_id),
            limits.project_budget_bytes(&r.project_id),
            shared_peak,
        )?;
        let global = budget(None, None, limits.global_max_bytes, shared_peak)?;
        let dependencies = budget(
            Some(Dependencies),
            None,
            limits.store_budget_bytes(Dependencies),
            r.dependency_bytes,
        )?;
        let warm_seeds = budget(
            Some(WarmSeeds),
            None,
            limits.store_budget_bytes(WarmSeeds),
            seed_peak,
        )?;
        let required = add(
            add(peaks.peak_bytes, r.headroom_bytes)?,
            global.reserved_bytes,
        )?;
        let host_request = u64::from(r.writable_disk_mib) * u64::from(r.environments);
        let mut report = Report {
            verdict: StorageVerdict::Uncertain,
            request: r.clone(),
            free_bytes,
            peaks,
            disk_shortfall_bytes: free_bytes.map(|n| required.saturating_sub(n)),
            scratch_shortfall_bytes: r
                .staging_bytes
                .zip(r.scratch_free_bytes)
                .map(|(usage, free)| usage.saturating_sub(free)),
            project,
            global,
            dependencies,
            warm_seeds,
            dependencies_enabled: !limits.is_store_disabled(Dependencies),
            warm_seeds_enabled: !limits.is_store_disabled(WarmSeeds),
            seed_persistent_bytes,
            seed_shortfall_bytes: r
                .seed_quota_bytes
                .unwrap_or(0)
                .saturating_sub(seed_persistent_bytes),
            persistent_bytes,
            private_peak_bytes: private_peak,
            private_shortfall_bytes: private_peak.saturating_sub(persistent_bytes),
            host_limit_mib,
            host_reserved_mib,
            host_shortfall_mib: add(host_reserved_mib, host_request)?
                .saturating_sub(host_limit_mib),
            unknowns,
            advice: Vec::new(),
            preset: None,
        };
        advice::recommend(&mut report)?;
        Ok(report)
    }
}
