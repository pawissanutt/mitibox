use super::*;
use mitibox_protocol::{ResourceProfile, StoragePreset};

// At most the mount allowances separate the persistent requirement from the
// total. The split can dip when two mounts grow at the same MiB boundary.
fn minimum_total(bytes: u64) -> Option<u32> {
    let first = u32::try_from(bytes.div_ceil(1024 * 1024)).ok()?;
    (first.max(ResourceProfile::MIN_WRITABLE_DISK_MIB)..=ResourceProfile::MAX_WRITABLE_DISK_MIB)
        .find(|&n| {
            WritableBudgetSplit::from_total_mib(n).is_ok_and(|s| s.persistent_bytes() >= bytes)
        })
}

fn size(bytes: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    if bytes < MIB {
        format!("{bytes} bytes")
    } else {
        format!("{} MiB", bytes.div_ceil(MIB))
    }
}

pub(super) fn recommend(report: &mut Report) -> Result<(), ApiError> {
    let r = &report.request;
    let advice = &mut report.advice;
    let mut blocked = false;
    if !report.dependencies_enabled {
        advice.push("Dependencies are disabled. Even prepared bundles need this store.".into());
        blocked = true;
    }
    if let Some(n) = report.scratch_shortfall_bytes.filter(|&n| n > 0) {
        advice.push(format!("Free {} for staging or change TMPDIR.", size(n)));
        blocked = true;
    }
    if r.seed_bytes > 0 && !report.warm_seeds_enabled {
        advice.push("Warm seeds are disabled. Plan a cold build instead.".into());
        blocked = true;
    }
    if let Some(n) = report.disk_shortfall_bytes.filter(|&n| n > 0) {
        advice.push(format!(
            "Free {} on the state filesystem or reduce the peak.",
            size(n)
        ));
        blocked = true;
    }
    for (scope, budget) in [
        ("Global cache", &report.global),
        ("Dependency store", &report.dependencies),
        ("Seed store", &report.warm_seeds),
        ("Project cache", &report.project),
    ] {
        let n = budget.shortfall_bytes;
        if n > 0 {
            if n > budget.allocated_bytes.saturating_sub(budget.pinned_bytes) {
                advice.push(format!(
                    "{scope}: raise the cap by {} or build less.",
                    size(n)
                ));
            } else {
                advice.push(format!("{scope}: free {} or raise the cap.", size(n)));
            }
        }
    }
    blocked |= report.global.shortfall_bytes > 0
        || report.dependencies.shortfall_bytes > 0
        || report.warm_seeds.shortfall_bytes > 0;
    let project_max_bytes = report
        .project
        .limit_bytes
        .filter(|_| report.project.shortfall_bytes > 0)
        .map(|limit| add(limit, report.project.shortfall_bytes))
        .transpose()?;
    let mut seed_writable_disk_mib = None;
    if report.seed_shortfall_bytes > 0 {
        seed_writable_disk_mib = minimum_total(r.seed_quota_bytes.unwrap_or(0));
        advice.push(format!(
            "Seed builder needs {} more persistent space.",
            size(report.seed_shortfall_bytes)
        ));
        if seed_writable_disk_mib.is_none() {
            advice.push("The build exceeds the maximum seed builder quota.".into());
            blocked = true;
        }
    }
    let mut writable_disk_mib = None;
    if report.private_shortfall_bytes > 0 || report.host_shortfall_mib > 0 {
        if report.private_shortfall_bytes > 0 {
            advice.push(format!(
                "Each environment needs {} more persistent space.",
                size(report.private_shortfall_bytes)
            ));
        }
        if report.host_shortfall_mib > 0 {
            advice.push(format!(
                "Host quota is short by {} MiB. Try fewer concurrent starts.",
                report.host_shortfall_mib
            ));
        }
        if r.mode == Mode::Retained {
            advice.push("Retained quotas are fixed. Build less or create a larger copy.".into());
            blocked = true;
        } else {
            writable_disk_mib = minimum_total(report.private_peak_bytes);
            if let Some(mib) = writable_disk_mib {
                let needed = u64::from(mib) * u64::from(r.environments);
                let available = report
                    .host_limit_mib
                    .saturating_sub(report.host_reserved_mib);
                if needed > available {
                    advice.push(format!("Even minimum quotas need {needed} MiB on the host; {available} MiB is available."));
                    blocked = true;
                }
            } else {
                advice.push("The build exceeds the maximum environment quota.".into());
                blocked = true;
            }
        }
    }
    if r.seed_bytes > 0 {
        advice.push("For repeated edits, prefer a retained private target.".into());
    }
    if blocked {
        advice.push("Try a smaller build. A project preset alone cannot make this fit.".into());
    }
    let change = project_max_bytes.is_some()
        || writable_disk_mib.is_some()
        || seed_writable_disk_mib.is_some();
    report.verdict = if blocked || change {
        StorageVerdict::Insufficient
    } else if report.unknowns.is_empty() {
        StorageVerdict::Fits
    } else {
        StorageVerdict::Uncertain
    };
    if change && !blocked && report.unknowns.is_empty() {
        report.preset = Some(StoragePreset {
            project_id: r.project_id.clone(),
            project_max_bytes,
            seed_writable_disk_mib,
            writable_disk_mib,
        });
    }
    Ok(())
}
