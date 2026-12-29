use super::*;

pub(super) struct Estimate {
    pub peaks: StoragePeaks,
    pub private_peak: u64,
    pub seed_peak: u64,
    pub unknowns: Vec<String>,
}

pub(super) fn estimate(r: &Request) -> Result<Estimate, ApiError> {
    let seeded = matches!(
        r.mode,
        Mode::CargoTarget | Mode::ForgeTarget | Mode::ForgeStore
    );
    if r.environments == 0 {
        return Err(invalid("plan at least one environment"));
    }
    if seeded != (r.seed_bytes > 0)
        || !seeded && r.seed_build_bytes.is_some()
        || r.seed_build_bytes == Some(0)
    {
        return Err(invalid(
            "only a store or target needs a positive seed size and optional positive build peak",
        ));
    }
    if r.seed_quota_bytes.is_some() && (!seeded || r.reuse_seed) {
        return Err(invalid("a producer quota estimate requires a new seed"));
    }
    if r.reuse_seed && (!seeded || r.seed_build_bytes.is_some()) {
        return Err(invalid(
            "reuse requires a seed and excludes a new producer build",
        ));
    }
    if (r.mode == Mode::Retained) != (r.retained_bytes > 0)
        || r.mode == Mode::Retained && r.dependency_bytes > 0
    {
        return Err(invalid(
            "only retained builds need existing private usage; they reuse their dependencies",
        ));
    }
    if r.staging_bytes.is_some() && r.dependency_bytes == 0 {
        return Err(invalid("staging requires a new dependency bundle"));
    }
    let mut unknowns = Vec::new();
    if r.dependency_bytes > 0 && r.scratch_free_bytes.is_none() {
        unknowns.push("Free space for dependency scratch is unknown.".into());
    }
    if seeded && !r.reuse_seed && r.seed_quota_bytes.is_none() {
        unknowns.push("Estimate the seed builder's logical quota charge.".into());
    }
    if r.quota_growth_bytes.is_none() {
        unknowns.push("Estimate new quota charges, including any reflinked files.".into());
    }
    if r.dependency_bytes > 0 && r.staging_bytes.is_none() {
        unknowns.push("Measure dependency preparation scratch, including the vendor tree.".into());
    }
    if r.private_growth_bytes.is_none() {
        unknowns.push(
            if matches!(r.mode, Mode::CargoTarget | Mode::ForgeTarget) {
                "Measure copy-on-write growth, not the full copy size."
            } else {
                "Estimate private workspace and build growth per environment."
            }
            .into(),
        );
    }
    if r.invalidation_bytes.is_none() {
        unknowns.push("Estimate extra writes when old and rebuilt artifacts coexist.".into());
    }
    let dependency_staging_bytes = add(r.dependency_bytes, r.staging_bytes.unwrap_or(0))?;
    // The producer moves its payload into the sealed entry; it does not copy it again.
    let seed_peak = match r.seed_build_bytes {
        Some(build) => add(build, MANIFEST_HEADROOM_BYTES)?.max(r.seed_bytes),
        None if seeded && !r.reuse_seed => {
            unknowns.push("Estimate the seed builder's workspace peak before sealing.".into());
            r.seed_bytes
        }
        None => 0,
    };
    let seed_creation_bytes = add(r.dependency_bytes, seed_peak)?;
    let shared = add(
        r.dependency_bytes,
        if seed_peak > 0 { r.seed_bytes } else { 0 },
    )?;
    let copies = if r.mode == Mode::ForgeStore {
        r.seed_bytes
    } else {
        0
    };
    let growth = add(copies, r.private_growth_bytes.unwrap_or(0))?;
    let invalidated = add(growth, r.invalidation_bytes.unwrap_or(0))?;
    // quotafs charges file lengths and entries, not exclusive CoW blocks.
    let private_peak = add(
        r.retained_bytes,
        r.quota_growth_bytes.unwrap_or(0).max(copies),
    )?;
    // The producer's quota is clamped to its shared reservation less manifest space.
    let seed_peak = match r.seed_quota_bytes {
        Some(quota) => seed_peak.max(add(quota, MANIFEST_HEADROOM_BYTES)?),
        None => seed_peak,
    };
    let concurrent = |n: u64| {
        add(
            shared,
            n.checked_mul(r.environments.into()).ok_or_else(overflow)?,
        )
    };
    let environments_bytes = concurrent(growth)?;
    let invalidation_bytes = concurrent(invalidated)?;
    let peak_bytes = dependency_staging_bytes
        .max(seed_creation_bytes)
        .max(invalidation_bytes);
    let peaks = StoragePeaks {
        dependency_staging_bytes,
        seed_creation_bytes,
        environments_bytes,
        invalidation_bytes,
        peak_bytes,
    };
    Ok(Estimate {
        peaks,
        private_peak,
        seed_peak,
        unknowns,
    })
}
