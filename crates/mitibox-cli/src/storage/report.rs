use super::*;

fn mib(bytes: u64) -> String {
    if bytes > 0 && bytes < MIB / 100 {
        "<0.01".into()
    } else if bytes % MIB == 0 {
        (bytes / MIB).to_string()
    } else {
        format!("{:.2}", bytes as f64 / MIB as f64)
    }
}

fn budget(label: &str, b: &StorageBudget) {
    println!(
        "{label:<14} {:>9} {:>9} {:>9} {:>9} {:>9}",
        mib(b.allocated_bytes),
        mib(b.pinned_bytes),
        mib(b.reserved_bytes),
        mib(b.additional_bytes),
        b.limit_bytes.map(mib).unwrap_or_else(|| "none".into())
    );
}

pub(super) fn print_report(r: &Report) {
    let status = match r.verdict {
        StorageVerdict::Fits => "Fits the estimates",
        StorageVerdict::Insufficient => "Not enough capacity",
        StorageVerdict::Uncertain => "More information needed",
    };
    let p = &r.request;
    let peaks = &r.peaks;
    println!("{status} · {}", p.project_id);
    if !r.unknowns.is_empty() {
        println!("Only known costs are shown. Actual peaks may be higher.");
        for line in &r.unknowns {
            println!("  {line}");
        }
        if p.private_growth_bytes.is_none() {
            println!("  Supply --private-growth-mib for each copy.");
        }
        if p.quota_growth_bytes.is_none() {
            println!("  Supply --quota-growth-mib for each copy.");
        }
        if p.invalidation_bytes.is_none() {
            println!("  Supply --invalidation-mib for the rebuild.");
        }
        println!();
    }
    let staging_unknown = p.dependency_bytes > 0 && p.staging_bytes.is_none();
    let seed_unknown = p.seed_bytes > 0 && !p.reuse_seed && p.seed_build_bytes.is_none();
    let growth_unknown = p.private_growth_bytes.is_none();
    let rebuild_unknown = growth_unknown || p.invalidation_bytes.is_none();
    let peak = |bytes, unknown| {
        if unknown {
            "unknown".to_string()
        } else {
            mib(bytes)
        }
    };
    let label = if staging_unknown || seed_unknown || rebuild_unknown {
        "known subtotal"
    } else {
        "new at peak"
    };
    println!(
        "Disk (MiB): {} free, {} {label}, {} to leave free",
        r.free_bytes.map(mib).unwrap_or_else(|| "unknown".into()),
        mib(peaks.peak_bytes),
        mib(p.headroom_bytes)
    );
    println!(
        "  Staging {} · seed {}\n  Environments {} · invalidated {}",
        peak(peaks.dependency_staging_bytes, staging_unknown),
        peak(peaks.seed_creation_bytes, seed_unknown),
        peak(peaks.environments_bytes, growth_unknown),
        peak(peaks.invalidation_bytes, rebuild_unknown)
    );
    if let Some(free) = p.scratch_free_bytes {
        println!("  Temporary filesystem: {} free", mib(free));
    }
    println!(
        "\n{:<14}{:>10}{:>10}{:>10}{:>10}{:>10}",
        "Cache (MiB)", "Used", "Pinned", "Reserved", "New peak", "Limit"
    );
    budget("Project", &r.project);
    budget("Global", &r.global);
    budget("Dependencies", &r.dependencies);
    budget("Warm seeds", &r.warm_seeds);
    println!("Pinned bytes are included in used space.");
    println!("\nWritable disk (MiB)");
    if p.seed_bytes > 0 && !p.reuse_seed {
        println!(
            "  Seed builder: peak {}, persistent cap {} of {} total",
            p.seed_quota_bytes
                .map(mib)
                .unwrap_or_else(|| "unknown".into()),
            mib(r.seed_persistent_bytes),
            p.seed_writable_disk_mib
        );
    }
    println!(
        "  Per copy: peak {}, persistent cap {} of {} total",
        peak(r.private_peak_bytes, p.quota_growth_bytes.is_none()),
        mib(r.persistent_bytes),
        p.writable_disk_mib
    );
    println!(
        "  Host: {} reserved of {}, plus {} × {} requested",
        r.host_reserved_mib, r.host_limit_mib, p.environments, p.writable_disk_mib
    );
    if !r.advice.is_empty() {
        println!();
        for line in &r.advice {
            println!("{line}");
        }
    }
    if let Some(s) = &r.preset {
        println!("\nSuggested minimums for this project (not applied):");
        if let Some(n) = s.project_max_bytes {
            println!("  mitiboxd: --rust-cache-project {}={n}", s.project_id);
        }
        if let Some(n) = s.seed_writable_disk_mib {
            println!("  rust seed build: --writable-disk-mib {n}");
        }
        if let Some(n) = s.writable_disk_mib {
            println!("  env create: --writable-disk-mib {n}");
        }
    }
}
