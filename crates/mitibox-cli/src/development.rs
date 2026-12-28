use mitibox_protocol::{DevelopmentMode, EnvironmentDetail, EnvironmentState};

pub fn print_requested_development(detail: &EnvironmentDetail) {
    if detail
        .development
        .as_ref()
        .is_some_and(|r| r.requested == DevelopmentMode::Trusted)
    {
        print_development(detail);
    }
}

pub fn print_development(detail: &EnvironmentDetail) {
    let Some(report) = &detail.development else {
        return;
    };
    println!(
        "development: requested={:?} effective={:?}",
        report.requested, report.effective
    );
    if let Some(project) = &report.project_id {
        println!("project:     {project}");
    }
    if let Some(reason) = &report.fallback_reason {
        if reason == "project_not_authorized" {
            println!("fallback:    Trusted development is no longer allowed for this project.");
        } else {
            println!("fallback:    {reason}");
        }
    }
    if let Some(limits) = &report.enforcement {
        println!(
            "cgroup v2:   cpu={}m mem={}MiB pids={}",
            limits.cpu_millicores, limits.memory_mib, limits.pids_max
        );
        println!(
            "disk limits: {}MiB persistent (quota) + {}MiB tmpfs",
            limits.persistent_quota_bytes / (1024 * 1024),
            limits.tmpfs_mib
        );
    } else if detail.state == EnvironmentState::Running {
        println!("limits:      No enforcement measurements available");
    }
    let t = &report.timings;
    if t.create_us.is_some() || t.start_us.is_some() || t.first_shell_us.is_some() {
        println!("startup timings:");
    }
    for (name, value) in [
        ("create", t.create_us),
        ("  snapshot validation", t.snapshot_validation_us),
        ("start", t.start_us),
        ("  input validation", t.start_validation_us),
        ("  quota mount", t.quota_mount_us),
        ("first PTY spawn", t.first_shell_us),
    ] {
        if let Some(us) = value {
            println!("  {name:<24} {:>10.3} ms", us as f64 / 1000.0);
        }
    }
    if report.requested == DevelopmentMode::Trusted {
        let index = if t.snapshot_index_reused {
            "reused"
        } else {
            "not reused"
        };
        println!("snapshot index at creation: {index}");
    }
    if t.container_inspections != 0 {
        println!("container inspections: {}", t.container_inspections);
    }
}
