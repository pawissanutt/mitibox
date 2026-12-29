use super::*;
use mitibox_protocol::{
    RustStorageMode, RustStoragePreflightReport as Report, RustStoragePreflightRequest,
    StorageBudget, StorageVerdict,
};

pub(super) const SEED_DISK_MIB: u32 = 512;
const MIB: u64 = 1024 * 1024;

#[derive(Clone, Copy, Debug, ValueEnum)]
enum Mode {
    Cold,
    Retained,
    ForgeStore,
    CargoTarget,
    ForgeTarget,
}

#[derive(Debug, Args)]
#[command(
    after_help = "Use allocated MiB, not logical file sizes. Missing growth estimates give a\nlower bound. Exit 0: fits the estimates. Exit 3: shortfall or unknowns."
)]
pub(super) struct Plan {
    /// Project whose shared cache budget applies.
    #[arg(long)]
    project: ProjectId,
    /// cold, retained, forge-store, cargo-target or forge-target
    #[arg(long, value_enum, hide_possible_values = true)]
    mode: Mode,
    /// Concurrent starts sharing one bundle and seed.
    #[arg(long, default_value_t = 1)]
    environments: u32,
    /// New bundle with manifests. Omit to reuse one.
    #[arg(long, default_value_t = 0)]
    dependency_mib: u32,
    /// Temporary vendor tree, Cargo home and preparation workspace.
    #[arg(long)]
    staging_mib: Option<u32>,
    /// Target or Forge store size, including the manifest.
    #[arg(long, default_value_t = 0)]
    seed_mib: u32,
    /// Reuse a published seed instead of creating one.
    #[arg(long, conflicts_with = "seed_build_mib")]
    reuse_seed: bool,
    /// Seed producer peak before sealing.
    #[arg(long)]
    seed_build_mib: Option<u32>,
    /// Existing usage per stopped copy. Also pass its writable quota.
    #[arg(long, requires = "writable_disk_mib")]
    retained_mib: Option<u32>,
    /// Private growth per copy, excluding Forge store copies.
    ///
    /// For a target seed use measured CoW growth, not a full copy.
    #[arg(long)]
    private_growth_mib: Option<u32>,
    /// Extra writes per copy on invalidation, with old artifacts present.
    #[arg(long)]
    invalidation_mib: Option<u32>,
    /// Free space to leave on the state filesystem.
    #[arg(long, default_value_t = 0)]
    headroom_mib: u32,
    /// Quota for each environment. Defaults to the env create profile.
    #[arg(long)]
    writable_disk_mib: Option<u32>,
    /// Separate quota for rust seed build.
    #[arg(long, default_value_t = SEED_DISK_MIB)]
    seed_writable_disk_mib: u32,
}

impl From<Plan> for RustStoragePreflightRequest {
    fn from(p: Plan) -> Self {
        let bytes = |mib: u32| u64::from(mib) * MIB;
        Self {
            project_id: p.project,
            mode: match p.mode {
                Mode::Cold => RustStorageMode::Cold,
                Mode::Retained => RustStorageMode::Retained,
                Mode::ForgeStore => RustStorageMode::ForgeStore,
                Mode::CargoTarget => RustStorageMode::CargoTarget,
                Mode::ForgeTarget => RustStorageMode::ForgeTarget,
            },
            environments: p.environments,
            writable_disk_mib: p
                .writable_disk_mib
                .unwrap_or_else(|| ResourceProfile::default().writable_disk_mib),
            seed_writable_disk_mib: p.seed_writable_disk_mib,
            dependency_bytes: bytes(p.dependency_mib),
            staging_bytes: p.staging_mib.map(bytes),
            seed_bytes: bytes(p.seed_mib),
            reuse_seed: p.reuse_seed,
            seed_build_bytes: p.seed_build_mib.map(bytes),
            retained_bytes: bytes(p.retained_mib.unwrap_or(0)),
            private_growth_bytes: p.private_growth_mib.map(bytes),
            invalidation_bytes: p.invalidation_mib.map(bytes),
            headroom_bytes: bytes(p.headroom_mib),
        }
    }
}

pub(super) async fn run(plan: Plan, socket: PathBuf, json: bool) -> Result<i32, String> {
    let mut client = MitiBoxClient::connect(&socket)
        .await
        .map_err(|e| format_client_error(&e, &socket))?;
    let report = client
        .rust_storage_preflight(plan.into())
        .await
        .map_err(|e| format_client_error(&e, &socket))?;
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?
        );
    } else {
        print_report(&report);
    }
    Ok(if report.verdict == StorageVerdict::Fits {
        0
    } else {
        3
    })
}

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

fn print_report(r: &Report) {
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
    if let Some(build) = p.seed_build_bytes {
        println!(
            "  Seed builder: peak {}, persistent cap {} of {} total",
            mib(build),
            mib(r.seed_persistent_bytes),
            p.seed_writable_disk_mib
        );
    }
    println!(
        "  Per copy: peak {}, persistent cap {} of {} total",
        if rebuild_unknown {
            if r.private_peak_bytes == 0 {
                "unknown".into()
            } else {
                format!("at least {}", mib(r.private_peak_bytes))
            }
        } else {
            mib(r.private_peak_bytes)
        },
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
