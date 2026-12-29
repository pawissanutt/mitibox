mod report;
use super::*;
use mitibox_protocol::{
    RustStorageMode, RustStoragePreflightReport as Report, RustStoragePreflightRequest,
    StorageBudget, StorageVerdict,
};
use report::print_report;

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
    after_help = "Use allocated MiB for disk and logical sizes plus 4 KiB per entry for quota.\nExit 0: fits the estimates. Exit 3: shortfall or unknowns."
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
    /// Seed builder's peak quota charge, including entry overhead.
    #[arg(long)]
    seed_quota_mib: Option<u32>,
    /// Peak new quota charge per copy through invalidation.
    ///
    /// Include reflinked files or the full Forge store copy.
    #[arg(long)]
    quota_growth_mib: Option<u32>,
    /// Existing quota usage per stopped copy. Pass its limit too.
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
            scratch_free_bytes: if p.dependency_mib > 0 {
                doctor::probe::scratch_available_bytes(&std::env::temp_dir())
            } else {
                None
            },
            seed_quota_bytes: p.seed_quota_mib.map(bytes),
            quota_growth_bytes: p.quota_growth_mib.map(bytes),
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
