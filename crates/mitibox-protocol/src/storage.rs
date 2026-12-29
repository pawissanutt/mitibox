//! Read-only disk planning for one project's Rust build. Sizes are allocated bytes
//! unless marked MiB. Missing growth estimates are unknown, never zero-cost reuse.
use crate::ProjectId;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RustStorageMode {
    Cold,
    Retained,
    ForgeStore,
    CargoTarget,
    ForgeTarget,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustStoragePreflightRequest {
    pub project_id: ProjectId,
    pub mode: RustStorageMode,
    pub environments: u32,
    pub writable_disk_mib: u32,
    pub seed_writable_disk_mib: u32,
    /// New shared bundle, including manifests. Zero reuses a prepared bundle.
    #[serde(default)]
    pub dependency_bytes: u64,
    /// Temporary vendor tree, Cargo home and preparation workspace.
    #[serde(default)]
    pub staging_bytes: Option<u64>,
    /// Available bytes on the preparation caller's temporary filesystem.
    #[serde(default)]
    pub scratch_free_bytes: Option<u64>,
    /// Shared seed size. Forge store copies also cost this much per environment.
    #[serde(default)]
    pub seed_bytes: u64,
    /// Reuse an existing publication instead of budgeting for a new one.
    #[serde(default)]
    pub reuse_seed: bool,
    /// Producer workspace peak before sealing. Unknown if omitted for a new seed.
    #[serde(default)]
    pub seed_build_bytes: Option<u64>,
    /// Peak logical quota charge during seed production, including entry overhead.
    #[serde(default)]
    pub seed_quota_bytes: Option<u64>,
    /// Peak new quota charge per copy, including restore, overhead and invalidation.
    #[serde(default)]
    pub quota_growth_bytes: Option<u64>,
    /// Existing quota usage per stopped environment. Already on disk.
    #[serde(default)]
    pub retained_bytes: u64,
    /// Per-environment growth including sources and build scratch, excluding store copies.
    #[serde(default)]
    pub private_growth_bytes: Option<u64>,
    /// Additional private bytes per environment with old artifacts still present.
    #[serde(default)]
    pub invalidation_bytes: Option<u64>,
    /// Free space the caller wants to keep on the state filesystem.
    #[serde(default)]
    pub headroom_bytes: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageVerdict {
    Fits,
    Insufficient,
    Uncertain,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageBudget {
    pub limit_bytes: Option<u64>,
    pub allocated_bytes: u64,
    pub reserved_bytes: u64,
    /// Subset of allocated bytes, not an extra charge.
    pub pinned_bytes: u64,
    pub additional_bytes: u64,
    pub shortfall_bytes: u64,
}

/// Additional disk peaks for successive phases, excluding existing reservations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoragePeaks {
    pub dependency_staging_bytes: u64,
    pub seed_creation_bytes: u64,
    pub environments_bytes: u64,
    pub invalidation_bytes: u64,
    pub peak_bytes: u64,
}

/// Minimum changes for this project, not authorization to apply them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoragePreset {
    pub project_id: ProjectId,
    pub project_max_bytes: Option<u64>,
    pub seed_writable_disk_mib: Option<u32>,
    pub writable_disk_mib: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RustStoragePreflightReport {
    pub verdict: StorageVerdict,
    pub request: RustStoragePreflightRequest,
    pub free_bytes: Option<u64>,
    pub peaks: StoragePeaks,
    pub disk_shortfall_bytes: Option<u64>,
    pub scratch_shortfall_bytes: Option<u64>,
    pub project: StorageBudget,
    pub global: StorageBudget,
    pub dependencies: StorageBudget,
    pub warm_seeds: StorageBudget,
    pub dependencies_enabled: bool,
    pub warm_seeds_enabled: bool,
    pub seed_persistent_bytes: u64,
    pub seed_shortfall_bytes: u64,
    pub persistent_bytes: u64,
    /// Persistent quota charge, distinct from new physical disk allocation.
    pub private_peak_bytes: u64,
    pub private_shortfall_bytes: u64,
    pub host_limit_mib: u64,
    pub host_reserved_mib: u64,
    pub host_shortfall_mib: u64,
    pub unknowns: Vec<String>,
    pub advice: Vec<String>,
    pub preset: Option<StoragePreset>,
}
