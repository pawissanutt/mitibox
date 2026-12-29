//! Which projects the managed daemon lets use Rust. Saved with the installation, so the same
//! permission applies at every start; environment variables never add to it.
use std::collections::{BTreeMap, BTreeSet};

use mitibox_protocol::{ProjectId, RustCacheBudgetConfig};
use mitibox_runtime::{PinnedImageRef, RustCacheStoreManager};
use serde::{Deserialize, Serialize};

use super::probe::{Observation, State};
use super::report::Report;
use super::store::Config;
use super::{Args, Result};

const BOUNDARY: &str = "local-trusted";

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RustAccess {
    /// The pinned rust-shell image of the build that was installed when a project was last allowed.
    pub image: String,
    pub projects: BTreeSet<String>,
    /// Projects that may also use Forge, which needs trusted development.
    pub forge_projects: BTreeSet<String>,
    /// Allowed projects whose Rust cache has its own limit in bytes. Absent in older records.
    #[serde(default)]
    pub cache_limits: BTreeMap<String, u64>,
}

/// Whether `args` ask for a change that only `daemon rust` makes.
pub fn requested(args: &Args) -> bool {
    [
        &args.allow,
        &args.withdraw,
        &args.cache_limit,
        &args.default_cache_limit,
    ]
    .iter()
    .any(|flag| flag.is_some())
}

/// The cache limits after `--cache-limit` or `--default-cache-limit`. They take effect only while
/// Rust is on, so only an allowed project has one.
fn limit(now: Option<&RustAccess>, args: &Args) -> Result<Option<RustAccess>> {
    let (project, bytes) = match (&args.cache_limit, &args.default_cache_limit) {
        (Some(limit), _) => {
            let parsed = limit
                .split_once('=')
                .and_then(|(project, bytes)| Some((project, bytes.parse::<u64>().ok()?)))
                .filter(|(_, bytes)| *bytes > 0);
            let (project, bytes) = parsed.ok_or("Pass --cache-limit PROJECT=BYTES")?;
            (project, Some(bytes))
        }
        (None, Some(project)) => (project.as_str(), None),
        (None, None) => {
            return Err(
                "Pass --allow, --withdraw or --default-cache-limit PROJECT, or --cache-limit PROJECT=BYTES"
                    .into(),
            )
        }
    };
    let mut next = now
        .filter(|rust| rust.projects.contains(project))
        .cloned()
        .ok_or_else(|| format!("Allow {project} to use Rust before changing its cache limit"))?;
    match bytes {
        Some(bytes) => next.cache_limits.insert(project.to_owned(), bytes),
        None => next.cache_limits.remove(project),
    };
    next.check()?;
    Ok(Some(next))
}

impl RustAccess {
    /// `mitiboxd` reads an empty project list as "every project", so one is never accepted here.
    pub fn check(&self) -> Result<()> {
        PinnedImageRef::parse(&self.image).map_err(|e| e.message)?;
        if self.projects.is_empty() || !self.forge_projects.is_subset(&self.projects) {
            return Err("Invalid Rust projects in manager.json".into());
        }
        for project in &self.projects {
            ProjectId::parse(project.as_str()).map_err(|e| e.to_string())?;
        }
        let limited =
            |(project, bytes): (&String, &u64)| self.projects.contains(project) && *bytes > 0;
        if !self.cache_limits.iter().all(limited) {
            return Err("Invalid Rust cache limits in manager.json".into());
        }
        Ok(())
    }

    pub fn argv(&self) -> Vec<String> {
        let mut args = vec![
            "--rust-image".into(),
            self.image.clone(),
            "--rust-trust-boundary".into(),
            BOUNDARY.into(),
        ];
        for project in &self.projects {
            args.extend(["--rust-allow-project".into(), project.clone()]);
        }
        for project in &self.forge_projects {
            args.extend(["--trusted-dev-project".into(), project.clone()]);
        }
        for (project, bytes) in &self.cache_limits {
            args.extend(["--rust-cache-project".into(), format!("{project}={bytes}")]);
        }
        args
    }
}

/// The permission after the requested change. `image` is what the installed build names.
pub fn change(
    now: Option<&RustAccess>,
    args: &Args,
    image: Option<&str>,
) -> Result<Option<RustAccess>> {
    let (raw, allow) = match (&args.allow, &args.withdraw) {
        (Some(project), None) => (project, true),
        (None, Some(project)) => (project, false),
        _ => return limit(now, args),
    };
    let project = ProjectId::parse(raw.as_str())
        .map_err(|e| e.to_string())?
        .as_str()
        .to_owned();
    if !allow {
        let Some(mut next) = now.cloned() else {
            return Ok(None);
        };
        next.projects.remove(&project);
        next.forge_projects.remove(&project);
        next.cache_limits.remove(&project);
        return Ok((!next.projects.is_empty()).then_some(next));
    }
    let mut next = now.cloned().unwrap_or_else(|| RustAccess {
        image: String::new(),
        projects: BTreeSet::new(),
        forge_projects: BTreeSet::new(),
        cache_limits: BTreeMap::new(),
    });
    next.image = image
        .ok_or("The installed build names no rust-shell image")?
        .to_owned();
    if args.forge {
        next.forge_projects.insert(project.clone());
    }
    next.projects.insert(project);
    next.check()?;
    Ok(Some(next))
}

impl Config {
    /// Offline builds read the limits that the daemon last wrote, and a daemon that stays stopped
    /// or has Rust off writes none. `None` while neither has any.
    fn cache_budgets(&self) -> Result<Option<(RustCacheStoreManager, RustCacheBudgetConfig)>> {
        let limited = self.rust.iter().any(|rust| !rust.cache_limits.is_empty());
        if !limited && !self.state_dir.join("rust-cache-meta").exists() {
            return Ok(None);
        }
        let store = RustCacheStoreManager::open_with_persisted_budgets(&self.state_dir)
            .map_err(|e| e.message)?;
        let budgets = store.effective_budgets().map_err(|e| e.message)?;
        Ok(Some((store, budgets)))
    }

    /// Called only while the daemon is stopped.
    fn save_cache_limits(&self) -> Result<()> {
        let Some((store, mut budgets)) = self.cache_budgets()? else {
            return Ok(());
        };
        let mut limits = BTreeMap::new();
        for (project, bytes) in self.rust.iter().flat_map(|rust| &rust.cache_limits) {
            let project = ProjectId::parse(project.as_str()).map_err(|e| e.to_string())?;
            limits.insert(project, *bytes);
        }
        if budgets.per_project_max_bytes != limits {
            budgets.per_project_max_bytes = limits;
            store.save_budgets(&budgets).map_err(|e| e.message)?;
        }
        Ok(())
    }

    /// Save the permission and restart a running daemon with it. If that daemon does not become
    /// ready, the previous permission and daemon come back.
    pub(super) async fn change_rust(
        &mut self,
        next: Option<RustAccess>,
        before: &Observation,
        report: &mut Report,
    ) -> Result<Observation> {
        // Limits that cannot be read stop the change here, not a daemon that works.
        self.cache_budgets()?;
        self.stop(before).await?;
        let previous = std::mem::replace(&mut self.rust, next);
        let change = async {
            self.save()?;
            self.save_cache_limits()?;
            if before.state == State::Healthy {
                self.start().await
            } else {
                self.confirm_stopped().await
            }
        }
        .await;
        let error = match change {
            Ok(after) => return Ok(after),
            Err(error) => error,
        };
        self.rust = previous;
        let restore = async {
            self.save()?;
            let limits = self.save_cache_limits();
            // The daemon that worked comes back whatever became of the limits.
            if before.state == State::Healthy {
                self.start().await?;
            }
            limits
        }
        .await;
        match restore {
            Ok(()) => {
                report.outcome = "rolled_back";
                Err(error)
            }
            Err(restore) => Err(format!(
                "Change failed: {error}. The previous permission could not be restored: {restore}."
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_project_list_never_reaches_the_daemon() {
        let mut access = RustAccess {
            image: format!("localhost/mitibox-rust-shell@sha256:{}", "c".repeat(64)),
            projects: BTreeSet::from(["demo".into()]),
            forge_projects: BTreeSet::new(),
            cache_limits: BTreeMap::new(),
        };
        access.check().unwrap();
        access.projects.clear();
        assert!(access.check().is_err());
        access.projects.insert("demo".into());
        access.forge_projects.insert("other".into());
        assert!(access.check().is_err());
    }
}
