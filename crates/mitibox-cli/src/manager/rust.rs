//! Which projects the managed daemon lets use Rust. Saved with the installation, so the same
//! permission applies at every start; environment variables never add to it.
use std::collections::BTreeSet;

use mitibox_protocol::ProjectId;
use mitibox_runtime::PinnedImageRef;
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
        _ => return Err("Pass --allow PROJECT or --withdraw PROJECT".into()),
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
        return Ok((!next.projects.is_empty()).then_some(next));
    }
    let mut next = now.cloned().unwrap_or_else(|| RustAccess {
        image: String::new(),
        projects: BTreeSet::new(),
        forge_projects: BTreeSet::new(),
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
    /// Save the permission and restart a running daemon with it. If that daemon does not become
    /// ready, the previous permission and daemon come back.
    pub(super) async fn change_rust(
        &mut self,
        next: Option<RustAccess>,
        before: &Observation,
        report: &mut Report,
    ) -> Result<Observation> {
        self.stop(before).await?;
        let previous = std::mem::replace(&mut self.rust, next);
        let change = async {
            self.save()?;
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
            if before.state == State::Healthy {
                self.start().await?;
            }
            Ok::<_, String>(())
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
        };
        access.check().unwrap();
        access.projects.clear();
        assert!(access.check().is_err());
        access.projects.insert("demo".into());
        access.forge_projects.insert("other".into());
        assert!(access.check().is_err());
    }
}
