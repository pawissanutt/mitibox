use super::bundle::{self, Bundle};
use super::plan::Operation;
use super::probe::{Observation, State};
use super::report::Report;
use super::store::{Config, Pending, Release};
use super::{Action, Result};
use crate::doctor::probe::run_command_until;
use std::process::Command;
use std::time::{Duration, Instant};

impl Operation {
    pub async fn apply(
        &mut self,
        action: Action,
        before: &Observation,
        report: &mut Report,
    ) -> Result<Observation> {
        let cfg = &mut self.config;
        if cfg.pending.is_some() {
            return cfg.restore(Some(before)).await;
        }
        if action == Action::Rust {
            return cfg.change_rust(self.rust.take(), before, report).await;
        }
        if action == Action::Stop {
            return cfg.stop(before).await;
        }
        if action == Action::Restart {
            cfg.stop(before).await?;
        }
        if let Some(b) = &self.bundle {
            if action == Action::Update {
                return cfg.update(b, before, report).await;
            }
            bundle::prepare_image(b)?;
            if self.fresh {
                bundle::install(b, &cfg.prefix)?;
            }
            if cfg.claiming {
                cfg.register(self.fresh)?;
            } else if action == Action::Repair {
                cfg.stop(before).await?;
                bundle::install(b, &cfg.prefix)?;
            }
            cfg.verify()?;
            if let Some(unit) = cfg.unit() {
                unit.ensure()?;
            }
            if action == Action::Repair && before.state == State::Stopped {
                return cfg.confirm_stopped().await;
            }
        }
        cfg.start().await
    }
}

impl Config {
    pub(super) async fn confirm_stopped(&self) -> Result<Observation> {
        let after = self.observe().await;
        if after.state == State::Stopped {
            Ok(after)
        } else {
            Err("The daemon did not stay stopped".into())
        }
    }

    async fn update(
        &mut self,
        b: &Bundle,
        before: &Observation,
        report: &mut Report,
    ) -> Result<Observation> {
        // Verify that the fallback really is available before disrupting a session.
        let fallback = bundle::inspect(&self.root())?;
        if Release::from(&fallback) != self.release {
            return Err("Repair the installed build before updating".into());
        }
        bundle::prepare_image(b)?;
        if !bundle::image_present(&fallback)? {
            return Err(
                "The previous image is missing. Repair the current build before updating.".into(),
            );
        }
        let was_running = before.state == State::Healthy;
        self.pending = Some(Pending {
            previous: self.release.clone(),
            candidate: Release::from(b),
            was_running,
        });
        self.save()?;
        // Do not let rollback turn a changed precondition into an unapproved stop.
        if let Err(e) = self.stop(before).await {
            self.pending = None;
            self.save()?;
            return Err(e);
        }
        let change = async {
            self.switch(b)?;
            // Rollback expects a stopped daemon, so check this before starting one.
            self.check_readable()?;
            let ready = self.start().await?;
            // Probe a stopped installation too, without changing the user's startup choice.
            let after = if was_running {
                ready
            } else {
                self.stop(&ready).await?
            };
            self.finish(after)
        }
        .await;
        match change {
            Ok(after) => Ok(after),
            Err(error) => match self.restore(None).await {
                Ok(_) => {
                    report.outcome = "rolled_back";
                    Err(error)
                }
                Err(restore) => Err(format!(
                    "Update failed: {error}. Recovery incomplete: {restore}. Run daemon repair."
                )),
            },
        }
    }

    /// A build without `daemon rust` can run its daemon but not read a saved permission, which
    /// would leave the installation without a working manager. The build is approved by now.
    fn check_readable(&self) -> Result<()> {
        if self.rust.is_none() {
            return Ok(());
        }
        let mut cmd = Command::new(self.root().join("bin/mitibox"));
        cmd.args(["daemon", "status", "--json", "--prefix"])
            .arg(&self.prefix);
        for (name, _) in std::env::vars_os() {
            if name.as_encoded_bytes().starts_with(b"MITIBOX_") {
                cmd.env_remove(name);
            }
        }
        let out = run_command_until(cmd, Instant::now() + Duration::from_secs(20))?;
        if !out.status.success() {
            return Err(
                "This build cannot manage an installation that allows projects to use Rust. Withdraw them first"
                    .into(),
            );
        }
        Ok(())
    }

    fn switch(&mut self, b: &Bundle) -> Result<()> {
        bundle::install(b, &self.prefix)?;
        self.release = Release::from(b);
        self.save()?;
        self.verify()
    }

    fn finish(&mut self, after: Observation) -> Result<Observation> {
        let mut committed = self.clone();
        committed.pending = None;
        committed.save()?;
        *self = committed;
        Ok(after)
    }

    async fn restore(&mut self, approved: Option<&Observation>) -> Result<Observation> {
        let pending = self.pending.clone().ok_or("No interrupted update")?;
        let mut previous = self.clone();
        previous.release = pending.previous;
        let old = bundle::inspect(&previous.root())?;
        if Release::from(&old) != previous.release {
            return Err("Cannot verify the previous build".into());
        }
        bundle::prepare_image(&old)?;
        if let Some(expected) = approved {
            self.stop(expected).await?;
        } else {
            // A failed launch cleans up its own child. Do not stop any new arrival.
            self.confirm_stopped().await?;
        }
        self.switch(&old)?;
        let after = if pending.was_running {
            self.start().await?
        } else {
            self.confirm_stopped().await?
        };
        self.finish(after)
    }
}
