//! Versioned `mitibox doctor --json` output. Contract: `docs/doctor.md`, fixtures in
//! `fixtures/doctor/v1/`.

use std::collections::BTreeMap;

use mitibox_protocol::ProtocolVersion;
use serde::Serialize;
use serde_json::Value;

/// Changes only when an existing field, status, code or step ID changes meaning or disappears.
pub const REPORT_SCHEMA: &str = "mitibox.doctor.v1";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OverallStatus {
    /// A compatible daemon answers on the socket.
    Ready,
    /// Nothing blocks startup, but no daemon is running.
    ReadyToStart,
    /// At least one check is blocking.
    ActionRequired,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    Ok,
    Warning,
    Failed,
    /// Nothing to judge: not applicable yet, or it depends on something another check reports.
    Skipped,
}

/// One action for the user or a front end. `id` is stable; `summary` is for people.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Step {
    pub id: &'static str,
    pub summary: String,
    /// Exact command when one works on every supported host, otherwise `null`.
    pub argv: Option<Vec<String>>,
    pub requires_admin: bool,
    pub params: BTreeMap<&'static str, Value>,
}

impl Step {
    pub fn new(id: &'static str, summary: impl Into<String>) -> Self {
        Self {
            id,
            summary: summary.into(),
            argv: None,
            requires_admin: false,
            params: BTreeMap::new(),
        }
    }

    pub fn argv<S: Into<String>>(mut self, argv: impl IntoIterator<Item = S>) -> Self {
        self.argv = Some(argv.into_iter().map(Into::into).collect());
        self
    }

    pub fn admin(mut self) -> Self {
        self.requires_admin = true;
        self
    }

    pub fn param(mut self, key: &'static str, value: impl Into<Value>) -> Self {
        self.params.insert(key, value.into());
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Check {
    pub id: &'static str,
    pub status: CheckStatus,
    pub code: &'static str,
    /// True when this failure stops MitiBox from being used now.
    pub blocking: bool,
    pub message: String,
    pub details: BTreeMap<&'static str, Value>,
    pub steps: Vec<Step>,
}

impl Check {
    fn new(
        id: &'static str,
        status: CheckStatus,
        code: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            id,
            status,
            code,
            blocking: status == CheckStatus::Failed,
            message: message.into(),
            details: BTreeMap::new(),
            steps: Vec::new(),
        }
    }

    pub fn ok(id: &'static str, code: &'static str, message: impl Into<String>) -> Self {
        Self::new(id, CheckStatus::Ok, code, message)
    }

    pub fn warning(id: &'static str, code: &'static str, message: impl Into<String>) -> Self {
        Self::new(id, CheckStatus::Warning, code, message)
    }

    pub fn failed(id: &'static str, code: &'static str, message: impl Into<String>) -> Self {
        Self::new(id, CheckStatus::Failed, code, message)
    }

    pub fn skipped(id: &'static str, code: &'static str, message: impl Into<String>) -> Self {
        Self::new(id, CheckStatus::Skipped, code, message)
    }

    pub fn detail(mut self, key: &'static str, value: impl Into<Value>) -> Self {
        self.details.insert(key, value.into());
        self
    }

    pub fn step(mut self, step: Step) -> Self {
        self.steps.push(step);
        self
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Installation {
    /// `bundle` when `bundle.json` accompanies the binaries, otherwise `unpackaged`.
    pub kind: &'static str,
    pub bin_dir: String,
    pub bundle_version: Option<String>,
    pub source_revision: Option<String>,
    /// Other `mitibox` or `mitiboxd` executables found on `PATH`.
    pub others_on_path: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Report {
    pub schema: &'static str,
    pub status: OverallStatus,
    pub cli_version: String,
    pub protocol_version: ProtocolVersion,
    pub installation: Installation,
    pub socket_path: Option<String>,
    pub state_dir: Option<String>,
    pub checks: Vec<Check>,
    /// The first thing to do, or `null` when `status` is `ready`.
    pub next_step: Option<Step>,
}
