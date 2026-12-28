use std::collections::BTreeMap;
use std::path::Path;

use super::{Systemctl, Unit, NAME};

const PROPERTIES: &str = "--property=Id,LoadState,ActiveState,FragmentPath,SourcePath,DropInPaths,NeedDaemonReload,Transient,MainPID,UnitFileState,Type,KillMode,Restart,Result,ExecMainStatus,ExecStart,ExecStartEx,ExecCondition,ExecStartPre,ExecStartPost,ExecStopPre,ExecStop,ExecStopPost";

pub(super) struct State {
    load: String,
    active: String,
    result: Option<String>,
    exit_status: Option<i32>,
    fragment: String,
    source: String,
    drop_ins: String,
    stale: bool,
    transient: bool,
    unit_file_state: String,
    kind: String,
    kill_mode: String,
    restart: String,
    exec_start: String,
    exec_start_ex: Option<String>,
    other_exec: bool,
    pub(super) pid: Option<u32>,
    pub(super) enabled: bool,
}

impl State {
    pub(super) fn read(systemctl: &Systemctl<'_>) -> Result<Self, String> {
        let output = systemctl.query(&["show", "--all", PROPERTIES, "--", NAME])?;
        let parse_error =
            |why: &str| format!("invalid systemctl --user show response for {NAME}: {why}");
        let mut properties = BTreeMap::new();
        for line in output.stdout.lines().filter(|line| !line.is_empty()) {
            let (key, value) = line
                .split_once('=')
                .ok_or_else(|| parse_error("malformed property"))?;
            if properties.insert(key, value).is_some() {
                return Err(parse_error(&format!("duplicate {key}")));
            }
        }
        // On some systemd versions, `show` returns EXIT_NOTINSTALLED while still printing the
        // complete unit snapshot. Other failures are not evidence the unit is absent.
        if !output.status.success()
            && !(output.status.code() == Some(4)
                && properties.get("LoadState") == Some(&"not-found"))
        {
            return Err(output.failure("show"));
        }
        let property = |key| {
            properties
                .get(key)
                .copied()
                .ok_or_else(|| parse_error(&format!("missing {key}")))
        };
        if property("Id")? != NAME {
            return Err(parse_error("unit ID does not match"));
        }
        let boolean = |key| match property(key)? {
            "no" => Ok(false),
            "yes" => Ok(true),
            _ => Err(parse_error(&format!("invalid {key}"))),
        };
        let load = property("LoadState")?;
        let pid = match properties.get("MainPID") {
            Some(pid) => pid
                .parse::<u32>()
                .map_err(|_| parse_error("invalid MainPID"))?,
            None if load == "not-found" => 0,
            None => return Err(parse_error("missing MainPID")),
        };
        let service_property = |key| {
            if load == "not-found" {
                Ok(properties.get(key).copied().unwrap_or_default())
            } else {
                property(key)
            }
        };
        let unit_file_state = property("UnitFileState")?;
        Ok(Self {
            load: load.into(),
            active: property("ActiveState")?.into(),
            result: properties.get("Result").map(|s| (*s).into()),
            exit_status: properties
                .get("ExecMainStatus")
                .and_then(|s| s.parse().ok()),
            fragment: property("FragmentPath")?.into(),
            source: property("SourcePath")?.into(),
            drop_ins: property("DropInPaths")?.into(),
            stale: boolean("NeedDaemonReload")?,
            transient: boolean("Transient")?,
            unit_file_state: unit_file_state.into(),
            kind: service_property("Type")?.into(),
            kill_mode: service_property("KillMode")?.into(),
            restart: service_property("Restart")?.into(),
            exec_start: properties
                .get("ExecStart")
                .copied()
                .unwrap_or_default()
                .into(),
            exec_start_ex: properties.get("ExecStartEx").map(|value| (*value).into()),
            // Empty arrays of commands may be omitted by `systemctl show` even with --all.
            other_exec: [
                "ExecCondition",
                "ExecStartPre",
                "ExecStartPost",
                "ExecStopPre",
                "ExecStop",
                "ExecStopPost",
            ]
            .into_iter()
            .any(|key| properties.get(key).is_some_and(|value| !value.is_empty())),
            pid: (pid != 0).then_some(pid),
            enabled: unit_file_state == "enabled",
        })
    }

    pub(super) fn startup_exit(&self) -> String {
        let reason = match (self.result.as_deref(), self.exit_status) {
            (Some("exit-code"), Some(code)) => format!("exit status {code}"),
            (Some(value), _) if !value.is_empty() && value != "success" => value.into(),
            _ => self.active.clone(),
        };
        format!("{NAME} stopped during startup ({reason}).")
    }

    // Distribution defaults such as Fedora's timeout policy apply to every
    // service. They do not exempt the unit from the effective settings checks.
    fn has_specific_drop_ins(&self) -> bool {
        self.drop_ins.split_ascii_whitespace().any(|entry| {
            let path = Path::new(entry);
            !path.is_absolute()
                || path.extension().and_then(|s| s.to_str()) != Some("conf")
                || !path.parent().is_some_and(|dir| dir.ends_with("service.d"))
        })
    }

    pub(super) fn absent(&self) -> Result<bool, String> {
        if self.load != "not-found" {
            return Ok(false);
        }
        if self.active != "inactive"
            || self.pid.is_some()
            || !self.fragment.is_empty()
            || !self.source.is_empty()
            || self.has_specific_drop_ins()
            || !self.unit_file_state.is_empty()
            || !self.exec_start.is_empty()
            || self.exec_start_ex.as_ref().is_some_and(|ex| !ex.is_empty())
            || self.other_exec
            || self.transient
            || self.stale
        {
            return Err(format!(
                "refusing {NAME}: inconsistent not-found state in user manager"
            ));
        }
        Ok(true)
    }

    pub(super) fn check(&self, unit: &Unit, file_present: bool) -> Result<(), String> {
        let reason = if self.load != "loaded" {
            format!("user manager load state is {}", self.load)
        } else if !file_present || Path::new(&self.fragment) != unit.path {
            format!(
                "user manager points at a foreign or missing fragment {:?}",
                self.fragment
            )
        } else if !self.source.is_empty() || self.transient {
            "user manager is using a generated or transient unit".into()
        } else if self.has_specific_drop_ins() {
            "user manager is using unit-specific drop-ins".into()
        } else if self.stale {
            "user manager reports stale configuration (daemon-reload needed)".into()
        } else if self.kind != "exec"
            || self.kill_mode != "process"
            || self.restart != "no"
            || !self.check_exec_start(unit)
            || self.other_exec
        {
            "effective service settings do not match the managed unit".into()
        } else if self.pid.is_none() && !matches!(self.active.as_str(), "inactive" | "failed") {
            format!("user manager reports {} with no MainPID", self.active)
        } else if !matches!(
            self.unit_file_state.as_str(),
            "enabled" | "disabled" | "enabled-runtime"
        ) {
            format!("unexpected unit file state {:?}", self.unit_file_state)
        } else {
            return Ok(());
        };
        Err(unit.refuse(&reason))
    }

    fn check_exec_start(&self, unit: &Unit) -> bool {
        let exe = unit.prefix.join("bin/mitibox");
        let simplified: std::path::PathBuf = exe.components().collect();
        // systemctl prints a space-joined argv, and systemd simplifies the executable path
        // separately from argv[0]. Compare the whole command prefix, not just a substring
        // (e.g. a bare ID in an argument to some other executable).
        let expected = format!(
            "{{ path={} ; argv[]={exe} daemon run --prefix {} --id {} ; ",
            simplified.display(),
            unit.prefix.display(),
            unit.id,
            exe = exe.display(),
        );
        let matches = |value: &str, details: &str| {
            value
                .strip_prefix(&expected)
                .and_then(|suffix| suffix.strip_prefix(details))
                .is_some_and(|suffix| suffix.ends_with(" }") && !suffix.contains("{ path="))
        };
        matches(&self.exec_start, "ignore_errors=no ; start_time=[")
            && self.exec_start_ex.as_ref().map_or(true, |value| {
                matches(value, "flags=no-env-expand ; start_time=[")
            })
    }
}
