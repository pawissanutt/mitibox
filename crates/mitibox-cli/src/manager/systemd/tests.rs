use std::fs;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use tempfile::{tempdir, TempDir};

use super::*;

const ID: &str = "0123456789abcdef0123456789abcdef";
const OTHER_ID: &str = "0123456789abcdef0123456789abcdee";

const FAKE: &str = r#"#!/bin/sh
set -eu
base=${0%/*}
unit="$base/config/systemd/user/mitibox.service"
link="$base/config/systemd/user/default.target.wants/mitibox.service"
[ "$1 $2 $3" = '--user --no-pager --no-ask-password' ]
shift 3
case "${1:-}" in --job-mode=fail) shift;; esac
verb=$1
shift
case "$verb" in
  show)
    [ ! -e "$base/offline" ] || exit 1
    if [ "$1" = --property=Version ]; then printf '259\n'; exit; fi
    load=not-found; active=inactive; fragment=; source=; drops=; stale=no; transient=no
    pid=0; enabled=; kind=simple; kill=control-group; restart=no
    if [ -e "$base/loaded" ]; then
      load=loaded; fragment=$unit; enabled=disabled; kind=exec; kill=process
      drops=/usr/lib/systemd/user/service.d/10-timeout-abort.conf
      [ ! -L "$link" ] || enabled=enabled
    fi
    if [ -e "$base/foreign" ]; then load=loaded; fragment="$base/other/mitibox.service"; fi
    if [ -e "$base/drop-in" ]; then drops="$drops $unit.d/foreign.conf"; fi
    if [ -e "$base/stale" ]; then stale=yes; fi
    if [ -e "$base/bad-kill-mode" ]; then kill=control-group; fi
    if [ -e "$base/pid" ]; then pid=$(cat "$base/pid"); active=active; fi
    printf '%s\n' 'Id=mitibox.service' "LoadState=$load" "ActiveState=$active" \
      "FragmentPath=$fragment" "SourcePath=$source" "DropInPaths=$drops" \
      "NeedDaemonReload=$stale" "Transient=$transient" "MainPID=$pid" \
      "UnitFileState=$enabled" "Type=$kind" "KillMode=$kill" "Restart=$restart"
    if [ "$load" = not-found ]; then exit 4; fi
    prefix="$base/with spaces %h "'${HOME}; é'
    id=0123456789abcdef0123456789abcdef
    if [ -e "$base/foreign-exec" ]; then id=0123456789abcdef0123456789abcdee; fi
    cmd="{ path=$prefix/bin/mitibox ; argv[]=$prefix/bin/mitibox daemon run --prefix $prefix --id $id ;"
    status="start_time=[n/a] ; stop_time=[n/a] ; pid=$pid ; code=(null) ; status=0 }"
    printf '%s\n' "ExecStart=$cmd ignore_errors=no ; $status" "ExecStartEx=$cmd flags=no-env-expand ; $status"
    ;;
  daemon-reload)
    printf 'reload\n' >> "$base/actions"
    if [ -f "$unit" ]; then touch "$base/loaded"; fi
    ;;
  enable)
    [ "$1" = -- ] && [ "$2" = "$unit" ] && [ -f "$unit" ]
    printf 'enable\n' >> "$base/actions"
    mkdir -p "${link%/*}"
    ln -s "$unit" "$link"
    ;;
  start)
    [ "$1 $2" = '-- mitibox.service' ] && [ -e "$base/loaded" ]
    printf 'start\n' >> "$base/actions"
    printf '1234\n' > "$base/pid"
    ;;
  stop)
    [ "$1 $2" = '-- mitibox.service' ] && [ -e "$base/loaded" ]
    printf 'stop\n' >> "$base/actions"
    rm -- "$base/pid"
    ;;
  mock-login)
    [ -e "$base/loaded" ] && [ -L "$link" ] && [ -f "$link" ]
    grep -Fxq 'WantedBy=default.target' "$link"
    printf '5678\n' > "$base/pid"
    ;;
  timeout) exec sleep 10;;
  *) exit 99;;
esac
"#;

struct Fake {
    base: TempDir,
    unit: Unit,
    program: String,
}

impl Fake {
    fn new() -> Self {
        let base = tempdir().unwrap();
        let program = base.path().join("fake systemctl");
        fs::write(&program, FAKE).unwrap();
        fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
        let unit = Unit {
            path: base.path().join("config/systemd/user").join(NAME),
            prefix: base.path().join("with spaces %h ${HOME}; é"),
            id: ID.into(),
        };
        Self {
            base,
            unit,
            program: program.to_str().unwrap().into(),
        }
    }

    fn systemctl(&self) -> Systemctl<'_> {
        Systemctl(&self.program)
    }

    fn mark(&self, name: &str) {
        fs::write(self.base.path().join(name), "").unwrap();
    }

    fn actions(&self) -> String {
        fs::read_to_string(self.base.path().join("actions")).unwrap_or_default()
    }
}

#[test]
fn config_home_uses_absolute_xdg_and_home_fallback() {
    assert_eq!(
        config_home(Some("/xdg".into()), None).unwrap(),
        Path::new("/xdg")
    );
    for xdg in [None, Some("".into()), Some("relative".into())] {
        assert_eq!(
            config_home(xdg, Some("/home/owner".into())).unwrap(),
            Path::new("/home/owner/.config")
        );
    }
    assert!(config_home(None, Some("relative".into())).is_err());
}

#[test]
fn available_requires_a_responsive_user_manager() {
    let fake = Fake::new();
    assert!(available_with(&fake.systemctl()));
    fake.mark("offline");
    assert!(!available_with(&fake.systemctl()));
    assert!(fake.unit.inspect_with(&fake.systemctl()).is_err());
}

#[test]
fn setup_and_next_login_accept_type_wide_service_defaults() {
    let fake = Fake::new();
    let ctl = fake.systemctl();
    let unit = &fake.unit;
    assert_eq!(unit.inspect_with(&ctl).unwrap(), None);
    assert!(!unit.enabled_with(&ctl).unwrap());
    assert!(unit.start_with(&ctl).is_err());
    unit.ensure_with(&ctl).unwrap();
    unit.ensure_with(&ctl).unwrap();
    assert_eq!(fake.actions(), "reload\nenable\n");
    assert!(unit.enabled_with(&ctl).unwrap());
    assert_eq!(unit.inspect_with(&ctl).unwrap(), None);
    let text = fs::read_to_string(&unit.path).unwrap();
    assert!(text.contains("Type=exec\n"));
    assert!(text.contains("KillMode=process\nRestart=no\n"));
    assert!(text.contains("/with spaces %%h ${HOME}; é/bin/mitibox\" daemon run --prefix \""));
    unit.start_with(&ctl).unwrap();
    unit.start_with(&ctl).unwrap();
    assert_eq!(unit.inspect_with(&ctl).unwrap(), Some(1234));
    assert!(unit.stop_with(&ctl, 999).is_err());
    unit.stop_with(&ctl, 1234).unwrap();
    assert_eq!(unit.inspect_with(&ctl).unwrap(), None);
    assert!(unit.enabled_with(&ctl).unwrap());
    ctl.action(&["mock-login"]).unwrap();
    assert_eq!(unit.inspect_with(&ctl).unwrap(), Some(5678));
    assert_eq!(fake.actions(), "reload\nenable\nstart\nstop\n");
}

#[test]
fn refuses_foreign_manager_fragment_without_creating_local_unit() {
    let fake = Fake::new();
    fake.mark("foreign");
    let ctl = fake.systemctl();
    assert!(fake.unit.inspect_with(&ctl).is_err());
    assert!(fake.unit.ensure_with(&ctl).is_err());
    assert!(fake.unit.start_with(&ctl).is_err());
    assert!(fake.unit.stop_with(&ctl, 1234).is_err());
    assert!(!fake.unit.path.exists());
    assert_eq!(fake.actions(), "");
}

#[test]
fn refuses_foreign_disk_fragment_and_symlink_to_an_exact_copy() {
    let fake = Fake::new();
    let unit = &fake.unit;
    fs::create_dir_all(unit.path.parent().unwrap()).unwrap();
    let other_unit = Unit {
        path: unit.path.clone(),
        prefix: unit.prefix.clone(),
        id: OTHER_ID.into(),
    };
    let foreign = file::render(&other_unit).unwrap();
    fs::write(&unit.path, &foreign).unwrap();
    assert!(unit.ensure_with(&fake.systemctl()).is_err());
    assert_eq!(fs::read_to_string(&unit.path).unwrap(), foreign);
    fs::remove_file(&unit.path).unwrap();
    let copy = fake.base.path().join("identical.service");
    fs::write(&copy, file::render(unit).unwrap()).unwrap();
    symlink(&copy, &unit.path).unwrap();
    assert!(unit.ensure_with(&fake.systemctl()).is_err());
    assert!(unit.inspect_with(&fake.systemctl()).is_err());
    assert_eq!(fs::read_link(&unit.path).unwrap(), copy);
    assert_eq!(fake.actions(), "");
}

#[test]
fn refuses_specific_drop_ins_stale_manager_and_changed_effective_settings() {
    for marker in ["drop-in", "stale", "bad-kill-mode", "foreign-exec"] {
        let fake = Fake::new();
        let ctl = fake.systemctl();
        fake.unit.ensure_with(&ctl).unwrap();
        fake.unit.start_with(&ctl).unwrap();
        fake.mark(marker);
        assert!(fake.unit.inspect_with(&ctl).is_err(), "{marker}");
        assert!(fake.unit.ensure_with(&ctl).is_err(), "{marker}");
        assert!(fake.unit.stop_with(&ctl, 1234).is_err(), "{marker}");
        assert_eq!(fake.actions(), "reload\nenable\nstart\n");
    }
}

#[test]
fn runner_bounds_a_hung_client() {
    let fake = Fake::new();
    match fake
        .systemctl()
        .run(&["timeout"], Duration::from_millis(50))
    {
        Err(error) => assert!(error.contains("timed out")),
        Ok(_) => panic!("a hung command unexpectedly completed"),
    }
}
