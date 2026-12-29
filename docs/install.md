# Install MitiBox from a bundle

A MitiBox bundle is one archive with everything needed to run MitiBox for your user: matching `mitibox`, `mitiboxd` and
`mitibox-quotafs` binaries, checksums, and the pinned profile images it supports. Installing it needs no source checkout,
Rust tools, Kithyard, network access or administrator rights.

The host still has to provide rootless Podman, crun, FUSE and cgroup v2. `mitibox doctor` checks all of them and names the
next step; see [`doctor.md`](doctor.md) (`DOCTOR.md` in the bundle).

## Set up a per-user daemon

Bundles run on Linux on the architecture in their name. The binaries are statically linked and do not depend on the
distribution's C library.

```bash
sha256sum --check mitibox-0.1.0-x86_64-linux.tar.gz.sha256
tar -xzf mitibox-0.1.0-x86_64-linux.tar.gz
cd mitibox-0.1.0-x86_64-linux
./bin/mitibox doctor
./bin/mitibox daemon setup --bundle .
```

Check the preview, including the source, image digest, startup mode and paths. If you trust the bundle, repeat that
last command with `--approve` and the hash it prints. Setup checks the files, installs the programs, loads the local
node-shell image if missing, starts the daemon and checks its socket and runtime. Nothing is downloaded. If the bundle
has no archive, Podman must already have the exact pinned image. Setup does not change Podman permissions, install
host prerequisites or enable optional Rust profiles. The bundle checksums detect damage, not who built it.

```bash
~/.local/bin/mitibox daemon status
~/.local/bin/mitibox daemon restart   # preview; repeat with --approve HASH to apply
~/.local/bin/mitibox daemon stop
~/.local/bin/mitibox daemon start
```

Use `daemon status` to check ownership, including when the daemon is down. Plain `status` still queries a live daemon,
and `service` still connects to services inside an environment. A compatible external daemon can be used as it is.
The manager will not stop it, adopt an existing state directory or overwrite someone else's programs or unit.

Setup defaults to `mitibox.service` under the systemd user manager when available. This starts MitiBox at login,
not necessarily at boot or after logout. Stopping it does not disable the next login. Setup never changes linger.
Otherwise setup starts a detached process and writes `mitiboxd.log` in the data directory. Start it again after
logout or reboot if needed. Stopping a manual process safely requires Linux pidfds (kernel 5.3 or newer).
Select `--mode manual` or `--mode systemd` at setup to require that mode.

The default prefix is `~/.local`. For a different installation, use the same absolute `--prefix DIR` on every command.
At setup you can choose an empty private `--state-dir DIR` and `--socket PATH` in a private directory. Defaults are
`$XDG_DATA_HOME/mitibox` (otherwise `~/.local/share/mitibox`) and `$XDG_RUNTIME_DIR/mitibox/mitiboxd.sock`.
The manager remembers both paths. For ordinary CLI commands on a custom socket, set `MITIBOX_SOCKET`.

### Allow a project to use Rust

The daemon starts with Rust off. To let one project use the rust-shell image that the installed build names, first load
that exact image into rootless Podman, then allow the project:

```bash
mitibox daemon rust --allow demo-app           # Cargo
mitibox daemon rust --allow demo-app --forge   # Cargo and Forge; also trusted development
mitibox daemon rust --withdraw demo-app
```

By default the Rust cache of each project may grow to 4 GiB. If `mitibox rust preflight` suggests a higher
`project_max_bytes`, set it for that allowed project alone, and undo it the same way:

```bash
mitibox daemon rust --cache-limit demo-app=8589934592
mitibox daemon rust --default-cache-limit demo-app
```

This deletes nothing and changes neither other projects nor the limit that all projects share. Withdrawing the project
also drops its limit.

As with setup, review the preview and repeat with `--approve HASH`. A running daemon restarts, so live shells and
service connections disconnect; a stopped one stays stopped. If the daemon does not become ready, the manager restores
the previous permission. The permission is saved with the installation and applies at every start, including after an
update. Allowing a project again moves the permission to the Rust image of the build installed then.

Rust environments made with a previous image may then not start again.

Build scripts run in each environment, so allow only code you trust. Projects are known only by name. Withdrawing one
deletes nothing, but its existing Rust environments cannot start again until you allow it again. One that is running may
keep running until it stops. Withdrawing the last project turns Rust off. While a project is allowed, an update to a
build without `daemon rust` is refused, because that build cannot read the saved permission.

### Update and recover

```bash
mitibox daemon update --bundle /absolute/path/to/unpacked-bundle
mitibox daemon repair
```

As with setup, review the preview and repeat with `--approve HASH`. The approval is for that plan only. Repeating
setup with the same healthy installation does not restart it. `start` and `stop` also do nothing when already in
the requested state. Restart, stop and a build switch disconnect live shells and service streams. Running containers
stay in place for the daemon to reconcile. Stopped environments stay stopped. The manager keeps data, caches and old
builds, and does not delete images. When updating a stopped daemon it starts the candidate for a health check, then
stops it again.

If setup was interrupted, repeat the same setup command. Before an update stops the daemon, MitiBox checks that
the previous pinned image is still available. If not, run `daemon repair` first. Rollback checks the pin again and
can reload the previous build's local archive if needed.

A failed update tries to restore the previous verified build and its running or stopped state. If the command was
interrupted, `daemon status` reports the pending update. Use `daemon repair` without a bundle to restore the previous
build. For damaged files outside an update, run `daemon repair --bundle DIR` with an intact copy of the registered
build. If the installed CLI itself is damaged, run the CLI in that unpacked copy. Use only releases compatible with
your data format: switching programs does not undo data migrations. Do not mix installer-only switches with managed
updates.

### Launcher contract: `mitibox.daemon.v1`

Add `--json` to any `daemon` action. After argument parsing the CLI prints one report to stdout, including on failure.
Examples are in `fixtures/daemon/v1/` in the source repository. Ignore extra fields; reject an unknown schema. Do not
parse `detail` or `error` to decide whether to act.

- `action` is `setup`, `start`, `stop`, `restart`, `status`, `update`, `repair` or `rust`.
- `outcome` is `status`, `unchanged`, `preview` or `applied` on exit 0. On exit 1 it is `rolled_back` (the update
  or Rust change failed but recovery succeeded) or `error`. Argument errors use exit 2 and ordinary CLI help.
- `state` is `stopped`, `starting`, `healthy`, `incompatible`, `external` or `conflict`. Only `healthy` denotes a
  ready daemon owned by this installation. Do not control an external or conflicting daemon. `pid` and
  `running_environments` are nullable. `runtime_ready` is true only after a successful readiness response.
- `plan` is nullable on failure. It records the paths, mode, whether to enable login startup, installed and target
  builds (including manifest and image digests), any archive to load if missing, and the effects on sessions.
  `downloads` is empty. `recover_update` marks a pending switch. On apply, `plan` is the reviewed plan; the
  top-level state describes the result.
- `plan.rust` is the permission saved now and `plan.target_rust` the one after the plan: the pinned `image`, the
  `projects` that may use Rust, those of them that may use Forge (`forge_projects`), and their own
  `cache_limits` in bytes. Null means Rust is off. A build that omits `rust` has no `daemon rust` action; one that
  omits only `cache_limits` cannot change them.
- For `preview` only, show the plan and obtain approval before repeating the same arguments with `--approve` and
  the opaque `approval` value. A changed plan needs a new preview. Never automatically approve a new hash.

## Install only the binaries

For an unmanaged daemon, run `./install.sh --check` and then `./install.sh` instead of `daemon setup`.

If `~/.local/bin` is on your `PATH`, plain `mitibox` works too. To add it for the current shell, run
`export PATH="$HOME/.local/bin:$PATH"`; put the same line in your shell's startup file to keep it.

`install.sh` verifies every file before and after copying it, then installs under `~/.local`. Use `--prefix DIR` for
another location; its programs are then in `DIR/bin`. It needs `flock` from util-linux, which
most distributions include. It does not run Podman, start a daemon or change your MitiBox state directory.

On a new machine, `mitibox doctor` first asks you to load the profile image. It then prints the exact `mitiboxd` command
to start, with the image, state directory and socket filled in.

```text
~/.local/bin/mitibox                      -> ../lib/mitibox/current/bin/mitibox (likewise mitiboxd, mitibox-quotafs)
~/.local/lib/mitibox/current              -> versions/<version>-<build>
~/.local/lib/mitibox/previous             -> versions/<version>-<build>
~/.local/lib/mitibox/versions/<version>-<build>/
```

`<build>` comes from the checksum of `bundle.json`, so two builds of the same version can be installed side by side.

## Detect an existing installation

`./install.sh --check` changes nothing and prints one `key=value` per line:

| Key | Meaning |
|---|---|
| `state` | `none`; `installed`; `damaged` (files are missing or changed); or `unmanaged` (programs in the bin directory came from somewhere else) |
| `action` | What `./install.sh` would do: `install`, `switch` to this build, `none`, or `refuse` |
| `linked` | A linked directory inside a damaged version, which blocks its repair; one line per link |
| `bundle` | The build in this bundle |
| `current`, `previous` | The installed builds, or empty |
| `unmanaged` | A file that blocks the installation; one line per file |
| `also_on_path` | Another `mitibox` or `mitiboxd` on `PATH`; one line per file |

`install.sh` never overwrites programs it did not install. Move them away, or install under another prefix. Running
`install.sh` again repairs a damaged installation of the same build. It refuses if directories of that build were replaced
by links, because the repair could then change another build; delete the links it names and run it again.

A daemon started from another installation can stay in use: `mitibox doctor` reports it as `compatible_external_daemon`
when this `mitibox` can work with it.

## Update and roll back an unmanaged installation

Install a newer bundle the same way. The version it replaces stays on disk as `previous`:

```bash
./install.sh --rollback    # from any unpacked bundle, or ~/.local/lib/mitibox/current/install.sh --rollback
```

A second `--rollback` returns to the newer version. If you installed with `--prefix`, pass the same one here.

If an update, rollback or repair is interrupted, the installed programs keep working and you can run the command again.

Both commands only change which binaries are current. A running daemon keeps its old version until you restart it, and its
environments keep running across that restart. Rolling back does not restore older state files, so check a release's notes
before returning to a version with a different state format. All 0.1.0 builds use the same one.

Older versions are kept because a running environment may still use their `mitibox-quotafs`. Once no environment is
running, you can delete any directory under `versions/` that is neither `current` nor `previous`.

To uninstall, stop your environments and the daemon, then delete `~/.local/lib/mitibox` and the three links in
`~/.local/bin`. Your environments and snapshots are separate, in `~/.local/share/mitibox`.

## Build a bundle

From a source checkout with Rust, Podman and Python 3.11 or later:

```bash
./profiles/node-shell/build-local-profile.sh
./profiles/rust-shell/build-local-profile.sh     # or pass --rust-image none below
./scripts/package-bundle.sh
```

This writes the archive and its checksum to `dist/` and publishes nothing. The node-shell image is included because the
daemon cannot start without it. The rust-shell image is about 3 GB, so by default the bundle only names its pinned
reference; add `--include-images all` to include it.

The same commit, Rust toolchain, C toolchain and images produce the same archive. The profile images are the exception to
building anywhere: the node-shell image contains programs from the machine that built it, so another machine gets a
different digest. Pass on the image in the bundle instead of rebuilding it.

`bundle.json` describes the bundle:

| Field | Content |
|---|---|
| `schema` | `mitibox.bundle.v1`; changes only when a reader of the old format would misread the new one |
| `version`, `source_revision` | MitiBox version and Git commit, with `-modified` for a build with uncommitted changes |
| `target`, `rustc_version` | Rust target triple and the compiler that built the binaries |
| `protocol_version` | Socket protocol the binaries speak |
| `binaries[]` | `name`, `path`, `sha256`, `size` |
| `images[]` | `profile`, pinned `reference`, `required`, and `archive` (`path`, `sha256`, `size`), or `null` when not included |

`SHA256SUMS` covers every other file. The checksums detect damage and mixed builds. They do not prove who made the bundle,
so get it from a source you trust.
