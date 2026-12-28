# Install MitiBox from a bundle

A MitiBox bundle is one archive with everything needed to run MitiBox for your user: matching `mitibox`, `mitiboxd` and
`mitibox-quotafs` binaries, checksums, and the pinned profile images it supports. Installing it needs no source checkout,
Rust tools, Kithyard, network access or administrator rights.

The host still has to provide rootless Podman, crun, FUSE and cgroup v2. `mitibox doctor` checks all of them and names the
next step; see [`doctor.md`](doctor.md) (`DOCTOR.md` in the bundle).

## Install

Bundles run on Linux on the architecture in their name. The binaries are statically linked and do not depend on the
distribution's C library.

```bash
sha256sum --check mitibox-0.1.0-x86_64-linux.tar.gz.sha256
tar -xzf mitibox-0.1.0-x86_64-linux.tar.gz
cd mitibox-0.1.0-x86_64-linux
./install.sh --check     # optional: shows what is installed and what would change
./install.sh
~/.local/bin/mitibox doctor
```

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

## Update and roll back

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
