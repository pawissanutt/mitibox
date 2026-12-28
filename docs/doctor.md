# Check a MitiBox setup with `mitibox doctor`

`mitibox doctor` reports whether MitiBox can run for your user and, if not, what to do next. It works before the daemon
has ever started. `mitibox doctor --json` prints the same result for programs: act on `status`, `code` and step `id`, and
show `message` and `summary` to people without parsing them.

It takes the options that `mitiboxd` will use: `--socket`, `--state-dir`, `--image`, `--rust-image` and `--podman-bin`, or
their `MITIBOX_*` variables. The images default to those named by the installed bundle.

## What it does to the host

It installs, repairs, loads, starts and stops nothing, and does not create the state directory. If you have never used
Podman, it does not run Podman, because even `podman info` would create storage in your home directory.

If you do have Podman storage, it runs `podman info` and `podman image inspect`. Podman takes its own locks for these and
may refresh its cache under `$XDG_RUNTIME_DIR`. If Podman is set to use a remote service, the doctor reports that without
running it. The doctor also tests the quota mount through `podman unshare`, in a private mount namespace that disappears with the test and writes no
files. If a daemon is running, it connects to the socket and completes a handshake.

`podman info`, the image lookups and the mount test each get 15 seconds. A Podman command that takes longer is stopped and
reported, so a stalled Podman cannot hold up the report.

## Report

```json
{
  "schema": "mitibox.doctor.v1",
  "status": "action_required",
  "cli_version": "0.1.0",
  "protocol_version": { "major": 1, "minor": 0 },
  "installation": { "kind": "bundle", "bin_dir": "…", "bundle_version": "0.1.0", "source_revision": "…", "others_on_path": [] },
  "socket_path": "/run/user/1000/mitibox/mitiboxd.sock",
  "state_dir": "/home/user/.local/share/mitibox",
  "checks": [
    { "id": "fuse", "status": "failed", "code": "fuse_missing", "blocking": true, "message": "…", "details": {}, "steps": [ … ] }
  ],
  "next_step": { "id": "enable_fuse", "summary": "…", "argv": ["modprobe", "fuse"], "requires_admin": true, "params": {} }
}
```

| `status` | Exit code | Meaning |
|---|---|---|
| `ready` | 0 | A compatible daemon is running. `next_step` is `null` |
| `ready_to_start` | 0 | Nothing blocks startup. `next_step` is `start_daemon` with the full command |
| `action_required` | 3 | `next_step` fixes the first blocking check. Run the doctor again afterwards |

Exit code 1 means the check itself could not run, and 2 means the options were wrong. Neither prints a report.

Each check has a `status` of `ok`, `warning`, `failed` or `skipped`. Only a check with `blocking: true` stops MitiBox from
being used now. When a compatible daemon is already running, local problems are still listed but do not block.

In a step, `argv` is an exact command, or `null` when the right command depends on the distribution or on a choice.
`requires_admin` marks steps that need root; the doctor never adds `sudo`. `params` holds values such as file names,
missing programs or image references.

## Checks and codes

| Check | Codes | First step |
|---|---|---|
| `bundle` | `bundle_compatible`, `bundle_manifest_absent` (warning, for source builds) | |
| | `bundle_manifest_invalid`, `bundle_incompatible` (`details.reason`: `schema`, `target`, `protocol` or `version`) | `install_matching_bundle` |
| `binaries` | `binaries_match` | |
| | `binaries_missing`, `binaries_not_executable`, `binaries_mismatched` | `install_matching_bundle` |
| `podman` | `podman_rootless`, `podman_never_used` | |
| | `podman_missing` | `install_podman` |
| | `podman_rootful` | `run_as_regular_user` |
| | `podman_remote` | `use_local_podman` |
| | `podman_unusable` | `inspect_podman` |
| `crun` | `crun_available` | |
| | `crun_missing` | `install_crun` |
| | `crun_not_selected` | `select_crun` |
| `subordinate_ids` | `subordinate_ids_configured`, `podman_not_usable` (skipped) | |
| | `newuidmap_missing` | `install_newuidmap` |
| | `subordinate_ids_missing` | `configure_subordinate_ids` |
| `cgroup` | `cgroup_delegated` | |
| | `cgroup_v2_missing` | `enable_cgroup_v2` |
| | `cgroup_not_delegated` (`details.missing`) | `delegate_cgroup_controllers` |
| `fuse` | `fuse_available` | |
| | `fuse_missing` | `enable_fuse` |
| | `fuse_inaccessible` | `allow_fuse_access` |
| `storage` | `storage_supported`, `storage_unverified` (warning: the mount could not be tested yet) | |
| | `storage_unsupported` | `allow_user_namespace_fuse` |
| | `state_dir_insecure` | `secure_state_dir` |
| | `state_dir_unresolved`, `state_dir_unwritable`, `state_dir_not_a_directory`, `state_dir_wrong_owner` | `choose_state_dir` |
| `image.node-shell`, `image.rust-shell` | `image_present`, `image_not_checked` (skipped) | |
| | `image_missing` | `load_image` if the bundle includes it, otherwise `provide_image` |
| | `image_archive_damaged` (the bundled copy cannot be loaded) | `install_matching_bundle` |
| | `image_not_configured`, `image_reference_invalid` | `configure_image` |
| | `image_lookup_failed` | `inspect_podman` |
| `daemon` | `daemon_running`, `compatible_external_daemon` | |
| | `daemon_not_running` (skipped) | `start_daemon` when nothing blocks |
| | `socket_path_unresolved`, `socket_path_too_long`, `socket_locked` (held by `details.pid`), `socket_inaccessible`, `socket_dir_insecure`, `socket_path_occupied`, `socket_wrong_owner` | `choose_socket_path` |
| | `daemon_incompatible`, `daemon_unresponsive`, `daemon_test_runtime`, `daemon_runtime_unavailable` | `replace_daemon` |

Problems with the `rust-shell` image are warnings, because that profile is optional. They block if you name the image with
`--rust-image` or `MITIBOX_RUST_IMAGE`, since `mitiboxd` does not start without an image it was told to use.

For a running daemon, `details.origin` is `this_installation`, `external` or `unknown`. After an update, the daemon you
started before it is `external` until you restart it. `details.version_matches_cli` tells the two versions apart.

## Compatibility and fixtures

The schema stays `mitibox.doctor.v1` while existing fields, codes and step IDs keep their meaning. New fields, checks,
codes and steps can appear within v1, so ignore fields you do not know and rely on `status`, `blocking` and `next_step`
for codes you do not know.

`fixtures/doctor/v1/` in the source repository has one complete report per scenario for testing a front end. The tests
compare the evaluator with them, so they cannot drift from the output.
