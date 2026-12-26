//! Pure-`std` `RUSTC_WRAPPER` binary installed at `/usr/local/bin/mitibox-rustc-wrap` inside
//! `localhost/mitibox-rust-shell:v1`.
//!
//! Security & isolation guarantees:
//! - Never mounts or reads any shared cache directory directly; communicates strictly over the
//!   per-environment Unix socket (`MITIBOX_RUST_CACHE_SOCK`).
//! - Restores cache hits into fresh private temp files (`create_new`, `nlink == 1`) inside
//!   `--out-dir` and atomically renames them into place after verifying exact SHA-256 digests.
//! - Never caches compiler failures and never turns non-zero exits into successes.
//! - Only requests `StoreAction` when `MITIBOX_RUST_CACHE_ROLE == "producer"`; the host mediator
//!   unconditionally rejects writes from consumer sockets regardless of guest env vars.

#[path = "../rust_cache_wire.rs"]
#[allow(dead_code)]
mod rust_cache_wire;

use std::collections::BTreeMap;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, ExitCode, Stdio};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use rust_cache_wire::{
    classify_and_plan_rustc_call, compute_action_key, decode_string_payload, file_is_executable,
    is_safe_single_filename, parse_and_template_dep_info, parse_and_template_stderr_artifacts,
    read_wire_frame, rewrite_and_validate_stderr_artifacts, rewrite_paths, sha256_hex,
    write_wire_frame, ActionResp, CachePlan, FetchActionReq, LookupManifestReq, ManifestResp,
    ReportEventReq, StoreActionReq, WireActionStatus, WireArtifactPayload, WireEventKind,
    WireManifestStatus, MAX_ACTION_FRAME_BYTES, MAX_META_FRAME_BYTES, MSG_ACK_RESP,
    MSG_ACTION_RESP, MSG_ERROR_RESP, MSG_FETCH_ACTION_REQ, MSG_LOOKUP_MANIFEST_REQ,
    MSG_MANIFEST_RESP,
    MSG_REPORT_EVENT_REQ, MSG_STORE_ACTION_REQ,
};

const SOCKET_TIMEOUT: Duration = Duration::from_secs(30);

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    if args.first().map(String::as_str) == Some("--mitibox-self-check") {
        println!("mitibox-rustc-wrap v1");
        return ExitCode::SUCCESS;
    }
    let Some((rustc_path, rustc_args)) = args.split_first() else {
        eprintln!("mitibox-rustc-wrap: missing compiler executable argument");
        return ExitCode::from(2);
    };

    let sock_path = match env::var("MITIBOX_RUST_CACHE_SOCK") {
        Ok(s) if !s.is_empty() => s,
        _ => return exec_passthrough(rustc_path, rustc_args),
    };

    let cwd = match env::current_dir() {
        Ok(d) => d,
        Err(_) => {
            report_event(&sock_path, WireEventKind::Bypass, "unsafe_input_bounds", 0, 0);
            return exec_passthrough(rustc_path, rustc_args);
        }
    };
    let env_vars: BTreeMap<String, String> = env::vars().collect();
    let is_producer = env_vars
        .get("MITIBOX_RUST_CACHE_ROLE")
        .is_some_and(|r| r == "producer");

    let (primary_key, out_dir, cwd, build_out_dir) =
        match classify_and_plan_rustc_call(rustc_path, rustc_args, &env_vars, &cwd) {
            CachePlan::Bypass(reason) => {
                report_event(&sock_path, WireEventKind::Bypass, reason, 0, 0);
                return exec_passthrough(rustc_path, rustc_args);
            }
            CachePlan::Cacheable {
                primary_key,
                out_dir,
                cwd,
                build_out_dir,
            } => (primary_key, out_dir, cwd, build_out_dir),
        };

    // 1. Lookup manifest candidates by primary_key.
    let manifest_resp = match query_manifest(&sock_path, &primary_key) {
        Ok(resp) => resp,
        Err(MediatorCallError::AlreadyBypassed) => {
            // Host mediator already recorded the bypass with its authoritative reason
            // (e.g., cache_store_disabled, cache_policy_corrupt, cache_lease_unavailable).
            return exec_passthrough(rustc_path, rustc_args);
        }
        Err(MediatorCallError::Unavailable) => {
            report_event(
                &sock_path,
                WireEventKind::Bypass,
                "mediator_unavailable",
                0,
                0,
            );
            return exec_passthrough(rustc_path, rustc_args);
        }
    };

    let mut matched_action_key: Option<String> = None;
    let mut reject_before_compile = false;
    match manifest_resp.status {
        WireManifestStatus::Candidates => {
            for cand in &manifest_resp.candidates {
                if let Some(ak) = compute_action_key(
                    &primary_key,
                    &cand.file_deps,
                    &cand.env_deps,
                    &out_dir,
                    &cwd,
                    build_out_dir.as_deref(),
                ) {
                    if ak == cand.action_key {
                        matched_action_key = Some(ak);
                        break;
                    }
                }
            }
        }
        WireManifestStatus::Miss => {}
        WireManifestStatus::Rejected => {
            // Host mediator already recorded rejected_restores for this rejection.
            reject_before_compile = true;
        }
    }

    // 2. On manifest candidate match, fetch action & restore into private temp files.
    if let Some(ref action_key) = matched_action_key {
        let restore_start = Instant::now();
        match fetch_action(&sock_path, &primary_key, action_key) {
            Ok(resp) => match resp.status {
                WireActionStatus::Hit => {
                    match restore_action_locally(
                        &resp,
                        &out_dir,
                        &cwd,
                        build_out_dir.as_deref(),
                    ) {
                        Ok((restore_bytes, rewritten_stderr)) => {
                            let elapsed_us = restore_start.elapsed().as_micros() as u64;
                            report_event(
                                &sock_path,
                                WireEventKind::HitComplete,
                                "",
                                restore_bytes,
                                elapsed_us,
                            );
                            let _ = std::io::stdout().write_all(&resp.stdout);
                            let _ = std::io::stdout().flush();
                            let _ = std::io::stderr().write_all(&rewritten_stderr);
                            let _ = std::io::stderr().flush();
                            return ExitCode::SUCCESS;
                        }
                        Err(reason) => {
                            report_event(
                                &sock_path,
                                WireEventKind::RestoreVerifyFailed,
                                reason,
                                0,
                                0,
                            );
                        }
                    }
                }
                WireActionStatus::Miss => {}
                WireActionStatus::Rejected => {
                    // Host mediator already recorded rejected_restores for this rejection.
                    reject_before_compile = true;
                }
            },
            Err(MediatorCallError::AlreadyBypassed) => {
                // Host mediator already recorded the bypass reason once.
                return exec_passthrough(rustc_path, rustc_args);
            }
            Err(MediatorCallError::Unavailable) => {
                report_event(
                    &sock_path,
                    WireEventKind::Bypass,
                    "mediator_unavailable",
                    0,
                    0,
                );
                return exec_passthrough(rustc_path, rustc_args);
            }
        }
    }

    // 3. Miss or rejected restore: invoke real rustc and preserve its exact exit status & output.
    let output = match Command::new(rustc_path)
        .args(rustc_args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .output()
    {
        Ok(o) => o,
        Err(e) => {
            eprintln!("mitibox-rustc-wrap: failed to run '{rustc_path}': {e}");
            return ExitCode::from(1);
        }
    };

    let _ = std::io::stdout().write_all(&output.stdout);
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().write_all(&output.stderr);
    let _ = std::io::stderr().flush();

    if !output.status.success() {
        report_event(&sock_path, WireEventKind::CompileFailed, "", 0, 0);
        let code = output.status.code().unwrap_or(1).clamp(1, 255) as u8;
        return ExitCode::from(code);
    }

    // 4. Only explicit producer runs attempt to publish compiled outputs.
    if is_producer {
        match try_store_action(
            &sock_path,
            &primary_key,
            &out_dir,
            &cwd,
            build_out_dir.as_deref(),
            &output.stdout,
            &output.stderr,
        ) {
            StoreOutcome::Stored => {}
            StoreOutcome::AlreadyAccountedByMediator => {
                // Mediator already counted the bypass once with its exact reason
                // (e.g., `cache_budget_exceeded` or `cache_store_disabled`).
                return ExitCode::SUCCESS;
            }
            StoreOutcome::Bypass(reason) => {
                if !reject_before_compile {
                    report_event(&sock_path, WireEventKind::Miss, "", 0, 0);
                }
                report_event(&sock_path, WireEventKind::Bypass, reason, 0, 0);
                return ExitCode::SUCCESS;
            }
        }
    }

    if !reject_before_compile {
        report_event(&sock_path, WireEventKind::Miss, "", 0, 0);
    }
    ExitCode::SUCCESS
}

fn exec_passthrough(rustc_path: &str, args: &[String]) -> ExitCode {
    let err = Command::new(rustc_path).args(args).exec();
    eprintln!("mitibox-rustc-wrap: exec '{rustc_path}' failed: {err}");
    ExitCode::from(127)
}

fn connect_sock(sock_path: &str) -> std::io::Result<UnixStream> {
    let s = UnixStream::connect(sock_path)?;
    let _ = s.set_read_timeout(Some(SOCKET_TIMEOUT));
    let _ = s.set_write_timeout(Some(SOCKET_TIMEOUT));
    Ok(s)
}

enum MediatorCallError {
    AlreadyBypassed,
    Unavailable,
}

enum StoreOutcome {
    Stored,
    AlreadyAccountedByMediator,
    Bypass(&'static str),
}

fn is_mediator_accounted_bypass(reason: &str) -> bool {
    matches!(
        reason,
        "cache_store_disabled"
            | "cache_budget_exceeded"
            | "cache_policy_corrupt"
            | "cache_lease_unavailable"
    )
}

fn query_manifest(sock_path: &str, primary_key: &str) -> Result<ManifestResp, MediatorCallError> {
    let mut s = connect_sock(sock_path).map_err(|_| MediatorCallError::Unavailable)?;
    let payload = LookupManifestReq {
        primary_key: primary_key.to_string(),
    }
    .encode();
    write_wire_frame(&mut s, MSG_LOOKUP_MANIFEST_REQ, &payload, MAX_META_FRAME_BYTES)
        .map_err(|_| MediatorCallError::Unavailable)?;
    match read_wire_frame(&mut s, MAX_META_FRAME_BYTES)
        .map_err(|_| MediatorCallError::Unavailable)?
    {
        Some((MSG_MANIFEST_RESP, bytes)) => {
            ManifestResp::decode(&bytes).map_err(|_| MediatorCallError::Unavailable)
        }
        Some((MSG_ERROR_RESP, bytes)) => {
            if let Ok(code) = decode_string_payload(&bytes) {
                if is_mediator_accounted_bypass(&code) {
                    return Err(MediatorCallError::AlreadyBypassed);
                }
            }
            Err(MediatorCallError::Unavailable)
        }
        _ => Err(MediatorCallError::Unavailable),
    }
}

fn fetch_action(
    sock_path: &str,
    primary_key: &str,
    action_key: &str,
) -> Result<ActionResp, MediatorCallError> {
    let mut s = connect_sock(sock_path).map_err(|_| MediatorCallError::Unavailable)?;
    let payload = FetchActionReq {
        primary_key: primary_key.to_string(),
        action_key: action_key.to_string(),
    }
    .encode();
    write_wire_frame(&mut s, MSG_FETCH_ACTION_REQ, &payload, MAX_META_FRAME_BYTES)
        .map_err(|_| MediatorCallError::Unavailable)?;
    match read_wire_frame(&mut s, MAX_ACTION_FRAME_BYTES)
        .map_err(|_| MediatorCallError::Unavailable)?
    {
        Some((MSG_ACTION_RESP, bytes)) => {
            ActionResp::decode(&bytes).map_err(|_| MediatorCallError::Unavailable)
        }
        Some((MSG_ERROR_RESP, bytes)) => {
            if let Ok(code) = decode_string_payload(&bytes) {
                if is_mediator_accounted_bypass(&code) {
                    return Err(MediatorCallError::AlreadyBypassed);
                }
            }
            Err(MediatorCallError::Unavailable)
        }
        _ => Err(MediatorCallError::Unavailable),
    }
}

fn report_event(
    sock_path: &str,
    kind: WireEventKind,
    reason: &str,
    restore_bytes: u64,
    restore_duration_us: u64,
) {
    let Ok(mut s) = connect_sock(sock_path) else {
        return;
    };
    let payload = ReportEventReq {
        kind,
        reason: reason.to_string(),
        restore_bytes,
        restore_duration_us,
    }
    .encode();
    if write_wire_frame(&mut s, MSG_REPORT_EVENT_REQ, &payload, MAX_META_FRAME_BYTES).is_ok() {
        let _ = read_wire_frame(&mut s, MAX_META_FRAME_BYTES);
    }
}

fn restore_action_locally(
    resp: &ActionResp,
    out_dir: &Path,
    cwd: &Path,
    build_out_dir: Option<&Path>,
) -> Result<(u64, Vec<u8>), &'static str> {
    let out_dir_str = out_dir.to_str().ok_or("unsafe_outputs")?;
    let cwd_str = cwd.to_str().ok_or("unsafe_outputs")?;
    let build_out_str = build_out_dir.and_then(|p| p.to_str());

    if !is_safe_single_filename(&resp.dep_info_filename) {
        return Err("unsafe_artifact_path");
    }
    for art in &resp.artifacts {
        if !is_safe_single_filename(&art.filename) {
            return Err("unsafe_artifact_path");
        }
        // Verify exact SHA-256 of EVERY artifact BEFORE writing anything into out_dir.
        if sha256_hex(&art.bytes) != art.sha256 {
            return Err("corrupt_artifact");
        }
    }

    let rewritten_dep_info =
        rewrite_paths(&resp.dep_info_template, out_dir_str, cwd_str, build_out_str)
            .ok_or("unsafe_outputs")?;
    let rewritten_stderr =
        rewrite_and_validate_stderr_artifacts(&resp.stderr_template, out_dir_str)
            .ok_or("unsafe_artifact_path")?;

    fs::create_dir_all(out_dir).map_err(|_| "restore_io_failed")?;

    // Stage all outputs into fresh private temp files (create_new => nlink == 1) before renaming.
    let mut staged: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(resp.artifacts.len() + 1);
    let mut total_bytes = 0u64;
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let pid = std::process::id();

    let stage_one = |filename: &str,
                     bytes: &[u8],
                     executable: bool,
                     idx: usize|
     -> Result<(PathBuf, PathBuf), &'static str> {
        let tmp = out_dir.join(format!(".mitibox-restore-{pid}-{nanos}-{idx}"));
        let dst = out_dir.join(filename);
        let mode = if executable { 0o755 } else { 0o644 };
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)
            .map_err(|_| "restore_io_failed")?;
        if f.write_all(bytes).is_err() {
            let _ = fs::remove_file(&tmp);
            return Err("restore_io_failed");
        }
        drop(f);
        if fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).is_err() {
            let _ = fs::remove_file(&tmp);
            return Err("restore_io_failed");
        }
        Ok((tmp, dst))
    };

    for (idx, art) in resp.artifacts.iter().enumerate() {
        match stage_one(&art.filename, &art.bytes, art.executable, idx) {
            Ok(pair) => {
                total_bytes = total_bytes.saturating_add(art.bytes.len() as u64);
                staged.push(pair);
            }
            Err(e) => {
                for (t, _) in staged {
                    let _ = fs::remove_file(t);
                }
                return Err(e);
            }
        }
    }
    let dep_bytes = rewritten_dep_info.as_bytes();
    match stage_one(&resp.dep_info_filename, dep_bytes, false, resp.artifacts.len()) {
        Ok(pair) => {
            total_bytes = total_bytes.saturating_add(dep_bytes.len() as u64);
            staged.push(pair);
        }
        Err(e) => {
            for (t, _) in staged {
                let _ = fs::remove_file(t);
            }
            return Err(e);
        }
    }

    for (tmp, dst) in staged {
        if fs::rename(&tmp, &dst).is_err() {
            let _ = fs::remove_file(&tmp);
            return Err("restore_io_failed");
        }
    }

    Ok((total_bytes, rewritten_stderr))
}

fn try_store_action(
    sock_path: &str,
    primary_key: &str,
    out_dir: &Path,
    cwd: &Path,
    build_out_dir: Option<&Path>,
    stdout: &[u8],
    stderr: &[u8],
) -> StoreOutcome {
    match build_store_action_req(
        primary_key,
        out_dir,
        cwd,
        build_out_dir,
        stdout,
        stderr,
    ) {
        Ok(req) => send_store_action_req(sock_path, req),
        Err(reason) => StoreOutcome::Bypass(reason),
    }
}

fn build_store_action_req(
    primary_key: &str,
    out_dir: &Path,
    cwd: &Path,
    build_out_dir: Option<&Path>,
    stdout: &[u8],
    stderr: &[u8],
) -> Result<StoreActionReq, &'static str> {
    let out_dir_str = out_dir.to_str().ok_or("unsafe_outputs")?;
    let cwd_str = cwd.to_str().ok_or("unsafe_outputs")?;
    let build_out_str = build_out_dir.and_then(|p| p.to_str());

    let parsed_stderr =
        parse_and_template_stderr_artifacts(stderr, out_dir_str).ok_or("unsafe_outputs")?;
    if !is_safe_single_filename(&parsed_stderr.dep_info_filename) {
        return Err("unsafe_outputs");
    }
    let dep_info_path = out_dir.join(&parsed_stderr.dep_info_filename);
    let dep_info_meta = fs::symlink_metadata(&dep_info_path).map_err(|_| "unsafe_outputs")?;
    if !dep_info_meta.file_type().is_file() {
        return Err("unsafe_outputs");
    }
    let dep_info_text = fs::read_to_string(&dep_info_path).map_err(|_| "unsafe_outputs")?;
    let parsed_dep =
        parse_and_template_dep_info(&dep_info_text, out_dir_str, cwd_str, build_out_str)
            .ok_or("unsafe_outputs")?;

    let action_key = compute_action_key(
        primary_key,
        &parsed_dep.file_deps,
        &parsed_dep.env_deps,
        out_dir,
        cwd,
        build_out_dir,
    )
    .ok_or("unsafe_input_bounds")?;

    let mut artifacts = Vec::with_capacity(parsed_stderr.artifact_filenames.len());
    for fname in &parsed_stderr.artifact_filenames {
        if !is_safe_single_filename(fname) {
            return Err("unsafe_outputs");
        }
        let apath = out_dir.join(fname);
        let ameta = fs::symlink_metadata(&apath).map_err(|_| "unsafe_outputs")?;
        if !ameta.file_type().is_file() {
            return Err("unsafe_outputs");
        }
        let bytes = fs::read(&apath).map_err(|_| "unsafe_outputs")?;
        let sha256 = sha256_hex(&bytes);
        let executable = file_is_executable(&apath);
        artifacts.push(WireArtifactPayload {
            filename: fname.clone(),
            sha256,
            executable,
            bytes,
        });
    }

    Ok(StoreActionReq {
        primary_key: primary_key.to_string(),
        action_key,
        file_deps: parsed_dep.file_deps,
        env_deps: parsed_dep.env_deps,
        artifacts,
        dep_info_filename: parsed_stderr.dep_info_filename,
        dep_info_template: parsed_dep.dep_info_template,
        stdout: stdout.to_vec(),
        stderr_template: parsed_stderr.stderr_template,
    })
}

fn send_store_action_req(sock_path: &str, req: StoreActionReq) -> StoreOutcome {
    let payload = req.encode();
    let mut s = match connect_sock(sock_path) {
        Ok(s) => s,
        Err(_) => return StoreOutcome::Bypass("mediator_unavailable"),
    };
    if write_wire_frame(&mut s, MSG_STORE_ACTION_REQ, &payload, MAX_ACTION_FRAME_BYTES).is_err() {
        return StoreOutcome::Bypass("mediator_unavailable");
    }
    match read_wire_frame(&mut s, MAX_META_FRAME_BYTES) {
        Ok(Some((MSG_ACK_RESP, _))) => StoreOutcome::Stored,
        Ok(Some((MSG_ERROR_RESP, bytes))) => {
            if let Ok(code) = decode_string_payload(&bytes) {
                if is_mediator_accounted_bypass(&code) {
                    return StoreOutcome::AlreadyAccountedByMediator;
                }
            }
            StoreOutcome::Bypass("store_rejected")
        }
        Ok(_) => StoreOutcome::Bypass("store_rejected"),
        Err(_) => StoreOutcome::Bypass("mediator_unavailable"),
    }
}
