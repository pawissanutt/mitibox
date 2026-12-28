use std::path::PathBuf;
use std::process::ExitCode;

use mitibox_runtime::quotafs::{
    probe_fuse_mount, probe_fuse_mount_privately, probe_kernel_overlay, run_quotafs_with_options,
    QuotaFsOptions,
};
use mitibox_runtime::rust_warm_seed::execute_overlay_staging_plan;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut probe = false;
    let mut probe_overlay = false;
    let mut probe_dir: Option<PathBuf> = None;
    let mut backing: Option<PathBuf> = None;
    let mut mountpoint: Option<PathBuf> = None;
    let mut budget_bytes: Option<u64> = None;
    let mut persist = false;
    let mut pid_file: Option<PathBuf> = None;
    let mut overlay_spec: Option<PathBuf> = None;
    let mut stage_overlay_diff: Option<PathBuf> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--version" => {
                println!("mitibox-quotafs {}", env!("CARGO_PKG_VERSION"));
                return ExitCode::SUCCESS;
            }
            "--probe-private" => {
                return match probe_fuse_mount_privately() {
                    Ok(()) => ExitCode::SUCCESS,
                    Err(msg) => {
                        eprintln!("error: {msg}");
                        ExitCode::from(1)
                    }
                };
            }
            "--probe" => {
                probe = true;
                i += 1;
            }
            "--probe-overlay" => {
                probe_overlay = true;
                i += 1;
            }
            "--persist" => {
                persist = true;
                i += 1;
            }
            "--pid-file" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --pid-file requires a path");
                    return ExitCode::from(2);
                };
                pid_file = Some(PathBuf::from(v));
                i += 2;
            }
            "--overlay-spec" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --overlay-spec requires a path");
                    return ExitCode::from(2);
                };
                overlay_spec = Some(PathBuf::from(v));
                i += 2;
            }
            "--stage-overlay-diff" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --stage-overlay-diff requires a path");
                    return ExitCode::from(2);
                };
                stage_overlay_diff = Some(PathBuf::from(v));
                i += 2;
            }
            "--probe-dir" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --probe-dir requires a path");
                    return ExitCode::from(2);
                };
                probe_dir = Some(PathBuf::from(v));
                i += 2;
            }
            "--backing" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --backing requires a path");
                    return ExitCode::from(2);
                };
                backing = Some(PathBuf::from(v));
                i += 2;
            }
            "--mountpoint" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --mountpoint requires a path");
                    return ExitCode::from(2);
                };
                mountpoint = Some(PathBuf::from(v));
                i += 2;
            }
            "--budget-bytes" => {
                let Some(v) = args.get(i + 1) else {
                    eprintln!("error: --budget-bytes requires a byte count");
                    return ExitCode::from(2);
                };
                match v.parse::<u64>() {
                    Ok(n) => budget_bytes = Some(n),
                    Err(e) => {
                        eprintln!("error: invalid --budget-bytes '{v}': {e}");
                        return ExitCode::from(2);
                    }
                }
                i += 2;
            }
            other => {
                eprintln!("error: unknown argument '{other}'");
                return ExitCode::from(2);
            }
        }
    }

    let result = if probe {
        let Some(dir) = probe_dir else {
            eprintln!("error: --probe requires --probe-dir <path>");
            return ExitCode::from(2);
        };
        probe_fuse_mount(&dir)
    } else if probe_overlay {
        let Some(dir) = probe_dir else {
            eprintln!("error: --probe-overlay requires --probe-dir <path>");
            return ExitCode::from(2);
        };
        probe_kernel_overlay(&dir)
    } else if let Some(plan_path) = stage_overlay_diff {
        execute_overlay_staging_plan(&plan_path).and_then(|stats| {
            let json = serde_json::to_string(&stats)
                .map_err(|e| format!("failed to serialize staging diff stats: {e}"))?;
            println!("{json}");
            Ok(())
        })
    } else {
        let (Some(b), Some(m), Some(budget)) = (backing, mountpoint, budget_bytes) else {
            eprintln!(
                "usage: mitibox-quotafs --backing <dir> --mountpoint <dir> --budget-bytes <bytes> [--persist] [--pid-file <path>] [--overlay-spec <path>]\n\
                 \x20      mitibox-quotafs --probe --probe-dir <dir>\n\
                 \x20      mitibox-quotafs --probe-private\n\
                 \x20      mitibox-quotafs --probe-overlay --probe-dir <dir>\n\
                 \x20      mitibox-quotafs --stage-overlay-diff <plan-json-path>\n\
                 \x20      mitibox-quotafs --version"
            );
            return ExitCode::from(2);
        };
        let opts = QuotaFsOptions {
            persist,
            pid_file,
            overlay_spec,
        };
        run_quotafs_with_options(&b, &m, budget, &opts)
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(1)
        }
    }
}
