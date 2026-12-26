use std::path::PathBuf;
use std::process::ExitCode;

use mitibox_runtime::quotafs::{probe_fuse_mount, run_quotafs};

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut probe = false;
    let mut probe_dir: Option<PathBuf> = None;
    let mut backing: Option<PathBuf> = None;
    let mut mountpoint: Option<PathBuf> = None;
    let mut budget_bytes: Option<u64> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--probe" => {
                probe = true;
                i += 1;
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
    } else {
        let (Some(b), Some(m), Some(budget)) = (backing, mountpoint, budget_bytes) else {
            eprintln!(
                "usage: mitibox-quotafs --backing <dir> --mountpoint <dir> --budget-bytes <bytes>\n\
                 \x20      mitibox-quotafs --probe --probe-dir <dir>"
            );
            return ExitCode::from(2);
        };
        run_quotafs(&b, &m, budget)
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("error: {msg}");
            ExitCode::from(1)
        }
    }
}
