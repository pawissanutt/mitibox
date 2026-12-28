use std::fs;
use std::path::{Component, Path};

use mitibox_protocol::{ApiError, ResourceEnforcement, ResourceProfile};

use super::{read_proc_starttime, runtime_err, ContainerNetnsTarget, WritableBudgetSplit};

/// Read back the running init process's cgroup and mounts, not just the flags sent to Podman.
/// The persistent limit comes from the budget acknowledged by the ready quota helper.
pub(super) fn measure(
    target: &ContainerNetnsTarget,
    requested: &ResourceProfile,
    split: WritableBudgetSplit,
) -> Result<ResourceEnforcement, ApiError> {
    let proc = Path::new("/proc").join(target.pid.to_string());
    let group = fs::read_to_string(proc.join("cgroup"))
        .map_err(|_| runtime_err("cannot inspect container cgroup"))?;
    let relative = group
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .filter(|s| {
            !s.is_empty()
                && Path::new(s)
                    .components()
                    .all(|c| matches!(c, Component::Normal(_)))
        })
        .ok_or_else(|| runtime_err("cannot locate container cgroup v2"))?;
    let dir = Path::new("/sys/fs/cgroup").join(relative);
    let read = |name: &str| {
        fs::read_to_string(dir.join(name))
            .map_err(|_| runtime_err(format!("cannot verify container {name}")))
    };
    let cpu = read("cpu.max")?;
    let memory = read("memory.max")?;
    let pids = read("pids.max")?;
    if cpu.trim()
        != format!(
            "{} {}",
            requested.cpu_millicores * 100,
            super::CPU_PERIOD_MICROS
        )
        || memory.trim() != (u64::from(requested.memory_mib) << 20).to_string()
        || pids.trim() != requested.pids_max.to_string()
        || read("memory.swap.max")?.trim() != "0"
    {
        return Err(runtime_err(
            "container cgroup limits differ from the requested limits",
        ));
    }
    let mounts = fs::read_to_string(proc.join("mountinfo"))
        .map_err(|_| runtime_err("cannot inspect container mounts"))?;
    if !mounts_match(&mounts, split)
        || read_proc_starttime(target.pid) != Some(target.pid_starttime_ticks)
    {
        return Err(runtime_err(
            "cannot verify container quota mounts or process identity",
        ));
    }
    Ok(ResourceEnforcement {
        cpu_millicores: requested.cpu_millicores,
        memory_mib: requested.memory_mib,
        pids_max: requested.pids_max,
        persistent_quota_bytes: split.persistent_bytes(),
        tmpfs_mib: split.total_mib - split.persistent_mib,
    })
}

fn mounts_match(mounts: &str, split: WritableBudgetSplit) -> bool {
    let mut quota_device = None;
    for (dest, root) in [
        ("/workspace", "/project"),
        ("/home/mitibox", "/home"),
        ("/data", "/data"),
    ] {
        let Some(line) = mounts
            .lines()
            .find(|line| line.split_whitespace().nth(4) == Some(dest))
        else {
            return false;
        };
        let mut fields = line.split_whitespace();
        let device = fields.nth(2);
        if fields.next() != Some(root)
            || !fields
                .nth(1)
                .is_some_and(|opts| opts.split(',').any(|s| s == "rw"))
            || !line.contains(" - fuse.mitibox mitibox-quotafs ")
            || (quota_device.is_some() && quota_device != device)
        {
            return false;
        }
        quota_device = device;
    }
    for (dest, mib) in [
        ("/tmp", split.tmp_mib),
        ("/run", split.run_mib),
        ("/dev/shm", split.shm_mib),
    ] {
        let size = format!("size={}k", mib * 1024);
        if !mounts.lines().any(|line| {
            line.split_whitespace().nth(4) == Some(dest)
                && line.split_once(" - tmpfs ").is_some_and(|(_, fs)| {
                    fs.split_whitespace()
                        .nth(1)
                        .is_some_and(|opts| opts.split(',').any(|s| s == size))
                })
        }) {
            return false;
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quota_and_tmpfs_must_cover_the_private_writes() {
        let split = WritableBudgetSplit::from_total_mib(64).unwrap();
        let mounts = "1 0 0:1 /project /workspace rw - fuse.mitibox mitibox-quotafs rw\n\
                      2 0 0:1 /home /home/mitibox rw - fuse.mitibox mitibox-quotafs rw\n\
                      3 0 0:1 /data /data rw - fuse.mitibox mitibox-quotafs rw\n\
                      4 0 0:2 / /tmp rw - tmpfs tmpfs rw,size=8192k\n\
                      5 0 0:3 / /run rw - tmpfs tmpfs rw,size=2048k\n\
                      6 0 0:4 / /dev/shm ro - tmpfs shm rw,size=4096k";
        assert!(mounts_match(mounts, split));
        assert!(!mounts_match(
            &mounts.replace("0:1 /data", "0:5 /data"),
            split
        ));
        assert!(!mounts_match(
            &mounts.replace("size=8192k", "size=8193k"),
            split
        ));
    }
}
