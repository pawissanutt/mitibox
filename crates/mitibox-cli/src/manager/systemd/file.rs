use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};

use super::{Unit, NAME};

pub(super) fn render(unit: &Unit) -> Result<String, String> {
    if !unit.path.is_absolute()
        || unit.path.file_name().map_or(true, |name| name != NAME)
        || unit
            .path
            .to_str()
            .map_or(true, |s| s.chars().any(char::is_control))
    {
        return Err(unit.refuse("expected an absolute UTF-8 mitibox.service path"));
    }
    let Some(prefix) = unit.prefix.to_str().filter(|_| unit.prefix.is_absolute()) else {
        return Err(unit.refuse("expected an absolute UTF-8 install prefix"));
    };
    // systemd rejects these characters in the decoded executable path even if escaped in
    // the file. Do not fall back to a shell, wrapper, or different executable path.
    if prefix
        .chars()
        .any(|c| c.is_control() || matches!(c, '\\' | '\'' | '"'))
    {
        return Err(
            unit.refuse("install prefix contains characters systemd disallows in executable paths")
        );
    }
    if unit.id.len() != 32
        || !unit
            .id
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    {
        return Err(unit.refuse("management ID must be 32 lowercase hexadecimal digits"));
    }
    let exe = unit.prefix.join("bin/mitibox");
    // Quote the entire executable token, including ':' (which disables $ expansion for all
    // arguments). Double '%' even inside quoted tokens to turn off specifier substitution.
    let exe = format!(
        r#"":{}""#,
        exe.to_str().expect("UTF-8 prefix").replace('%', "%%")
    );
    let prefix = format!(r#""{}""#, prefix.replace('%', "%%"));
    Ok(format!(
        "[Unit]\nDescription=MitiBox daemon\n\
         \n[Service]\nType=exec\nExecStart={exe} daemon run --prefix {prefix} --id {}\n\
         KillMode=process\nRestart=no\n\n[Install]\nWantedBy=default.target\n",
        unit.id,
    ))
}

pub(super) fn matches(path: &Path, text: &str) -> Result<bool, String> {
    let error = |e: io::Error| format!("cannot inspect {}: {e}", path.display());
    // Refuse the actual unit symlink, including dangling links. NONBLOCK avoids hanging on
    // a FIFO replacing the unit before we confirm that the descriptor refers to a regular file.
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(error(e)),
    };
    if !file.metadata().map_err(error)?.is_file() {
        return Err(format!(
            "refusing {}: not a regular unit file",
            path.display()
        ));
    }
    let mut actual = Vec::new();
    file.take((text.len() + 1) as u64)
        .read_to_end(&mut actual)
        .map_err(error)?;
    if actual != text.as_bytes() {
        return Err(format!(
            "refusing {}: unit contents do not match this installation",
            path.display()
        ));
    }
    Ok(true)
}

pub(super) fn install(path: &Path, text: &str) -> Result<(), String> {
    let parent = path.parent().expect("validated absolute path");
    let error =
        |e: io::Error| format!("cannot install {} without overwriting: {e}", path.display());
    fs::create_dir_all(parent).map_err(error)?;
    let (tmp, mut file) = temporary(parent).map_err(error)?;
    let result = (|| {
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        // Publish the complete file atomically without clobbering a competing installation.
        fs::hard_link(&tmp, path)
    })();
    let cleanup = fs::remove_file(&tmp);
    result.and(cleanup).map_err(error)
}

fn temporary(parent: &Path) -> io::Result<(std::path::PathBuf, File)> {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    for _ in 0..32 {
        let seq = SEQ.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".{NAME}.{}.{seq}.tmp", std::process::id()));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&path)
        {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("cannot allocate a temporary unit file"))
}

pub(super) fn login_link(path: &Path) -> Result<bool, String> {
    let wants = path
        .parent()
        .expect("validated absolute path")
        .join("default.target.wants");
    let link = wants.join(NAME);
    let error = |e: io::Error| format!("cannot inspect {}: {e}", link.display());
    match fs::symlink_metadata(&wants) {
        Ok(meta) if meta.is_dir() => {}
        Ok(_) => {
            return Err(format!(
                "refusing {}: not a real directory",
                wants.display()
            ))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(error(e)),
    }
    match fs::read_link(&link) {
        Ok(target) if target == path || target == Path::new("..").join(NAME) => Ok(true),
        Ok(target) => Err(format!(
            "refusing {}: link points to {}",
            link.display(),
            target.display()
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(error(e)),
    }
}
