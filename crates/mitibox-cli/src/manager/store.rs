mod registration;

use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt};
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{bundle::Bundle, rust::RustAccess, systemd::Unit, Result};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Release {
    pub build: String,
    pub digest: String,
    pub version: String,
    pub image: String,
}

impl From<&Bundle> for Release {
    fn from(b: &Bundle) -> Self {
        Self {
            build: b.build.clone(),
            version: b.version.clone(),
            digest: b.digest.clone(),
            image: b.image.clone(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Pending {
    pub previous: Release,
    pub candidate: Release,
    pub was_running: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub prefix: PathBuf,
    pub socket: PathBuf,
    pub state_dir: PathBuf,
    pub unit_path: Option<PathBuf>,
    pub id: String,
    pub claiming: bool,
    pub release: Release,
    pub pending: Option<Pending>,
    // Left out while Rust is off, so builds without this field can still read the record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rust: Option<RustAccess>,
}

pub fn validate_path(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path.parent().is_none()
        || path
            .to_str()
            .map_or(true, |p| p.chars().any(char::is_control))
    {
        return Err(format!(
            "Use an absolute path without control characters: {}",
            path.display()
        ));
    }
    for part in path.components() {
        if !matches!(part, Component::RootDir | Component::Normal(_)) {
            return Err(format!("Remove '..' from {}", path.display()));
        }
    }
    for dir in path.ancestors() {
        if dir.is_symlink() {
            return Err(format!("Refusing a linked path: {}", dir.display()));
        }
    }
    Ok(())
}

pub fn private_dir(dir: &Path) -> Result<()> {
    validate_path(dir)?;
    if let Some(m) = metadata(dir)? {
        if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o077 != 0 {
            return Err(format!(
                "Expected a private directory owned by this user: {}",
                dir.display()
            ));
        }
    }
    Ok(())
}

pub fn metadata(path: &Path) -> Result<Option<fs::Metadata>> {
    match fs::symlink_metadata(path) {
        Ok(m) => Ok(Some(m)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(format!("{}: {e}", path.display())),
    }
}

pub fn lib(prefix: &Path) -> PathBuf {
    prefix.join("lib/mitibox")
}

pub fn check_prefix(prefix: &Path) -> Result<()> {
    validate_path(prefix)?;
    for dir in [
        prefix.to_owned(),
        prefix.join("bin"),
        prefix.join("lib"),
        lib(prefix),
        lib(prefix).join("versions"),
    ] {
        if let Some(m) = metadata(&dir)? {
            if !m.is_dir() || m.uid() != unsafe { libc::geteuid() } || m.mode() & 0o022 != 0 {
                return Err(format!("Unsafe installation directory: {}", dir.display()));
            }
        }
    }
    super::bundle::check_prefix(prefix)
}

pub fn lock(prefix: &Path) -> Result<File> {
    check_prefix(prefix)?;
    let dir = lib(prefix);
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(&dir)
        .map_err(|e| e.to_string())?;
    let file = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(dir.join("manager.lock"))
        .map_err(|e| e.to_string())?;
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err("Another daemon operation is in progress".into());
    }
    Ok(file)
}

pub fn new_id() -> Result<String> {
    let mut bytes = [0; 16];
    File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut bytes))
        .map_err(|e| e.to_string())?;
    Ok(hex::encode(bytes))
}

impl Config {
    pub fn unit(&self) -> Option<Unit> {
        self.unit_path.as_ref().map(|path| Unit {
            path: path.clone(),
            prefix: self.prefix.clone(),
            id: self.id.clone(),
        })
    }
    pub fn root(&self) -> PathBuf {
        lib(&self.prefix).join("versions").join(&self.release.build)
    }
    pub fn current(&self) -> bool {
        fs::read_link(lib(&self.prefix).join("current")).ok()
            == Some(Path::new("versions").join(&self.release.build))
    }
    pub fn read(prefix: &Path) -> Result<Option<Self>> {
        check_prefix(prefix)?;
        let path = lib(prefix).join("manager.json");
        let Some(meta) = metadata(&path)? else {
            return Ok(None);
        };
        if !meta.is_file()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o077 != 0
            || meta.len() > 65536
        {
            return Err("Unsafe manager.json".into());
        }
        let config: Self = serde_json::from_slice(&fs::read(path).map_err(|e| e.to_string())?)
            .map_err(|e| format!("Invalid manager.json: {e}"))?;
        if config.prefix != prefix || config.id.len() != 32 || hex::decode(&config.id).is_err() {
            return Err("This record belongs to another installation".into());
        }
        for r in std::iter::once(&config.release).chain(
            config
                .pending
                .iter()
                .flat_map(|p| [&p.previous, &p.candidate]),
        ) {
            if r.build.is_empty()
                || !r
                    .build
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || b".-+_".contains(&c))
                || !r.build.contains('-')
            {
                return Err("Invalid build ID".into());
            }
        }
        if let Some(rust) = &config.rust {
            rust.check()?;
        }
        config.check_registration()?;
        Ok(Some(config))
    }
    pub fn save(&self) -> Result<()> {
        let dir = lib(&self.prefix);
        let tmp = dir.join(format!(".manager-{}", new_id()?));
        let data = serde_json::to_vec_pretty(self).map_err(|e| e.to_string())?;
        let write = || -> std::io::Result<()> {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&tmp)?;
            f.write_all(&data)?;
            f.sync_all()?;
            fs::rename(&tmp, dir.join("manager.json"))?;
            File::open(dir)?.sync_all()
        };
        write().map_err(|e| format!("Cannot save daemon settings: {e}"))
    }
}
