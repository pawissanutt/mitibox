use super::*;

impl Config {
    fn marker(&self) -> PathBuf {
        self.state_dir.join(format!(".manager-{}", self.id))
    }

    pub(super) fn check_registration(&self) -> Result<()> {
        private_dir(&self.state_dir)?;
        let marker = self.marker();
        if metadata(&marker)?.is_some_and(|m| m.is_dir()) {
            return Ok(());
        }
        if self.claiming && (!self.state_dir.exists() || self.empty()?) {
            return Ok(());
        }
        Err("State directory does not belong to this installation".into())
    }

    fn empty(&self) -> Result<bool> {
        Ok(fs::read_dir(&self.state_dir)
            .map_err(|e| e.to_string())?
            .next()
            .is_none())
    }

    // Save the intent before publishing the marker. Both operations are atomic,
    // so setup can resume after either one without adopting unregistered data.
    pub fn register(&mut self, fresh: bool) -> Result<()> {
        let dir = &self.state_dir;
        private_dir(dir)?;
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)
            .map_err(|e| e.to_string())?;
        let guard = File::open(dir).map_err(|e| e.to_string())?;
        // Serialize claims even across different prefixes pointing at the same directory.
        if unsafe { libc::flock(guard.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("State directory is busy".into());
        }
        if fresh {
            if !self.empty()? {
                return Err("State directory is no longer empty".into());
            }
            self.id = new_id()?;
            self.save()?;
        }
        self.check_registration()?;
        if self.empty()? {
            fs::DirBuilder::new()
                .mode(0o700)
                .create(self.marker())
                .map_err(|e| e.to_string())?;
            guard.sync_all().map_err(|e| e.to_string())?;
        }
        self.claiming = false;
        self.check_registration()?;
        self.save()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn resume_only_our_interrupted_claim() {
        let tmp = tempfile::tempdir().unwrap();
        let prefix = tmp.path().join("local");
        let _lock = lock(&prefix).unwrap();
        let state_dir = tmp.path().join("data");
        let c = Config {
            prefix: prefix.clone(),
            socket: tmp.path().join("run/daemon.sock"),
            state_dir: state_dir.clone(),
            unit_path: None,
            id: new_id().unwrap(),
            claiming: true,
            release: Release {
                build: "0.1.0-000000000000".into(),
                version: "0.1.0".into(),
                digest: "0".repeat(64),
                image: "local".into(),
            },
            pending: None,
            rust: None,
        };
        c.save().unwrap();
        let read = || Config::read(&prefix).unwrap().unwrap();
        assert!(read().claiming);
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&state_dir)
            .unwrap();
        let foreign = state_dir.join("other");
        fs::write(&foreign, "keep").unwrap();
        assert!(Config::read(&prefix).is_err());
        fs::remove_file(foreign).unwrap();
        fs::create_dir(c.marker()).unwrap();
        read().register(false).unwrap();
        assert!(!read().claiming);
        fs::remove_dir(c.marker()).unwrap();
        assert!(Config::read(&prefix).is_err());
    }
}
