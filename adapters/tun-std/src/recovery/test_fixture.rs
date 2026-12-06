use std::{fs, io, path::PathBuf};

pub(crate) struct PrivateCheckpoint(PathBuf);

impl PrivateCheckpoint {
    pub(crate) fn new() -> io::Result<Self> {
        let template = std::env::temp_dir().join("gnunet-tun-checkpoint-XXXXXX");
        Ok(Self(nix::unistd::mkdtemp(&template)?))
    }

    pub(crate) fn directory(&self) -> &std::path::Path {
        &self.0
    }

    pub(crate) fn path(&self) -> PathBuf {
        self.0.join("checkpoint")
    }
}

impl Drop for PrivateCheckpoint {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}
