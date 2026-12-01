use crate::server::Error;
use gnunet_native::filesystem::Directory;
use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
};

pub(crate) const PKEY: &[u8] =
    include_bytes!("../../../crates/gnunet-gnscrypto/tests/fixtures/pkey_ascii-block.bin");
pub(crate) const PQUERY: &[u8; 64] =
    include_bytes!("../../../crates/gnunet-gnscrypto/tests/fixtures/pkey_ascii-query.bin");
pub(crate) const EDKEY: &[u8] =
    include_bytes!("../../../crates/gnunet-gnscrypto/tests/fixtures/edkey_ascii-block.bin");

pub(crate) struct PrivateDirectory(PathBuf);

impl PrivateDirectory {
    pub(crate) fn new() -> Result<Self, Error> {
        let parent = fs::canonicalize(std::env::temp_dir())?;
        let mut nonce = [0; 8];
        gnunet_native::entropy::fill(&mut nonce)?;
        let name = format!("nc-files-{:016x}", u64::from_ne_bytes(nonce));
        Directory::open(&parent)?.create_private_directory(OsStr::new(&name))?;
        Ok(Self(parent.join(name)))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for PrivateDirectory {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}
