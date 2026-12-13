//! Original regular files retained through replacement.

use super::{Directory, EntryInfo, FileInfo, Snapshot};
use crate::filesystem::file_info;
use std::{ffi::OsStr, fs::File, io};

/// A held regular file and its verified replacement baseline.
pub struct FileSnapshot {
    file: File,
    snapshot: Snapshot,
}

impl FileSnapshot {
    /// Capture the selected regular file, keeping its original handle open.
    /// `readback_limit` bounds FreeBSD content readback. Larger originals
    /// keep the exact-metadata check without reading their contents.
    /// Returns an error if the file changes while capturing it.
    pub fn capture(
        directory: &Directory,
        name: &OsStr,
        file: File,
        before: FileInfo,
        readback_limit: u64,
    ) -> io::Result<Self> {
        #[cfg(target_os = "freebsd")]
        let digest = if before.bytes <= readback_limit {
            let reader = crate::filesystem::FileReader::from_file(&file)?;
            Some(super::readback::sha256(&reader, before.bytes)?)
        } else {
            None
        };
        #[cfg(not(target_os = "freebsd"))]
        let digest = {
            let _ = readback_limit;
            None
        };
        let snapshot = Snapshot::new(before, digest);
        snapshot.observe(directory, name, &file, regular_file_info)?;
        Ok(Self { file, snapshot })
    }

    /// The original observation, for comparing selected file identities.
    #[must_use]
    pub const fn initial(&self) -> FileInfo {
        self.snapshot.info
    }

    /// Require the original regular file and its contents to remain selected.
    pub fn verify(&self, directory: &Directory, name: &OsStr) -> io::Result<()> {
        self.snapshot
            .observe(directory, name, &self.file, regular_file_info)
            .map(|_| ())
            .map_err(Into::into)
    }
}

pub(super) fn regular_file_info(file: &File) -> io::Result<FileInfo> {
    match file_info(file)? {
        EntryInfo::File(info) => Ok(info),
        _ => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "ordinary file required",
        )),
    }
}
