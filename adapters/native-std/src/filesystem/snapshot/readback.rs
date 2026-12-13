//! Bounded FreeBSD readback when only the inode change timestamp differs.

use super::{Directory, EntryInfo, FileInfo};
use crate::filesystem::FileReader;
use std::{ffi::OsStr, fmt, fs::File, io};

#[derive(Debug)]
pub(super) struct Changed(&'static str);

impl fmt::Display for Changed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for Changed {}

pub(super) fn same_data(expected: FileInfo, actual: FileInfo) -> bool {
    expected.identity == actual.identity
        && expected.bytes == actual.bytes
        && expected.times.modified == actual.times.modified
}

pub(super) struct Readback {
    digest: [u8; 32],
    changed: std::sync::Mutex<i128>,
}

impl Readback {
    pub(super) fn new(info: FileInfo, digest: [u8; 32]) -> Self {
        Self {
            digest,
            changed: std::sync::Mutex::new(info.times.changed),
        }
    }

    pub(super) fn current(&self, mut original: FileInfo) -> FileInfo {
        original.times.changed = *self
            .changed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        original
    }

    pub(super) fn verify(
        &self,
        directory: &Directory,
        name: &OsStr,
        file: &File,
        expected: FileInfo,
        qualify: impl Fn(&File) -> io::Result<FileInfo>,
    ) -> io::Result<FileInfo> {
        const ATTEMPTS: usize = 3;
        let invalid = || {
            io::Error::new(
                io::ErrorKind::InvalidData,
                Changed("original file readback changed"),
            )
        };
        let reader = FileReader::from_file(file)?;
        for _ in 0..ATTEMPTS {
            let before = qualify(file)?;
            if !same_data(expected, before) {
                return Err(invalid());
            }
            let digest = sha256(&reader, before.bytes)?;
            let after = qualify(file)?;
            let named = directory.entry_info(name)?;
            if digest != self.digest
                || !same_data(expected, after)
                || !matches!(named, EntryInfo::File(info) if same_data(expected, info))
            {
                return Err(invalid());
            }
            if before == after && named == EntryInfo::File(after) {
                *self
                    .changed
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner) = after.times.changed;
                return Ok(after);
            }
        }
        Err(invalid())
    }
}

pub(super) fn sha256(reader: &FileReader, bytes: u64) -> io::Result<[u8; 32]> {
    use sha2::{Digest, Sha256};
    let mut block = zeroize::Zeroizing::new([0; 8192]);
    let mut hash = Sha256::new();
    let changed = |kind| io::Error::new(kind, Changed("original file readback changed length"));
    let mut at = 0;
    while at < bytes {
        let count = (bytes - at).min(block.len() as u64) as usize;
        reader.read_exact_at_or(&mut block[..count], at, || {
            changed(io::ErrorKind::UnexpectedEof)
        })?;
        hash.update(&block[..count]);
        at += count as u64;
    }
    if reader.read_at(&mut block[..1], at)? != 0 {
        return Err(changed(io::ErrorKind::InvalidData));
    }
    Ok(hash.finalize().into())
}

#[test]
fn readback_detects_both_length_mismatches() -> io::Result<()> {
    use super::PrivateSnapshotError;
    let file = File::open(concat!(env!("CARGO_MANIFEST_DIR"), "/Cargo.toml"))?;
    let bytes = file.metadata()?.len();
    let reader = FileReader::from_file(&file)?;
    sha256(&reader, bytes)?;
    for (expected, kind) in [
        (bytes + 1, io::ErrorKind::UnexpectedEof),
        (bytes - 1, io::ErrorKind::InvalidData),
    ] {
        assert!(sha256(&reader, expected).is_err_and(|error| {
            error.kind() == kind && PrivateSnapshotError::Readback(error).is_change()
        }));
        assert!(!PrivateSnapshotError::Readback(kind.into()).is_change());
    }
    Ok(())
}
