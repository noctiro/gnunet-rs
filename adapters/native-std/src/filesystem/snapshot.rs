//! Verified snapshots of held files and their selected names.
#[cfg(target_os = "freebsd")]
mod readback;
mod regular;
mod stream;

use super::{Directory, EntryInfo, FileInfo, private_data_file_info};
#[cfg(target_os = "freebsd")]
use readback::{Readback, same_data};
pub use regular::FileSnapshot;
use std::{ffi::OsStr, fmt, fs::File, io};
pub use stream::{SnapshotContents, SnapshotStream};

/// Why a held private file could no longer authorize its snapshot.
#[derive(Debug)]
pub enum PrivateSnapshotError {
    /// The held file could not be inspected or no longer satisfies private-file policy.
    Held(io::Error),
    /// The held file changed since its contents were verified.
    Metadata {
        /// Last verified metadata.
        before: FileInfo,
        /// Fresh held-file observation.
        after: Box<FileInfo>,
    },
    /// The selected name did not confirm the same metadata as the held file.
    Name {
        /// Verified held-file metadata.
        held: FileInfo,
        /// Observation of the name or the native failure to inspect it.
        observed: Box<io::Result<EntryInfo>>,
    },
    /// An independent content read did not verify a ctime-only change.
    Readback(io::Error),
}

impl PrivateSnapshotError {
    /// Whether observation proved a mismatch rather than failing to inspect the file.
    #[must_use]
    pub fn is_change(&self) -> bool {
        match self {
            Self::Metadata { .. } => true,
            Self::Name { observed, .. } => observed.is_ok(),
            #[cfg(target_os = "freebsd")]
            Self::Readback(error) => error
                .get_ref()
                .is_some_and(|cause| cause.is::<readback::Changed>()),
            #[cfg(not(target_os = "freebsd"))]
            Self::Readback(_) => false,
            Self::Held(_) => false,
        }
    }
}

impl fmt::Display for PrivateSnapshotError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Held(error) | Self::Readback(error) => error.fmt(f),
            Self::Metadata { before, after } => write!(
                f,
                "original file snapshot changed: expected={before:?}, held={after:?}"
            ),
            Self::Name { held, observed } => write!(
                f,
                "original file name changed: held={held:?}, named={observed:?}"
            ),
        }
    }
}

impl std::error::Error for PrivateSnapshotError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Held(error) | Self::Readback(error) => Some(error),
            Self::Name { observed, .. } => observed.as_ref().as_ref().err().map(|e| e as _),
            Self::Metadata { .. } => None,
        }
    }
}

impl From<PrivateSnapshotError> for io::Error {
    fn from(error: PrivateSnapshotError) -> Self {
        match error {
            PrivateSnapshotError::Held(error) | PrivateSnapshotError::Readback(error) => error,
            error => {
                let kind = match &error {
                    PrivateSnapshotError::Name { observed, .. } => observed
                        .as_ref()
                        .as_ref()
                        .err()
                        .map_or(io::ErrorKind::InvalidData, io::Error::kind),
                    _ => io::ErrorKind::InvalidData,
                };
                Self::new(kind, error)
            }
        }
    }
}

/// A metadata fence for bytes already verified on an original private file.
/// FreeBSD can update ctime after a completed rename or unlink. On that host a
/// ctime-only difference requires a fresh, stable readback of the same bytes.
pub struct PrivateFileSnapshot {
    snapshot: Snapshot,
}

impl PrivateFileSnapshot {
    /// Capture an original observation and its already verified bytes.
    pub fn new(info: FileInfo, bytes: &[u8]) -> Self {
        Self::from_verified_parts(info, &[bytes])
    }

    /// Capture an observation whose verified bytes are held in ordered slices.
    pub fn from_verified_parts(info: FileInfo, parts: &[&[u8]]) -> Self {
        #[cfg(target_os = "freebsd")]
        {
            use sha2::{Digest, Sha256};
            let mut hash = Sha256::new();
            for part in parts {
                hash.update(part);
            }
            Self::with_sha256(info, hash.finalize().into())
        }
        #[cfg(not(target_os = "freebsd"))]
        {
            let _ = parts;
            Self {
                snapshot: Snapshot::new(info, None),
            }
        }
    }

    /// Capture an original observation with a SHA-256 of its verified bytes.
    pub fn with_sha256(info: FileInfo, digest: [u8; 32]) -> Self {
        Self {
            snapshot: Snapshot::new(info, Some(digest)),
        }
    }

    /// Identity and extent captured at the original read or publication.
    #[must_use]
    pub const fn initial(&self) -> FileInfo {
        self.snapshot.info
    }

    /// Finish capturing a newly read snapshot at the same selected private file.
    /// The initial observation was taken before reading the bytes. FreeBSD may
    /// advance its ctime only after an independent, stable read of the same bytes.
    pub fn confirm_read(
        self,
        directory: &Directory,
        name: &OsStr,
        file: &File,
    ) -> io::Result<Self> {
        self.confirm_read_detailed(directory, name, file)
            .map_err(Into::into)
    }

    /// Confirm the original read, retaining the kind of observation that failed.
    pub fn confirm_read_detailed(
        mut self,
        directory: &Directory,
        name: &OsStr,
        file: &File,
    ) -> Result<Self, PrivateSnapshotError> {
        self.snapshot.info =
            self.snapshot
                .observe(directory, name, file, private_data_file_info)?;
        Ok(self)
    }

    /// Require the held exact private file to remain selected by its name.
    /// The fast path observes metadata only; a permitted FreeBSD ctime change
    /// is cached only after bounded readback from the same held file.
    pub fn verify(&self, directory: &Directory, name: &OsStr, file: &File) -> io::Result<()> {
        self.verify_detailed(directory, name, file)
            .map_err(Into::into)
    }

    /// Verify the original, retaining the kind of observation that failed.
    pub fn verify_detailed(
        &self,
        directory: &Directory,
        name: &OsStr,
        file: &File,
    ) -> Result<(), PrivateSnapshotError> {
        self.snapshot
            .observe(directory, name, file, private_data_file_info)
            .map(|_| ())
    }
}

struct Snapshot {
    info: FileInfo,
    #[cfg(target_os = "freebsd")]
    readback: Option<Readback>,
}

impl Snapshot {
    fn new(info: FileInfo, digest: Option<[u8; 32]>) -> Self {
        #[cfg(not(target_os = "freebsd"))]
        let _ = digest;
        Self {
            info,
            #[cfg(target_os = "freebsd")]
            readback: digest.map(|digest| Readback::new(info, digest)),
        }
    }

    fn observe(
        &self,
        directory: &Directory,
        name: &OsStr,
        file: &File,
        qualify: impl Fn(&File) -> io::Result<FileInfo>,
    ) -> Result<FileInfo, PrivateSnapshotError> {
        let held = qualify(file).map_err(PrivateSnapshotError::Held)?;
        #[cfg(target_os = "freebsd")]
        let expected = self
            .readback
            .as_ref()
            .map_or(self.info, |readback| readback.current(self.info));
        #[cfg(not(target_os = "freebsd"))]
        let expected = self.info;
        #[cfg(target_os = "freebsd")]
        let same_contents_metadata = if self.readback.is_some() {
            same_data(expected, held)
        } else {
            held == expected
        };
        #[cfg(not(target_os = "freebsd"))]
        let same_contents_metadata = held == expected;
        if !same_contents_metadata {
            return Err(PrivateSnapshotError::Metadata {
                before: expected,
                after: Box::new(held),
            });
        }
        let named = directory.entry_info(name);
        if held == expected && matches!(named, Ok(EntryInfo::File(info)) if info == held) {
            return Ok(held);
        }
        #[cfg(target_os = "freebsd")]
        if let Some(readback) = &self.readback
            && matches!(named, Ok(EntryInfo::File(info)) if same_data(expected, info))
        {
            return readback
                .verify(directory, name, file, expected, qualify)
                .map_err(PrivateSnapshotError::Readback);
        }
        Err(PrivateSnapshotError::Name {
            held,
            observed: Box::new(named),
        })
    }
}
