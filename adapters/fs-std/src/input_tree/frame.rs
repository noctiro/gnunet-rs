//! Bounded snapshots over the native directory boundary.
use super::{Directory, EntryInfo, File, SourceError, observe};
use crate::FileIdentity;
#[cfg(feature = "network")]
use gnunet_crypto::Hash512State;
use gnunet_native::filesystem::{FileInfo, FileTimes, file_info};
use std::ffi::{OsStr, OsString};
#[cfg(feature = "extraction")]
use std::io::ErrorKind;
#[cfg(feature = "network")]
use std::path::Path;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Kind {
    File,
    Directory,
}
/// Native identity and change observations. Atime is deliberately excluded.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Stamp {
    pub kind: Kind,
    pub identity: FileIdentity,
    pub bytes: u64,
    pub times: FileTimes,
}
impl Stamp {
    pub(super) fn from_info(info: EntryInfo) -> Result<Self, SourceError> {
        let (
            kind,
            FileInfo {
                identity,
                bytes,
                times,
            },
        ) = match info {
            EntryInfo::File(info) => (Kind::File, info),
            EntryInfo::Directory(info) => (Kind::Directory, info),
            EntryInfo::Other => return Err(SourceError::Unsupported),
        };
        Ok(Self {
            kind,
            identity,
            bytes,
            times,
        })
    }
    /// Private local fingerprint; this is not a GNUnet network format.
    #[cfg(feature = "network")]
    pub fn hash(self, state: &mut Hash512State) {
        state.update(&[match self.kind {
            Kind::File => 1,
            Kind::Directory => 2,
        }]);
        state.update(self.identity.as_bytes());
        state.update(&self.bytes.to_be_bytes());
        state.update(&self.times.modified.to_be_bytes());
        state.update(&self.times.changed.to_be_bytes());
    }
}

/// Local publication fingerprint over observed entries in traversal order.
#[cfg(feature = "network")]
pub(crate) struct TreeFingerprint(Hash512State);

#[cfg(feature = "network")]
impl TreeFingerprint {
    pub(crate) fn new() -> Self {
        let mut state = Hash512State::new();
        state.update(b"gnunet-rs native tree source v2\0");
        Self(state)
    }

    pub(crate) fn record(&mut self, path: &Path, stamp: Stamp) {
        let bytes = gnunet_native::os_bytes::encode(path.as_os_str());
        self.0.update(&(bytes.len() as u64).to_be_bytes());
        self.0.update(&bytes);
        stamp.hash(&mut self.0);
    }

    pub(crate) fn finish(self) -> [u8; 64] {
        self.0.finish()
    }
}

pub(crate) fn stamp(file: &File) -> Result<Stamp, SourceError> {
    Stamp::from_info(file_info(file)?)
}
#[derive(Debug)]
pub(crate) struct Name {
    pub native: OsString,
    pub stamp: Stamp,
}
fn at_entry(name: OsString, cause: SourceError) -> SourceError {
    SourceError::Entry {
        name,
        cause: Box::new(cause),
    }
}
#[cfg(feature = "extraction")]
pub(crate) fn is_unavailable(error: &SourceError) -> bool {
    matches!(error, SourceError::Unsupported)
        || matches!(error, SourceError::Io(error) if matches!(error.kind(), ErrorKind::PermissionDenied | ErrorKind::NotFound))
}

pub(crate) fn open_observed(
    parent: &Directory,
    original: Stamp,
    name: &Name,
) -> Result<File, SourceError> {
    if stamp(parent.as_file())? != original {
        return Err(SourceError::Changed);
    }
    let (file, info) = observe(parent, &name.native)?;
    if Stamp::from_info(info)? != name.stamp || stamp(parent.as_file())? != original {
        return Err(SourceError::Changed);
    }
    Ok(file)
}
/// One sorted directory listing, with an independent native enumeration cursor.
/// Only the parent handle stays open; child observations close immediately.
pub(crate) struct FrameSource {
    pub directory: Directory,
    pub stamp: Stamp,
    pub names: Vec<Name>,
    pub names_bytes: usize,
}
impl FrameSource {
    pub fn scan(
        file: File,
        max_children: usize,
        max_name_bytes: usize,
        max_names_bytes: usize,
    ) -> Result<Self, SourceError> {
        Self::scan_including(file, max_children, max_name_bytes, max_names_bytes, |_| {
            true
        })
    }

    /// Charge every enumerated name before an owning layer excludes a child.
    /// Excluded entries are never observed or opened for publication.
    pub fn scan_including(
        file: File,
        max_children: usize,
        max_name_bytes: usize,
        max_names_bytes: usize,
        include: impl FnMut(&OsStr) -> bool,
    ) -> Result<Self, SourceError> {
        Self::scan_with(
            file,
            max_children,
            max_name_bytes,
            max_names_bytes,
            include,
            |name, cause| Err(at_entry(name, cause)),
        )
    }

    #[cfg(feature = "extraction")]
    pub fn scan_skipping(
        file: File,
        limits: super::Limits,
    ) -> Result<(Self, Vec<OsString>), SourceError> {
        let mut skipped = Vec::new();
        let frame = Self::scan_with(
            file,
            limits.max_children,
            limits.max_name_bytes,
            limits.max_retained_name_bytes,
            |_| true,
            |name, cause| {
                if !is_unavailable(&cause) {
                    return Err(at_entry(name, cause));
                }
                skipped.try_reserve(1).map_err(|_| SourceError::Limit)?;
                skipped.push(name);
                Ok(())
            },
        )?;
        skipped.sort_unstable();
        Ok((frame, skipped))
    }

    fn scan_with(
        file: File,
        max_children: usize,
        max_name_bytes: usize,
        max_names_bytes: usize,
        mut include: impl FnMut(&OsStr) -> bool,
        mut unavailable: impl FnMut(OsString, SourceError) -> Result<(), SourceError>,
    ) -> Result<Self, SourceError> {
        let original = stamp(&file)?;
        if original.kind != Kind::Directory {
            return Err(SourceError::Unsupported);
        }
        let parent = Directory::from_owned_file(file)?;
        let mut names = Vec::new();
        let mut names_bytes = 0_usize;
        for (index, entry) in parent.entries()?.enumerate() {
            let name = entry?;
            let bytes = name.as_encoded_bytes().len();
            if index == max_children || bytes > max_name_bytes {
                return Err(SourceError::Limit);
            }
            names_bytes = names_bytes
                .checked_add(bytes)
                .filter(|total| *total <= max_names_bytes)
                .ok_or(SourceError::Limit)?;
            if !include(&name) {
                continue;
            }
            let observed =
                match observe(&parent, &name).and_then(|(_, info)| Stamp::from_info(info)) {
                    Ok(observed) => observed,
                    Err(cause) => {
                        unavailable(name, cause)?;
                        continue;
                    }
                };
            names.try_reserve(1).map_err(|_| SourceError::Limit)?;
            names.push(Name {
                native: name,
                stamp: observed,
            });
        }
        names.sort_unstable_by(|left, right| left.native.cmp(&right.native));
        if names
            .windows(2)
            .any(|pair| pair[0].native == pair[1].native)
            || stamp(parent.as_file())? != original
        {
            return Err(SourceError::Changed);
        }
        Ok(Self {
            directory: parent,
            stamp: original,
            names,
            names_bytes,
        })
    }
    #[cfg(feature = "extraction")]
    pub fn retained_names_bytes(&self) -> Option<usize> {
        let rows = self.names.capacity().checked_mul(size_of::<Name>())?;
        self.names.iter().try_fold(rows, |total, name| {
            total.checked_add(name.native.capacity())
        })
    }

    pub fn verify(&self) -> Result<(), SourceError> {
        if stamp(self.directory.as_file())? != self.stamp {
            return Err(SourceError::Changed);
        }
        Ok(())
    }
    pub fn open(&self, index: usize) -> Result<File, SourceError> {
        let name = self
            .names
            .get(index)
            .ok_or(SourceError::Protocol(gnunet_types::Error::InvalidInput))?;
        open_observed(&self.directory, self.stamp, name)
    }
}
