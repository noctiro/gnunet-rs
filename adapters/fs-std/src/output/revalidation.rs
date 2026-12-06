//! Shared native file identity and durability checks for revalidation.
use super::{FileIdentity, OutputDir, invalid_name, path::CheckedComponents, split_file};
use crate::{Buffers, Control, Error, Limits, ReadFile, Repository, Result};
use gnunet_fs::Content;
use gnunet_native::{DirectorySync, filesystem::Directory};
use std::{ffi::OsStr, fmt, fs::File, path::Path};

/// Original naming facts to check before trusting an existing output file.
#[derive(Clone, Copy, Debug)]
pub struct OutputBinding<'a> {
    /// Native name beneath the selected output root.
    pub relative: &'a Path,
    /// Original final file identity.
    pub identity: FileIdentity,
    /// Original final parent identity, when one was recorded.
    pub parent: Option<FileIdentity>,
}

/// Scratch, authenticated block storage and limits for one revalidation.
pub struct RevalidationWork<'a> {
    /// Reusable content encoding and decoding scratch.
    pub buffers: &'a mut Buffers,
    /// Private repository for verified reads or freshly encoded blocks.
    pub cache: &'a mut Repository,
    /// Bounds on file extent and encoded work.
    pub limits: Limits,
}

/// Actual complete verification phase reached before a failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RevalidateStage {
    /// No matching regular descriptor has been established.
    Unopened,
    /// A matching regular descriptor is held; plaintext is not yet certified.
    Opened,
    /// Complete plaintext was encoded, but expected Content/receipt may still fail.
    Encoded,
    /// A real FileReader authenticated expected Content; source/barriers may fail.
    Verified,
}
/// Revalidation failure retaining real authentication separately from output
/// naming/durability. A saved receipt alone never implies final-name success.
#[derive(Debug)]
pub struct RevalidateFailure<R = ReadFile> {
    /// Actual completed phase, independent of the original error.
    pub stage: RevalidateStage,
    /// Opened native file identity, if available.
    pub identity: Option<FileIdentity>,
    /// Real expected-content authentication receipt when actually obtained.
    pub receipt: Option<R>,
    /// Original source/cache/protocol/cancellation or uncertain barrier failure
    /// of this attempt.
    pub operation: Error,
    /// Earlier rejected attempt, if a fresh verification also failed. Its
    /// receipt is historical authentication, never final-name success.
    pub previous: Option<Box<Self>>,
    pub(super) fence: Fence,
}
impl<R> RevalidateFailure<R> {
    /// Source verification attempts represented by this failure, at most two.
    #[must_use]
    pub fn source_attempts(&self) -> u8 {
        if self.previous.is_some() { 2 } else { 1 }
    }
    fn can_stabilize(&self) -> bool {
        matches!(&self.operation, Error::SourceChanged)
            && self
                .fence
                .is_some_and(|(_, expected, observed)| expected.only_ctime_changed(observed))
    }
}
// Soft updates may retire a prior unlink after fsync and update only ctime.
// Never waive a fence: restart the complete read once against fresh metadata.
// Other source changes, cancellation and uncertain barriers are not retried.
pub(super) fn stabilize<T, R>(
    mut operation: impl FnMut() -> std::result::Result<T, Box<RevalidateFailure<R>>>,
) -> std::result::Result<(T, u8), Box<RevalidateFailure<R>>> {
    let previous = match operation() {
        Ok(value) => return Ok((value, 1)),
        Err(failure) if failure.can_stabilize() => failure,
        Err(failure) => return Err(failure),
    };
    match operation() {
        Ok(value) => Ok((value, 2)),
        Err(mut failure) => {
            failure.previous = Some(previous);
            Err(failure)
        }
    }
}
impl<R> fmt::Display for RevalidateFailure<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FS existing-file revalidation {:?}: {}",
            self.stage, self.operation
        )?;
        if let Some((boundary, expected, observed)) = &self.fence {
            write!(
                f,
                "; {boundary}: expected {expected:?}, observed {observed:?}"
            )?;
        }
        if let Some(previous) = &self.previous {
            write!(f, "; earlier refusal: {previous}")?;
        }
        Ok(())
    }
}
impl<R: fmt::Debug> std::error::Error for RevalidateFailure<R> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.operation)
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Stamp {
    pub(super) identity: FileIdentity,
    pub(super) bytes: u64,
    modified: i128,
    changed: i128,
}
pub(super) type Fence = Option<(&'static str, Stamp, Stamp)>;
impl Stamp {
    pub(super) fn only_ctime_changed(self, observed: Self) -> bool {
        self != observed
            && Self {
                changed: observed.changed,
                ..self
            } == observed
    }

    pub(super) fn file(file: &File) -> Result<Self> {
        let metadata = file.metadata()?;
        if !metadata.is_file() {
            return Err(invalid_name());
        }
        #[cfg(unix)]
        let times = gnunet_native::filesystem::FileTimes::from_metadata(&metadata);
        #[cfg(windows)]
        let times = gnunet_native::filesystem::file_times(file)?;
        #[cfg(unix)]
        let identity = FileIdentity::from_metadata(&metadata);
        #[cfg(windows)]
        let identity = FileIdentity::of(file)?;
        Ok(Self {
            identity,
            bytes: metadata.len(),
            modified: times.modified,
            changed: times.changed,
        })
    }
    pub(super) fn check(
        self,
        file: &File,
        boundary: &'static str,
        fence: &mut Fence,
    ) -> Result<()> {
        let observed = Self::file(file)?;
        if observed != self {
            *fence = Some((boundary, self, observed));
            return Err(Error::SourceChanged);
        }
        Ok(())
    }
}

/// One matching original file and its anchored naming context for this attempt.
pub(super) struct HeldOutput<'a> {
    root: &'a OutputDir,
    name: &'a OsStr,
    ancestors: CheckedComponents<'a>,
    parent: Directory,
    parent_id: FileIdentity,
    file: File,
    stamp: Stamp,
}

impl<'a> HeldOutput<'a> {
    pub(super) fn open(
        root: &'a OutputDir,
        binding: OutputBinding<'a>,
        expected_size: u64,
        observed: &mut Option<FileIdentity>,
    ) -> Result<Self> {
        let (name, ancestors) = split_file(binding.relative)?;
        let parent = root.open_parents(ancestors.clone())?;
        let parent_id = FileIdentity::of(parent.as_file())?;
        if binding.parent.is_some_and(|expected| expected != parent_id) {
            return Err(Error::SourceChanged);
        }
        let file = parent.open_file_for_sync(name)?;
        let stamp = Stamp::file(&file)?;
        *observed = Some(stamp.identity);
        if stamp.identity != binding.identity || stamp.bytes != expected_size {
            return Err(Error::SourceChanged);
        }
        Ok(Self {
            root,
            name,
            ancestors,
            parent,
            parent_id,
            file,
            stamp,
        })
    }

    #[cfg(feature = "service")]
    pub(super) const fn file(&self) -> &File {
        &self.file
    }

    pub(super) const fn file_mut(&mut self) -> &mut File {
        &mut self.file
    }

    pub(super) const fn identity(&self) -> FileIdentity {
        self.stamp.identity
    }

    pub(super) const fn parent_identity(&self) -> FileIdentity {
        self.parent_id
    }

    pub(super) fn check_file(&self, boundary: &'static str, fence: &mut Fence) -> Result<()> {
        self.stamp.check(&self.file, boundary, fence)
    }

    fn check_name(&self, boundary: &'static str, fence: &mut Fence) -> Result<()> {
        let parent = self.root.open_parents(self.ancestors.clone())?;
        if FileIdentity::of(parent.as_file())? != self.parent_id {
            return Err(Error::SourceChanged);
        }
        self.stamp
            .check(&parent.open_file(self.name)?, boundary, fence)
    }

    pub(super) fn sync(
        &self,
        content: &Content,
        fence: &mut Fence,
        control: impl FnOnce() -> Control,
    ) -> Result<DirectorySync> {
        self.check_file("source-before-sync", fence)?;
        self.check_name("name-before-sync", fence)?;
        if control() == Control::Cancel {
            return Err(Error::Cancelled);
        }
        let uncertain = |source| Error::CommitUnknown {
            query: content.query,
            source,
        };
        self.file.sync_all().map_err(uncertain)?;
        let directory_sync = self.parent.sync().map_err(uncertain)?;
        self.check_file("source-after-sync", fence)?;
        self.check_name("name-after-sync", fence)?;
        Ok(directory_sync)
    }
}
