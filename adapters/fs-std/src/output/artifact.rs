//! Commit caller-produced artifacts without a content-authentication claim.
use super::{CommitStage, OutputDir, components, ensure_absent, invalid_name, split_file};
use crate::Error;
use gnunet_native::filesystem::{Directory, EntryInfo, file_links, publication};
use std::{
    ffi::OsStr,
    fmt,
    fs::File,
    io::{self, Read, Write},
    path::Path,
};

/// Actual local artifact write and naming observations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ArtifactReport {
    /// Bytes actually written to the exclusive temporary, including a partial prefix.
    pub bytes: u64,
    /// Original final-name publication and synchronization phase.
    pub stage: CommitStage,
}
/// Independent artifact production/commit and exact-temporary cleanup errors.
#[derive(Debug)]
pub struct ArtifactFailure {
    /// Actual write and naming facts; these do not authenticate supplied bytes.
    pub report: ArtifactReport,
    /// Original input, filesystem or naming failure.
    pub operation: Option<Error>,
    /// Independent original temporary cleanup or cleanup-directory sync failure.
    pub cleanup: Option<io::Error>,
}
impl fmt::Display for ArtifactFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "FS artifact {:?}, {} bytes",
            self.report.stage, self.report.bytes
        )?;
        if let Some(error) = &self.operation {
            write!(f, ": {error}")?;
        }
        if let Some(error) = &self.cleanup {
            write!(f, "; cleanup: {error}")?;
        }
        Ok(())
    }
}
impl std::error::Error for ArtifactFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.operation
            .as_ref()
            .map(|error| error as &dyn std::error::Error)
            .or_else(|| self.cleanup.as_ref().map(|error| error as _))
    }
}
impl ArtifactFailure {
    fn before(operation: Error) -> Box<Self> {
        Box::new(Self {
            report: ArtifactReport {
                bytes: 0,
                stage: CommitStage::NotLinked,
            },
            operation: Some(operation),
            cleanup: None,
        })
    }
}

/// A single artifact update at a checked name in an owned output directory.
/// If the name already existed, the original regular file remains held until
/// the update has finished.
pub struct ArtifactUpdate<'a> {
    output: OutputDir,
    name: &'a OsStr,
    original: Option<File>,
}

impl ArtifactUpdate<'_> {
    /// Stream and synchronize the replacement before changing the output name.
    /// A target selected as absent is published with no replacement.
    ///
    /// # Errors
    ///
    /// Reports changed destination, source, and commit errors independently of
    /// cleanup. A native failure can leave the final name or its barrier unknown.
    pub fn write(
        mut self,
        source: &mut impl Read,
        length: u64,
    ) -> Result<ArtifactReport, Box<ArtifactFailure>> {
        let parent = self
            .output
            .root
            .duplicate()
            .map_err(Error::from)
            .map_err(ArtifactFailure::before)?;
        self.output
            .write_artifact_at(&parent, self.name, self.original.as_ref(), source, length)
    }
}

fn require_original(parent: &Directory, name: &OsStr, original: &File) -> io::Result<()> {
    if !parent.same_file(name, original)? || file_links(original)? != 1 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "artifact destination changed or has multiple links",
        ));
    }
    Ok(())
}

impl OutputDir {
    /// Select an explicit artifact name for creation or regular-file replacement.
    /// Replacement requires a trusted namespace without concurrent administration;
    /// the original file is checked again before publication.
    ///
    /// # Errors
    ///
    /// Refuses symlinks, directories, multiply linked files and invalid names.
    /// Filesystem or namespace admission errors are preserved. Nothing is written here.
    pub fn plan_artifact_update(self, name: &OsStr) -> crate::Result<ArtifactUpdate<'_>> {
        if components(Path::new(name))?.nth(1).is_some() {
            return Err(invalid_name());
        }
        let original = match self.root.entry_info(name) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
            Ok(EntryInfo::File(info)) => {
                self.root.validate_namespace()?;
                let original = self.root.open_file(name)?;
                if super::FileIdentity::of(&original)? != info.identity {
                    return Err(io::Error::other("artifact destination changed on open").into());
                }
                require_original(&self.root, name, &original)?;
                Some(original)
            }
            Ok(EntryInfo::Directory(_) | EntryInfo::Other) => return Err(invalid_name()),
        };
        Ok(ArtifactUpdate {
            output: self,
            name,
            original,
        })
    }

    /// Stream exactly `length` caller-produced bytes into the existing anchored
    /// temporary/no-clobber commit machinery. Existing ancestors are required;
    /// neither an existing target nor a symlink is replaced. An extra or missing
    /// source byte refuses before linking. This grants no CHK authentication or
    /// publication receipt: only actual file/naming observations are returned.
    ///
    /// A linked but unconfirmed target remains present on failure. Only this
    /// call's exact temporary inode is removed, with its independent failure
    /// retained. All filesystem/reader calls are synchronous OS boundaries.
    pub fn write_artifact(
        &mut self,
        relative: impl AsRef<Path>,
        source: &mut impl Read,
        length: u64,
    ) -> Result<ArtifactReport, Box<ArtifactFailure>> {
        let (name, ancestors) = split_file(relative.as_ref()).map_err(ArtifactFailure::before)?;
        let parent = self
            .open_parents(ancestors)
            .map_err(ArtifactFailure::before)?;
        ensure_absent(&parent, name).map_err(ArtifactFailure::before)?;
        self.write_artifact_at(&parent, name, None, source, length)
    }

    fn write_artifact_at(
        &mut self,
        parent: &Directory,
        name: &OsStr,
        original: Option<&File>,
        source: &mut impl Read,
        length: u64,
    ) -> Result<ArtifactReport, Box<ArtifactFailure>> {
        let mut temporary = self
            .temporary(parent, name)
            .map_err(ArtifactFailure::before)?;
        let mut report = ArtifactReport {
            bytes: 0,
            stage: CommitStage::NotLinked,
        };
        let operation = (|| -> Result<(), Error> {
            let mut buffer = [0u8; 8192];
            while report.bytes < length {
                let count = usize::try_from((length - report.bytes).min(buffer.len() as u64))
                    .map_err(|_| Error::Limit)?;
                let read = loop {
                    match source.read(&mut buffer[..count]) {
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        value => break value?,
                    }
                };
                if read == 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "artifact source ended before its declared length",
                    )
                    .into());
                }
                let mut offset = 0;
                while offset < read {
                    match temporary.file.write(&buffer[offset..read]) {
                        Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                        Err(error) => return Err(error.into()),
                        Ok(0) => {
                            return Err(io::Error::new(
                                io::ErrorKind::WriteZero,
                                "artifact temporary wrote zero bytes",
                            )
                            .into());
                        }
                        Ok(written) => {
                            offset += written;
                            report.bytes += written as u64;
                        }
                    }
                }
            }
            let mut extra = [0u8; 1];
            let surplus = loop {
                match source.read(&mut extra) {
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    value => break value?,
                }
            };
            if surplus != 0 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "artifact source exceeds its declared length",
                )
                .into());
            }
            if let Some(original) = original {
                publication::seal_retained(
                    parent,
                    &temporary.name,
                    &mut temporary.file,
                    report.bytes,
                )
                .map_err(io::Error::other)?;
                parent.validate_namespace()?;
                require_original(parent, name, original)?;
                report.stage = CommitStage::LinkedUnknown;
                parent.replace_file(&temporary.name, &temporary.file, name)?;
            } else {
                temporary.file.sync_all()?;
                temporary.check_name()?;
                report.stage = CommitStage::LinkedUnknown;
                parent.link_file_from(temporary.parent, &temporary.name, &temporary.file, name)?;
            }
            temporary.check_link_at(parent, name)?;
            let directory_sync = parent.sync()?;
            temporary.check_link_at(parent, name)?;
            report.stage = CommitStage::FileSynchronized(directory_sync);
            Ok(())
        })()
        .err();
        let cleanup = temporary.remove().and_then(|()| parent.sync()).err();
        match (operation, cleanup) {
            (None, None) => Ok(report),
            (operation, cleanup) => Err(Box::new(ArtifactFailure {
                report,
                operation,
                cleanup,
            })),
        }
    }
}
