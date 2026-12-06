//! Anchored, authenticated and no-clobber plaintext output.
mod artifact;
mod destination;
mod existing;
mod observed;
mod owned;
mod path;
#[cfg(feature = "service")]
mod retained;
mod revalidation;
#[cfg(feature = "service")]
pub(crate) use path::MAX_UNITS as MAX_OUTPUT_PATH_UNITS;
pub(crate) use path::components;
#[cfg(feature = "service")]
pub(crate) use path::from_protocol_name;
use path::split_file;
#[cfg(feature = "service")]
mod range;
pub(crate) use crate::FileIdentity;
#[cfg(feature = "service")]
use crate::network::{
    self, DownloadContent, DownloadOptions, DownloadRequest, inline::EncodedBlocks,
};
use crate::{BlockSource, Buffers, Control, Error, Limits, Progress, ReadFile, Result};
pub use artifact::{ArtifactFailure, ArtifactReport, ArtifactUpdate};
pub(crate) use destination::FileTarget;
use destination::{ScratchNames, create_temporary};
#[cfg(feature = "service")]
pub(crate) use destination::{StagedTarget, TemporaryNames};
pub use existing::RevalidatedFile;
#[cfg(feature = "service")]
use gnunet_client_host::EndpointSource;
use gnunet_fs::Content;
use gnunet_native::{DirectorySync, filesystem::Directory};
pub(crate) use observed::LocalFile;
#[cfg(any(feature = "service", test))]
pub(crate) use observed::OutputObservation;
#[cfg(feature = "service")]
pub(crate) use observed::TempRecord;
pub use observed::{CommitStage, ObservedFailure};
pub use owned::{DirectoryStage, OWNER_MARKER_NAME, OwnedDirectoryFailure};
#[cfg(feature = "service")]
pub use range::{RevalidateRangeFailure, RevalidatedRange};
#[cfg(feature = "service")]
pub use retained::IncompleteOutput;
#[cfg(feature = "service")]
pub(crate) use retained::{OutputClaims, RetainedOutput};
pub use revalidation::{OutputBinding, RevalidateFailure, RevalidateStage, RevalidationWork};
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io,
    path::Path,
};

/// Inputs to write one authenticated child. The optional inline blocks were
/// verified against the same content selected for native retrieval.
#[cfg(feature = "service")]
pub(crate) struct FileInput<'a> {
    pub(crate) source: &'a EndpointSource,
    pub(crate) content: Content,
    pub(crate) options: DownloadOptions,
    pub(crate) inline: Option<&'a mut EncodedBlocks>,
}

#[cfg(feature = "service")]
impl<'a> FileInput<'a> {
    pub(crate) fn into_retained(self) -> Result<network::retained::Input<'a>> {
        Ok(network::retained::Input {
            request: DownloadRequest::new(
                self.source.duplicate().map_err(network::Error::from)?,
                self.content,
                self.options,
            ),
            inline: self.inline,
        })
    }
}

// An eight-digit DOS-compatible name needs neither case folding nor a generated
// 8.3 alias. A matching final name is skipped before exclusive creation.
const TEMPORARY_SPACE: u64 = 10_000_000;
fn temporary_name(nonce: u64) -> OsString {
    OsString::from(format!(
        "0{:07}",
        (u64::from(std::process::id()) + nonce % TEMPORARY_SPACE) % TEMPORARY_SPACE
    ))
}
pub(crate) fn temporary_name_valid(name: &OsStr) -> bool {
    let bytes = name.as_encoded_bytes();
    bytes.len() == 8 && bytes[0] == b'0' && bytes.iter().all(u8::is_ascii_digit)
}
fn invalid_name() -> Error {
    gnunet_types::Error::InvalidInput.into()
}

/// A caller-selected directory, held by its actual descriptor. Renaming
/// or replacing the original root pathname cannot redirect an extraction.
/// Metadata paths are relative and bounded by 4096 native units/128 components
/// (Unix bytes or Windows UTF-16 units). Symlinks/name surrogates are refused.
/// Callers exclude administrative replacement within held directories. Parent
/// directories may be created; existing final targets are never replaced.
pub struct OutputDir {
    root: Directory,
    nonce: u64,
}
impl OutputDir {
    #[cfg(feature = "service")]
    pub(crate) fn stage_next_to(&self, relative: &Path) -> Result<FileStage> {
        let (_, ancestors) = split_file(relative)?;
        let parent = self.open_parents(ancestors)?;
        for _ in 0..32 {
            let mut random = [0; 8];
            gnunet_native::entropy::fill(&mut random)?;
            let name = OsString::from(format!(".gnunet-fs-{:016x}", u64::from_ne_bytes(random)));
            match parent.create_private_directory(&name) {
                Ok(directory) => {
                    return Ok(FileStage {
                        parent,
                        name,
                        directory,
                        removed: false,
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error.into()),
            }
        }
        Err(Error::Limit)
    }
    /// Duplicate the held directory descriptor, without reopening its pathname.
    #[cfg(feature = "service")]
    pub(crate) fn duplicate(&self) -> Result<Self> {
        Ok(Self {
            root: self.root.duplicate()?,
            nonce: self.nonce,
        })
    }
    #[cfg(all(feature = "network", feature = "extraction"))]
    pub(crate) fn from_directory(root: File) -> Result<Self> {
        Ok(Self {
            root: Directory::from_file(&root)?,
            nonce: 0,
        })
    }
    /// Open an existing caller-selected directory; a final root symlink is refused.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let root = Directory::open(path.as_ref())?;
        Ok(Self { root, nonce: 0 })
    }
    /// Select a caller-specified output directory, creating missing components
    /// beneath its nearest existing ordinary directory. New components are
    /// private and opened relative to the held parent without following links.
    ///
    /// # Errors
    ///
    /// Returns filesystem or native name errors. Directories already created
    /// remain available for another attempt if a later component fails.
    pub fn open_or_create(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let mut ancestor = path;
        let root = loop {
            let candidate = if ancestor.as_os_str().is_empty() {
                Path::new(".")
            } else {
                ancestor
            };
            match Directory::open(candidate) {
                Ok(directory) => break directory,
                Err(error) if error.kind() == io::ErrorKind::NotFound => {
                    ancestor = ancestor.parent().ok_or(error)?;
                }
                Err(error) => return Err(error.into()),
            }
        };
        let relative = path.strip_prefix(ancestor).map_err(|_| invalid_name())?;
        let root = if relative.as_os_str().is_empty() {
            root
        } else {
            Self::ensure_path(root, components(relative)?)?
        };
        Ok(Self { root, nonce: 0 })
    }
    /// Create a new private directory below this descriptor without replacing
    /// an existing name. The returned owner anchors all later output to its FD.
    /// A failure after mkdir can leave that directory present; it is not removed
    /// through an unverified pathname, and callers retain the requested name.
    pub fn create_directory(&mut self, relative: impl AsRef<Path>) -> Result<Self> {
        let (name, ancestors) = split_file(relative.as_ref())?;
        let parent = Self::ensure_path(self.root.duplicate()?, ancestors)?;
        let root = parent.create_private_directory(name)?;
        root.sync()?;
        parent.sync()?;
        Ok(Self { root, nonce: 0 })
    }
    /// Synchronize the held directory or explicitly report an unavailable native
    /// barrier. This never substitutes file synchronization for directory sync.
    pub fn sync_directory(&self) -> Result<DirectorySync> {
        Ok(self.root.sync()?)
    }
    fn ensure_path<'a>(
        mut parent: Directory,
        parts: impl IntoIterator<Item = &'a OsStr>,
    ) -> Result<Directory> {
        for name in parts {
            let next = parent.ensure_directory(name)?;
            next.sync()?;
            parent.sync()?;
            parent = next;
        }
        Ok(parent)
    }
    fn temporary<'a>(
        &mut self,
        parent: &'a Directory,
        final_name: &OsStr,
    ) -> Result<Temporary<'a>> {
        create_temporary(
            parent,
            final_name,
            &mut ScratchNames::Local(&mut self.nonce),
        )
    }
    /// Authenticate and stream a file to an owned temporary in its destination
    /// directory. A completed receipt requires full authentication, actual file
    /// synchronization, no-replace publication and checked final identity.
    /// `ReadFile::directory_sync` separately reports directory-barrier support.
    ///
    /// Cancellation is sampled between blocks and immediately before linking.
    /// Once linked, an uncertain final sync returns CommitUnknown and keeps the
    /// target. CleanupAfterCommit preserves the actual final retention. The query is
    /// content.query; callers must retain the destination
    /// too, since the query alone does not identify a named output to reconcile.
    pub fn write_file(
        &mut self,
        relative: impl AsRef<Path>,
        source: &mut impl BlockSource,
        content: Content,
        buffers: &mut Buffers,
        limits: Limits,
        mut control: impl FnMut(Progress) -> Control,
    ) -> Result<ReadFile> {
        self.write_file_observed(
            FileTarget::CreateParents(relative.as_ref()),
            LocalFile {
                source,
                content,
                limits,
            },
            buffers,
            &mut control,
            observed::noop,
        )
        .map_err(observed::unobserved_failure)
    }

    /// Download an actual official FS file into an anchored private temporary,
    /// then use the same authenticated, synced, no-clobber commit as write_file.
    /// The optional repository caches only authenticated encrypted blocks.
    ///
    /// Dropping this future closes its dedicated service MQ and removes its own
    /// temporary; the final name is never linked before full authentication.
    /// Tokio file work is drained before the final descriptor sync/link barriers.
    /// Directory traversal and the final durability barriers use native blocking
    /// filesystem calls; the caller should place those calls on a host worker
    /// when its executor must not block on filesystem operations.
    ///
    /// Transfer preserves the original network error, including its cause and
    /// outcome; CleanupFailed additionally retains any temporary cleanup error.
    #[cfg(feature = "service")]
    pub async fn download_file<'hint>(
        &mut self,
        relative: impl AsRef<Path>,
        request: DownloadRequest<impl Into<DownloadContent<'hint>>>,
        buffers: &mut Buffers,
        cache: Option<&mut crate::Repository>,
        control: impl FnMut(Progress) -> Control,
    ) -> Result<ReadFile> {
        self.download_file_observed(
            FileTarget::CreateParents(relative.as_ref()),
            request,
            buffers,
            cache,
            control,
            observed::noop,
        )
        .await
        .map_err(observed::unobserved_failure)
    }

    #[cfg(feature = "service")]
    pub(crate) async fn download_tree_file(
        &mut self,
        path: &Path,
        input: FileInput<'_>,
        buffers: &mut Buffers,
        cache: Option<&mut crate::Repository>,
        temporary: TemporaryNames<'_>,
        control: impl FnMut(Progress) -> Control,
    ) -> Result<ReadFile> {
        let FileInput {
            source,
            content,
            options,
            inline,
        } = input;
        let target = FileTarget::Tree(path, temporary);
        match inline {
            Some(blocks) => self.write_file_observed(
                target,
                LocalFile {
                    source: blocks,
                    content,
                    limits: options.limits,
                },
                buffers,
                control,
                observed::noop,
            ),
            None => {
                self.download_file_observed(
                    target,
                    DownloadRequest::new(
                        source.duplicate().map_err(crate::network::Error::from)?,
                        content,
                        options,
                    ),
                    buffers,
                    cache,
                    control,
                    observed::noop,
                )
                .await
            }
        }
        .map_err(observed::unobserved_failure)
    }
}

#[cfg(feature = "service")]
pub(crate) struct FileStage {
    parent: Directory,
    name: OsString,
    pub directory: Directory,
    removed: bool,
}

#[cfg(feature = "service")]
impl FileStage {
    pub(crate) fn cleanup(&mut self) -> io::Result<()> {
        if !self.removed {
            self.parent.remove_directory(&self.name, &self.directory)?;
            self.removed = true;
            self.parent.sync()?;
        }
        Ok(())
    }
}

#[cfg(feature = "service")]
impl Drop for FileStage {
    fn drop(&mut self) {
        let _cleanup = self.cleanup();
    }
}

fn ensure_absent(parent: &Directory, name: &OsStr) -> Result<()> {
    match parent.open_file(name) {
        Ok(_) => {
            Err(io::Error::new(io::ErrorKind::AlreadyExists, "FS output already exists").into())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}
struct Temporary<'a> {
    parent: &'a Directory,
    name: OsString,
    file: File,
    identity: FileIdentity,
    removed: bool,
}
impl Temporary<'_> {
    fn check_link_at(&self, parent: &Directory, name: &OsStr) -> io::Result<()> {
        if parent.same_file(name, &self.file)? {
            Ok(())
        } else {
            Err(io::Error::other(
                "FS output entry no longer names its owned file",
            ))
        }
    }
    fn check_name(&self) -> io::Result<()> {
        self.check_link_at(self.parent, &self.name)
    }
    fn remove(&mut self) -> io::Result<()> {
        if self.removed {
            return Ok(());
        }
        match self.parent.remove_file(&self.name, &self.file) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        self.removed = true;
        Ok(())
    }
}
impl Drop for Temporary<'_> {
    fn drop(&mut self) {
        let _cleanup = self.remove();
    }
}

#[cfg(test)]
mod tests;
