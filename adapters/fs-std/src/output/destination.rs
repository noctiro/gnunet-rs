//! Bind one atomic file output to its actual final and scratch directories.

use super::{
    FileIdentity, ObservedFailure, OutputDir, Temporary, ensure_absent,
    observed::{CommitStage, OutputObservation, TempRecord},
    path::{CheckedComponents, split_file},
};
use crate::{Error, Progress, ReadFile, Result as HostResult};
use gnunet_fs::Content;
use gnunet_native::filesystem::Directory;
#[cfg(feature = "service")]
use std::{
    collections::BTreeSet,
    ffi::OsString,
    sync::atomic::{AtomicU64, Ordering},
};
use std::{ffi::OsStr, fs::File, io, path::Path};

#[cfg(feature = "service")]
#[derive(Clone, Copy)]
pub(crate) enum TemporaryNames<'a> {
    Parent {
        reserved: &'a BTreeSet<OsString>,
        next: &'a AtomicU64,
    },
    Stage {
        directory: &'a Directory,
        next: &'a AtomicU64,
    },
}

#[cfg(feature = "service")]
impl<'a> TemporaryNames<'a> {
    pub(crate) fn in_parent(reserved: &'a BTreeSet<OsString>, next: &'a AtomicU64) -> Self {
        Self::Parent { reserved, next }
    }

    pub(crate) fn in_stage(directory: &'a Directory, next: &'a AtomicU64) -> Self {
        Self::Stage { directory, next }
    }
}

pub(crate) enum FileTarget<'a> {
    CreateParents(&'a Path),
    #[cfg(feature = "service")]
    Tree(&'a Path, TemporaryNames<'a>),
    #[cfg(feature = "service")]
    Staged(StagedTarget<'a>),
}

#[cfg(feature = "service")]
pub(crate) struct StagedTarget<'a> {
    pub(crate) path: &'a Path,
    pub(crate) directory: &'a mut OutputDir,
}

impl<'a> FileTarget<'a> {
    pub(super) fn parse(self) -> HostResult<RelativeOutput<'a>> {
        let path = match &self {
            Self::CreateParents(path) => *path,
            #[cfg(feature = "service")]
            Self::Tree(path, _) => *path,
            #[cfg(feature = "service")]
            Self::Staged(stage) => stage.path,
        };
        let (name, parents) = split_file(path)?;
        Ok(RelativeOutput {
            name,
            parents,
            target: self,
        })
    }
}

pub(super) struct RelativeOutput<'a> {
    name: &'a OsStr,
    parents: CheckedComponents<'a>,
    target: FileTarget<'a>,
}

impl<'a> RelativeOutput<'a> {
    pub(super) fn bind<'output>(
        self,
        output: &'output mut OutputDir,
    ) -> HostResult<BoundOutput<'a, 'output>>
    where
        'a: 'output,
    {
        let parent = if matches!(self.target, FileTarget::CreateParents(_)) {
            OutputDir::ensure_path(output.root.duplicate()?, self.parents)
        } else {
            output.open_parents(self.parents)
        }?;
        ensure_absent(&parent, self.name)?;
        let identity = FileIdentity::of(parent.as_file())?;
        let (stage, names) = match self.target {
            #[cfg(feature = "service")]
            FileTarget::Tree(_, TemporaryNames::Parent { reserved, next }) => {
                (None, ScratchNames::Reserved { reserved, next })
            }
            #[cfg(feature = "service")]
            FileTarget::Tree(_, TemporaryNames::Stage { directory, next }) => (
                Some(Stage::on_volume(directory, identity)?),
                ScratchNames::Shared(next),
            ),
            #[cfg(feature = "service")]
            FileTarget::Staged(StagedTarget {
                directory: stage, ..
            }) => (
                Some(Stage::on_volume(&stage.root, identity)?),
                ScratchNames::Local(&mut stage.nonce),
            ),
            FileTarget::CreateParents(_) => (None, ScratchNames::Local(&mut output.nonce)),
        };
        Ok(BoundOutput {
            parent,
            identity,
            name: self.name,
            stage,
            names,
        })
    }
}

struct Stage<'a> {
    directory: &'a Directory,
    identity: FileIdentity,
}

#[cfg(feature = "service")]
impl<'a> Stage<'a> {
    fn on_volume(directory: &'a Directory, destination: FileIdentity) -> HostResult<Self> {
        let identity = FileIdentity::of(directory.as_file())?;
        if !identity.same_volume(destination) {
            return Err(super::invalid_name());
        }
        Ok(Self {
            directory,
            identity,
        })
    }
}

pub(super) struct BoundOutput<'path, 'stage> {
    parent: Directory,
    name: &'path OsStr,
    identity: FileIdentity,
    stage: Option<Stage<'stage>>,
    names: ScratchNames<'stage>,
}

impl BoundOutput<'_, '_> {
    pub(super) fn begin<E, R>(
        &mut self,
        content: Content,
        observer: &mut impl for<'a> FnMut(OutputObservation<'a, R>) -> std::result::Result<(), E>,
    ) -> std::result::Result<PendingOutput<'_>, Box<ObservedFailure<E, R>>> {
        let (directory, scratch_identity) = self
            .stage
            .as_ref()
            .map_or((&self.parent, self.identity), |stage| {
                (stage.directory, stage.identity)
            });
        let temporary = create_temporary(directory, self.name, &mut self.names)
            .map_err(ObservedFailure::operation)?;
        PendingOutput {
            temporary,
            parent: &self.parent,
            name: self.name,
            identity: self.identity,
            scratch_identity,
            content,
        }
        .observe(observer)
    }
}

pub(super) struct PendingOutput<'a> {
    temporary: Temporary<'a>,
    parent: &'a Directory,
    name: &'a OsStr,
    identity: FileIdentity,
    scratch_identity: FileIdentity,
    content: Content,
}

pub(super) enum ScratchNames<'a> {
    Local(&'a mut u64),
    #[cfg(feature = "service")]
    Shared(&'a AtomicU64),
    #[cfg(feature = "service")]
    Reserved {
        reserved: &'a BTreeSet<OsString>,
        next: &'a AtomicU64,
    },
}

impl ScratchNames<'_> {
    fn next(&mut self) -> HostResult<u64> {
        match self {
            Self::Local(next) => {
                let nonce = **next;
                **next = nonce.checked_add(1).ok_or(Error::Limit)?;
                Ok(nonce)
            }
            #[cfg(feature = "service")]
            Self::Shared(next) | Self::Reserved { next, .. } => next
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
                .map_err(|_| Error::Limit),
        }
    }

    fn reserved(&self) -> usize {
        match self {
            #[cfg(feature = "service")]
            Self::Reserved { reserved, .. } => reserved.len(),
            _ => 0,
        }
    }

    fn contains(&self, name: &OsStr) -> bool {
        match (self, name) {
            #[cfg(feature = "service")]
            (Self::Reserved { reserved, .. }, name) => reserved.contains(name),
            _ => false,
        }
    }
}

pub(super) fn create_temporary<'a>(
    directory: &'a Directory,
    final_name: &OsStr,
    names: &mut ScratchNames<'_>,
) -> HostResult<Temporary<'a>> {
    for _ in 0..1024 + names.reserved().min(super::TEMPORARY_SPACE as usize) {
        let name = super::temporary_name(names.next()?);
        // A temporary must never occupy this or another planned final name.
        if name == final_name || names.contains(&name) {
            continue;
        }
        match directory.create_private_file(&name) {
            Ok(file) => {
                let identity = match FileIdentity::of(&file) {
                    Ok(identity) => identity,
                    Err(source) => {
                        let cause = Error::Io(source);
                        return match directory.remove_file(&name, &file) {
                            Ok(()) => Err(cause),
                            Err(source) => Err(Error::CleanupFailed {
                                cause: Box::new(cause),
                                source,
                            }),
                        };
                    }
                };
                return Ok(Temporary {
                    parent: directory,
                    name,
                    file,
                    identity,
                    removed: false,
                });
            }
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(Error::Limit)
}

// One physical finalizer serves whole-file and selected-range output.
// Authentication receipts remain distinct from naming and durability facts.
pub(super) trait Receipt {
    fn progress(&self) -> Progress;
    fn set_directory_sync(&mut self, sync: crate::DirectorySync);
}
impl Receipt for ReadFile {
    fn set_directory_sync(&mut self, sync: crate::DirectorySync) {
        self.directory_sync = Some(sync);
    }
    fn progress(&self) -> Progress {
        self.progress
    }
}
#[cfg(feature = "service")]
impl Receipt for crate::network::range::ReadRange {
    fn set_directory_sync(&mut self, sync: crate::DirectorySync) {
        self.directory_sync = Some(sync);
    }
    fn progress(&self) -> Progress {
        self.authenticated
    }
}
impl PendingOutput<'_> {
    pub(super) fn file_mut(&mut self) -> &mut File {
        &mut self.temporary.file
    }

    #[cfg(feature = "service")]
    pub(super) fn async_writer(&self) -> io::Result<tokio::fs::File> {
        Ok(tokio::fs::File::from_std(self.temporary.file.try_clone()?))
    }

    #[cfg(feature = "service")]
    pub(super) fn set_sparse_extent(&self) -> io::Result<()> {
        self.temporary.file.set_len(self.content.size)
    }

    fn record(&self) -> TempRecord<'_> {
        TempRecord {
            parent: self.scratch_identity,
            name: &self.temporary.name,
            identity: self.temporary.identity,
            content: self.content,
        }
    }

    fn observe<E, R>(
        mut self,
        observer: &mut impl for<'a> FnMut(OutputObservation<'a, R>) -> Result<(), E>,
    ) -> Result<Self, Box<ObservedFailure<E, R>>> {
        if let Err(error) = observer(OutputObservation::TempOwned(self.record())) {
            // A failed WAL append fences further observations even after cleanup.
            return Err(Box::new(ObservedFailure {
                operation: None,
                observer: Some(error),
                cleanup: self.cleanup().err(),
                stage: CommitStage::NotLinked,
                receipt: None,
            }));
        }
        Ok(self)
    }

    fn cleanup(&mut self) -> io::Result<()> {
        self.temporary
            .remove()
            .and_then(|()| self.temporary.parent.sync().map(|_| ()))
    }

    pub(super) fn finish<E, R: Receipt, G>(
        mut self,
        transfer: HostResult<(R, G)>,
        mut before_commit: impl FnMut(&mut G, Progress) -> HostResult<()>,
        observer: &mut impl for<'a> FnMut(OutputObservation<'a, R>) -> Result<(), E>,
    ) -> Result<R, Box<ObservedFailure<E, R>>> {
        let mut stage = CommitStage::NotLinked;
        let (mut completed, mut operation) = match transfer {
            Ok(read) => (Some(read), None),
            Err(error) => (None, Some(error)),
        };
        let mut observer_error = None;
        if let Some((completed, guard)) = completed.as_mut() {
            let attempt = (|| -> HostResult<()> {
                before_commit(guard, completed.progress())?;
                self.temporary.file.sync_all()?;
                self.temporary.check_name()?;
                before_commit(guard, completed.progress())?;
                if let Err(error) = observer(OutputObservation::CommitIntent {
                    temporary: self.record(),
                    final_name: self.name,
                    final_parent: self.identity,
                }) {
                    observer_error = Some(error);
                    return Ok(());
                }
                before_commit(guard, completed.progress())?;
                stage = CommitStage::LinkedUnknown;
                if let Err(source) = self.parent.link_file_from(
                    self.temporary.parent,
                    &self.temporary.name,
                    &self.temporary.file,
                    self.name,
                ) {
                    return Err(Error::CommitUnknown {
                        query: self.content.query,
                        source,
                    });
                }
                self.temporary
                    .check_link_at(self.parent, self.name)
                    .map_err(|source| Error::CommitUnknown {
                        query: self.content.query,
                        source,
                    })?;
                let directory_sync = self.parent.sync().map_err(|source| Error::CommitUnknown {
                    query: self.content.query,
                    source,
                })?;
                self.temporary
                    .check_link_at(self.parent, self.name)
                    .map_err(|source| Error::CommitUnknown {
                        query: self.content.query,
                        source,
                    })?;
                stage = CommitStage::FileSynchronized(directory_sync);
                completed.set_directory_sync(directory_sync);
                if let Err(error) = observer(OutputObservation::FileCommitted {
                    temporary: self.record(),
                    final_name: self.name,
                    final_parent: self.identity,
                    identity: self.temporary.identity,
                    receipt: completed,
                    directory_sync,
                }) {
                    observer_error = Some(error);
                }
                Ok(())
            })();
            if let Err(error) = attempt {
                operation = Some(error);
            }
        }
        let cleanup = self.cleanup();
        // An uncertain observer write fences subsequent state appends. Physical
        // cleanup still occurs and its independent result remains in the failure.
        if observer_error.is_none()
            && let Err(error) = observer(OutputObservation::Cleanup {
                temporary: self.record(),
                stage,
                outcome: cleanup.as_ref().map(|_| ()),
            })
        {
            observer_error = Some(error);
        }
        let cleanup = cleanup.err();
        let mut receipt = completed.map(|(read, _)| read);
        if operation.is_none()
            && observer_error.is_none()
            && cleanup.is_none()
            && stage.is_committed()
            && let Some(read) = receipt.take()
        {
            return Ok(read);
        }
        if operation.is_none() && observer_error.is_none() && cleanup.is_none() {
            operation = Some(Error::Corrupt);
        }
        Err(Box::new(ObservedFailure {
            operation,
            observer: observer_error,
            cleanup,
            stage,
            receipt,
        }))
    }
}
