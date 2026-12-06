//! Explicit GNUnet incomplete-file retention at the caller-selected output name.
use super::{OutputDir, revalidation::Stamp, split_file};
use crate::{
    Buffers, Control, Error, Progress, ReadFile, Result,
    network::{DownloadRequest, retained},
};
use gnunet_fs::Content;
use gnunet_native::filesystem::{self, Directory};
use std::{collections::HashSet, ffi::OsStr, fs::File, io, path::Path, sync::Mutex};

/// Settlement of an incomplete, explicitly selected standalone download file.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IncompleteOutput {
    /// Keep the authenticated blocks for a later invocation.
    Keep,
    /// Remove the original incomplete output on a settled failure or cancellation.
    Delete,
}

/// Native identities resolve aliases according to the actual volume, including
/// case folding and short names. Only one job in a retained tree owns each file.
#[derive(Default)]
pub(crate) struct OutputClaims(Mutex<HashSet<crate::FileIdentity>>);

impl OutputClaims {
    pub(crate) fn claim(&self, identity: crate::FileIdentity) -> Result<()> {
        let mut claims = self.0.lock().map_err(|_| Error::Corrupt)?;
        claims.try_reserve(1).map_err(|_| Error::Limit)?;
        if !claims.insert(identity) {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "tree output names refer to the same native entry",
            )
            .into());
        }
        Ok(())
    }
}

#[derive(Clone, Copy)]
pub(crate) struct RetainedOutput<'tree> {
    policy: IncompleteOutput,
    claims: Option<&'tree OutputClaims>,
}

impl<'tree> RetainedOutput<'tree> {
    pub(crate) fn tree(policy: IncompleteOutput, claims: &'tree OutputClaims) -> Self {
        Self {
            policy,
            claims: Some(claims),
        }
    }
}

struct Output<'a> {
    parent: Directory,
    name: &'a OsStr,
    file: File,
    existing: Option<Stamp>,
}
impl<'a> Output<'a> {
    fn open(parent: Directory, name: &'a OsStr) -> Result<Self> {
        let (file, reopened) = match parent.create_private_file(name) {
            Ok(file) => (file, false),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {
                let file = parent.open_file_for_update(name)?;
                (file, true)
            }
            Err(error) => return Err(error.into()),
        };
        file.try_lock().map_err(io::Error::from)?;
        let existing = reopened.then(|| Stamp::file(&file)).transpose()?;
        let output = Self {
            parent,
            name,
            file,
            existing,
        };
        output.check()?;
        Ok(output)
    }

    fn check(&self) -> io::Result<()> {
        if self.parent.same_file(self.name, &self.file)? && filesystem::file_links(&self.file)? == 1
        {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "original single-link download output changed",
            ))
        }
    }

    fn finish(&self, content: Content, mut read: ReadFile) -> Result<ReadFile> {
        let commit = || {
            self.file.set_len(content.size)?;
            self.file.sync_all()?;
            self.check()?;
            let sync = self.parent.sync()?;
            self.check()?;
            Ok::<_, io::Error>(sync)
        };
        read.directory_sync = Some(commit().map_err(|source| Error::CommitUnknown {
            query: content.query,
            source,
        })?);
        Ok(read)
    }

    fn interrupted(&self, policy: IncompleteOutput, admitted: bool, cause: Error) -> Error {
        if !admitted {
            return cause;
        }
        let settlement = match policy {
            IncompleteOutput::Keep => self.check().and_then(|()| self.file.sync_all()),
            IncompleteOutput::Delete => self
                .check()
                .and_then(|()| self.parent.remove_file(self.name, &self.file)),
        }
        .and_then(|()| self.parent.sync().map(|_| ()));
        match settlement {
            Ok(()) => cause,
            Err(source) => Error::CleanupFailed {
                cause: Box::new(cause),
                source,
            },
        }
    }
}

impl OutputDir {
    pub(crate) fn reopen_tree_directory(&mut self, relative: &Path) -> Result<(Self, bool)> {
        match self.create_directory(relative) {
            Ok(directory) => Ok((directory, true)),
            Err(Error::Io(error)) if error.kind() == io::ErrorKind::AlreadyExists => {
                let (name, ancestors) = split_file(relative)?;
                let parent = self.open_parents(ancestors)?;
                let root = parent.open_directory(name)?;
                root.validate_namespace()?;
                if !parent.same_directory(name, &root)? {
                    return Err(Error::SourceChanged);
                }
                Ok((Self { root, nonce: 0 }, false))
            }
            Err(error) => Err(error),
        }
    }
    /// Download into the explicit GNUnet output name and retain verified blocks
    /// in the standard partial-file layout. Reused bytes are authenticated
    /// against their original CHK before use. Successful output is truncated to
    /// the verified plaintext extent and synced. Existing files must be ordinary
    /// single-link entries. A nonempty existing file must contain matching
    /// authenticated data before it is updated. This route writes into the
    /// selected name while active. Callers exclude concurrent writers that
    /// cannot observe the native file lock.
    pub async fn download_resumable(
        &mut self,
        relative: impl AsRef<Path>,
        request: DownloadRequest<Content>,
        buffers: &mut Buffers,
        incomplete: IncompleteOutput,
        control: impl FnMut(Progress) -> Control,
    ) -> Result<ReadFile> {
        self.download_resumable_with(
            relative.as_ref(),
            retained::Input {
                request,
                inline: None,
            },
            buffers,
            RetainedOutput {
                policy: incomplete,
                claims: None,
            },
            control,
        )
        .await
    }

    pub(crate) async fn download_resumable_with(
        &mut self,
        relative: &Path,
        input: retained::Input<'_>,
        buffers: &mut Buffers,
        retained: RetainedOutput<'_>,
        control: impl FnMut(Progress) -> Control,
    ) -> Result<ReadFile> {
        let (read, ()) = self
            .download_retained(relative, input, buffers, retained, control, retained::Raw)
            .await?;
        Ok(read)
    }

    pub(crate) async fn download_retained<Op: retained::ReadOperation>(
        &mut self,
        relative: &Path,
        input: retained::Input<'_>,
        buffers: &mut Buffers,
        retained: RetainedOutput<'_>,
        mut control: impl FnMut(Progress) -> Control,
        operation: Op,
    ) -> Result<(ReadFile, Op::Proof)> {
        let retained::Input { request, inline } = input;
        let content = request.input;
        operation.validate_content(content)?;
        let mut transfer = retained::Transfer::prepare(buffers, request)?;
        let (name, ancestors) = split_file(relative)?;
        let parent = self.open_parents(ancestors)?;
        if control(Progress::default()) == Control::Cancel {
            return Err(Error::Cancelled);
        }
        transfer.check()?;
        let output = Output::open(parent, name)?;
        if let Some(claims) = retained.claims {
            let claim = output
                .existing
                .map_or_else(
                    || crate::FileIdentity::of(&output.file).map_err(Error::from),
                    |stamp| Ok(stamp.identity),
                )
                .and_then(|identity| claims.claim(identity));
            if let Err(error) = claim {
                return Err(output.interrupted(retained.policy, output.existing.is_none(), error));
            }
        }
        let file = match output.file.try_clone() {
            Ok(file) => tokio::fs::File::from_std(file),
            Err(error) => {
                return Err(output.interrupted(
                    retained.policy,
                    output.existing.is_none(),
                    error.into(),
                ));
            }
        };
        let mut blocks =
            retained::Blocks::new(file, output.existing.map(|stamp| stamp.bytes), inline);
        let mut stamp = output.existing;
        let read = operation
            .read(transfer, buffers, &mut blocks, &mut control, || {
                use retained::ExistingFence;
                let expected = stamp.ok_or(Error::Corrupt)?;
                let observed = Stamp::file(&output.file)?;
                if observed == expected {
                    return Ok(ExistingFence::Stable);
                }
                if cfg!(target_os = "freebsd") && expected.only_ctime_changed(observed) {
                    // A deferred unlink of the staging link may advance ctime.
                    // Reauthenticate the original plaintext in the same budget.
                    stamp = Some(observed);
                    return Ok(ExistingFence::Recheck);
                }
                Err(Error::SourceChanged)
            })
            .await;
        let admitted = blocks.may_delete();
        // Retire original Tokio file work before any final truncation or unlink.
        drop(blocks.file.into_std().await);
        match read {
            Ok((mut completed, proof)) => {
                output.check()?;
                if control(completed.read.progress) == Control::Cancel {
                    return Err(output.interrupted(retained.policy, admitted, Error::Cancelled));
                }
                if let Err(error) = completed.time.check() {
                    return Err(output.interrupted(retained.policy, admitted, error.into()));
                }
                output
                    .finish(content, completed.read)
                    .map(|read| (read, proof))
            }
            Err(error) => Err(output.interrupted(retained.policy, admitted, error)),
        }
    }
}
