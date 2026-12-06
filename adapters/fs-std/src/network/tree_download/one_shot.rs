//! Existing immediate extraction policy over the shared tree traversal.
use super::{TreeDownloadProgress, driver, indexed::Index, paths::Job};
use crate::output::{FileInput, OutputClaims, RetainedOutput, TemporaryNames};
use crate::{Buffers, Control, Error, IncompleteOutput, OutputDir, ReadFile, Repository};
use gnunet_fs::Content;
use std::path::Path;

pub(super) enum Mode<'a> {
    Fresh(Option<&'a mut Repository>),
    Resume(IncompleteOutput),
    Indexed {
        policy: IncompleteOutput,
        index: Index,
    },
}

impl Mode<'_> {
    const fn retention(&self) -> Option<IncompleteOutput> {
        match self {
            Self::Fresh(_) => None,
            Self::Resume(policy) | Self::Indexed { policy, .. } => Some(*policy),
        }
    }
}

pub(super) struct Target<'a> {
    parent: &'a mut OutputDir,
    relative: &'a Path,
    output: Option<OutputDir>,
    mode: Mode<'a>,
    claims: OutputClaims,
}
impl<'a> Target<'a> {
    pub(super) fn new(parent: &'a mut OutputDir, relative: &'a Path, mode: Mode<'a>) -> Self {
        Self {
            parent,
            relative,
            output: None,
            mode,
            claims: OutputClaims::default(),
        }
    }
    fn output(&mut self) -> Result<&mut OutputDir, Error> {
        self.output.as_mut().ok_or(Error::Corrupt)
    }
}
impl driver::Target for Target<'_> {
    type Failure = Error;
    fn relative_root(&self) -> &Path {
        self.relative
    }
    fn begin(&mut self) -> Result<bool, Error> {
        let (output, created) =
            if self.relative.as_os_str().is_empty() && matches!(self.mode, Mode::Indexed { .. }) {
                (self.parent.duplicate()?, false)
            } else if self.mode.retention().is_some() {
                self.parent.reopen_tree_directory(self.relative)?
            } else {
                (self.parent.create_directory(self.relative)?, true)
            };
        if self.mode.retention().is_some() {
            self.claims.claim(output.identity()?)?;
        }
        self.output = Some(output);
        Ok(created)
    }
    fn root_index(&self) -> Option<Index> {
        match &self.mode {
            Mode::Indexed { index, .. } => Some(index.clone()),
            Mode::Fresh(_) | Mode::Resume(_) => None,
        }
    }
    fn index_output(
        &mut self,
        index: &Index,
    ) -> Result<(&mut OutputDir, RetainedOutput<'_>), Error> {
        let Mode::Indexed { policy, .. } = self.mode else {
            return Err(Error::Corrupt);
        };
        let retained = RetainedOutput::tree(policy, &self.claims);
        let output = match index {
            Index::BesideRoot(_) => &mut *self.parent,
            Index::InTree(_) => self.output.as_mut().ok_or(Error::Corrupt)?,
        };
        Ok((output, retained))
    }
    fn directory(&mut self, job: &Job, _content: Content) -> Result<bool, Error> {
        if self.mode.retention().is_some() {
            let (directory, created) = self.output()?.reopen_tree_directory(job.path.as_ref())?;
            self.claims.claim(directory.identity()?)?;
            return Ok(created);
        }
        self.output()?.create_directory(job.path.as_ref())?;
        Ok(true)
    }
    fn independent_output(&self) -> Option<(&OutputDir, &OutputDir)> {
        if matches!(self.mode, Mode::Fresh(Some(_))) {
            return None;
        }
        self.output.as_ref().map(|output| (output, &*self.parent))
    }
    fn repository(&mut self) -> Option<&mut Repository> {
        match &mut self.mode {
            Mode::Fresh(cache) => cache.as_deref_mut(),
            Mode::Resume(_) | Mode::Indexed { .. } => None,
        }
    }
    fn incomplete_output(&self) -> Option<RetainedOutput<'_>> {
        self.mode
            .retention()
            .map(|policy| RetainedOutput::tree(policy, &self.claims))
    }
    async fn file(
        &mut self,
        job: &Job,
        input: FileInput<'_>,
        buffers: &mut Buffers,
        temporary: TemporaryNames<'_>,
        control: &mut impl FnMut(crate::Progress) -> Control,
    ) -> Result<ReadFile, Error> {
        let output = self.output.as_mut().ok_or(Error::Corrupt)?;
        let path = job.path.as_ref();
        match &mut self.mode {
            Mode::Fresh(cache) => {
                output
                    .download_tree_file(
                        path,
                        input,
                        buffers,
                        cache.as_deref_mut(),
                        temporary,
                        control,
                    )
                    .await
            }
            Mode::Resume(policy) | Mode::Indexed { policy, .. } => {
                output
                    .download_resumable_with(
                        path,
                        input.into_retained()?,
                        buffers,
                        RetainedOutput::tree(*policy, &self.claims),
                        control,
                    )
                    .await
            }
        }
    }
    async fn namespace(
        &mut self,
        _job: &Job,
        request: super::namespace::Request<'_>,
        control: &mut impl FnMut(TreeDownloadProgress) -> Control,
    ) -> Result<super::namespace::ResolvedChild, Error> {
        request.resolve(control).await
    }
    fn known_commit(error: &Error) -> bool {
        matches!(error, Error::CleanupAfterCommit { .. })
    }
    fn finish(&mut self) -> Result<(), Error> {
        self.output()?.sync_directory().map(|_| ())
    }
}
