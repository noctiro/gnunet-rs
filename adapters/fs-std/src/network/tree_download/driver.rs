//! One retained source-authenticated traversal shared by immediate and durable output.
use super::super::{DownloadContent, DownloadRequest, inline, retained::DirectoryRead};
use super::indexed::Index;
use super::namespace::{self, checkpoint};
use super::paths::{Job, Paths, root_id};
use super::{DownloadedTree, TreeDownloadOptions, TreeDownloadProgress, TreeFileFailure, parallel};
use crate::{
    Buffers, Control, Error, OutputDir, ReadFile, Repository,
    output::{FileInput, RetainedOutput, TemporaryNames},
};
use gnunet_fs::{
    Content, Namespace,
    directory::{VerifiedDirectory, VerifiedEntry, walk},
};
use gnunet_types::Error as ProtocolError;
use std::{
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicU64},
};

pub(crate) struct Failure<E> {
    pub path: PathBuf,
    pub progress: TreeDownloadProgress,
    pub walk: Option<walk::Summary>,
    pub cause: E,
    pub interruption: Option<Error>,
    pub namespace_cleanup: Option<crate::search::Error>,
    pub file_failures: Vec<TreeFileFailure>,
}
pub(crate) trait Target {
    type Failure: From<Error>;
    /// Extraction root relative to the caller's output anchor.
    fn relative_root(&self) -> &Path;
    fn begin(&mut self) -> Result<bool, Self::Failure>;
    fn root_index(&self) -> Option<Index> {
        None
    }
    fn index_output(
        &mut self,
        _index: &Index,
    ) -> Result<(&mut OutputDir, RetainedOutput<'_>), Self::Failure> {
        Err(Error::Corrupt.into())
    }
    fn directory(&mut self, job: &Job, content: Content) -> Result<bool, Self::Failure>;
    fn directory_verified(
        &mut self,
        _job: &Job,
        _receipt: VerifiedDirectory,
    ) -> Result<(), Self::Failure> {
        Ok(())
    }
    fn independent_output(&self) -> Option<(&OutputDir, &OutputDir)> {
        None
    }
    fn repository(&mut self) -> Option<&mut Repository>;
    fn incomplete_output(&self) -> Option<RetainedOutput<'_>> {
        None
    }
    async fn file(
        &mut self,
        job: &Job,
        input: FileInput<'_>,
        buffers: &mut Buffers,
        temporary: TemporaryNames<'_>,
        control: &mut impl FnMut(crate::Progress) -> Control,
    ) -> Result<ReadFile, Self::Failure>;
    async fn namespace(
        &mut self,
        job: &Job,
        request: namespace::Request<'_>,
        control: &mut impl FnMut(TreeDownloadProgress) -> Control,
    ) -> Result<namespace::ResolvedChild, Self::Failure>;
    fn known_commit(error: &Self::Failure) -> bool;
    fn finish(&mut self) -> Result<(), Self::Failure>;
}
fn retain_interruption<T, E: From<Error>>(
    result: Result<T, E>,
    guard: &mut Option<Error>,
    interruption: &mut Option<Error>,
) -> Result<T, E> {
    if let Some(error) = guard.take() {
        *interruption = Some(error);
        return result.and(Err(Error::Cancelled.into()));
    }
    result
}
pub(crate) async fn run<'hint, T: Target>(
    target: &mut T,
    request: DownloadRequest<impl Into<DownloadContent<'hint>>, TreeDownloadOptions>,
    buffers: &mut Buffers,
    mut control: impl FnMut(TreeDownloadProgress) -> Control,
) -> Result<DownloadedTree, Box<Failure<T::Failure>>> {
    let DownloadRequest {
        source,
        input,
        mut options,
    } = request;
    let input = input.into();
    let content = input.content();
    let mut failed_path = target.relative_root().to_path_buf();
    let mut progress = TreeDownloadProgress::default();
    let mut summary = None;
    let mut cleanup = None;
    let mut interruption = None;
    let mut file_failures = Vec::new();
    let result: std::result::Result<walk::Summary, T::Failure> = async {
        let namespace_limits = crate::search::ManagedLimits::new(options.limits.namespace)
            .ok_or_else(|| Error::from(ProtocolError::InvalidInput))?;
        let time = super::super::TimeLimit::new(
            source.clock(),
            options.transfer.deadline,
            options.transfer.native_deadline,
        )
        .map_err(Error::from)?;
        options.transfer.native_deadline = time.native_deadline();
        let mut last = Some(time.now);
        let mut identity = walk::Instance::new();
        let mut owner = walk::GrowingWalk::new(
            &mut identity,
            content,
            walk::Kind::Directory,
            options.limits.walk()?,
            options.limits.max_namespace_bytes,
        )
        .map_err(Error::from)?;
        let mut paths = Paths::default();
        paths.add_root(
            Job {
                path: Arc::new(PathBuf::new()),
                index: target.root_index(),
                target: options.transfer.target,
                inline: None,
                id: root_id(content),
                parent: None,
                kind: walk::Kind::Directory,
            },
            input,
            options,
        )?;
        checkpoint(
            &source,
            &options.transfer,
            &mut last,
            progress,
            &mut control,
        )?;
        progress.root_created = target.begin()?;
        progress.directories_created = usize::from(progress.root_created);
        let slots = options
            .limits
            .file_parallelism
            .min(options.transfer.request_parallelism);
        let concurrent = slots.get() > 1 && target.independent_output().is_some();
        let next_temporary = AtomicU64::new(0);
        let job_result: std::result::Result<(), T::Failure> = async {
            loop {
                let work = if concurrent {
                    owner.begin_directory_or_namespace()
                } else {
                    owner.begin()
                }
                .map_err(Error::from)?;
                let Some(work) = work else {
                    break;
                };
                let index = owner.ordinal(work.id.task()).map_err(Error::from)?;
                let path = paths.jobs.get(index).ok_or(Error::Corrupt)?.path.clone();
                target.relative_root().clone_into(&mut failed_path);
                failed_path.push(path.as_ref());
                checkpoint(
                    &source,
                    &options.transfer,
                    &mut last,
                    progress,
                    &mut control,
                )?;
                let content = match work.request {
                    walk::Request::Content(content) => content,
                    walk::Request::Namespace(key) => {
                        let identifier =
                            owner.namespace_identifier(work.id).map_err(Error::from)?;
                        let resolved = target
                            .namespace(
                                &paths.jobs[index],
                                namespace::Request {
                                    source: &source,
                                    namespace: Namespace::new(key, identifier)
                                        .map_err(Error::from)?,
                                    transfer: options.transfer,
                                    directory_uri: options.limits.directory.uri,
                                    limits: namespace_limits,
                                    progress,
                                    inline_available: paths.inline_available(options),
                                    last: &mut last,
                                    cleanup: &mut cleanup,
                                },
                                &mut control,
                            )
                            .await?;
                        owner
                            .resolve_namespace(work.id, resolved.content())
                            .map_err(Error::from)?;
                        paths.resolve(index, resolved)?;
                        continue;
                    }
                };
                let mut guard_error = None;
                let inline = {
                    let mut guarded = |_| match checkpoint(
                        &source,
                        &options.transfer,
                        &mut last,
                        progress,
                        &mut control,
                    ) {
                        Ok(()) => Control::Continue,
                        Err(error) => {
                            guard_error = Some(error);
                            Control::Cancel
                        }
                    };
                    let hint = paths.jobs[index].inline.take();
                    inline::prepare(
                        buffers,
                        DownloadContent::with_hint(content, hint.as_deref()),
                        options.transfer.limits,
                        &mut guarded,
                    )
                };
                let mut inline = retain_interruption(inline, &mut guard_error, &mut interruption)?;
                let mut transfer = options.transfer;
                transfer.target = paths.jobs[index].target;
                if work.kind == walk::Kind::Directory {
                    if index != 0 && target.directory(&paths.jobs[index], content)? {
                        progress.directories_created += 1;
                    }
                    let index_output = paths.jobs[index].index.clone();
                    let mut visit = |entry: VerifiedEntry<'_>| {
                        paths.admit(&mut owner, work.id, path.as_ref(), entry, options)
                    };
                    // The inline encoder may have used guard_error; create a
                    // fresh borrowing control for this actual read.
                    let mut guarded = |_| match checkpoint(
                        &source,
                        &options.transfer,
                        &mut last,
                        progress,
                        &mut control,
                    ) {
                        Ok(()) => Control::Continue,
                        Err(error) => {
                            guard_error = Some(error);
                            Control::Cancel
                        }
                    };
                    let read = if let Some(index) = index_output.as_ref() {
                        failed_path = index.output_path(target.relative_root());
                        let (output, retained) = target.index_output(index)?;
                        output
                            .download_retained(
                                index.path(),
                                FileInput {
                                    source: &source,
                                    content,
                                    options: transfer,
                                    inline: inline.as_mut(),
                                }
                                .into_retained()?,
                                buffers,
                                retained,
                                &mut guarded,
                                DirectoryRead {
                                    limits: options.limits.directory,
                                    visit: &mut visit,
                                },
                            )
                            .await
                            .map(|(_, directory)| directory)
                    } else if let Some(blocks) = inline.as_mut() {
                        buffers.visit_directory_controlled(
                            blocks,
                            content,
                            transfer.limits,
                            options.limits.directory,
                            &mut guarded,
                            &mut visit,
                        )
                    } else {
                        buffers
                            .download_directory(
                                DownloadRequest::new(
                                    source
                                        .duplicate()
                                        .map_err(super::super::Error::from)
                                        .map_err(Error::from)?,
                                    content,
                                    transfer,
                                ),
                                target.repository(),
                                options.limits.directory,
                                &mut guarded,
                                &mut visit,
                            )
                            .await
                            .map_err(Error::from)
                    };
                    let receipt = retain_interruption(read, &mut guard_error, &mut interruption)
                        .map_err(T::Failure::from)?;
                    target.directory_verified(&paths.jobs[index], receipt)?;
                    owner
                        .finish_directory(work.id, receipt)
                        .map_err(Error::from)?;
                    progress.directories_verified += 1;
                } else {
                    let mut guarded = |_| match checkpoint(
                        &source,
                        &options.transfer,
                        &mut last,
                        progress,
                        &mut control,
                    ) {
                        Ok(()) => Control::Continue,
                        Err(error) => {
                            guard_error = Some(error);
                            Control::Cancel
                        }
                    };
                    let read = target
                        .file(
                            &paths.jobs[index],
                            FileInput {
                                source: &source,
                                content,
                                options: transfer,
                                inline: inline.as_mut(),
                            },
                            buffers,
                            TemporaryNames::in_parent(&paths.reserved_temporaries, &next_temporary),
                            &mut guarded,
                        )
                        .await;
                    // A known commit remains known if temporary cleanup failed.
                    if read.is_ok() || read.as_ref().is_err_and(|error| T::known_commit(error)) {
                        progress.files_committed += 1;
                        progress.file_bytes += u128::from(content.size);
                    }
                    owner
                        .finish_file(
                            work.id,
                            retain_interruption(read, &mut guard_error, &mut interruption)?
                                .verified,
                        )
                        .map_err(Error::from)?;
                }
            }
            if concurrent {
                let (output, parent) = target.independent_output().ok_or(Error::Corrupt)?;
                parallel::Files {
                    output,
                    parent,
                    source: &source,
                    relative: target.relative_root(),
                    transfer: options.transfer,
                    slots,
                    next_temporary: &next_temporary,
                    incomplete: target.incomplete_output(),
                }
                .run(
                    &mut owner,
                    &mut paths,
                    parallel::Status {
                        progress: &mut progress,
                        last: &mut last,
                        path: &mut failed_path,
                        interruption: &mut interruption,
                        file_failures: &mut file_failures,
                    },
                    &mut control,
                )
                .await?;
            }
            checkpoint(
                &source,
                &options.transfer,
                &mut last,
                progress,
                &mut control,
            )?;
            target.finish()?;
            Ok(())
        }
        .await;
        summary = Some(owner.summary());
        job_result?;
        owner.completion().ok_or_else(|| Error::Corrupt.into())
    }
    .await;
    match result {
        Ok(walk) => Ok(DownloadedTree { progress, walk }),
        Err(cause) => Err(Box::new(Failure {
            path: failed_path,
            progress,
            walk: summary,
            cause,
            interruption,
            namespace_cleanup: cleanup,
            file_failures,
        })),
    }
}
