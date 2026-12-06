//! Typed state observations of the single native output finalizer.
use super::{FileIdentity, FileTarget, OutputDir};
use crate::{
    BlockSource, Buffers, Control, Error, Limits, Progress, ReadFile, Result as HostResult,
};
use gnunet_fs::Content;
use std::{convert::Infallible, ffi::OsStr, fmt, io};

/// Actual output disposition independently of observation/cleanup failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitStage {
    /// This invocation has made no final-name publication request.
    NotLinked,
    /// Publication was attempted; the final name or its barrier is unresolved.
    LinkedUnknown,
    /// Data synchronization and final-name identity were confirmed. Directory
    /// synchronization is an independent native observation.
    FileSynchronized(crate::DirectorySync),
}
impl CommitStage {
    /// Whether a synchronized file was observed at its checked final name.
    #[must_use]
    pub const fn is_committed(self) -> bool {
        matches!(self, Self::FileSynchronized(_))
    }
    /// Actual directory-barrier observation for a completed native file.
    #[must_use]
    pub const fn directory_sync(self) -> Option<crate::DirectorySync> {
        match self {
            Self::FileSynchronized(sync) => Some(sync),
            _ => None,
        }
    }
}
/// Exact original exclusive temporary and selected parent binding.
#[cfg_attr(
    not(feature = "service"),
    expect(
        dead_code,
        reason = "The local finalizer shares observations with the optional durable service owner; its default observer ignores the payload"
    )
)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct TempRecord<'a> {
    pub parent: FileIdentity,
    pub name: &'a OsStr,
    pub identity: FileIdentity,
    pub content: Content,
}
/// The observer must durably accept pre-link intents before output proceeds.
#[cfg_attr(
    not(feature = "service"),
    expect(
        dead_code,
        reason = "Observation payloads are consumed by the optional durable service owner; local output uses the same finalizer with a no-op observer"
    )
)]
#[derive(Clone, Copy, Debug)]
pub(crate) enum OutputObservation<'a, R = ReadFile> {
    TempOwned(TempRecord<'a>),
    CommitIntent {
        temporary: TempRecord<'a>,
        final_name: &'a OsStr,
        final_parent: FileIdentity,
    },
    FileCommitted {
        temporary: TempRecord<'a>,
        final_name: &'a OsStr,
        final_parent: FileIdentity,
        identity: FileIdentity,
        receipt: &'a R,
        directory_sync: crate::DirectorySync,
    },
    Cleanup {
        temporary: TempRecord<'a>,
        stage: CommitStage,
        outcome: Result<(), &'a io::Error>,
    },
}
/// Independent original operation, observer and physical cleanup failures.
#[derive(Debug)]
pub struct ObservedFailure<E, R = ReadFile> {
    /// Original transfer, cancellation, identity or uncertain commit failure.
    pub operation: Option<Error>,
    /// Original state-observer failure, without relabeling it as filesystem I/O.
    pub observer: Option<E>,
    /// Independent exact-inode cleanup or cleanup-directory sync failure.
    pub cleanup: Option<io::Error>,
    /// Actual output disposition, independently of state/cleanup failures.
    pub stage: CommitStage,
    /// Actual authentication receipt of this operation; durable output additionally
    /// requires a FileSynchronized stage. It is never manufactured from saved fields.
    pub receipt: Option<R>,
}
impl<E, R> ObservedFailure<E, R> {
    pub(super) fn operation(error: Error) -> Box<Self> {
        Box::new(Self {
            operation: Some(error),
            observer: None,
            cleanup: None,
            stage: CommitStage::NotLinked,
            receipt: None,
        })
    }
}
impl<E: fmt::Display, R> fmt::Display for ObservedFailure<E, R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "FS observed output {:?}", self.stage)?;
        if let Some(error) = &self.operation {
            write!(f, ": {error}")?;
        }
        if let Some(error) = &self.observer {
            write!(f, ": observer: {error}")?;
        }
        if let Some(error) = &self.cleanup {
            write!(f, ": cleanup: {error}")?;
        }
        Ok(())
    }
}
impl<E: std::error::Error + 'static, R: fmt::Debug> std::error::Error for ObservedFailure<E, R> {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        if let Some(error) = &self.operation {
            Some(error)
        } else if let Some(error) = &self.observer {
            Some(error)
        } else {
            self.cleanup
                .as_ref()
                .map(|error| error as &(dyn std::error::Error + 'static))
        }
    }
}
pub(super) fn noop(_: OutputObservation<'_>) -> Result<(), Infallible> {
    Ok(())
}
pub(super) fn unobserved_failure(failure: Box<ObservedFailure<Infallible>>) -> Error {
    let ObservedFailure {
        operation,
        observer,
        cleanup,
        stage,
        receipt,
    } = *failure;
    if let Some(never) = observer {
        match never {}
    }
    match (operation, cleanup, stage) {
        (Some(cause), Some(source), _) => Error::CleanupFailed {
            cause: Box::new(cause),
            source,
        },
        (Some(cause), _, _) => cause,
        (None, Some(source), CommitStage::FileSynchronized(sync)) => match receipt {
            Some(read) => Error::CleanupAfterCommit {
                query: read.verified.content().query,
                retention: crate::Retention::FileSynchronized(sync),
                source,
            },
            None => Error::Io(source),
        },
        (None, Some(source), _) => Error::Io(source),
        (None, None, _) => Error::Corrupt,
    }
}

pub(crate) struct LocalFile<'a, S> {
    pub(crate) source: &'a mut S,
    pub(crate) content: Content,
    pub(crate) limits: Limits,
}

impl OutputDir {
    pub(crate) fn write_file_observed<E>(
        &mut self,
        target: FileTarget<'_>,
        input: LocalFile<'_, impl BlockSource>,
        buffers: &mut Buffers,
        mut control: impl FnMut(Progress) -> Control,
        mut observer: impl for<'a> FnMut(OutputObservation<'a>) -> Result<(), E>,
    ) -> Result<ReadFile, Box<ObservedFailure<E>>> {
        let target = target.parse().map_err(ObservedFailure::operation)?;
        let LocalFile {
            source,
            content,
            limits,
        } = input;
        buffers
            .prepare(content.size, limits)
            .map_err(ObservedFailure::operation)?;
        let mut target = target.bind(self).map_err(ObservedFailure::operation)?;
        let mut pending = target.begin(content, &mut observer)?;
        let transfer = buffers
            .copy_to(source, content, pending.file_mut(), limits, &mut control)
            .map(|read| (read, ()));
        pending.finish(
            transfer,
            |_, progress| check_control(&mut control, progress),
            &mut observer,
        )
    }

    #[cfg(feature = "service")]
    pub(crate) async fn download_file_observed<'hint, E>(
        &mut self,
        target: FileTarget<'_>,
        request: crate::network::DownloadRequest<impl Into<crate::network::DownloadContent<'hint>>>,
        buffers: &mut Buffers,
        cache: Option<&mut crate::Repository>,
        mut control: impl FnMut(Progress) -> Control,
        mut observer: impl for<'a> FnMut(OutputObservation<'a>) -> Result<(), E>,
    ) -> Result<ReadFile, Box<ObservedFailure<E>>> {
        let crate::network::DownloadRequest {
            source,
            input,
            options,
        } = request;
        let input = input.into();
        let content = input.content();
        let mut admission = options
            .admit(source)
            .map_err(Error::from)
            .map_err(ObservedFailure::operation)?;
        let target = target.parse().map_err(ObservedFailure::operation)?;
        buffers
            .prepare(content.size, options.limits)
            .map_err(ObservedFailure::operation)?;
        admission
            .check()
            .map_err(Error::from)
            .map_err(ObservedFailure::operation)?;
        let mut target = target.bind(self).map_err(ObservedFailure::operation)?;
        admission
            .check()
            .map_err(Error::from)
            .map_err(ObservedFailure::operation)?;
        let pending = target.begin(content, &mut observer)?;
        let transfer = async {
            let mut writer = pending.async_writer()?;
            let transfer = buffers
                .download_prepared(input, &mut writer, cache, admission, &mut control)
                .await;
            // Drain original file work even when native transfer failed.
            drop(writer.into_std().await);
            transfer.map_err(Error::from)
        }
        .await;
        pending.finish(
            transfer,
            |time, progress| check_download_commit(time, progress, &mut control),
            &mut observer,
        )
    }
}
fn check_control(
    control: &mut impl FnMut(Progress) -> Control,
    progress: Progress,
) -> HostResult<()> {
    match control(progress) {
        Control::Continue => Ok(()),
        Control::Cancel => Err(Error::Cancelled),
    }
}
#[cfg(feature = "service")]
pub(super) fn check_download_commit(
    time: &mut crate::network::TimeLimit,
    progress: Progress,
    control: &mut impl FnMut(Progress) -> Control,
) -> HostResult<()> {
    check_control(control, progress)?;
    time.check().map_err(Error::from)
}
