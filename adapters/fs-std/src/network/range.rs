//! Selected native retrieval with root-authenticated plaintext delivery.
//!
//! Only intersecting data leaves and their index ancestors are fetched. Chunks
//! retain their absolute file ranges; the convenience writer concatenates the
//! selected bytes starting at its current cursor, without a sparse-file claim.
//! A completed selection authenticates neither the rest of the file nor output
//! durability. Every lookup, cache block and sink future shares the original
//! logical deadline and the caller's original native deadline.

use super::{
    DownloadAdmission, DownloadContent, DownloadOptions, DownloadRequest, Error, Lookup, TimeLimit,
};
use crate::{BlockSource, Buffers, Control, Progress, Repository};
use gnunet_client_host::EndpointSource;
use gnunet_fs::{
    Content,
    content::{HashedCiphertext, RangeReader, VerifiedChunk, VerifiedRange},
};
use gnunet_types::Error as ProtocolError;
use std::{future::Future, ops::Range};
use tokio::{
    io::{AsyncWrite, AsyncWriteExt},
    time::Instant,
};

/// A file and its requested half-open plaintext range. An optional FULL_DATA
/// hint is authenticated against the same file before its blocks can be used.
#[derive(Clone, Debug)]
pub struct Request<'hint> {
    input: DownloadContent<'hint>,
    range: Range<u64>,
}

impl<'hint> Request<'hint> {
    /// Select bytes from a CHK, with or without a metadata hint. The operation
    /// validates the range before doing any output work.
    #[must_use]
    pub fn new(input: impl Into<DownloadContent<'hint>>, range: Range<u64>) -> Self {
        Self {
            input: input.into(),
            range,
        }
    }

    pub(crate) fn select(&self) -> Result<Selection<'_>, ProtocolError> {
        if self.range.start > self.range.end || self.range.end > self.input.content().size {
            return Err(ProtocolError::InvalidInput);
        }
        Ok(Selection(self))
    }

    fn report(&self) -> Report {
        Report::new(self.input.content(), self.range.clone())
    }

    fn check_time(&self, admission: &mut DownloadAdmission) -> Result<(), Failure> {
        admission.check().map_err(|cause| self.report().fail(cause))
    }

    fn admit(&self, source: EndpointSource, options: Options) -> Result<Admitted<'_>, Failure> {
        let mut admission = options
            .admit(source)
            .map_err(|cause| self.report().fail(cause))?;
        self.check_time(&mut admission)?;
        let selection = self
            .select()
            .map_err(|cause| self.report().fail(cause.into()))?;
        Ok(Admitted {
            selection,
            admission,
        })
    }
}

/// A bounded selection tied to its original content and metadata hint.
#[derive(Clone, Copy)]
pub(crate) struct Selection<'a>(&'a Request<'a>);

impl<'a> Selection<'a> {
    pub(crate) fn content(self) -> Content {
        self.input().content()
    }

    pub(crate) fn input(self) -> DownloadContent<'a> {
        self.0.input
    }

    pub(crate) fn range(self) -> Range<u64> {
        self.0.range.clone()
    }

    pub(crate) fn needs_authentication(self) -> bool {
        self.content().size == 0 || !self.0.range.is_empty()
    }

    pub(crate) fn admit(self, mut admission: DownloadAdmission) -> Result<Admitted<'a>, Failure> {
        self.0.check_time(&mut admission)?;
        Ok(Admitted {
            selection: self,
            admission,
        })
    }
}

pub(crate) struct Admitted<'a> {
    selection: Selection<'a>,
    admission: DownloadAdmission,
}

/// Original transfer policy and an independent, caller-captured physical bound.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Existing lookup, cache and whole-content admission policy. Limits retain
    /// their existing whole-file meaning even though only a selection is read.
    pub download: DownloadOptions,
    /// Original native hard deadline, captured before caller clock/setup work.
    /// It is never replaced when a block, cache hit or sink makes progress.
    pub native_deadline: Instant,
}
impl Options {
    pub(crate) fn admit(self, source: EndpointSource) -> Result<DownloadAdmission, Error> {
        let native_deadline = self
            .download
            .native_deadline
            .map_or(self.native_deadline, |outer| {
                outer.min(self.native_deadline)
            });
        DownloadOptions {
            native_deadline: Some(native_deadline),
            ..self.download
        }
        .admit(source)
    }
}

/// Lending plaintext destination. Each future retains the original chunk loan.
/// A sink may use `chunk.range()` for absolute-offset writes. Its success means
/// that it accepted the complete chunk; it does not prove durable storage.
pub trait RangeSink {
    /// Consume one authenticated selected chunk. Failure or cancellation may
    /// leave a partial destination write, identified by `Report::pending_delivery`.
    fn chunk<'chunk>(
        &'chunk mut self,
        chunk: VerifiedChunk<'chunk>,
    ) -> impl Future<Output = Result<(), Error>> + 'chunk;

    /// Complete the destination after every selected chunk was accepted.
    /// Cancellation may interrupt this future after all chunks were delivered.
    fn finish(&mut self) -> impl Future<Output = Result<(), Error>> + '_;
}

/// What this operation actually completed. Neither variant is a whole-file proof.
#[derive(Clone, Copy, Debug)]
pub enum Completion {
    /// All selected data and necessary ancestors were authenticated. The
    /// actual destination confirmation is identified separately by Destination.
    Verified(VerifiedRange),
    /// A valid empty selection in a nonempty file passed deadline admission
    /// without connecting, using the cache or invoking the sink. This contains
    /// no authentication or flush receipt.
    EmptySelection,
}

/// Actual destination fact, independently of selected tree authentication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Destination {
    /// The original sink accepted every chunk and completed its finish future.
    SinkCompleted,
    /// Selected authenticated bytes were compared with an existing held file.
    /// This records no new writes or sink-finish invocation.
    ExistingFileCompared,
    /// Empty selection performed no destination work or authentication.
    Untouched,
}

/// Successful selected authentication and explicitly identified destination work.
#[derive(Clone, Debug)]
pub struct ReadRange {
    /// Set only by a native output finalizer after file-data synchronization and
    /// checked final naming. Generic sinks and comparisons return None.
    pub directory_sync: Option<crate::DirectorySync>,
    /// Original CHK and logical file size.
    pub content: Content,
    /// Exact original absolute selection.
    pub selection: Range<u64>,
    /// Actual selected authentication, or explicitly no authentication for an
    /// empty selection in a nonempty file.
    pub completion: Completion,
    /// Original sink completion, existing-file comparison, or no destination work.
    pub destination: Destination,
    /// Actual authenticated blocks, ciphertext and selected plaintext bytes.
    /// Cached blocks are included only after the same reader authenticated them.
    pub authenticated: Progress,
    /// Selected bytes accepted by the identified destination. Existing-file
    /// comparison does not assert new writes.
    pub delivered_bytes: u64,
    /// Complete accepted chunks, including the empty file's real empty-root chunk.
    pub delivered_chunks: u64,
}

/// Original selection and actual progress retained after a failed transfer.
#[derive(Clone, Debug)]
pub struct Report {
    /// Original CHK and logical file size, independent of output progress.
    pub content: Content,
    /// Original absolute selection, including an invalid selection on refusal.
    pub selection: Range<u64>,
    /// Actual authenticated work; it is counted before attempting sink delivery.
    pub authenticated: Progress,
    /// Bytes in complete successful chunk futures, excluding a possibly partial
    /// failed/cancelled chunk. This is not a destination durability claim.
    pub delivered_bytes: u64,
    /// Chunk futures that completed successfully.
    pub delivered_chunks: u64,
    /// Original chunk whose sink future was attempted but did not succeed.
    /// It may already have written a prefix; dropping it does not mean zero I/O.
    pub pending_delivery: Option<Range<u64>>,
    /// Real reader completion, retained even if later sink completion failed.
    pub verified: Option<VerifiedRange>,
    /// Whether the original sink finish future was started. Its failure may
    /// leave uncertain flush state even when all chunks were fully delivered.
    pub finish_started: bool,
}

/// Original failure plus its bounded progress snapshot. Only a failed operation
/// allocates this report; no payload or per-block snapshot is retained here.
#[derive(Debug)]
pub struct Failure {
    /// Actual native, source, authentication, cache, sink or caller error.
    pub cause: Error,
    /// Actual selection, authentication and destination progress. Any constructed
    /// lookup has been physically closed before this failure is returned.
    pub report: Box<Report>,
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.cause.fmt(f)
    }
}
impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}
impl Report {
    fn new(content: Content, selection: Range<u64>) -> Self {
        Self {
            content,
            selection,
            authenticated: Progress::default(),
            delivered_bytes: 0,
            delivered_chunks: 0,
            pending_delivery: None,
            verified: None,
            finish_started: false,
        }
    }
    fn fail(self, cause: Error) -> Failure {
        Failure {
            cause,
            report: Box::new(self),
        }
    }
    fn complete(self, completion: Completion) -> ReadRange {
        ReadRange {
            directory_sync: None,
            content: self.content,
            selection: self.selection,
            completion,
            destination: match completion {
                Completion::Verified(_) => Destination::SinkCompleted,
                Completion::EmptySelection => Destination::Untouched,
            },
            authenticated: self.authenticated,
            delivered_bytes: self.delivered_bytes,
            delivered_chunks: self.delivered_chunks,
        }
    }
}

struct Writer<'output, W> {
    output: &'output mut W,
}
impl<W: AsyncWrite + Unpin> RangeSink for Writer<'_, W> {
    async fn chunk<'chunk>(&'chunk mut self, chunk: VerifiedChunk<'chunk>) -> Result<(), Error> {
        self.output
            .write_all(chunk.bytes())
            .await
            .map_err(Into::into)
    }
    async fn finish(&mut self) -> Result<(), Error> {
        self.output.flush().await.map_err(Into::into)
    }
}

impl Buffers {
    /// Retrieve only the selected tree and lend its authenticated plaintext with
    /// original absolute ranges. Reuses the existing native lookup and shared
    /// block/frontier buffers; it never reads a whole file and slices afterward.
    ///
    /// A nonempty file's empty selection checks the deadline without opening a
    /// connection or invoking the cache or sink, and returns no proof. Empty
    /// content selected as `0..0` instead authenticates its real root and completes
    /// the sink normally. Reversed or out-of-file endpoints are refused.
    /// Whole-file resource limits and nonzero lookup settings are still checked.
    ///
    /// Cache bytes remain untrusted until this original range reader accepts
    /// them. Authentication is counted before sink delivery; a sink error can
    /// retain a partial chunk and a verified prefix. Only successful finish
    /// returns `ReadRange`. The exact lookup is closed on return or future drop;
    /// dropping a sink future cannot prove that its output was untouched.
    /// Synchronous cache or sink work cannot be forcibly interrupted; the same
    /// hard deadline is checked before subsequent native/sink polls.
    pub async fn download_range_to(
        &mut self,
        request: DownloadRequest<&Request<'_>, Options>,
        sink: &mut impl RangeSink,
        cache: Option<&mut Repository>,
        control: impl FnMut(Progress) -> Control,
    ) -> Result<ReadRange, Failure> {
        let admitted = request.input.admit(request.source, request.options)?;
        self.download_range_admitted(admitted, sink, cache, control)
            .await
            .map(|(read, _)| read)
    }

    pub(crate) async fn download_range_admitted(
        &mut self,
        Admitted {
            selection,
            mut admission,
        }: Admitted<'_>,
        sink: &mut impl RangeSink,
        cache: Option<&mut Repository>,
        mut control: impl FnMut(Progress) -> Control,
    ) -> Result<(ReadRange, TimeLimit), Failure> {
        let content = selection.content();
        let mut report = selection.0.report();
        let preflight = (|| -> Result<(), Error> {
            self.prepare(content.size, admission.options.limits)?;
            admission.check()?;
            if control(report.authenticated) == Control::Cancel {
                return Err(Error::Cancelled(report.authenticated));
            }
            admission.check()
        })();
        if let Err(cause) = preflight {
            return Err(report.fail(cause));
        }
        if !selection.needs_authentication() {
            return Ok((report.complete(Completion::EmptySelection), admission.time));
        }
        let native_deadline = admission.time.native_deadline();
        let mut lookup = match Lookup::admitted(admission) {
            Ok(lookup) => lookup,
            Err(cause) => return Err(report.fail(cause)),
        };
        let inline = match lookup.prepare_inline(self, selection.input(), &mut control) {
            Ok(inline) => inline,
            Err(cause) => return Err(report.fail(cause)),
        };
        let mut reader = match RangeReader::new(content, selection.range(), &mut self.keys) {
            Ok(reader) => reader,
            Err(cause) => return Err(report.fail(cause.into())),
        };
        let mut cache = cache;
        let mut window = super::window::Window::default();
        let result = async {
            while let Some(request) = reader.next() {
                lookup.during(std::future::ready(())).await?;
                if control(report.authenticated) == Control::Cancel {
                    return Err(Error::Cancelled(report.authenticated));
                }
                let cached = if inline.is_none()
                    && let Some(store) = cache.as_deref_mut()
                {
                    match store.read_block(request, &mut self.block) {
                        Ok(length) => Some(length),
                        Err(crate::Error::Io(error))
                            if error.kind() == std::io::ErrorKind::NotFound =>
                        {
                            None
                        }
                        Err(error) => return Err(error.into()),
                    }
                } else {
                    None
                };
                let buffered = inline.is_none()
                    && cache.is_none()
                    && window.select(&mut lookup, request, reader.ready_leaves())?;
                if buffered {
                    super::controlled(
                        window.fetch(&mut lookup),
                        report.authenticated,
                        &mut control,
                    )
                    .await?;
                } else if inline.is_none() && cached.is_none() {
                    lookup
                        .fetch_controlled(request, report.authenticated, &mut control)
                        .await?;
                }
                lookup.during(std::future::ready(())).await?;
                if control(report.authenticated) == Control::Cancel {
                    return Err(Error::Cancelled(report.authenticated));
                }
                let (length, chunk, new) = if let Some(length) = cached {
                    let bytes = self
                        .block
                        .get_mut(..length)
                        .ok_or(ProtocolError::Malformed)?;
                    (length, reader.open_next_in_place(bytes)?, None)
                } else {
                    let block = if let Some(blocks) = inline.as_ref() {
                        HashedCiphertext::new(blocks.bytes(request)?)
                    } else if buffered {
                        window.block()?
                    } else {
                        lookup.block()?
                    };
                    (
                        block.bytes().len(),
                        reader.open_next_hashed(&block, &mut self.block)?,
                        Some(block),
                    )
                };
                // Retain authentication facts before a later cache or sink
                // failure. Cache storage cannot revoke this reader's receipt.
                report.authenticated.blocks += 1;
                report.authenticated.encoded_bytes += length as u128;
                report.verified = reader.completion();
                if let Some(chunk) = chunk.as_ref() {
                    report.authenticated.plaintext_bytes += chunk.bytes().len() as u64;
                }
                if let Some(block) = new {
                    if native_deadline.is_some_and(|hard| Instant::now() >= hard) {
                        return Err(lookup.deadline());
                    }
                    if let Some(store) = cache.as_deref_mut() {
                        store.cache_hashed(&block)?;
                    }
                    if buffered {
                        if let Some(reply) = window.release()? {
                            lookup.recycle(reply);
                        }
                    } else if inline.is_none() {
                        lookup.release();
                    }
                }
                if let Some(chunk) = chunk {
                    let length = chunk.bytes().len() as u64;
                    lookup.during(std::future::ready(())).await?;
                    if control(report.authenticated) == Control::Cancel {
                        return Err(Error::Cancelled(report.authenticated));
                    }
                    report.pending_delivery = Some(chunk.range());
                    super::controlled(
                        lookup.during(sink.chunk(chunk)),
                        report.authenticated,
                        &mut control,
                    )
                    .await??;
                    report.pending_delivery = None;
                    report.delivered_bytes += length;
                    report.delivered_chunks += 1;
                }
            }
            let verified = reader.completion().ok_or(ProtocolError::NotReady)?;
            report.verified = Some(verified);
            lookup.during(std::future::ready(())).await?;
            if control(report.authenticated) == Control::Cancel {
                return Err(Error::Cancelled(report.authenticated));
            }
            report.finish_started = true;
            super::controlled(
                lookup.during(sink.finish()),
                report.authenticated,
                &mut control,
            )
            .await??;
            Ok(verified)
        }
        .await;
        // This original owner also covers cache-only work and sink waits. Do
        // not leave a live lookup behind after a destination error or cancel.
        match result {
            Ok(verified) => Ok((
                report.complete(Completion::Verified(verified)),
                lookup.finish(),
            )),
            Err(cause) => {
                lookup.close();
                Err(report.fail(cause))
            }
        }
    }

    /// Concatenate the selected plaintext at this writer's current cursor and
    /// flush once. This makes no absolute-offset, sparse-file, truncate, durable
    /// commit or whole-file claim. Use `download_range_to` for offset-aware sinks.
    /// Actual partial writes survive errors; `Failure::report` identifies a
    /// possibly partial original chunk separately from complete delivered chunks.
    pub async fn download_range(
        &mut self,
        request: DownloadRequest<&Request<'_>, Options>,
        output: &mut (impl AsyncWrite + Unpin),
        cache: Option<&mut Repository>,
        control: impl FnMut(Progress) -> Control,
    ) -> Result<ReadRange, Failure> {
        self.download_range_to(request, &mut Writer { output }, cache, control)
            .await
    }
}
