//! Streaming authenticated file transfer through official local FS services.
//!
//! These operations consume the real service protocols. Success establishes
//! whole-file or selected-range authentication, or actual local store acknowledgements; it does
//! not establish remote replication or indefinite network availability.
mod directory;
mod lookup;
use lookup::Lookup;
pub(crate) mod inline;
pub(crate) mod retained;
mod window;
pub(crate) type TimeLimit = crate::time_limit::TimeLimit<Error>;
pub mod probe;
#[cfg(feature = "network")]
pub(crate) mod publish;
pub mod range;
pub mod tree_download;
#[cfg(feature = "network")]
pub mod tree_publish;
#[cfg(feature = "network")]
pub mod ublock;
#[cfg(all(feature = "network", feature = "extraction"))]
pub mod unindex;
use crate::{BlockSource, Buffers, Control, Limits, Progress, ReadFile, Repository};
use gnunet_client_host::EndpointSource;
use gnunet_fs::{
    Content, Location,
    content::{BlockKey, FileReader, HashedCiphertext, NodeRef, VerifiedChunk},
};
use gnunet_types::{AbsoluteTime, Error as ProtocolError};
pub use inline::DownloadContent;
#[cfg(feature = "network")]
pub use publish::{
    BlockOptions, IndexPublishCause, IndexPublishError, IndexRegistration, IndexedFile,
    PublishOptions, RegistrationFailure, StoreFailure, StoredFile,
};
use std::{fmt, future::Future, io, num::NonZeroU32};
use tokio::io::{AsyncWrite, AsyncWriteExt};

/// Transfer failure; an output writer can retain an authenticated prefix.
#[derive(Debug)]
pub enum Error {
    /// Original filesystem, resource or source error.
    Local(crate::Error),
    /// Actual CLIENT configuration or socket/port refusal.
    Client(gnunet_client_host::ConnectError),
    /// Original protocol, authentication or clock-regression refusal.
    Protocol(ProtocolError),
    /// The original operation deadline elapsed. Preserve the first connection
    /// loss too, if reconnect attempts preceded the deadline.
    Deadline {
        /// First actual connection/read/write error during this operation.
        first_io: Option<io::Error>,
    },
    /// Caller stopped between blocks or during a pending source/destination
    /// operation. Progress excludes a possibly partial chunk or unfinished flush.
    Cancelled(Progress),
    /// Original DATASTORE result/uncertainty and its retained actual reply.
    #[cfg(feature = "network")]
    Store(Box<StoreFailure>),
}
impl crate::time_limit::Failure for Error {
    fn expired() -> Self {
        Self::Deadline { first_io: None }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Local(error) => error.fmt(f),
            Self::Client(error) => error.fmt(f),
            Self::Protocol(error) => write!(f, "FS transfer: {error}"),
            Self::Deadline {
                first_io: Some(error),
            } => {
                write!(f, "FS transfer deadline after connection loss: {error}")
            }
            Self::Deadline { first_io: None } => f.write_str("FS transfer deadline"),
            Self::Cancelled(_) => f.write_str("FS transfer cancelled"),
            #[cfg(feature = "network")]
            Self::Store(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Local(error) => Some(error),
            Self::Client(error) => Some(error),
            Self::Protocol(error) => Some(error),
            Self::Deadline {
                first_io: Some(error),
            } => Some(error),
            Self::Deadline { first_io: None } | Self::Cancelled(_) => None,
            #[cfg(feature = "network")]
            Self::Store(error) => Some(error.as_ref()),
        }
    }
}
impl From<crate::Error> for Error {
    fn from(error: crate::Error) -> Self {
        Self::Local(error)
    }
}
impl From<ProtocolError> for Error {
    fn from(error: ProtocolError) -> Self {
        Self::Protocol(error)
    }
}
impl From<gnunet_client_host::ConnectError> for Error {
    fn from(error: gnunet_client_host::ConnectError) -> Self {
        Self::Client(error)
    }
}
impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Local(crate::Error::Io(error))
    }
}

/// A checked content identity, optionally carrying its verified placement.
#[derive(Clone, Copy)]
pub(crate) enum FetchTarget {
    Content(Content),
    Location(Location),
}
impl FetchTarget {
    pub(crate) const fn content(self) -> Content {
        match self {
            Self::Content(content) => content,
            Self::Location(location) => location.content(),
        }
    }

    pub(crate) const fn location(self) -> Option<Location> {
        match self {
            Self::Content(_) => None,
            Self::Location(location) => Some(location),
        }
    }

    pub(crate) fn peer(self) -> [u8; 32] {
        self.location()
            .map_or([0; 32], |loc| *loc.peer().as_bytes())
    }
}

/// Original FS endpoint, selected content, and policy for one retrieval.
/// Each operation selects the input and policy types it can accept.
pub struct DownloadRequest<Input, Policy = DownloadOptions> {
    pub(crate) source: EndpointSource,
    pub(crate) input: Input,
    pub(crate) options: Policy,
}

impl<Input, Policy> DownloadRequest<Input, Policy> {
    /// Bind the original endpoint, input and options without opening a connection.
    #[must_use]
    pub const fn new(source: EndpointSource, input: Input, options: Policy) -> Self {
        Self {
            source,
            input,
            options,
        }
    }
}

/// File lookup policy. D/I expiry does not invalidate authenticated content.
#[derive(Clone, Copy, Debug)]
pub struct DownloadOptions {
    /// Maximum file and encoded-tree work admitted before buffer growth.
    pub limits: Limits,
    /// One absolute target in the endpoint clock, shared across every block and
    /// reconnect. [`AbsoluteTime::NEVER`] leaves lifetime to cancellation and any
    /// enclosing native deadline.
    pub deadline: AbsoluteTime,
    /// Optional enclosing operation's native stop target. Admission uses the
    /// earlier of this target and the allowance derived from `deadline`.
    /// This process-local bound is never serialized or sent on the wire.
    pub native_deadline: Option<tokio::time::Instant>,
    /// Official search anonymity value.
    pub anonymity: u32,
    /// Signed LOC placement peer, or all zeroes for ordinary CHK discovery.
    pub target: [u8; 32],
    /// Restrict lookup to the service's own datastore.
    pub local_only: bool,
    /// Additional bound on queries admitted to one dedicated MQ before rotation.
    /// Official services normally release completed D/I searches themselves;
    /// rotation also clears pending/late input. There is no per-search cancel
    /// frame. Must be nonzero.
    pub queries_per_connection: u32,
    /// Maximum outstanding request count within one authenticated sibling group.
    /// The native MQ query budget and bounded reorder storage also apply.
    pub request_parallelism: NonZeroU32,
    /// Maximum physical bytes offered in one read/write step, nonzero.
    pub io_slice_bytes: usize,
}
impl DownloadOptions {
    /// Ordinary anonymous CHK discovery with bounded connection reuse.
    #[must_use]
    pub fn new(deadline: AbsoluteTime) -> Self {
        Self {
            limits: Limits::default(),
            deadline,
            native_deadline: None,
            anonymity: 1,
            target: [0; 32],
            local_only: false,
            queries_per_connection: 32,
            request_parallelism: NonZeroU32::MIN.saturating_add(15),
            io_slice_bytes: usize::from(u16::MAX),
        }
    }
    /// Use the peer from an already signature-verified LOC. This does not claim
    /// present reachability or retention; current LOC validity is caller policy.
    #[must_use]
    pub fn location(location: Location, deadline: AbsoluteTime) -> Self {
        Self {
            target: *location.peer().as_bytes(),
            ..Self::new(deadline)
        }
    }

    pub(crate) fn validate(self) -> Result<(), ProtocolError> {
        if self.queries_per_connection == 0 || self.io_slice_bytes == 0 {
            return Err(ProtocolError::InvalidInput);
        }
        Ok(())
    }

    pub(crate) fn admit(self, source: EndpointSource) -> Result<DownloadAdmission, Error> {
        self.validate()?;
        let time = TimeLimit::new(source.clock(), self.deadline, self.native_deadline)?;
        Ok(DownloadAdmission {
            source,
            options: self,
            time,
        })
    }
}

pub(crate) struct DownloadAdmission {
    source: EndpointSource,
    options: DownloadOptions,
    time: TimeLimit,
}
impl DownloadAdmission {
    pub(crate) fn check(&mut self) -> Result<(), Error> {
        self.time.check()
    }
}

// Retain exactly one original operation future, including any partial native
// cursor. Control observation has its own timer and does not depend on source
// readiness or renew the operation's existing logical/native deadlines.
async fn controlled<T>(
    operation: impl Future<Output = Result<T, Error>>,
    progress: Progress,
    control: &mut impl FnMut(Progress) -> Control,
) -> Result<T, Error> {
    use crate::time_limit::control::{Observation, Priority, observe};

    // Once stop is observed, never offer another physical suffix or flush.
    match observe(operation, Some(Priority::Cancellation), || {
        control(progress) == Control::Cancel
    })
    .await
    {
        Observation::Completed(result) => result,
        Observation::Cancelled => Err(Error::Cancelled(progress)),
    }
}

// Shared authenticated transfer, extracted from the original Buffers::download.
// Lookup remains the sole owner of MQ, reconnect, query and deadline semantics.
struct Download<'buffers, 'cache> {
    reader: FileReader<'buffers>,
    block: &'buffers mut [u8],
    lookup: Lookup,
    window: window::Window,
    cache: Option<&'cache mut Repository>,
    inline: Option<inline::EncodedBlocks>,
    progress: Progress,
}
struct LocalNode {
    length: usize,
    already_written: bool,
}
trait DownloadSink {
    fn retains_nodes(&self) -> bool {
        false
    }
    async fn local_node(
        &mut self,
        _node: NodeRef,
        _block: &mut [u8],
    ) -> Result<Option<LocalNode>, Error> {
        Ok(None)
    }
    async fn index(&mut self, _node: NodeRef, _plaintext: &[u8]) -> Result<(), Error> {
        Ok(())
    }
    async fn chunk(&mut self, chunk: VerifiedChunk<'_>, reused: bool) -> Result<(), Error>;
    async fn finish(&mut self) -> Result<(), Error>;
}
impl<'buffers, 'cache> Download<'buffers, 'cache> {
    fn with_lookup(
        lookup: Lookup,
        content: Content,
        cache: Option<&'cache mut Repository>,
        keys: &'buffers mut [BlockKey],
        block: &'buffers mut [u8],
    ) -> Result<Self, Error> {
        Ok(Self {
            lookup,
            window: window::Window::default(),
            reader: FileReader::new(content, keys)?,
            block,
            cache,
            inline: None,
            progress: Progress::default(),
        })
    }
    async fn run(
        &mut self,
        sink: &mut impl DownloadSink,
        mut control: impl FnMut(Progress) -> Control,
    ) -> Result<ReadFile, Error> {
        while let Some(request) = self.reader.next() {
            self.lookup.during(std::future::ready(())).await?;
            if control(self.progress) == Control::Cancel {
                return Err(Error::Cancelled(self.progress));
            }
            let local = if sink.retains_nodes() && !self.window.has_pending() {
                controlled(
                    self.lookup.during(sink.local_node(request, self.block)),
                    self.progress,
                    &mut control,
                )
                .await??
            } else {
                None
            };
            let reused = local.as_ref().is_some_and(|node| node.already_written);
            let cached = if let Some(local) = local {
                Some(local.length)
            } else if self.inline.is_none()
                && let Some(store) = self.cache.as_deref_mut()
            {
                match store.read_block(request, self.block) {
                    Ok(length) => Some(length),
                    Err(crate::Error::Io(error)) if error.kind() == io::ErrorKind::NotFound => None,
                    Err(error) => return Err(error.into()),
                }
            } else {
                None
            };
            let (length, chunk) = if let Some(length) = cached {
                let bytes = self
                    .block
                    .get_mut(..length)
                    .ok_or(ProtocolError::Malformed)?;
                (length, self.reader.open_next_in_place(bytes)?)
            } else if let Some(blocks) = self.inline.as_ref() {
                let block = HashedCiphertext::new(blocks.bytes(request)?);
                let chunk = self.reader.open_next_hashed(&block, self.block)?;
                if let Some(store) = self.cache.as_deref_mut() {
                    store.cache_hashed(&block)?;
                }
                (block.bytes().len(), chunk)
            } else {
                let buffered = self.cache.is_none()
                    && self
                        .window
                        .select(&mut self.lookup, request, self.reader.ready_leaves())?;
                if buffered {
                    controlled(
                        self.window.fetch(&mut self.lookup),
                        self.progress,
                        &mut control,
                    )
                    .await?;
                } else {
                    self.lookup
                        .fetch_controlled(request, self.progress, &mut control)
                        .await?;
                }
                if control(self.progress) == Control::Cancel {
                    return Err(Error::Cancelled(self.progress));
                }
                let block = if buffered {
                    self.window.block()?
                } else {
                    self.lookup.block()?
                };
                let chunk = self.reader.open_next_hashed(&block, self.block)?;
                if let Some(store) = self.cache.as_deref_mut() {
                    store.cache_hashed(&block)?;
                }
                let length = block.bytes().len();
                if buffered {
                    if let Some(reply) = self.window.release()? {
                        self.lookup.recycle(reply);
                    }
                } else {
                    self.lookup.release();
                }
                (length, chunk)
            };
            if let Some(chunk) = chunk {
                if control(self.progress) == Control::Cancel {
                    return Err(Error::Cancelled(self.progress));
                }
                let length = chunk.bytes().len();
                controlled(
                    self.lookup.during(sink.chunk(chunk, reused)),
                    self.progress,
                    &mut control,
                )
                .await??;
                self.progress.plaintext_bytes += length as u64;
            } else if !reused && sink.retains_nodes() {
                let plaintext = self
                    .block
                    .get(..request.node().plaintext_bytes())
                    .ok_or(ProtocolError::Malformed)?;
                controlled(
                    self.lookup.during(sink.index(request, plaintext)),
                    self.progress,
                    &mut control,
                )
                .await??;
            }
            self.progress.blocks += 1;
            self.progress.encoded_bytes += length as u128;
        }
        if control(self.progress) == Control::Cancel {
            return Err(Error::Cancelled(self.progress));
        }
        controlled(
            self.lookup.during(sink.finish()),
            self.progress,
            &mut control,
        )
        .await??;
        Ok(ReadFile {
            directory_sync: None,
            verified: self.reader.completion().ok_or(ProtocolError::NotReady)?,
            progress: self.progress,
        })
    }
}
struct Writer<'output, W> {
    output: &'output mut W,
}
impl<W: AsyncWrite + Unpin> DownloadSink for Writer<'_, W> {
    async fn chunk(&mut self, chunk: VerifiedChunk<'_>, _reused: bool) -> Result<(), Error> {
        self.output.write_all(chunk.bytes()).await?;
        Ok(())
    }
    async fn finish(&mut self) -> Result<(), Error> {
        self.output.flush().await?;
        Ok(())
    }
}

impl Buffers {
    /// Download every real D/I block, authenticate its root-bound tree and stream
    /// plaintext to an async writer. An optional local cache is read first and
    /// populated only after full block authentication. Corrupt cache is refused.
    ///
    /// Dropping this whole future cancels the transfer and closes its dedicated
    /// MQ; the writer keeps any authenticated prefix. Each `write_all` retains
    /// its cursor across ordinary awaits. Only a full authenticated tree plus a
    /// successful writer flush returns ReadFile; flush is not a durability claim.
    /// Caller control is observed while source, destination write or flush
    /// futures are pending. Cancellation can leave a partially written chunk
    /// or an unfinished flush; completed Progress is not a rollback receipt.
    /// A bounded FULL_DATA hint is tried before any query. A mismatched hint
    /// falls back to the original lookup.
    pub async fn download<'hint>(
        &mut self,
        request: DownloadRequest<impl Into<DownloadContent<'hint>>>,
        output: &mut (impl AsyncWrite + Unpin),
        cache: Option<&mut Repository>,
        control: impl FnMut(Progress) -> Control,
    ) -> Result<ReadFile, Error> {
        let DownloadRequest {
            source,
            input,
            options,
        } = request;
        let input = input.into();
        let admission = options.admit(source)?;
        self.prepare(input.content().size, options.limits)?;
        self.download_prepared(input, output, cache, admission, control)
            .await
            .map(|(read, _)| read)
    }

    pub(crate) async fn download_prepared(
        &mut self,
        input: DownloadContent<'_>,
        output: &mut (impl AsyncWrite + Unpin),
        cache: Option<&mut Repository>,
        mut admission: DownloadAdmission,
        mut control: impl FnMut(Progress) -> Control,
    ) -> Result<(ReadFile, TimeLimit), Error> {
        let content = input.content();
        admission.check()?;
        let mut lookup = Lookup::admitted(admission)?;
        let inline = lookup.prepare_inline(self, input, &mut control)?;
        let mut download =
            Download::with_lookup(lookup, content, cache, &mut self.keys, &mut self.block)?;
        download.inline = inline;
        let read = download.run(&mut Writer { output }, control).await?;
        Ok((read, download.lookup.finish()))
    }
}
