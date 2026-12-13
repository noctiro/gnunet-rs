//! One bounded receive cursor and its securely owned frame storage.
mod ahead;
mod backing;
mod complete;
mod layout;
#[cfg(test)]
mod tests;

pub use ahead::{BufferedReadStep, ReceiveAhead};
pub(super) use layout::CACHE_REUSE_BYTES;
pub use layout::{ReceiveLayout, ReceiveStorage};

use super::{MAX_MESSAGE_SIZE, ReadStep};
use crate::connection::Connection;
use backing::{Backing, Body};
use complete::Complete;
use gnunet_types::Error;
use gnunet_wire::official::{HEADER_LEN, MessageHeader};
use std::{
    fmt, io,
    ops::RangeInclusive,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use zeroize::{Zeroize, Zeroizing};

const HEADER_BYTES: u16 = HEADER_LEN as u16;

#[derive(Clone, Copy)]
enum Phase {
    Header(u16),
    Body { size: u16, used: u16, body: Body },
    Ready(Complete),
    Eof { used: u16, size: u16 },
    Ended { used: u16, size: u16 },
}

impl Phase {
    fn extent(self) -> (u16, u16) {
        match self {
            Self::Header(used) => (used, HEADER_BYTES),
            Self::Body { used, size, .. }
            | Self::Eof { used, size }
            | Self::Ended { used, size } => (used, size),
            Self::Ready(frame) => (frame.size(), frame.size()),
        }
    }
}

/// A failure while receiving an original frame.
#[derive(Debug)]
pub enum FrameReadError {
    /// Declared length is smaller than the minimum for this reader.
    MalformedLength,
    /// Declared length exceeds the configured frame bound.
    FrameLimit,
    /// Unable to allocate bounded storage for the validated frame.
    Allocation,
    /// The stream ended with an incomplete header or body.
    Truncated,
    /// A native read failed. An interrupted read leaves the cursor live.
    Io(io::Error),
}

impl fmt::Display for FrameReadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedLength => f.write_str("invalid official frame length"),
            Self::FrameLimit => f.write_str("official frame exceeds the receive limit"),
            Self::Allocation => f.write_str("unable to allocate frame storage"),
            Self::Truncated => f.write_str("incomplete frame at end of stream"),
            Self::Io(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for FrameReadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}

impl From<FrameReadError> for io::Error {
    fn from(error: FrameReadError) -> Self {
        match error {
            FrameReadError::MalformedLength | FrameReadError::FrameLimit => {
                io::ErrorKind::InvalidData.into()
            }
            FrameReadError::Allocation => io::ErrorKind::OutOfMemory.into(),
            FrameReadError::Truncated => io::ErrorKind::UnexpectedEof.into(),
            FrameReadError::Io(error) => error,
        }
    }
}

/// Checked frame and read extents for an original byte stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReadBounds {
    minimum: u16,
    maximum: u16,
    slice: u16,
}

impl ReadBounds {
    /// Reject lengths outside the wire range, an empty range or a zero read slice.
    pub fn new(lengths: RangeInclusive<usize>, io_slice_bytes: usize) -> Result<Self, Error> {
        let (minimum, maximum) = lengths.into_inner();
        if !(HEADER_LEN..=MAX_MESSAGE_SIZE).contains(&maximum)
            || !(HEADER_LEN..=maximum).contains(&minimum)
            || io_slice_bytes == 0
        {
            return Err(Error::Capacity);
        }
        Ok(Self {
            minimum: minimum as u16,
            maximum: maximum as u16,
            slice: io_slice_bytes.min(maximum) as u16,
        })
    }

    /// Start reading the original stream without allocating body storage.
    pub fn bind<R: AsyncRead + Unpin>(self, source: R) -> FrameReader<R> {
        self.bind_with_storage(source, ReceiveStorage::Reuse)
    }

    pub(super) fn bind_with_storage<R: AsyncRead + Unpin>(
        self,
        source: R,
        storage: ReceiveStorage,
    ) -> FrameReader<R> {
        FrameReader::with_bounds(source, self, storage)
    }
}

/// Own an original byte stream and its receive cursor while the caller manages writes.
///
/// Header validation precedes body allocation; an idle read releases large buffers.
pub struct FrameReader<R = Connection> {
    source: R,
    header: Zeroizing<[u8; HEADER_LEN]>,
    backing: Backing,
    storage: ReceiveStorage,
    phase: Phase,
    bounds: ReadBounds,
}

impl<R: AsyncRead + Unpin> fmt::Debug for FrameReader<R> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameReader")
            .field("used", &self.used())
            .field("bounds", &self.bounds)
            .finish_non_exhaustive()
    }
}

impl FrameReader {
    /// Validate the frame and native read bounds without allocating frame storage.
    pub fn new(
        connection: Connection,
        frame_bytes: usize,
        io_slice_bytes: usize,
    ) -> Result<Self, Error> {
        Ok(ReadBounds::new(HEADER_LEN..=frame_bytes, io_slice_bytes)?.bind(connection))
    }

    /// Borrow the original connection for native readiness and output.
    #[must_use]
    pub fn connection(&self) -> &Connection {
        &self.source
    }

    /// Poll one native write on this connection without touching receive state.
    /// The caller owns any outgoing byte cursor and interprets write progress.
    pub fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.source).poll_write(cx, bytes)
    }

    /// Poll a native write over the original slices without touching receive state.
    /// The caller advances its outgoing cursor by the returned byte count.
    pub fn poll_write_vectored(
        &mut self,
        cx: &mut Context<'_>,
        bytes: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.source).poll_write_vectored(cx, bytes)
    }

    pub(super) fn connection_mut(&mut self) -> &mut Connection {
        &mut self.source
    }

    /// Discard the receive cursor and transfer the original native connection.
    /// A partial frame does not become a new frame boundary.
    #[must_use]
    pub fn into_connection(self) -> Connection {
        self.source
    }
}

impl<R: AsyncRead + Unpin> FrameReader<R> {
    fn with_bounds(source: R, bounds: ReadBounds, storage: ReceiveStorage) -> Self {
        Self {
            source,
            header: Zeroizing::new([0; HEADER_LEN]),
            backing: Backing::default(),
            storage,
            phase: Phase::Header(0),
            bounds,
        }
    }

    /// Heap bytes retained by the current frame and its reusable storage.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.backing.retained_bytes()
    }

    pub(super) fn frame_limit(&self) -> usize {
        usize::from(self.bounds.maximum)
    }

    /// Original bytes read for the current complete or partial frame. Terminal
    /// input preserves this count after discarding its storage.
    #[must_use]
    pub fn used(&self) -> usize {
        usize::from(self.phase.extent().0)
    }

    /// Observed bytes and expected extent of the current frame, if one started.
    /// Until the header has been accepted, the expected extent is the header width.
    #[must_use]
    pub fn progress(&self) -> Option<(usize, usize)> {
        let (used, target) = self.phase.extent();
        (used != 0).then_some((usize::from(used), usize::from(target)))
    }

    /// Whether the cursor can read native input on its original connection.
    #[must_use]
    pub fn is_reading(&self) -> bool {
        matches!(self.phase, Phase::Header(_) | Phase::Body { .. })
    }

    /// Release large cached allocations at an empty frame boundary.
    /// A partial or complete frame retains its original storage.
    pub fn trim_idle(&mut self) {
        if matches!(self.phase, Phase::Header(0)) {
            self.backing.trim_idle();
        }
    }

    /// Poll at most one read without advancing beyond the current frame.
    ///
    /// A complete frame or terminal failure stops further reads. EOF remains
    /// observable. After Interrupted, the caller may retry the original cursor.
    pub fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<Result<ReadStep, FrameReadError>> {
        self.poll_read_bounded(cx, || Ok(usize::MAX))
    }

    /// Poll one read, consulting the enclosing owner's total receive allocation
    /// allowance only when a validated header requires new storage. The limit
    /// includes the current receive allocations and is capped by the frame
    /// limit. An existing allocation is reused without consulting the owner.
    ///
    /// # Errors
    /// Native and framing errors are converted to the owner's error type.
    /// Refusal ends the cursor and releases its storage. The owner can
    /// reconcile actual capacity with [`Self::retained_bytes`] after each poll.
    pub fn poll_read_bounded<E: From<FrameReadError>>(
        &mut self,
        cx: &mut Context<'_>,
        storage_limit: impl FnOnce() -> Result<usize, E>,
    ) -> Poll<Result<ReadStep, E>> {
        let (used, size, input, body) = match self.phase {
            Phase::Header(used) => (used, HEADER_BYTES, &mut self.header[..], None),
            Phase::Body { size, used, body } => (
                used,
                size,
                self.backing.get_mut(body).bytes_mut(),
                Some(body),
            ),
            Phase::Eof { used: 0, .. } => return Poll::Ready(Ok(ReadStep::Eof)),
            Phase::Eof { .. } => return Poll::Ready(Err(FrameReadError::Truncated.into())),
            Phase::Ready(_) | Phase::Ended { .. } => return Poll::Pending,
        };
        let end = size.min(used.saturating_add(self.bounds.slice));
        let mut buf = ReadBuf::new(&mut input[usize::from(used)..usize::from(end)]);
        let bytes = match Pin::new(&mut self.source).poll_read(cx, &mut buf) {
            Poll::Pending => {
                self.trim_idle();
                return Poll::Pending;
            }
            Poll::Ready(Err(error)) => {
                return Poll::Ready(Err(self.read_error(error).into()));
            }
            Poll::Ready(Ok(())) => buf.filled().len(),
        };
        if bytes == 0 {
            return Poll::Ready(self.end_input().map_err(E::from));
        }

        // The read can only fill the offered suffix, through `end`.
        let used = used + bytes as u16;
        if let Some(body) = body {
            self.advance_body(size, used, body);
        } else {
            self.advance_header(used, storage_limit)?;
        }
        Poll::Ready(Ok(ReadStep::Progress {
            bytes,
            complete: matches!(self.phase, Phase::Ready(_)),
        }))
    }

    fn read_error(&mut self, error: io::Error) -> FrameReadError {
        if error.kind() != io::ErrorKind::Interrupted {
            let (used, size) = self.phase.extent();
            self.phase = Phase::Ended { used, size };
            self.discard_buffers();
        }
        FrameReadError::Io(error)
    }

    fn end_input(&mut self) -> Result<ReadStep, FrameReadError> {
        let (used, size) = self.phase.extent();
        self.phase = Phase::Eof { used, size };
        self.discard_buffers();
        if used != 0 {
            return Err(FrameReadError::Truncated);
        }
        Ok(ReadStep::Eof)
    }

    fn advance_header<E: From<FrameReadError>>(
        &mut self,
        used: u16,
        storage_limit: impl FnOnce() -> Result<usize, E>,
    ) -> Result<(), E> {
        self.phase = if used < HEADER_BYTES {
            Phase::Header(used)
        } else {
            match self.accept_header(storage_limit) {
                Ok(phase) => phase,
                Err(error) => {
                    self.phase = Phase::Ended {
                        used,
                        size: HEADER_BYTES,
                    };
                    self.discard_buffers();
                    return Err(error);
                }
            }
        };
        Ok(())
    }

    fn advance_body(&mut self, size: u16, used: u16, body: Body) {
        self.phase = if used == size {
            Phase::Ready(Complete::Body { size, body })
        } else {
            Phase::Body { size, used, body }
        };
    }

    fn feed<E: From<FrameReadError>>(
        &mut self,
        mut bytes: &[u8],
        storage_limit: impl FnOnce() -> Result<usize, E>,
    ) -> Result<usize, E> {
        let len = bytes.len();
        if let Phase::Header(used) = self.phase {
            let n = bytes.len().min(usize::from(HEADER_BYTES - used));
            let end = used + n as u16;
            self.header[usize::from(used)..usize::from(end)].copy_from_slice(&bytes[..n]);
            self.advance_header(end, storage_limit)?;
            bytes = &bytes[n..];
        }
        if let Phase::Body { size, used, body } = self.phase {
            let n = bytes.len().min(usize::from(size - used));
            if n != 0 {
                let body_bytes = self.backing.get_mut(body).bytes_mut();
                let start = usize::from(used);
                body_bytes[start..start + n].copy_from_slice(&bytes[..n]);
                self.advance_body(size, used + n as u16, body);
                bytes = &bytes[n..];
            }
        }
        Ok(len - bytes.len())
    }

    fn accept_header<E: From<FrameReadError>>(
        &mut self,
        storage_limit: impl FnOnce() -> Result<usize, E>,
    ) -> Result<Phase, E> {
        let header =
            MessageHeader::decode(&self.header[..]).map_err(|_| FrameReadError::MalformedLength)?;
        let size = header.size();
        let limit = self.frame_limit();
        if size < usize::from(self.bounds.minimum) {
            return Err(FrameReadError::MalformedLength.into());
        }
        if size > limit {
            return Err(FrameReadError::FrameLimit.into());
        }
        if size == HEADER_LEN {
            return Ok(Phase::Ready(Complete::Header));
        }
        let (body, headroom) = if let Some(headroom) = self.storage.headroom(header, limit) {
            (Body::Transferable, headroom)
        } else {
            (Body::Cached, 0)
        };
        let buffer = self
            .backing
            .prepare(body, size, headroom, limit, storage_limit)?;
        buffer[..HEADER_LEN].copy_from_slice(&self.header[..]);
        self.header.zeroize();
        Ok(Phase::Body {
            size: size as u16,
            used: HEADER_BYTES,
            body,
        })
    }

    fn discard_buffers(&mut self) {
        self.header.zeroize();
        self.backing = Backing::default();
    }

    #[cfg(test)]
    pub(super) fn is_erased(&self) -> bool {
        self.header.iter().all(|&b| b == 0) && self.backing.is_erased()
    }
}
