//! One bounded receive cursor and its securely owned frame storage.
mod ahead;

pub use ahead::{BufferedReadStep, ReceiveAhead};

use super::{IDLE_REUSE_BYTES, MAX_MESSAGE_SIZE, ReadStep};
use crate::connection::Connection;
use gnunet_types::Error;
use gnunet_wire::official::{FrameInput, HEADER_LEN, MessageHeader, MessageType, OwnedFrame};
use std::{
    fmt, io, mem,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, ReadBuf};
use zeroize::{Zeroize, Zeroizing};

const HEADER_BYTES: u16 = HEADER_LEN as u16;

/// Wire header selection and layout for transferring a large receive buffer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiveLayout {
    /// Complete frame type selected from the validated header.
    pub message_type: MessageType,
    /// Bytes reserved before the wire frame, within the total RX bound.
    pub headroom: usize,
}

/// How the receive cursor stores completed input.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[non_exhaustive]
pub enum ReceiveStorage {
    /// Reuse one bounded buffer between bodies.
    #[default]
    Reuse,
    /// Cache small bodies and allocate large bodies separately so they can be
    /// moved to an admitted consumer. Combined RX capacity stays bounded.
    TransferLarge,
    /// Transfer selected large frame types when their layouts fit the RX bound.
    TransferSelected(&'static [ReceiveLayout]),
}

impl ReceiveStorage {
    fn headroom(self, header: MessageHeader, limit: usize) -> Option<u16> {
        if header.size() <= IDLE_REUSE_BYTES {
            return None;
        }
        match self {
            Self::TransferLarge => Some(0),
            Self::TransferSelected(layouts) => {
                let layout = layouts
                    .iter()
                    .find(|layout| layout.message_type == header.message_type())?;
                if layout.headroom > limit.checked_sub(header.size())? {
                    return None;
                }
                u16::try_from(layout.headroom).ok()
            }
            Self::Reuse => None,
        }
    }
}

#[derive(Clone, Copy)]
enum Body {
    Cached,
    Transferable { headroom: u16 },
}

#[derive(Clone, Copy)]
enum Phase {
    Header(u16),
    Body { size: u16, used: u16, body: Body },
    Ready { size: u16, body: Body },
    Eof(u16),
    Ended(u16),
}

impl Phase {
    fn used(self) -> u16 {
        match self {
            Self::Header(used)
            | Self::Body { used, .. }
            | Self::Ready { size: used, .. }
            | Self::Eof(used)
            | Self::Ended(used) => used,
        }
    }
}

struct Transfer<'a> {
    phase: &'a mut Phase,
    buffer: &'a mut Zeroizing<Vec<u8>>,
}

impl Drop for Transfer<'_> {
    fn drop(&mut self) {
        // A detached ready buffer advances even if its consumer unwinds.
        if self.buffer.is_empty() {
            *self.phase = Phase::Header(0);
        }
    }
}

/// A failure while receiving an original frame.
#[derive(Debug)]
pub enum FrameReadError {
    /// Declared length is smaller than the wire header.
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

pub(super) fn validate_read_limits(frame_bytes: usize, io_slice_bytes: usize) -> Result<(), Error> {
    if !(HEADER_LEN..=MAX_MESSAGE_SIZE).contains(&frame_bytes) || io_slice_bytes == 0 {
        return Err(Error::Capacity);
    }
    Ok(())
}

/// Own an original stream and its receive cursor while the caller manages writes.
///
/// Header validation precedes body allocation; an idle read releases large buffers.
pub struct FrameReader {
    connection: Connection,
    header: Zeroizing<[u8; HEADER_LEN]>,
    body: Zeroizing<Vec<u8>>,
    large: Zeroizing<Vec<u8>>,
    storage: ReceiveStorage,
    phase: Phase,
    frame_bytes: u16,
    io_slice_bytes: u16,
}

impl fmt::Debug for FrameReader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FrameReader")
            .field("used", &self.used())
            .field("frame_bytes", &self.frame_bytes)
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
        validate_read_limits(frame_bytes, io_slice_bytes)?;
        Ok(Self::with_valid_limits(
            connection,
            frame_bytes,
            io_slice_bytes,
            ReceiveStorage::Reuse,
        ))
    }

    pub(super) fn with_valid_limits(
        connection: Connection,
        frame_bytes: usize,
        io_slice_bytes: usize,
        storage: ReceiveStorage,
    ) -> Self {
        Self {
            connection,
            header: Zeroizing::new([0; HEADER_LEN]),
            body: Zeroizing::new(Vec::new()),
            large: Zeroizing::new(Vec::new()),
            storage,
            phase: Phase::Header(0),
            // The validated frame limit fits the wire length. Neither direct
            // reads nor read-ahead can offer a larger buffer than this limit.
            frame_bytes: frame_bytes as u16,
            io_slice_bytes: io_slice_bytes.min(frame_bytes) as u16,
        }
    }

    pub(super) fn capacity(&self) -> usize {
        self.body.capacity() + self.large.capacity()
    }

    /// Borrow the original connection for native readiness and output.
    #[must_use]
    pub fn connection(&self) -> &Connection {
        &self.connection
    }

    pub(super) fn connection_mut(&mut self) -> &mut Connection {
        &mut self.connection
    }

    /// Discard the receive cursor and transfer the original native connection.
    /// A partial frame does not become a new frame boundary.
    #[must_use]
    pub fn into_connection(self) -> Connection {
        self.connection
    }

    /// Original bytes retained for the current complete or partial frame.
    #[must_use]
    pub fn used(&self) -> usize {
        usize::from(self.phase.used())
    }

    /// Whether the cursor can read native input on its original connection.
    #[must_use]
    pub fn is_reading(&self) -> bool {
        matches!(self.phase, Phase::Header(_) | Phase::Body { .. })
    }

    /// Borrow the retained frame until the owner releases it.
    #[must_use]
    pub fn frame(&self) -> Option<&[u8]> {
        match self.phase {
            Phase::Ready {
                size: HEADER_BYTES, ..
            } => Some(&*self.header),
            Phase::Ready {
                size,
                body: Body::Transferable { headroom },
            } => {
                let start = usize::from(headroom);
                Some(&self.large[start..start + usize::from(size)])
            }
            Phase::Ready { size, .. } => Some(&self.body[..usize::from(size)]),
            _ => None,
        }
    }

    pub(super) fn frame_mut(&mut self) -> Option<&mut [u8]> {
        match self.phase {
            Phase::Ready {
                size: HEADER_BYTES, ..
            } => Some(&mut *self.header),
            Phase::Ready {
                size,
                body: Body::Transferable { headroom },
            } => {
                let start = usize::from(headroom);
                Some(&mut self.large[start..start + usize::from(size)])
            }
            Phase::Ready { size, .. } => Some(&mut self.body[..usize::from(size)]),
            _ => None,
        }
    }

    /// Wipe the complete frame and begin the next header. Partial input stays live.
    pub fn release(&mut self) -> bool {
        let Some(frame) = self.frame_mut() else {
            return false;
        };
        frame.zeroize();
        self.phase = Phase::Header(0);
        true
    }

    /// Visit and release the current complete frame, even if the visitor unwinds.
    /// Partial input remains in place and does not call the visitor.
    pub fn consume_frame<R>(&mut self, consume: impl FnOnce(&[u8]) -> R) -> Option<R> {
        self.consume_frame_mut(|frame| consume(frame))
    }

    pub(super) fn consume_frame_mut<R>(
        &mut self,
        consume: impl FnOnce(&mut [u8]) -> R,
    ) -> Option<R> {
        struct Release<'a>(&'a mut FrameReader);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                self.0.release();
            }
        }

        let ready = Release(self);
        ready.0.frame_mut().map(consume)
    }

    /// Release large cached allocations at an empty frame boundary.
    /// A partial or complete frame retains its original storage.
    pub fn trim_idle(&mut self) {
        if matches!(self.phase, Phase::Header(0)) {
            if self.body.capacity() > IDLE_REUSE_BYTES {
                self.drop_body();
            }
            if self.large.capacity() != 0 {
                self.drop_large();
            }
        }
    }

    /// Move out a completed frame backed by the cached body buffer. The
    /// returned owner keeps its original allocation and erase-on-drop policy.
    /// A partial, header-only, or separately allocated frame stays in place.
    #[must_use]
    pub fn take_cached_frame(&mut self) -> Option<OwnedFrame> {
        let Phase::Ready {
            size,
            body: Body::Cached,
        } = self.phase
        else {
            return None;
        };
        if size == HEADER_BYTES {
            return None;
        }
        let mut bytes = mem::take(&mut self.body);
        bytes.truncate(usize::from(size));
        self.phase = Phase::Header(0);
        Some(OwnedFrame::from_zeroizing(bytes))
    }

    pub(super) fn with_frame_input<R>(
        &mut self,
        use_frame: impl FnOnce(FrameInput<'_>) -> R,
    ) -> Option<R> {
        if let Phase::Ready {
            body: Body::Transferable { headroom },
            ..
        } = self.phase
        {
            let transfer = Transfer {
                phase: &mut self.phase,
                buffer: &mut self.large,
            };
            return Some(use_frame(FrameInput::transferable(
                transfer.buffer,
                usize::from(headroom),
            )?));
        }
        Some(use_frame(self.frame()?.into()))
    }

    /// Poll at most one read without advancing beyond the current frame.
    ///
    /// A complete frame or terminal failure stops further reads. EOF remains
    /// observable. After Interrupted, the caller may retry the original cursor.
    pub fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<Result<ReadStep, FrameReadError>> {
        let (used, size, input, body) = match self.phase {
            Phase::Header(used) => (used, HEADER_BYTES, &mut self.header[..], None),
            Phase::Body {
                size,
                used,
                body: body @ Body::Transferable { headroom },
            } => (
                used,
                size,
                &mut self.large[usize::from(headroom)..],
                Some(body),
            ),
            Phase::Body { size, used, body } => (used, size, &mut self.body[..], Some(body)),
            Phase::Eof(0) => return Poll::Ready(Ok(ReadStep::Eof)),
            Phase::Eof(_) => return Poll::Ready(Err(FrameReadError::Truncated)),
            Phase::Ready { .. } | Phase::Ended(_) => return Poll::Pending,
        };
        let end = size.min(used.saturating_add(self.io_slice_bytes));
        let mut buf = ReadBuf::new(&mut input[usize::from(used)..usize::from(end)]);
        let bytes = match Pin::new(&mut self.connection).poll_read(cx, &mut buf) {
            Poll::Pending => {
                self.trim_idle();
                return Poll::Pending;
            }
            Poll::Ready(Err(error)) => {
                return Poll::Ready(Err(self.read_error(error)));
            }
            Poll::Ready(Ok(())) => buf.filled().len(),
        };
        if bytes == 0 {
            return Poll::Ready(self.end_input());
        }

        // The read can only fill the offered suffix, through `end`.
        let used = used + bytes as u16;
        if let Some(body) = body {
            self.advance_body(size, used, body);
        } else {
            self.advance_header(used)?;
        }
        Poll::Ready(Ok(ReadStep::Progress {
            bytes,
            complete: matches!(self.phase, Phase::Ready { .. }),
        }))
    }

    fn read_error(&mut self, error: io::Error) -> FrameReadError {
        if error.kind() != io::ErrorKind::Interrupted {
            self.phase = Phase::Ended(self.phase.used());
        }
        FrameReadError::Io(error)
    }

    fn end_input(&mut self) -> Result<ReadStep, FrameReadError> {
        let used = self.phase.used();
        self.phase = Phase::Eof(used);
        if used != 0 {
            return Err(FrameReadError::Truncated);
        }
        self.drop_body();
        self.drop_large();
        Ok(ReadStep::Eof)
    }

    fn advance_header(&mut self, used: u16) -> Result<(), FrameReadError> {
        self.phase = if used < HEADER_BYTES {
            Phase::Header(used)
        } else {
            match self.accept_header() {
                Ok(phase) => phase,
                Err(error) => {
                    self.phase = Phase::Ended(used);
                    return Err(error);
                }
            }
        };
        Ok(())
    }

    fn advance_body(&mut self, size: u16, used: u16, body: Body) {
        self.phase = if used == size {
            Phase::Ready { size, body }
        } else {
            Phase::Body { size, used, body }
        };
    }

    fn feed(&mut self, mut bytes: &[u8]) -> Result<usize, FrameReadError> {
        let len = bytes.len();
        if let Phase::Header(used) = self.phase {
            let n = bytes.len().min(usize::from(HEADER_BYTES - used));
            let end = used + n as u16;
            self.header[usize::from(used)..usize::from(end)].copy_from_slice(&bytes[..n]);
            self.advance_header(end)?;
            bytes = &bytes[n..];
        }
        if let Phase::Body { size, used, body } = self.phase {
            let n = bytes.len().min(usize::from(size - used));
            if n != 0 {
                let offset = match body {
                    Body::Cached => 0,
                    Body::Transferable { headroom } => usize::from(headroom),
                };
                let body_bytes = match body {
                    Body::Cached => &mut self.body,
                    Body::Transferable { .. } => &mut self.large,
                };
                let start = offset + usize::from(used);
                body_bytes[start..start + n].copy_from_slice(&bytes[..n]);
                self.advance_body(size, used + n as u16, body);
                bytes = &bytes[n..];
            }
        }
        Ok(len - bytes.len())
    }

    fn accept_header(&mut self) -> Result<Phase, FrameReadError> {
        let header =
            MessageHeader::decode(&self.header[..]).map_err(|_| FrameReadError::MalformedLength)?;
        let size = header.size();
        let limit = usize::from(self.frame_bytes);
        if size > limit {
            return Err(FrameReadError::FrameLimit);
        }
        if size == HEADER_LEN {
            return Ok(Phase::Ready {
                size: HEADER_BYTES,
                body: Body::Cached,
            });
        }
        let body = if let Some(headroom) = self.storage.headroom(header, limit) {
            let start = usize::from(headroom);
            let total = start + size;
            self.allocate_large(total)?;
            self.large.resize(total, 0);
            self.large[start..start + HEADER_LEN].copy_from_slice(&self.header[..]);
            Body::Transferable { headroom }
        } else {
            self.reserve_cached_body(size)?;
            if self.body.len() < size {
                self.body.resize(size, 0);
            }
            self.body[..HEADER_LEN].copy_from_slice(&self.header[..]);
            Body::Cached
        };
        self.header.zeroize();
        Ok(Phase::Body {
            size: size as u16,
            used: HEADER_BYTES,
            body,
        })
    }

    fn reserve_cached_body(&mut self, size: usize) -> Result<(), FrameReadError> {
        if self.body.capacity() >= size {
            return Ok(());
        }
        let frame_limit = usize::from(self.frame_bytes);
        let capacity = size.next_power_of_two().min(frame_limit);
        // Only empty or erased storage exists at a frame boundary.
        self.drop_body();
        if self.large.capacity() > frame_limit - capacity {
            self.drop_large();
        }
        self.body
            .try_reserve_exact(capacity)
            .map_err(|_| FrameReadError::Allocation)?;
        if self.body.capacity() > frame_limit - self.large.capacity() {
            self.drop_body();
            return Err(FrameReadError::Allocation);
        }
        Ok(())
    }

    fn allocate_large(&mut self, size: usize) -> Result<(), FrameReadError> {
        if self.large.capacity() == size {
            return Ok(());
        }
        let frame_limit = usize::from(self.frame_bytes);
        self.drop_large();
        if self.body.capacity() > frame_limit - size {
            self.drop_body();
        }
        let mut large = Zeroizing::new(Vec::new());
        large
            .try_reserve_exact(size)
            .map_err(|_| FrameReadError::Allocation)?;
        if large.capacity() > frame_limit - self.body.capacity() {
            return Err(FrameReadError::Allocation);
        }
        self.large = large;
        Ok(())
    }

    fn drop_body(&mut self) {
        self.body = Zeroizing::new(Vec::new());
    }

    fn drop_large(&mut self) {
        self.large = Zeroizing::new(Vec::new());
    }

    #[cfg(test)]
    pub(super) fn is_erased(&self) -> bool {
        self.header
            .iter()
            .chain(self.body.iter())
            .chain(self.large.iter())
            .all(|&b| b == 0)
    }
}
