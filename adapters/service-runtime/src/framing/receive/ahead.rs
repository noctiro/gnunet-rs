//! Bounded staging ahead of the shared frame cursor on one original connection.

use super::{FrameReadError, FrameReader, HEADER_BYTES, HEADER_LEN, Phase, ReadStep};
use gnunet_types::Error;
use std::{
    fmt,
    ops::Range,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::{AsyncRead, ReadBuf};
use zeroize::{Zeroize, Zeroizing};

/// Input progress from the native stream or bytes staged by an earlier read.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BufferedReadStep {
    /// The current frame advanced. At most one frame becomes available.
    Progress {
        /// Bytes read from this connection on this step. This may span later
        /// frames, or be zero when the step only consumes staged input.
        native_bytes: usize,
        /// The current frame is complete and remains retained until release.
        complete: bool,
    },
    /// Clean EOF after all staged input and complete frames have drained.
    Eof,
}

impl BufferedReadStep {
    fn from_native(step: ReadStep) -> Self {
        match step {
            ReadStep::Progress { bytes, complete } => Self::Progress {
                native_bytes: bytes,
                complete,
            },
            ReadStep::Eof => Self::Eof,
        }
    }
}

/// Opt-in inline staging for a physical framed connection. At most `N` extra
/// bytes are read ahead, without transferring them to another connection.
pub struct ReceiveAhead<const N: usize> {
    bytes: Zeroizing<[u8; N]>,
    pending: Range<usize>,
}

impl<const N: usize> fmt::Debug for ReceiveAhead<N> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceiveAhead")
            .field("capacity", &N)
            .field("staged", &self.pending.len())
            .finish()
    }
}

impl<const N: usize> ReceiveAhead<N> {
    pub(in crate::framing) fn new(frame_limit: usize) -> Result<Self, Error> {
        if !(HEADER_LEN..=frame_limit).contains(&N) {
            return Err(Error::Capacity);
        }
        Ok(Self {
            bytes: Zeroizing::new([0; N]),
            pending: 0..0,
        })
    }

    pub(in crate::framing) fn poll(
        &mut self,
        reader: &mut FrameReader,
        cx: &mut Context<'_>,
    ) -> Poll<Result<BufferedReadStep, FrameReadError>> {
        let mut native_bytes = 0;
        if self.pending.is_empty() {
            let limit = N.min(usize::from(reader.io_slice_bytes));
            // Finish an unstaged body directly in frame storage. Also skip
            // staging if this read cannot cross the rest of the header.
            if !matches!(reader.phase, Phase::Header(used) if limit > usize::from(HEADER_BYTES - used))
            {
                return reader.poll_read(cx).map_ok(BufferedReadStep::from_native);
            }
            let mut buffer = ReadBuf::new(&mut self.bytes[..limit]);
            match Pin::new(&mut reader.connection).poll_read(cx, &mut buffer) {
                Poll::Pending => {
                    reader.trim_idle();
                    return Poll::Pending;
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(reader.read_error(error))),
                Poll::Ready(Ok(())) => native_bytes = buffer.filled().len(),
            }
            if native_bytes == 0 {
                return Poll::Ready(reader.end_input().map(BufferedReadStep::from_native));
            }
            self.pending = 0..native_bytes;
        }

        let n = match reader.feed(&self.bytes[self.pending.clone()]) {
            Ok(n) => n,
            Err(error) => {
                self.bytes[self.pending.clone()].zeroize();
                self.pending = 0..0;
                return Poll::Ready(Err(error));
            }
        };
        let end = self.pending.start + n;
        self.bytes[self.pending.start..end].zeroize();
        self.pending.start = end;
        Poll::Ready(Ok(BufferedReadStep::Progress {
            native_bytes,
            complete: matches!(reader.phase, Phase::Ready { .. }),
        }))
    }
}
