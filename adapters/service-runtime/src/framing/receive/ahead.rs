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

    pub(in crate::framing) fn poll_bounded<R: AsyncRead + Unpin, E: From<FrameReadError>>(
        &mut self,
        reader: &mut FrameReader<R>,
        cx: &mut Context<'_>,
        storage_limit: impl FnOnce() -> Result<usize, E>,
    ) -> Poll<Result<BufferedReadStep, E>> {
        if !reader.is_reading() {
            return Poll::Pending;
        }
        let mut native_bytes = 0;
        if self.pending.is_empty() {
            let limit = N.min(usize::from(reader.bounds.slice));
            // Finish an unstaged body directly in frame storage. Also skip
            // staging if this read cannot cross the rest of the header.
            if !matches!(reader.phase, Phase::Header(used) if limit > usize::from(HEADER_BYTES - used))
            {
                return reader
                    .poll_read_bounded(cx, storage_limit)
                    .map_ok(BufferedReadStep::from_native);
            }
            let mut buffer = ReadBuf::new(&mut self.bytes[..limit]);
            match Pin::new(&mut reader.source).poll_read(cx, &mut buffer) {
                Poll::Pending => {
                    reader.trim_idle();
                    return Poll::Pending;
                }
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(reader.read_error(error).into()));
                }
                Poll::Ready(Ok(())) => native_bytes = buffer.filled().len(),
            }
            if native_bytes == 0 {
                return Poll::Ready(
                    reader
                        .end_input()
                        .map(BufferedReadStep::from_native)
                        .map_err(E::from),
                );
            }
            self.pending = 0..native_bytes;
        }

        let consumed = match reader.feed(&self.bytes[self.pending.clone()], storage_limit) {
            Ok(count) => count,
            Err(error) => {
                self.bytes[self.pending.clone()].zeroize();
                self.pending = 0..0;
                return Poll::Ready(Err(error));
            }
        };
        let end = self.pending.start + consumed;
        self.bytes[self.pending.start..end].zeroize();
        self.pending.start = end;
        Poll::Ready(Ok(BufferedReadStep::Progress {
            native_bytes,
            complete: matches!(reader.phase, Phase::Ready(_)),
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::framing::ReadBounds;
    use std::task::Waker;

    #[test]
    fn staged_successor_uses_its_own_allowance_and_refusal_wipes_the_rest() -> Result<(), Error> {
        let first = [0, 5, 0, 99, 1];
        let second = [0, 9, 0, 99, 2, 3, 4, 5, 6];
        let input = [first.as_slice(), &second, &first].concat();
        let mut reader = ReadBounds::new(HEADER_LEN..=32, 32)?.bind(input.as_slice());
        let mut ahead = ReceiveAhead::<32>::new(32)?;
        let mut context = Context::from_waker(Waker::noop());
        assert!(matches!(
            ahead.poll_bounded(&mut reader, &mut context, || Ok::<_, FrameReadError>(first.len())),
            Poll::Ready(Ok(BufferedReadStep::Progress { native_bytes, complete: true })) if native_bytes == input.len()
        ));
        assert_eq!(reader.retained_bytes(), first.len());
        assert_eq!(reader.frame(), Some(first.as_slice()));
        assert!(ahead.bytes[..first.len()].iter().all(|&byte| byte == 0));
        assert!(
            ahead
                .poll_bounded(&mut reader, &mut context, || Err(
                    FrameReadError::Allocation
                ))
                .is_pending()
        );
        assert!(reader.release());
        assert!(matches!(
            ahead.poll_bounded(&mut reader, &mut context, || Ok(second.len() - 1)),
            Poll::Ready(Err(FrameReadError::Allocation))
        ));
        assert!(!reader.is_reading());
        assert_eq!(reader.retained_bytes(), 0);
        assert!(reader.is_erased());
        assert!(ahead.pending.is_empty());
        assert!(ahead.bytes.iter().all(|&byte| byte == 0));
        Ok(())
    }
}
