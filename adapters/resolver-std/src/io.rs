//! Persistent bounded stream cursors. No submitted byte is owned by a future.
use crate::Limits;
use gnunet_resolver_service_core::owner::Output;
pub(crate) use gnunet_service_runtime::connection::Connection as Stream;
use gnunet_service_runtime::framing::{FrameReadError, FrameReader, ReadStep};
use gnunet_types::Error;
use std::{
    collections::VecDeque,
    io,
    task::{Context, Poll, ready},
};

const IDLE_TX_REUSE_BYTES: usize = 4 * 1024;

pub(crate) enum Step {
    Progress { frame_ready: bool },
    BufferedFrame,
    Eof,
}
pub(crate) struct Session {
    rx: FrameReader,
    // Responses lose their effect identity on admission. Only the FIFO bytes
    // remain, so a ring needs neither a frame allocation nor a cursor per reply.
    tx: VecDeque<u8>,
}
impl Session {
    pub fn new(stream: Stream, l: Limits) -> Result<Self, Error> {
        Ok(Self {
            rx: FrameReader::new(stream, l.max_frame_bytes, l.io_slice_bytes)?,
            tx: VecDeque::new(),
        })
    }
    pub fn pending(&self) -> usize {
        self.tx.len()
    }
    pub fn queue(&mut self, output: &Output<'_>, limits: Limits) -> Result<(), Error> {
        output.with_wire_slices(|slices| {
            let size = slices.into_iter().map(<[u8]>::len).sum::<usize>();
            if size > limits.max_frame_bytes || size > limits.max_pending_bytes {
                return Err(Error::TooLarge);
            }
            let pending = self.tx.len();
            if size > limits.max_pending_bytes.saturating_sub(pending) {
                return Err(Error::WouldBlock);
            }
            let needed = pending + size;
            let capacity = self.tx.capacity();
            if needed > capacity {
                let target = needed
                    .max(capacity.saturating_mul(2))
                    .min(limits.max_pending_bytes);
                self.tx
                    .try_reserve_exact(target - pending)
                    .map_err(|_| Error::Capacity)?;
            }
            for slice in slices {
                self.tx.extend(slice);
            }
            Ok(())
        })
    }
    pub fn frame(&self) -> Option<&[u8]> {
        self.rx.frame()
    }
    pub fn release_frame(&mut self) {
        self.rx.release();
    }
    pub fn poll(&mut self, cx: &mut Context<'_>, io_bytes: usize) -> Poll<io::Result<Step>> {
        if !self.tx.is_empty() {
            match self.poll_write(cx, io_bytes) {
                Poll::Ready(Ok(())) => {
                    return Poll::Ready(Ok(Step::Progress { frame_ready: false }));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Pending => {}
            }
        }
        if self.frame().is_some() {
            return Poll::Ready(Ok(Step::BufferedFrame));
        }
        match self.rx.poll_read(cx) {
            Poll::Ready(Ok(ReadStep::Progress { complete, .. })) => {
                Poll::Ready(Ok(Step::Progress {
                    frame_ready: complete,
                }))
            }
            Poll::Ready(Ok(ReadStep::Eof)) => Poll::Ready(Ok(Step::Eof)),
            Poll::Ready(Err(FrameReadError::Io(error)))
                if error.kind() == io::ErrorKind::Interrupted =>
            {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Pending => {
                if self.tx.is_empty()
                    && self.rx.used() == 0
                    && self.tx.capacity() > IDLE_TX_REUSE_BYTES
                {
                    self.tx = VecDeque::new();
                }
                Poll::Pending
            }
        }
    }

    fn poll_write(&mut self, cx: &mut Context<'_>, budget: usize) -> Poll<io::Result<()>> {
        let stream = self.rx.connection();
        ready!(stream.poll_write_ready(cx))?;
        let (first, second) = self.tx.as_slices();
        let first = &first[..first.len().min(budget)];
        let second = &second[..second.len().min(budget - first.len())];
        let result = if second.is_empty() {
            stream.try_write(first)
        } else {
            stream.try_write_vectored(&[io::IoSlice::new(first), io::IoSlice::new(second)])
        };
        match result {
            Ok(0) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
            Ok(n) => {
                drop(self.tx.drain(..n));
                Poll::Ready(Ok(()))
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                ) =>
            {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(error) => Poll::Ready(Err(error)),
        }
    }
}
