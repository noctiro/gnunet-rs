//! Persistent bounded stream cursors. No submitted byte is owned by a future.
use gnunet_client::resolver::{REQUEST_LEN, RESPONSE_LEN};
use gnunet_resolver_service_core::owner::Output;
pub(crate) use gnunet_service_runtime::connection::Connection as Stream;
use gnunet_service_runtime::framing::{FrameReader, HEADER_LEN, ReadBounds, ReadStep};
use gnunet_types::Error;
use std::{
    collections::VecDeque,
    io,
    task::{Context, Poll, ready},
};

const IDLE_TX_REUSE_BYTES: usize = 4 * 1024;

/// Shared, fixed limits for the streams in one session table.
#[derive(Clone, Copy)]
pub(super) struct StreamLimits {
    read: ReadBounds,
    output_frame_bytes: usize,
    pending_bytes: usize,
    io_slice_bytes: usize,
}

impl StreamLimits {
    pub(super) fn new(
        frame_bytes: usize,
        pending_bytes: usize,
        io_slice_bytes: usize,
    ) -> Result<Self, Error> {
        if frame_bytes < REQUEST_LEN || pending_bytes < RESPONSE_LEN {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            read: ReadBounds::new(HEADER_LEN..=frame_bytes, io_slice_bytes)
                .map_err(|_| Error::InvalidInput)?,
            output_frame_bytes: frame_bytes.min(pending_bytes),
            pending_bytes,
            io_slice_bytes,
        })
    }

    /// Reserve space for any admissible frame so effect selection preserves FIFO.
    pub(super) fn has_output_credit(self, pending: usize) -> bool {
        pending <= self.pending_bytes - self.output_frame_bytes
    }
}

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
    pub(super) fn new(stream: Stream, limits: StreamLimits) -> Self {
        Self {
            rx: limits.read.bind(stream),
            tx: VecDeque::new(),
        }
    }
    pub fn pending(&self) -> usize {
        self.tx.len()
    }
    pub(super) fn queue(&mut self, output: &Output<'_>, limits: StreamLimits) -> Result<(), Error> {
        output.with_wire_slices(|slices| {
            let size = slices.into_iter().map(<[u8]>::len).sum::<usize>();
            if size > limits.output_frame_bytes {
                return Err(Error::TooLarge);
            }
            let pending = self.tx.len();
            if size > limits.pending_bytes.saturating_sub(pending) {
                return Err(Error::WouldBlock);
            }
            let needed = pending + size;
            let capacity = self.tx.capacity();
            if needed > capacity {
                let target = needed
                    .max(capacity.saturating_mul(2))
                    .min(limits.pending_bytes);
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
    pub(super) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        limits: StreamLimits,
    ) -> Poll<io::Result<Step>> {
        if !self.tx.is_empty() {
            match self.poll_write(cx, limits.io_slice_bytes) {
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
        let (first, second) = self.tx.as_slices();
        let first = &first[..first.len().min(budget)];
        let second = &second[..second.len().min(budget - first.len())];
        let result = if second.is_empty() {
            self.rx.poll_write(cx, first)
        } else {
            self.rx
                .poll_write_vectored(cx, &[io::IoSlice::new(first), io::IoSlice::new(second)])
        };
        let n = ready!(result)?;
        if n == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        drop(self.tx.drain(..n));
        Poll::Ready(Ok(()))
    }
}
