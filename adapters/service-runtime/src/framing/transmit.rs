//! Owns the outgoing FIFO, its backing storage and its physical write cursor.

mod admission;
mod outbound;
mod short_frames;

use super::limits::SendLimits;
use super::{
    Accounting, Budget, Class, FrameStorage, HEADER_LEN, OwnedFrame, SharedFrame,
    StreamWriteProgress, WriteProgress,
};
use crate::connection::Connection;
pub use admission::{SendQueue, StagedFrames};
use gnunet_types::Error;
use outbound::{BodyBacking, OutboundFrame};
pub use outbound::{FixedFrameSpare, PrefixedFrame};
use short_frames::ShortFrames;
use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    task::{Context, Poll, ready},
};
use tokio::io::AsyncWrite;

// Keep normal queues warm; native idle can reclaim more than a drain between bursts.
pub(super) const IDLE_REUSE_BYTES: usize = 4 * 1024;
pub(super) const DRAIN_REUSE_BYTES: usize = 4 * IDLE_REUSE_BYTES;
// Keep native iovec setup and stack use bounded per poll.
const MAX_BATCH_SLICES: usize = 64;

struct Out<Origin> {
    frame: OutboundFrame,
    origin: Origin,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum WritePhase {
    Open,
    Closing,
    Closed,
}
pub(super) struct FrameTx<Origin> {
    limits: SendLimits,
    phase: WritePhase,
    output: VecDeque<Out<Origin>>,
    short: ShortFrames,
    // FIFO writes can advance only the head; every later frame is unwritten.
    head_written: usize,
    retained: usize,
    bodies: BodyStorage,
}

/// Separately allocated TX bodies. A shared handle is charged for its full
/// backing allocation; the short-frame slab has its own slot limit.
#[derive(Default)]
struct BodyStorage {
    bytes: usize,
    spare: usize,
}

impl BodyStorage {
    fn fits(&self, backing: BodyBacking, limits: &SendLimits) -> bool {
        // Allow at most one maximum outbound frame's worth of headroom, hidden
        // payload and spare capacity across the whole queue. Compact frames
        // never spend this budget, even while a started frame still owns it.
        backing.spare() <= limits.frame_bytes() - self.spare
    }

    fn add(&mut self, backing: BodyBacking) {
        self.bytes += backing.capacity();
        self.spare += backing.spare();
    }

    fn remove(&mut self, backing: BodyBacking) {
        self.bytes -= backing.capacity();
        self.spare -= backing.spare();
    }
}
impl<Origin> FrameTx<Origin> {
    pub(super) fn new(limits: SendLimits) -> Self {
        Self {
            limits,
            phase: WritePhase::Open,
            output: VecDeque::new(),
            short: ShortFrames::default(),
            head_written: 0,
            retained: 0,
            bodies: BodyStorage::default(),
        }
    }

    pub(super) fn charged_bytes(&self) -> usize {
        match self.limits.accounting() {
            Accounting::Retained => self.retained,
            Accounting::Remaining => self.remaining(),
        }
    }

    pub(super) fn remaining(&self) -> usize {
        self.retained - self.head_written
    }

    fn fits_wire(&self, bytes: usize, budget: Budget) -> bool {
        if self.phase != WritePhase::Open
            || !(HEADER_LEN..=self.limits.frame_bytes()).contains(&bytes)
        {
            return false;
        }
        self.output.len() < budget.frames
            && bytes <= budget.bytes.saturating_sub(self.charged_bytes())
    }

    fn publish_reserved(&mut self, frame: OutboundFrame, origin: Origin) {
        let len = frame.len();
        self.retained += len;
        self.bodies.add(frame.backing());
        self.output.push_back(Out { frame, origin });
    }

    fn release_body(&mut self, frame: OutboundFrame, spare: Option<&mut FixedFrameSpare>) -> usize {
        let len = frame.len();
        self.retained -= len;
        self.bodies.remove(frame.backing());
        match frame {
            OutboundFrame::Short(prefix) | OutboundFrame::PooledPrefix { prefix, .. } => {
                self.short.release(prefix);
            }
            frame => {
                if let Some(spare) = spare {
                    spare.recover(frame);
                }
            }
        }
        len
    }

    fn commit_written(
        &mut self,
        mut bytes: usize,
        mut spare: Option<&mut FixedFrameSpare>,
    ) -> usize {
        let mut completed = 0;
        while bytes != 0 {
            let Some(head) = self.output.front() else {
                break;
            };
            let len = head.frame.len();
            let suffix = len - self.head_written;
            if bytes < suffix {
                self.head_written += bytes;
                return completed;
            }
            let Some(out) = self.output.pop_front() else {
                break;
            };
            self.release_body(out.frame, spare.as_deref_mut());
            self.head_written = 0;
            bytes -= suffix;
            completed += 1;
        }
        debug_assert_eq!(bytes, 0, "a native write cannot exceed the offered frames");
        self.trim_after_drain();
        completed
    }

    fn trim_after_drain(&mut self) {
        self.trim_empty(DRAIN_REUSE_BYTES);
    }

    pub(super) fn trim_idle(&mut self) {
        self.trim_empty(IDLE_REUSE_BYTES);
    }

    fn trim_empty(&mut self, reuse_bytes: usize) {
        if !self.output.is_empty() {
            return;
        }
        let table = self.output.capacity() * size_of::<Out<Origin>>();
        let remaining = if table > reuse_bytes {
            self.output = VecDeque::new();
            reuse_bytes
        } else {
            reuse_bytes - table
        };
        if self.short.retained_bytes() > remaining {
            self.short = ShortFrames::default();
        }
    }

    pub(super) fn capacity(&self, bytes: usize, class: Class) -> bool {
        self.fits_wire(bytes, self.limits.budget(class))
    }

    pub(super) fn queued_frames(&self) -> usize {
        self.output.len()
    }

    pub(super) fn queued_origins(&self) -> impl ExactSizeIterator<Item = &Origin> {
        self.output.iter().map(|out| &out.origin)
    }

    pub(super) fn written_prefix_bytes(&self) -> usize {
        self.head_written
    }

    pub(super) fn send_queue(&mut self) -> SendQueue<'_, Origin>
    where
        Origin: Copy,
    {
        SendQueue::new(self)
    }

    pub(super) fn retained_bytes(&self) -> Result<usize, Error> {
        self.output
            .capacity()
            .checked_mul(size_of::<Out<Origin>>())
            .and_then(|table| table.checked_add(self.bodies.bytes))
            .and_then(|total| total.checked_add(self.short.retained_bytes()))
            .ok_or(Error::Overflow)
    }

    pub(super) fn set_reserved(&mut self, reserved: Budget) -> Result<(), Error> {
        let limits = self.limits.with_reserved(reserved)?;
        let total = limits.budget(Class::Reserved);
        if self.queued_frames() > total.frames || self.charged_bytes() > total.bytes {
            return Err(Error::WouldBlock);
        }
        self.limits = limits;
        Ok(())
    }

    pub(super) fn retire(&mut self, close_connection: impl FnOnce()) {
        self.phase = WritePhase::Closed;
        close_connection();
        *self = Self {
            phase: WritePhase::Closed,
            ..Self::new(self.limits)
        };
    }

    pub(super) fn stage_empty(&self, receive_bounds: super::ReadBounds) -> StagedFrames<Origin>
    where
        Origin: Copy,
    {
        StagedFrames::new(self.limits, receive_bounds)
    }
}

impl<Origin: Copy> FrameTx<Origin> {
    pub(super) fn front_origin(&self) -> Option<Origin> {
        self.output.front().map(|frame| frame.origin)
    }

    pub(super) fn try_share_front(
        &mut self,
        prefix: &[u8],
        suffix: &[u8],
    ) -> Result<Option<SharedFrame>, Error> {
        let Some(front) = self.output.front_mut() else {
            return Ok(None);
        };
        if front
            .frame
            .contiguous(&self.short)
            .and_then(|bytes| bytes.strip_prefix(prefix))
            != Some(suffix)
        {
            return Ok(None);
        }
        if let OutboundFrame::Whole(frame) = &mut front.frame {
            return frame.try_share().map(Some);
        }
        let OutboundFrame::Short(frame) = &front.frame else {
            return Ok(None);
        };
        // A shared recipient can outlive this queue; give the short body an
        // independent allocation without altering either the cursor or origin.
        let body = OwnedFrame::copy_from(self.short.bytes(frame))?;
        let backing = BodyBacking::new(body.len(), body.retained_bytes());
        if !self.bodies.fits(backing, &self.limits) {
            return Err(Error::Capacity);
        }
        let shared = SharedFrame::try_new(body).map_err(|rejected| rejected.reason)?;
        let original = std::mem::replace(
            &mut front.frame,
            FrameStorage::Shared(shared.clone()).into(),
        );
        if let OutboundFrame::Short(frame) = original {
            self.short.release(frame);
        }
        self.bodies.add(backing);
        Ok(Some(shared))
    }
    pub(super) fn poll_tagged<'a>(
        &mut self,
        connection: &Connection,
        cx: &mut Context<'_>,
        spares: impl IntoIterator<Item = &'a mut FixedFrameSpare>,
    ) -> Poll<io::Result<WriteProgress<Origin>>> {
        let Some(front) = self.output.front() else {
            self.trim_idle();
            return Poll::Pending;
        };
        let bytes = ready!(connection.poll_send(cx, |connection| {
            let (first, second) =
                front
                    .frame
                    .window(&self.short, self.head_written, self.limits.io_slice_bytes());
            write_window(connection, first, second)
        }))?;
        if bytes == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        let length = front.frame.len();
        let spare = if self.head_written + bytes == length {
            spares.into_iter().find(|spare| spare.accepts(length))
        } else {
            None
        };
        Poll::Ready(Ok(WriteProgress {
            origin: front.origin,
            bytes,
            complete: self.commit_written(bytes, spare) != 0,
        }))
    }
    pub(super) fn poll_shutdown(
        &mut self,
        connection: &mut Connection,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if !self.output.is_empty() {
            return Poll::Ready(Err(io::ErrorKind::WouldBlock.into()));
        }
        if self.phase == WritePhase::Closed {
            return Poll::Ready(Ok(()));
        }
        if self.phase == WritePhase::Open {
            self.output = VecDeque::new();
            self.short = ShortFrames::default();
            self.phase = WritePhase::Closing;
        }
        match Pin::new(connection).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => {
                self.phase = WritePhase::Closed;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
}

impl FrameTx<()> {
    pub(super) fn poll_untracked(
        &mut self,
        connection: &Connection,
        cx: &mut Context<'_>,
        spare: Option<&mut FixedFrameSpare>,
    ) -> Poll<io::Result<StreamWriteProgress>> {
        let Some(head) = self.output.front() else {
            self.trim_idle();
            return Poll::Pending;
        };
        let limit = self.limits.io_slice_bytes();
        let bytes = ready!(connection.poll_send(cx, |connection| {
            let (first, second) = head.frame.window(&self.short, self.head_written, limit);
            if first.len() + second.len() == limit || self.output.len() == 1 {
                return write_window(connection, first, second);
            }
            let mut slices = [io::IoSlice::new(&[]); MAX_BATCH_SLICES];
            let mut count = 1;
            slices[0] = io::IoSlice::new(first);
            if !second.is_empty() {
                slices[1] = io::IoSlice::new(second);
                count = 2;
            }
            let mut remaining = limit - first.len() - second.len();
            for out in self.output.iter().skip(1) {
                if remaining == 0 || count == slices.len() {
                    break;
                }
                let (first, second) = out.frame.window(&self.short, 0, remaining);
                slices[count] = io::IoSlice::new(first);
                remaining -= first.len();
                count += 1;
                if count == slices.len() {
                    break;
                }
                if !second.is_empty() {
                    slices[count] = io::IoSlice::new(second);
                    remaining -= second.len();
                    count += 1;
                }
            }
            connection.try_write_vectored(&slices[..count])
        }))?;
        if bytes == 0 {
            return Poll::Ready(Err(io::ErrorKind::WriteZero.into()));
        }
        Poll::Ready(Ok(StreamWriteProgress {
            bytes,
            completed_frames: self.commit_written(bytes, spare),
        }))
    }
}

fn write_window(connection: &Connection, first: &[u8], second: &[u8]) -> io::Result<usize> {
    if second.is_empty() {
        connection.try_write(first)
    } else {
        connection.try_write_vectored(&[io::IoSlice::new(first), io::IoSlice::new(second)])
    }
}

#[cfg(test)]
impl<Origin> FrameTx<Origin> {
    pub(super) const fn entry_size() -> usize {
        size_of::<Out<Origin>>()
    }

    pub(super) fn body_storage(&self) -> (usize, usize) {
        (self.bodies.bytes, self.bodies.spare)
    }

    pub(super) fn short_storage(&self) -> usize {
        self.short.retained_bytes()
    }

    pub(super) fn queued_parts(&self) -> impl DoubleEndedIterator<Item = (&[u8], &[u8])> {
        self.output
            .iter()
            .map(|out| out.frame.window(&self.short, 0, usize::MAX))
    }
}
