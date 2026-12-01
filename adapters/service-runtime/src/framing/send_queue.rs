//! Outbound frame admission, staging and cancellation without native I/O.

use super::outbound::FramePrefix;
use super::short_frames::{Draft, ShortFrames, ShortLength};
use super::{
    AdmissionFailure, Class, FrameParts, FrameStorage, FrameTx, Framed, Limits, OutboundFrame,
    OwnedFrame, PrefixedFrame, ReceiveStorage, SharedFrame, SharedFrameTail, WritePhase,
};
use crate::connection::Connection;
use gnunet_types::{Error, Rejected};
use gnunet_wire::official::{Frame, FrameBuffer};

struct CancellationPass<'tx, Origin> {
    tx: &'tx mut FrameTx<Origin>,
    // A prefix moved behind the untested frames, in its original order.
    rotated: usize,
}

impl<Origin: Copy> CancellationPass<'_, Origin> {
    fn run(
        mut self,
        mut matches: impl FnMut(Origin, &OutboundFrame, &ShortFrames) -> bool,
        mut removed: impl FnMut(Origin, usize),
    ) -> usize {
        // A started head is never tested. Rotated rows stay out of this pass's
        // untested suffix, including that protected head.
        let first = usize::from(self.tx.head_written != 0);
        let mut at = first;
        let mut count = 0;
        for _ in first..self.tx.output.len() {
            if !self
                .tx
                .output
                .get(at)
                .is_some_and(|out| matches(out.origin, &out.frame, &self.tx.short))
            {
                at += 1;
                continue;
            }
            let queue = &mut self.tx.output;
            let out = if at == 0 {
                queue.pop_front()
            } else if count == 0 {
                // A single removal needs only the deque's original in-place move.
                queue.remove(at)
            } else {
                // Move this run of kept frames aside once. Repeated middle
                // removals would shift the same kept frames or suffix again.
                queue.rotate_left(at);
                self.rotated += at;
                at = 0;
                queue.pop_front()
            };
            let Some(out) = out else { break };
            let origin = out.origin;
            // Release this body's ownership before notifying its original owner.
            let len = self.tx.release_body(out.frame, None);
            count += 1;
            removed(origin, len);
        }
        count
    }
}

impl<Origin> Drop for CancellationPass<'_, Origin> {
    fn drop(&mut self) {
        // Also restore the original order if either caller callback unwinds.
        if self.rotated > 0 {
            self.tx.output.rotate_right(self.rotated);
        }
    }
}

/// Borrow an outgoing queue without access to its socket or RX cursor.
pub struct SendQueue<'io, Origin: Copy> {
    pub(super) tx: &'io mut FrameTx<Origin>,
    pub(super) limits: &'io Limits,
}

impl<Origin: Copy> SendQueue<'_, Origin> {
    /// Check logical wire capacity for one frame in the requested class.
    #[must_use]
    pub fn capacity(&self, bytes: usize, class: Class) -> bool {
        self.tx
            .capacity(self.limits, bytes, self.limits.budget(class))
    }

    /// Preflight one frame and its queue metadata for the current admission step.
    pub fn reserve(&mut self, bytes: usize, class: Class) -> Result<(), Error> {
        if self.tx.phase != WritePhase::Open {
            return Err(Error::Closed);
        }
        let budget = self.limits.budget(class);
        if !self.tx.capacity(self.limits, bytes, budget) {
            return Err(Error::WouldBlock);
        }
        let queue = &mut self.tx.output;
        if queue.len() < queue.capacity() {
            return Ok(());
        }
        // A request/reply stream can reuse one slot indefinitely. Grow only
        // when frames actually overlap, within the selected class's limit.
        let target = queue.capacity().saturating_mul(2).max(1).min(budget.frames);
        queue
            .try_reserve_exact(target - queue.len())
            .map_err(|_| Error::Capacity)
    }

    /// Admit a complete frame without copying. Rejection returns both owners.
    pub fn enqueue_owned(
        &mut self,
        frame: OwnedFrame,
        origin: Origin,
        class: Class,
    ) -> Result<(), AdmissionFailure<Origin>> {
        self.enqueue(frame, origin, class, |frame| {
            (frame.bytes(), frame.retained_bytes())
        })
    }

    /// Admit unique or shared storage without copying. Rejection returns the
    /// original storage handle and identity.
    pub fn enqueue_frame(
        &mut self,
        frame: FrameStorage,
        origin: Origin,
        class: Class,
    ) -> Result<(), AdmissionFailure<Origin, FrameStorage>> {
        self.enqueue(frame, origin, class, |frame| {
            (frame.bytes(), frame.retained_bytes())
        })
    }

    fn enqueue<Body: Into<OutboundFrame>>(
        &mut self,
        frame: Body,
        origin: Origin,
        class: Class,
        view: impl FnOnce(&Body) -> (&[u8], usize),
    ) -> Result<(), AdmissionFailure<Origin, Body>> {
        let (bytes, capacity) = view(&frame);
        let checked = self
            .reserve(bytes.len(), class)
            .and_then(|()| Frame::decode(bytes).map(|_| ()));
        if let Err(reason) = checked {
            return Err(Rejected {
                reason,
                value: (frame, origin),
            });
        }
        self.tx.push(frame, origin, capacity)
    }

    /// Copy an official prefix and retain its shared suffix as one original frame.
    /// The prefix must contain the common header and declare the combined length.
    /// The caller keeps its suffix reference regardless of admission.
    ///
    /// # Errors
    /// Rejects invalid framing, exhausted queue space or failed allocations.
    pub fn enqueue_prefixed(
        &mut self,
        prefix: &[u8],
        suffix: impl Into<SharedFrameTail>,
        origin: Origin,
        class: Class,
    ) -> Result<(), Error> {
        let suffix = suffix.into();
        self.reserve_prefixed(prefix, &suffix, class)?;
        self.push_prefixed(FramePrefix::copy(prefix)?, suffix, origin)
    }

    /// Move prepared frame parts into the queue without copying or joining them.
    /// Rejection returns the original parts and identity.
    pub fn enqueue_parts(
        &mut self,
        frame: PrefixedFrame,
        origin: Origin,
        class: Class,
    ) -> Result<(), AdmissionFailure<Origin, PrefixedFrame>> {
        if let Err(reason) = self.reserve(frame.encoded_len(), class) {
            return Err(Rejected {
                reason,
                value: (frame, origin),
            });
        }
        let capacity = frame.retained_bytes();
        self.tx.push(frame, origin, capacity)
    }

    /// Admit an official frame from two immutable shared allocations.
    /// The suffix can refer to a range at the end of its original allocation.
    ///
    /// # Errors
    /// Rejects invalid framing, an empty suffix or exhausted queue space.
    pub fn enqueue_shared_parts(
        &mut self,
        prefix: &SharedFrame,
        suffix: impl Into<SharedFrameTail>,
        origin: Origin,
        class: Class,
    ) -> Result<(), Error> {
        let suffix = suffix.into();
        self.reserve_prefixed(prefix.bytes(), &suffix, class)?;
        self.push_prefixed(FramePrefix::Shared(prefix.clone()), suffix, origin)
    }

    fn reserve_prefixed(
        &mut self,
        prefix: &[u8],
        suffix: &SharedFrameTail,
        class: Class,
    ) -> Result<(), Error> {
        let len = prefix
            .len()
            .checked_add(suffix.bytes().len())
            .ok_or(Error::Overflow)?;
        self.reserve(len, class)?;
        FrameParts::new(prefix, suffix.bytes())?;
        if suffix.bytes().is_empty() {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }

    fn push_prefixed(
        &mut self,
        prefix: FramePrefix,
        suffix: SharedFrameTail,
        origin: Origin,
    ) -> Result<(), Error> {
        let frame = PrefixedFrame::new(prefix, suffix)?;
        let capacity = frame.retained_bytes();
        self.tx.push(frame, origin, capacity).map_err(|r| r.reason)
    }

    /// Preflight and copy a complete frame into securely owned storage.
    pub fn enqueue_copy(
        &mut self,
        bytes: &[u8],
        origin: Origin,
        class: Class,
    ) -> Result<(), Error> {
        self.reserve(bytes.len(), class)?;
        Frame::decode(bytes)?;
        self.copy_parts([bytes, &[]], bytes.len(), origin, class)
    }

    /// Copy validated frame parts directly into the final queued allocation.
    ///
    /// # Errors
    /// Refuses exhausted budgets or allocation failure before admitting a frame.
    pub fn enqueue_copy_parts(
        &mut self,
        parts: FrameParts<'_>,
        origin: Origin,
        class: Class,
    ) -> Result<(), Error> {
        self.reserve(parts.encoded_len(), class)?;
        self.copy_parts(parts.slices(), parts.encoded_len(), origin, class)
    }

    fn copy_parts(
        &mut self,
        [prefix, payload]: [&[u8]; 2],
        len: usize,
        origin: Origin,
        class: Class,
    ) -> Result<(), Error> {
        let frame = match self.stage_short(len, class) {
            Some(mut draft) => {
                let (first, second) = draft.bytes().split_at_mut(prefix.len());
                first.copy_from_slice(prefix);
                second.copy_from_slice(payload);
                OutboundFrame::Short(draft.commit())
            }
            None => OwnedFrame::copy_from_parts(prefix, payload)?.into(),
        };
        self.push_prepared(frame, origin)
    }

    /// Encode one frame in the final allocation after reserving queue space.
    /// The encoder must report the declared length; no draft is sent on error.
    ///
    /// # Errors
    /// Refuses insufficient budget, allocation failure or invalid framing.
    pub fn enqueue_encoded(
        &mut self,
        len: usize,
        origin: Origin,
        class: Class,
        encode: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
    ) -> Result<(), Error> {
        self.reserve(len, class)?;
        let frame = match self.stage_short(len, class) {
            Some(mut draft) => {
                encode_frame(draft.bytes(), encode)?;
                OutboundFrame::Short(draft.commit())
            }
            None => {
                let mut frame = FrameBuffer::zeroed(len, 0)?;
                encode_frame(frame.bytes_mut(), encode)?;
                frame.freeze().into()
            }
        };
        self.push_prepared(frame, origin)
    }

    fn stage_short(&mut self, len: usize, class: Class) -> Option<Draft<'_>> {
        let length = ShortLength::new(len)?;
        // If allocating the slab fails, an exact frame allocation can still fit.
        self.tx
            .short
            .stage(length, self.limits.budget(class).frames)
            .ok()
    }

    fn push_prepared(&mut self, frame: OutboundFrame, origin: Origin) -> Result<(), Error> {
        // Short frames add no separate body capacity, so a committed slot
        // cannot fail publication after the queue's reserve step.
        let capacity = frame.external_bytes();
        self.tx.push(frame, origin, capacity).map_err(|r| r.reason)
    }

    /// Remove contiguous, zero-written frames using their complete bytes.
    /// See [`Self::remove_unwritten_by_origin`] for the callback contract.
    pub fn remove_unwritten(
        &mut self,
        mut matches: impl FnMut(Origin, &[u8]) -> bool,
        removed: impl FnMut(Origin, usize),
    ) -> usize {
        CancellationPass {
            tx: self.tx,
            rotated: 0,
        }
        .run(
            |origin, frame, short| {
                frame
                    .contiguous(short)
                    .is_some_and(|bytes| matches(origin, bytes))
            },
            removed,
        )
    }

    /// Remove matching zero-written frames of any storage layout, in FIFO order.
    /// Remaining frames keep their order, including after unwinding from either
    /// callback. Reported removals have committed. Callbacks must not reenter
    /// the queue or perform protocol I/O.
    pub fn remove_unwritten_by_origin(
        &mut self,
        mut matches: impl FnMut(Origin) -> bool,
        removed: impl FnMut(Origin, usize),
    ) -> usize {
        CancellationPass {
            tx: self.tx,
            rotated: 0,
        }
        .run(|origin, _, _| matches(origin), removed)
    }
}

fn encode_frame(
    bytes: &mut [u8],
    encode: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
) -> Result<(), Error> {
    if encode(bytes)? != bytes.len() {
        return Err(Error::Conflict);
    }
    Frame::decode(bytes).map(|_| ())
}

/// Newly admitted output for a future physical connection. No original input,
/// partially written output, or previously queued frame enters this queue.
pub struct StagedFrames<Origin: Copy> {
    tx: FrameTx<Origin>,
    limits: Limits,
}

impl<Origin: Copy> StagedFrames<Origin> {
    pub(super) fn new(limits: Limits) -> Self {
        Self {
            tx: FrameTx::default(),
            limits,
        }
    }

    /// Number of frames waiting for a connection.
    #[must_use]
    pub fn queued_frames(&self) -> usize {
        self.tx.output.len()
    }

    /// Admit or cancel staged originals without performing any I/O.
    pub fn send_queue(&mut self) -> SendQueue<'_, Origin> {
        SendQueue {
            tx: &mut self.tx,
            limits: &self.limits,
        }
    }

    /// Transfer all staged frames to a fresh physical owner in FIFO order,
    /// leaving this staging queue empty. No frame is copied or written here.
    #[must_use]
    pub fn bind(&mut self, connection: Connection) -> Framed<Origin> {
        self.bind_with_receive_storage(connection, ReceiveStorage::Reuse)
    }

    /// Bind staged output and choose the new connection's receive storage policy.
    /// No receive bytes from a prior connection are carried over.
    #[must_use]
    pub fn bind_with_receive_storage(
        &mut self,
        connection: Connection,
        receive: ReceiveStorage,
    ) -> Framed<Origin> {
        Framed::with_tx(
            connection,
            self.limits,
            std::mem::take(&mut self.tx),
            receive,
        )
    }
}
