//! Outbound frame admission, staging and cancellation without native I/O.

use super::super::{
    AdmissionFailure, FrameParts, Framed, PrefixedFrame, ReadBounds, ReceiveStorage,
    SharedFrameTail,
};
use super::outbound::FramePrefix;
use super::{
    BodyBacking, Class, FrameStorage, FrameTx, OutboundFrame, OwnedFrame, SendLimits, SharedFrame,
    ShortFrames, WritePhase,
};
use crate::connection::Connection;
use gnunet_types::{Error, Rejected};
use gnunet_wire::official::{Frame, FrameBuffer};

enum PrefixSource<'a> {
    Borrowed(&'a [u8]),
    Shared(&'a SharedFrame),
}

impl<'a> PrefixSource<'a> {
    fn bytes(&self) -> &'a [u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            Self::Shared(frame) => frame.bytes(),
        }
    }
}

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
        self.tx.trim_after_drain();
    }
}

/// Borrow an outgoing queue without access to its socket or RX cursor.
pub struct SendQueue<'io, Origin: Copy> {
    tx: &'io mut FrameTx<Origin>,
}

impl<'io, Origin: Copy> SendQueue<'io, Origin> {
    pub(super) fn new(tx: &'io mut FrameTx<Origin>) -> Self {
        Self { tx }
    }

    #[cfg(test)]
    pub(in crate::framing) fn transmit(&self) -> &FrameTx<Origin> {
        self.tx
    }

    /// Check logical wire capacity for one frame in the requested class.
    #[must_use]
    pub fn capacity(&self, bytes: usize, class: Class) -> bool {
        self.tx.capacity(bytes, class)
    }

    /// Check whether the next admission can keep this whole allocation without
    /// a compact copy. Reservations and any later admissions are separate.
    #[must_use]
    pub fn can_retain_backing(&self, bytes: usize, backing: usize, class: Class) -> bool {
        backing >= bytes
            && self.capacity(bytes, class)
            && self
                .tx
                .bodies
                .fits(BodyBacking::new(bytes, backing), &self.tx.limits)
    }

    /// Preflight one frame's wire budget and queue metadata. An original whose
    /// backing allocation cannot fit will still need compact storage.
    pub fn reserve(&mut self, bytes: usize, class: Class) -> Result<(), Error> {
        self.reserve_checked(bytes, class, || Ok(()))
    }

    // Refuse unavailable credit before decoding, and malformed bytes before growing the FIFO.
    fn reserve_checked<T>(
        &mut self,
        bytes: usize,
        class: Class,
        validate: impl FnOnce() -> Result<T, Error>,
    ) -> Result<T, Error> {
        if self.tx.phase != WritePhase::Open {
            return Err(Error::Closed);
        }
        let budget = self.tx.limits.budget(class);
        if !self.tx.fits_wire(bytes, budget) {
            return Err(Error::WouldBlock);
        }
        let checked = validate()?;
        let queue = &mut self.tx.output;
        if queue.len() == queue.capacity() {
            // A request/reply stream can reuse one slot indefinitely. Grow only
            // when frames actually overlap, within the selected class's limit.
            let target = queue.capacity().saturating_mul(2).max(1).min(budget.frames);
            queue
                .try_reserve_exact(target - queue.len())
                .map_err(|_| Error::Capacity)?;
        }
        Ok(checked)
    }

    /// Preflight one short frame's admission, including a pooled body slot.
    /// Until the next enqueue, the caller must prevent intervening admissions
    /// and any pruning of idle storage. This does not charge the wire budget.
    ///
    /// # Errors
    /// Rejects exhausted queue/class capacity, unsupported pooled lengths and
    /// allocation failure.
    pub fn reserve_short(&mut self, bytes: usize, class: Class) -> Result<(), Error> {
        self.reserve(bytes, class)?;
        self.tx
            .short
            .reserve(bytes, self.tx.limits.budget(class).frames)
    }

    /// Move a complete frame, compacting only when its backing cannot fit.
    /// Rejection returns the original frame and identity.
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

    /// Admit unique or shared storage, compacting only when its backing cannot
    /// fit. Rejection returns the original storage handle and identity.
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
        view: impl Fn(&Body) -> (&[u8], usize),
    ) -> Result<(), AdmissionFailure<Origin, Body>> {
        let (bytes, _) = view(&frame);
        let checked = self.reserve_checked(bytes.len(), class, || Frame::decode(bytes));
        if let Err(reason) = checked {
            return Err(Rejected {
                reason,
                value: (frame, origin),
            });
        }
        self.publish_or_copy(frame, origin, class, |frame| {
            let (bytes, capacity) = view(frame);
            ([bytes, &[]], capacity)
        })
    }

    /// Copy an official prefix and retain its shared suffix if the backing fits.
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
        self.enqueue_split(PrefixSource::Borrowed(prefix), suffix.into(), origin, class)
    }

    /// Move prepared parts as one frame, copying only if their backing cannot
    /// fit. Rejection returns the original parts and identity.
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
        self.publish_or_copy(frame, origin, class, split_view)
    }

    /// Admit a complete frame by transferring both original byte owners.
    /// Copies into compact storage if their layout or backing cannot be kept.
    /// On refusal, returns both owners and the original correlation.
    pub fn enqueue_owned_parts(
        &mut self,
        prefix: OwnedFrame,
        suffix: FrameStorage,
        origin: Origin,
        class: Class,
    ) -> Result<(), AdmissionFailure<Origin, (OwnedFrame, FrameStorage)>> {
        if suffix.is_empty() {
            return self.enqueue_owned(prefix, origin, class).map_err(|err| {
                let (prefix, origin) = err.value;
                Rejected {
                    reason: err.reason,
                    value: ((prefix, suffix), origin),
                }
            });
        }
        let len = match FrameParts::new(prefix.bytes(), suffix.bytes()).and_then(|parts| {
            let len = parts.encoded_len();
            self.reserve(len, class)?;
            Ok(len)
        }) {
            Ok(len) => len,
            Err(reason) => {
                return Err(Rejected {
                    reason,
                    value: ((prefix, suffix), origin),
                });
            }
        };
        let backing = prefix
            .retained_bytes()
            .checked_add(suffix.retained_bytes())
            .map(|capacity| BodyBacking::new(len, capacity));
        let (prefix, suffix) = if backing.is_some_and(|b| self.tx.bodies.fits(b, &self.tx.limits)) {
            match PrefixedFrame::try_adopt(prefix, suffix) {
                Ok(frame) => {
                    self.tx.publish_reserved(frame.into(), origin);
                    return Ok(());
                }
                Err(parts) => parts,
            }
        } else {
            (prefix, suffix)
        };
        self.copy_parts([prefix.bytes(), suffix.bytes()], origin, class)
            .map_err(|reason| Rejected {
                reason,
                value: ((prefix, suffix), origin),
            })
    }

    /// Admit an official frame from two immutable shared allocations.
    /// The suffix can refer to a range at the end of its original allocation.
    /// When their backing cannot fit, copy only the visible prefix and suffix.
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
        self.enqueue_split(PrefixSource::Shared(prefix), suffix.into(), origin, class)
    }

    fn enqueue_split(
        &mut self,
        source: PrefixSource<'_>,
        suffix: SharedFrameTail,
        origin: Origin,
        class: Class,
    ) -> Result<(), Error> {
        let prefix = source.bytes();
        let payload = suffix.bytes();
        let len = prefix
            .len()
            .checked_add(payload.len())
            .ok_or(Error::Overflow)?;
        let parts = self.reserve_checked(len, class, || {
            let parts = FrameParts::new(prefix, payload)?;
            if payload.is_empty() {
                return Err(Error::InvalidInput);
            }
            Ok(parts)
        })?;
        let backing = match source {
            PrefixSource::Borrowed(_) => {
                Some(BodyBacking::new(payload.len(), suffix.retained_bytes()))
            }
            PrefixSource::Shared(prefix) => prefix
                .retained_bytes()
                .checked_add(suffix.retained_bytes())
                .map(|capacity| BodyBacking::new(len, capacity)),
        };
        if backing.is_none_or(|backing| !self.tx.bodies.fits(backing, &self.tx.limits)) {
            return self.copy_parts(parts.slices(), origin, class);
        }
        let owned_prefix = match source {
            PrefixSource::Borrowed(prefix) => {
                let pooled = self
                    .tx
                    .short
                    .stage(prefix.len(), self.tx.limits.budget(class).frames)
                    .map(|mut draft| {
                        draft.bytes().copy_from_slice(prefix);
                        draft.commit()
                    });
                if let Some(prefix) = pooled {
                    self.tx
                        .publish_reserved(OutboundFrame::PooledPrefix { prefix, suffix }, origin);
                    return Ok(());
                }
                FramePrefix::copy(prefix)?
            }
            PrefixSource::Shared(prefix) => FramePrefix::Shared(prefix.clone()),
        };
        // Check the actual result as a copied prefix can have allocator spare.
        let frame = PrefixedFrame::new(owned_prefix, suffix)?;
        self.publish_or_copy(frame, origin, class, split_view)
            .map_err(|r| r.reason)
    }

    fn publish_or_copy<Body: Into<OutboundFrame>>(
        &mut self,
        frame: Body,
        origin: Origin,
        class: Class,
        view: impl FnOnce(&Body) -> ([&[u8]; 2], usize),
    ) -> Result<(), AdmissionFailure<Origin, Body>> {
        let (parts, capacity) = view(&frame);
        let len = parts[0].len() + parts[1].len();
        if self
            .tx
            .bodies
            .fits(BodyBacking::new(len, capacity), &self.tx.limits)
        {
            self.tx.publish_reserved(frame.into(), origin);
            return Ok(());
        }
        self.copy_parts(parts, origin, class)
            .map_err(|reason| Rejected {
                reason,
                value: (frame, origin),
            })
    }

    /// Validate and copy a complete frame into securely owned storage.
    pub fn enqueue_copy(
        &mut self,
        bytes: &[u8],
        origin: Origin,
        class: Class,
    ) -> Result<(), Error> {
        self.reserve_checked(bytes.len(), class, || Frame::decode(bytes))?;
        self.copy_parts([bytes, &[]], origin, class)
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
        self.copy_parts(parts.slices(), origin, class)
    }

    fn copy_parts(
        &mut self,
        [prefix, payload]: [&[u8]; 2],
        origin: Origin,
        class: Class,
    ) -> Result<(), Error> {
        let len = prefix.len() + payload.len();
        let frame = match self
            .tx
            .short
            .stage(len, self.tx.limits.budget(class).frames)
        {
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

    /// Encode one frame in the final allocation. The encoder runs only after
    /// reserving queue space and checking that the backing allocation fits.
    /// It must report the declared length; no draft is sent on error.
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
        self.enqueue_encoded_with_origin(len, class, encode, || Ok(origin))
            .map(|_| ())
    }

    /// Encode in the final storage and obtain the origin just before publication.
    /// The origin callback runs only after the backing and complete wire frame
    /// pass admission. A refused origin leaves the draft unpublished.
    ///
    /// # Errors
    /// Returns admission, encoding or origin errors without adding a frame.
    pub fn enqueue_encoded_with_origin(
        &mut self,
        len: usize,
        class: Class,
        encode: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
        origin: impl FnOnce() -> Result<Origin, Error>,
    ) -> Result<Origin, Error> {
        self.reserve(len, class)?;
        let (frame, origin) = match self
            .tx
            .short
            .stage(len, self.tx.limits.budget(class).frames)
        {
            Some(mut draft) => {
                encode_frame(draft.bytes(), encode)?;
                let origin = origin()?;
                (OutboundFrame::Short(draft.commit()), origin)
            }
            None => {
                let mut frame = FrameBuffer::zeroed(len, 0)?;
                if !self.tx.bodies.fits(
                    BodyBacking::new(len, frame.retained_bytes()),
                    &self.tx.limits,
                ) {
                    return Err(Error::Capacity);
                }
                encode_frame(frame.bytes_mut(), encode)?;
                let origin = origin()?;
                (frame.freeze().into(), origin)
            }
        };
        self.tx.publish_reserved(frame, origin);
        Ok(origin)
    }

    fn push_prepared(&mut self, frame: OutboundFrame, origin: Origin) -> Result<(), Error> {
        // Short frames add no separate body capacity, so a committed slot
        // cannot fail publication after the queue's reserve step.
        if !self.tx.bodies.fits(frame.backing(), &self.tx.limits) {
            return Err(Error::Capacity);
        }
        self.tx.publish_reserved(frame, origin);
        Ok(())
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

fn split_view(frame: &PrefixedFrame) -> ([&[u8]; 2], usize) {
    (frame.slices(), frame.retained_bytes())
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
    receive_bounds: ReadBounds,
}

impl<Origin: Copy> StagedFrames<Origin> {
    pub(in crate::framing) fn new(limits: SendLimits, receive_bounds: ReadBounds) -> Self {
        Self {
            tx: FrameTx::new(limits),
            receive_bounds,
        }
    }

    /// Number of frames waiting for a connection.
    #[must_use]
    pub fn queued_frames(&self) -> usize {
        self.tx.queued_frames()
    }

    /// Admit or cancel staged originals without performing any I/O.
    pub fn send_queue(&mut self) -> SendQueue<'_, Origin> {
        self.tx.send_queue()
    }

    /// Transfer all staged frames to a fresh physical owner in FIFO order,
    /// leaving this staging queue empty. No frame is copied or written here.
    #[must_use]
    pub fn bind(&mut self, connection: Connection) -> Framed<Origin> {
        self.bind_with_receive_storage(connection, ReceiveStorage::Reuse)
    }

    /// Bind staged output and choose the new connection's receive storage policy.
    /// Preserve the receive size limit. No prior receive bytes carry over.
    #[must_use]
    pub fn bind_with_receive_storage(
        &mut self,
        connection: Connection,
        receive: ReceiveStorage,
    ) -> Framed<Origin> {
        let fresh = FrameTx::new(self.tx.limits);
        Framed::from_parts(
            connection,
            std::mem::replace(&mut self.tx, fresh),
            self.receive_bounds,
            receive,
            (),
        )
    }
}
