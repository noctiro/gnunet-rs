//! Persistent bounded official framing on one uniquely owned physical MQ.
//!
//! Framing reports bytes, never service credit, authentication or processing.
//! Ready RX storage is retained until explicitly released. A started TX frame
//! can only drain on its original socket or be discarded by retiring that MQ.
mod limits;
mod receive;
mod transmit;

use crate::connection::Connection;
use gnunet_types::{Error, Rejected};
use gnunet_wire::official::FrameBuffer;
pub use gnunet_wire::official::{
    FrameInput, FrameParts, FrameStorage, HEADER_LEN, MAX_MESSAGE_SIZE, OwnedFrame, SharedFrame,
    SharedFrameTail,
};
pub use limits::{Accounting, Budget, Class, Limits};
pub use receive::{
    BufferedReadStep, FrameReadError, FrameReader, ReadBounds, ReceiveAhead, ReceiveLayout,
    ReceiveStorage,
};
use std::{
    io,
    task::{Context, Poll},
};
use transmit::FrameTx;
pub use transmit::{FixedFrameSpare, PrefixedFrame, SendQueue, StagedFrames};

/// One physical RX step. EOF is not a processed frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ReadStep {
    /// Actual positive native input; complete storage stays until explicit release.
    Progress {
        /// Actual byte count from this native read.
        bytes: usize,
        /// Whether the complete current frame is now available.
        complete: bool,
    },
    /// Clean EOF between frames. A partial frame instead returns UnexpectedEof.
    Eof,
}
/// Distinguish transport wait from a locally deferred RX step. This carries no
/// epoch or application authority; an enclosing owner checks its retained input.
#[derive(Debug)]
pub enum ReadPoll {
    /// The original connection's native read returned Pending on this poll.
    NativePending,
    /// Existing complete/ended input or an interrupted read requires a later
    /// owner step; this is not evidence of a waiting native receive source.
    Deferred,
    /// One actual read result, with the same partial-cursor semantics as ReadStep.
    Ready(io::Result<ReadStep>),
}
/// Actual progress of one original frame, carrying the caller's opaque identity.
/// A completed physical write grants no service/window/delivery authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WriteProgress<Origin> {
    /// Exact caller-supplied original operation identity; framing never creates it.
    pub origin: Origin,
    /// Actual positive native transferred byte count.
    pub bytes: usize,
    /// Whether all bytes of this original frame have physically transferred.
    pub complete: bool,
}
/// One actual native write for a stream with no per-operation origin authority.
/// This deliberately supplies no synthetic per-frame operation receipts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StreamWriteProgress {
    /// Actual positive bytes transferred by exactly one native write operation.
    pub bytes: usize,
    /// Number of original frame records fully drained by that operation.
    pub completed_frames: usize,
}
/// Admission failure returns the unchanged original bytes and opaque identity.
pub type AdmissionFailure<Origin, Body = OwnedFrame> = Rejected<(Body, Origin)>;
/// One physical connection with private persistent RX/TX state.
///
/// Removing a started frame, swapping the socket or clearing its queue is not
/// exposed. Start another owner after retiring a physical MQ. Opaque origins
/// retain the enclosing domain's brands/epochs; this layer grants none of them.
/// Report every returned positive write to that original owner before processing
/// further service frames. Dropping a waiting future preserves all these fields.
pub struct Framed<Origin: Copy, Ahead = ()> {
    // Close the physical owner (and its dependent lease) before wiping buffers.
    rx: Option<FramedRx<Ahead>>,
    tx: FrameTx<Origin>,
    // Keep the checked bounds even after the physical reader retires.
    receive_bounds: ReadBounds,
}

/// One connection and its receive state, for owners with a separate send queue.
pub struct FramedRx<Ahead> {
    reader: FrameReader,
    ahead: Ahead,
}

impl<const N: usize> FramedRx<ReceiveAhead<N>> {
    /// Bind inline staging to this connection. Each read is limited by both
    /// `N` and the checked read slice, even for frame limits smaller than `N`.
    ///
    /// # Errors
    /// Returns [`Error::Capacity`] for staging outside the wire size range.
    pub fn with_read_ahead(connection: Connection, bounds: ReadBounds) -> Result<Self, Error> {
        Ok(Self {
            reader: bounds.bind(connection),
            ahead: ReceiveAhead::new(MAX_MESSAGE_SIZE)?,
        })
    }

    /// Advance one frame with at most one native read. A staged successor waits
    /// for release and uses the allocation allowance at its own header boundary.
    /// Only positive native byte counts indicate new transport activity.
    ///
    /// # Errors
    /// As for [`FrameReader::poll_read_bounded`]. Retire on EOF or terminal error.
    pub fn poll_read_bounded<E: From<FrameReadError>>(
        &mut self,
        cx: &mut Context<'_>,
        storage_limit: impl FnOnce() -> Result<usize, E>,
    ) -> Poll<Result<BufferedReadStep, E>> {
        self.ahead.poll_bounded(&mut self.reader, cx, storage_limit)
    }

    /// Inspect the current frame and heap usage without detaching the cursor.
    #[must_use]
    pub fn reader(&self) -> &FrameReader {
        &self.reader
    }

    /// Wipe a completed frame, preserving any staged successor.
    pub fn release(&mut self) -> bool {
        self.reader.release()
    }

    /// Poll one write without disturbing the receive cursor.
    pub fn poll_write(&mut self, cx: &mut Context<'_>, bytes: &[u8]) -> Poll<io::Result<usize>> {
        self.reader.poll_write(cx, bytes)
    }
}

impl<Origin: Copy> Framed<Origin> {
    /// Own one original connection without allocating frame storage or performing I/O.
    pub fn new(connection: Connection, limits: Limits) -> Result<Self, Error> {
        Self::with_receive_storage(connection, limits, ReceiveStorage::Reuse)
    }
    /// Own one connection with the selected receive buffer policy. The receive
    /// storage commitment remains bounded by `limits.frame_bytes`.
    pub fn with_receive_storage(
        connection: Connection,
        limits: Limits,
        receive: ReceiveStorage,
    ) -> Result<Self, Error> {
        Self::with_receive_limit(connection, limits, limits.frame_bytes, receive)
    }

    /// Use an independent receive frame limit without widening it to match
    /// outgoing responses. The receive header is checked before allocating a body.
    ///
    /// # Errors
    /// Returns [`Error::Capacity`] if either frame limit, the queue budget, or
    /// the I/O slice size is invalid.
    pub fn with_receive_limit(
        connection: Connection,
        limits: Limits,
        receive_frame_bytes: usize,
        receive: ReceiveStorage,
    ) -> Result<Self, Error> {
        let (send, receive_bounds) = limits.checked(receive_frame_bytes)?;
        Ok(Self::from_parts(
            connection,
            FrameTx::new(send),
            receive_bounds,
            receive,
            (),
        ))
    }
    /// Poll at most one exact native RX operation on this original connection.
    /// A terminal error requires retiring or dropping this owner before a new
    /// epoch/connection. It retains partial storage until then; canceled waits
    /// and Interrupted must retain the original cursor and are not terminal.
    pub fn poll_read(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<ReadStep>> {
        match self.poll_read_observed(cx) {
            ReadPoll::NativePending | ReadPoll::Deferred => Poll::Pending,
            ReadPoll::Ready(result) => Poll::Ready(result),
        }
    }

    /// The same single RX operation with an explicit distinction between a
    /// transport wait and local deferral. Interrupted input never grants native
    /// idleness. Body storage grows only after validating the complete header.
    pub fn poll_read_observed(&mut self, cx: &mut Context<'_>) -> ReadPoll {
        let Some(rx) = self.rx.as_mut() else {
            return ReadPoll::Deferred;
        };
        if !rx.reader.is_reading() {
            return ReadPoll::Deferred;
        }
        match rx.reader.poll_read(cx) {
            Poll::Pending => {
                self.tx.trim_idle();
                ReadPoll::NativePending
            }
            Poll::Ready(Err(FrameReadError::Io(error)))
                if error.kind() == io::ErrorKind::Interrupted =>
            {
                cx.waker().wake_by_ref();
                ReadPoll::Deferred
            }
            Poll::Ready(result) => ReadPoll::Ready(result.map_err(io::Error::from)),
        }
    }
}

impl<Origin: Copy, const N: usize> Framed<Origin, ReceiveAhead<N>> {
    /// Own a stream with `N` additional inline read-ahead bytes. The staging
    /// buffer is fixed at construction; receive heap budgets are unchanged.
    ///
    /// # Errors
    /// Returns [`Error::Capacity`] if the limits are invalid or `N` falls
    /// outside the inclusive range from the common header to the RX frame limit.
    pub fn with_read_ahead(
        connection: Connection,
        limits: Limits,
        receive: ReceiveStorage,
    ) -> Result<Self, Error> {
        let (send, receive_bounds) = limits.checked(limits.frame_bytes)?;
        let ahead = ReceiveAhead::new(limits.frame_bytes)?;
        Ok(Self::from_parts(
            connection,
            FrameTx::new(send),
            receive_bounds,
            receive,
            ahead,
        ))
    }

    /// Advance at most one current frame and perform at most one native read.
    /// Buffered successors stay with this connection across canceled polls
    /// and are not visible until the owner releases or takes the current frame.
    ///
    /// # Errors
    /// Malformed, truncated, or failed input requires retiring the connection.
    pub fn poll_read_ahead(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<BufferedReadStep>> {
        let Some(rx) = self.rx.as_mut().filter(|rx| rx.reader.is_reading()) else {
            return Poll::Pending;
        };
        match rx.poll_read_bounded(cx, || Ok(usize::MAX)) {
            Poll::Pending => {
                self.tx.trim_idle();
                Poll::Pending
            }
            Poll::Ready(Err(FrameReadError::Io(error)))
                if error.kind() == io::ErrorKind::Interrupted =>
            {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(result) => Poll::Ready(result.map_err(io::Error::from)),
        }
    }
}

impl<Origin: Copy, Ahead> Framed<Origin, Ahead> {
    fn from_parts(
        connection: Connection,
        tx: FrameTx<Origin>,
        receive_bounds: ReadBounds,
        receive: ReceiveStorage,
        ahead: Ahead,
    ) -> Self {
        Self {
            rx: Some(FramedRx {
                reader: receive_bounds.bind_with_storage(connection, receive),
                ahead,
            }),
            tx,
            receive_bounds,
        }
    }
    /// Dynamic storage attributed to this connection: RX capacity, TX owner-table
    /// capacity, short-frame storage and every separate frame's byte capacity.
    /// A shared body is attributed in full to each queue using it. Do not sum
    /// these values to measure unique process heap. Reference counts, inline
    /// owner metadata, allocator overhead and socket buffers are separate.
    /// This reads no payload and performs no allocation, native IO or mutation.
    pub fn retained_storage_bytes(&self) -> Result<usize, Error> {
        self.storage_bytes(self.rx.as_ref().map_or(0, |rx| rx.reader.retained_bytes()))
    }
    /// Current TX storage plus the live connection's maximum RX allocation.
    /// Use this for an admission budget that must cover later receive growth.
    /// TX admissions can change this value; inline metadata is accounted separately.
    pub fn storage_commitment_bytes(&self) -> Result<usize, Error> {
        let rx_bytes = self.rx.as_ref().map_or(0, |rx| rx.reader.frame_limit());
        self.storage_bytes(rx_bytes)
    }
    fn storage_bytes(&self, rx_bytes: usize) -> Result<usize, Error> {
        self.tx
            .retained_bytes()?
            .checked_add(rx_bytes)
            .ok_or(Error::Overflow)
    }
    /// Change only the explicit extra budget, without reordering admitted work.
    pub fn set_reserved(&mut self, budget: Budget) -> Result<(), Error> {
        self.tx.set_reserved(budget)
    }
    /// Charged wire bytes under this owner's declared accounting policy.
    #[must_use]
    pub fn charged_bytes(&self) -> usize {
        self.tx.charged_bytes()
    }
    /// Actual queued suffix bytes, independent of accounting and peer delivery.
    #[must_use]
    pub fn remaining_bytes(&self) -> usize {
        self.tx.remaining()
    }
    /// Actual bytes already written from the currently incomplete head frame.
    #[must_use]
    pub fn written_prefix_bytes(&self) -> usize {
        self.tx.written_prefix_bytes()
    }
    /// Original identity of the FIFO head, including during a partial write.
    /// Observing it neither transfers a frame nor advances the write cursor.
    #[must_use]
    pub fn front_origin(&self) -> Option<Origin> {
        self.tx.front_origin()
    }
    /// Original queued frame count, including a partially written head.
    #[must_use]
    pub fn queued_frames(&self) -> usize {
        self.tx.queued_frames()
    }
    /// Inspect the original queued metadata in FIFO order, including a
    /// partially written head. Completed and cancelled frames are absent.
    pub fn queued_origins(&self) -> impl ExactSizeIterator<Item = &Origin> {
        self.tx.queued_origins()
    }
    /// Explicit logical wire capacity. This is not an exact RSS bound.
    #[must_use]
    pub fn capacity(&self, bytes: usize, class: Class) -> bool {
        self.tx.capacity(bytes, class)
    }
    /// Borrow outgoing admission and cancellation without access to the stream.
    pub fn send_queue(&mut self) -> SendQueue<'_, Origin> {
        self.tx.send_queue()
    }
    /// Borrow the original complete input and disjoint outgoing queue together.
    /// The input stays retained until released by this connection's owner.
    pub fn frame_and_send_queue(&mut self) -> Option<(&[u8], SendQueue<'_, Origin>)> {
        Some((self.rx.as_ref()?.reader.frame()?, self.tx.send_queue()))
    }
    /// Process one complete input in place while admitting disjoint replies.
    /// The input is wiped and released on return or unwind, even if the
    /// callback refuses. Partial input is left in place.
    pub fn consume_frame_with_send_queue<R>(
        &mut self,
        consume: impl FnOnce(&mut [u8], SendQueue<'_, Origin>) -> R,
    ) -> Option<R> {
        let reader = &mut self.rx.as_mut()?.reader;
        let queue = self.tx.send_queue();
        reader.consume_frame_mut(|frame| consume(frame, queue))
    }
    /// Preflight queue metadata for an enqueue in this owner step. Preallocate
    /// a compact final body before irreversible domain work to avoid a copy.
    pub fn reserve(&mut self, bytes: usize, class: Class) -> Result<(), Error> {
        self.send_queue().reserve(bytes, class)
    }
    /// Admit an immutable frame and identity. Move the original allocation if
    /// it fits the backing budget; otherwise copy only the visible frame.
    pub fn enqueue_owned(
        &mut self,
        frame: OwnedFrame,
        origin: Origin,
        class: Class,
    ) -> Result<(), AdmissionFailure<Origin>> {
        self.send_queue().enqueue_owned(frame, origin, class)
    }
    /// Admit unique or shared storage. Each recipient spends its own queue
    /// budget and gets its own write cursor. Copy only if the backing cannot fit.
    pub fn enqueue_frame(
        &mut self,
        frame: FrameStorage,
        origin: Origin,
        class: Class,
    ) -> Result<(), AdmissionFailure<Origin, FrameStorage>> {
        self.send_queue().enqueue_frame(frame, origin, class)
    }
    /// Share a contiguous head if its complete wire bytes match.
    /// The prefix and suffix are compared without joining them. Queue-local
    /// short frames move to independent storage so the shared frame can outlive
    /// the queue. Sharing preserves the wire charge, origin and write cursor.
    ///
    /// # Errors
    /// An allocation failure leaves the queue untouched.
    pub fn try_share_front(
        &mut self,
        prefix: &[u8],
        suffix: &[u8],
    ) -> Result<Option<SharedFrame>, Error> {
        self.tx.try_share_front(prefix, suffix)
    }
    /// Preflight and copy one borrowed frame into securely owned storage.
    pub fn enqueue_copy(
        &mut self,
        bytes: &[u8],
        origin: Origin,
        class: Class,
    ) -> Result<(), Error> {
        self.send_queue().enqueue_copy(bytes, origin, class)
    }
    /// Remove only contiguous, zero-written originals in FIFO order.
    /// See [`SendQueue::remove_unwritten`] for the callback contract.
    pub fn remove_unwritten(
        &mut self,
        matches: impl FnMut(Origin, &[u8]) -> bool,
        removed: impl FnMut(Origin, usize),
    ) -> usize {
        self.send_queue().remove_unwritten(matches, removed)
    }
    /// Bytes assigned to the current input head, complete or partial. This
    /// includes a malformed header but excludes bytes still staged by read-ahead.
    /// Explicit release or physical retirement resets the count. It grants no
    /// frame-processing or delivery authority.
    #[must_use]
    pub fn read_progress_bytes(&self) -> usize {
        self.rx.as_ref().map_or(0, |rx| rx.reader.used())
    }
    /// Current complete frame. Dropping this borrow does not release its storage.
    #[must_use]
    pub fn frame(&self) -> Option<&[u8]> {
        self.rx.as_ref()?.reader.frame()
    }
    /// Mutable complete-frame access for typed consumers that erase secret fields.
    /// It cannot change its retained length or touch a following frame.
    #[must_use]
    pub fn frame_mut(&mut self) -> Option<&mut [u8]> {
        self.rx.as_mut()?.reader.frame_mut()
    }
    /// Wipe/release only complete current storage. This sends no ACK and reports
    /// no processing result. A premature call leaves any partial cursor intact.
    pub fn release_frame(&mut self) -> bool {
        self.rx.as_mut().is_some_and(|rx| rx.reader.release())
    }
    /// Move a complete body out of this cursor without copying, including any
    /// reusable backing. Partial and header-only input stays in place.
    #[must_use]
    pub fn take_body_frame(&mut self) -> Option<OwnedFrame> {
        self.rx.as_mut()?.reader.take_body_frame()
    }
    /// Erase consumed body bytes and reuse the backing at an empty frame
    /// boundary if its original slot is free and it fits the receive limit.
    /// Otherwise drop it. This does not affect staged input or write progress.
    pub fn recycle_body_frame(&mut self, frame: OwnedFrame) {
        if let Some(rx) = &mut self.rx {
            rx.reader.recycle_body_frame(frame);
        }
    }
    /// Offer a detached payload without interpreting it as a wire frame.
    /// At an empty read boundary the transfer slot can keep its erased backing,
    /// including hidden prefix and spare capacity, within the receive limit.
    pub fn recycle_payload(&mut self, payload: OwnedFrame) {
        if let Some(rx) = &mut self.rx {
            rx.reader.recycle_payload(payload);
        }
    }
    /// Move a complete, separately allocated large frame to a new owner. This
    /// resets the read cursor without copying or acknowledging the frame. A
    /// partial, small or cached frame stays on this connection and returns `None`.
    #[must_use]
    pub fn take_large_frame(&mut self) -> Option<OwnedFrame> {
        self.with_frame_input(|mut input| {
            let len = input.bytes().len();
            if len <= receive::CACHE_REUSE_BYTES {
                return None;
            }
            input.take_buffer(0..=0, len).map(FrameBuffer::freeze)
        })?
    }
    /// Offer a complete frame and let an admitted consumer take its backing
    /// allocation if the receive policy allows. A borrow alone leaves the
    /// original frame on this stream, with the receive cursor unchanged.
    pub fn with_frame_input<R>(
        &mut self,
        use_frame: impl FnOnce(FrameInput<'_>) -> R,
    ) -> Option<R> {
        self.rx.as_mut()?.reader.with_frame_input(use_frame)
    }
    /// Offer one complete frame for transfer and release the input on return
    /// or unwind. Partial input is left in place. Use [`Self::with_frame_input`]
    /// when a refusal must keep the original available for retry.
    pub fn consume_frame_input<R>(
        &mut self,
        consume: impl FnOnce(FrameInput<'_>) -> R,
    ) -> Option<R> {
        self.rx.as_mut()?.reader.consume_frame_input(consume)
    }
    /// Offer a complete frame before deciding whether to retain it.
    /// Cached backing is transferable only within the given limit and when no
    /// larger than a fresh cache for this frame. If the backing is not moved,
    /// the original frame stays on the receive cursor.
    pub fn with_retainable_frame_input<R>(
        &mut self,
        capacity_limit: usize,
        use_frame: impl FnOnce(FrameInput<'_>) -> R,
    ) -> Option<R> {
        self.rx
            .as_mut()?
            .reader
            .with_retainable_frame_input(capacity_limit, use_frame)
    }
    /// Offer a complete input for transfer with access to the disjoint send queue.
    /// If the callback leaves the backing in place, the caller still owns the
    /// complete frame and must decide whether to release it.
    pub fn with_frame_input_and_send_queue<R>(
        &mut self,
        use_frame: impl FnOnce(FrameInput<'_>, SendQueue<'_, Origin>) -> R,
    ) -> Option<R> {
        let reader = &mut self.rx.as_mut()?.reader;
        let queue = self.tx.send_queue();
        reader.with_frame_input(|input| use_frame(input, queue))
    }
    /// Take the complete input as an owned frame and advance the receive cursor.
    /// Suitable backing moves without copying; partial input returns `None`.
    /// The capacity limit includes hidden headroom and spare capacity.
    ///
    /// # Errors
    /// Capacity refusal leaves the complete input on this connection.
    pub fn try_take_frame(&mut self, capacity_limit: usize) -> Result<Option<OwnedFrame>, Error> {
        match &mut self.rx {
            Some(rx) => rx.reader.try_take_frame(capacity_limit),
            None => Ok(None),
        }
    }
    /// Admit one complete input into bounded owned storage and advance its cursor.
    ///
    /// Reuse the original allocation when it fits the receiving budget. An
    /// oversized cache is copied before calling `admit`. The callback receives
    /// the visible frame and the actual retained capacity, including headroom
    /// and unused bytes. Partial input returns `None`.
    ///
    /// # Errors
    ///
    /// Capacity and admission errors leave the original complete frame ready.
    pub fn try_retain_frame<T>(
        &mut self,
        capacity_limit: usize,
        admit: impl FnOnce(&[u8], usize) -> Result<T, Error>,
    ) -> Result<Option<(OwnedFrame, T)>, Error> {
        match &mut self.rx {
            Some(rx) => rx.reader.try_retain_frame(capacity_limit, admit),
            None => Ok(None),
        }
    }
    /// Poll one original frame write; return exact native progress before the
    /// domain processes further service input. No credit or delivery is inferred.
    pub fn poll_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<WriteProgress<Origin>>> {
        self.poll_write_with_spares(cx, [])
    }

    /// Poll one original frame write, recovering compatible storage into `spare`
    /// only after the full frame is written. Progress carries the same original
    /// operation identity, including while the frame is still partial.
    pub fn poll_write_reusing(
        &mut self,
        cx: &mut Context<'_>,
        spare: &mut FixedFrameSpare,
    ) -> Poll<io::Result<WriteProgress<Origin>>> {
        self.poll_write_with_spares(cx, [spare])
    }

    /// Write one frame and offer its completed storage to the first empty
    /// matching spare. Partial writes keep the backing and operation identity.
    pub fn poll_write_with_spares<'a>(
        &mut self,
        cx: &mut Context<'_>,
        spares: impl IntoIterator<Item = &'a mut FixedFrameSpare>,
    ) -> Poll<io::Result<WriteProgress<Origin>>> {
        let Some(connection) = self.rx.as_ref().map(|rx| rx.reader.connection()) else {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        };
        self.tx.poll_tagged(connection, cx, spares)
    }
    /// Finish this original stream's write half after every admitted frame has
    /// drained. A nonempty queue returns WouldBlock without starting shutdown.
    /// Once started, new TX admission stays closed across canceled waits and
    /// repeated polls. Native errors require retiring this owner; they preserve
    /// their original cause and never authorize a replacement or replay.
    /// Success is local write-side shutdown, not peer delivery or read EOF. The
    /// original connection and its independent receive half remain owned here.
    pub fn poll_shutdown(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(connection) = self.rx.as_mut().map(|rx| rx.reader.connection_mut()) else {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        };
        self.tx.poll_shutdown(connection, cx)
    }
    /// Close this physical MQ before discarding partial originals and secrets.
    /// No reconnect, operation completion, replay or application callback occurs.
    pub fn retire(&mut self) {
        self.tx.retire(|| drop(self.rx.take()));
    }

    /// Close the original connection, erase its pending frames, and open an
    /// empty staging queue with the same budgets for newly admitted work.
    #[must_use]
    pub fn retire_for_replacement(&mut self) -> StagedFrames<Origin> {
        self.retire();
        self.tx.stage_empty(self.receive_bounds)
    }
}

impl<Ahead> Framed<(), Ahead> {
    /// Write a bounded batch of original frame slices with one native operation,
    /// bounded by the same byte quantum as tagged writes. This path is only for
    /// owners without per-operation origins; tagged `poll_write` remains one
    /// frame/one exact opaque identity. Every successful poll reports exactly
    /// one actual positive native write, with no intermediate synthetic receipt.
    pub fn poll_write_untracked_batch(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<StreamWriteProgress>> {
        self.poll_untracked(cx, None)
    }

    /// Write the same bounded FIFO batch, keeping at most one compatible
    /// allocation from a fully written frame in the caller's spare. Native
    /// progress, FIFO admission and partial-frame ownership are unchanged.
    pub fn poll_write_untracked_batch_reusing(
        &mut self,
        cx: &mut Context<'_>,
        spare: &mut FixedFrameSpare,
    ) -> Poll<io::Result<StreamWriteProgress>> {
        self.poll_untracked(cx, Some(spare))
    }

    fn poll_untracked(
        &mut self,
        cx: &mut Context<'_>,
        spare: Option<&mut FixedFrameSpare>,
    ) -> Poll<io::Result<StreamWriteProgress>> {
        let Some(connection) = self.rx.as_ref().map(|rx| rx.reader.connection()) else {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        };
        self.tx.poll_untracked(connection, cx, spare)
    }
}

#[cfg(test)]
#[path = "framing_tests.rs"]
mod tests;
