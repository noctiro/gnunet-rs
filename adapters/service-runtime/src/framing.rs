//! Persistent bounded official framing on one uniquely owned physical MQ.
//!
//! Framing reports bytes, never service credit, authentication or processing.
//! Ready RX storage is retained until explicitly released. A started TX frame
//! can only drain on its original socket or be discarded by retiring that MQ.
mod outbound;
mod receive;
mod send_queue;
mod short_frames;

use crate::connection::Connection;
use gnunet_types::{Error, Rejected};
pub use gnunet_wire::official::{
    FrameInput, FrameParts, FrameStorage, HEADER_LEN, MAX_MESSAGE_SIZE, OwnedFrame, SharedFrame,
    SharedFrameTail,
};
use outbound::OutboundFrame;
pub use outbound::{FixedFrameSpare, PrefixedFrame};
use receive::validate_read_limits;
pub use receive::{
    BufferedReadStep, FrameReadError, FrameReader, ReceiveAhead, ReceiveLayout, ReceiveStorage,
};
pub use send_queue::{SendQueue, StagedFrames};
use short_frames::ShortFrames;
use std::{
    collections::VecDeque,
    io,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::io::AsyncWrite;

// Keep small allocations warm without pinning peak capacity on idle streams.
const IDLE_REUSE_BYTES: usize = 4 * 1024;

/// Queue accounting selected by the enclosing domain's original budget.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Accounting {
    /// Charge whole admitted frame lengths until each completes.
    Retained,
    /// Charge remaining wire bytes, reclaiming every actual positive write.
    /// Physical storage also includes one written prefix and caller Vec capacity.
    Remaining,
}
/// Explicit queue resources; these fields carry no protocol meaning.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Budget {
    /// Maximum original frame records.
    pub frames: usize,
    /// Maximum charged wire bytes under the selected accounting policy.
    pub bytes: usize,
}
/// Original owner limits. A domain decides which messages may use extra budget.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Receive and outgoing single-frame limit, from 4 through 65535.
    pub frame_bytes: usize,
    /// Ordinary shared frame/byte capacity.
    pub ordinary: Budget,
    /// Additional capacity, explicitly selected by the domain for control work.
    pub reserved: Budget,
    /// Domain's original wire-byte accounting policy.
    pub accounting: Accounting,
    /// Maximum bytes offered in one native read/write operation; nonzero.
    pub io_slice_bytes: usize,
}
impl Limits {
    /// Validate native frame/queue resources without allocating or opening IO.
    pub fn validate(self) -> Result<(), Error> {
        validate_read_limits(self.frame_bytes, self.io_slice_bytes)?;
        if self.ordinary.frames == 0 || self.ordinary.bytes < HEADER_LEN {
            return Err(Error::Capacity);
        }
        self.ordinary
            .frames
            .checked_add(self.reserved.frames)
            .ok_or(Error::Capacity)?;
        let bytes = self
            .ordinary
            .bytes
            .checked_add(self.reserved.bytes)
            .ok_or(Error::Capacity)?;
        if self.accounting == Accounting::Remaining {
            bytes.checked_add(self.frame_bytes).ok_or(Error::Capacity)?;
        }
        Ok(())
    }

    fn budget(&self, class: Class) -> Budget {
        match class {
            Class::Ordinary => self.ordinary,
            Class::Reserved => Budget {
                frames: self.ordinary.frames + self.reserved.frames,
                bytes: self.ordinary.bytes + self.reserved.bytes,
            },
        }
    }
}
/// Queue budget selection, without inspecting any business message type.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Class {
    /// Use only ordinary limits.
    Ordinary,
    /// Use the ordinary limits plus the explicit additional budget.
    Reserved,
}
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
struct FrameTx<Origin> {
    phase: WritePhase,
    output: VecDeque<Out<Origin>>,
    short: ShortFrames,
    // FIFO writes can advance only the head; every later frame is unwritten.
    head_written: usize,
    retained: usize,
    body_capacity: usize,
}
impl<Origin> Default for FrameTx<Origin> {
    fn default() -> Self {
        Self {
            phase: WritePhase::Open,
            output: VecDeque::new(),
            short: ShortFrames::default(),
            head_written: 0,
            retained: 0,
            body_capacity: 0,
        }
    }
}
impl<Origin> FrameTx<Origin> {
    fn charge(&self, accounting: Accounting) -> usize {
        match accounting {
            Accounting::Retained => self.retained,
            Accounting::Remaining => self.remaining(),
        }
    }

    fn remaining(&self) -> usize {
        self.retained - self.head_written
    }

    fn capacity(&self, limits: &Limits, bytes: usize, budget: Budget) -> bool {
        if self.phase != WritePhase::Open || !(HEADER_LEN..=limits.frame_bytes).contains(&bytes) {
            return false;
        }
        self.output.len() < budget.frames
            && bytes <= budget.bytes.saturating_sub(self.charge(limits.accounting))
    }

    fn push<Body: Into<OutboundFrame>>(
        &mut self,
        frame: Body,
        origin: Origin,
        body_capacity: usize,
    ) -> Result<(), AdmissionFailure<Origin, Body>> {
        let Some(capacity) = self.body_capacity.checked_add(body_capacity) else {
            return Err(Rejected {
                reason: Error::Overflow,
                value: (frame, origin),
            });
        };
        self.body_capacity = capacity;
        self.publish_reserved(frame.into(), origin);
        Ok(())
    }

    fn publish_reserved(&mut self, frame: OutboundFrame, origin: Origin) {
        self.retained += frame.len();
        self.output.push_back(Out { frame, origin });
    }

    fn release_body(&mut self, frame: OutboundFrame, spare: Option<&mut FixedFrameSpare>) -> usize {
        let len = frame.len();
        self.retained -= len;
        self.body_capacity -= frame.external_bytes();
        match frame {
            OutboundFrame::Short(frame) => self.short.release(frame),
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
        completed
    }

    fn trim_idle(&mut self) {
        if !self.output.is_empty() {
            return;
        }
        let table = self.output.capacity() * size_of::<Out<Origin>>();
        let remaining = if table > IDLE_REUSE_BYTES {
            self.output = VecDeque::new();
            0
        } else {
            IDLE_REUSE_BYTES - table
        };
        if self.short.retained_bytes() > remaining {
            self.short = ShortFrames::default();
        }
    }
}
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
    limits: Limits,
}

struct FramedRx<Ahead> {
    reader: FrameReader,
    ahead: Ahead,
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
        limits.validate()?;
        Ok(Self::from_parts(
            connection,
            limits,
            FrameTx::default(),
            receive,
            (),
        ))
    }
    fn with_tx(
        connection: Connection,
        limits: Limits,
        tx: FrameTx<Origin>,
        receive: ReceiveStorage,
    ) -> Self {
        Self::from_parts(connection, limits, tx, receive, ())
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
        limits.validate()?;
        let ahead = ReceiveAhead::new(limits.frame_bytes)?;
        Ok(Self::from_parts(
            connection,
            limits,
            FrameTx::default(),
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
        match rx.ahead.poll(&mut rx.reader, cx) {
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
        limits: Limits,
        tx: FrameTx<Origin>,
        receive: ReceiveStorage,
        ahead: Ahead,
    ) -> Self {
        Self {
            rx: Some(FramedRx {
                reader: FrameReader::with_valid_limits(
                    connection,
                    limits.frame_bytes,
                    limits.io_slice_bytes,
                    receive,
                ),
                ahead,
            }),
            tx,
            limits,
        }
    }
    /// Dynamic storage attributed to this connection: RX capacity, TX owner-table
    /// capacity, short-frame storage and every separate frame's byte capacity.
    /// A shared body is attributed in full to each queue using it. Do not sum
    /// these values to measure unique process heap. Reference counts, inline
    /// owner metadata, allocator overhead and socket buffers are separate.
    /// This reads no payload and performs no allocation, native IO or mutation.
    pub fn retained_storage_bytes(&self) -> Result<usize, Error> {
        self.storage_bytes(self.rx.as_ref().map_or(0, |rx| rx.reader.capacity()))
    }
    /// Current TX storage plus the live connection's maximum RX allocation.
    /// Use this for an admission budget that must cover later receive growth.
    /// TX admissions can change this value; inline metadata is accounted separately.
    pub fn storage_commitment_bytes(&self) -> Result<usize, Error> {
        let rx_bytes = if self.rx.is_some() {
            self.limits.frame_bytes
        } else {
            0
        };
        self.storage_bytes(rx_bytes)
    }
    fn storage_bytes(&self, rx_bytes: usize) -> Result<usize, Error> {
        self.tx
            .output
            .capacity()
            .checked_mul(std::mem::size_of::<Out<Origin>>())
            .and_then(|table| table.checked_add(self.tx.body_capacity))
            .and_then(|tx_bytes| tx_bytes.checked_add(self.tx.short.retained_bytes()))
            .and_then(|tx_bytes| tx_bytes.checked_add(rx_bytes))
            .ok_or(Error::Overflow)
    }
    /// Change only the explicit extra budget, without reordering admitted work.
    pub fn set_reserved(&mut self, budget: Budget) -> Result<(), Error> {
        self.limits
            .ordinary
            .frames
            .checked_add(budget.frames)
            .ok_or(Error::Capacity)?;
        let total = self
            .limits
            .ordinary
            .bytes
            .checked_add(budget.bytes)
            .ok_or(Error::Capacity)?;
        if self.limits.accounting == Accounting::Remaining {
            total
                .checked_add(self.limits.frame_bytes)
                .ok_or(Error::Capacity)?;
        }
        let charged = self.charged_bytes();
        if self.tx.output.len() > self.limits.ordinary.frames + budget.frames
            || charged > self.limits.ordinary.bytes + budget.bytes
        {
            return Err(Error::WouldBlock);
        }
        self.limits.reserved = budget;
        Ok(())
    }
    /// Charged wire bytes under this owner's declared accounting policy.
    #[must_use]
    pub fn charged_bytes(&self) -> usize {
        self.tx.charge(self.limits.accounting)
    }
    /// Actual queued suffix bytes, independent of accounting and peer delivery.
    #[must_use]
    pub fn remaining_bytes(&self) -> usize {
        self.tx.remaining()
    }
    /// Actual bytes already written from the currently incomplete head frame.
    #[must_use]
    pub fn written_prefix_bytes(&self) -> usize {
        self.tx.head_written
    }
    /// Original identity of the FIFO head, including during a partial write.
    /// Observing it neither transfers a frame nor advances the write cursor.
    #[must_use]
    pub fn front_origin(&self) -> Option<Origin> {
        self.tx.output.front().map(|frame| frame.origin)
    }
    /// Original queued frame count, including a partially written head.
    #[must_use]
    pub fn queued_frames(&self) -> usize {
        self.tx.output.len()
    }
    /// Explicit logical wire capacity. This is not an exact RSS bound.
    #[must_use]
    pub fn capacity(&self, bytes: usize, class: Class) -> bool {
        self.tx
            .capacity(&self.limits, bytes, self.limits.budget(class))
    }
    /// Borrow outgoing admission and cancellation without access to the stream.
    pub fn send_queue(&mut self) -> SendQueue<'_, Origin> {
        SendQueue {
            tx: &mut self.tx,
            limits: &self.limits,
        }
    }
    /// Borrow the original complete input and disjoint outgoing queue together.
    /// The input stays retained until released by this connection's owner.
    pub fn frame_and_send_queue(&mut self) -> Option<(&[u8], SendQueue<'_, Origin>)> {
        Some((
            self.rx.as_ref()?.reader.frame()?,
            SendQueue {
                tx: &mut self.tx,
                limits: &self.limits,
            },
        ))
    }
    /// Process one complete input in place while admitting disjoint replies.
    /// The input is wiped and released on return or unwind, even if the
    /// callback refuses. Partial input is left in place.
    pub fn consume_frame_with_send_queue<R>(
        &mut self,
        consume: impl FnOnce(&mut [u8], SendQueue<'_, Origin>) -> R,
    ) -> Option<R> {
        let reader = &mut self.rx.as_mut()?.reader;
        let queue = SendQueue {
            tx: &mut self.tx,
            limits: &self.limits,
        };
        reader.consume_frame_mut(|frame| consume(frame, queue))
    }
    /// Preflight queue metadata for an enqueue in this owner step. Preallocate
    /// the final immutable body too before irreversible domain work.
    pub fn reserve(&mut self, bytes: usize, class: Class) -> Result<(), Error> {
        self.send_queue().reserve(bytes, class)
    }
    /// Admit one immutable original frame and identity, with no body allocation.
    pub fn enqueue_owned(
        &mut self,
        frame: OwnedFrame,
        origin: Origin,
        class: Class,
    ) -> Result<(), AdmissionFailure<Origin>> {
        self.send_queue().enqueue_owned(frame, origin, class)
    }
    /// Admit unique or shared storage without copying. Each recipient spends its
    /// own queue budget and gets its own write cursor.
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
        let Some(front) = self.tx.output.front_mut() else {
            return Ok(None);
        };
        if front
            .frame
            .contiguous(&self.tx.short)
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
        let body = OwnedFrame::copy_from(self.tx.short.bytes(frame))?;
        let capacity = self
            .tx
            .body_capacity
            .checked_add(body.retained_bytes())
            .ok_or(Error::Overflow)?;
        let shared = SharedFrame::try_new(body).map_err(|rejected| rejected.reason)?;
        let original = std::mem::replace(
            &mut front.frame,
            FrameStorage::Shared(shared.clone()).into(),
        );
        if let OutboundFrame::Short(frame) = original {
            self.tx.short.release(frame);
        }
        self.tx.body_capacity = capacity;
        Ok(Some(shared))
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
    /// Move a complete, separately allocated large frame to a new owner. This
    /// resets the read cursor without copying or acknowledging the frame. A
    /// partial or cached frame stays on this connection and returns `None`.
    #[must_use]
    pub fn take_large_frame(&mut self) -> Option<OwnedFrame> {
        self.with_frame_input(|input| {
            input
                .take_with_headroom(0)
                .ok()
                .map(OwnedFrame::from_zeroizing)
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
    /// Take the complete input as an owned frame and advance the receive cursor.
    /// Suitable backing moves without copying; partial input returns `None`.
    /// The capacity limit includes hidden headroom and spare capacity.
    ///
    /// # Errors
    /// Capacity refusal leaves the complete input on this connection.
    pub fn try_take_frame(&mut self, capacity_limit: usize) -> Result<Option<OwnedFrame>, Error> {
        Ok(self
            .try_retain_frame(capacity_limit, |_| Ok(()))?
            .map(|(frame, ())| frame))
    }
    /// Admit one complete input into bounded owned storage and advance its cursor.
    ///
    /// Transferable frames reuse the original allocation; cached frames are
    /// copied before calling `admit`. Partial input returns `None`.
    ///
    /// # Errors
    ///
    /// Capacity and admission errors leave the original complete frame ready.
    pub fn try_retain_frame<T>(
        &mut self,
        capacity_limit: usize,
        admit: impl FnOnce(&[u8]) -> Result<T, Error>,
    ) -> Result<Option<(OwnedFrame, T)>, Error> {
        let retained = self
            .with_frame_input(|mut input| input.try_retain(capacity_limit, admit))
            .transpose()?;
        if retained.is_some() {
            self.release_frame();
        }
        Ok(retained)
    }
    /// Poll one original frame write; return exact native progress before the
    /// domain processes further service input. No credit or delivery is inferred.
    pub fn poll_write(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<WriteProgress<Origin>>> {
        self.poll_tagged(cx, None)
    }

    /// Poll one original frame write, recovering compatible storage into `spare`
    /// only after the full frame is written. Progress carries the same original
    /// operation identity, including while the frame is still partial.
    pub fn poll_write_reusing(
        &mut self,
        cx: &mut Context<'_>,
        spare: &mut FixedFrameSpare,
    ) -> Poll<io::Result<WriteProgress<Origin>>> {
        self.poll_tagged(cx, Some(spare))
    }

    fn poll_tagged(
        &mut self,
        cx: &mut Context<'_>,
        spare: Option<&mut FixedFrameSpare>,
    ) -> Poll<io::Result<WriteProgress<Origin>>> {
        let Some(connection) = self.rx.as_ref().map(|rx| rx.reader.connection()) else {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        };
        let Some(front) = self.tx.output.front() else {
            self.tx.trim_idle();
            return Poll::Pending;
        };
        match connection.poll_write_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        let (first, second) = front.frame.window(
            &self.tx.short,
            self.tx.head_written,
            self.limits.io_slice_bytes,
        );
        let result = if second.is_empty() {
            connection.try_write(first)
        } else {
            connection.try_write_vectored(&[io::IoSlice::new(first), io::IoSlice::new(second)])
        };
        match result {
            Ok(0) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
            Ok(bytes) => Poll::Ready(Ok(WriteProgress {
                origin: front.origin,
                bytes,
                complete: self.tx.commit_written(bytes, spare) != 0,
            })),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(e) => Poll::Ready(Err(e)),
        }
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
        if !self.tx.output.is_empty() {
            return Poll::Ready(Err(io::ErrorKind::WouldBlock.into()));
        }
        if self.tx.phase == WritePhase::Closed {
            return Poll::Ready(Ok(()));
        }
        if self.tx.phase == WritePhase::Open {
            self.tx.output = VecDeque::new();
            self.tx.short = ShortFrames::default();
            self.tx.phase = WritePhase::Closing;
        }
        match Pin::new(connection).poll_shutdown(cx) {
            Poll::Ready(Ok(())) => {
                self.tx.phase = WritePhase::Closed;
                Poll::Ready(Ok(()))
            }
            other => other,
        }
    }
    /// Close this physical MQ before discarding partial originals and secrets.
    /// No reconnect, operation completion, replay or application callback occurs.
    pub fn retire(&mut self) {
        self.tx.phase = WritePhase::Closed;
        drop(self.rx.take());
        self.tx = FrameTx {
            phase: WritePhase::Closed,
            ..FrameTx::default()
        };
    }

    /// Close the original connection, erase its pending frames, and open an
    /// empty staging queue with the same budgets for newly admitted work.
    #[must_use]
    pub fn retire_for_replacement(&mut self) -> StagedFrames<Origin> {
        self.retire();
        StagedFrames::new(self.limits)
    }
}

impl<Ahead> Framed<(), Ahead> {
    /// Write up to 64 slices from original frames with one native operation,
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
        let Some(head) = self.tx.output.front() else {
            self.tx.trim_idle();
            return Poll::Pending;
        };
        match connection.poll_write_ready(cx) {
            Poll::Ready(Ok(())) => {}
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Pending => return Poll::Pending,
        }
        let limit = self.limits.io_slice_bytes;
        let (first, second) = head
            .frame
            .window(&self.tx.short, self.tx.head_written, limit);
        let written = if second.is_empty() && (first.len() == limit || self.tx.output.len() == 1) {
            connection.try_write(first)
        } else {
            let mut slices = [io::IoSlice::new(&[]); 64];
            let mut count = 1;
            slices[0] = io::IoSlice::new(first);
            if !second.is_empty() {
                slices[1] = io::IoSlice::new(second);
                count = 2;
            }
            let mut remaining = limit - first.len() - second.len();
            for out in self.tx.output.iter().skip(1) {
                if remaining == 0 || count == slices.len() {
                    break;
                }
                let (first, second) = out.frame.window(&self.tx.short, 0, remaining);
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
        };
        match written {
            Ok(0) => Poll::Ready(Err(io::ErrorKind::WriteZero.into())),
            Ok(bytes) => Poll::Ready(Ok(StreamWriteProgress {
                bytes,
                completed_frames: self.tx.commit_written(bytes, spare),
            })),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Err(e) => Poll::Ready(Err(e)),
        }
    }
}

#[cfg(test)]
#[path = "framing_tests.rs"]
mod tests;
