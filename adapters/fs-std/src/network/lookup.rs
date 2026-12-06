//! Own the FS lookup channel, query allowance and original operation clock.

use super::{
    DownloadAdmission, DownloadContent, DownloadOptions, Error, TimeLimit, controlled, inline,
};
use crate::{Buffers, Control, Progress};
use gnunet_client_host::{
    EndpointSource,
    channel::{Channel, ConnectionStep},
};
use gnunet_fs::content::{BLOCK_BYTES, HashedCiphertext, HashedFrame, NodeRef, TAG_BYTES};
use gnunet_service_runtime::framing::{
    Accounting, Budget, Class, Framed, Limits as FrameLimits, ReadStep, ReceiveStorage,
};
use gnunet_types::{AbsoluteTime, Error as ProtocolError};
use gnunet_wire::official::fs::{
    BlockType, CLIENT_PUT_PREFIX, Request, Response, SEARCH_LOOPBACK_ONLY, SEARCH_NONE,
    SEARCH_PREFIX, Search,
};
use gnunet_wire::official::{HEADER_LEN, OwnedFrame};
use std::{
    future::{Future, poll_fn},
    io,
    task::{Context, Poll},
};

const MAX_BLOCK_REPLY_BYTES: usize = CLIENT_PUT_PREFIX + BLOCK_BYTES + TAG_BYTES;

enum SearchPhase {
    Unsent,
    Writing { origin: u64 },
    AwaitReply,
}

enum SerialReply {
    Accepted(HashedFrame),
    Rejected(OwnedFrame),
}

/// Complete original input kept for probe diagnostics, whether decoded or not.
#[derive(Debug)]
pub(super) enum ReceivedFrame {
    Header([u8; HEADER_LEN]),
    Body(OwnedFrame),
}

impl ReceivedFrame {
    pub(super) fn bytes(&self) -> &[u8] {
        match self {
            Self::Header(bytes) => bytes,
            Self::Body(frame) => frame.bytes(),
        }
    }
}

/// Dedicated endpoint, framing and deadline for one download or probe.
pub(super) struct Lookup {
    channel: Channel<u64>,
    time: TimeLimit,
    options: DownloadOptions,
    queries: u32,
    serial: u64,
    serial_reply: Option<SerialReply>,
    first_io: Option<io::Error>,
    queries_written: u64,
}
impl Lookup {
    pub(super) fn new(source: EndpointSource, options: DownloadOptions) -> Result<Self, Error> {
        Self::admitted(options.admit(source)?)
    }
    pub(super) fn admitted(
        DownloadAdmission {
            source,
            options,
            time,
        }: DownloadAdmission,
    ) -> Result<Self, Error> {
        let channel = Channel::new(
            source,
            FrameLimits {
                frame_bytes: MAX_BLOCK_REPLY_BYTES,
                ordinary: Budget {
                    frames: 1,
                    bytes: SEARCH_PREFIX,
                },
                reserved: Budget::default(),
                accounting: Accounting::Retained,
                io_slice_bytes: options.io_slice_bytes,
            },
        )?;
        Ok(Self {
            channel,
            time,
            options,
            queries: 0,
            serial: 0,
            serial_reply: None,
            first_io: None,
            queries_written: 0,
        })
    }

    pub(super) fn prepare_inline(
        &mut self,
        buffers: &mut Buffers,
        input: DownloadContent<'_>,
        control: &mut impl FnMut(Progress) -> Control,
    ) -> Result<Option<inline::EncodedBlocks>, Error> {
        if input.hint().is_none() {
            return Ok(None);
        }
        let mut interrupted = None;
        let result = inline::prepare(buffers, input, self.options.limits, |_| {
            let result = self.time.check().and_then(|()| {
                if control(Progress::default()) == Control::Cancel {
                    Err(Error::Cancelled(Progress::default()))
                } else {
                    Ok(())
                }
            });
            match result {
                Ok(()) => Control::Continue,
                Err(cause) => {
                    interrupted = Some(cause);
                    Control::Cancel
                }
            }
        });
        if let Some(cause) = interrupted {
            return Err(cause);
        }
        Ok(result?)
    }
    pub(super) fn time(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        if self.time.native_guard(cx).is_err() {
            return Poll::Ready(Err(self.deadline()));
        }
        match self.channel.poll_clock(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(result) => result?,
        }
        self.time.poll(cx).map(|result| {
            result.map_err(|error| match error {
                Error::Deadline { .. } => self.deadline(),
                error => error,
            })
        })
    }
    pub(super) fn lost(&mut self, error: io::Error) -> Result<(), Error> {
        if self.first_io.is_none() {
            self.first_io = Some(error);
        }
        self.channel.detach();
        self.channel.schedule_retry()?;
        Ok(())
    }
    pub(super) async fn during<F: Future>(&mut self, future: F) -> Result<F::Output, Error> {
        let mut future = std::pin::pin!(future);
        poll_fn(|cx| {
            match self.time(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result?,
            }
            future.as_mut().poll(cx).map(Ok)
        })
        .await
    }
    pub(super) fn attach(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Error>> {
        if self.channel.framing().is_some() {
            return Poll::Ready(Ok(()));
        }
        let receive = if self.options.request_parallelism.get() > 1 {
            ReceiveStorage::TransferLarge
        } else {
            ReceiveStorage::Reuse
        };
        match self.channel.poll_connect_with_receive_storage(cx, receive) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) | Poll::Ready(Ok(ConnectionStep::Unavailable(error))) => {
                Poll::Ready(Err(error.into()))
            }
            Poll::Ready(Ok(ConnectionStep::Attached)) => {
                self.queries = 0;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Ok(ConnectionStep::Retry { error, .. })) => {
                if self.first_io.is_none() {
                    self.first_io = Some(error);
                }
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }
    }
    pub(super) fn queue(&mut self, origin: u64, request: NodeRef) -> Result<(), Error> {
        if self.queries >= self.options.queries_per_connection {
            return Err(ProtocolError::Capacity.into());
        }
        let framed = self.channel.framing_mut().ok_or(ProtocolError::NotReady)?;
        let search = Request::Search(Search {
            options: if self.options.local_only {
                SEARCH_LOOPBACK_ONLY
            } else {
                SEARCH_NONE
            },
            block_type: block_kind(request),
            anonymity: self.options.anonymity,
            target: self.options.target,
            query: request.key().query,
            seen: &[],
        });
        framed
            .send_queue()
            .enqueue_encoded(SEARCH_PREFIX, origin, Class::Ordinary, |bytes| {
                search.encode(bytes)
            })?;
        self.queries += 1;
        Ok(())
    }
    async fn fetch(&mut self, request: NodeRef) -> Result<(), Error> {
        if self.serial_reply.is_some() {
            return Err(ProtocolError::NotReady.into());
        }
        self.rotate_if_spent();
        let query = request.key().query;
        let mut phase = SearchPhase::Unsent;
        poll_fn(|cx| {
            match self.time(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result?,
            }
            match self.attach(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(result) => result?,
            }
            if matches!(phase, SearchPhase::Unsent) {
                self.serial = self.serial.checked_add(1).ok_or(ProtocolError::Overflow)?;
                self.queue(self.serial, request)?;
                phase = SearchPhase::Writing {
                    origin: self.serial,
                };
            }
            let framed = self.channel.framing_mut().ok_or(ProtocolError::NotReady)?;
            if let SearchPhase::Writing { origin } = phase {
                match framed.poll_write(cx) {
                    Poll::Pending => return Poll::Pending,
                    Poll::Ready(Err(error)) => {
                        self.lost(error)?;
                        phase = SearchPhase::Unsent;
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                    Poll::Ready(Ok(progress)) => {
                        if progress.origin != origin {
                            return Poll::Ready(Err(ProtocolError::Stale.into()));
                        }
                        if progress.complete {
                            phase = SearchPhase::AwaitReply;
                            self.queries_written = self
                                .queries_written
                                .checked_add(1)
                                .ok_or(ProtocolError::Overflow)?;
                        }
                        cx.waker().wake_by_ref();
                        return Poll::Pending;
                    }
                }
            }
            if let Some(frame) = framed.frame() {
                // Old D/I searches can deliver delayed replies on this MQ.
                if let Some(shape) = Reply::decode(frame)?.map(|reply| reply.shape()) {
                    let frame = framed.take_body_frame().ok_or(ProtocolError::NotReady)?;
                    let received = HashedFrame::new(frame, CLIENT_PUT_PREFIX)?;
                    if received.ciphertext().query() == &query {
                        let shape = shape.check(request);
                        self.serial_reply = Some(if shape.is_ok() {
                            SerialReply::Accepted(received)
                        } else {
                            SerialReply::Rejected(received.into_frame())
                        });
                        return Poll::Ready(shape);
                    }
                    framed.recycle_body_frame(received.into_frame());
                } else {
                    framed.release_frame();
                }
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            match framed.poll_read(cx) {
                Poll::Pending => Poll::Pending,
                Poll::Ready(Ok(ReadStep::Progress { .. })) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Poll::Ready(Ok(ReadStep::Eof)) => {
                    self.lost(io::Error::new(
                        io::ErrorKind::UnexpectedEof,
                        "FS lookup MQ closed",
                    ))?;
                    phase = SearchPhase::Unsent;
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Poll::Ready(Err(error)) => {
                    self.lost(error)?;
                    phase = SearchPhase::Unsent;
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
            }
        })
        .await
    }
    pub(super) async fn fetch_controlled(
        &mut self,
        request: NodeRef,
        progress: Progress,
        control: &mut impl FnMut(Progress) -> Control,
    ) -> Result<(), Error> {
        controlled(self.fetch(request), progress, control).await
    }
    pub(super) fn block(&self) -> Result<HashedCiphertext<'_>, Error> {
        match &self.serial_reply {
            Some(SerialReply::Accepted(reply)) => Ok(reply.ciphertext()),
            _ => Err(ProtocolError::NotReady.into()),
        }
    }
    pub(super) fn release(&mut self) {
        if let Some(SerialReply::Accepted(reply)) = self.serial_reply.take() {
            self.recycle(reply);
        }
    }

    /// Reuse only erased storage; the reply may outlive its original MQ.
    pub(super) fn recycle(&mut self, reply: HashedFrame) {
        self.recycle_frame(reply.into_frame());
    }

    pub(super) fn recycle_frame(&mut self, frame: OwnedFrame) {
        if let Some(framed) = self.channel.framing_mut() {
            framed.recycle_body_frame(frame);
        }
    }

    pub(super) fn batch_capacity(&self, limit: u32) -> usize {
        let ceiling = self.options.queries_per_connection;
        let available = if self.channel.framing().is_none() || self.queries == ceiling {
            ceiling
        } else {
            ceiling - self.queries
        };
        self.options
            .request_parallelism
            .get()
            .min(available)
            .min(limit) as usize
    }

    pub(super) fn rotate_if_spent(&mut self) {
        if self.queries >= self.options.queries_per_connection {
            self.channel.detach();
            self.queries = 0;
        }
    }

    pub(super) fn framing(&mut self) -> Result<&mut Framed<u64>, Error> {
        self.channel
            .framing_mut()
            .ok_or(ProtocolError::NotReady.into())
    }

    /// Move the complete original response, including a malformed frame left
    /// in the cursor by a terminal decode error. Partial input stays there.
    pub(super) fn take_response(&mut self) -> Option<ReceivedFrame> {
        match self.serial_reply.take() {
            Some(SerialReply::Accepted(reply)) => Some(ReceivedFrame::Body(reply.into_frame())),
            Some(SerialReply::Rejected(frame)) => Some(ReceivedFrame::Body(frame)),
            None => {
                let framed = self.channel.framing_mut()?;
                if let Some(frame) = framed.take_body_frame() {
                    return Some(ReceivedFrame::Body(frame));
                }
                let header = framed.frame()?.try_into().ok()?;
                framed.release_frame();
                Some(ReceivedFrame::Header(header))
            }
        }
    }

    pub(super) fn check(&mut self) -> Result<(), Error> {
        self.time.check()
    }

    pub(super) fn now(&self) -> AbsoluteTime {
        self.time.now
    }

    pub(super) fn queries_written(&self) -> u64 {
        self.queries_written
    }

    pub(super) fn deadline(&mut self) -> Error {
        Error::Deadline {
            first_io: self.first_io.take(),
        }
    }

    pub(super) fn close(&mut self) {
        drop(self.serial_reply.take());
        self.channel.close();
    }

    pub(super) fn finish(mut self) -> TimeLimit {
        self.close();
        self.time
    }
}

fn block_kind(request: NodeRef) -> BlockType {
    if request.node().level() == 0 {
        BlockType::DBLOCK
    } else {
        BlockType::IBLOCK
    }
}

/// The official PUT fields needed to route and check a content reply.
pub(super) struct Reply<'a> {
    kind: BlockType,
    pub(super) block: &'a [u8],
}

impl<'a> Reply<'a> {
    pub(super) fn decode(frame: &'a [u8]) -> Result<Option<Self>, Error> {
        match Response::decode(frame)? {
            Response::Put(put) => Ok(Some(Self {
                kind: put.block_type,
                block: put.block,
            })),
            Response::Unknown(_) => Ok(None),
            _ => Err(ProtocolError::Malformed.into()),
        }
    }

    pub(super) fn shape(&self) -> ReplyShape {
        ReplyShape {
            kind: self.kind,
            len: self.block.len(),
        }
    }
}

/// A decoded reply shape independent of the original byte borrow.
pub(super) struct ReplyShape {
    kind: BlockType,
    len: usize,
}

impl ReplyShape {
    pub(super) fn check(self, request: NodeRef) -> Result<(), Error> {
        if self.kind != block_kind(request) || self.len != request.node().encoded_bytes() {
            return Err(ProtocolError::Authentication.into());
        }
        Ok(())
    }
}
