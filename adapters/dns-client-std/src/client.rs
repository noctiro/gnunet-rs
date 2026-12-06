mod callbacks;

use crate::{EndpointSource, Error, ipc};
use callbacks::{Callbacks, Key, MAX_REQUESTS, ReplyRefusal};
use gnunet_client_host::channel::{Channel, ConnectionStep};
use gnunet_service_runtime::{
    clock::RuntimeClock,
    framing::{
        Accounting, Budget, Class, Limits as FrameLimits, MAX_MESSAGE_SIZE, OwnedFrame, ReadStep,
        ReceiveLayout, ReceiveStorage,
    },
};
use gnunet_types::{Error as Fault, Rejected};
use gnunet_wire::official::message_type::DNS_CLIENT_REQUEST;
use std::{
    future::{Future, poll_fn},
    io,
    num::NonZeroU64,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};

const CALLBACK_STORAGE: ReceiveStorage =
    ReceiveStorage::TransferSelected(&[ReceiveLayout::exact(DNS_CLIENT_REQUEST)]);
const SUBSCRIPTION_FLAGS: u32 =
    ipc::REQUEST_MONITOR | ipc::PRE_RESOLUTION | ipc::POST_RESOLUTION | ipc::RESPONSE_MONITOR;

/// Caller-owned identity domain. No socket, task or global counter is created.
#[derive(Default)]
pub struct Instance {
    next: AtomicU64,
}
impl Instance {
    /// Empty original domain.
    pub const fn new() -> Self {
        Self {
            next: AtomicU64::new(0),
        }
    }
}
/// One actual attached physical MQ, never a logical reconnect intent.
#[derive(Clone, Copy)]
pub struct Epoch<'a> {
    owner: &'a Instance,
    allocation: u64,
    serial: NonZeroU64,
}
impl PartialEq for Epoch<'_> {
    fn eq(&self, o: &Self) -> bool {
        std::ptr::eq(self.owner, o.owner)
            && self.allocation == o.allocation
            && self.serial == o.serial
    }
}
impl Eq for Epoch<'_> {}
impl std::fmt::Debug for Epoch<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("Epoch")
            .field(&self.allocation)
            .field(&self.serial)
            .finish()
    }
}
/// Original callback capability; raw service IDs cannot reconstruct it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Request<'a> {
    epoch: Epoch<'a>,
    key: Key,
}
impl<'a> Request<'a> {
    /// Original physical source.
    pub const fn epoch(self) -> Epoch<'a> {
        self.epoch
    }

    /// Index for caller-owned callback state, never reused by the issuing client.
    ///
    /// Compare the full request to establish identity across clients.
    #[must_use]
    pub const fn sequence(self) -> NonZeroU64 {
        self.key.serial
    }
}
/// Explicit finite resource and lifetime limits.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Live original callbacks, including replied frames not fully written.
    pub requests: usize,
    /// Maximum complete IPC frame, at most the official wire limit.
    pub frame_bytes: usize,
    /// Aggregate retained outbound source frames.
    pub source_bytes: usize,
    /// Syscall byte slice.
    pub io_slice_bytes: usize,
    /// Canonical original callback deadline and independent native lifetime.
    pub request_timeout: Duration,
    /// Finite INIT/partial-input local bound.
    pub input_timeout: Duration,
    /// Bounded drain after a callback is dropped at its logical deadline.
    pub drain_grace: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            requests: 256,
            frame_bytes: MAX_MESSAGE_SIZE,
            source_bytes: 1024 * 1024,
            io_slice_bytes: MAX_MESSAGE_SIZE,
            request_timeout: Duration::from_secs(60),
            input_timeout: Duration::from_secs(10),
            drain_grace: Duration::from_secs(2),
        }
    }
}
#[derive(Clone, Copy)]
struct Tag<'a> {
    epoch: Epoch<'a>,
    request: Option<Key>,
}
/// Owned original intercepted request. Dropping it does not forward or answer.
pub struct Notification<'a> {
    request: Request<'a>,
    frame: OwnedFrame,
    dns_bytes: usize,
    until: u64,
    hard: Instant,
}
impl<'a> Notification<'a> {
    /// Original callback capability.
    pub const fn request(&self) -> Request<'a> {
        self.request
    }
    /// Original opaque eight-byte service identifier.
    pub const fn id(&self) -> [u8; 8] {
        self.request.key.id
    }
    /// Borrow exact DNS payload without another allocation.
    pub fn dns(&self) -> &[u8] {
        &self.frame.bytes()[self.frame.len() - self.dns_bytes..]
    }
    /// Original logical deadline, never recomputed on retry.
    pub const fn expires(&self) -> u64 {
        self.until
    }
    /// Original independent native deadline.
    pub const fn hard(&self) -> Instant {
        self.hard
    }
}
/// Actual original-source termination. No variant invents a remote response.
#[derive(Debug)]
pub enum Cause {
    /// Explicit close.
    Closed,
    /// Explicit caller cancellation retires this physical source.
    Cancelled,
    /// Native EOF.
    Eof,
    /// Original native error.
    Io(io::Error),
    /// Malformed message.
    Protocol(Fault),
    /// Canonical clock failure.
    Clock(Fault),
    /// Original native hard/partial-frame/INIT bound elapsed.
    Deadline,
}
/// Actual IO or callback progress; Written is a local byte fact only.
pub enum Progress<'a> {
    /// Physical attachment only, before INIT whole-write.
    Connected(Epoch<'a>),
    /// INIT has actually fully written; there is no ACK.
    InitWritten(Epoch<'a>),
    /// Actual original callback.
    Request(Notification<'a>),
    /// Original reply actually fully written.
    Written(Request<'a>),
    /// This exact callback expired and its original Drop reply was actually admitted locally.
    Dropping(Request<'a>),
    /// Actual positive transfer.
    Activity {
        /// Source.
        epoch: Epoch<'a>,
        /// Actual input bytes.
        read: usize,
        /// Actual output bytes.
        written: usize,
    },
    /// Physical source ended; every token from epoch is retired.
    Lost {
        /// Original source.
        epoch: Option<Epoch<'a>>,
        /// Independent original cause.
        cause: Cause,
        /// Retired original callbacks.
        requests: usize,
    },
    /// Real connect failure; a finite source retry is selected.
    Retry {
        /// Actual native failure.
        error: io::Error,
        /// Source-selected backoff.
        delay: Duration,
    },
    /// Source configuration/Resolver refused.
    Unavailable(Error),
    /// Caller observation wait elapsed.
    Wait,
    /// Permanently closed.
    Closed,
}
/// One bounded native stream with explicit callback ownership and no worker.
pub struct Client<'a> {
    owner: &'a Instance,
    allocation: u64,
    next: u64,
    channel: Channel<Tag<'a>>,
    clock: Arc<dyn RuntimeClock>,
    flags: u32,
    limits: Limits,
    callbacks: Callbacks,
    epoch: Option<Epoch<'a>>,
    init: bool,
    init_hard: Option<Instant>,
    input_hard: Option<Instant>,
    alarm: Option<Pin<Box<Sleep>>>,
    closed: bool,
    read_first: bool,
    needs_reconnect: bool,
    // A synchronous reply refusal still owes its actual physical retirement.
    pending_loss: Option<Progress<'a>>,
}
fn micros(d: Duration) -> Result<u64, Fault> {
    let n = u64::try_from(d.as_micros()).map_err(|_| Fault::Overflow)?;
    if n == 0 {
        return Err(Fault::InvalidInput);
    }
    Ok(n)
}
fn next_serial(last: &mut u64) -> Result<NonZeroU64, Fault> {
    let serial = serial_after(*last)?;
    *last = serial.get();
    Ok(serial)
}

fn serial_after(last: u64) -> Result<NonZeroU64, Fault> {
    last.checked_add(1)
        .and_then(NonZeroU64::new)
        .ok_or(Fault::Overflow)
}
impl<'a> Client<'a> {
    /// Reserve finite metadata and shared clock subscription; no native IO.
    pub fn new(
        owner: &'a Instance,
        source: EndpointSource,
        flags: u32,
        limits: Limits,
    ) -> Result<Self, Error> {
        if flags == 0
            || flags & !SUBSCRIPTION_FLAGS != 0
            || limits.requests == 0
            || limits.requests > MAX_REQUESTS
            || limits.frame_bytes > MAX_MESSAGE_SIZE
            || limits.io_slice_bytes == 0
        {
            return Err(Fault::InvalidInput.into());
        }
        let reply_limit =
            ipc::ReplyLimit::from_frame_bytes(limits.frame_bytes.min(limits.source_bytes))?;
        for d in [
            limits.request_timeout,
            limits.input_timeout,
            limits.drain_grace,
        ] {
            micros(d)?;
            Instant::now().checked_add(d).ok_or(Fault::Overflow)?;
        }
        let allocation = owner
            .next
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| Fault::Overflow)?
            .checked_add(1)
            .ok_or(Fault::Overflow)?;
        let clock = source.clock();
        let channel = Channel::new(
            source,
            FrameLimits {
                frame_bytes: limits.frame_bytes,
                ordinary: Budget {
                    frames: 1,
                    bytes: limits.frame_bytes,
                },
                reserved: Budget::default(),
                accounting: Accounting::Retained,
                io_slice_bytes: limits.io_slice_bytes,
            },
        )?;
        Ok(Self {
            owner,
            allocation,
            next: 0,
            channel,
            clock,
            flags,
            limits,
            callbacks: Callbacks::new(limits, flags, reply_limit),
            epoch: None,
            init: false,
            init_hard: None,
            input_hard: None,
            alarm: None,
            closed: false,
            read_first: false,
            needs_reconnect: false,
            pending_loss: None,
        })
    }
    /// Exact canonical clock shared with the endpoint source.
    pub fn clock(&self) -> Arc<dyn RuntimeClock> {
        self.clock.clone()
    }
    /// Currently attached original source.
    pub const fn epoch(&self) -> Option<Epoch<'a>> {
        self.epoch
    }
    /// Payload capacity of a single answer on this configured connection.
    #[must_use]
    pub const fn reply_limit(&self) -> ipc::ReplyLimit {
        self.callbacks.reply_limit()
    }
    fn lost(&mut self, cause: Cause) -> Progress<'a> {
        self.channel.detach();
        self.needs_reconnect = true;
        let epoch = self.epoch.take();
        let requests = self.callbacks.clear();
        self.init = false;
        self.init_hard = None;
        self.input_hard = None;
        self.alarm = None;
        Progress::Lost {
            epoch,
            cause,
            requests,
        }
    }
    /// Physically detach this exact MQ before invalidating all original callback
    /// tokens. Preserve the real independent reason; a later explicit reconnect
    /// starts a fresh epoch and never replays any old opaque ID or reply bytes.
    pub fn retire(&mut self, cause: Cause) -> Progress<'a> {
        let current = self.lost(cause);
        // Physical IO is detached above even when an earlier synchronous
        // failure already owns the real epoch, callback count and cause.
        self.pending_loss.take().unwrap_or(current)
    }
    /// Cancel physically retires this MQ and all original callbacks; there is no
    /// invented wire cancellation. A new epoch requires explicit reconnect.
    pub fn cancel(&mut self) -> Progress<'a> {
        self.closed = true;
        let p = self.retire(Cause::Cancelled);
        self.channel.close();
        p
    }
    /// Permanently close native IO and retire every original callback.
    pub fn close(&mut self) -> Progress<'a> {
        self.closed = true;
        let p = self.retire(Cause::Closed);
        self.channel.close();
        p
    }
    /// Start explicit fresh connection selection after a loss. No old callback,
    /// answer or opaque ID can move into the future physical source.
    pub fn reconnect(&mut self) -> Result<(), Error> {
        if self.closed {
            return Err(Fault::Closed.into());
        }
        if self.epoch.is_some() {
            return Err(Fault::Conflict.into());
        }
        self.channel.schedule_retry()?;
        self.needs_reconnect = false;
        Ok(())
    }
    fn now(&self) -> Result<u64, Fault> {
        Ok(self.clock.sample()?.now.as_micros())
    }
    /// Resolve only this original callback. Canonical/native expiry is checked
    /// before admission; response queueing or whole-write asserts no IP delivery.
    pub fn reply(&mut self, token: Request<'a>, decision: ipc::Decision<'_>) -> Result<(), Error> {
        if self.epoch != Some(token.epoch) {
            return Err(Fault::Stale.into());
        }
        match self.callbacks.reply(token.key, decision, || {
            Ok(self.clock.sample()?.now.as_micros())
        }) {
            Ok(()) => Ok(()),
            Err(ReplyRefusal::Protocol(error)) => Err(error.into()),
            Err(ReplyRefusal::Clock(error)) => {
                self.pending_loss = Some(self.lost(Cause::Clock(error)));
                Err(error.into())
            }
        }
    }
    fn native_due(&self) -> Option<Instant> {
        self.callbacks
            .next_native()
            .into_iter()
            .chain(self.init_hard)
            .chain(self.input_hard)
            .min()
    }
    fn poll_alarm(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(at) = self.native_due() else {
            self.alarm = None;
            return false;
        };
        if Instant::now() >= at {
            return true;
        }
        let alarm = self
            .alarm
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
        if alarm.deadline() != at {
            alarm.as_mut().reset(at);
        }
        alarm.as_mut().poll(cx).is_ready()
    }
    /// Check and arm original native deadlines without sampling the canonical
    /// clock or performing socket IO. Higher-level owners call this before
    /// their own clock wait so INIT and partial-input bounds remain effective.
    /// A returned loss has already physically detached the original MQ.
    pub fn poll_native_guard(&mut self, cx: &mut Context<'_>) -> Option<Progress<'a>> {
        if let Some(loss) = self.pending_loss.take() {
            return Some(loss);
        }
        if !self.closed && self.poll_alarm(cx) {
            Some(self.lost(Cause::Deadline))
        } else {
            None
        }
    }
    fn expire(&mut self, now: u64) -> Result<Option<Request<'a>>, Error> {
        let Some(key) = self.callbacks.expire(now, self.limits.drain_grace, |key| {
            let removed = self
                .channel
                .framing_mut()
                .ok_or(Fault::NotReady)?
                .remove_unwritten(
                    |tag, _| Some(tag.epoch) == self.epoch && tag.request == Some(key),
                    |_, _| {},
                );
            if removed == 0 {
                return Err(Fault::Deadline);
            }
            Ok(())
        })?
        else {
            return Ok(None);
        };
        let epoch = self.epoch.ok_or(Fault::NotReady)?;
        Ok(Some(Request { epoch, key }))
    }
    fn prepare(&mut self) -> Result<(), Error> {
        let epoch = self.epoch.ok_or(Fault::NotReady)?;
        let framed = self.channel.framing_mut().ok_or(Fault::NotReady)?;
        if framed.queued_frames() != 0 {
            return Ok(());
        }
        if !self.init {
            let mut v = Vec::new();
            v.try_reserve_exact(8).map_err(|_| Fault::Capacity)?;
            v.resize(8, 0);
            ipc::Request::Init { flags: self.flags }.encode(&mut v)?;
            framed
                .enqueue_owned(
                    OwnedFrame::new(v),
                    Tag {
                        epoch,
                        request: None,
                    },
                    Class::Ordinary,
                )
                .map_err(|e| e.reason)?;
            self.init = true;
            return Ok(());
        }
        if self.init_hard.is_some() {
            return Ok(());
        }
        self.callbacks.queue_reply(|key, frame| {
            framed
                .enqueue_owned(
                    frame,
                    Tag {
                        epoch,
                        request: Some(key),
                    },
                    Class::Ordinary,
                )
                .map_err(|error| Rejected {
                    value: error.value.0,
                    reason: error.reason,
                })
        })?;
        Ok(())
    }
    fn write(&mut self, cx: &mut Context<'_>) -> Poll<Result<Progress<'a>, Error>> {
        let epoch = self.epoch.ok_or(Fault::NotReady)?;
        let p = match self
            .channel
            .framing_mut()
            .ok_or(Fault::NotReady)?
            .poll_write(cx)
        {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Ok(self.lost(Cause::Io(e)))),
            Poll::Ready(Ok(p)) => p,
        };
        if p.origin.epoch != epoch {
            return Poll::Ready(Err(Fault::Stale.into()));
        }
        if let Some(key) = p.origin.request {
            self.callbacks.written(key, p.bytes, p.complete)?;
            if p.complete {
                return Poll::Ready(Ok(Progress::Written(Request { epoch, key })));
            }
        } else if p.complete {
            self.init_hard = None;
            return Poll::Ready(Ok(Progress::InitWritten(epoch)));
        }
        self.read_first = true;
        Poll::Ready(Ok(Progress::Activity {
            epoch,
            read: 0,
            written: p.bytes,
        }))
    }
    fn dispatch(&mut self) -> Result<Progress<'a>, Error> {
        let epoch = self.epoch.ok_or(Fault::NotReady)?;
        if self.init_hard.is_some() {
            return Err(Fault::Malformed.into());
        }
        let input = self
            .channel
            .framing()
            .and_then(|f| f.frame())
            .ok_or(Fault::NotReady)?;
        let response = ipc::Response::decode(input)?;
        let dns_bytes = response.dns.len();
        let wire_len = input.len();
        let admission = self.callbacks.reserve(response.id)?;
        let now = self.clock.sample()?.now.as_micros();
        let until = now
            .checked_add(micros(self.limits.request_timeout)?)
            .filter(|n| *n != u64::MAX)
            .and_then(NonZeroU64::new)
            .ok_or(Fault::Overflow)?;
        let hard = Instant::now()
            .checked_add(self.limits.request_timeout)
            .ok_or(Fault::Overflow)?;
        let serial = serial_after(self.next)?;
        let frame = self
            .channel
            .framing_mut()
            .ok_or(Fault::NotReady)?
            .try_take_frame(wire_len)?
            .ok_or(Fault::NotReady)?;
        let key = admission.insert(serial, until, hard);
        self.next = serial.get();
        self.input_hard = None;
        Ok(Progress::Request(Notification {
            request: Request { epoch, key },
            frame,
            dns_bytes,
            until: until.get(),
            hard,
        }))
    }
    fn read(&mut self, cx: &mut Context<'_>) -> Poll<Result<Progress<'a>, Error>> {
        if self.callbacks.is_full() {
            return Poll::Pending;
        }
        let epoch = self.epoch.ok_or(Fault::NotReady)?;
        let p = match self
            .channel
            .framing_mut()
            .ok_or(Fault::NotReady)?
            .poll_read(cx)
        {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Ok(self.lost(Cause::Io(e)))),
            Poll::Ready(Ok(p)) => p,
        };
        match p {
            ReadStep::Eof => Poll::Ready(Ok(self.lost(Cause::Eof))),
            ReadStep::Progress { bytes, complete } => {
                if self.input_hard.is_none() {
                    self.input_hard = Some(
                        Instant::now()
                            .checked_add(self.limits.input_timeout)
                            .ok_or(Fault::Overflow)?,
                    )
                }
                if complete {
                    return Poll::Ready(match self.dispatch() {
                        Ok(p) => Ok(p),
                        Err(e) => {
                            let cause = match e {
                                Error::Protocol(f) => Cause::Protocol(f),
                                other => Cause::Io(io::Error::other(other)),
                            };
                            Ok(self.lost(cause))
                        }
                    });
                }
                self.read_first = false;
                Poll::Ready(Ok(Progress::Activity {
                    epoch,
                    read: bytes,
                    written: 0,
                }))
            }
        }
    }
    /// Poll one original event. Independent native bounds and their alarm are
    /// checked before waiting for a stable canonical clock, including clock races.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        wait: Option<Instant>,
    ) -> Poll<Result<Progress<'a>, Error>> {
        if let Some(loss) = self.poll_native_guard(cx) {
            return Poll::Ready(Ok(loss));
        }
        if self.closed {
            return Poll::Ready(Ok(Progress::Closed));
        }
        if wait.is_some_and(|at| Instant::now() >= at) {
            return Poll::Ready(Ok(Progress::Wait));
        }
        match self.channel.poll_clock(cx) {
            Poll::Pending => {
                return self
                    .channel
                    .poll_wait(cx, wait)
                    .map(|r| r.map(|()| Progress::Wait));
            }
            Poll::Ready(Err(e)) => {
                let p = self.lost(Cause::Io(io::Error::other(e)));
                return Poll::Ready(Ok(p));
            }
            Poll::Ready(Ok(())) => {}
        }
        let now = match self.now() {
            Ok(n) => n,
            Err(e) => return Poll::Ready(Ok(self.lost(Cause::Clock(e)))),
        };
        match self.expire(now) {
            Err(e) => return Poll::Ready(Ok(self.lost(Cause::Io(io::Error::other(e))))),
            Ok(Some(token)) => return Poll::Ready(Ok(Progress::Dropping(token))),
            Ok(None) => {}
        }
        if self.poll_alarm(cx) {
            return Poll::Ready(Ok(self.lost(Cause::Deadline)));
        }
        if self.epoch.is_none() && self.needs_reconnect {
            return self
                .channel
                .poll_wait(cx, wait)
                .map(|r| r.map(|()| Progress::Wait));
        }
        if self.epoch.is_none() {
            match self
                .channel
                .poll_connect_with_receive_storage(cx, CALLBACK_STORAGE)
            {
                Poll::Pending => {
                    return self
                        .channel
                        .poll_wait(cx, wait)
                        .map(|r| r.map(|()| Progress::Wait));
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(ConnectionStep::Attached)) => {
                    let epoch = Epoch {
                        owner: self.owner,
                        allocation: self.allocation,
                        serial: next_serial(&mut self.next)?,
                    };
                    self.epoch = Some(epoch);
                    self.init_hard = Some(
                        Instant::now()
                            .checked_add(self.limits.input_timeout)
                            .ok_or(Fault::Overflow)?,
                    );
                    return Poll::Ready(Ok(Progress::Connected(epoch)));
                }
                Poll::Ready(Ok(ConnectionStep::Retry { error, retry_after })) => {
                    return Poll::Ready(Ok(Progress::Retry {
                        error,
                        delay: retry_after,
                    }));
                }
                Poll::Ready(Ok(ConnectionStep::Unavailable(e))) => {
                    return Poll::Ready(Ok(Progress::Unavailable(e)));
                }
            }
        }
        self.prepare()?;
        let first = if self.read_first {
            self.read(cx)
        } else {
            self.write(cx)
        };
        if first.is_ready() {
            return first;
        }
        let second = if self.read_first {
            self.write(cx)
        } else {
            self.read(cx)
        };
        if second.is_ready() {
            return second;
        }
        self.channel
            .poll_wait(cx, wait)
            .map(|r| r.map(|()| Progress::Wait))
    }
    /// Canceling this wait preserves actual native cursors and original callbacks.
    pub async fn drive(&mut self, wait: Option<Instant>) -> Result<Progress<'a>, Error> {
        poll_fn(|cx| self.poll(cx, wait)).await
    }
}

#[cfg(test)]
mod tests;
