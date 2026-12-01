//! Actual accepted IPC; every client callback belongs to its original MQ.
use crate::core::{self, Client, Effect, Engine};
use gnunet_service_runtime::{
    accepted::{AcceptState, AcceptedConnection, SocketEvent},
    clock::{ClockSubscription, RuntimeClock},
    credentials::UnixAccess,
    framing::{Accounting, Budget, Framed, Limits as Framing},
    service::{Listener, PeerAddress, ServiceOptions},
};
use gnunet_types::Error as Fault;
use std::{
    fmt,
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};

mod callback_deadlines;
mod client;
mod clients;
use callback_deadlines::CallbackDeadlines;
use client::Queued;
use clients::Clients;

const PHASE_BUDGET: usize = 32;
/// Actual native failure; known protocol/source faults retain their raw code.
#[derive(Debug)]
pub enum Error {
    /// Original core or framing refusal.
    Protocol(Fault),
    /// Original independent OS failure.
    Io(io::Error),
}
impl From<Fault> for Error {
    fn from(e: Fault) -> Self {
        Self::Protocol(e)
    }
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(e) => write!(f, "DNS interception: {e}"),
            Self::Io(e) => write!(f, "DNS native IO: {e}"),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(error) => Some(error),
            Self::Io(error) => Some(error),
        }
    }
}
/// Explicit native per-MQ bounds. One original immutable callback frame per MQ.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Actual local MQ ceiling.
    pub clients: usize,
    /// Full official frame ceiling,20..65535.
    pub frame_bytes: usize,
    /// Syscall slice cap, positive.
    pub io_slice_bytes: usize,
    /// First accepted through actual INIT/read partial bound.
    pub input_lifetime: Duration,
    /// Actual callback queue through reply bound, never reset by progress.
    pub callback_lifetime: Duration,
    /// Canonical expiration poll cap.
    pub maintenance: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            clients: 16,
            frame_bytes: 65535,
            io_slice_bytes: 65535,
            input_lifetime: Duration::from_secs(10),
            callback_lifetime: Duration::from_secs(30),
            maintenance: Duration::from_millis(50),
        }
    }
}
impl Limits {
    fn validate(self) -> Result<(), Error> {
        if !(1..=core::MAX_CLIENTS).contains(&self.clients)
            || !(20..=65535).contains(&self.frame_bytes)
            || self.io_slice_bytes == 0
            || self.maintenance.is_zero()
        {
            return Err(Fault::InvalidInput.into());
        }
        for d in [
            self.input_lifetime,
            self.callback_lifetime,
            self.maintenance,
        ] {
            if d.is_zero() || Instant::now().checked_add(d).is_none() {
                return Err(Fault::InvalidInput.into());
            }
        }
        Ok(())
    }
}
/// Observed physical/local facts, never synthetic DNS answers or registration ACK.
#[derive(Debug)]
pub enum Event<'id> {
    /// Shared actual listener/accept diagnostics.
    Socket(SocketEvent),
    /// Actual accepted and authorized original MQ.
    Accepted(Client<'id>),
    /// Original source physically closed with first cause.
    Closed {
        /// Exact original accepted MQ allocation.
        client: Client<'id>,
        /// Original physical/protocol cause.
        reason: Error,
        /// Original queued attempt, written prefix and total bytes.
        queued: Option<(Effect<'id>, usize, usize)>,
    },
    /// Original callback lost after real physical source retirement. Written
    /// means local whole writing only, never a processed application decision.
    CallbackLost {
        /// Original callback whose MQ has actually retired.
        effect: Effect<'id>,
        /// Original observed local stage, not remote receipt.
        state: core::OutputPhase,
    },
    /// Original packet output when its source admission closes.
    PacketOutputLost {
        /// Original packet-source output.
        effect: Effect<'id>,
        /// Original helper prefix, queued device packet or admitted injection.
        exposure: crate::PacketExposure,
        /// Immutable original total frame length.
        total: usize,
    },
    /// Actual INIT/reply consumed; no response ACK exists.
    Input(Client<'id>),
    /// Actual immutable original callback enqueued.
    Queued(Effect<'id>),
    /// Actual original byte prefix/whole local write.
    Written {
        /// Original immutable callback attempt.
        effect: Effect<'id>,
        /// Actual bytes in this write observation.
        bytes: usize,
        /// Whole local frame written; no application ACK implied.
        complete: bool,
    },
    /// Independent original cleanup fault.
    Cleanup(Fault),
}
/// One fair original progress observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// One actual native/core step.
    Activity,
    /// Only caller wait ended, original cursors remain.
    WaitDeadline,
    /// Every original local MQ is retired.
    Stopped,
}
/// Real counters with no DNSSEC/remote-delivery claims.
#[derive(Clone, Copy, Debug, Default)]
pub struct Report {
    /// Actual accepted count.
    pub accepted: u64,
    /// Actual closed count.
    pub closed: u64,
    /// Actual local frames read.
    pub inputs: u64,
    /// Stale/expired original client responses consumed without a matching callback.
    pub client_responses_discarded: u64,
    /// Actual callback whole local writes.
    pub callbacks_written: u64,
    /// Actual local bytes written.
    pub bytes_written: u64,
}
#[derive(Clone, Copy)]
enum Turn {
    Accept,
    Socket,
    Callback,
}

impl Turn {
    fn next(self) -> Self {
        match self {
            Self::Accept => Self::Socket,
            Self::Socket => Self::Callback,
            Self::Callback => Self::Accept,
        }
    }
}
/// Shared SERVICE owner with separate callback, packet and resolver ports.
pub struct Server<'id> {
    core: Engine<'id>,
    apps: Clients<'id>,
    callback_deadlines: CallbackDeadlines<'id>,
    limits: Limits,
    options: ServiceOptions,
    unix: UnixAccess,
    clock: Arc<dyn RuntimeClock>,
    subscription: Box<dyn ClockSubscription>,
    revision: u64,
    accept: AcceptState,
    callback_cursor: usize,
    listener_cursor: usize,
    turn: Turn,
    stopped: bool,
    timer: Pin<Box<Sleep>>,
    report: Report,
}
impl<'id> Server<'id> {
    /// Create an idle server with lazy native client and callback storage.
    pub fn new(
        core: Engine<'id>,
        clock: Arc<dyn RuntimeClock>,
        limits: Limits,
        options: ServiceOptions,
        unix: UnixAccess,
    ) -> Result<Self, Error> {
        limits.validate()?;
        tokio::runtime::Handle::try_current().map_err(|e| io::Error::other(e.to_string()))?;
        if core.client_capacity() != limits.clients
            || core
                .payload_limit()
                .checked_add(16)
                .is_none_or(|n| n > limits.frame_bytes)
        {
            return Err(Fault::InvalidInput.into());
        }

        let subscription = clock.subscribe()?;
        let revision = clock.sample()?.revision;
        let apps = Clients::new(limits.clients)?;
        let callback_deadlines = CallbackDeadlines::new(core.request_capacity());
        Ok(Self {
            core,
            apps,
            callback_deadlines,
            limits,
            options,
            unix,
            clock,
            subscription,
            revision,
            accept: AcceptState::default(),
            callback_cursor: 0,
            listener_cursor: 0,
            turn: Turn::Accept,
            stopped: false,
            timer: Box::pin(tokio::time::sleep_until(Instant::now())),
            report: Report::default(),
        })
    }
    /// Same real canonical clock, no new listener or source.
    pub fn clock(&self) -> Arc<dyn RuntimeClock> {
        Arc::clone(&self.clock)
    }
    /// Bounded pure state, not provider success.
    pub const fn engine(&self) -> &Engine<'id> {
        &self.core
    }
    /// Explicit coordinator provider ports; do not take over local client effects.
    pub fn engine_mut(&mut self) -> &mut Engine<'id> {
        &mut self.core
    }
    /// Actual native counters.
    pub const fn report(&self) -> Report {
        self.report
    }
    fn framing(&self) -> Framing {
        Framing {
            frame_bytes: self.limits.frame_bytes,
            ordinary: Budget {
                frames: 1,
                bytes: self.limits.frame_bytes,
            },
            reserved: Budget::default(),
            accounting: Accounting::Retained,
            io_slice_bytes: self.limits.io_slice_bytes,
        }
    }
    /// Register both sides of canonical clock coherence; native hard limits are
    /// always checked by poll before this can wait/fail.
    pub fn now(&mut self, cx: &mut Context<'_>) -> Result<u64, Error> {
        for _ in 0..4 {
            if let Poll::Ready(changed) = self.subscription.poll_changed(cx, self.revision) {
                self.revision = changed?.revision;
            }
            let sample = self.clock.sample()?;
            self.revision = sample.revision;
            match self.subscription.poll_changed(cx, sample.revision) {
                Poll::Pending => return Ok(sample.now.as_micros()),
                Poll::Ready(Err(e)) => return Err(e.into()),
                Poll::Ready(Ok(changed)) => self.revision = changed.revision,
            }
        }
        cx.waker().wake_by_ref();
        Err(Fault::NotReady.into())
    }
    /// Original native MQ bounds are checked and armed before canonical-clock
    /// coherency. No socket read/write or logical-time sampling occurs here.
    pub fn poll_native_guard(
        &mut self,
        cx: &mut Context<'_>,
        until: Option<Instant>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        let now = Instant::now();
        let earliest = self.next_native_deadline();
        if self.close_due_client(earliest, now, observe)? {
            return Poll::Ready(Ok(Progress::Activity));
        }
        let wake = now
            .checked_add(self.limits.maintenance)
            .ok_or(Fault::Overflow)?;
        let wake = earliest
            .map(|(at, _)| at)
            .into_iter()
            .chain(until)
            .fold(wake, Instant::min);
        if self.timer.deadline() != wake {
            self.timer.as_mut().reset(wake);
        }
        if self.timer.as_mut().poll(cx).is_ready() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    fn next_native_deadline(&self) -> Option<(Instant, Client<'id>)> {
        self.apps
            .next_deadline()
            .into_iter()
            .chain(self.callback_deadlines.first())
            .min_by_key(|&(at, _)| at)
    }

    pub(crate) fn close_due_clients(
        &mut self,
        now: Instant,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        self.close_due_client(self.next_native_deadline(), now, observe)
    }

    fn close_due_client(
        &mut self,
        earliest: Option<(Instant, Client<'id>)>,
        now: Instant,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        if let Some((at, client)) = earliest
            && now >= at
        {
            self.close_client(client, Fault::Deadline.into(), observe)?;
            return Ok(true);
        }
        self.close_expired_callback(observe)
    }

    /// Actual accepted source/ACL precedes pure attachment; no arbitrary raw stream.
    pub fn admit(
        &mut self,
        accepted: AcceptedConnection,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<Option<Client<'id>>, Error> {
        let (connection, address, diagnostics) = accepted.into_parts();
        for d in diagnostics {
            observe(Event::Socket(SocketEvent::Diagnostic(d)))
        }
        let allowed = match address {
            PeerAddress::Unix => self
                .unix
                .admits(&connection, |event| observe(Event::Socket(event))),
            PeerAddress::Tcp(peer) => self.options.access.allows(peer.ip()),
        };
        if !allowed || self.stopped {
            drop(connection);
            return Ok(None);
        }
        let until = Instant::now()
            .checked_add(self.limits.input_lifetime)
            .ok_or(Fault::Overflow)?;
        let framed = Framed::new(connection, self.framing())?;
        let client = self.apps.attach(&mut self.core, framed, until)?;
        self.report.accepted = self.report.accepted.saturating_add(1);
        observe(Event::Accepted(client));
        Ok(Some(client))
    }
    /// Physically stop first without reading the clock. Then settle only this
    /// original client generation and preserve any original queued effect metadata.
    pub fn close_client(
        &mut self,
        client: Client<'id>,
        reason: Error,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let mut app = self.apps.remove(client).ok_or(Fault::StaleGeneration)?;
        let queued = app.retire();
        let result = self.settle_closed_client(client, reason, queued, observe);
        if self.apps.is_empty() {
            self.callback_deadlines.clear();
        }
        result
    }

    fn settle_closed_client(
        &mut self,
        client: Client<'id>,
        reason: Error,
        queued: Option<Queued<'id>>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        self.accept.client_closed();
        self.report.closed = self.report.closed.saturating_add(1);
        if let Ok(outputs) = self.core.client_outputs(client) {
            for (effect, state) in outputs {
                self.callback_deadlines.remove(effect);
                observe(Event::CallbackLost { effect, state });
            }
        }
        let result = self.core.client_lost(client);
        observe(Event::Closed {
            client,
            reason,
            queued,
        });
        if let Err(e) = result {
            observe(Event::Cleanup(e));
            return Err(e.into());
        }
        Ok(())
    }

    pub(crate) fn close_expired_callback(
        &mut self,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Error> {
        let Some(client) = self.core.expired_client() else {
            return Ok(false);
        };
        self.close_client(client, Fault::Deadline.into(), observe)?;
        Ok(true)
    }

    pub(crate) fn advance_phases(&mut self, cx: &mut Context<'_>) -> Result<(), Error> {
        if self.core.advance_phases(PHASE_BUDGET)? {
            cx.waker().wake_by_ref();
        }
        Ok(())
    }

    /// Immediately close every physical MQ before settling any callback debt.
    /// The gateway retires its packet and resolver owners independently.
    pub fn close_all(&mut self, observe: &mut impl FnMut(Event<'id>)) -> Option<Error> {
        self.stopped = true;
        let mut apps = self.apps.take_all();
        let mut queued = [None; core::MAX_CLIENTS];
        for (app, saved) in apps.iter_mut().zip(&mut queued) {
            *saved = app.retire();
        }
        let mut first = None;
        for (app, queued) in apps.into_iter().zip(queued) {
            if let Err(e) =
                self.settle_closed_client(app.client, Fault::Closed.into(), queued, observe)
                && first.is_none()
            {
                first = Some(e);
            }
        }
        self.callback_deadlines.clear();
        first
    }

    fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        if !self.accept.ready() || self.apps.is_full() {
            return Poll::Pending;
        }
        for n in 0..listeners.len() {
            let index = (self.listener_cursor + n) % listeners.len();
            match listeners[index].poll_canonical_connection(cx) {
                Poll::Pending => continue,
                Poll::Ready(Err(e)) => observe(Event::Socket(self.accept.failed(e))),
                Poll::Ready(Ok(accepted)) => {
                    self.admit(accepted, observe)?;
                }
            }
            self.listener_cursor = (index + 1) % listeners.len();
            return Poll::Ready(Ok(Progress::Activity));
        }
        Poll::Pending
    }

    fn poll_sockets(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        if !self.apps.begin(cx.waker()) {
            return Poll::Pending;
        }
        while let Some(client) = self.apps.pop_ready() {
            let progress = self.poll_client_io(client, observe);
            if progress.is_ready() {
                return progress;
            }
        }
        if self.apps.is_pending() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    fn poll_callback(
        &mut self,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        // Core transitions can produce a callback while the socket has no I/O ready.
        let Some(first) = self.core.ready_client(self.callback_cursor) else {
            return Poll::Pending;
        };
        let mut client = first;
        loop {
            self.callback_cursor = client.slot_index() + 1;
            if self.queue_callback(client, observe)? {
                return Poll::Ready(Ok(Progress::Activity));
            }
            match self.core.ready_client(self.callback_cursor) {
                Some(next) if next != first => client = next,
                _ => return Poll::Pending,
            }
        }
    }

    /// One fair bounded scheduling poll. Dropped waits retain original cursors.
    fn poll_inner(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        until: Option<Instant>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        if self.stopped {
            return Poll::Ready(Ok(Progress::Stopped));
        }
        if let Poll::Ready(progress) = self.poll_native_guard(cx, until, observe) {
            return Poll::Ready(progress);
        }
        let clock_ready = match self.now(cx) {
            Ok(now) => {
                self.core.expire(now);
                true
            }
            Err(Error::Protocol(Fault::NotReady)) => false,
            Err(e) => return Poll::Ready(Err(e)),
        };
        // The canonical sample can take long enough for an original MQ bound
        // to elapse. Recheck before consuming another frame or yielding to the caller.
        let now = Instant::now();
        if self.close_due_clients(now, observe)? {
            return Poll::Ready(Ok(Progress::Activity));
        }
        if until.is_some_and(|d| now >= d) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        if !clock_ready {
            return Poll::Pending;
        }
        self.advance_phases(cx)?;
        self.poll_io(cx, listeners, observe)
    }

    // Drive only MQ I/O after the caller has applied the clock and native bounds.
    // The caller also owns fatal-error cleanup.
    pub(crate) fn poll_io(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        if self.stopped {
            return Poll::Ready(Ok(Progress::Stopped));
        }
        let mut turn = self.turn;
        for _ in 0..3 {
            let progress = match turn {
                Turn::Accept => self.poll_accept(cx, listeners, observe),
                Turn::Socket => self.poll_sockets(cx, observe),
                Turn::Callback => self.poll_callback(observe),
            };
            turn = turn.next();
            if progress.is_ready() {
                self.turn = turn;
                return progress;
            }
        }
        Poll::Pending
    }
    /// Any fatal original error physically closes all local MQs before returning.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        until: Option<Instant>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Error>> {
        match self.poll_inner(cx, listeners, until, observe) {
            Poll::Ready(Err(e)) => {
                let _cleanup = self.close_all(observe);
                Poll::Ready(Err(e))
            }
            other => other,
        }
    }
}
impl Drop for Server<'_> {
    fn drop(&mut self) {
        for mut app in self.apps.take_all() {
            let _queued = app.retire();
            let _lost = self.core.client_lost(app.client);
        }
    }
}
