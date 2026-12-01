//! Official GNS500/501 frontend over the actual retained business Manager.
use crate::{Bounds, Manager, Provider};
use gnunet_client::gns::{self, Lookup as WireLookup, WireId};
use gnunet_gns::{Failure, Policy, QueryId};
use gnunet_resources::PackedSlot;
use gnunet_service_runtime::{
    accepted::{AcceptState, SocketEvent},
    clock::{ClockSubscription, Deadline, RuntimeClock},
    credentials::UnixAccess,
    framing::{Budget, Framed, ReadStep, WriteProgress},
    service::{Listener, PeerAddress, ServiceOptions, ShutdownMode},
};
use gnunet_types::{AbsoluteTime, Duration, Error as Fault};
use std::{
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::time::{Instant, Sleep};

mod calls;
mod peer;
mod peers;
mod reply;
#[cfg(test)]
mod tests;
use calls::{AdmissionError, Calls, Owned};
use peer::{Credit, Input, OutputDeadlines};
use peers::Peers;

/// Stable peer identity storage, independent of protocol request ID bytes.
pub struct Instance {
    marker: u8,
    dns: gnunet_dns_client_host::Instance,
}
impl Instance {
    /// Construct explicit bounded owner state; no IO is started.
    pub const fn new() -> Self {
        Self {
            marker: 1,
            dns: gnunet_dns_client_host::Instance::new(),
        }
    }
}
impl Default for Instance {
    fn default() -> Self {
        Self::new()
    }
}
/// One actual admitted client MQ. Diagnostic counters cannot recreate it.
#[derive(Clone, Copy, Debug)]
pub struct PeerId<'a> {
    owner: &'a u8,
    serial: u64,
    slot: PackedSlot,
}
impl PartialEq for PeerId<'_> {
    fn eq(&self, other: &Self) -> bool {
        std::ptr::eq(self.owner, other.owner) && self.serial == other.serial
    }
}
impl Eq for PeerId<'_> {}
impl PeerId<'_> {
    /// Project only the original serial; this grants no owner authority.
    pub const fn diagnostic(self) -> u64 {
        self.serial
    }
}
/// Native frontend resources; all are independent of record/wire identities.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum simultaneously owned client MQs.
    pub peers: usize,
    /// Calls including original response frames still draining.
    pub calls: usize,
    /// Maximum retained calls for one original client.
    pub per_peer: usize,
    /// Credits for immutable original response frames.
    pub output: Budget,
    /// Maximum bytes of one actual read or write step.
    pub io_chunk_bytes: usize,
    /// Original complete-call source/native span, never renewed by dependencies.
    pub query_timeout: Duration,
    /// First input byte through actual admission; fixed for the same frame.
    pub input_timeout: std::time::Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            peers: 32,
            calls: 64,
            per_peer: 8,
            output: Budget {
                frames: 8,
                bytes: 8 * 65535,
            },
            io_chunk_bytes: 65535,
            query_timeout: Duration(180_000_000),
            input_timeout: std::time::Duration::from_secs(15),
        }
    }
}
/// Frontend failures retain original OS/allocation causes.
#[derive(Debug)]
pub enum Error {
    /// Original protocol or resource refusal.
    Protocol(Fault),
    /// Original canonical-clock failure.
    Clock(Fault),
    /// Original operating-system IO cause.
    Io(io::Error),
    /// Original fallible allocation failure.
    Allocation(std::collections::TryReserveError),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Protocol(e) => write!(f, "GNS IPC: {e}"),
            Self::Clock(e) => write!(f, "GNS clock: {e}"),
            Self::Io(e) => write!(f, "GNS IPC IO: {e}"),
            Self::Allocation(e) => write!(f, "GNS IPC allocation: {e}"),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(e) | Self::Clock(e) => Some(e),
            Self::Io(e) => Some(e),
            Self::Allocation(e) => Some(e),
        }
    }
}
impl From<Fault> for Error {
    fn from(e: Fault) -> Self {
        Self::Protocol(e)
    }
}
/// Actual bounded frontend observations; no event claims remote consumption.
pub enum Event<'p, 'q, P: Provider> {
    /// An actual client MQ was admitted.
    Accepted {
        /// Exact original client identity.
        peer: PeerId<'p>,
        /// Actual bounded native socket diagnostics.
        diagnostics: gnunet_native::network::Diagnostics,
    },
    /// This unadmitted native connection was physically closed.
    Refused {
        /// Original accepted address.
        address: PeerAddress,
        /// Actual local rejection category.
        reason: Fault,
        /// Actual bounded native socket diagnostics.
        diagnostics: gnunet_native::network::Diagnostics,
    },
    /// An unadmitted Unix peer was physically closed after credential lookup failed.
    AdmissionFailed {
        /// Original accepted address.
        address: PeerAddress,
        /// Earlier actual bounded native diagnostics.
        diagnostics: gnunet_native::network::Diagnostics,
        /// Original kernel or group-lookup cause, without a fabricated errno.
        cause: io::Error,
    },
    /// An actual accept or socket-initialization observation.
    Accept(SocketEvent),
    /// Actual original-client input bytes.
    Read {
        /// Exact original client identity.
        peer: PeerId<'p>,
        /// Actual bytes transferred by this original operation.
        bytes: usize,
    },
    /// An original lookup was admitted, not completed.
    Lookup {
        /// Exact original client identity.
        peer: PeerId<'p>,
        /// Original logical query identity.
        query: QueryId<'q>,
        /// Original client-supplied correlation bytes.
        wire: WireId,
    },
    /// The original input was rejected; an empty result frame was queued.
    Rejected {
        /// Exact original client identity.
        peer: PeerId<'p>,
        /// Original client-supplied correlation bytes.
        wire: WireId,
        /// Actual local rejection category.
        reason: Fault,
    },
    /// An actual result frame was queued, not yet written.
    Reply {
        /// Exact original client identity.
        peer: PeerId<'p>,
        /// Original client-supplied correlation bytes.
        wire: WireId,
        /// Records actually admitted in this response frame.
        records: usize,
        /// Actual semantic failure retained independently of the wire empty set.
        failure: Option<Failure>,
    },
    /// One actual local write of the original result frame.
    Written {
        /// Exact original client identity.
        peer: PeerId<'p>,
        /// Original client-supplied correlation bytes.
        wire: WireId,
        /// Actual bytes transferred by this original operation.
        bytes: usize,
        /// True only after the complete original frame was written locally.
        complete: bool,
    },
    /// The original client MQ was physically retired.
    Closed {
        /// Exact original client identity.
        peer: PeerId<'p>,
        /// Original owned cause; absence does not imply a remote acknowledgement.
        cause: Option<Error>,
        /// Independent errors canceling only this client's original queries.
        cancel_errors: Vec<Fault>,
        /// Actual original frames discarded when closing this MQ.
        pending_frames: usize,
        /// Actual unwritten original response suffix bytes at physical close.
        pending_suffix_bytes: usize,
        /// Actual positive prefix bytes previously written from the incomplete head frame.
        partial_prefix_bytes: usize,
    },
    /// An original dependency/business observation.
    Manager(crate::manager::ProviderEvent<'q, P>),
    /// Actual DNS interception callback/source/business observation.
    Interception(crate::interceptor::Event<'p>),
    /// Canonical work is suspended; native guards remain live.
    ClockFailed(Fault),
    /// A tolerant unsupported frame was released without a lookup.
    Ignored(PeerId<'p>),
    /// Local frontend/operation scope only; shared broker Driver still retires
    /// independently in the foreground's unconditional finally path.
    Stopped,
}
#[derive(Clone, Copy)]
struct Reply {
    wire: WireId,
    hard: Instant,
    call: Option<PackedSlot>,
}
struct Peer<'p> {
    id: PeerId<'p>,
    io: Framed<Reply>,
    input: Input,
    calls: Owned,
    output: OutputDeadlines,
}
enum PeerStep {
    Pending,
    Dispatch,
    Read(usize),
    Written(WriteProgress<Reply>),
    Closed(Option<Error>),
}

enum InputStep<'p, 'q> {
    Ignored(PeerId<'p>),
    Rejected(WireId, Fault),
    Admitted {
        peer: PeerId<'p>,
        wire: WireId,
        query: QueryId<'q>,
    },
    AwaitAdmission,
    AwaitPeerCall,
    Closed(Fault),
}
/// Caller-driven frontend. Borrowing Manager keeps constructor failure from
/// destroying an already live provider and lets the foreground finally retire it.
pub struct Server<'p, 'q, P: Provider> {
    owner: &'p u8,
    manager: &'p mut Manager<'q, P>,
    dns_owner: &'p gnunet_dns_client_host::Instance,
    interception: Option<crate::interceptor::Interceptor<'p, 'q>>,
    clock: Arc<dyn RuntimeClock>,
    subscription: Option<Box<dyn ClockSubscription>>,
    revision: u64,
    refused_clock: bool,
    options: ServiceOptions,
    unix: UnixAccess,
    limits: Limits,
    peers: Peers<'p>,
    calls: Calls<'p, 'q>,
    peer_serial: u64,
    listener_cursor: usize,
    phase: usize,
    accept: AcceptState,
    stopping: Option<ShutdownMode>,
    manager_stopping: bool,
    stopped: bool,
    alarm: Option<Pin<Box<Sleep>>>,
    logical: Option<Pin<Box<Deadline>>>,
    logical_at: Option<AbsoluteTime>,
}
impl<'p, 'q, P: Provider> Server<'p, 'q, P> {
    /// Construct explicit bounded owner state; no IO is started.
    pub fn new(
        instance: &'p mut Instance,
        manager: &'p mut Manager<'q, P>,
        clock: Arc<dyn RuntimeClock>,
        options: ServiceOptions,
        unix: UnixAccess,
        limits: Limits,
    ) -> Result<Self, Error> {
        if instance.marker != 1
            || manager.queries() != 0
            || limits.peers == 0
            || limits.calls == 0
            || limits.per_peer == 0
            || limits.per_peer > limits.calls
            || limits.output.frames == 0
            || limits.output.bytes < gns::RESULT_HEADER_LEN
            || limits.io_chunk_bytes == 0
            || limits.query_timeout.0 == 0
            || limits.query_timeout.0 == u64::MAX
            || limits.input_timeout.is_zero()
            || Instant::now().checked_add(limits.input_timeout).is_none()
            || Instant::now()
                .checked_add(std::time::Duration::from_micros(limits.query_timeout.0))
                .is_none()
        {
            return Err(Fault::InvalidInput.into());
        }
        let peers = Peers::new(limits.peers)?;
        let calls = Calls::new(limits.calls)?;
        let subscription = clock.subscribe().map_err(Error::Clock)?;
        let sample = clock.sample().map_err(Error::Clock)?;
        Ok(Self {
            owner: &instance.marker,
            manager,
            dns_owner: &instance.dns,
            interception: None,
            clock,
            subscription: Some(subscription),
            revision: sample.revision,
            refused_clock: false,
            options,
            unix,
            limits,
            peers,
            calls,
            peer_serial: 0,
            listener_cursor: 0,
            phase: 0,
            accept: AcceptState::default(),
            stopping: None,
            manager_stopping: false,
            stopped: false,
            alarm: None,
            logical: None,
            logical_at: None,
        })
    }
    /// Number of actual retained client MQs.
    pub fn peers(&self) -> usize {
        self.peers.len()
    }
    /// Number of original retained calls including output debt.
    pub fn calls(&self) -> usize {
        self.calls.len()
    }
    /// Borrow the same original business owner.
    pub fn manager(&self) -> &Manager<'q, P> {
        self.manager
    }
    /// Attach the configured DNS PRE_RESOLUTION source before ordinary clients
    /// start. DNS callbacks use this same Manager and exact clock, without RPC
    /// through the GNS service socket or another dependency owner.
    pub fn enable_interception(
        &mut self,
        source: gnunet_client_host::EndpointSource,
        configuration: gnunet_config::Configuration,
        limits: crate::interceptor::Limits,
    ) -> Result<(), crate::interceptor::Error> {
        if self.interception.is_some()
            || self.stopping.is_some()
            || !self.peers.is_empty()
            || self.manager.queries() != 0
        {
            return Err(crate::interceptor::Error::Protocol(Fault::Conflict));
        }
        self.interception = Some(crate::interceptor::Interceptor::new(
            self.dns_owner,
            source,
            &self.clock,
            configuration,
            limits,
        )?);
        Ok(())
    }
    /// Foreground-only explicit native source recovery; cannot recreate receipts.
    pub fn provider_mut(&mut self) -> &mut P {
        self.manager.provider_mut()
    }
    /// Whether new canonical processing is currently suspended.
    pub fn clock_suspended(&self) -> bool {
        self.refused_clock
    }
    /// Restore only the same clock port; original calls, frames and bounds survive.
    pub fn recover_clock(&mut self) -> Result<(), Error> {
        self.subscription = None;
        self.subscription = Some(self.clock.subscribe().map_err(Error::Clock)?);
        let sample = self.clock.sample().map_err(Error::Clock)?;
        self.revision = sample.revision;
        self.refused_clock = false;
        self.logical = None;
        self.logical_at = None;
        // Native output kept running while input waited for the canonical clock.
        self.peers.schedule_all();
        Ok(())
    }
    /// Fence new IPC admissions. Soft retains only already admitted calls and
    /// their actual reply writes; the foreground supplies its one fixed grace.
    pub fn request_stop(&mut self, mode: ShutdownMode) {
        if self.stopping.is_none() && mode == ShutdownMode::Soft {
            self.peers.schedule_all();
        }
        self.stopping.get_or_insert(mode);
        if let Some(interceptor) = &mut self.interception {
            interceptor.begin_close(self.manager, mode == ShutdownMode::Immediate);
        }
    }
    /// Escalation uses no clock and creates no new grace or source owner.
    pub fn force_stop(&mut self) {
        self.stopping = Some(ShutdownMode::Immediate);
        if let Some(interceptor) = &mut self.interception {
            interceptor.begin_close(self.manager, true);
        }
    }
    fn close_peer(
        &mut self,
        slot: PackedSlot,
        cause: Option<Error>,
    ) -> Result<Event<'p, 'q, P>, Error> {
        let mut peer = self.peers.remove(slot).ok_or(Fault::Stale)?;
        let pending_frames = peer.io.queued_frames();
        let pending_suffix_bytes = peer.io.remaining_bytes();
        let partial_prefix_bytes = peer.io.written_prefix_bytes();
        peer.io.retire(); // actual old MQ before discarding any response suffix
        self.accept.client_closed();
        self.calls
            .disconnect(&mut peer.calls, |query| self.manager.cancel(query))?;
        Ok(Event::Closed {
            peer: peer.id,
            cause,
            cancel_errors: peer.calls.cancel_errors,
            pending_frames,
            pending_suffix_bytes,
            partial_prefix_bytes,
        })
    }
    fn native_expiry(&mut self, cx: &mut Context<'_>) -> Result<Option<Event<'p, 'q, P>>, Error> {
        if let Some(event) = self.manager.poll_native_guard(cx)? {
            return Ok(Some(Event::Manager(event)));
        }
        if let Some(interceptor) = &mut self.interception
            && let Some(event) = interceptor.poll_native_guard(cx, self.manager)
        {
            return Ok(Some(Event::Interception(event)));
        }
        let transport = self.peers.next_deadline();
        let prepared = self.calls.next_deadline().and_then(|(at, peer)| {
            (self.peers.get(peer.slot)?.id == peer).then_some((at, peer.slot))
        });
        let Some((at, slot)) = transport.into_iter().chain(prepared).min() else {
            self.alarm = None;
            return Ok(None);
        };
        if Instant::now() >= at {
            return self.close_peer(slot, Some(Fault::Timeout.into())).map(Some);
        }
        let alarm = self
            .alarm
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
        if alarm.deadline() != at {
            alarm.as_mut().reset(at);
        }
        if alarm.as_mut().poll(cx).is_ready() {
            cx.waker().wake_by_ref();
        }
        Ok(None)
    }
    /// Native-first guards, usable before a foreground canonical time read.
    pub fn poll_native_guard(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Result<Option<Event<'p, 'q, P>>, Error> {
        self.native_expiry(cx)
    }
    fn sample(&mut self, cx: &mut Context<'_>) -> Result<Option<AbsoluteTime>, Fault> {
        let Some(subscription) = &mut self.subscription else {
            return Err(Fault::NotReady);
        };
        if let Poll::Ready(result) = subscription.poll_changed(cx, self.revision) {
            self.revision = result?.revision;
        }
        let sample = self.clock.sample()?;
        if let Poll::Ready(result) = subscription.poll_changed(cx, sample.revision) {
            result?;
            cx.waker().wake_by_ref();
            return Ok(None);
        }
        self.revision = sample.revision;
        Ok(Some(sample.now))
    }
    fn accept(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
    ) -> Result<Option<Event<'p, 'q, P>>, Error> {
        if self.stopping.is_some() || !self.accept.ready() || listeners.is_empty() {
            return Ok(None);
        }
        for _ in 0..listeners.len() {
            let i = self.listener_cursor % listeners.len();
            self.listener_cursor = (i + 1) % listeners.len();
            let accepted = match listeners[i].poll_canonical_connection(cx) {
                Poll::Pending => continue,
                Poll::Ready(Err(error)) => {
                    return Ok(Some(Event::Accept(self.accept.failed(error))));
                }
                Poll::Ready(Ok(accepted)) => accepted,
            };
            let (connection, address, diagnostics) = accepted.into_parts();
            if self.peers.is_full() {
                drop(connection);
                return Ok(Some(Event::Refused {
                    address,
                    diagnostics,
                    reason: Fault::Capacity,
                }));
            }
            let allowed = match address {
                PeerAddress::Unix => match self.unix.allows(&connection) {
                    Ok(allowed) => allowed,
                    Err(cause) => {
                        drop(connection);
                        return Ok(Some(Event::AdmissionFailed {
                            address,
                            diagnostics,
                            cause,
                        }));
                    }
                },
                PeerAddress::Tcp(address) => self.options.access.allows(address.ip()),
            };
            if !allowed {
                drop(connection);
                return Ok(Some(Event::Refused {
                    address,
                    diagnostics,
                    reason: Fault::PermissionDenied,
                }));
            }
            let serial = self.peer_serial.checked_add(1).ok_or(Fault::Overflow)?;
            let peer = self
                .peers
                .attach(self.owner, serial, connection, self.limits)?;
            self.peer_serial = serial;
            return Ok(Some(Event::Accepted { peer, diagnostics }));
        }
        Ok(None)
    }
    fn reject(
        &mut self,
        slot: PackedSlot,
        wire: WireId,
        reason: Fault,
    ) -> Result<Option<Event<'p, 'q, P>>, Error> {
        let queued = self
            .peers
            .edit(slot, |peer, _| {
                let origin = Reply {
                    wire,
                    hard: peer.input.hard().ok_or(Fault::NotReady)?,
                    call: None,
                };
                if !peer.try_queue(origin, gns::RESULT_HEADER_LEN, |bytes| {
                    gns::encode_result(wire, &[], bytes)
                })? {
                    peer.input.block(Credit::Output)?;
                    return Ok::<_, Fault>(None);
                }
                peer.end_input();
                Ok(Some(peer.id))
            })
            .ok_or(Fault::Stale)??;
        Ok(queued.map(|peer| {
            self.peers.schedule(slot);
            Event::Rejected { peer, wire, reason }
        }))
    }
    fn dispatch(
        &mut self,
        slot: PackedSlot,
        now: AbsoluteTime,
        native: Instant,
    ) -> Result<Option<Event<'p, 'q, P>>, Error> {
        if self.stopping.is_some() {
            return Ok(None);
        }
        let step = self
            .peers
            .edit(slot, |peer, _| {
                let frame = peer.io.frame().ok_or(Fault::NotReady)?;
                let kind = gnunet_wire::official::message_type::GNS_LOOKUP.value();
                if frame.get(2..4) != Some(kind.to_be_bytes().as_slice()) {
                    if self.options.tolerant {
                        peer.end_input();
                        return Ok(InputStep::Ignored(peer.id));
                    }
                    return Ok(InputStep::Closed(Fault::Unsupported));
                }
                let Some(id) = frame.get(4..8) else {
                    return Ok(InputStep::Closed(Fault::Truncated));
                };
                let wire = WireId(id.try_into().map_err(|_| Fault::Truncated)?);
                let lookup = match WireLookup::decode(frame) {
                    Ok(lookup) => lookup,
                    Err(reason) => return Ok(InputStep::Rejected(wire, reason)),
                };
                let Ok(name) = std::str::from_utf8(lookup.name()) else {
                    return Ok(InputStep::Rejected(wire, Fault::Malformed));
                };
                let parameters = lookup.parameters();
                let policy = match Policy::from_local_options(parameters.options.bits()) {
                    Ok(policy) => policy,
                    Err(reason) => return Ok(InputStep::Rejected(wire, reason)),
                };
                if peer.calls.len() == self.limits.per_peer {
                    return Ok(InputStep::AwaitPeerCall);
                }
                if self.calls.is_full() || !self.manager.accepts_query() {
                    return Ok(InputStep::AwaitAdmission);
                }
                let input_hard = peer.input.hard().ok_or(Fault::NotReady)?;
                if Instant::now() >= input_hard {
                    return Ok(InputStep::Closed(Fault::Timeout));
                }
                let until = AbsoluteTime::from_micros(
                    now.as_micros()
                        .checked_add(self.limits.query_timeout.0)
                        .ok_or(Fault::Overflow)?,
                );
                let hard = native
                    .checked_add(std::time::Duration::from_micros(
                        self.limits.query_timeout.0,
                    ))
                    .ok_or(Fault::Overflow)?;
                let bounds = Bounds::new(until, hard)?;
                let request = gnunet_gns::Lookup {
                    zone: parameters.zone,
                    name,
                    record_type: parameters.record_type,
                    policy,
                    recursion_limit: parameters.recursion_depth,
                };
                let query = match self.calls.admit(
                    &mut peer.calls,
                    peer.id,
                    wire,
                    hard,
                    self.limits.per_peer,
                    || self.manager.lookup(request, bounds, now),
                ) {
                    Ok(query) => query,
                    Err(AdmissionError::Storage(error)) => return Err(error),
                    Err(AdmissionError::Query(Fault::WouldBlock)) => {
                        return Ok(InputStep::AwaitAdmission);
                    }
                    Err(AdmissionError::Query(error)) => {
                        return Ok(InputStep::Rejected(wire, error));
                    }
                };
                if Instant::now() >= input_hard {
                    return Ok(InputStep::Closed(Fault::Timeout));
                }
                peer.end_input();
                Ok(InputStep::Admitted {
                    peer: peer.id,
                    wire,
                    query,
                })
            })
            .ok_or(Fault::Stale)??;
        let event = match step {
            InputStep::Ignored(peer) => Event::Ignored(peer),
            InputStep::Admitted { peer, wire, query } => Event::Lookup { peer, wire, query },
            InputStep::Rejected(wire, reason) => return self.reject(slot, wire, reason),
            InputStep::Closed(reason) => {
                return self.close_peer(slot, Some(reason.into())).map(Some);
            }
            InputStep::AwaitPeerCall => {
                self.peers
                    .edit(slot, |peer, _| peer.input.block(Credit::PeerCall))
                    .ok_or(Fault::Stale)??;
                return Ok(None);
            }
            InputStep::AwaitAdmission => {
                self.peers.await_admission(slot)?;
                return Ok(None);
            }
        };
        self.peers.schedule(slot);
        Ok(Some(event))
    }
    fn poll_peers(
        &mut self,
        cx: &mut Context<'_>,
        now: Option<(AbsoluteTime, Instant)>,
    ) -> Result<Option<Event<'p, 'q, P>>, Error> {
        if let Some((now, native)) = now
            && self.stopping.is_none()
            && !self.calls.is_full()
            && self.manager.accepts_query()
        {
            // Admission waiters already hold complete frames. Consume freed
            // credit in arrival order before admitting a newly read frame.
            while !self.calls.is_full()
                && self.manager.accepts_query()
                && let Some(slot) = self.peers.next_admission()
            {
                if let Some(event) = self.dispatch(slot, now, native)? {
                    return Ok(Some(event));
                }
            }
        }
        if self.peers.begin(cx.waker()) {
            while let Some(slot) = self.peers.next_io() {
                if let Some(event) = self.poll_peer(slot, now)? {
                    return Ok(Some(event));
                }
            }
        }
        Ok(None)
    }

    fn poll_peer(
        &mut self,
        slot: PackedSlot,
        now: Option<(AbsoluteTime, Instant)>,
    ) -> Result<Option<Event<'p, 'q, P>>, Error> {
        let (peer, step) = self
            .peers
            .edit(slot, |client, wake| {
                let step = if self.stopping == Some(ShutdownMode::Immediate)
                    || self.stopping == Some(ShutdownMode::Soft)
                        && client.calls.is_empty()
                        && client.io.queued_frames() == 0
                {
                    PeerStep::Closed(None)
                } else {
                    let cx = &mut Context::from_waker(wake);
                    match client.poll_output(cx) {
                        Poll::Ready(Err(error)) => PeerStep::Closed(Some(Error::Io(error))),
                        Poll::Ready(Ok(progress)) => {
                            if progress.complete {
                                if let Some(call) = progress.origin.call {
                                    self.calls.written(call, client)?;
                                    client.input.release_credit(Credit::PeerCall);
                                }
                                self.calls.released_output(client);
                                client.input.release_credit(Credit::Output);
                            }
                            PeerStep::Written(progress)
                        }
                        Poll::Pending
                            if self.stopping.is_some()
                                || now.is_none()
                                || client.input.blocked() =>
                        {
                            PeerStep::Pending
                        }
                        Poll::Pending if client.io.frame().is_some() => PeerStep::Dispatch,
                        Poll::Pending => {
                            let started = Instant::now();
                            match client.io.poll_read(cx) {
                                Poll::Pending => PeerStep::Pending,
                                Poll::Ready(Err(error)) => PeerStep::Closed(Some(Error::Io(error))),
                                Poll::Ready(Ok(ReadStep::Eof)) => PeerStep::Closed(None),
                                Poll::Ready(Ok(ReadStep::Progress { bytes, .. })) => {
                                    if client.input.hard().is_none() {
                                        client.input = Input::Active(
                                            started
                                                .checked_add(self.limits.input_timeout)
                                                .ok_or(Fault::Overflow)?,
                                        );
                                    }
                                    PeerStep::Read(bytes)
                                }
                            }
                        }
                    }
                };
                Ok::<_, Fault>((client.id, step))
            })
            .ok_or(Fault::Stale)??;
        let event = match step {
            PeerStep::Pending => return Ok(None),
            PeerStep::Closed(cause) => return self.close_peer(slot, cause).map(Some),
            PeerStep::Dispatch => {
                let (now, native) = now.ok_or(Fault::NotReady)?;
                return self.dispatch(slot, now, native);
            }
            PeerStep::Read(bytes) => Event::Read { peer, bytes },
            PeerStep::Written(progress) => Event::Written {
                peer,
                wire: progress.origin.wire,
                bytes: progress.bytes,
                complete: progress.complete,
            },
        };
        self.peers.schedule(slot);
        Ok(Some(event))
    }

    fn manager_event(
        &mut self,
        event: crate::manager::ProviderEvent<'q, P>,
    ) -> Result<Event<'p, 'q, P>, Error> {
        if let crate::manager::Event::Ready { query } = &event {
            self.calls
                .resolve(*query, || self.manager.take_result(*query))?;
        }
        if let Some(interceptor) = &mut self.interception {
            interceptor.manager_event(&event);
        }
        Ok(Event::Manager(event))
    }

    fn replies(&mut self) -> Result<Option<Event<'p, 'q, P>>, Error> {
        while let Some((slot, peer, wire)) = self.calls.next_offer() {
            let queued = self
                .peers
                .edit(peer.slot, |client, _| self.calls.offer(slot, client))
                .ok_or(Fault::Stale)??;
            let Some(queued) = queued else {
                continue;
            };
            self.peers.schedule(peer.slot);
            return Ok(Some(Event::Reply {
                peer,
                wire,
                records: queued.records,
                failure: queued.failure,
            }));
        }
        Ok(None)
    }
    fn begin_manager_stop(&mut self) -> Result<(), Error> {
        if !self.manager_stopping {
            self.manager_stopping = true;
            self.manager.begin_close()?;
        }
        Ok(())
    }
    /// One real frontend/dependency observation. Caller must gate Stop/Reporter
    /// before each poll and retain every returned owned error/report.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
    ) -> Poll<Result<Event<'p, 'q, P>, Error>> {
        if let Some(event) = self.native_expiry(cx)? {
            return Poll::Ready(Ok(event));
        }
        if self.stopped {
            return Poll::Pending;
        }
        if self.stopping == Some(ShutdownMode::Immediate) {
            if let Some(slot) = self.peers.first_slot() {
                return Poll::Ready(self.close_peer(slot, None));
            }
            self.begin_manager_stop()?;
        } else if self.stopping == Some(ShutdownMode::Soft)
            && self.peers.is_empty()
            && self
                .interception
                .as_ref()
                .is_none_or(crate::interceptor::Interceptor::is_stopped)
        {
            // The original DNS callback/drop/output drain still needs its same
            // clock while Manager retires canceled interception lookups. Stop
            // the shared provider only after that source is actually closed.
            self.begin_manager_stop()?;
        }
        let native = Instant::now(); // before the canonical sample/setup span
        let now = if self.manager_stopping || self.refused_clock {
            None
        } else {
            match self.sample(cx) {
                Ok(Some(now)) => Some((now, native)),
                Ok(None) => return Poll::Pending,
                Err(error) => {
                    self.refused_clock = true;
                    self.logical = None;
                    self.logical_at = None;
                    return Poll::Ready(Ok(Event::ClockFailed(error)));
                }
            }
        };
        let classes = if self.interception.is_some() { 5 } else { 4 };
        for _ in 0..classes {
            let phase = self.phase;
            self.phase = (phase + 1) % classes;
            let event = match phase {
                0 if now.is_some() => self.accept(cx, listeners)?,
                1 => self.poll_peers(cx, now)?,
                2 => {
                    let result = match now {
                        Some((now, _)) => self.manager.poll(cx, now),
                        None => self.manager.poll_close(cx),
                    };
                    match result {
                        Poll::Pending => None,
                        Poll::Ready(Ok(event)) => Some(self.manager_event(event)?),
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                    }
                }
                3 if now.is_some() || self.manager_stopping => self.replies()?,
                4 => match self.interception.as_mut() {
                    Some(interceptor) => {
                        match interceptor.poll(cx, self.manager, now.map(|(n, _)| n)) {
                            Poll::Ready(event) => Some(Event::Interception(event)),
                            Poll::Pending => None,
                        }
                    }
                    None => None,
                },
                _ => None,
            };
            if let Some(event) = event {
                return Poll::Ready(Ok(event));
            }
        }
        if self.manager_stopping
            && self.peers.is_empty()
            && self.manager.is_quiescent()
            && self
                .interception
                .as_ref()
                .is_none_or(crate::interceptor::Interceptor::is_stopped)
        {
            // Consume canceled/completed logical rows after all real native tasks
            // retired. No output is manufactured for already closed clients.
            self.calls
                .drain(|query| Ok(self.manager.take_result(query)?.is_some()))?;
            if self.calls.is_empty() {
                self.stopped = true;
                self.subscription = None;
                self.logical = None;
                return Poll::Ready(Ok(Event::Stopped));
            }
        }
        if now.is_some() {
            let target = self.manager.next_wakeup();
            if target != self.logical_at {
                self.logical_at = target;
                self.logical = match target {
                    Some(at) => Some(Box::pin(
                        Deadline::at(self.clock.clone(), at).map_err(Error::Clock)?,
                    )),
                    None => None,
                };
            }
            if let Some(logical) = &mut self.logical
                && let Poll::Ready(result) = logical.as_mut().poll(cx)
            {
                result.map_err(Error::Clock)?;
                self.logical = None;
                self.logical_at = None;
                cx.waker().wake_by_ref();
            }
        }
        Poll::Pending
    }
}
