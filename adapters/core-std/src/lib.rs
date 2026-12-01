//! Owned Rust CORE service: official application IPC over authenticated CAKE
//! sessions and the real TRANSPORT360..366 boundary. No C backend is launched.
#![forbid(unsafe_code)]
mod application;
mod client_io;
mod control;
mod ingress;
mod io;
mod peer_events;
mod peers;
/// Real PILS identity feed and foreground configuration assembly.
pub mod startup;
#[cfg(test)]
mod test_support;
#[cfg(test)]
mod tests;

use application::Applications;
use client_io::ClientLink;
use gnunet_client::transport::{self as tr, Request as TransportRequest};
use gnunet_client_host::{ConnectionAttempt, Endpoint};
use gnunet_core::{
    session::{Event as CryptoEvent, HeapSession, Identity, Phase},
    wire::{RECORD_PREFIX, WordOrder},
};
use gnunet_crypto::Entropy;
/// Actual native accept diagnostics from the shared Unix/TCP listener adapter.
pub use gnunet_service_runtime::accepted::SocketEvent;
use gnunet_service_runtime::clock::{ClockSubscription, RuntimeClock, SystemClock};
use gnunet_service_runtime::credentials::UnixAccess;
use gnunet_service_runtime::service::{Listener, PeerAddress, ServiceOptions};
use gnunet_service_runtime::{
    accepted::AcceptState,
    connection::Connection,
    framing::{Class, OwnedFrame},
};
use gnunet_types::Error;
use gnunet_wire::official::{
    HEADER_LEN,
    core::{ClassOrder, Direction, PeerClass, PeerId},
};
use io::{Link, TransportLink};
use peer_events::PeerEvents;
use peers::{Pass, Peer, Peers};
use std::{
    collections::BTreeMap,
    fmt,
    future::{Future, poll_fn},
    io as stdio,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};
use zeroize::Zeroizing;

const CONTROL_FRAME_BYTES: usize = 1024;
const SEND_OVERHEAD: usize = tr::SEND_PREFIX_LEN + RECORD_PREFIX;
type PeerSession<'a> = HeapSession<'a, CONTROL_FRAME_BYTES>;

/// Explicit finite host capacities, separate from official protocol fields.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Simultaneous physical application and monitor connections.
    pub max_clients: usize,
    /// Simultaneous actual TRANSPORT peers and requests per application.
    pub max_peers: usize,
    /// Queued wire bytes per physical link and queued record bytes per peer.
    /// Each peer frame may also retain its fixed TRANSPORT IPC prefix.
    pub max_pending_bytes: usize,
    /// Retained frame metadata per FIFO and pending application submission queue.
    pub max_pending_frames: usize,
    /// Total solicited application body reservations plus queued plaintext.
    /// A transferred native frame can also retain one fixed CORE SEND prefix.
    pub max_reserved_bytes: usize,
    /// Maximum bytes offered in one actual socket syscall, at least one.
    pub io_slice_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_clients: 128,
            max_peers: 128,
            max_pending_bytes: 1024 * 1024,
            max_pending_frames: 256,
            max_reserved_bytes: 8 * 1024 * 1024,
            io_slice_bytes: 65535,
        }
    }
}
/// Actual owned host failure, without secret or plaintext logging.
#[derive(Debug)]
pub enum HostError {
    /// Protocol or explicit capacity error.
    Protocol(Error),
    /// Original canonical clock read/subscription failure; never FOREVER.
    Clock(Error),
    /// Native I/O or clock failure.
    Io(stdio::Error),
}
impl fmt::Display for HostError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(e) => e.fmt(f),
            Self::Clock(e) => write!(f, "CORE clock: {e}"),
            Self::Io(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for HostError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match self {
            Self::Protocol(error) | Self::Clock(error) => error,
            Self::Io(error) => error,
        })
    }
}
impl From<Error> for HostError {
    fn from(v: Error) -> Self {
        Self::Protocol(v)
    }
}
impl From<stdio::Error> for HostError {
    fn from(v: stdio::Error) -> Self {
        Self::Io(v)
    }
}
struct Random;
impl Entropy for Random {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), Error> {
        getrandom::fill(out).map_err(|_| Error::Entropy)
    }
}
/// Actual original boundary that retired one confirmed peer association.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PeerLossOrigin {
    /// Official TRANSPORT DISCONNECT for a known authenticated peer.
    TransportDisconnected,
    /// The original Session tick actually returned Lost.
    AssociationExpired,
}
/// Fixed pre-retirement facts for one original confirmed peer. This is not a
/// packet, native-write, application callback or remote-completion receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerLoss {
    /// Exact selected original loss boundary.
    pub origin: PeerLossOrigin,
    /// Original authenticated peer being retired.
    pub peer: PeerId,
    /// Original handshake phase before removal or the expiring tick.
    pub phase: Phase,
    /// Original association's confirmation fact before this transition.
    pub established: bool,
    /// Original Session scheduling target before the transition, including
    /// FOREVER. It is in the Session's logical sample coordinate, not native IO.
    pub next_deadline: u64,
    /// This host turn's existing canonical logical clock sample in microseconds.
    /// It is not a native deadline or a fresh diagnostic clock observation.
    pub observed_at: u64,
    /// Actual original per-peer TRANSPORT send credit before retirement.
    pub send_credits: u32,
    /// Actual original locally queued ciphertext count before retirement.
    pub queued_ciphertexts: usize,
    /// Actual original queued record bytes before retirement, excluding IPC prefixes.
    pub queued_ciphertext_bytes: usize,
}
/// Public counters describe actual owner transitions, never remote delivery.
#[derive(Clone, Copy, Debug, Default)]
pub struct Report {
    /// Actual admitted application/monitor streams.
    pub accepted: u64,
    /// Actual retired application/monitor streams.
    pub closed: u64,
    /// Complete accepted application/monitor requests.
    pub requests: u64,
    /// Completed authenticated peer associations.
    pub authenticated: u64,
    /// Authenticated application records processed under the bounded app policy.
    pub payloads: u64,
    /// Ciphertexts admitted to the actual TRANSPORT stream FIFO.
    pub transport_sends: u64,
    /// Explicit receive credits admitted after processing a real TRANSPORT RECV.
    pub receive_credits: u64,
    /// Rejected unauthenticated/replayed peer records.
    pub rejected_records: u64,
    /// Original receive-boundary RejectedEpoch refusals, before authentication.
    pub rejected_epoch: u64,
    /// Discarded original receive failures classified as Authentication.
    pub rejected_authentication: u64,
    /// Discarded original receive failures classified as Replay.
    pub rejected_replay: u64,
    /// Discarded original receive failures classified as Truncated.
    pub rejected_truncated: u64,
    /// Discarded original receive failures classified as Malformed.
    pub rejected_malformed: u64,
    /// Discarded original receive failures classified as InvalidInput.
    pub rejected_invalid_input: u64,
    /// Discarded original receive failures classified as Unsupported.
    pub rejected_unsupported: u64,
    /// Failed original TRANSPORT MQs, with all their peer state retired.
    pub transport_losses: u64,
    /// Valid peer notifications declined by the local simultaneous-peer limit.
    pub peer_refusals: u64,
    /// Actual receives discarded without creating a locally unadmitted session.
    pub unadmitted_records: u64,
    /// Most recent malformed/control-exhausted TRANSPORT input causing MQ loss.
    pub last_protocol_loss: Option<Error>,
    /// Actual TRANSPORT disconnects of known authenticated peer associations.
    pub transport_disconnections: u64,
    /// Original Session ticks that actually expired a confirmed association.
    pub association_expirations: u64,
    /// First selected peer loss, retained without a queue or later replacement.
    /// Full physical TRANSPORT loss remains the separate transport_losses fact.
    pub first_peer_loss: Option<PeerLoss>,
    /// Late returned credits consumed for retired/absent peer generations.
    pub late_send_credits: u64,
}
fn inc(v: &mut u64) {
    *v = v.saturating_add(1);
}

/// Persistent CORE host. Key and service-info owners outlive it; replacing the
/// identity requires closing/dropping this host before importing a new identity.
/// Canceling `drive` retains all original sockets, partial cursors and queues.
pub struct Host<'a> {
    identity: &'a Identity,
    info: &'a [u8],
    class: PeerClass,
    order: WordOrder,
    limits: Limits,
    options: ServiceOptions,
    unix_access: UnixAccess,
    clock: Arc<dyn RuntimeClock>,
    clock_subscription: Option<Box<dyn ClockSubscription>>,
    clock_revision: u64,
    applications: Applications,
    clients: BTreeMap<u64, ClientLink>,
    next_client: u64,
    accept: AcceptState,
    endpoint: Endpoint,
    connecting: Option<ConnectionAttempt>,
    transport: Option<TransportLink>,
    retry_at: u64,
    connect_now: bool,
    round: u64,
    peers: Peers<'a>,
    retired_credits: BTreeMap<PeerId, u32>,
    timer: Option<Pin<Box<Sleep>>>,
    output: [u8; CONTROL_FRAME_BYTES],
    stopped: bool,
    report: Report,
}
impl Drop for Host<'_> {
    fn drop(&mut self) {
        self.shutdown();
    }
}
impl<'a> Host<'a> {
    /// Construct a service with an actual initialized identity and a reusable
    /// official CLIENT endpoint. This starts no process and performs no I/O.
    pub fn new(
        identity: &'a Identity,
        info: &'a [u8],
        class: PeerClass,
        endpoint: Endpoint,
        limits: Limits,
        options: ServiceOptions,
    ) -> Result<Self, HostError> {
        Self::with_clock(
            identity,
            info,
            class,
            endpoint,
            limits,
            options,
            Arc::new(SystemClock),
        )
    }
    /// Join the caller's canonical process time source. This owner reserves one
    /// independent adjustment waiter. Original absolute protocol deadlines are
    /// preserved across clock rollback, revision and canceled drive futures.
    pub fn with_clock(
        identity: &'a Identity,
        info: &'a [u8],
        class: PeerClass,
        endpoint: Endpoint,
        limits: Limits,
        options: ServiceOptions,
        clock: Arc<dyn RuntimeClock>,
    ) -> Result<Self, HostError> {
        if info.contains(&0) {
            return Err(Error::InvalidInput.into());
        }
        if limits.max_clients == 0
            || limits.max_peers == 0
            || limits.max_pending_bytes < 65535
            || limits.max_pending_frames == 0
            || limits.max_reserved_bytes < 65535
            || limits.io_slice_bytes == 0
            || info.len() > PeerSession::MAX_LOCAL_INFO_BYTES
            || class.0 > u32::from(u16::MAX)
        {
            return Err(Error::Capacity.into());
        }
        let order = if cfg!(target_endian = "little") {
            WordOrder::Little
        } else {
            WordOrder::Big
        };
        let class_order = if cfg!(target_endian = "little") {
            ClassOrder::Little
        } else {
            ClassOrder::Big
        };
        let clock_subscription = clock.subscribe().map_err(HostError::Clock)?;
        let sample = clock.sample().map_err(HostError::Clock)?;
        Ok(Self {
            identity,
            info,
            class,
            order,
            limits,
            options,
            unix_access: UnixAccess::default(),
            clock,
            clock_subscription: Some(clock_subscription),
            clock_revision: sample.revision,
            applications: Applications::new(
                PeerId(*identity.public_key().as_bytes()),
                class,
                class_order,
                limits,
            ),
            clients: BTreeMap::new(),
            next_client: 0,
            accept: AcceptState::default(),
            endpoint,
            connecting: None,
            transport: None,
            retry_at: sample.now.as_micros(),
            connect_now: true,
            round: 0,
            peers: Peers::new(limits),
            retired_credits: BTreeMap::new(),
            timer: None,
            output: [0; CONTROL_FRAME_BYTES],
            stopped: false,
            report: Report::default(),
        })
    }
    /// Exact public initialized identity; this never exports a private seed.
    #[must_use]
    pub fn identity(&self) -> PeerId {
        PeerId(*self.identity.public_key().as_bytes())
    }
    /// Copy public cumulative counters.
    #[must_use]
    pub const fn report(&self) -> Report {
        self.report
    }
    /// Set the Unix credential policy before the first application or monitor
    /// admission. Constructors default to neither UID nor GID matching. The
    /// policy cannot change after any client was admitted, even after it closes.
    /// UID matching takes precedence over GID and supplementary group matching.
    pub fn set_unix_access(&mut self, access: UnixAccess) -> Result<(), HostError> {
        if self.stopped {
            return Err(Error::Closed.into());
        }
        if self.next_client != 0 {
            return Err(Error::Conflict.into());
        }
        self.unix_access = access;
        Ok(())
    }
    /// Attach an already accepted, initialized physical client stream. Configured
    /// Unix credential matching is enforced on this original connection; a
    /// mismatch closes it and returns PermissionDenied. Native credential or
    /// group lookup errors remain original I/O errors. For TCP embedding, the
    /// caller supplies address ACL policy before transferring the connection.
    pub fn attach_client(&mut self, connection: Connection) -> Result<u64, HostError> {
        if self.stopped {
            return Err(Error::Closed.into());
        }
        if (self.unix_access.match_uid || self.unix_access.match_gid)
            && connection.is_unix()
            && !self.unix_access.allows(&connection)?
        {
            return Err(Error::PermissionDenied.into());
        }
        self.attach_admitted_client(connection)
    }
    // Only the original connection which passed this host's Unix policy or the
    // canonical listener's address policy reaches the application router.
    fn attach_admitted_client(&mut self, connection: Connection) -> Result<u64, HostError> {
        let id = self.next_client.checked_add(1).ok_or(Error::Capacity)?;
        let link = Link::new_application(connection, self.limits)?;
        let registration = self.applications.attach(id)?;
        self.clients.insert(id, ClientLink::new(link, registration));
        self.next_client = id;
        inc(&mut self.report.accepted);
        Ok(id)
    }
    /// Adopt one original connected TRANSPORT MQ and admit its official START.
    /// This establishes no peer authentication. Duplicate attachment is refused;
    /// the refused newly supplied descriptor closes without replacing the owner.
    pub fn attach_transport(&mut self, connection: Connection) -> Result<(), HostError> {
        if self.stopped {
            return Err(Error::Closed.into());
        }
        if self.transport.is_some() || self.connecting.is_some() {
            return Err(Error::Conflict.into());
        }
        self.transport = Some(TransportLink::new(
            connection,
            self.limits,
            tr::PeerId(self.identity().0),
        )?);
        Ok(())
    }
    /// Immediately close all original streams, discard pending work and drop all
    /// peer session keys. Repeated shutdown does not create completion events.
    pub fn shutdown(&mut self) {
        if self.stopped {
            return;
        }
        self.stopped = true;
        self.connecting = None;
        self.transport = None;
        self.timer = None;
        self.clock_subscription = None;
        self.peers.clear();
        self.retired_credits.clear();
        self.output.fill(0);
        self.report.closed = self.report.closed.saturating_add(self.clients.len() as u64);
        self.clients.clear();
        self.applications.clear();
    }
    fn lose_transport(&mut self, now: u64) {
        self.transport = None;
        self.connecting = None;
        self.retry_at = now.saturating_add(1_000_000);
        self.connect_now = false;
        inc(&mut self.report.transport_losses);
        self.peers.disconnect_all(&mut self.applications);
        self.retired_credits.clear();
    }
    fn maintenance(&mut self, now: u64) -> Result<bool, HostError> {
        self.applications.solicit();
        let mut work = self.peers.run::<HostError>(
            Pass::Due(now),
            &mut self.applications,
            |id, p, applications| {
                let mut events = PeerEvents {
                    applications,
                    report: &mut self.report,
                };
                let loss = p.loss(id, PeerLossOrigin::AssociationExpired, now);
                let event = p.session.tick(now, &mut Random, &mut self.output)?;
                if event == CryptoEvent::Lost {
                    events.loss(loss);
                }
                events.crypto_event(
                    id,
                    p,
                    event.map_payload(|never| match never {}),
                    &self.output,
                )?;
                Ok(true)
            },
        )?;
        work |= self.send_submission(now)?;
        if let Some(transport) = self.transport.as_mut()
            && transport.capacity(tr::SEND_PREFIX_LEN + HEADER_LEN)
        {
            let mut send = transport.send_queue();
            work |= self
                .peers
                .run::<Error>(Pass::Control, &mut self.applications, |_, p, _| {
                    if p.controls.send_one(&mut send)? {
                        p.credits -= 1;
                        inc(&mut self.report.transport_sends);
                        return Ok(true);
                    }
                    Ok(false)
                })?;
        }
        Ok(work)
    }

    fn send_submission(&mut self, now: u64) -> Result<bool, HostError> {
        let Some(transport) = &mut self.transport else {
            return Ok(false);
        };
        // Skip selection when even a minimal payload cannot fit.
        if !transport.capacity(HEADER_LEN + SEND_OVERHEAD) {
            return Ok(false);
        }
        let Some(submission) = self
            .applications
            .find_submission(|bytes| transport.capacity(bytes + SEND_OVERHEAD))
        else {
            return Ok(false);
        };
        let id = submission.peer;
        let size = submission.bytes + SEND_OVERHEAD;
        let mut edit = self
            .peers
            .edit(&id, &mut self.applications)
            .ok_or(Error::Stale)?;
        let (peer, applications) = edit.parts();
        let plaintext = applications.submission(submission).ok_or(Error::Stale)?;
        // Reserve the final frame and FIFO metadata before using a nonce.
        let mut frame = Zeroizing::new(Vec::new());
        frame.try_reserve_exact(size).map_err(|_| Error::Capacity)?;
        frame.resize(size, 0);
        let mut send = transport.send_queue();
        send.reserve(size, Class::Ordinary)?;
        let n = peer.session.send_messages(
            now,
            plaintext.messages.sequence(),
            &mut frame[tr::SEND_PREFIX_LEN..],
        )?;
        frame.truncate(tr::SEND_PREFIX_LEN + n);
        TransportRequest::encode_send_in_place(tr::PeerId(id.0), plaintext.priority, &mut frame)?;
        send.enqueue_owned(OwnedFrame::from_zeroizing(frame), (), Class::Ordinary)
            .map_err(|rejected| rejected.reason)?;
        peer.credits -= 1;
        inc(&mut self.report.transport_sends);
        let accepted = applications
            .take_submission(submission)
            .ok_or(Error::Stale)?;
        applications.traffic(Direction::Outbound, id, accepted.messages().sequence());
        applications.solicit();
        Ok(true)
    }
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        observe: &mut impl FnMut(SocketEvent),
    ) -> Poll<Result<(), HostError>> {
        if self.stopped {
            return Poll::Ready(Ok(()));
        }
        let Some(subscription) = &mut self.clock_subscription else {
            return Poll::Ready(Err(Error::Closed.into()));
        };
        match subscription.poll_changed(cx, self.clock_revision) {
            Poll::Ready(Err(e)) => return Poll::Ready(Err(HostError::Clock(e))),
            Poll::Ready(Ok(sample)) => self.clock_revision = sample.revision,
            Poll::Pending => {}
        }
        let sample = match self.clock.sample() {
            Ok(s) => s,
            Err(e) => return Poll::Ready(Err(HostError::Clock(e))),
        };
        self.clock_revision = sample.revision;
        match subscription.poll_changed(cx, sample.revision) {
            Poll::Ready(Err(e)) => return Poll::Ready(Err(HostError::Clock(e))),
            Poll::Ready(Ok(_)) => cx.waker().wake_by_ref(),
            Poll::Pending => {}
        }
        let now = sample.now.as_micros();
        self.applications.ready().begin();
        let mut work = false;
        if self.transport.is_none()
            && self.connecting.is_none()
            && (self.connect_now || (self.retry_at != u64::MAX && now >= self.retry_at))
        {
            self.connecting = Some(self.endpoint.attempt(self.round));
            self.connect_now = false;
        }
        if let Some(attempt) = &mut self.connecting
            && let Poll::Ready(result) = Pin::new(attempt).poll(cx)
        {
            self.connecting = None;
            self.round = match self.round.checked_add(1) {
                Some(v) => v,
                None => return Poll::Ready(Err(Error::Capacity.into())),
            };
            match result {
                Ok(connection) => {
                    if let Err(e) = self.attach_transport(connection) {
                        return Poll::Ready(Err(e));
                    }
                    work = true;
                }
                Err(_) => {
                    self.retry_at = now.saturating_add(1_000_000);
                    self.connect_now = false;
                }
            }
        }
        if self.accept.ready() {
            for listener in listeners {
                match listener.poll_canonical_connection(cx) {
                    Poll::Ready(Ok(accepted)) => {
                        let (connection, address, diagnostics) = accepted.into_parts();
                        for d in diagnostics {
                            observe(SocketEvent::Diagnostic(d));
                        }
                        let allowed = match address {
                            PeerAddress::Tcp(a) => self.options.access.allows(a.ip()),
                            PeerAddress::Unix => {
                                self.unix_access.admits(&connection, &mut *observe)
                            }
                        };
                        if !allowed {
                            drop(connection);
                        } else if self.attach_admitted_client(connection).is_err() {
                            // Resource refusal before application ownership.
                        }
                        work = true;
                    }
                    Poll::Ready(Err(e)) => {
                        observe(self.accept.failed(e));
                    }
                    Poll::Pending => {}
                }
            }
        }
        if let Some(link) = &mut self.transport {
            let tx = link.poll_tx(cx);
            let rx = link.poll_rx(cx);
            if matches!(tx, Poll::Ready(Err(_))) || matches!(rx, Poll::Ready(Err(_))) {
                self.lose_transport(now);
                work = true;
            } else {
                work |= tx.is_ready() || rx.is_ready();
            }
        }
        if let Some(result) = self.retained_transport_frame(now) {
            match result {
                Ok(ingress::Outcome::Consumed | ingress::Outcome::PeerRefused) => {
                    work = true;
                }
                Err(ingress::Failure::Source(error)) => {
                    self.report.last_protocol_loss = Some(error);
                    self.lose_transport(now);
                    work = true;
                }
                Err(ingress::Failure::Host(error)) => return Poll::Ready(Err(error)),
            }
        }
        match self.maintenance(now) {
            Ok(w) => work |= w,
            Err(e) => return Poll::Ready(Err(e)),
        };
        work |= self.poll_clients(cx);
        let mut target = self.peers.next_wake().unwrap_or(u64::MAX);
        if self.transport.is_none() && self.connecting.is_none() {
            target = target.min(self.retry_at);
        }
        let wait = if target == u64::MAX {
            Duration::from_secs(60)
        } else {
            Duration::from_micros(target.saturating_sub(now)).min(Duration::from_secs(60))
        };
        let deadline = match Instant::now().checked_add(wait) {
            Some(at) => at,
            None => return Poll::Ready(Err(Error::Overflow.into())),
        };
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
        timer.as_mut().reset(deadline);
        if timer.as_mut().poll(cx).is_ready() || work {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
    /// Drive the original owner until explicit shutdown or a terminal local
    /// failure. Dropping this future cancels only the wait, preserving all I/O.
    pub async fn drive(
        &mut self,
        listeners: &[Listener<'_>],
        mut observe: impl FnMut(SocketEvent),
    ) -> Result<(), HostError> {
        poll_fn(|cx| self.poll(cx, listeners, &mut observe)).await
    }
}
fn unknown_request(bytes: &[u8]) -> bool {
    gnunet_wire::official::Frame::decode(bytes)
        .is_ok_and(|f| !matches!(f.header().message_type().value(), 64 | 74 | 76 | 78))
}
