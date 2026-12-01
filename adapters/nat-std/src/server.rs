//! Actual official NAT/NAT-auto/test SERVICE framing and original-source IO.
//! There is no invented ACK/RID/CANCEL; only real notifications/config results.
use crate::{auto::Proposer, deadline::Bounds, manager::Failure, settings::Settings};
use gnunet_client_host::resolution::SharedResolution;
use gnunet_config::{Configuration, ProjectData};
use gnunet_nat::state::{self, EventKind, Source, SourceIds};
use gnunet_resources::{PackedSlot, PackedSlots};
use gnunet_service_runtime::{
    accepted::{AcceptState, AcceptedConnection, SocketEvent},
    credentials::UnixAccess,
    framing::{Accounting, Budget, Class, Framed, Limits as FrameLimits, ReadStep, SendQueue},
    network::SocketPolicy,
    network_change::NetworkChanges,
    service::{Listener, PeerAddress, ServiceOptions, ShutdownMode},
};
use gnunet_types::Error as Fault;
use gnunet_wire::official::{
    MAX_MESSAGE_SIZE,
    nat::{self, Profile},
    nat_auto,
};
use std::{
    future::{Future, poll_fn},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};

mod managed;
use managed::{Managed, Protocol};

#[cfg(test)]
mod tests;

/// Match the local SDK socket ABI to an official NAT IPC profile.
pub fn native_profile() -> Result<Profile, Fault> {
    gnunet_service_runtime::network::native_sockaddr_profile()
}
/// This physical listener's actual official protocol.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Mode {
    /// Address registration/observations/reversal IPC.
    Nat,
    /// Configuration proposal IPC, not a NAT reachability test.
    Auto,
    /// Public gnunet-nat-server opaque challenge sender.
    Test,
}
impl Mode {
    /// Actual official configuration service name.
    pub const fn service(self) -> &'static [u8] {
        match self {
            Self::Nat => b"nat",
            Self::Auto => b"nat-auto",
            Self::Test => b"gnunet-nat-server",
        }
    }
}
/// Access policy applied to every accepted stream.
pub struct Ports {
    /// Actual SERVICE policy.
    pub options: ServiceOptions,
    /// Actual kernel Unix-credential policy.
    pub unix: UnixAccess,
}

/// Runtime capabilities for NAT discovery and active NAT tests.
pub struct ProviderPorts {
    /// Shared Resolver and its canonical runtime clock.
    pub resolver: SharedResolution,
    /// Native interface change hints.
    pub changes: NetworkChanges,
    /// Egress policy for native discovery and test sockets.
    pub socket_policy: SocketPolicy,
}

/// Modes that own native network work beyond their IPC connections.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProviderMode {
    /// Address registration and discovery.
    Nat,
    /// One-shot challenge sender.
    Test,
}
/// Finite source/frame/queue/cursor lifetimes.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum accepted original MQs.
    pub clients: usize,
    /// Maximum complete official frame.
    pub frame_bytes: usize,
    /// Per-source retained immutable TX records.
    pub output_frames: usize,
    /// Per-source retained immutable TX bytes.
    pub output_bytes: usize,
    /// Native IO slice bytes.
    pub io_slice_bytes: usize,
    /// Time to the first complete request, renewed after each NAT-AUTO reply.
    pub first_input: Duration,
    /// Original first-byte to complete/consume deadline.
    pub input_lifetime: Duration,
    /// Each original output's maximum native residence.
    pub output_lifetime: Duration,
    /// Original finite lifetime for admitting the public NAT test request.
    pub transient_lifetime: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            clients: 128,
            frame_bytes: MAX_MESSAGE_SIZE,
            output_frames: 64,
            output_bytes: 64 * MAX_MESSAGE_SIZE,
            io_slice_bytes: MAX_MESSAGE_SIZE,
            first_input: Duration::from_secs(30),
            input_lifetime: Duration::from_secs(30),
            output_lifetime: Duration::from_secs(30),
            transient_lifetime: Duration::from_secs(1),
        }
    }
}
impl Limits {
    fn framing(self) -> FrameLimits {
        FrameLimits {
            frame_bytes: self.frame_bytes,
            ordinary: Budget {
                frames: self.output_frames,
                bytes: self.output_bytes,
            },
            reserved: Budget::default(),
            accounting: Accounting::Retained,
            io_slice_bytes: self.io_slice_bytes,
        }
    }
    fn validate(self) -> Result<(), Fault> {
        self.framing().validate()?;
        if self.clients == 0
            || self.clients > 4096
            || self.frame_bytes < 40
            || self.output_bytes < self.frame_bytes
            || self.output_frames > 4096
        {
            return Err(Fault::Capacity);
        }
        for d in [
            self.first_input,
            self.input_lifetime,
            self.output_lifetime,
            self.transient_lifetime,
        ] {
            if d.is_zero() || Instant::now().checked_add(d).is_none() {
                return Err(Fault::InvalidInput);
            }
        }
        Ok(())
    }
}
/// Exact original physical closure cause.
#[derive(Debug)]
pub enum CloseCause {
    /// Actual peer EOF.
    Eof,
    /// Actual original IO error.
    Io(std::io::Error),
    /// Actual malformed source/unsupported semantic/resource failure.
    Protocol(Failure),
    /// Original first/input/output/session bound elapsed.
    Deadline,
    /// Source's actual forwarding interface vanished.
    InterfaceGone,
    /// Actual SERVICE shutdown/finite drain completion.
    Shutdown,
}
/// Actual observable native source facts, with no payload/key logging.
#[derive(Debug)]
pub enum Event {
    /// Actual native accept/socket-option diagnostic.
    Socket(SocketEvent),
    /// Actual access-policy rejection.
    Rejected(PeerAddress),
    /// Actual admission/configuration/source-allocation failure.
    AdmissionFailed {
        /// Original peer.
        peer: PeerAddress,
        /// Original cause.
        error: Failure,
    },
    /// Actual accepted original MQ.
    Accepted(Source),
    /// Physical retirement of only this original MQ.
    Closed {
        /// Original source.
        source: Source,
        /// Actual cause.
        cause: CloseCause,
    },
    /// Actual original provider/process/router observation.
    Discovery(crate::manager::Event),
    /// Notification/config frame actually queued to its original source.
    Queued {
        /// Original source.
        source: Source,
        /// Original local output serial.
        write: u64,
    },
    /// Whole original frame actually written (not peer processing).
    Written {
        /// Original source.
        source: Source,
        /// Original local output serial.
        write: u64,
    },
}
/// Actual bounded drive progress.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// Actual finite source/provider/native activity.
    Activity,
    /// All original MQs and actual provider/cleanup debts completed.
    Stopped,
    /// Caller original native bound reached; no cleanup success inferred.
    WaitDeadline,
}
/// Actual accumulated source facts. A failed/unresolved cleanup is never clean.
#[derive(Clone, Copy, Debug, Default)]
pub struct Report {
    /// Actual physical admissions.
    pub accepted: u64,
    /// Actual physical closures.
    pub closed: u64,
    /// Actual whole output writes.
    pub written: u64,
    /// Actual provider/cleanup failure observations.
    pub failures: u64,
    /// Current original source/provider/child debt at report time.
    pub pending: usize,
    /// Actual cleanup outcomes still unestablished.
    pub unresolved: usize,
}

impl Report {
    fn discovery(&mut self, event: crate::manager::Event, observe: &mut impl FnMut(Event)) {
        if matches!(
            event,
            crate::manager::Event::Failed { .. } | crate::manager::Event::MappingUnknown { .. }
        ) {
            self.failures = self.failures.saturating_add(1);
        }
        observe(Event::Discovery(event));
    }
}

#[derive(Clone, Copy)]
struct Origin {
    source: Source,
    write: u64,
    until: Instant,
    advertised: Option<state::Advertised>,
}

#[derive(Clone, Copy)]
enum Session {
    Nat(Profile),
    Auto,
    WaitingForTest(Bounds),
    TestAdmitted,
}

impl Session {
    fn test_bounds(self) -> Option<Bounds> {
        match self {
            Self::WaitingForTest(bounds) => Some(bounds),
            _ => None,
        }
    }
}

struct Peer {
    source: Source,
    io: Framed<Origin>,
    next_write: u64,
    request_until: Option<Instant>,
    input_until: Option<Instant>,
    session: Session,
    read_first: bool,
}
impl Peer {
    fn native_due(&self) -> Option<Instant> {
        self.request_until
            .into_iter()
            .chain(self.input_until)
            .chain(self.io.front_origin().map(|out| out.until))
            .chain(self.session.test_bounds().map(|bounds| bounds.hard()))
            .min()
    }

    fn accepts_input(&self) -> bool {
        match self.session {
            Session::Nat(_) | Session::WaitingForTest(_) => true,
            Session::Auto => self.io.queued_frames() == 0,
            Session::TestAdmitted => false,
        }
    }

    fn enqueue(
        &mut self,
        lifetime: Duration,
        advertised: Option<state::Advertised>,
        enqueue: impl FnOnce(SendQueue<'_, Origin>, Origin) -> Result<(), Fault>,
    ) -> Result<Event, Fault> {
        let write = self.next_write;
        let next = write.checked_add(1).ok_or(Fault::Overflow)?;
        let origin = Origin {
            source: self.source,
            write,
            until: Instant::now()
                .checked_add(lifetime)
                .ok_or(Fault::Overflow)?,
            advertised,
        };
        enqueue(self.io.send_queue(), origin)?;
        self.next_write = next;
        Ok(Event::Queued {
            source: self.source,
            write,
        })
    }
}

enum Application {
    Auto {
        proposer: Box<Proposer>,
        sources: SourceIds,
    },
    Managed(Box<Managed>),
}

/// Caller-driven NAT IPC, with providers attached only for active network work.
pub struct Server {
    application: Application,
    limits: Limits,
    ports: Ports,
    peers: PackedSlots<Peer>,
    accept: AcceptState,
    timer: Pin<Box<Sleep>>,
    cursor: usize,
    listener_cursor: usize,
    shutdown: Option<ShutdownMode>,
    report: Report,
    yield_due: bool,
}
impl Server {
    /// Set up the configuration proposal service without discovery providers.
    ///
    /// # Errors
    ///
    /// Returns a configuration, resource or connection limit error.
    pub fn new_auto(
        project: Arc<ProjectData>,
        limits: Limits,
        ports: Ports,
    ) -> Result<Self, Failure> {
        limits.validate()?;
        let application = Application::Auto {
            proposer: Box::new(Proposer::new(project)?),
            sources: SourceIds::new()?,
        };
        Self::with_application(application, limits, ports)
    }

    /// Set up NAT discovery or active testing with its shared runtime owners.
    ///
    /// # Errors
    ///
    /// Returns invalid bounds or errors initializing native capabilities.
    pub fn new_managed(
        config: Configuration,
        mut settings: Settings,
        core: state::Limits,
        limits: Limits,
        ports: Ports,
        providers: ProviderPorts,
        mode: ProviderMode,
    ) -> Result<Self, Failure> {
        limits.validate()?;
        if core.sources < limits.clients {
            return Err(Fault::InvalidInput.into());
        }
        let protocol = match mode {
            ProviderMode::Nat => Protocol::Nat(native_profile()?),
            ProviderMode::Test => {
                settings.enable_ipscan = false;
                settings.enable_upnp = false;
                settings.active_stun = None;
                Protocol::Test
            }
        };
        let managed = Managed::new(protocol, config, settings, core, providers)?;
        Self::with_application(Application::Managed(Box::new(managed)), limits, ports)
    }

    fn with_application(
        application: Application,
        limits: Limits,
        ports: Ports,
    ) -> Result<Self, Failure> {
        Ok(Self {
            application,
            limits,
            ports,
            peers: PackedSlots::new(limits.clients)?,
            accept: AcceptState::default(),
            timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
            cursor: 0,
            listener_cursor: 0,
            shutdown: None,
            report: Report::default(),
            yield_due: false,
        })
    }
    /// Actual metadata/cleanup state; no router state is inferred from counters.
    pub fn report(&self) -> Report {
        let (pending, unresolved) = match &self.application {
            Application::Auto { .. } => (0, 0),
            Application::Managed(managed) => {
                (managed.manager.pending(), managed.manager.unresolved())
            }
        };
        Report {
            pending: pending + self.peers.len(),
            unresolved,
            ..self.report
        }
    }
    /// Admit an actually accepted/initialized stream after real access checks.
    pub fn admit(
        &mut self,
        accepted: AcceptedConnection,
        observe: &mut impl FnMut(Event),
    ) -> Result<Option<Source>, Failure> {
        let (connection, peer, diagnostics) = accepted.into_parts();
        for d in diagnostics {
            observe(Event::Socket(SocketEvent::Diagnostic(d)));
        }
        let allowed = match peer {
            PeerAddress::Tcp(p) => self.ports.options.access.allows(p.ip()),
            PeerAddress::Unix => match self.ports.unix.allows(&connection) {
                Ok(allowed) => allowed,
                Err(error) => {
                    drop(connection);
                    observe(Event::AdmissionFailed {
                        peer,
                        error: error.into(),
                    });
                    return Ok(None);
                }
            },
        };
        if !allowed {
            drop(connection);
            observe(Event::Rejected(peer));
            return Ok(None);
        }
        let entry = if self.shutdown.is_none() {
            self.peers.reserve_entry()
        } else {
            Err(Fault::Capacity)
        };
        let entry = match entry {
            Ok(entry) => entry,
            Err(error) => {
                drop(connection);
                observe(Event::AdmissionFailed {
                    peer,
                    error: error.into(),
                });
                return Ok(None);
            }
        };
        let request_until = Instant::now()
            .checked_add(self.limits.first_input)
            .ok_or(Fault::Overflow)?;
        let io = Framed::new(connection, self.limits.framing())?;
        let (source, session) = match &mut self.application {
            Application::Auto { sources, .. } => (sources.issue()?, Session::Auto),
            Application::Managed(managed) => managed.admit(self.limits.transient_lifetime)?,
        };
        entry.insert(Peer {
            source,
            io,
            next_write: 1,
            request_until: Some(request_until),
            input_until: None,
            session,
            read_first: false,
        });
        self.report.accepted = self.report.accepted.saturating_add(1);
        observe(Event::Accepted(source));
        Ok(Some(source))
    }
    fn close_slot(&mut self, slot: PackedSlot, cause: CloseCause, observe: &mut impl FnMut(Event)) {
        if let Some(mut peer) = self.peers.remove_retaining_initial_capacity(slot) {
            peer.io.retire();
            self.peers.reclaim_sparse_capacity();
            self.accept.client_closed();
            if let Application::Managed(managed) = &mut self.application {
                if managed.blocked.is_some_and(|e| e.source == peer.source) {
                    managed.blocked = None;
                }
                if let Err(error) = managed.manager.source_stopped(peer.source, &mut |event| {
                    self.report.discovery(event, observe);
                }) {
                    self.report.discovery(
                        crate::manager::Event::Failed {
                            job: 0,
                            source: Some(peer.source),
                            error,
                        },
                        observe,
                    );
                }
            }
            self.report.closed = self.report.closed.saturating_add(1);
            observe(Event::Closed {
                source: peer.source,
                cause,
            });
        }
    }
    fn peer_slot(peers: &PackedSlots<Peer>, source: Source) -> Option<PackedSlot> {
        peers
            .iter()
            .find_map(|(slot, peer)| (peer.source == source).then_some(slot))
    }
    fn close_all(&mut self, observe: &mut impl FnMut(Event)) {
        let mut next = 0;
        while let Some(slot) = self.peers.first_slot_from(next) {
            next = slot.after();
            self.close_slot(slot, CloseCause::Shutdown, observe);
        }
        self.peers.clear();
    }
    /// Physically stop only this original source; there is no wire cancel.
    pub fn close(
        &mut self,
        source: Source,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Failure> {
        let slot = Self::peer_slot(&self.peers, source).ok_or(Fault::StaleGeneration)?;
        self.close_slot(slot, CloseCause::Shutdown, observe);
        Ok(())
    }
    /// Request a finite caller-controlled drain; repeated calls do not move its bound.
    pub fn request_shutdown(&mut self, mode: ShutdownMode) {
        if self.shutdown != Some(ShutdownMode::Immediate) {
            self.shutdown = Some(mode);
        }
    }
    /// Physical emergency stop independent of clock/Resolver health. Any router
    /// mutation uncertainty remains in actual report/events, not a delete ACK.
    pub fn abort(&mut self, observe: &mut impl FnMut(Event)) {
        self.shutdown = Some(ShutdownMode::Immediate);
        self.close_all(observe);
        if let Application::Managed(managed) = &mut self.application {
            managed
                .manager
                .abort(&mut |event| self.report.discovery(event, observe));
            managed.stopped = true;
        }
    }
    /// Drain original helper wait results after [`Self::abort`], without a
    /// canonical clock, Resolver or new network work. Each child keeps its
    /// original retirement bound; unknown retirement remains in the report.
    pub fn poll_retirement(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Report, Failure>> {
        if self.shutdown != Some(ShutdownMode::Immediate) || !self.peers.is_empty() {
            return Poll::Ready(Err(Fault::NotReady.into()));
        }
        let mut advanced = false;
        if let Application::Managed(managed) = &mut self.application {
            if !managed.stopped {
                return Poll::Ready(Err(Fault::NotReady.into()));
            }
            managed.manager.poll_native(cx, &mut |event| {
                advanced = true;
                self.report.discovery(event, observe);
            })?;
        }
        let report = self.report();
        if report.pending == 0 {
            Poll::Ready(Ok(report))
        } else {
            if advanced {
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
    }
    fn notification(
        managed: &mut Managed,
        profile: Profile,
        peers: &mut PackedSlots<Peer>,
        output_lifetime: Duration,
        observe: &mut impl FnMut(Event),
    ) -> Result<bool, Failure> {
        let event = match managed
            .blocked
            .take()
            .or_else(|| managed.manager.take_notification())
        {
            Some(e) => e,
            None => return Ok(false),
        };
        if let EventKind::AddressChange { added: true, value } = event.kind
            && !managed.manager.advertised(event.source, value)
        {
            return Ok(true);
        }
        let Some(slot) = Self::peer_slot(peers, event.source) else {
            return Ok(true);
        };
        let mut address = [0u8; 28];
        let n = match event.kind {
            EventKind::AddressChange { value, .. } => {
                value.address.wire().encode(profile, &mut address)?
            }
            EventKind::Reverse { remote } => remote.wire().encode(profile, &mut address)?,
        };
        let raw = nat::RawAddress::decode(&address[..n], profile)?;
        let response = match event.kind {
            EventKind::AddressChange { added, value } => nat::Response::AddressChange {
                add_remove: i32::from(added),
                class: value.class,
                address: raw,
            },
            EventKind::Reverse { .. } => nat::Response::Reverse { remote: raw },
        };
        let n = response.encoded_len(profile)?;
        let p = peers.get_mut(slot).ok_or(Fault::Stale)?;
        if !p.io.capacity(n, Class::Ordinary) {
            managed.blocked = Some(event);
            return Ok(false);
        }
        observe(p.enqueue(
            output_lifetime,
            match event.kind {
                EventKind::AddressChange { added: true, value } => Some(value),
                _ => None,
            },
            |mut queue, origin| {
                queue.enqueue_encoded(n, origin, Class::Ordinary, |out| {
                    response.encode(profile, out)
                })
            },
        )?);
        Ok(true)
    }
    fn process(
        &mut self,
        slot: PackedSlot,
        observe: &mut impl FnMut(Event),
    ) -> Result<bool, Failure> {
        let p = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
        let source = p.source;
        let input = p.io.frame().ok_or(Fault::NotReady)?;
        match (&mut self.application, p.session) {
            (Application::Managed(managed), Session::Nat(profile)) => {
                let request = match nat::Request::decode(input, profile) {
                    Ok(r) => r,
                    Err(Fault::Unsupported) if self.ports.options.tolerant => {
                        p.io.release_frame();
                        p.input_until = None;
                        return Ok(true);
                    }
                    Err(e) => return Err(e.into()),
                };
                let registering = matches!(request, nat::Request::Register { .. });
                match managed.manager.request(source, request, &mut |event| {
                    self.report.discovery(event, observe);
                }) {
                    Err(error)
                        if error.downcast_ref::<Fault>() == Some(&Fault::WouldBlock)
                            && !registering =>
                    {
                        return Ok(false);
                    }
                    result => result?,
                }
            }
            (Application::Auto { proposer, .. }, Session::Auto) => {
                let request = nat_auto::Request::decode(input)?;
                let proposal = proposer.propose(request.configuration)?;
                let response = proposal.as_response();
                let len = response.encoded_len()?;
                observe(
                    p.enqueue(self.limits.output_lifetime, None, |mut queue, origin| {
                        queue.enqueue_encoded(len, origin, Class::Ordinary, |out| {
                            response.encode(out)
                        })
                    })?,
                );
            }
            (Application::Managed(managed), Session::WaitingForTest(_)) => {
                let request = nat::TestRequest::decode(input)?;
                managed.manager.test(source, request)?;
                p.session = Session::TestAdmitted;
            }
            _ => return Err(Fault::Stale.into()),
        }
        if !p.io.release_frame() {
            return Err(Fault::Stale.into());
        }
        p.request_until = None;
        p.input_until = None;
        Ok(true)
    }
    fn native(
        &mut self,
        cx: &mut Context<'_>,
        until: Option<Instant>,
        observe: &mut impl FnMut(Event),
    ) -> Result<bool, Failure> {
        let now = Instant::now();
        let mut due = until.filter(|&time| time > now);
        let mut advanced = false;
        let mut next = 0;
        while let Some(slot) = self.peers.first_slot_from(next) {
            if let Some(peer_due) = self.peers.get(slot).and_then(Peer::native_due) {
                if peer_due <= now {
                    self.close_slot(slot, CloseCause::Deadline, observe);
                    advanced = true;
                } else {
                    due = Some(due.map_or(peer_due, |due| due.min(peer_due)));
                }
            }
            next = slot.after();
        }
        if let Application::Managed(managed) = &mut self.application {
            managed.manager.poll_native(cx, &mut |event| {
                advanced = true;
                self.report.discovery(event, observe);
            })?;
        }
        if let Some(due) = due {
            self.timer.as_mut().reset(due);
            let _wake = self.timer.as_mut().poll(cx);
        }
        Ok(advanced)
    }
    fn stale_output(
        &mut self,
        slot: PackedSlot,
        observe: &mut impl FnMut(Event),
    ) -> Result<bool, Failure> {
        let Application::Managed(managed) = &self.application else {
            return Ok(false);
        };
        let p = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
        let outdated = |origin: Origin| {
            origin
                .advertised
                .is_some_and(|value| !managed.manager.advertised(origin.source, value))
        };
        if p.io.written_prefix_bytes() != 0 && p.io.front_origin().is_some_and(outdated) {
            // Canceling only the remaining bytes would leave a broken frame on this stream.
            self.close_slot(slot, CloseCause::Deadline, observe);
            return Ok(true);
        }
        Ok(p.io
            .send_queue()
            .remove_unwritten_by_origin(outdated, |_, _| {})
            != 0)
    }
    fn peer(
        &mut self,
        cx: &mut Context<'_>,
        slot: PackedSlot,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Failure>> {
        let p = self.peers.get(slot).ok_or(Fault::Stale)?;
        if (self.shutdown.is_some() || matches!(p.session, Session::TestAdmitted))
            && p.io.frame().is_none()
            && p.io.queued_frames() == 0
        {
            self.close_slot(slot, CloseCause::Shutdown, observe);
            return Poll::Ready(Ok(Progress::Activity));
        }
        let read_first = p.read_first;
        for n in 0..2 {
            let reading = (n == 0) == read_first;
            let p = self.peers.get_mut(slot).ok_or(Fault::Stale)?;
            if reading {
                if p.io.frame().is_some() {
                    match self.process(slot, observe) {
                        Ok(true) => return Poll::Ready(Ok(Progress::Activity)),
                        Ok(false) => {}
                        Err(error) => {
                            self.close_slot(slot, CloseCause::Protocol(error), observe);
                            return Poll::Ready(Ok(Progress::Activity));
                        }
                    }
                } else if self.shutdown.is_none() && p.accepts_input() {
                    match p.io.poll_read(cx) {
                        Poll::Pending => {}
                        Poll::Ready(Err(e)) => {
                            self.close_slot(slot, CloseCause::Io(e), observe);
                            return Poll::Ready(Ok(Progress::Activity));
                        }
                        Poll::Ready(Ok(ReadStep::Eof)) => {
                            self.close_slot(slot, CloseCause::Eof, observe);
                            return Poll::Ready(Ok(Progress::Activity));
                        }
                        Poll::Ready(Ok(ReadStep::Progress { .. })) => {
                            if p.input_until.is_none() {
                                p.input_until = Some(
                                    Instant::now()
                                        .checked_add(self.limits.input_lifetime)
                                        .ok_or(Fault::Overflow)?,
                                );
                            }
                            p.read_first = false;
                            return Poll::Ready(Ok(Progress::Activity));
                        }
                    }
                }
            } else {
                match p.io.poll_write(cx) {
                    Poll::Pending => {}
                    Poll::Ready(Err(e)) => {
                        self.close_slot(slot, CloseCause::Io(e), observe);
                        return Poll::Ready(Ok(Progress::Activity));
                    }
                    Poll::Ready(Ok(progress)) => {
                        if progress.origin.source != p.source {
                            return Poll::Ready(Err(Fault::StaleGeneration.into()));
                        }
                        if progress.complete {
                            self.report.written = self.report.written.saturating_add(1);
                            observe(Event::Written {
                                source: progress.origin.source,
                                write: progress.origin.write,
                            });
                            if matches!(p.session, Session::Auto) && self.shutdown.is_none() {
                                p.request_until = Some(
                                    Instant::now()
                                        .checked_add(self.limits.first_input)
                                        .ok_or(Fault::Overflow)?,
                                );
                            }
                        }
                        p.read_first = true;
                        return Poll::Ready(Ok(Progress::Activity));
                    }
                }
            }
        }
        Poll::Pending
    }
    fn poll_peers(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Failure>> {
        let limit = self.peers.limit();
        for (start, end) in [(self.cursor, limit), (0, self.cursor)] {
            let mut next = start;
            while let Some(slot) = self.peers.first_slot_from(next)
                && slot.offset() < end
            {
                let result = self.peer(cx, slot, observe);
                next = slot.after();
                if result.is_ready() {
                    self.cursor = next % limit;
                    return result;
                }
            }
        }
        Poll::Pending
    }
    fn poll_inner(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        until: Option<Instant>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Failure>> {
        let advanced = self.native(cx, until, observe)?;
        if self.shutdown == Some(ShutdownMode::Immediate) {
            self.close_all(observe);
        }
        if until.is_some_and(|t| Instant::now() >= t) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        if advanced {
            return Poll::Ready(Ok(Progress::Activity));
        }
        if let Application::Managed(managed) = &mut self.application {
            let now = std::task::ready!(managed.clock(cx))?;
            managed.manager.maintain(now)?;
            match managed.protocol {
                Protocol::Nat(_) => {
                    let mut next = 0;
                    while let Some(slot) = self.peers.first_slot_from(next) {
                        if self.stale_output(slot, observe)? {
                            return Poll::Ready(Ok(Progress::Activity));
                        }
                        next = slot.after();
                    }
                }
                Protocol::Test => {
                    let expired = self.peers.ordered_from(0).find_map(|(slot, peer)| {
                        peer.session
                            .test_bounds()
                            .is_some_and(|bounds| now >= bounds.expires())
                            .then_some(slot)
                    });
                    if let Some(slot) = expired {
                        self.close_slot(slot, CloseCause::Deadline, observe);
                        return Poll::Ready(Ok(Progress::Activity));
                    }
                }
            }
        }
        if let Application::Managed(managed) = &mut self.application {
            if let Some(source) = managed.manager.take_retirement() {
                if let Some(slot) = Self::peer_slot(&self.peers, source) {
                    self.close_slot(slot, CloseCause::InterfaceGone, observe);
                }
                return Poll::Ready(Ok(Progress::Activity));
            }
            if self.shutdown.is_some() && self.peers.is_empty() && !managed.stopped {
                managed.manager.shutdown(&mut |event| {
                    self.report.discovery(event, observe);
                })?;
                managed.stopped = true;
            }
            if managed.stopped && managed.manager.pending() == 0 {
                return Poll::Ready(Ok(Progress::Stopped));
            }
            if let Protocol::Nat(profile) = managed.protocol
                && self.shutdown.is_none()
                && Self::notification(
                    managed,
                    profile,
                    &mut self.peers,
                    self.limits.output_lifetime,
                    observe,
                )?
            {
                return Poll::Ready(Ok(Progress::Activity));
            }
        } else if self.shutdown.is_some() && self.peers.is_empty() {
            return Poll::Ready(Ok(Progress::Stopped));
        }
        let manager_first =
            matches!(&self.application, Application::Managed(managed) if managed.first);
        if manager_first && let Poll::Ready(result) = self.poll_manager(cx, observe) {
            return Poll::Ready(result);
        }
        if let Poll::Ready(result) = self.poll_peers(cx, observe) {
            if let Application::Managed(managed) = &mut self.application {
                managed.first = true;
            }
            return Poll::Ready(result);
        }
        if !manager_first && let Poll::Ready(result) = self.poll_manager(cx, observe) {
            return Poll::Ready(result);
        }
        if self.shutdown.is_none() && self.accept.ready() && !self.peers.is_full() {
            for n in 0..listeners.len() {
                let i = (self.listener_cursor + n) % listeners.len();
                match listeners[i].poll_canonical_connection(cx) {
                    Poll::Pending => {}
                    Poll::Ready(Err(e)) => {
                        observe(Event::Socket(self.accept.failed(e)));
                        self.listener_cursor = (i + 1) % listeners.len();
                        return Poll::Ready(Ok(Progress::Activity));
                    }
                    Poll::Ready(Ok(accepted)) => {
                        self.listener_cursor = (i + 1) % listeners.len();
                        self.admit(accepted, observe)?;
                        return Poll::Ready(Ok(Progress::Activity));
                    }
                }
            }
        }
        Poll::Pending
    }

    fn poll_manager(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Failure>> {
        let Application::Managed(managed) = &mut self.application else {
            return Poll::Pending;
        };
        let result = std::task::ready!(managed.manager.poll(cx, &mut |event| {
            self.report.discovery(event, observe);
        }));
        managed.first = false;
        Poll::Ready(result.map(|()| Progress::Activity))
    }
    /// Cancellation-safe bounded actual native/service turn. Errors close every
    /// original socket before returning the actual process-port failure.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        listeners: &[Listener<'_>],
        until: Option<Instant>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<Progress, Failure>> {
        if self.yield_due {
            self.yield_due = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let result = self.poll_inner(cx, listeners, until, observe);
        if matches!(result, Poll::Ready(Err(_))) {
            self.abort(observe);
        }
        if matches!(result, Poll::Ready(Ok(Progress::Activity))) {
            self.yield_due = true;
        }
        result
    }
    /// Dropping this borrowed future retains all original RX/TX/provider cursors.
    pub async fn drive(
        &mut self,
        listeners: &[Listener<'_>],
        until: Option<Instant>,
        mut observe: impl FnMut(Event),
    ) -> Result<Progress, Failure> {
        poll_fn(|cx| self.poll(cx, listeners, until, &mut observe)).await
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.abort(&mut |_| {});
    }
}
