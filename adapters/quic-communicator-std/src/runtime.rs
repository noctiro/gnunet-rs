//! Concrete one-source raw QUIC communicator owner. Drivers are polled here;
//! neither Quinn nor the application is permitted a detached task or DNS pool.
use crate::{
    Bindings,
    application::{self, Link, Links},
    bindings::BindPlan,
    credentials::Tls,
    endpoint::{self, DriverId, Endpoints},
    ipc::{self, Ipc},
    raw,
    types::*,
};
use gnunet_client_host::EndpointSource;
use gnunet_nat_client_host as nat;
use gnunet_resources::PackedSlot;
use gnunet_service_runtime::{
    clock::{ClockSubscription, RuntimeClock},
    network::PortableEndpoint,
    network_change::NetworkChanges,
};
use gnunet_transport_quic::{Role, address::Address};
use gnunet_types::{Error as Protocol, MonoInstant};
use gnunet_wire::official::{
    communicator::{Characteristics, Queue, Request, Response},
    nat as natwire,
};
use std::{
    future::{Future, poll_fn},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::Instant;

mod advertisement;
mod alarm;
mod identity;
mod nat_events;
mod recovery;
mod retirement;
mod rows;
mod send;
use advertisement::LocalAdvertisement;
use rows::{Row, Rows};
use send::{AdmissionCredit, Sending, Submission};
#[cfg(all(test, feature = "fresh-tls"))]
#[path = "runtime/identity/native_tests.rs"]
mod source_tests;

impl From<endpoint::Failure> for Fault {
    fn from(e: endpoint::Failure) -> Self {
        match e {
            endpoint::Failure::Protocol(e) => Self::Protocol(e),
            endpoint::Failure::Io(e) => Self::Io(e),
            endpoint::Failure::Connect(e) => Self::Connect(e),
            endpoint::Failure::Accept(e) => Self::Connection(e),
            endpoint::Failure::BackendInvariant => Self::BackendInvariant,
        }
    }
}
impl From<raw::Failure> for Fault {
    fn from(e: raw::Failure) -> Self {
        match e {
            raw::Failure::Protocol(e) => Self::Protocol(e),
            raw::Failure::Connection(e) => Self::Connection(e),
            raw::Failure::Read(e) => Self::Read(e),
            raw::Failure::Write(e) => Self::Write(e),
        }
    }
}
impl From<ipc::Failure> for Fault {
    fn from(e: ipc::Failure) -> Self {
        match e {
            ipc::Failure::Protocol(e) => Self::Protocol(e),
            ipc::Failure::Client(e) => Self::Client(e),
            ipc::Failure::Io(e) => Self::Io(e),
            ipc::Failure::Lost => Self::TransportLost,
        }
    }
}
struct Advert<'id> {
    id: nat::AddressId<'id>,
    endpoint: Option<PortableEndpoint>,
    wire: u32,
    written: bool,
}
/// One caller-driven native source. External frame loans cannot be reused until
/// their original driver, stream handles and FC/output debts have been retired.
/// No method returns a Quinn Endpoint/Runtime clone to an unbounded caller.
pub struct Runtime<'id, 'pils, 'pool, 'slots, 'buf> {
    epoch: Epoch<'id>,
    pils: gnunet_pils_host::client::Client<'pils, 1>,
    ipc: Ipc,
    endpoint: Option<Endpoints>,
    scanner: crate::network::Scanner,
    network_changes: NetworkChanges,
    nat: Option<nat_events::Observer<'id>>,
    advertisements: Vec<Advert<'id>>,
    advert_cap: usize,
    advert_cursor: usize,
    rows: Rows<'id>,
    links: Links<'id, 'pool, 'slots, 'buf>,
    clock: Arc<dyn RuntimeClock>,
    subscription: Option<Box<dyn ClockSubscription>>,
    revision: u64,
    native_epoch: Instant,
    hard: Instant,
    until: u64,
    startup: Instant,
    limits: Limits,
    identity: identity::Owner<'pils>,
    identity_updates: u64,
    identity_recoveries: u64,
    identity_forced_drivers: usize,
    pils_input: Option<Instant>,
    attached: bool,
    register_queued: bool,
    register_written: bool,
    ready: bool,
    ever_ready: bool,
    restored: bool,
    local_publications: Vec<LocalAdvertisement>,
    bound_event: bool,
    next_send: u64,
    next_address: u32,
    alarm: alarm::Alarm,
    retry: Option<Instant>,
    closing: bool,
    closing_hard: Option<Instant>,
    closed: bool,
    backend_closed: Option<endpoint::Closed>,
    cleanup_error: Option<Fault>,
    incoming_lost: usize,
    sends_retired: usize,
}
/// Original endpoint resources consumed together before its first bind.
pub(crate) struct EndpointSetup {
    pub bind: BindPlan,
    pub tls: Tls,
    pub socket_policy: gnunet_service_runtime::network::SocketPolicy,
}
impl<'id, 'pils, 'pool, 'slots, 'buf> Runtime<'id, 'pils, 'pool, 'slots, 'buf> {
    /// Validate limits and snapshot selectors before binding. TLS and the caller
    /// pool must select the same application profile. Connection rows reserve
    /// space on admission, before starting their original backend driver.
    pub fn new(
        instance: &'id Instance,
        pils_instance: &'pils mut gnunet_pils::client::Instance,
        sources: Sources,
        bind: Bindings,
        tls: Tls,
        loans: Buffers<'pool, 'id, 'slots, 'buf>,
        limits: Limits,
    ) -> Result<Self, Fault> {
        Self::with_endpoint(
            instance,
            pils_instance,
            sources,
            EndpointSetup {
                bind: bind.into(),
                tls,
                socket_policy: Default::default(),
            },
            loans,
            limits,
        )
    }
    /// Construct the original endpoint with caller-owned egress preparation
    /// before its first bind. The same endpoint survives healthy identity cuts.
    pub(crate) fn with_endpoint(
        instance: &'id Instance,
        pils_instance: &'pils mut gnunet_pils::client::Instance,
        sources: Sources,
        endpoint: EndpointSetup,
        loans: Buffers<'pool, 'id, 'slots, 'buf>,
        limits: Limits,
    ) -> Result<Self, Fault> {
        let EndpointSetup {
            bind,
            tls,
            socket_policy,
        } = endpoint;
        let native_epoch = Instant::now();
        tokio::runtime::Handle::try_current().map_err(|_| Protocol::NotReady)?;
        limits.validate()?;
        let links = Links::new(loans, tls.profile(), limits)?;
        let hard = native_epoch
            .checked_add(limits.lifetime)
            .ok_or(Protocol::Overflow)?;
        let startup = native_epoch
            .checked_add(limits.startup)
            .ok_or(Protocol::Overflow)?
            .min(hard);
        let has_portable_listener = bind.has_portable_listener();
        let nat_policy = sources.nat.filter(|_| has_portable_listener);
        let clock = sources.transport.clock();
        if !Arc::ptr_eq(&clock, &sources.pils.clock())
            || nat_policy
                .as_ref()
                .is_some_and(|n| !Arc::ptr_eq(&clock, &n.source.clock()))
        {
            return Err(Protocol::InvalidInput.into());
        }
        let subscription = clock.subscribe()?;
        let sample = clock.sample()?;
        let until = sample
            .now
            .as_micros()
            .checked_add(micros(limits.lifetime)?)
            .ok_or(Protocol::Overflow)?;
        let (transport, pils, nat_policy) = if let Some(nat) = nat_policy {
            let [t, p, source] =
                EndpointSource::snapshot_all([&sources.transport, &sources.pils, &nat.source])?;
            (t, p, Some(Nat { source, ..nat }))
        } else {
            let [t, p] = EndpointSource::snapshot_all([&sources.transport, &sources.pils])?;
            (t, p, None)
        };
        let allocation = instance
            .next
            .get()
            .checked_add(1)
            .ok_or(Protocol::Overflow)?;
        let rows = Rows::new(limits.backend.connections, hard)?;
        let advert_cap = nat_policy.as_ref().map_or(0, |n| n.addresses);
        if advert_cap > 65535 {
            return Err(Protocol::Capacity.into());
        }
        let mut advertisements = Vec::new();
        advertisements
            .try_reserve_exact(advert_cap)
            .map_err(|_| Protocol::Capacity)?;
        let scanner = crate::network::Scanner::new(limits.interfaces, limits.interface_refresh)?;
        let ipc = Ipc::new(
            transport,
            links.profile(),
            limits.output_frames,
            limits.output_bytes,
            limits.io_slice,
            hard,
            limits.operation,
        )?;
        let pils = gnunet_pils_host::client::Client::new(
            pils_instance,
            pils,
            limits.identity_profile,
            gnunet_pils_host::client::Limits {
                pending_operations: 1,
                frame_bytes: 65535,
                io_slice_bytes: limits.io_slice,
            },
            gnunet_pils::HelloLimits {
                maximum_input_bytes: 65535,
                maximum_address_bytes: 65535,
                maximum_addresses: 256,
            },
        )?;
        // Reserve startup metadata before the first actual socket bind.
        let mut local_publications = Vec::new();
        if nat_policy.is_none() && has_portable_listener {
            local_publications
                .try_reserve_exact(bind.len())
                .map_err(|_| Protocol::Capacity)?;
        }
        let endpoint = Endpoints::bind(bind, tls, limits.backend, hard, &socket_policy)?;
        let local = endpoint.local_addresses();
        let registration = nat_policy
            .map(|nat| {
                let bindings =
                    nat_events::RegistrationBindings::new(local)?.ok_or(Fault::BackendInvariant)?;
                nat_events::Observer::new(
                    &instance.nat,
                    nat,
                    links.profile(),
                    bindings,
                    limits,
                    sample.now.as_micros(),
                    until,
                )
            })
            .transpose();
        let nat = match registration {
            Ok(nat) => nat,
            Err(error) => {
                let _actual = endpoint.close();
                return Err(error);
            }
        };
        if nat.is_none() {
            local_publications.extend(local.iter().copied().filter_map(LocalAdvertisement::new));
        }
        if Instant::now() >= hard {
            let _actual = endpoint.close();
            return Err(Protocol::Deadline.into());
        }
        instance.next.set(allocation);
        Ok(Self {
            epoch: Epoch {
                owner: instance,
                allocation,
            },
            pils,
            ipc,
            endpoint: Some(endpoint),
            scanner,
            network_changes: NetworkChanges::default(),
            nat,
            advertisements,
            advert_cap,
            advert_cursor: 0,
            rows,
            links,
            clock,
            subscription: Some(subscription),
            revision: sample.revision,
            native_epoch,
            hard,
            until,
            startup,
            limits,
            identity: identity::Owner::new(),
            identity_updates: 0,
            identity_recoveries: 0,
            identity_forced_drivers: 0,
            pils_input: None,
            attached: false,
            register_queued: false,
            register_written: false,
            ready: false,
            ever_ready: false,
            restored: false,
            local_publications,
            bound_event: false,
            next_send: 0,
            next_address: 0,
            alarm: alarm::Alarm::default(),
            retry: None,
            closing: false,
            closing_hard: None,
            closed: false,
            backend_closed: None,
            cleanup_error: None,
            incoming_lost: 0,
            sends_retired: 0,
        })
    }
    /// Original allocation identity; not a reconstructed native connection epoch.
    pub fn epoch(&self) -> Epoch<'id> {
        self.epoch
    }
    /// The actual local UDP endpoint when the runtime owns exactly one socket.
    pub fn local_addr(&self) -> Result<SocketAddr, Fault> {
        match self.local_addresses()? {
            [address] => Ok(*address),
            _ => Err(Protocol::InvalidInput.into()),
        }
    }
    /// All actual local UDP addresses of this communicator.
    pub fn local_addresses(&self) -> Result<&[SocketAddr], Fault> {
        self.endpoint
            .as_ref()
            .map(Endpoints::local_addresses)
            .ok_or_else(|| Protocol::Closed.into())
    }
    pub(crate) fn set_network_changes(&mut self, changes: NetworkChanges) {
        self.network_changes = changes;
    }
    /// True only after actual public identity and whole original registration write.
    pub fn is_ready(&self) -> bool {
        self.ready && !self.closing
    }
    /// Public local identity observed on this original PILS MQ.
    pub fn peer(&self) -> Option<[u8; 32]> {
        if self.closing {
            None
        } else {
            self.identity.selected()
        }
    }
    /// Current actual owned row inventory, including rows whose original
    /// connection/FC/driver retirement is still pending. No authentication claim.
    #[must_use]
    pub fn metrics(&self) -> crate::metrics::Metrics {
        crate::metrics::Metrics::owned(self.rows.len())
    }
    /// Actual aggregate native socket byte observations, never per-message delivery.
    pub fn statistics(&self) -> crate::socket::Statistics {
        self.endpoint
            .as_ref()
            .map_or_else(Default::default, Endpoints::statistics)
    }
    fn mono(&self) -> Result<MonoInstant, Fault> {
        let elapsed = Instant::now().saturating_duration_since(self.native_epoch);
        Ok(MonoInstant(micros(elapsed)?))
    }
    fn deadline(&self, d: Duration) -> Result<Instant, Fault> {
        Instant::now()
            .checked_add(d)
            .map(|i| i.min(self.hard))
            .ok_or_else(|| Protocol::Overflow.into())
    }
    fn earliest(&self) -> Instant {
        let mut hard = if self.ever_ready {
            self.hard
        } else {
            self.startup.min(self.hard)
        };
        hard = hard.min(self.ipc.earliest());
        if let Some(refresh) = self.scanner.next() {
            hard = hard.min(refresh);
        }
        if let Some(t) = self.identity.bound() {
            hard = hard.min(t);
        }
        if let Some(t) = self.pils_input {
            hard = hard.min(t)
        }
        if let Some(t) = self.retry {
            hard = hard.min(t)
        }
        if let Some(next) = self.nat.as_ref().and_then(nat_events::Observer::retry_at) {
            hard = hard.min(next);
        }
        hard.min(self.rows.deadline())
    }
    fn sample(&mut self, cx: &mut Context<'_>) -> Result<u64, Fault> {
        match self
            .subscription
            .as_mut()
            .ok_or(Protocol::Closed)?
            .poll_changed(cx, self.revision)
        {
            Poll::Ready(Err(e)) => return Err(e.into()),
            Poll::Ready(Ok(s)) => self.revision = s.revision,
            Poll::Pending => {}
        }
        let sample = self.clock.sample()?;
        self.revision = sample.revision;
        if sample.now.as_micros() >= self.until {
            return Err(Protocol::Deadline.into());
        }
        Ok(sample.now.as_micros())
    }
    fn poll_pils(
        &mut self,
        cx: &mut Context<'_>,
        utc: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<bool, Fault> {
        use gnunet_pils_host::client::Progress as P;
        // A lost source cannot reconnect before old drivers and frame loans
        // actually retire. Native probes remain tied to the original bound.
        if self.identity.source_lost() && (!self.rows.is_empty() || !self.links.available()) {
            return Ok(false);
        }
        let mut refused = None;
        let result = self.pils.poll_guarded(cx, None, &mut || {
            let checked = (|| {
                self.identity.guard_native()?;
                if Instant::now() >= self.hard || !self.ever_ready && Instant::now() >= self.startup
                {
                    return Err(Protocol::Deadline.into());
                }
                let now = self.clock.sample()?.now.as_micros();
                self.identity.guard_native()?;
                if Instant::now() >= self.hard
                    || !self.ever_ready && Instant::now() >= self.startup
                    || now >= self.until
                {
                    return Err(Protocol::Deadline.into());
                }
                self.identity.guard(now)
            })();
            match checked {
                Ok(()) => Ok(()),
                Err(error) => {
                    refused = Some(error);
                    Err(Protocol::Deadline.into())
                }
            }
        });
        if let Some(error) = refused {
            return Err(error);
        }
        match result {
            Poll::Pending => Ok(false),
            Poll::Ready(Err(e)) => Err(e.into()),
            Poll::Ready(Ok(P::Inbound(gnunet_pils::client::Inbound::Identity {
                identity,
                ..
            }))) => {
                self.pils_input = None;
                let peer = *identity.peer().as_bytes();
                let change = self
                    .identity
                    .observe(identity, utc, self.hard, self.until)?;
                if let identity::Change::Begin { previous, next } = change {
                    self.retire_identity(previous, next, observe)?;
                    self.identity_updates = self.identity_updates.saturating_add(1);
                }
                observe(Event::Identity {
                    peer,
                    coverage: identity.coverage(),
                });
                Ok(true)
            }
            Poll::Ready(Ok(P::Lost {
                epoch,
                cause,
                report,
            })) => {
                observe(Event::IdentityEnded {
                    epoch: epoch.value(),
                    feeds: report.feeds().count(),
                    retained: report.retained(),
                });
                self.pils_input = None;
                if report.retained() != 0 || report.feeds().next().is_some() || !self.pils.is_idle()
                {
                    return Err(Fault::IdentitySource {
                        epoch: epoch.value(),
                        cause,
                    });
                }
                let cause = match cause.into_connection_loss() {
                    Ok(cause) => cause,
                    Err(cause) => {
                        return Err(Fault::IdentitySource {
                            epoch: epoch.value(),
                            cause,
                        });
                    }
                };
                let hard = if self.ever_ready {
                    self.hard
                } else {
                    self.hard.min(self.startup)
                };
                let change = self.identity.lose(epoch, cause, utc, hard, self.until)?;
                if let identity::Change::Begin { previous, next } = change {
                    self.retire_identity(previous, next, observe)?;
                    self.identity_updates = self.identity_updates.saturating_add(1);
                }
                Ok(true)
            }
            Poll::Ready(Ok(P::Connected(epoch))) => {
                self.identity.connected(epoch)?;
                Ok(true)
            }
            Poll::Ready(Ok(P::Closed)) => Err(Fault::IdentityLost),
            Poll::Ready(Ok(P::Unavailable(e))) => Err(e.into()),
            Poll::Ready(Ok(P::Activity { read_bytes, .. })) => {
                if read_bytes > 0 && self.pils_input.is_none() {
                    self.pils_input = Some(self.deadline(self.limits.operation)?)
                }
                Ok(true)
            }
            Poll::Ready(Ok(P::Inbound(_))) => {
                self.pils_input = None;
                Ok(true)
            }
            Poll::Ready(Ok(P::ConnectRetry { error, .. })) => {
                observe(Event::Rejected(Fault::Io(error)));
                Ok(true)
            }
            Poll::Ready(Ok(_)) => Ok(true),
        }
    }
    fn command(&mut self, observe: &mut impl FnMut(Event<'id>)) -> Result<bool, Fault> {
        if let Some(command) = self.ipc.send_command()? {
            let (queue, peer) = command.destination();
            let Some(change) = self.rows.queue_mut(queue).filter(|change| {
                let row = &change.row;
                !row.is_closing() && row.queue_written && row.peer() == Some(peer)
            }) else {
                return Ok(command.reject()?);
            };
            let row = &mut *change.row;
            if row.send.is_some() {
                return Err(Protocol::Conflict.into());
            }
            let id = SendId(self.next_send.checked_add(1).ok_or(Protocol::Overflow)?);
            // The advertised queue slot owns the command even while the native
            // stream is blocked. Later MQ callbacks can now release receive rows.
            row.send = Some(Sending::admit(command, id, row.mtu, self.hard)?);
            self.next_send = id.0;
            return Ok(true);
        }
        let Some(response) = self.ipc.frame()? else {
            return Ok(false);
        };
        let response_hard = self.ipc.input_hard().ok_or(Protocol::Conflict)?;
        match response {
            Response::Create(request, peer, uri) => {
                let refused = Request::Created(request, false);
                if !self.ipc.room_request(refused)? {
                    return Ok(false);
                }
                if self.rows.is_full() {
                    self.ipc
                        .enqueue(refused, ipc::Role::Control, response_hard)?;
                    self.ipc.release()?;
                    return Ok(true);
                }
                let address = Address::decode(uri).and_then(|address| {
                    (address.profile() == self.links.profile())
                        .then_some(address.socket())
                        .ok_or(Protocol::Unsupported)
                });
                let endpoint = self.endpoint.as_mut().ok_or(Protocol::Closed)?;
                let connecting = address
                    .map_err(endpoint::Failure::from)
                    .and_then(|address| {
                        endpoint.dial(address, |route| self.rows.reserve_create(route))
                    });
                let connecting = match connecting {
                    Ok(c) => c,
                    Err(e) => {
                        if self.endpoint.as_ref().is_some_and(Endpoints::is_poisoned) {
                            return Err(e.into());
                        }
                        self.ipc
                            .enqueue(refused, ipc::Role::Control, response_hard)?;
                        self.ipc.release()?;
                        observe(Event::Rejected(e.into()));
                        return Ok(true);
                    }
                };
                self.insert_connection(
                    connecting,
                    Role::Initiator { expected: peer },
                    Some(response_hard),
                )?;
                // A real original dial intent is admitted; this does NOT mean connected.
                self.ipc.enqueue(
                    Request::Created(request, true),
                    ipc::Role::Control,
                    response_hard,
                )?;
                self.ipc.release()?;
            }
            Response::Send(..) => return Err(Protocol::Conflict.into()),
            Response::Received(flow, peer) => {
                self.acknowledge_incoming(flow, peer)?;
                self.ipc.release()?;
                observe(Event::Received {
                    epoch: self.epoch,
                    flow_id: flow,
                    peer,
                });
            }
            _ => {
                self.ipc.release()?;
                observe(Event::Unsupported)
            }
        }
        Ok(true)
    }
    fn written(
        &mut self,
        role: ipc::Role,
        bytes: usize,
        complete: bool,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Fault> {
        observe(Event::Written {
            epoch: self.epoch,
            bytes,
            complete,
        });
        if let ipc::Role::Sent(q, mid) = role {
            let change = self.rows.queue_mut(q).ok_or(Protocol::Stale)?;
            let row = &mut *change.row;
            let send = row.send.as_mut().ok_or(Protocol::Stale)?;
            if send.mid != mid {
                return Err(Protocol::Stale.into());
            }
            send.result_bytes = send
                .result_bytes
                .checked_add(bytes)
                .ok_or(Protocol::Overflow)?;
            observe(Event::ResultWritten {
                epoch: self.epoch,
                queue: q,
                message_id: mid,
                bytes,
                complete,
            });
            if complete {
                send.result_written = true;
                if send.status == 1 {
                    let id = send.id;
                    self.links
                        .get_mut(row.link().ok_or(Protocol::Stale)?)
                        .ok_or(Protocol::Stale)?
                        .take_accepted(id)?
                }
                if row.is_closing() {
                    let send = row.send.take().ok_or(Protocol::Stale)?;
                    self.sends_retired += 1;
                    observe(Event::SendRetired {
                        epoch: self.epoch,
                        queue: q,
                        message_id: send.mid,
                        accepted: send.accepted,
                        total: send.total,
                        result_written: true,
                        result_bytes: send.result_bytes,
                        unknown: send.unknown,
                    })
                } else {
                    row.request_application();
                }
            }
            return Ok(());
        }
        if !complete {
            return Ok(());
        }
        match role {
            ipc::Role::Register => {
                self.register_written = true;
                observe(Event::TransportRegistered {
                    generation: self.ipc.generation(),
                });
            }
            ipc::Role::Advert(wire) => {
                self.local_publications
                    .iter_mut()
                    .for_each(|claim| claim.state.written(wire));
                if let Some(advert) = self.advertisements.iter_mut().find(|a| a.wire == wire) {
                    advert.written = true;
                }
                // A normal NAT removal can retire the claim before its queued
                // ADD completes; its FIFO DELETE remains the current authority.
            }
            ipc::Role::Queue(q) => {
                self.rows
                    .queue_mut(q)
                    .ok_or(Protocol::Stale)?
                    .row
                    .queue_written = true;
                observe(Event::QueueWritten {
                    epoch: self.epoch,
                    queue: q,
                });
            }
            ipc::Role::Incoming(flow) => {
                self.rows.mark_incoming_written(flow)?;
                observe(Event::IncomingWritten {
                    epoch: self.epoch,
                    flow_id: flow,
                });
            }
            ipc::Role::Credit(q) => {
                let change = self.rows.queue_mut(q).ok_or(Protocol::Stale)?;
                let row = &mut *change.row;
                let send = row.send.as_ref().ok_or(Protocol::Stale)?;
                if !send.result_written || !send.credit_queued {
                    return Err(Protocol::Conflict.into());
                }
                row.send = None;
            }
            ipc::Role::Available(q) => {
                self.rows.queue_mut(q).ok_or(Protocol::Stale)?;
            }
            ipc::Role::Down(q) => {
                self.rows
                    .queue_mut(q)
                    .ok_or(Protocol::Stale)?
                    .row
                    .down_written = true
            }
            _ => {}
        }
        Ok(())
    }
    fn poll_inner(
        &mut self,
        cx: &mut Context<'_>,
        wait: Option<Instant>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Fault>> {
        if self.closing || self.closed {
            return Poll::Ready(Ok(Progress::Stopped));
        }
        // Register immutable native alarms BEFORE any canonical clock/subscription IO.
        self.identity.guard_native()?;
        // Native bounds only change inside a normal turn. Its final minimum
        // is still current when a later turn starts.
        let original = self.alarm.native().unwrap_or_else(|| self.earliest());
        self.alarm.poll_before_clock(cx, original);
        if Instant::now() >= self.hard
            || (!self.ever_ready && Instant::now() >= self.startup)
            || self.pils_input.is_some_and(|t| Instant::now() >= t)
        {
            return Poll::Ready(Err(Protocol::Deadline.into()));
        }
        if self.retry.is_some_and(|t| Instant::now() >= t) {
            self.retry = None
        }
        let utc = self.sample(cx)?;
        self.identity.guard(utc)?;
        let mono = self.mono()?;
        let mut progress = false;
        let mut command_checked = false;
        if !self.bound_event {
            for &address in self.local_addresses()? {
                observe(Event::Bound {
                    epoch: self.epoch,
                    address,
                });
            }
            self.bound_event = true;
            progress = true
        }
        if self.network_changes.poll_changed(cx).is_ready() {
            self.scanner.request_refresh();
        }
        match self.scanner.poll_refresh(cx) {
            Ok(changed) => progress |= changed,
            Err(error) => {
                observe(Event::Rejected(Fault::Io(error)));
                progress = true
            }
        }
        if !self.identity.retiring() && !self.rows.is_empty() {
            progress |= self.maintenance(Instant::now(), mono, observe)?;
        }
        progress |= self
            .endpoint
            .as_mut()
            .ok_or(Protocol::Closed)?
            .poll_drivers(cx)?;
        progress |= self.poll_pils(cx, utc, observe)?;
        self.identity.guard(utc)?;
        progress |= self.poll_identity_retirement(observe)?;
        if !self.identity.retiring() {
            match self.ipc.poll_recovering(cx, |generation, role, bytes| {
                observe(Event::TransportOutputRetired {
                    generation,
                    kind: role.kind(),
                    queue: role.queue(),
                    message_id: role.message(),
                    flow_id: role.flow(),
                    bytes,
                });
            })? {
                ipc::Step::Pending => {}
                ipc::Step::Attached => {
                    self.attached = true;
                    observe(Event::Attached(self.epoch));
                    observe(Event::TransportAttached {
                        generation: self.ipc.generation(),
                    });
                    progress = true
                }
                ipc::Step::Activity => progress = true,
                ipc::Step::Lost { facts, cause } => {
                    self.transport_lost(facts, cause.into(), observe)?;
                    progress = true;
                }
                ipc::Step::Written {
                    role,
                    bytes,
                    complete,
                } => {
                    self.written(role, bytes, complete, observe)?;
                    progress = true
                }
                ipc::Step::Frame => {
                    if self.ready {
                        progress |= self.command(observe)?;
                        command_checked = true;
                    }
                }
            }
        }
        if self.attached && !self.register_queued {
            let register = Request::Register {
                characteristics: Characteristics::Reliable,
                can_burst: false,
                prefix: self.links.profile().prefix().as_bytes(),
            };
            if self.ipc.room_request(register)? {
                self.ipc.enqueue(
                    register,
                    ipc::Role::Register,
                    if self.ever_ready {
                        self.hard
                    } else {
                        self.startup
                    },
                )?;
                self.register_queued = true;
                progress = true;
            }
        }
        if !self.ready && self.register_written && self.identity.selected().is_some() {
            self.ready = true;
            self.ever_ready = true;
            self.rows.resume_publication();
            observe(Event::Ready {
                epoch: self.epoch,
                peer: self.identity.selected().ok_or(Protocol::NotReady)?,
            });
            progress = true
        }
        progress |= self.poll_nat(cx, utc, observe)?;
        progress |= self.advertise_current(utc)?;
        if self.identity.selected().is_some() {
            if !self.rows.is_full() {
                match self
                    .endpoint
                    .as_mut()
                    .ok_or(Protocol::Closed)?
                    .poll_accept(cx, |remote| self.rows.reserve_accept(remote))
                {
                    Poll::Pending => {}
                    Poll::Ready(Ok(c)) => {
                        self.insert_connection(c, Role::Acceptor, None)?;
                        progress = true
                    }
                    Poll::Ready(Err(endpoint::Failure::Protocol(Protocol::Capacity))) => {
                        progress = true
                    }
                    Poll::Ready(Err(endpoint::Failure::Protocol(
                        reason @ (Protocol::Unsupported | Protocol::InvalidInput),
                    ))) => {
                        observe(Event::Rejected(reason.into()));
                        progress = true;
                    }
                    Poll::Ready(Err(error @ endpoint::Failure::Accept(_)))
                        if !self.endpoint.as_ref().is_some_and(Endpoints::is_poisoned) =>
                    {
                        // Quinn rejected the peer before retaining a connection driver.
                        observe(Event::Rejected(error.into()));
                        progress = true;
                    }
                    Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                }
            }
            progress |= self.poll_connections(cx, mono, observe)?;
        }
        if self.ready
            && !self.restored
            && self.ipc.announcements_written()
            && self.addresses_restored()?
            && self
                .rows
                .values()
                .filter(|row| !row.is_closing() && row.peer().is_some() && row.link().is_some())
                .all(|row| row.queue_written)
        {
            self.restored = true;
            observe(Event::TransportRestored {
                generation: self.ipc.generation(),
            });
            if self.identity.bound().is_some() {
                self.identity.guard_native()?;
                let current = self.clock.sample()?.now.as_micros();
                self.identity.guard(current)?;
                self.ipc.set_recovery_bound(None)?;
            }
            if self.identity.restored()? {
                self.identity_recoveries = self.identity_recoveries.saturating_add(1);
                observe(Event::IdentityRestored {
                    epoch: self.epoch,
                    peer: self.identity.selected().ok_or(Protocol::NotReady)?,
                });
            }
        }
        let mut native = self.earliest();
        let remaining = Duration::from_micros(self.until.saturating_sub(utc));
        let canonical = Instant::now()
            .checked_add(remaining)
            .ok_or(Protocol::Overflow)?;
        let requested = wait.map_or(canonical, |wait| canonical.min(wait));
        // Bounded allocation retry is needed only for retained RX with no provider
        // change waiter. Real queue-capacity changes also wake via original MQ IO.
        if !progress && self.ipc.has_frame() {
            if !command_checked {
                let _checked = self.ipc.frame()?;
            }
            let retry = Instant::now()
                .checked_add(Duration::from_millis(100))
                .ok_or(Protocol::Overflow)?
                .min(self.hard);
            self.retry = Some(self.retry.map_or(retry, |t| t.min(retry)));
            native = native.min(retry)
        }
        self.alarm.finish_turn(cx, native, requested);
        if progress {
            return Poll::Ready(Ok(Progress::Activity));
        }
        if wait.is_some_and(|w| Instant::now() >= w) {
            return Poll::Ready(Ok(Progress::WaitDeadline));
        }
        Poll::Pending
    }
    /// One bounded fair step. Every unexpected error physically closes original
    /// MQ/PILS/NAT and QUIC sources BEFORE returning the actual first error.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        wait: Option<Instant>,
        mut observe: impl FnMut(Event<'id>),
    ) -> Poll<Result<Progress, Fault>> {
        match self.poll_inner(cx, wait, &mut observe) {
            Poll::Ready(Err(error)) => {
                // Clock/source failure must not leave a background driver/socket
                // awaiting a future successful clock sample or caller continuation.
                self.abort(&mut observe);
                Poll::Ready(Err(self.identity.failure(error)))
            }
            result => result,
        }
    }
    fn abort(&mut self, observe: &mut impl FnMut(Event<'id>)) {
        self.begin_close(observe);
        if let Some(endpoint) = self.endpoint.take() {
            self.backend_closed = Some(endpoint.close());
        }
        let mut cleanup = None;
        self.restore_loans(&mut cleanup);
        if self.cleanup_error.is_none() {
            self.cleanup_error = cleanup
        }
        self.closed = true;
    }
    /// Canceling this future preserves all original stream/MQ cursors and loans.
    pub async fn drive(
        &mut self,
        wait: Option<Instant>,
        mut observe: impl FnMut(Event<'id>),
    ) -> Result<Progress, Fault> {
        poll_fn(|cx| self.poll(cx, wait, &mut observe)).await
    }
    /// Actual physical source retirement, clock-free and idempotent. Unreturned
    /// original FC debts become LOST; this never emits a service callback/ACK.
    pub fn begin_close(&mut self, mut observe: impl FnMut(Event<'id>)) {
        if self.closing {
            return;
        }
        self.closing = true;
        self.closing_hard = Some(
            Instant::now()
                .checked_add(self.limits.close_grace)
                .unwrap_or(self.hard)
                .min(self.hard),
        );
        self.ready = false;
        self.rows.stop_application();
        self.ipc.close();
        let _old = self.pils.close();
        if let Some(end) = self.nat.take().and_then(nat_events::Observer::close) {
            observe(Event::NatEnded(end))
        }
        let mut position = 0;
        while let Some(mut edit) = self.rows.edit(position) {
            position += 1;
            if edit.take_incoming().is_some() {
                self.incoming_lost += 1;
            }
            let row = &mut *edit.row;
            row.begin_close(None);
            let link = row.link().and_then(|slot| self.links.get_mut(slot));
            if let Err(error) = capture_send(row, link.as_deref())
                && self.cleanup_error.is_none()
            {
                self.cleanup_error = Some(error)
            }
            if let Some(link) = link {
                link.close()
            }
            if let Some(send) = row.send.take()
                && !send.orphaned
            {
                self.sends_retired += 1;
                observe(Event::SendRetired {
                    epoch: self.epoch,
                    queue: send.queue,
                    message_id: send.mid,
                    accepted: send.accepted,
                    total: send.total,
                    result_written: send.result_written,
                    result_bytes: send.result_bytes,
                    unknown: send.unknown,
                })
            }
        }
        if let Some(endpoint) = &mut self.endpoint {
            endpoint.begin_close()
        }
        self.subscription = None;
        self.network_changes = NetworkChanges::default();
        self.scanner.close();
        self.advertisements.clear();
    }
    /// Bounded real driver drain, followed by explicit actual force-drop if needed.
    /// No new clock sample is required, even after an original clock failure.
    /// Caller cancellation of this future retains the old driver and grace cursor.
    pub async fn shutdown(&mut self, mut observe: impl FnMut(Event<'id>)) -> Closed {
        self.begin_close(&mut observe);
        let grace = self.closing_hard.unwrap_or(self.hard);
        poll_fn(|cx| {
            if Instant::now() >= grace {
                return Poll::Ready(());
            }
            let Some(endpoint) = &mut self.endpoint else {
                return Poll::Ready(());
            };
            match endpoint.poll_drivers(cx) {
                Ok(_) => {}
                Err(e) => {
                    if self.cleanup_error.is_none() {
                        self.cleanup_error = Some(e.into());
                    }
                    return Poll::Ready(());
                }
            }
            if endpoint.quiescent() {
                return Poll::Ready(());
            }
            self.alarm.poll_at(cx, grace);
            Poll::Pending
        })
        .await;
        let mut cleanup = self.cleanup_error.take();
        if let Some(endpoint) = self.endpoint.take() {
            self.backend_closed = Some(endpoint.close());
        }
        self.restore_loans(&mut cleanup);
        self.closed = true;
        Closed {
            backend: self.backend_closed,
            cleanup,
            incoming_lost: self.incoming_lost,
            sends_retired: self.sends_retired,
            identity_updates: self.identity_updates,
            identity_recoveries: self.identity_recoveries,
            identity_forced_drivers: self.identity_forced_drivers,
        }
    }
    fn restore_loans(&mut self, cleanup: &mut Option<Fault>) {
        // Actual backend futures have completed/dropped BEFORE original application
        // handles and slabs can return to caller pools. No authenticated fact escapes.
        self.rows.clear();
        if let Err(error) = self.links.recycle_all()
            && cleanup.is_none()
        {
            *cleanup = Some(error);
        }
    }
}
impl Drop for Runtime<'_, '_, '_, '_, '_> {
    fn drop(&mut self) {
        self.begin_close(|_| {});
        if let Some(endpoint) = self.endpoint.take() {
            let _backend = endpoint.close();
        }
        self.restore_loans(&mut None);
    }
}
fn micros(d: Duration) -> Result<u64, Protocol> {
    u64::try_from(d.as_micros()).map_err(|_| Protocol::Overflow)
}
fn queue(row: &Row<'_>, length: u64) -> Result<Queue, Protocol> {
    Ok(Queue {
        id: row.id(),
        peer: row.peer().ok_or(Protocol::NotReady)?,
        network: row.network,
        mtu: row.mtu,
        length,
        priority: 0,
        status: u32::from(row.inbound()),
    })
}

// Actual leaf metadata is read before cancellation/drop. This observes old
// provider facts only: it never manufactures a callback, write or new attempt.
fn capture_send<'id>(row: &mut Row<'id>, link: Option<&dyn Link<'id>>) -> Result<(), Fault> {
    let Some(link) = link else {
        return if row.link().is_none() {
            Ok(())
        } else {
            Err(Protocol::Stale.into())
        };
    };
    if let Some((id, known, total)) = link.pending_send() {
        let send = row.send.as_mut().ok_or(Protocol::Stale)?;
        if !matches!(send.submission, Submission::Native)
            || send.id != id
            || send.total != total
            || known < send.accepted
            || known > total
        {
            return Err(Protocol::Conflict.into());
        }
        send.accepted = known;
    }
    if let Some(id) = link.pending_send_unknown() {
        let send = row.send.as_mut().ok_or(Protocol::Stale)?;
        if send.id != id {
            return Err(Protocol::Stale.into());
        }
        send.unknown = true;
    }
    Ok(())
}
