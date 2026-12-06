//! Actual caller-polled NAT service business/IO owner. Jobs and mappings retain
//! original Source/Provider/bounds; outcomes are applied only to those originals.
mod interface_scan;
mod mapping_admission;
#[cfg(test)]
mod mapping_tests;
#[cfg(feature = "reversal")]
mod reversal;
#[cfg(feature = "reversal")]
use reversal::ReversalWorkers;

/// Actual original cause, retaining concrete clock/DNS/IGD/helper failures.
pub use crate::Failure;
use crate::{
    Error,
    deadline::{Bounds, Gate},
    resolve::Lookup,
    settings::{External, Settings},
    upnp::{self, Device, Mapping, Protocol},
};
use gnunet_client_host::resolution::SharedResolution;
use gnunet_config::Configuration;
use gnunet_nat::{
    address::{SocketAddress, parse_ipv4},
    state::{self, Advertised, Core, Provider, ProviderKind, Source},
};
use gnunet_service_runtime::{
    clock::{ClockSubscription, RuntimeClock},
    network::SocketPolicy,
    network_change::NetworkChanges,
};
use gnunet_types::Error as Fault;
use gnunet_wire::official::nat::{self, AddressClass};
use std::{
    collections::VecDeque,
    future::{Future, poll_fn},
    net::{Ipv4Addr, SocketAddr},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};
/// Actual service-side provider/cleanup observations, never fake IPC ACKs.
#[derive(Debug)]
pub enum Event {
    /// Original worker failed; already-performed partial IO is not hidden.
    Failed {
        /// Original local job serial.
        job: u64,
        /// Original registration source when scoped.
        source: Option<Source>,
        /// Actual cause.
        error: Failure,
    },
    /// Actual router mutation may have occurred; real cleanup remains separate.
    MappingUnknown {
        /// Original mapping source, never the next reconnect.
        source: Source,
        /// Original mapped external port.
        port: u16,
    },
    /// Actual SOAP-confirmed delete/absent snapshot on the original mapping.
    /// An absent snapshot can accompany MappingUnknown when an earlier exposed
    /// Add may still apply later; it does not itself settle that original debt.
    MappingRemoved {
        /// Original source (possibly already physically retired).
        source: Source,
        /// Original external port.
        port: u16,
    },
    /// Actual original child observation/loss/wait error.
    #[cfg(feature = "reversal")]
    Helper(crate::helpers::Event),
    /// A consumed observer line could not be queued for its original subscribers.
    #[cfg(feature = "reversal")]
    ReversalDropped {
        /// Child generation that produced the observation.
        helper: crate::helpers::Helper,
        /// Local interface watched by this child.
        local: std::net::Ipv4Addr,
        /// Remote address and port parsed from the observation.
        remote: std::net::SocketAddrV4,
        /// Reason no notification was queued.
        error: Fault,
    },
}
#[derive(Clone, Copy)]
struct Due {
    absolute: u64,
    native: Instant,
}
impl Due {
    fn after(clock: &dyn RuntimeClock, d: Duration) -> Result<Self, Error> {
        let b = Bounds::after(clock, d)?;
        Ok(Self {
            absolute: b.expires(),
            native: b.hard(),
        })
    }
    fn reached(self, now: u64) -> bool {
        now >= self.absolute || Instant::now() >= self.native
    }
}
struct Client {
    source: Source,
    external: External,
    dns: Option<Provider>,
    next_dns: Option<Due>,
    next_mapping: Option<Due>,
}
#[derive(Clone)]
struct Intent {
    source: Source,
    provider: Provider,
    device: Device,
    internal: Ipv4Addr,
    port: u16,
    protocol: Protocol,
}
struct Lease {
    id: u64,
    intent: Intent,
    mapping: Mapping,
    next: Due,
    valid_until: Due,
    valid: bool,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum CleanupOrigin {
    Committed,
    ExposedUnknown,
}
impl CleanupOrigin {
    fn from_add(outcome: upnp::AddOutcome) -> Option<Self> {
        match outcome {
            upnp::AddOutcome::Committed => Some(Self::Committed),
            upnp::AddOutcome::ExposedUnknown => Some(Self::ExposedUnknown),
            upnp::AddOutcome::Unexposed | upnp::AddOutcome::KnownRejected => None,
        }
    }
}
fn observe_cleanup(
    intent: &Intent,
    origin: CleanupOrigin,
    removal: Option<upnp::Removal>,
    observe: &mut impl FnMut(Event),
) -> bool {
    if matches!(
        removal,
        Some(upnp::Removal::Removed | upnp::Removal::Absent | upnp::Removal::OwnedThenAbsent)
    ) {
        observe(Event::MappingRemoved {
            source: intent.source,
            port: intent.port,
        });
    }
    let unresolved = match removal {
        Some(upnp::Removal::Removed | upnp::Removal::OwnedThenAbsent) => false,
        Some(upnp::Removal::Absent) => origin == CleanupOrigin::ExposedUnknown,
        Some(upnp::Removal::Unproven) | None => true,
    };
    if unresolved {
        observe(Event::MappingUnknown {
            source: intent.source,
            port: intent.port,
        });
    }
    unresolved
}
#[derive(Clone)]
enum Kind {
    Dns {
        source: Source,
        provider: Provider,
    },
    Discover {
        source: Source,
        provider: Provider,
        internal: Ipv4Addr,
        port: u16,
        protocol: Protocol,
        observations: upnp::ReadObservations,
    },
    Add {
        intent: Intent,
        attempt: upnp::AddAttempt,
    },
    Refresh {
        lease: u64,
        intent: Intent,
    },
    Delete {
        intent: Intent,
        origin: CleanupOrigin,
        attempt: upnp::DeleteAttempt,
    },
    External,
}
impl Kind {
    fn source(&self) -> Option<Source> {
        match self {
            Self::Dns { source, .. } | Self::Discover { source, .. } => Some(*source),
            Self::Add { intent: i, .. }
            | Self::Delete { intent: i, .. }
            | Self::Refresh { intent: i, .. } => Some(i.source),
            Self::External => None,
        }
    }
}
enum Output {
    Dns(Vec<Advertised>),
    Selected(Box<upnp::SelectionReport>),
    Mapped {
        mapping: Box<Mapping>,
        external: Result<Ipv4Addr, Arc<upnp::Error>>,
    },
    Refreshed {
        present: bool,
        external: Option<Ipv4Addr>,
    },
    Deleted(upnp::Removal),
    External(Ipv4Addr),
}
type JobFuture = Pin<Box<dyn Future<Output = Result<Output, Failure>>>>;
struct Job {
    id: u64,
    kind: Kind,
    bounds: Bounds,
}
struct PendingJob {
    job: Job,
    future: JobFuture,
}
impl PendingJob {
    /// Drop the original I/O before committing or retiring its observations.
    fn stop_io(self) -> Job {
        self.job
    }
}
fn retire_reads(row: &Job, observe: &mut impl FnMut(Event)) {
    if let Kind::Discover {
        source,
        observations,
        ..
    } = &row.kind
    {
        for failure in observations.take() {
            observe(Event::Failed {
                job: row.id,
                source: Some(*source),
                error: Box::new(failure),
            });
        }
    }
}
fn mapping_class(address: SocketAddress) -> AddressClass {
    if address.is_private() {
        AddressClass::LAN
    } else {
        AddressClass::EXTERN
    }
}
struct Cleanup {
    intent: Intent,
    ownership: upnp::Ownership,
    origin: CleanupOrigin,
    bounds: Bounds,
}
struct SharedUpnp(Arc<upnp::Error>);
impl std::fmt::Debug for SharedUpnp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Debug::fmt(self.0.as_ref(), f)
    }
}
impl std::fmt::Display for SharedUpnp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self.0.as_ref(), f)
    }
}
impl std::error::Error for SharedUpnp {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.0.as_ref())
    }
}
struct Fresh {
    source: FreshSource,
    provider: Provider,
    until: Due,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum FreshSource {
    Existing(Provider),
    PassiveStun(SocketAddress),
}
/// Actual native/committed state owner. Constructor opens no listener or socket.
/// Periodic work creates a fresh job only after its previous original finishes.
pub struct Manager {
    core: Core,
    config: Configuration,
    settings: Settings,
    resolver: SharedResolution,
    clock: Arc<dyn RuntimeClock>,
    interface_provider: Provider,
    external_provider: Provider,
    // A completed empty scan rules out IPv4 mappings; no scan says nothing.
    interfaces: Option<Vec<[u8; 4]>>,
    clients: Vec<Client>,
    jobs: Vec<PendingJob>,
    leases: Vec<Lease>,
    fresh: Vec<Fresh>,
    cleanup_queue: VecDeque<Cleanup>,
    unresolved: usize,
    #[cfg(feature = "reversal")]
    reversal: Option<ReversalWorkers>,
    next: u64,
    next_scan: Due,
    next_external: Due,
    subscription: Box<dyn ClockSubscription>,
    revision: u64,
    timer: Pin<Box<Sleep>>,
    cursor: usize,
    stopping: bool,
    network_changes: NetworkChanges,
    socket_policy: SocketPolicy,
    scan_first: bool,
}
impl Manager {
    /// Use the exact process-shared Resolver/clock Arc and immutable config snapshot.
    pub fn new(
        config: Configuration,
        settings: Settings,
        limits: state::Limits,
        resolver: SharedResolution,
        clock: Arc<dyn RuntimeClock>,
        network_changes: NetworkChanges,
    ) -> Result<Self, Failure> {
        Self::new_with_socket_policy(
            config,
            settings,
            limits,
            resolver,
            clock,
            network_changes,
            SocketPolicy::default(),
        )
    }

    /// Use the original application's egress policy for all native NAT jobs.
    pub fn new_with_socket_policy(
        config: Configuration,
        settings: Settings,
        limits: state::Limits,
        resolver: SharedResolution,
        clock: Arc<dyn RuntimeClock>,
        network_changes: NetworkChanges,
        socket_policy: SocketPolicy,
    ) -> Result<Self, Failure> {
        if !Arc::ptr_eq(&resolver.clock(), &clock) {
            return Err(Fault::InvalidInput.into());
        }
        #[cfg(feature = "reversal")]
        if settings.helpers.is_some() && socket_policy.is_protected() {
            return Err(Fault::Unsupported.into());
        }
        #[cfg(feature = "reversal")]
        let (settings, reversal) = {
            let mut settings = settings;
            let reversal = settings
                .helpers
                .take()
                .map(ReversalWorkers::new)
                .transpose()?;
            (settings, reversal)
        };
        let mut core = Core::new(limits)?;
        let interface_provider = core.provider_started(ProviderKind::Interface)?;
        let external_provider = core.provider_started(ProviderKind::ExternalIp)?;
        let now = clock.sample()?.now.as_micros();
        let native = Instant::now();
        let subscription = clock.subscribe()?;
        let revision = clock.sample()?.revision;
        let mut cleanup_queue = VecDeque::new();
        cleanup_queue
            .try_reserve_exact(
                settings
                    .jobs
                    .checked_add(settings.mappings)
                    .ok_or(Fault::Overflow)?,
            )
            .map_err(|_| Fault::Capacity)?;
        Ok(Self {
            core,
            config,
            settings,
            resolver,
            clock,
            interface_provider,
            external_provider,
            interfaces: None,
            clients: Vec::new(),
            jobs: Vec::new(),
            leases: Vec::new(),
            fresh: Vec::new(),
            cleanup_queue,
            unresolved: 0,
            #[cfg(feature = "reversal")]
            reversal,
            next: 1,
            next_scan: Due {
                absolute: now,
                native,
            },
            next_external: Due {
                absolute: now,
                native,
            },
            subscription,
            revision,
            timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
            cursor: 0,
            stopping: false,
            network_changes,
            socket_policy,
            scan_first: true,
        })
    }

    fn gate(&self, bounds: Bounds) -> Result<Gate, Error> {
        Gate::new_with_socket_policy(self.clock.clone(), bounds, self.socket_policy.clone())
    }
    /// Actual core view, never an independent shadow inventory.
    pub fn core(&self) -> &Core {
        &self.core
    }
    /// Actual accepted physical service source, before registration.
    pub fn source_attached(&mut self) -> Result<Source, Failure> {
        Ok(self.core.source_attached()?)
    }
    /// Consume one actual effective-set/reversal notification, preserving Source.
    pub fn take_notification(&mut self) -> Option<state::Event> {
        self.core.take_event()
    }
    pub(crate) fn take_notification_for(&mut self, source: Source) -> Option<state::EventKind> {
        self.core.take_event_for(source)
    }
    /// Current cleanup/child debt; shutdown is complete only when this iszero.
    pub fn pending(&self) -> usize {
        let pending = self.jobs.len() + self.leases.len() + self.cleanup_queue.len();
        #[cfg(feature = "reversal")]
        let pending = pending + self.reversal.as_ref().map_or(0, ReversalWorkers::pending);
        pending
    }
    /// Mapping removal or helper retirement which could not be established.
    pub const fn unresolved(&self) -> usize {
        self.unresolved
    }
    fn serial(&mut self) -> Result<u64, Failure> {
        let n = self.next;
        self.next = n.checked_add(1).ok_or(Fault::Overflow)?;
        Ok(n)
    }
    fn admit(&mut self, kind: Kind, bounds: Bounds, future: JobFuture) -> Result<u64, Failure> {
        if self.jobs.len() >= self.settings.jobs {
            return Err(Fault::WouldBlock.into());
        }
        bounds.check(&*self.clock)?;
        self.jobs.try_reserve(1).map_err(|_| Fault::Capacity)?;
        let id = self.serial()?;
        self.jobs.push(PendingJob {
            job: Job { id, kind, bounds },
            future,
        });
        Ok(id)
    }
    fn current(&self, source: Source) -> bool {
        self.core.registration(source).is_ok_and(|r| r.is_some())
    }
    /// Handle the actual original NAT request. There are no wire replies/ACKs.
    /// WouldBlock preserves the input for retry on this same physical source.
    pub fn request(
        &mut self,
        source: Source,
        request: nat::Request<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Failure> {
        if self.stopping {
            return Err(Fault::Closed.into());
        }
        let now = self.clock.sample()?.now.as_micros();
        match request {
            nat::Request::Register {
                flags,
                protocol,
                addresses,
                section,
            } => {
                let raw = section.split(|&b| b == 0).next().unwrap_or(&[]);
                let reg = self.settings.registration(&self.config, raw)?;
                let mut bindings = Vec::new();
                bindings
                    .try_reserve_exact(addresses.len())
                    .map_err(|_| Fault::Capacity)?;
                for address in addresses.iter() {
                    if let Ok(address) = SocketAddress::from_wire(address.address()) {
                        bindings.push(address);
                    }
                }
                self.clients.try_reserve(1).map_err(|_| Fault::Capacity)?;
                self.core.register(
                    source,
                    state::RegistrationInput {
                        flags,
                        protocol,
                        section,
                        bindings: &bindings,
                        options: reg.options,
                    },
                    now,
                )?;
                let mut client = Client {
                    source,
                    external: reg.external,
                    dns: None,
                    next_dns: None,
                    next_mapping: if self.settings.enable_upnp
                        && mapping_admission::has_mapping_bindings(protocol, &bindings)
                    {
                        Some(Due::after(&*self.clock, self.settings.mapping_interval)?)
                    } else {
                        None
                    },
                };
                match &client.external {
                    External::Literal(address) => {
                        let provider = self.core.provider_started(ProviderKind::Manual(source))?;
                        self.core.publish_snapshot(
                            provider,
                            &[Advertised {
                                address: *address,
                                class: AddressClass(
                                    AddressClass::GLOBAL.0 | AddressClass::MANUAL.0,
                                ),
                            }],
                            None,
                            now,
                        )?;
                        client.dns = Some(provider);
                    }
                    External::Dns { .. } => {
                        client.dns =
                            Some(self.core.provider_started(ProviderKind::Manual(source))?);
                        client.next_dns = Some(Due {
                            absolute: now,
                            native: Instant::now(),
                        });
                    }
                    _ => {}
                }
                let mapping_enabled = client.next_mapping.is_some();
                self.clients.push(client);
                if mapping_enabled {
                    self.queue_mapping_discovery(source, observe)?;
                }
            }
            nat::Request::Stun { sender, payload } => {
                let sender = SocketAddress::from_wire(sender.address())?;
                let message = match gnunet_nat::stun::Message::decode(payload) {
                    Ok(m) => m,
                    Err(_) => return Ok(()),
                };
                let Some(address) = message.mapped_address().ok().flatten() else {
                    return Ok(());
                };
                if !matches!(address, SocketAddress::V4 { .. }) {
                    return Ok(());
                }
                self.publish_fresh(
                    FreshSource::PassiveStun(sender),
                    &[Advertised {
                        address: address.with_port(0),
                        class: AddressClass(AddressClass::EXTERN.0 | AddressClass::GLOBAL.0),
                    }],
                    self.settings.stun_stale,
                )?;
            }
            nat::Request::AddGlobal { address } => {
                if let Ok(ip) = parse_ipv4(address) {
                    self.core.global_hint(ip)?;
                }
            }
            #[cfg(feature = "reversal")]
            nat::Request::Reverse { local, remote } => {
                self.start_reversal(source, local, remote)?
            }
            #[cfg(not(feature = "reversal"))]
            nat::Request::Reverse { .. } => return Err(Fault::Unsupported.into()),
        }
        Ok(())
    }
    fn publish_fresh(
        &mut self,
        source: FreshSource,
        addresses: &[Advertised],
        lifetime: Duration,
    ) -> Result<(), Failure> {
        let until = Due::after(&*self.clock, lifetime)?;
        let now = self.clock.sample()?.now.as_micros();
        if let Some(fresh) = self.fresh.iter_mut().find(|fresh| fresh.source == source) {
            self.core
                .publish_snapshot(fresh.provider, addresses, Some(until.absolute), now)?;
            fresh.until = until;
            return Ok(());
        }
        self.fresh.try_reserve(1).map_err(|_| Fault::Capacity)?;
        let provider = match source {
            FreshSource::Existing(provider) => {
                self.core
                    .publish_snapshot(provider, addresses, Some(until.absolute), now)?;
                provider
            }
            FreshSource::PassiveStun(_) => {
                if self
                    .fresh
                    .iter()
                    .filter(|f| matches!(f.source, FreshSource::PassiveStun(_)))
                    .count()
                    >= self.settings.jobs
                {
                    return Err(Fault::WouldBlock.into());
                }
                self.core.provider_started_with_snapshot(
                    ProviderKind::Stun,
                    addresses,
                    Some(until.absolute),
                    now,
                )?
            }
        };
        self.fresh.push(Fresh {
            source,
            provider,
            until,
        });
        Ok(())
    }
    fn add(&mut self, intent: Intent, bounds: Bounds) -> Result<(), Failure> {
        let mut gate = self.gate(bounds)?;
        let resolver = self.resolver.clone();
        let i = intent.clone();
        let attempt = upnp::AddAttempt::new()?;
        let progress = attempt.clone();
        let future = Box::pin(async move {
            let mapping = upnp::add_mapping(
                &resolver,
                &mut gate,
                &i.device,
                upnp::MappingRequest {
                    internal: i.internal,
                    internal_port: i.port,
                    external_port: i.port,
                    protocol: i.protocol,
                    lease_seconds: 0,
                },
                &progress,
                upnp::Limits::default(),
            )
            .await?;
            let external =
                upnp::external_ipv4(&resolver, &mut gate, &i.device, upnp::Limits::default())
                    .await
                    .map_err(Arc::new);
            Ok(Output::Mapped {
                mapping: Box::new(mapping),
                external,
            })
        });
        self.admit(Kind::Add { intent, attempt }, bounds, future)?;
        Ok(())
    }
    fn cleanup(
        &mut self,
        intent: Intent,
        ownership: upnp::Ownership,
        origin: CleanupOrigin,
    ) -> Result<(), Failure> {
        let bounds = match Bounds::after(&*self.clock, self.settings.cleanup_timeout) {
            Ok(b) => b,
            Err(e) => {
                self.unresolved = self.unresolved.saturating_add(1);
                return Err(e.into());
            }
        };
        if self.cleanup_queue.len() >= self.settings.jobs + self.settings.mappings {
            self.unresolved = self.unresolved.saturating_add(1);
            return Err(Fault::Capacity.into());
        }
        self.cleanup_queue.push_back(Cleanup {
            intent,
            ownership,
            origin,
            bounds,
        });
        Ok(())
    }
    fn start_cleanup(
        &mut self,
        intent: Intent,
        ownership: upnp::Ownership,
        origin: CleanupOrigin,
        bounds: Bounds,
    ) -> Result<(), Failure> {
        let mut gate = self.gate(bounds)?;
        let resolver = self.resolver.clone();
        let i = intent.clone();
        let attempt = upnp::DeleteAttempt::default();
        let progress = attempt.clone();
        let future = Box::pin(async move {
            let removal = upnp::delete_mapping(
                &resolver,
                &mut gate,
                &i.device,
                upnp::MappingRequest {
                    internal: i.internal,
                    internal_port: i.port,
                    external_port: i.port,
                    protocol: i.protocol,
                    lease_seconds: 0,
                },
                &ownership,
                &progress,
                upnp::Limits::default(),
            )
            .await?;
            Ok(Output::Deleted(removal))
        });
        self.admit(
            Kind::Delete {
                intent,
                origin,
                attempt,
            },
            bounds,
            future,
        )?;
        Ok(())
    }
    fn refresh(&mut self, index: usize) -> Result<(), Failure> {
        let lease = &self.leases[index];
        let kind = Kind::Refresh {
            lease: lease.id,
            intent: lease.intent.clone(),
        };
        let mapping = lease.mapping.clone();
        let bounds = Bounds::after(&*self.clock, self.settings.job_timeout)?;
        let mut gate = self.gate(bounds)?;
        let resolver = self.resolver.clone();
        let future = Box::pin(async move {
            let present =
                upnp::query_mapping(&resolver, &mut gate, &mapping, upnp::Limits::default())
                    .await?;
            let external = if present {
                Some(
                    upnp::external_ipv4(
                        &resolver,
                        &mut gate,
                        mapping.device(),
                        upnp::Limits::default(),
                    )
                    .await?,
                )
            } else {
                None
            };
            Ok(Output::Refreshed { present, external })
        });
        self.admit(kind, bounds, future)?;
        Ok(())
    }
    fn dns(&mut self, index: usize) -> Result<(), Failure> {
        let client = &self.clients[index];
        let External::Dns { host, port } = &client.external else {
            return Ok(());
        };
        let source = client.source;
        let provider = client.dns.ok_or(Fault::NotReady)?;
        let port = *port;
        let host = host.clone();
        let bounds = Bounds::after(&*self.clock, self.settings.job_timeout)?;
        let mut gate = self.gate(bounds)?;
        let mut lookup = Lookup::start(&self.resolver, &gate, &host, 128)?;
        let future = Box::pin(async move {
            loop {
                if poll_fn(|cx| lookup.poll(cx, &mut gate)).await? {
                    break;
                }
            }
            let mut out = Vec::new();
            out.try_reserve_exact(lookup.addresses().len())
                .map_err(|_| Fault::Capacity)?;
            for &ip in lookup.addresses() {
                out.push(Advertised {
                    address: SocketAddr::new(ip, port).into(),
                    class: AddressClass(AddressClass::GLOBAL.0 | AddressClass::MANUAL.0),
                });
            }
            Ok(Output::Dns(out))
        });
        self.admit(Kind::Dns { source, provider }, bounds, future)?;
        Ok(())
    }
    fn external(&mut self, settings: crate::settings::ActiveStun) -> Result<(), Failure> {
        let bounds = Bounds::after(&*self.clock, self.settings.job_timeout)?;
        let resolver = self.resolver.clone();
        let clock = self.clock.clone();
        let socket_policy = self.socket_policy.clone();
        let future = Box::pin(async move {
            let mut last = Error::Protocol(Fault::NotFound);
            for entry in crate::probe::attempts(&settings.servers, clock.as_ref(), bounds) {
                let (host, port, attempt) = entry?;
                match crate::probe::external_ipv4_with_socket_policy(
                    resolver.clone(),
                    clock.clone(),
                    host,
                    port,
                    attempt,
                    settings.datagrams,
                    socket_policy.clone(),
                )
                .await
                {
                    Ok(ip) => return Ok(Output::External(ip)),
                    Err(e @ (Error::Clock(_) | Error::Entropy(_))) => {
                        return Err(Box::new(e) as Failure);
                    }
                    Err(e) => last = e,
                }
            }
            Err(Box::new(last) as Failure)
        });
        self.admit(Kind::External, bounds, future)?;
        Ok(())
    }
    /// Physical source stop: discard its callbacks/partial jobs, preserve actual
    /// mutation uncertainty, and queue separately bounded real deletes.
    pub fn source_stopped(
        &mut self,
        source: Source,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Failure> {
        #[cfg(feature = "reversal")]
        if let Some(reversal) = &mut self.reversal {
            reversal.supervisor.source_stopped(source);
        }
        if let Some(provider) = self
            .clients
            .iter()
            .find(|c| c.source == source)
            .and_then(|c| c.dns)
        {
            self.fresh.retain(|f| f.provider != provider);
        }
        self.clients.retain(|c| c.source != source);
        // Revoke the original source before any fallible cleanup admission.
        // The queue was reserved at construction; retirement needs no scratch Vec.
        let retired = self.core.source_stopped(source);
        self.retire_work(
            |job| job.source() == Some(source),
            |lease| lease.intent.source == source,
            observe,
        );
        retired?;
        Ok(())
    }
    fn retire_work(
        &mut self,
        jobs: impl Fn(&Kind) -> bool,
        leases: impl Fn(&Lease) -> bool,
        observe: &mut impl FnMut(Event),
    ) {
        let mut i = 0;
        while i < self.jobs.len() {
            let kind = &self.jobs[i].job.kind;
            if !matches!(kind, Kind::Delete { .. }) && jobs(kind) {
                let row = self.jobs.swap_remove(i).stop_io();
                retire_reads(&row, observe);
                if let Kind::Add { intent, attempt } = row.kind
                    && let Some(origin) = CleanupOrigin::from_add(attempt.outcome())
                {
                    let source = intent.source;
                    observe(Event::MappingUnknown {
                        source,
                        port: intent.port,
                    });
                    if let Err(error) = self.cleanup(intent, attempt.ownership(), origin) {
                        observe(Event::Failed {
                            job: row.id,
                            source: Some(source),
                            error,
                        });
                    }
                }
            } else {
                i += 1;
            }
        }
        let mut i = 0;
        while i < self.leases.len() {
            if leases(&self.leases[i]) {
                let lease = self.leases.swap_remove(i);
                let source = lease.intent.source;
                let port = lease.intent.port;
                if let Err(error) = self.cleanup(
                    lease.intent,
                    lease.mapping.ownership(),
                    CleanupOrigin::Committed,
                ) {
                    observe(Event::MappingUnknown { source, port });
                    observe(Event::Failed {
                        job: 0,
                        source: Some(source),
                        error,
                    });
                }
            } else {
                i += 1;
            }
        }
    }
    fn job_failure(
        &mut self,
        row: Job,
        error: Failure,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Failure> {
        retire_reads(&row, observe);
        let source = row.kind.source();
        if let Kind::Delete {
            intent,
            origin,
            attempt,
        } = &row.kind
        {
            self.unresolved = self.unresolved.saturating_add(usize::from(observe_cleanup(
                intent,
                *origin,
                attempt.removal(),
                observe,
            )));
        }
        let failed_provider = match &row.kind {
            Kind::Discover { provider, .. } => Some(*provider),
            Kind::Add { intent, .. } => Some(intent.provider),
            _ => None,
        };
        let mut clock_failure = None;
        if let Some(provider) = failed_provider {
            match self.clock.sample() {
                Ok(sample) => {
                    if let Err(cleanup) =
                        self.core.provider_stopped(provider, sample.now.as_micros())
                        && cleanup != Fault::StaleGeneration
                    {
                        observe(Event::Failed {
                            job: row.id,
                            source,
                            error: cleanup.into(),
                        });
                    }
                }
                Err(error) => clock_failure = Some(error),
            }
        }

        if let Kind::Add { intent, attempt } = row.kind
            && let Some(origin) = CleanupOrigin::from_add(attempt.outcome())
        {
            observe(Event::MappingUnknown {
                source: intent.source,
                port: intent.port,
            });
            if clock_failure.is_some() {
                self.unresolved = self.unresolved.saturating_add(1);
            } else if let Err(error) = self.cleanup(intent, attempt.ownership(), origin) {
                observe(Event::Failed {
                    job: row.id,
                    source,
                    error,
                });
            }
        }
        observe(Event::Failed {
            job: row.id,
            source,
            error,
        });
        if let Some(error) = clock_failure {
            self.abort(observe);
            return Err(error.into());
        }
        Ok(())
    }
    fn complete(
        &mut self,
        row: &Job,
        output: Output,
        now: u64,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Failure> {
        if row.bounds.hard() <= Instant::now() || now >= row.bounds.expires() {
            return Err(Fault::Deadline.into());
        }
        if row.kind.source().is_some_and(|s| !self.current(s))
            && !matches!(row.kind, Kind::Delete { .. })
        {
            return Err(Fault::StaleGeneration.into());
        }
        match (&row.kind, output) {
            (Kind::Dns { provider, .. }, Output::Dns(addresses)) => self.publish_fresh(
                FreshSource::Existing(*provider),
                &addresses,
                self.settings.dyndns_interval + self.settings.job_timeout,
            )?,
            (
                Kind::Discover {
                    source,
                    provider,
                    internal,
                    port,
                    protocol,
                    ..
                },
                Output::Selected(report),
            ) => {
                let (selected, failures) = report.into_parts();
                for failure in failures {
                    observe(Event::Failed {
                        job: row.id,
                        source: Some(*source),
                        error: Box::new(failure),
                    });
                }
                let selected = selected.map_err(|error| Box::new(SharedUpnp(error)) as Failure)?;
                let device = selected.into_device();
                let intent = Intent {
                    source: *source,
                    provider: *provider,
                    device,
                    internal: *internal,
                    port: *port,
                    protocol: *protocol,
                };
                self.add(intent, row.bounds)?;
            }
            (Kind::Add { intent, .. }, Output::Mapped { mapping, external }) => {
                if self.leases.len() >= self.settings.mappings {
                    return Err(Fault::Capacity.into());
                }
                self.leases.try_reserve(1).map_err(|_| Fault::Capacity)?;
                let valid_until = Due::after(
                    &*self.clock,
                    self.settings.mapping_interval + self.settings.job_timeout,
                )?;
                if let Ok(ip) = external {
                    self.core.publish_snapshot(
                        intent.provider,
                        &[Advertised {
                            address: SocketAddress::V4 {
                                ip: ip.octets(),
                                port: mapping.external_port(),
                            },
                            class: mapping_class(SocketAddress::V4 {
                                ip: ip.octets(),
                                port: mapping.external_port(),
                            }),
                        }],
                        Some(valid_until.absolute),
                        now,
                    )?;
                } else if let Err(error) = external {
                    observe(Event::Failed {
                        job: row.id,
                        source: Some(intent.source),
                        error: Box::new(SharedUpnp(error)),
                    });
                }
                let id = self.serial()?;
                let next = Due::after(&*self.clock, self.settings.mapping_interval)?;
                self.leases.push(Lease {
                    id,
                    intent: intent.clone(),
                    mapping: *mapping,
                    next,
                    valid_until,
                    valid: true,
                });
            }
            (Kind::Refresh { lease, intent, .. }, Output::Refreshed { present, external }) => {
                let index = self
                    .leases
                    .iter()
                    .position(|l| l.id == *lease)
                    .ok_or(Fault::StaleGeneration)?;
                if present {
                    let until = Due::after(
                        &*self.clock,
                        self.settings.mapping_interval + self.settings.job_timeout,
                    )?;
                    if let Some(ip) = external {
                        self.core.publish_snapshot(
                            intent.provider,
                            &[Advertised {
                                address: SocketAddress::V4 {
                                    ip: ip.octets(),
                                    port: intent.port,
                                },
                                class: mapping_class(SocketAddress::V4 {
                                    ip: ip.octets(),
                                    port: intent.port,
                                }),
                            }],
                            Some(until.absolute),
                            now,
                        )?;
                    }
                    self.leases[index].valid_until = until;
                    self.leases[index].valid = true;
                    self.leases[index].next =
                        Due::after(&*self.clock, self.settings.mapping_interval)?;
                } else {
                    self.core
                        .publish_snapshot(intent.provider, &[], None, now)?;
                    let old = self.leases.swap_remove(index);
                    self.add(
                        old.intent,
                        Bounds::after(&*self.clock, self.settings.job_timeout)?,
                    )?;
                }
            }
            (Kind::Delete { intent, origin, .. }, Output::Deleted(removal)) => {
                self.unresolved = self.unresolved.saturating_add(usize::from(observe_cleanup(
                    intent,
                    *origin,
                    Some(removal),
                    observe,
                )));
            }
            (Kind::External, Output::External(ip)) => {
                self.publish_fresh(
                    FreshSource::Existing(self.external_provider),
                    &[Advertised {
                        address: SocketAddress::V4 {
                            ip: ip.octets(),
                            port: 0,
                        },
                        class: AddressClass::GLOBAL,
                    }],
                    self.settings.stun_stale,
                )?;
            }
            _ => return Err(Fault::Conflict.into()),
        }
        Ok(())
    }
    /// Enforce/arm native job/provider/helper bounds even while canonical source
    /// stabilization is Pending. This never samples a fictitious logical now.
    pub fn poll_native(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Result<(), Failure> {
        #[cfg(feature = "reversal")]
        self.poll_reversal(cx, reversal::Turn::Native, observe);
        let now = Instant::now();
        let mut i = 0;
        while i < self.jobs.len() {
            if self.jobs[i].job.bounds.hard() <= now {
                let row = self.jobs.swap_remove(i).stop_io();
                self.job_failure(row, Fault::Deadline.into(), observe)?;
            } else {
                i += 1;
            }
        }
        let mut i = 0;
        while i < self.cleanup_queue.len() {
            if self.cleanup_queue[i].bounds.hard() <= now {
                let cleanup = self.cleanup_queue.remove(i).ok_or(Fault::Stale)?;
                self.unresolved = self.unresolved.saturating_add(1);
                observe(Event::MappingUnknown {
                    source: cleanup.intent.source,
                    port: cleanup.intent.port,
                });
                observe(Event::Failed {
                    job: 0,
                    source: Some(cleanup.intent.source),
                    error: Fault::Deadline.into(),
                });
            } else {
                i += 1;
            }
        }
        let mut due: Option<Instant> = None;
        let mut include = |value: Instant| {
            if value > now {
                due = Some(due.map_or(value, |old| old.min(value)));
            }
        };
        for j in &self.jobs {
            include(j.job.bounds.hard());
        }
        for c in &self.cleanup_queue {
            include(c.bounds.hard());
        }
        for f in &self.fresh {
            include(f.until.native);
        }
        for l in &self.leases {
            if l.valid {
                include(l.valid_until.native);
            }
            if !self.stopping {
                include(l.next.native);
            }
        }
        if !self.stopping {
            if self.settings.enable_ipscan {
                include(self.next_scan.native);
            }
            if self.settings.active_stun.is_some() {
                include(self.next_external.native);
            }
            #[cfg(feature = "reversal")]
            if let Some(reversal) = &self.reversal {
                reversal.include_deadlines(&mut include);
            }
            for c in &self.clients {
                if let Some(t) = c.next_mapping {
                    include(t.native);
                }
                if let Some(t) = c.next_dns {
                    include(t.native);
                }
            }
        }
        if let Some(due) = due {
            self.timer.as_mut().reset(due);
            let _wake = self.timer.as_mut().poll(cx);
        }
        Ok(())
    }
    fn poll_clock(&mut self, cx: &mut Context<'_>) -> Poll<Result<u64, Failure>> {
        match self.subscription.poll_changed(cx, self.revision) {
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
            Poll::Ready(Ok(s)) => self.revision = s.revision,
            Poll::Pending => {}
        }
        let sample = self.clock.sample()?;
        match self.subscription.poll_changed(cx, sample.revision) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
            Poll::Ready(Ok(_)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Pending => {
                self.revision = sample.revision;
                Poll::Ready(Ok(sample.now.as_micros()))
            }
        }
    }
    /// Expire provider observations before delivering notifications or writing queued addresses.
    pub fn maintain(&mut self, now: u64) -> Result<(), Failure> {
        let mut i = 0;
        while i < self.fresh.len() {
            if self.fresh[i].until.reached(now) {
                let provider = self.fresh[i].provider;
                match self.fresh[i].source {
                    FreshSource::Existing(_) => {
                        self.core.publish_snapshot(provider, &[], None, now)?
                    }
                    FreshSource::PassiveStun(_) => self.core.provider_stopped(provider, now)?,
                }
                self.fresh.swap_remove(i);
            } else {
                i += 1;
            }
        }
        for i in 0..self.leases.len() {
            if self.leases[i].valid && self.leases[i].valid_until.reached(now) {
                self.core
                    .publish_snapshot(self.leases[i].intent.provider, &[], None, now)?;
                self.leases[i].valid = false;
            }
        }
        self.core.expire(now)?;
        Ok(())
    }
    /// Whether this exact queued add still belongs to the committed effective set.
    pub fn advertised(&self, source: Source, value: Advertised) -> bool {
        self.core
            .registration(source)
            .ok()
            .flatten()
            .is_some_and(|r| r.advertised.contains(&value))
    }
    /// One finite actual state/IO turn. Nothing spawns in the background.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        observe: &mut impl FnMut(Event),
    ) -> Poll<Result<(), Failure>> {
        self.poll_native(cx, observe)?;
        let now = match self.poll_clock(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(n)) => n,
        };
        self.maintain(now)?;
        #[cfg(feature = "reversal")]
        if self.poll_reversal(cx, reversal::Turn::BeforeJobs(now), observe) {
            return Poll::Ready(Ok(()));
        }

        for n in 0..self.jobs.len() {
            let i = (self.cursor + n) % self.jobs.len();
            if let Poll::Ready(result) = self.jobs[i].future.as_mut().poll(cx) {
                let row = self.jobs.swap_remove(i).stop_io();
                if let Err(error) =
                    result.and_then(|output| self.complete(&row, output, now, observe))
                {
                    self.job_failure(row, error, observe)?;
                }
                self.cursor = if self.jobs.is_empty() {
                    0
                } else {
                    i % self.jobs.len()
                };
                #[cfg(feature = "reversal")]
                if let Some(reversal) = &mut self.reversal {
                    reversal.yielded_to_job();
                }
                return Poll::Ready(Ok(()));
            }
        }
        if !self.cleanup_queue.is_empty() && self.jobs.len() < self.settings.jobs {
            let cleanup = self.cleanup_queue.pop_front().ok_or(Fault::Stale)?;
            let source = cleanup.intent.source;
            let port = cleanup.intent.port;
            if let Err(error) = self.start_cleanup(
                cleanup.intent,
                cleanup.ownership,
                cleanup.origin,
                cleanup.bounds,
            ) {
                self.unresolved = self.unresolved.saturating_add(1);
                observe(Event::MappingUnknown { source, port });
                observe(Event::Failed {
                    job: 0,
                    source: Some(source),
                    error,
                });
            }
            return Poll::Ready(Ok(()));
        }
        if self.stopping {
            return Poll::Pending;
        }
        if self.settings.enable_ipscan && self.network_changes.poll_changed(cx).is_ready() {
            self.next_scan = Due {
                absolute: now,
                native: Instant::now(),
            };
        }
        let scan_due = self.settings.enable_ipscan && self.next_scan.reached(now);
        let scan_first = std::mem::replace(&mut self.scan_first, true);
        if scan_due && scan_first {
            self.scan_first = false;
            self.next_scan = Due::after(&*self.clock, self.settings.interface_interval)?;
            if let Err(error) = self.scan(observe) {
                observe(Event::Failed {
                    job: 0,
                    source: None,
                    error,
                });
            }
            return Poll::Ready(Ok(()));
        }
        // Continuous host hints cannot hide provider refresh or helper work.
        // Keep the due scan owned while those classes get their next turn.
        if scan_due {
            cx.waker().wake_by_ref();
        }
        #[cfg(feature = "reversal")]
        if let Some(reversal) = &mut self.reversal
            && reversal.try_start_observer(observe)
        {
            return Poll::Ready(Ok(()));
        }
        for i in 0..self.clients.len() {
            let source = self.clients[i].source;
            if self.clients[i].next_dns.is_some_and(|d| d.reached(now))
                && !self
                    .jobs
                    .iter()
                    .any(|j| matches!(j.job.kind,Kind::Dns{source:s,..}if s==source))
            {
                self.clients[i].next_dns =
                    Some(Due::after(&*self.clock, self.settings.dyndns_interval)?);
                if let Err(error) = self.dns(i) {
                    observe(Event::Failed {
                        job: 0,
                        source: Some(source),
                        error,
                    });
                }
                return Poll::Ready(Ok(()));
            }
        }
        for i in 0..self.clients.len() {
            if self.clients[i].next_mapping.is_some_and(|d| d.reached(now)) {
                let source = self.clients[i].source;
                self.clients[i].next_mapping =
                    Some(Due::after(&*self.clock, self.settings.mapping_interval)?);
                self.queue_mapping_discovery(source, observe)?;
                return Poll::Ready(Ok(()));
            }
        }
        for i in 0..self.leases.len() {
            let id = self.leases[i].id;
            if self.leases[i].next.reached(now)
                && !self
                    .jobs
                    .iter()
                    .any(|j| matches!(j.job.kind,Kind::Refresh{lease,..}if lease==id))
            {
                self.leases[i].next = Due::after(&*self.clock, self.settings.mapping_interval)?;
                if let Err(error) = self.refresh(i) {
                    observe(Event::Failed {
                        job: 0,
                        source: Some(self.leases[i].intent.source),
                        error,
                    });
                }
                return Poll::Ready(Ok(()));
            }
        }
        if let Some(settings) = &self.settings.active_stun
            && self.next_external.reached(now)
            && !self
                .jobs
                .iter()
                .any(|j| matches!(j.job.kind, Kind::External))
        {
            self.next_external = Due::after(&*self.clock, settings.interval)?;
            if let Err(error) = self.external(settings.clone()) {
                observe(Event::Failed {
                    job: 0,
                    source: None,
                    error,
                });
            }
            return Poll::Ready(Ok(()));
        }
        #[cfg(feature = "reversal")]
        if self.poll_reversal(cx, reversal::Turn::AfterJobs(now), observe) {
            return Poll::Ready(Ok(()));
        }
        Poll::Pending
    }
    /// Begin actual shutdown: retire original source ownership, cancel jobs,
    /// queue real deletes and physically stop children. No successful delete or
    /// wait is fabricated; caller keeps polling until pending iszero or hard cap.
    pub fn shutdown(&mut self, observe: &mut impl FnMut(Event)) -> Result<(), Failure> {
        self.stopping = true;
        self.network_changes = NetworkChanges::default();
        while let Some(source) = self.clients.last().map(|c| c.source) {
            self.source_stopped(source, observe)?;
        }
        #[cfg(feature = "reversal")]
        if let Some(reversal) = &mut self.reversal {
            reversal.supervisor.stop_all();
        }
        let mut i = 0;
        while i < self.jobs.len() {
            if matches!(self.jobs[i].job.kind, Kind::Delete { .. }) {
                i += 1;
            } else {
                let row = self.jobs.swap_remove(i).stop_io();
                self.job_failure(row, Fault::Cancelled.into(), observe)?;
            }
        }
        Ok(())
    }
    /// Clock/port failure emergency physical stop. It starts no replacement
    /// network cleanup when the clock cannot authorize an original operation.
    pub fn abort(&mut self, observe: &mut impl FnMut(Event)) {
        self.stopping = true;
        self.network_changes = NetworkChanges::default();
        #[cfg(feature = "reversal")]
        if let Some(reversal) = &mut self.reversal {
            reversal.supervisor.stop_all();
        }
        for cleanup in self.cleanup_queue.drain(..) {
            self.unresolved = self.unresolved.saturating_add(1);
            observe(Event::MappingUnknown {
                source: cleanup.intent.source,
                port: cleanup.intent.port,
            });
        }
        for row in self.jobs.drain(..).map(PendingJob::stop_io) {
            retire_reads(&row, observe);
            if let Kind::Delete {
                intent,
                origin,
                attempt,
            } = &row.kind
            {
                self.unresolved = self.unresolved.saturating_add(usize::from(observe_cleanup(
                    intent,
                    *origin,
                    attempt.removal(),
                    observe,
                )));
            }
            if let Kind::Add { intent: i, attempt } = row.kind
                && CleanupOrigin::from_add(attempt.outcome()).is_some()
            {
                self.unresolved = self.unresolved.saturating_add(1);
                observe(Event::MappingUnknown {
                    source: i.source,
                    port: i.port,
                });
            }
        }
        for lease in self.leases.drain(..) {
            self.unresolved = self.unresolved.saturating_add(1);
            observe(Event::MappingUnknown {
                source: lease.intent.source,
                port: lease.intent.port,
            });
        }
    }
}
