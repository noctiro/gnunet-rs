//! Source-bound TCP candidate-address discovery and actual 1200/1201 submission.
//! Candidates and local FIFO admission prove neither reachability nor validation.
#![doc = include_str!("addresses/README.md")]
use crate::{
    NetworkView, Pool,
    listeners::Listeners,
    network::{Snapshot, permits_address},
};
use gnunet_client_host::EndpointSource;
use gnunet_eddsa::EddsaPublicKey;
use gnunet_nat_client_host as nat;
use gnunet_native::interfaces::{self, InterfaceAddress};
use gnunet_service_runtime::{
    clock::{AbsoluteTime, Bounds, BoundsError, ClockSample, ClockSubscription, RuntimeClock},
    network::{InterfaceRefresh, InterfaceRefreshResult, IpFamilies, validate_portable_unicast},
    network_change::NetworkChanges,
};
use gnunet_tcp_communicator_core::registry::NativeAddress;
use gnunet_tcp_communicator_host::HostError;
use gnunet_types::Error as Fault;
use std::{
    fmt,
    future::Future,
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};

/// Fixed owner targets and refresh policy, independent of the signed-time store.
#[derive(Clone, Copy, Debug)]
pub struct Options {
    /// Original canonical absolute source deadline, never extended. MAX means
    /// no overall deadline for a healthy long-lived communicator.
    pub until: u64,
    /// Each explicit new registration's local send budget, within `until`.
    pub send_timeout: Duration,
    /// Period between complete real interface scans.
    pub scan_interval: Duration,
    /// Maximum age of a successful interface snapshot before its claims expire.
    pub freshness: Duration,
    /// Finite original retirement grace; queued removals still need Pool drain.
    pub retirement: Duration,
}

impl Options {
    /// Translate the canonical deadline once and check every derivative timer.
    fn deadline(
        self,
        at: Instant,
        sample: ClockSample,
        capacity_retry: Duration,
    ) -> Result<Option<Instant>, Failure> {
        let hard = if self.until == u64::MAX {
            None
        } else {
            Some(
                Bounds::at_sample(AbsoluteTime::from_micros(self.until), at, sample)
                    .map_err(|error| match error {
                        BoundsError::Deadline => Failure::Protocol(Fault::Deadline),
                        BoundsError::Overflow => Failure::Protocol(Fault::Overflow),
                        BoundsError::Clock(error) => Failure::Clock(error),
                    })?
                    .hard(),
            )
        };
        let latest = hard
            .unwrap_or(at)
            .checked_add(self.retirement)
            .ok_or(Fault::Overflow)?;
        for interval in [self.scan_interval, self.freshness, capacity_retry] {
            latest.checked_add(interval).ok_or(Fault::Overflow)?;
        }
        Ok(hard)
    }
}
/// Explicit bounds for native interface capture and address publication.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum original kernel-bound endpoints supplied by Listeners.
    pub bindings: usize,
    /// Maximum distinct candidate addresses, including pending removals.
    pub addresses: usize,
    /// Maximum simultaneous interface/listener/NAT allocation references.
    pub claims: usize,
    /// Complete native interface snapshot bounds.
    pub interfaces: interfaces::Limits,
    /// Original registration frame/write/address bounds.
    pub nat: nat::Limits,
    /// Retry alarm for temporary original TRANSPORT FIFO pressure.
    pub capacity_retry: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            bindings: 16,
            addresses: 128,
            claims: 512,
            interfaces: interfaces::Limits {
                nodes: 2048,
                addresses: 256,
                name_bytes: 256,
            },
            nat: nat::Limits::default(),
            capacity_retry: Duration::from_millis(100),
        }
    }
}
/// Actual original failure. No error authorizes a fabricated empty scan or ADD.
#[derive(Debug)]
pub enum Failure {
    /// Original local metadata/ownership/deadline refusal.
    Protocol(Fault),
    /// Actual canonical clock sample/subscription failure.
    Clock(Fault),
    /// Actual native interface enumeration or allocation failure.
    Interfaces(io::Error),
    /// Original NAT client/configuration/connection error.
    Nat(nat::Error),
    /// Original communicator FIFO failure, kept distinct from NAT/source loss.
    Transport(HostError),
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "TCP address owner: {self:?}")
    }
}
impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Interfaces(e) => Some(e),
            Self::Nat(e) => Some(e),
            Self::Transport(e) => Some(e),
            Self::Protocol(_) | Self::Clock(_) => None,
        }
    }
}
impl From<Fault> for Failure {
    fn from(e: Fault) -> Self {
        Self::Protocol(e)
    }
}
impl From<nat::Error> for Failure {
    fn from(e: nat::Error) -> Self {
        Self::Nat(e)
    }
}
/// One real diagnostic/submission observation, not a remote or durability ACK.
#[derive(Debug)]
#[expect(
    clippy::large_enum_variant,
    reason = "Original bounded NAT retirement metadata is transferred without allocating after physical close"
)]
pub enum Event<'id> {
    /// Actual NAT progress, retaining original session/epoch/write identity.
    Nat(nat::Progress<'id>),
    /// The actual Pool callback-source generation changed. Old FIFO address
    /// admissions retired with that MQ; listener/NAT claims and their original
    /// freshness targets remain. This is not a DEL or replacement ADD write.
    TransportRetired {
        /// Original retired physical source generation.
        generation: u64,
        /// New callback generation already allocated by actual source loss.
        next_generation: u64,
        /// Rows whose old local FIFO admission was retired.
        admitted: usize,
    },
    /// One original held reverse callback became available. It stays owned by
    /// the same Registration until its exact token is explicitly released.
    ReverseReady(ReverseNotification<'id>),
    /// Actual complete snapshot applied; zero candidates is not NAT success.
    Scanned {
        /// Number of unique wildcard candidates in that complete snapshot.
        candidates: usize,
    },
    /// The complete scan failed. Prior claims keep only their original freshness.
    ScanFailed(Failure),
    /// A canonical original ADD was accepted into the original Pool FIFO.
    AddQueued {
        /// Original source-local communicator identifier.
        id: u32,
        /// Actual candidate endpoint, not a validated remote route.
        address: SocketAddr,
    },
    /// Original DEL was accepted into the same Pool FIFO, not physically written.
    RemoveQueued {
        /// Exact old identifier; never a replacement address's identifier.
        id: u32,
    },
    /// The publication table was full; the original registration retains this candidate.
    NatAddressDeferred {
        /// Address that could not be admitted.
        address: SocketAddr,
    },
    /// A still-live deferred allocation became a local claim; publication follows separately.
    NatAddressResumed,
    /// Actual callback was consumed without granting a candidate (e.g. disabled v6).
    Ignored,
    /// Original failure, after fresh admissions stopped; continue polling cleanup.
    Failed(Failure),
    /// Actual original NAT MQ is closed and every original ADD has a queued DEL.
    /// The same Pool must still drive those immutable frames to write or loss.
    Closed,
    /// Grace expired: the owned Pool was physically dropped, leaving dirty epoch
    /// recovery to its original owner. No clean/quiescent receipt is fabricated.
    Aborted,
}
/// Actual admission of one original official NAT reverse write, not an ACK or
/// peer authentication. Only this owner's successful `Registration::reverse`
/// call can construct it. It cannot be cloned to submit another parent intent.
#[derive(Debug)]
pub struct ReverseWrite<'nat, 'pool> {
    parent: gnunet_tcp_communicator_core::registry::Instance<'pool>,
    peer: EddsaPublicKey,
    session: nat::Session<'nat>,
    epoch: nat::Epoch<'nat>,
    write: nat::WriteId<'nat>,
    admitted_at: u64,
    until: u64,
    local: SocketAddrV4,
    remote: SocketAddrV4,
}
impl<'nat, 'pool> ReverseWrite<'nat, 'pool> {
    /// Original same-Pool parent generation, not a new registry reservation.
    pub const fn parent(&self) -> gnunet_tcp_communicator_core::registry::Instance<'pool> {
        self.parent
    }
    /// Original expected signature-verified peer, still unverified by NAT.
    pub const fn peer(&self) -> EddsaPublicKey {
        self.peer
    }
    /// Original registration allocation.
    pub const fn session(&self) -> nat::Session<'nat> {
        self.session
    }
    /// Actual original attached MQ; replacements cannot acquire this write.
    pub const fn epoch(&self) -> nat::Epoch<'nat> {
        self.epoch
    }
    /// Actual admitted original write, used to match later native progress.
    pub const fn write(&self) -> nat::WriteId<'nat> {
        self.write
    }
    /// Same-clock sample immediately before actual local admission. No fallible
    /// sample after admission may lose the already admitted original write.
    pub const fn admitted_at(&self) -> u64 {
        self.admitted_at
    }
    /// Original finite write target, unchanged by polling or capacity retry.
    pub const fn until(&self) -> u64 {
        self.until
    }
    /// Official wildcard local IPv4 address and an actual bound listener port.
    pub const fn local(&self) -> SocketAddrV4 {
        self.local
    }
    /// Original remote IPv4 target; port zero denotes its requested reversal.
    pub const fn remote(&self) -> SocketAddrV4 {
        self.remote
    }
}
/// Sealed identity of one real held callback. A copy is diagnostic metadata,
/// never a connection, authenticated sender or right to release another frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReverseNotification<'id> {
    session: nat::Session<'id>,
    epoch: nat::Epoch<'id>,
    ordinal: u64,
    remote: SocketAddrV4,
}
impl<'id> ReverseNotification<'id> {
    fn new(
        session: nat::Session<'id>,
        epoch: nat::Epoch<'id>,
        ordinal: u64,
        remote: nat::ipc::RawAddress<'_>,
    ) -> Result<Self, Failure> {
        let Some(SocketAddr::V4(remote)) = remote.address().socket_addr() else {
            return Err(Fault::Malformed.into());
        };
        Ok(Self {
            session,
            epoch,
            ordinal,
            remote,
        })
    }
    /// Original registration allocation.
    pub const fn session(self) -> nat::Session<'id> {
        self.session
    }
    /// Original attached MQ source.
    pub const fn epoch(self) -> nat::Epoch<'id> {
        self.epoch
    }
    /// Original callback ordinal, checked again on explicit release.
    pub const fn ordinal(self) -> u64 {
        self.ordinal
    }
    /// Actual service-provided endpoint; it does not authenticate any peer.
    pub const fn remote(self) -> SocketAddrV4 {
        self.remote
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Origin<'id> {
    Listener,
    Interface,
    Nat(nat::Session<'id>, nat::Epoch<'id>, nat::AddressId<'id>),
}
struct Claim<'id> {
    origin: Origin<'id>,
    address: SocketAddr,
    hard: Option<Instant>,
}
struct Row {
    endpoint: NativeAddress,
    id: u32,
    network: u32,
    published: bool,
}

pub(crate) struct NatSource<'id> {
    pub(crate) instance: &'id nat::Instance,
    pub(crate) endpoint: EndpointSource,
}

struct ConfiguredNat<'id> {
    source: NatSource<'id>,
    registration: Option<nat::Registration<'id>>,
}

/// Exclusive wrapper of the original Pool and its address-ID namespace. The
/// caller continues real session/IPC work through `pool_mut`; no second queue,
/// Pool, connection or clock is manufactured. Adopt before any address ADD.
/// Listeners stay borrowed, so the advertised physical listening owner survives.
pub struct PublishedPool<'id, 'pool, 'listeners> {
    state: Box<State<'id, 'listeners>>,
    port: Option<Port<'pool>>,
}
enum Port<'pool> {
    Peers(Box<Pool<'pool>>),
    Retained(gnunet_tcp_communicator_host::Resources),
}
impl<'pool> Port<'pool> {
    fn transport_epoch(&self) -> u64 {
        match self {
            Self::Peers(pool) => pool.transport_epoch(),
            Self::Retained(original) => original.transport_epoch(),
        }
    }
    fn transport_online(&self) -> bool {
        match self {
            Self::Peers(pool) => pool.transport_online(),
            Self::Retained(original) => original.transport_online(),
        }
    }
    fn advertise(&mut self, id: u32, address: &[u8], network: u32) -> Result<(), HostError> {
        match self {
            Self::Peers(pool) => pool.advertise(id, address, network),
            Self::Retained(original) => original.advertise(id, address, network),
        }
    }
    fn withdraw(&mut self, id: u32) -> Result<(), HostError> {
        match self {
            Self::Peers(pool) => pool.withdraw(id),
            Self::Retained(original) => original.withdraw(id),
        }
    }
    fn owns_reversal(&self, reversal: &crate::Reversal<'pool>) -> Result<(), Fault> {
        match self {
            Self::Peers(pool) => pool.owns_reversal(reversal),
            Self::Retained(_) => Err(Fault::NotReady),
        }
    }
}
/// Equal counts alone can hide a replacement: a full table can still admit
/// a claim for an address for which another origin just created a row.
#[derive(Clone, Copy, Eq, PartialEq)]
struct AdmissionCheckpoint {
    claims: usize,
    rows: usize,
    last_row_id: u32,
}

struct State<'id, 'listeners> {
    transport_epoch: u64,
    listeners: &'listeners Listeners,
    clock: Arc<dyn RuntimeClock>,
    subscription: Option<Box<dyn ClockSubscription>>,
    revision: u64,
    options: Options,
    families: IpFamilies,
    limits: Limits,
    bindings: Vec<SocketAddr>,
    rows: Vec<Row>,
    claims: Vec<Claim<'id>>,
    desired: Vec<SocketAddr>,
    snapshot: Option<Snapshot>,
    next_id: u32,
    nat: Option<ConfiguredNat<'id>>,
    nat_blocked: Option<AdmissionCheckpoint>,
    pending_end: Option<nat::End<'id>>,
    pending_expired: Option<nat::WriteEnd<'id>>,
    hard: Option<Instant>,
    refresh: InterfaceRefresh,
    retry: Option<Instant>,
    cursor: usize,
    alarm: Pin<Box<Sleep>>,
    closing: bool,
    close_hard: Option<Instant>,
    close_error: Option<Failure>,
    terminal: bool,
    aborted: bool,
}
impl State<'_, '_> {
    fn network_view(&self) -> NetworkView<'_> {
        self.snapshot
            .as_ref()
            .map_or_else(NetworkView::unavailable, Snapshot::view)
    }
}
fn reserve<T>(n: usize) -> Result<Vec<T>, Fault> {
    let mut out = Vec::new();
    out.try_reserve_exact(n).map_err(|_| Fault::Capacity)?;
    Ok(out)
}
fn nat_candidate(address: SocketAddr, families: IpFamilies) -> Option<SocketAddr> {
    // An actual NAT IPv4 port-zero observation is the official reversal hint.
    // Test its original family before projecting mapped IPv6 to IPv4.
    if address.port() == 0 && address.is_ipv6() {
        return None;
    }
    candidate(address, families)
}
fn publication_bindings(
    listeners: &Listeners,
    families: IpFamilies,
    limit: usize,
) -> Result<Vec<SocketAddr>, Fault> {
    let mut bindings = reserve(limit.min(listeners.addresses().len()))?;
    for &address in listeners.addresses() {
        if address.port() == 0 || !permits_address(families, address) {
            return Err(Fault::InvalidInput);
        }
        if !bindings.contains(&address) {
            if bindings.len() == limit {
                return Err(Fault::Capacity);
            }
            bindings.push(address);
        }
    }
    if bindings.is_empty() && listeners.mode() != crate::settings::PeerMode::OutboundOnly {
        return Err(Fault::InvalidInput);
    }
    Ok(bindings)
}

fn candidate(address: SocketAddr, families: IpFamilies) -> Option<SocketAddr> {
    if !permits_address(families, address) {
        return None;
    }
    let address = NativeAddress::wire_socket(address);
    (!address.ip().is_unspecified() && validate_portable_unicast(address).is_ok())
        .then_some(address)
}
impl<'id, 'listeners> PublishedPool<'id, 'static, 'listeners> {
    pub(crate) fn resume_identity<'next>(
        self,
        setup: crate::Setup<'next, ()>,
    ) -> Result<PublishedPool<'id, 'next, 'listeners>, Failure> {
        let Self { state, port } = self;
        let Some(Port::Retained(services)) = port else {
            return Err(Fault::Conflict.into());
        };
        let pool = Pool::resume(
            crate::Setup {
                services,
                identity: setup.identity,
                scope: setup.scope,
                policy: setup.policy,
                ipc: setup.ipc,
                capacity: setup.capacity,
            },
            state.families,
        )
        .map_err(Failure::Transport)?
        .with_listeners(state.listeners);
        Ok(PublishedPool {
            state,
            port: Some(Port::Peers(Box::new(pool))),
        })
    }
}
impl<'id, 'pool, 'listeners> PublishedPool<'id, 'pool, 'listeners> {
    pub(crate) fn retain_identity_resources(
        mut self,
    ) -> Result<
        (
            PublishedPool<'id, 'static, 'listeners>,
            crate::epoch::Quiescent,
        ),
        gnunet_types::Rejected<Self>,
    > {
        let Some(Port::Peers(pool)) = self.port.take() else {
            return Err(gnunet_types::Rejected {
                reason: Fault::NotReady,
                value: self,
            });
        };
        match (*pool).into_resources() {
            Ok((resources, proof)) => {
                let Self { state, .. } = self;
                Ok((
                    PublishedPool {
                        state,
                        port: Some(Port::Retained(resources)),
                    },
                    proof,
                ))
            }
            Err(rejected) => {
                self.port = Some(Port::Peers(Box::new(rejected.value)));
                Err(gnunet_types::Rejected {
                    reason: rejected.reason,
                    value: self,
                })
            }
        }
    }
    /// Perform every fallible validation/reservation before taking the original
    /// Pool. Failure leaves `pool` untouched and performs no registration IO.
    /// The source must be the caller's actual NAT selector on the same process
    /// clock/Resolver. The pool's address namespace must not have prior ADDs.
    pub fn try_adopt(
        pool: &mut Option<Pool<'pool>>,
        listeners: &'listeners Listeners,
        instance: &'id nat::Instance,
        source: EndpointSource,
        clock: Arc<dyn RuntimeClock>,
        options: Options,
        limits: Limits,
    ) -> Result<Self, Failure> {
        let endpoint = source.snapshot().map_err(nat::Error::from)?;
        Self::try_adopt_with_nat(
            pool,
            listeners,
            Some(NatSource { instance, endpoint }),
            clock,
            options,
            limits,
        )
    }

    pub(crate) fn try_adopt_with_nat(
        pool: &mut Option<Pool<'pool>>,
        listeners: &'listeners Listeners,
        nat: Option<NatSource<'id>>,
        clock: Arc<dyn RuntimeClock>,
        options: Options,
        limits: Limits,
    ) -> Result<Self, Failure> {
        let original_pool = pool.as_ref().ok_or(Fault::InvalidInput)?;
        if limits.bindings == 0
            || limits.addresses == 0
            || limits.claims < limits.addresses
            || limits.capacity_retry.is_zero()
            || options.send_timeout.is_zero()
            || options.scan_interval.is_zero()
            || options.freshness < options.scan_interval
            || options.retirement.is_zero()
        {
            return Err(Fault::InvalidInput.into());
        }
        let families = original_pool.families();
        let at = Instant::now();
        if nat
            .as_ref()
            .is_some_and(|source| !Arc::ptr_eq(&clock, &source.endpoint.clock()))
        {
            return Err(Fault::InvalidInput.into());
        }
        let sample = clock.sample().map_err(Failure::Clock)?;
        let hard = options.deadline(at, sample, limits.capacity_retry)?;
        let refresh = InterfaceRefresh::new(limits.interfaces, at, options.scan_interval)
            .map_err(Failure::Interfaces)?;
        let bindings = publication_bindings(listeners, families, limits.bindings)?;
        if listeners.mode() == crate::settings::PeerMode::OutboundOnly && nat.is_some() {
            return Err(Fault::InvalidInput.into());
        }
        let mut rows = reserve(limits.addresses)?;
        let mut claims = reserve(limits.claims)?;
        let mut next_id = 0u32;
        for &bound in &bindings {
            if let Some(address) = candidate(bound, families)
                && !rows.iter().any(|r: &Row| r.endpoint.socket() == address)
            {
                if rows.len() == limits.addresses || claims.len() == limits.claims {
                    return Err(Fault::Capacity.into());
                }
                let endpoint = NativeAddress::new(address)?;
                next_id = next_id.checked_add(1).ok_or(Fault::Overflow)?;
                rows.push(Row {
                    endpoint,
                    id: next_id,
                    network: NetworkView::unavailable().observe(address).network,
                    published: false,
                });
                claims.push(Claim {
                    origin: Origin::Listener,
                    address,
                    hard,
                });
            }
        }
        let desired = reserve(limits.claims)?;
        let subscription = clock.subscribe().map_err(Failure::Clock)?;
        let nat = nat
            .map(|source| {
                let registration = Self::open_nat(&source, &bindings, options, limits)?;
                Ok::<_, Failure>(ConfiguredNat {
                    source,
                    registration: Some(registration),
                })
            })
            .transpose()?;
        if hard.is_some_and(|bound| Instant::now() >= bound) {
            return Err(Fault::Deadline.into());
        }
        let alarm = Box::pin(tokio::time::sleep_until(at));
        // All fallible work is complete. The exclusive native Pool moves once.
        let transport_epoch = original_pool.transport_epoch();
        let original = pool.take().map(|pool| pool.with_listeners(listeners));
        Ok(Self {
            port: original.map(|pool| Port::Peers(Box::new(pool))),
            state: Box::new(State {
                transport_epoch,
                listeners,
                clock,
                subscription: Some(subscription),
                revision: sample.revision,
                options,
                families,
                limits,
                bindings,
                rows,
                claims,
                desired,
                snapshot: None,
                next_id,
                nat,
                nat_blocked: None,
                pending_end: None,
                pending_expired: None,
                hard,
                refresh,
                retry: None,
                cursor: 0,
                alarm,
                closing: false,
                close_hard: None,
                close_error: None,
                terminal: false,
                aborted: false,
            }),
        })
    }
    fn open_nat(
        source: &NatSource<'id>,
        bindings: &[SocketAddr],
        options: Options,
        limits: Limits,
    ) -> Result<nat::Registration<'id>, Failure> {
        let profile = nat::native_profile()?;
        let bytes_len = bindings.iter().try_fold(0usize, |size, &address| {
            size.checked_add(nat::ipc::Address::from(address).encoded_len(profile)?)
                .ok_or(Fault::Overflow)
        })?;
        let mut bytes: Vec<u8> = reserve(bytes_len)?;
        bytes.resize(bytes_len, 0);
        let mut writer = nat::ipc::AddressWriter::new(&mut bytes, profile);
        for &address in bindings {
            writer.push(address.into())?;
        }
        let now = source
            .endpoint
            .clock()
            .sample()
            .map_err(Failure::Clock)?
            .now
            .as_micros();
        let send = u64::try_from(options.send_timeout.as_micros()).map_err(|_| Fault::Overflow)?;
        let send_until = now
            .checked_add(send)
            .ok_or(Fault::Overflow)?
            .min(options.until);
        Ok(nat::Registration::new(
            source.instance,
            source.endpoint.duplicate().map_err(nat::Error::from)?,
            nat::RegistrationRequest {
                flags: nat::ipc::ADDRESSES | nat::ipc::REVERSAL,
                protocol: 6,
                addresses: writer.addresses(),
                section: b"communicator-tcp",
            },
            nat::Profiles::same(profile),
            nat::Deadlines {
                send_until,
                first_input_until: None,
                until: options.until,
            },
            limits.nat,
        )?)
    }

    fn registration(&self) -> Option<&nat::Registration<'id>> {
        self.state.nat.as_ref()?.registration.as_ref()
    }

    fn registration_mut(&mut self) -> Option<&mut nat::Registration<'id>> {
        self.state.nat.as_mut()?.registration.as_mut()
    }

    fn take_registration(&mut self) -> Option<nat::Registration<'id>> {
        self.state.nat.as_mut()?.registration.take()
    }
    /// Original Pool only; the enclosing caller fairly drives its actual queues,
    /// session callbacks and retirement using the same original ClockPort.
    pub fn pool_mut(&mut self) -> Option<&mut Pool<'pool>> {
        match self.port.as_mut()? {
            Port::Peers(pool) => Some(pool.as_mut()),
            Port::Retained(_) => None,
        }
    }
    pub(crate) fn pool_with_network(&mut self) -> Option<(&mut Pool<'pool>, NetworkView<'_>)> {
        let Port::Peers(pool) = self.port.as_mut()? else {
            return None;
        };
        Some((pool.as_mut(), self.state.network_view()))
    }
    pub(crate) fn retained_input_idle(&self) -> bool {
        matches!(&self.port, Some(Port::Retained(original)) if original.input_idle())
    }
    /// Original still-borrowed physical listener owner.
    pub fn listeners(&self) -> &Listeners {
        self.state.listeners
    }
    /// Same actual clock/Resolver domain retained by the fixed endpoint selector.
    pub fn clock(&self) -> Arc<dyn RuntimeClock> {
        self.state.clock.clone()
    }
    fn guard_nat(&mut self, cx: &mut Context<'_>) -> Result<(), Failure> {
        // Return the retained original observation before admitting another
        // action; a getter must not overwrite or silently consume its result.
        if self.state.pending_end.is_some() || self.state.pending_expired.is_some() {
            return Err(Fault::WouldBlock.into());
        }
        let registration = self.registration_mut().ok_or(Fault::NotReady)?;
        match registration.poll_native_guard(cx, None) {
            Poll::Pending => Ok(()),
            Poll::Ready(nat::NativeRetirement::WriteExpired(write)) => {
                self.state.pending_expired = Some(write);
                cx.waker().wake_by_ref();
                Err(Fault::WouldBlock.into())
            }
            Poll::Ready(nat::NativeRetirement::Ended(end)) => {
                self.retire_nat_source(&end);
                self.state.pending_end = Some(end);
                cx.waker().wake_by_ref();
                Err(Fault::Closed.into())
            }
        }
    }
    /// Submit the original same-Pool IPv4/port-zero reversal intent through this
    /// owner's existing NAT Registration. Success is immutable local admission,
    /// not whole write, NAT acceptance or authenticated reversal completion.
    /// The caller retains its original CREATE/deadline until actual resolution.
    /// An owner without a configured NAT endpoint refuses new reversals.
    pub fn request_reversal(
        &mut self,
        cx: &mut Context<'_>,
        reversal: &crate::Reversal<'pool>,
        until: u64,
    ) -> Result<ReverseWrite<'id, 'pool>, Failure> {
        if self.state.nat.is_none() {
            return Err(Fault::Unavailable.into());
        }
        self.guard_nat(cx)?;
        if self.is_retiring() {
            return Err(Fault::Closed.into());
        }
        self.check_native()?;
        self.port
            .as_ref()
            .ok_or(Fault::Closed)?
            .owns_reversal(reversal)?;
        let local = self
            .state
            .bindings
            .iter()
            .find_map(|address| match address {
                SocketAddr::V4(address) => {
                    Some(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, address.port()))
                }
                SocketAddr::V6(_) => None,
            })
            .ok_or(Fault::Unavailable)?;
        let remote = SocketAddrV4::new(reversal.remote(), 0);
        let registration = self
            .state
            .nat
            .as_mut()
            .and_then(|nat| nat.registration.as_mut())
            .ok_or(Fault::NotReady)?;
        let epoch = registration.epoch().ok_or(Fault::NotReady)?;
        if !registration.is_current(epoch)
            || !matches!(
                registration.registered_submission(),
                nat::Submission::Written { .. }
            )
        {
            return Err(Fault::NotReady.into());
        }
        // Derive the ABI from the actual retained REGISTER, not a guessed
        // replacement profile or a newly opened NAT connection.
        let profile = match registration.registration()? {
            nat::ipc::Request::Register { addresses, .. } => {
                addresses.iter().next().ok_or(Fault::NotReady)?.profile()
            }
            _ => return Err(Fault::Conflict.into()),
        };
        let now = self
            .state
            .clock
            .sample()
            .map_err(Failure::Clock)?
            .now
            .as_micros();
        if until == u64::MAX
            || until <= now
            || until > self.state.options.until
            || self.state.hard.is_some_and(|hard| Instant::now() >= hard)
        {
            return Err(Fault::Deadline.into());
        }
        let mut local_bytes = [0; 16];
        let mut remote_bytes = [0; 16];
        nat::ipc::Address::from(SocketAddr::V4(local)).encode(profile, &mut local_bytes)?;
        nat::ipc::Address::from(SocketAddr::V4(remote)).encode(profile, &mut remote_bytes)?;
        let local_raw = nat::ipc::RawAddress::decode(&local_bytes, profile)?;
        let remote_raw = nat::ipc::RawAddress::decode(&remote_bytes, profile)?;
        let write = registration.reverse(local_raw, remote_raw, until)?;
        // All fallible preparation preceded the actual admission. Keep this
        // exact write even if clock/backend health changes immediately after it.
        Ok(ReverseWrite {
            parent: reversal.id(),
            peer: reversal.peer(),
            session: registration.session(),
            epoch,
            write,
            admitted_at: now,
            until,
            local,
            remote,
        })
    }
    fn check_reverse_write(&self, original: &ReverseWrite<'id, 'pool>) -> Result<(), Failure> {
        let registration = self.registration().ok_or(Fault::Stale)?;
        if registration.session() != original.session || !registration.is_current(original.epoch) {
            return Err(Fault::Stale.into());
        }
        Ok(())
    }
    /// Inspect only the retained original pending write. Completed writes are
    /// reported by actual `Event::Nat(Written)` and are not retained indefinitely.
    pub fn reversal_submission(
        &self,
        original: &ReverseWrite<'id, 'pool>,
    ) -> Result<nat::Submission, Failure> {
        self.check_reverse_write(original)?;
        Ok(self
            .registration()
            .ok_or(Fault::Stale)?
            .submission(original.write)?)
    }
    /// Remove only a genuinely zero-exposure original write. None means no
    /// cancellation was performed: its actual Written/WriteExpired/End facts
    /// remain authoritative. A partial/finished write never closes the shared
    /// NAT source merely because one peer's request was canceled.
    pub fn cancel_unexposed_reverse(
        &mut self,
        cx: &mut Context<'_>,
        original: &ReverseWrite<'id, 'pool>,
    ) -> Result<Option<nat::WriteEnd<'id>>, Failure> {
        self.guard_nat(cx)?;
        self.check_reverse_write(original)?;
        let registration = self.registration_mut().ok_or(Fault::Stale)?;
        match registration.submission(original.write) {
            Ok(nat::Submission::Unsent) => {}
            Ok(_) | Err(nat::Error::Protocol(Fault::Stale)) => return Ok(None),
            Err(error) => return Err(error.into()),
        }
        match registration.cancel_write(original.write)? {
            nat::Cancel::Unsent(write) => Ok(Some(write)),
            nat::Cancel::SessionClosed(end) => {
                // This proof can only name a Reverse command, never REGISTER.
                // Preserve any actual unexpected retirement instead of losing
                // the original End or pretending the write was unexposed.
                self.retire_nat_claims();
                drop(self.take_registration());
                self.state.pending_end = Some(end);
                Err(Fault::OutcomeUnknown.into())
            }
        }
    }
    fn current_reverse(&self) -> Result<Option<ReverseNotification<'id>>, Failure> {
        let Some(registration) = self.registration() else {
            return Ok(None);
        };
        let Some(notification) = registration.notification()? else {
            return Ok(None);
        };
        if !registration.is_current(notification.epoch) {
            return Err(Fault::Stale.into());
        }
        match notification.response {
            nat::ipc::Response::Reverse { remote } => ReverseNotification::new(
                notification.session,
                notification.epoch,
                notification.ordinal,
                remote,
            )
            .map(Some),
            nat::ipc::Response::AddressChange { .. } => Ok(None),
        }
    }
    /// View the original held callback after its native deadline guard. This
    /// performs no new read/clock sample and does not release the callback.
    pub fn reverse_notification(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Result<Option<ReverseNotification<'id>>, Failure> {
        if self.state.nat.is_none() {
            return Ok(None);
        }
        self.guard_nat(cx)?;
        if self.is_retiring() {
            return Err(Fault::Closed.into());
        }
        self.current_reverse()
    }
    /// Borrow the complete original held callback, including untouched producer
    /// sockaddr bytes, only for this exact sealed session/epoch/ordinal view.
    /// This inspection provides no source-liveness or authentication receipt.
    pub fn reverse_frame(
        &self,
        original: &ReverseNotification<'id>,
    ) -> Result<nat::Notification<'_, 'id>, Failure> {
        if self.current_reverse()? != Some(*original) {
            return Err(Fault::Stale.into());
        }
        self.registration()
            .ok_or(Fault::Stale)?
            .notification()?
            .ok_or_else(|| Fault::Stale.into())
    }
    /// Release only this same original held Reverse callback after its actual
    /// consumer admitted/refused the connectback intent. Source retirement keeps
    /// the unreleased full callback in its original End. An expired input guard
    /// closes the original MQ before this call may clear anything.
    pub fn release_reverse(&mut self, original: &ReverseNotification<'id>) -> Result<(), Failure> {
        if self.current_reverse()? != Some(*original) {
            return Err(Fault::Stale.into());
        }
        self.registration_mut()
            .ok_or(Fault::Stale)?
            .release_notification()?;
        Ok(())
    }
    /// Explicit new registration intent after the previous NAT source and all its
    /// original claims retired. It cannot extend the owner hard/absolute targets,
    /// retarget live configuration or replay a prior reverse/mapping mutation.
    pub fn restart_nat(&mut self) -> Result<(), Failure> {
        if self.state.nat.is_none() {
            return Err(Fault::Unavailable.into());
        }
        let result = self.restart_nat_inner();
        if result.is_err() && !matches!(&result, Err(Failure::Protocol(Fault::Conflict))) {
            self.begin_close();
        }
        result
    }
    fn restart_nat_inner(&mut self) -> Result<(), Failure> {
        if self.state.closing
            || self.registration().is_some()
            || self.state.pending_end.is_some()
            || self.state.pending_expired.is_some()
            || self
                .state
                .claims
                .iter()
                .any(|c| matches!(c.origin, Origin::Nat(..)))
            || self.state.rows.iter().any(|row| {
                !self
                    .state
                    .claims
                    .iter()
                    .any(|c| c.address == row.endpoint.socket())
            })
        {
            return Err(Fault::Conflict.into());
        }
        self.check_native()?;
        if self.state.options.until != u64::MAX
            && self
                .state
                .clock
                .sample()
                .map_err(Failure::Clock)?
                .now
                .as_micros()
                >= self.state.options.until
        {
            return Err(Fault::Deadline.into());
        }
        let configured = self.state.nat.as_ref().ok_or(Fault::Unavailable)?;
        let registration = Self::open_nat(
            &configured.source,
            &self.state.bindings,
            self.state.options,
            self.state.limits,
        )?;
        self.check_native()?;
        self.state
            .nat
            .as_mut()
            .ok_or(Fault::Unavailable)?
            .registration = Some(registration);
        Ok(())
    }
    fn check_native(&self) -> Result<(), Failure> {
        if self.state.hard.is_some_and(|bound| Instant::now() >= bound) {
            Err(Fault::Deadline.into())
        } else {
            Ok(())
        }
    }
    fn retire_nat_claims(&mut self) {
        self.state.nat_blocked = None;
        self.state
            .claims
            .retain(|c| !matches!(c.origin, Origin::Nat(..)));
    }
    fn retire_nat_source(&mut self, end: &nat::End<'id>) {
        self.retire_nat_claims();
        drop(self.take_registration());
        if matches!(
            &end.source.cause,
            nat::Cause::Clock(_) | nat::Cause::Error(nat::Error::Clock(_))
        ) {
            self.begin_close();
        }
    }
    /// Clock-free stop of fresh work and actual NAT MQ close. Original removals
    /// retain their exact FIFO intent until enqueue or this owner's forced drop.
    pub fn begin_close(&mut self) {
        if self.state.closing {
            return;
        }
        self.state.closing = true;
        self.state.subscription = None;
        self.state.refresh.close();
        self.state.snapshot = None;
        self.state.claims.clear();
        let now = Instant::now();
        let anchor = self.state.hard.map_or(now, |bound| now.min(bound));
        self.state.close_hard = anchor.checked_add(self.state.options.retirement);
        if self.state.close_hard.is_none() {
            self.state.close_hard = Some(now);
            self.state.close_error = Some(Fault::Overflow.into());
        }
        if let Some(mut registration) = self.take_registration() {
            self.state.pending_end = registration.close();
        }
        self.state.retry = None;
    }
    /// Physical abort of this original Pool/NAT MQ. No clean epoch receipt is
    /// produced; original queued/partial work is lost with its original owner.
    pub fn abort(&mut self) {
        self.begin_close();
        self.port = None;
        self.state.rows.clear();
        self.state.aborted = true;
    }
    /// Permanent gate for fresh accepts/CREATE/session admissions by the enclosing
    /// caller. Cleanup may still drive the same Pool without sampling a new clock.
    pub fn is_retiring(&self) -> bool {
        self.state.closing || self.state.aborted || self.port.is_none()
    }
    /// Whether all removals have been queued and NAT closed. This says nothing
    /// about the Pool's actual write/peer/drain/clean-epoch obligations.
    pub fn is_closed(&self) -> bool {
        self.state.terminal && !self.state.aborted
    }
    /// Transfer the exact same original Pool after address retirement. Any queued
    /// 1201 remains in that real FIFO and must still be driven to write or loss.
    /// This address-ID namespace must not be reused by another owner on this MQ.
    pub fn take_pool(&mut self) -> Result<Pool<'pool>, Fault> {
        if !self.is_closed()
            || self.state.pending_end.is_some()
            || self.state.pending_expired.is_some()
            || !self.state.rows.is_empty()
        {
            return Err(Fault::WouldBlock);
        }
        match self.port.take().ok_or(Fault::Closed)? {
            Port::Peers(pool) => Ok(*pool),
            Port::Retained(original) => {
                self.port = Some(Port::Retained(original));
                Err(Fault::NotReady)
            }
        }
    }
    fn network(&self, address: SocketAddr) -> u32 {
        self.state.network_view().observe(address).network
    }
    fn new_row(&mut self, address: SocketAddr) -> Result<(), Fault> {
        if self
            .state
            .rows
            .iter()
            .any(|r| r.endpoint.socket() == address)
        {
            return Ok(());
        }
        if self.state.rows.len() == self.state.limits.addresses {
            return Err(Fault::Capacity);
        }
        let id = self.state.next_id.checked_add(1).ok_or(Fault::Overflow)?;
        let endpoint = NativeAddress::new(address)?;
        let network = self.network(address);
        self.state.rows.push(Row {
            endpoint,
            id,
            network,
            published: false,
        });
        self.state.next_id = id;
        Ok(())
    }
    fn install_capture(
        &mut self,
        started_at: Instant,
        rows: Vec<InterfaceAddress>,
    ) -> Result<usize, Failure> {
        self.check_native()?;
        if self.state.options.until != u64::MAX {
            let sampled = self.state.clock.sample().map_err(Failure::Clock)?;
            self.check_native()?;
            if sampled.now.as_micros() >= self.state.options.until {
                return Err(Fault::Deadline.into());
            }
        }
        let candidates = self.prepare_interface_candidates(&rows);
        let fresh = started_at
            .checked_add(self.state.options.freshness)
            .ok_or(Fault::Overflow)?;
        let fresh = self.state.hard.map_or(fresh, |bound| fresh.min(bound));
        if Instant::now() >= fresh {
            return Err(Fault::Deadline.into());
        }
        self.state.snapshot = Some(Snapshot::new(rows, fresh));
        candidates?;
        self.state.claims.retain(|c| c.origin != Origin::Interface);
        for i in 0..self.state.desired.len() {
            let address = self.state.desired[i];
            self.new_row(address)?;
            self.state.claims.push(Claim {
                origin: Origin::Interface,
                address,
                hard: Some(fresh),
            });
        }
        let view = self
            .state
            .snapshot
            .as_ref()
            .map_or_else(NetworkView::unavailable, Snapshot::view);
        for row in self.state.rows.iter_mut().filter(|row| !row.published) {
            row.network = view.observe(row.endpoint.socket()).network;
        }
        Ok(self.state.desired.len())
    }

    fn prepare_interface_candidates(&mut self, rows: &[InterfaceAddress]) -> Result<(), Fault> {
        self.state.desired.clear();
        if self.state.bindings.is_empty() {
            return Ok(());
        }
        for row in rows {
            for bound in &self.state.bindings {
                // Only wildcard listeners obtain publication claims from snapshots.
                if !bound.ip().is_unspecified() {
                    continue;
                }
                if let Some(address) = row.source_for_listener(*bound)
                    && let Some(address) = candidate(address, self.state.families)
                    && !self.state.desired.contains(&address)
                {
                    if self.state.desired.len() == self.state.limits.claims {
                        return Err(Fault::Capacity);
                    }
                    self.state.desired.push(address);
                }
            }
        }
        let others = self
            .state
            .claims
            .iter()
            .filter(|c| c.origin != Origin::Interface)
            .count();
        let new_rows = self
            .state
            .desired
            .iter()
            .filter(|a| !self.state.rows.iter().any(|r| r.endpoint.socket() == **a))
            .count();
        if others
            .checked_add(self.state.desired.len())
            .is_none_or(|n| n > self.state.limits.claims)
            || self
                .state
                .rows
                .len()
                .checked_add(new_rows)
                .is_none_or(|n| n > self.state.limits.addresses)
            || u32::try_from(new_rows)
                .ok()
                .and_then(|n| self.state.next_id.checked_add(n))
                .is_none()
        {
            return Err(Fault::Capacity);
        }
        // Preflight formatting before replacing any old snapshot claims.
        for &address in &self.state.desired {
            NativeAddress::new(address)?;
        }
        Ok(())
    }
    fn notification(
        &mut self,
        session: nat::Session<'id>,
        epoch: nat::Epoch<'id>,
        ordinal: u64,
    ) -> Result<Event<'id>, Failure> {
        let registration = self.registration().ok_or(Fault::Closed)?;
        let observation = registration.notification()?.ok_or(Fault::Stale)?;
        if (observation.session, observation.epoch, observation.ordinal)
            != (session, epoch, ordinal)
            || !registration.is_current(epoch)
        {
            return Err(Fault::StaleGeneration.into());
        }
        let (add_remove, address) = match observation.response {
            nat::ipc::Response::AddressChange {
                add_remove,
                address,
                ..
            } => (add_remove, address),
            nat::ipc::Response::Reverse { remote } => {
                return Ok(Event::ReverseReady(ReverseNotification::new(
                    session, epoch, ordinal, remote,
                )?));
            }
        };
        let id = observation.address_id.ok_or(Fault::Stale)?;
        let origin = Origin::Nat(session, epoch, id);
        let native = address.address().socket_addr().ok_or(Fault::Malformed)?;
        let mut event = Event::Nat(nat::Progress::Notification {
            session,
            epoch,
            ordinal,
        });
        if add_remove != 1 {
            self.state.claims.retain(|c| c.origin != origin);
        } else if let Some(address) = nat_candidate(native, self.state.families)
            && !self.state.claims.iter().any(|c| c.origin == origin)
        {
            if self.can_claim(address) {
                self.add_nat_claim(origin, address)?;
            } else {
                // The registration owns the allocation; free its RX cursor for later DELs.
                let checkpoint = self.admission_checkpoint();
                self.state.nat_blocked.get_or_insert(checkpoint);
                event = Event::NatAddressDeferred { address };
            }
        }
        self.registration_mut()
            .ok_or(Fault::Closed)?
            .release_notification()?;
        Ok(event)
    }
    fn admission_checkpoint(&self) -> AdmissionCheckpoint {
        AdmissionCheckpoint {
            claims: self.state.claims.len(),
            rows: self.state.rows.len(),
            last_row_id: self.state.next_id,
        }
    }
    fn can_claim(&self, address: SocketAddr) -> bool {
        self.state.claims.len() < self.state.limits.claims
            && (self.state.rows.len() < self.state.limits.addresses
                || self
                    .state
                    .rows
                    .iter()
                    .any(|row| row.endpoint.socket() == address))
    }
    fn add_nat_claim(&mut self, origin: Origin<'id>, address: SocketAddr) -> Result<(), Fault> {
        self.new_row(address)?;
        self.state.claims.push(Claim {
            origin,
            address,
            hard: self.state.hard,
        });
        Ok(())
    }
    /// Only revisit overflow after claim capacity or address rows change. Use the live registration
    /// inventory so neither DEL nor source loss can leave a stale pending candidate.
    fn resume_nat_claim(&mut self) -> Result<bool, Failure> {
        let checkpoint = self.admission_checkpoint();
        if self.state.closing || self.state.nat_blocked.is_none_or(|seen| seen == checkpoint) {
            return Ok(false);
        }
        let registration = self.registration().ok_or(Fault::Stale)?;
        let mut blocked = false;
        let mut next = None;
        for entry in registration.addresses() {
            let origin = Origin::Nat(registration.session(), entry.epoch(), entry.id());
            if self.state.claims.iter().any(|claim| claim.origin == origin) {
                continue;
            }
            let Some(address) = nat_candidate(
                entry
                    .address()?
                    .address()
                    .socket_addr()
                    .ok_or(Fault::Malformed)?,
                self.state.families,
            ) else {
                continue;
            };
            if self.can_claim(address) {
                next = Some((origin, address));
                break;
            }
            blocked = true;
        }
        if let Some((origin, address)) = next {
            self.add_nat_claim(origin, address)?;
            // More than one slot can open after a complete interface scan. Keep
            // the remaining inventory eligible for the next bounded turn.
            self.state.nat_blocked = Some(checkpoint);
            return Ok(true);
        }
        self.state.nat_blocked = blocked.then_some(checkpoint);
        Ok(false)
    }
    fn alarm(&mut self, cx: &mut Context<'_>) {
        let lifetime = if self.state.closing {
            self.state.close_hard
        } else {
            self.state.hard
        };
        let at = lifetime
            .into_iter()
            .chain(self.state.refresh.next())
            .chain(self.state.retry)
            .chain(self.state.claims.iter().filter_map(|claim| claim.hard))
            .min();
        let Some(at) = at else {
            // An in-flight scan has its own completion wake.
            return;
        };
        self.state.alarm.as_mut().reset(at);
        if self.state.alarm.as_mut().poll(cx).is_ready() {
            cx.waker().wake_by_ref();
        }
    }
    fn defer_retry(&mut self) -> Option<Event<'id>> {
        match Instant::now().checked_add(self.state.limits.capacity_retry) {
            Some(at) => {
                self.state.retry = Some(at);
                None
            }
            None => {
                self.begin_close();
                Some(Event::Failed(Fault::Overflow.into()))
            }
        }
    }
    fn publish(&mut self) -> Result<Option<Event<'id>>, Failure> {
        if self.resume_nat_claim()? {
            return Ok(Some(Event::NatAddressResumed));
        }
        // Remove old unsupported claims before offering any new ADD. Aggregated
        // references keep one shared address live across interface/NAT turnover.
        if let Some(i) = self.state.rows.iter().position(|r| {
            !self
                .state
                .claims
                .iter()
                .any(|c| c.address == r.endpoint.socket())
        }) {
            if !self.state.rows[i].published {
                self.state.rows.remove(i);
                return Ok(Some(Event::Ignored));
            }
            let id = self.state.rows[i].id;
            self.port
                .as_mut()
                .ok_or(Fault::Closed)?
                .withdraw(id)
                .map_err(Failure::Transport)?;
            self.state.rows.remove(i);
            return Ok(Some(Event::RemoveQueued { id }));
        }
        if !self.state.closing
            && self.port.as_ref().is_some_and(Port::transport_online)
            && let Some(i) = self.state.rows.iter().position(|r| !r.published)
        {
            let row = &self.state.rows[i];
            self.port
                .as_mut()
                .ok_or(Fault::Closed)?
                .advertise(row.id, row.endpoint.as_bytes(), row.network)
                .map_err(Failure::Transport)?;
            self.state.rows[i].published = true;
            return Ok(Some(Event::AddQueued {
                id: self.state.rows[i].id,
                address: self.state.rows[i].endpoint.socket(),
            }));
        }
        Ok(None)
    }
    fn nat_progress(&mut self, progress: nat::Progress<'id>) -> Event<'id> {
        match progress {
            nat::Progress::Ended(end) => {
                self.retire_nat_source(&end);
                Event::Nat(nat::Progress::Ended(end))
            }
            nat::Progress::Notification {
                session,
                epoch,
                ordinal,
            } => match self.notification(session, epoch, ordinal) {
                Ok(event) => event,
                Err(error) => {
                    self.begin_close();
                    Event::Failed(error)
                }
            },
            progress => Event::Nat(progress),
        }
    }
    fn poll_nat(&mut self, cx: &mut Context<'_>) -> Option<Event<'id>> {
        if self.state.closing {
            return None;
        }
        match self.registration_mut()?.poll(cx, None) {
            Poll::Ready(Ok(progress)) => Some(self.nat_progress(progress)),
            Poll::Ready(Err(e)) => {
                self.begin_close();
                Some(Event::Failed(Failure::Nat(e)))
            }
            Poll::Pending => None,
        }
    }
    fn poll_publication(&mut self, retry_ready: bool) -> Option<Event<'id>> {
        if !retry_ready {
            return None;
        }
        match self.publish() {
            Ok(event) => event,
            Err(Failure::Transport(HostError::Core(
                Fault::Capacity | Fault::WouldBlock | Fault::NotReady,
            ))) => self.defer_retry(),
            Err(e) => {
                self.begin_close();
                self.port = None;
                self.state.rows.clear();
                self.state.aborted = true;
                Some(Event::Failed(e))
            }
        }
    }
    fn scan_event(
        &mut self,
        cx: &mut Context<'_>,
        changes: &mut NetworkChanges,
    ) -> Option<Event<'id>> {
        if self.state.closing {
            return None;
        }
        if changes.poll_changed(cx).is_ready() {
            self.state.snapshot = None;
            self.state.refresh.request_refresh();
        }
        if let Some(at) = self.state.refresh.next() {
            if Instant::now() < at {
                return None;
            }
            if let Err(error) = self.check_native() {
                self.begin_close();
                return Some(Event::Failed(error));
            }
        }
        let result = match self.state.refresh.poll(cx) {
            Poll::Pending | Poll::Ready(Ok(InterfaceRefreshResult::Superseded)) => return None,
            Poll::Ready(Ok(InterfaceRefreshResult::Captured { started_at, rows })) => {
                self.install_capture(started_at, rows)
            }
            Poll::Ready(Err(error)) => {
                self.state.snapshot = None;
                Err(Failure::Interfaces(error))
            }
        };
        Some(match result {
            Ok(candidates) => Event::Scanned { candidates },
            Err(e @ (Failure::Clock(_) | Failure::Protocol(Fault::Deadline | Fault::Overflow))) => {
                self.begin_close();
                Event::Failed(e)
            }
            Err(e) => Event::ScanFailed(e),
        })
    }
    fn retire_transport_publications(&mut self) -> Option<Event<'id>> {
        let next_generation = self.port.as_ref()?.transport_epoch();
        if next_generation == self.state.transport_epoch {
            return None;
        }
        let generation = core::mem::replace(&mut self.state.transport_epoch, next_generation);
        let mut admitted = 0;
        for row in &mut self.state.rows {
            admitted += usize::from(core::mem::take(&mut row.published));
        }
        // Only the old TRANSPORT FIFO retry retires. Address claims and their
        // original deadlines remain in effect for the replacement connection.
        self.state.retry = None;
        Some(Event::TransportRetired {
            generation,
            next_generation,
            admitted,
        })
    }

    fn check_publication_window(&mut self, cx: &mut Context<'_>) -> Result<(), Failure> {
        if self.state.closing {
            return Ok(());
        }
        let native_expired =
            |state: &State<'_, '_>| state.hard.is_some_and(|bound| Instant::now() >= bound);
        if !native_expired(&self.state) {
            let subscription = self.state.subscription.as_mut().ok_or(Fault::Closed)?;
            match subscription.poll_changed(cx, self.state.revision) {
                Poll::Ready(Err(error)) => return Err(Failure::Clock(error)),
                Poll::Ready(Ok(sample)) => self.state.revision = sample.revision,
                Poll::Pending => {}
            }
            let sample = self.state.clock.sample().map_err(Failure::Clock)?;
            self.state.revision = sample.revision;
            match subscription.poll_changed(cx, sample.revision) {
                Poll::Ready(Err(error)) => return Err(Failure::Clock(error)),
                Poll::Ready(Ok(_)) => cx.waker().wake_by_ref(),
                Poll::Pending => {}
            }
            let until = self.state.options.until;
            if !native_expired(&self.state) && (until == u64::MAX || sample.now.as_micros() < until)
            {
                return Ok(());
            }
        }
        self.begin_close();
        Ok(())
    }

    /// Poll a bounded turn. The caller also drives the one original Pool and its
    /// Resolver. Held callbacks and unsent address intents survive future drops.
    /// No new clock is needed for retiring already admitted address declarations.
    pub fn poll(&mut self, cx: &mut Context<'_>, changes: &mut NetworkChanges) -> Poll<Event<'id>> {
        if let Some(event) = self.retire_transport_publications() {
            cx.waker().wake_by_ref();
            return Poll::Ready(event);
        }
        if let Some(write) = self.state.pending_expired.take() {
            return Poll::Ready(Event::Nat(nat::Progress::WriteExpired(write)));
        }
        if let Some(end) = self.state.pending_end.take() {
            return Poll::Ready(Event::Nat(nat::Progress::Ended(end)));
        }
        if let Some(error) = self.state.close_error.take() {
            return Poll::Ready(Event::Failed(error));
        }
        if self.state.aborted {
            return Poll::Ready(Event::Aborted);
        }
        if self.state.terminal {
            return Poll::Ready(Event::Closed);
        }
        if !self.state.closing
            && let Some(registration) = self.registration_mut()
            && let Poll::Ready(retirement) = registration.poll_native_guard(cx, None)
        {
            cx.waker().wake_by_ref();
            return Poll::Ready(self.nat_progress(retirement.into()));
        }
        if let Err(error) = self.check_publication_window(cx) {
            self.begin_close();
            return Poll::Ready(Event::Failed(error));
        }
        if let Some(end) = self.state.pending_end.take() {
            return Poll::Ready(Event::Nat(nat::Progress::Ended(end)));
        }
        if self.state.closing && self.state.close_hard.is_some_and(|at| Instant::now() >= at) {
            self.abort();
            return Poll::Ready(Event::Aborted);
        }
        let now = Instant::now();
        self.state
            .claims
            .retain(|claim| claim.hard.is_none_or(|bound| now < bound));
        let retry_ready = self.state.retry.is_none_or(|at| now >= at);
        if retry_ready {
            self.state.retry = None;
        }
        if let Some(Port::Retained(original)) = &mut self.port {
            let now = match self.state.clock.sample() {
                Ok(sample) => sample.now.as_micros(),
                Err(error) => return Poll::Ready(Event::Failed(Failure::Clock(error))),
            };
            match original.poll(cx, now) {
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Event::Failed(Failure::Transport(error.cause)));
                }
                Poll::Ready(Ok(_)) => cx.waker().wake_by_ref(),
                Poll::Pending => {}
            }
        }
        // Each ready class receives its turn, even for a legitimately tiny
        // scan interval or continuous NAT traffic. Native deadlines were already
        // checked above and cannot be hidden by a ready scan/publication event.
        for offset in 0..3 {
            let part = (self.state.cursor + offset) % 3;
            let event = match part {
                0 => self.poll_nat(cx),
                1 => self.scan_event(cx, changes),
                _ => self.poll_publication(retry_ready),
            };
            if let Some(event) = event {
                self.state.cursor = (part + 1) % 3;
                cx.waker().wake_by_ref();
                return Poll::Ready(event);
            }
        }
        self.state.cursor = (self.state.cursor + 1) % 3;
        if self.state.closing && self.state.rows.is_empty() {
            self.state.terminal = true;
            return Poll::Ready(Event::Closed);
        }
        self.alarm(cx);
        Poll::Pending
    }
}
impl Drop for State<'_, '_> {
    fn drop(&mut self) {
        if let Some(registration) = self.nat.as_mut().and_then(|nat| nat.registration.as_mut()) {
            let _end = registration.close();
        }
    }
}
