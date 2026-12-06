use crate::own_publisher::Publisher;
use crate::peerstore::{self, Journal};
#[cfg(feature = "local-key")]
use crate::signing::LocalKeyCapability;
use crate::{
    sender_time::{self, AddressStamps},
    signing::Mode as SigningMode,
};
use gnunet_client_host::EndpointSource;
use gnunet_peerstore::Storage;
use gnunet_peerstore_host::{DEFAULT_MAINTENANCE_MICROS, embedded as peerstore_ipc};
use gnunet_pils::{Profile, client as pc};
use gnunet_pils_host::client as pils;
use gnunet_service_runtime::{
    accepted::{AcceptState, SocketEvent},
    clock::{ClockSubscription, Deadline, RuntimeClock},
    connection::Connection,
    credentials::UnixAccess,
    service::{Listener, PeerAddress, ServiceOptions},
};
use gnunet_transport::{Engine, PeerId, Times, own::PublicationBounds, signing::ValidationRequest};
use gnunet_transport_ipc_host::{
    NativeTurn, NativeWork, Server, Step, TurnProgress, clock::Clock, maintenance::Maintenance,
};
use gnunet_types::{Entropy, Error as ProtocolError};
use gnunet_wire::official::MAX_MESSAGE_SIZE;
use std::{
    future::{Future, poll_fn},
    io,
    num::{NonZeroU64, NonZeroUsize},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep, sleep_until};

pub(crate) type TransportTurn<'turn, 'key, 'id> =
    NativeTurn<'turn, crate::signing::Validation<'key, 'id>, Random, Journal>;

// TRANSPORT's PILS_FEED_ADDRESSES_DELAY in the pinned reference implementation.
const ADDRESS_FEED_DELAY: Duration = Duration::from_secs(3);
// Maximum wait between regular protocol maintenance opportunities under idle IO.
const MAINTENANCE_INTERVAL: Duration = Duration::from_millis(10);

// Keep external announcements observable even with a small local ADD quota.
const OBSERVED_ADDRESS_BYTES: usize = 4096;
const OBSERVED_ADDRESSES: usize = 64;

/// Actual original runtime failure; no accepted IPC input is replayed on error.
#[derive(Debug)]
pub enum Error {
    /// Native or filesystem capability error.
    Io(io::Error),
    /// Explicit protocol, clock, resource or durable-store error.
    Protocol(ProtocolError),
    /// Actual native PILS client error.
    Pils(pils::Error),
    /// Original managed-store stage, classification and native OS cause.
    Store(peerstore::JournalFailure),
    /// Failure in the original distance-vector observer or its native cleanup.
    DistanceVector(gnunet_transport_dv_bridge_host::Error),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            Self::Protocol(error) => Some(error),
            Self::Pils(error) => Some(error),
            Self::Store(error) => error.io.as_ref().map(|source| source as _),
            Self::DistanceVector(error) => Some(error),
        }
    }
}
impl From<ProtocolError> for Error {
    fn from(e: ProtocolError) -> Self {
        Self::Protocol(e)
    }
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<pils::Error> for Error {
    fn from(e: pils::Error) -> Self {
        Self::Pils(e)
    }
}

mod distance_vector;
#[cfg(test)]
mod identity_tests;
pub(crate) use distance_vector::Active as DvPorts;
/// Explicit current native ports and owned backend for local-capability mode.
#[cfg(feature = "local-key")]
pub struct LocalPorts {
    /// Canonical PILS endpoint/retained native attempt source.
    pub pils: EndpointSource,
    /// Caller-authorized existing IKM access, gated by actual PILS matching.
    pub capability: LocalKeyCapability,
    /// Same actual clock source carried by the endpoint/Resolver context.
    pub clock: Arc<dyn RuntimeClock>,
    /// Original fenced native public-peerstore backend.
    pub journal: Journal,
}
/// Explicit ports for standard asynchronous PILS signing; no local key access.
pub struct ServicePorts {
    /// Original PILS endpoint/retained attempt source.
    pub pils: EndpointSource,
    /// Same canonical clock as the endpoint and process Resolver context.
    pub clock: Arc<dyn RuntimeClock>,
    /// Original fenced native public-peerstore backend.
    pub journal: Journal,
}
/// Access to one configured endpoint, with independent TCP and Unix policies.
#[derive(Default)]
pub struct EndpointPolicy {
    /// Official service options, including the TCP address ACL.
    pub options: ServiceOptions,
    /// Explicit kernel Unix credential policy for the same endpoint.
    pub unix: UnixAccess,
}
/// Separate service policies on one physical process resource owner.
#[derive(Default)]
pub struct Policies {
    /// Official TRANSPORT endpoint policy.
    pub transport: EndpointPolicy,
    /// Official public PEERSTORE endpoint policy.
    pub peerstore: EndpointPolicy,
}
/// Bounded runtime resource policy, independent of official wire fields.
#[derive(Clone, Copy)]
pub struct Limits {
    /// Node-wide PILS identity derivation and HELLO verification policy.
    pub pils_profile: Profile,
    /// Independent verification policy for remote HELLO discovery hints.
    pub discovery_hello_profile: gnunet_hello::SignatureProfile,
    /// Pure transport capacities.
    pub transport: gnunet_transport::Limits,
    /// Maximum native TRANSPORT IPC owners.
    pub transport_clients: usize,
    /// Maximum pending bytes per transport IPC owner.
    pub transport_pending_bytes: usize,
    /// Maximum public peerstore IPC owners.
    pub peerstore_clients: usize,
    /// Bounded actual PILS traffic and native IO slice.
    pub pils: pils::Limits,
    /// Maximum records visited by one original discovery-source step.
    pub discovery_quantum: NonZeroUsize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            pils_profile: Profile::Reference029,
            discovery_hello_profile: gnunet_hello::SignatureProfile::Gnunet029,
            transport: Default::default(),
            transport_clients: 32,
            transport_pending_bytes: 1024 * 1024,
            peerstore_clients: 32,
            pils: Default::default(),
            discovery_quantum: NonZeroUsize::MIN,
        }
    }
}
impl Limits {
    fn observed_hello_limits(self, bounds: PublicationBounds) -> gnunet_pils::HelloLimits {
        gnunet_pils::HelloLimits {
            maximum_input_bytes: MAX_MESSAGE_SIZE,
            maximum_address_bytes: OBSERVED_ADDRESS_BYTES.max(bounds.address_bytes()),
            maximum_addresses: OBSERVED_ADDRESSES.max(self.transport.control_messages),
        }
    }
}

fn managed_quota(bounds: PublicationBounds) -> Result<peerstore::ManagedQuota, ProtocolError> {
    let records = bounds
        .address_records()
        .checked_add(1)
        .ok_or(ProtocolError::Capacity)?;
    let wire_bytes = bounds
        .total_own_record_bytes()?
        .checked_add(bounds.hello_record_bytes())
        .ok_or(ProtocolError::Capacity)?;
    peerstore::ManagedQuota::for_wire_bytes(records, wire_bytes)
}
/// Original actual progress, never a remote delivery claim.
#[must_use = "progress may own an original native PILS event"]
#[expect(
    clippy::large_enum_variant,
    reason = "Original bounded PILS results/loss reports return without a fallible allocation after physical retirement or response consumption"
)]
pub enum Progress<'a> {
    /// Transport activated a verified current local identity.
    Activated([u8; 32]),
    /// Original local signing authority was fenced before replacement.
    Retired,
    /// Real IO, clock, protocol or storage progress.
    Activity,
    /// Original complete ADD refused local quota; no wire ACK is invented.
    AddressRejected(gnunet_transport::addresses::AddressRejection),
    /// Original owned native PILS event, including its actual loss cause/report.
    Pils(pils::Progress<'a>),
    /// Original own-publication cause. Known storage outcomes are consumed
    /// before this observation is returned; it does not authorize replay.
    OwnPublicationNotice(Error),
    /// Original clients are closed and the final empty set, when required,
    /// reached its original PILS MQ as a local full write. No remote ACK exists.
    Drained {
        /// A fresh empty publication was locally written on the original epoch.
        local_empty_written: bool,
    },
    /// Caller permanently closed the runtime.
    Closed,
}
/// Cumulative concrete runtime observations.
#[derive(Clone, Copy, Debug, Default)]
pub struct Report {
    /// Verified local signing authorities activated.
    pub activations: u64,
    /// Original local signing authorities retired.
    pub retirements: u64,
    /// Actual PILS physical losses.
    pub pils_losses: u64,
    /// Local IKM/public-announcement mismatches; no key was used.
    #[cfg(feature = "local-key")]
    pub local_key_mismatches: u64,
    /// Original purpose35 snapshots successfully signed and locally admitted.
    pub validation_signatures: u64,
    /// Accepted TRANSPORT client sockets.
    pub transport_connections: u64,
    /// Accepted public peerstore sockets.
    pub peerstore_connections: u64,
    /// Actual public peerstore requests handled.
    pub peerstore_requests: u64,
    /// Actual journal commits.
    pub durable_commits: u64,
    /// Unexpected admitted PILS service operations explicitly canceled on close.
    pub canceled_pils_operations: u64,
    /// Original purpose35 requests admitted by the actual PILS client.
    pub service_signature_requests: u64,
    /// Original service failures or refused/retired signature completions.
    pub service_signature_failures: u64,
    /// Original service operations retained, including verified unadmitted results.
    pub pending_service_signatures: usize,
    /// Actual unsigned aggregate operations admitted on their original PILS MQ.
    pub address_publication_requests: u64,
    /// Actual original local FEED full writes; no remote application ACK exists.
    pub address_publication_writes: u64,
    /// Fresh current-resource effects after an observed settled-state mismatch.
    /// Reference029 address claims are not cryptographically authenticated by HELLO.
    pub address_reconciliations: u64,
    /// Original FEED operation canceled/retired with its owning transport epoch.
    pub address_publication_retirements: u64,
    /// Original aggregate operation still owned by PILS/native cursors.
    pub pending_address_publications: usize,
    /// Explicit bounded drains completed; repeated terminal polls count once.
    pub graceful_drains: u64,
    /// Complete original ADD requests visibly refused without dropping any MQ.
    pub address_rejections: u64,
}
#[derive(Clone, Copy)]
enum WorkLane {
    Transport,
    Peerstore,
    AcceptTransport,
    AcceptPeerstore,
    Maintain,
    Discover,
    Sign,
    PublishAddresses,
    PublishOwn,
}

impl WorkLane {
    const ORDER: [Self; 9] = [
        Self::Transport,
        Self::Peerstore,
        Self::AcceptTransport,
        Self::AcceptPeerstore,
        Self::Maintain,
        Self::Discover,
        Self::Sign,
        Self::PublishAddresses,
        Self::PublishOwn,
    ];
}

struct Actor<'a> {
    epoch: pc::Epoch<'a>,
    authority: Authority,
    server: Server,
    feed_delay: FeedDelay,
    maintenance: Maintenance,
}

struct NativeState {
    clients: usize,
    address_revision: u64,
}

impl Actor<'_> {
    fn native_state(&self) -> NativeState {
        NativeState {
            clients: self.server.engine().client_count(),
            address_revision: self.server.engine().address_set_revision(),
        }
    }

    fn observe_native(
        &mut self,
        before: NativeState,
        accepts: &mut AcceptState,
    ) -> Result<(), Error> {
        let current = self.native_state();
        if current.clients < before.clients {
            accepts.client_closed();
        }
        if current.address_revision != before.address_revision {
            self.feed_delay.changed()?;
        }
        Ok(())
    }
}

fn native_poll_result<T>(
    result: Poll<Result<T, Error>>,
    accounting: Result<(), Error>,
    journal: &Journal,
) -> Poll<Result<T, Error>> {
    // A native refusal may follow a real close or write. Account for both
    // before reaching here and preserve the original poll failure; the
    // journal still owns any independent deferred operation.
    if !matches!(&result, Poll::Ready(Err(_))) {
        if journal.has_deferred() {
            return Poll::Ready(Err(ProtocolError::OutcomeUnknown.into()));
        }
        accounting?;
    }
    result
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Authority {
    Active([u8; 32]),
    Withdrawing(OriginalOutput),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum OriginalOutput {
    Pending,
    Settled,
}

impl Authority {
    fn peer(self) -> Option<[u8; 32]> {
        match self {
            Self::Active(peer) => Some(peer),
            Self::Withdrawing(_) => None,
        }
    }
}

#[derive(Default)]
struct FeedDelay(Option<Pin<Box<Sleep>>>);

impl FeedDelay {
    fn changed(&mut self) -> Result<(), ProtocolError> {
        let deadline = Instant::now()
            .checked_add(ADDRESS_FEED_DELAY)
            .ok_or(ProtocolError::Overflow)?;
        if let Some(alarm) = &mut self.0 {
            alarm.as_mut().reset(deadline);
        } else {
            self.0 = Some(Box::pin(sleep_until(deadline)));
        }
        Ok(())
    }

    fn ready(&mut self, cx: &mut Context<'_>) -> bool {
        self.0.as_mut().is_none_or(|alarm| {
            Instant::now() >= alarm.deadline() || alarm.as_mut().poll(cx).is_ready()
        })
    }
}
#[cfg(test)]
#[tokio::test(flavor = "current_thread", start_paused = true)]
async fn feed_delay_restarts_from_the_last_effective_change() {
    let mut delay = FeedDelay::default();
    let mut cx = Context::from_waker(std::task::Waker::noop());
    assert!(delay.ready(&mut cx));
    assert_eq!(delay.changed(), Ok(()));
    assert!(!delay.ready(&mut cx));
    tokio::time::advance(Duration::from_secs(2)).await;
    assert_eq!(delay.changed(), Ok(()));
    tokio::time::advance(Duration::from_secs(1)).await;
    assert!(!delay.ready(&mut cx));
    tokio::time::advance(Duration::from_millis(1999)).await;
    assert!(!delay.ready(&mut cx));
    tokio::time::advance(Duration::from_millis(1)).await;
    assert!(delay.ready(&mut cx));
    assert!(delay.ready(&mut cx));
}

pub(crate) struct Random;
impl Entropy for Random {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), ProtocolError> {
        getrandom::fill(out).map_err(|_| ProtocolError::Entropy)
    }
}
struct PendingPublication<'a> {
    id: gnunet_transport::addresses::PublicationId,
    operation: pc::OperationId<'a>,
    epoch: pc::Epoch<'a>,
}
struct PendingSignature<'a> {
    request: ValidationRequest,
    operation: pc::OperationId<'a>,
    identity: pc::Identity<'a>,
    result: Option<(PeerId, [u8; 64])>,
}
struct Draining<'a> {
    feed_epoch: Option<pc::Epoch<'a>>,
    deadline: Deadline,
    completed: bool,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum AddressPublication {
    Held,
    Available,
    Owned,
}

/// Per-runtime instance owners for PILS and PEERSTORE protocol state.
#[derive(Default)]
pub struct Instances {
    pils: pc::Instance,
    peerstore: peerstore_ipc::Instance,
}

impl Instances {
    /// Create the independent protocol identities borrowed by one runtime.
    #[must_use]
    pub fn new() -> Self {
        Self {
            pils: pc::Instance::new(),
            peerstore: peerstore_ipc::Instance::new(),
        }
    }
}

/// Caller-driven native runtime. No service/backend/Resolver task is spawned.
/// Physical PILS epochs and actor identity are retained independently from keys.
pub struct Runtime<'a> {
    pils: pils::Client<'a>,
    signing: SigningMode,
    clock: Arc<dyn RuntimeClock>,
    transport_clock: Clock,
    subscription: Option<Box<dyn ClockSubscription>>,
    deadline: Option<Deadline>,
    actor: Option<Actor<'a>>,
    peerstore: peerstore_ipc::Server<'a>,
    notified_peerstore_sequence: u64,
    next_peerstore_expiry: u64,
    journal: Journal,
    own: Option<Publisher<'a>>,
    own_bounds: PublicationBounds,
    deferred: Option<peerstore::JournalTransaction>,
    limits: Limits,
    tr_policy: EndpointPolicy,
    ps_policy: EndpointPolicy,
    accept_state: AcceptState,
    tr_cursor: usize,
    ps_cursor: usize,
    actor_cursor: usize,
    address_stamps: AddressStamps,
    yield_due: bool,
    closed: bool,
    draining: Option<Draining<'a>>,
    revision: u64,
    report: Report,
    pending_pils_notice: Option<pils::Progress<'a>>,
    pending_own_notice: Option<Error>,
    signatures: Vec<PendingSignature<'a>>,
    publication: Option<PendingPublication<'a>>,
    publication_input: gnunet_hello::Workspace,
    publication_limits: gnunet_pils::HelloLimits,
    address_publication: AddressPublication,
    reset_publication: bool,
}
impl<'a> Runtime<'a> {
    /// Construct the explicit verified-local-key mode around existing native ports.
    /// The supplied Journal owns its original kernel writer fence throughout.
    #[cfg(feature = "local-key")]
    pub fn new_local(
        instances: &'a mut Instances,
        ports: LocalPorts,
        limits: Limits,
        policies: Policies,
    ) -> Result<Self, Error> {
        let LocalPorts {
            pils: source,
            capability,
            clock,
            journal,
        } = ports;
        Self::new(
            instances,
            ServicePorts {
                pils: source,
                clock,
                journal,
            },
            SigningMode::local(capability),
            limits,
            policies,
        )
    }
    /// Construct standard service-signing mode. Only the actual verified PILS
    /// announcement grants identity; no IKM file or local private key is read.
    pub fn new_service(
        instances: &'a mut Instances,
        ports: ServicePorts,
        limits: Limits,
        policies: Policies,
    ) -> Result<Self, Error> {
        Self::new(instances, ports, SigningMode::Service, limits, policies)
    }
    pub(super) fn new(
        instances: &'a mut Instances,
        ports: ServicePorts,
        signing: SigningMode,
        limits: Limits,
        policies: Policies,
    ) -> Result<Self, Error> {
        let ServicePorts {
            pils: source,
            clock,
            mut journal,
        } = ports;
        let Policies {
            transport: tr_policy,
            peerstore: ps_policy,
        } = policies;
        if !Arc::ptr_eq(&source.clock(), &clock) {
            return Err(ProtocolError::InvalidInput.into());
        }
        if journal.hello_profiles()
            != (peerstore::HelloProfiles {
                managed: limits.pils_profile.hello(),
                discovery: limits.discovery_hello_profile,
            })
        {
            return Err(ProtocolError::Conflict.into());
        }
        let own_bounds = PublicationBounds::for_transport(
            limits.transport,
            limits.pils.frame_bytes,
            MAX_MESSAGE_SIZE,
        )?;
        let publication_limits = limits.observed_hello_limits(own_bounds);
        journal.reserve_managed(managed_quota(own_bounds)?)?;
        let notified_peerstore_sequence = journal.sequence();
        let transport_clock = Clock::new(clock.clone())?;
        let subscription = clock.subscribe()?;
        let pils = pils::Client::new(
            &mut instances.pils,
            source,
            limits.pils_profile,
            limits.pils,
            publication_limits,
        )?;
        let peerstore =
            peerstore_ipc::Server::new(&mut instances.peerstore, limits.peerstore_clients)?;
        let mut signatures = Vec::new();
        signatures
            .try_reserve_exact(limits.transport.control_messages)
            .map_err(|_| ProtocolError::Capacity)?;
        Ok(Self {
            pils,
            signing,
            clock,
            transport_clock,
            subscription: Some(subscription),
            deadline: None,
            actor: None,
            peerstore,
            notified_peerstore_sequence,
            next_peerstore_expiry: 0,
            journal,
            own: None,
            own_bounds,
            deferred: None,
            limits,
            tr_policy,
            ps_policy,
            accept_state: Default::default(),
            tr_cursor: 0,
            ps_cursor: 0,
            actor_cursor: 0,
            address_stamps: AddressStamps::default(),
            yield_due: false,
            closed: false,
            draining: None,
            revision: 0,
            report: Default::default(),
            pending_pils_notice: None,
            pending_own_notice: None,
            signatures,
            publication: None,
            publication_input: gnunet_hello::Workspace::default(),
            publication_limits,
            address_publication: AddressPublication::Available,
            reset_publication: false,
        })
    }
    /// Snapshot actual observations without advancing any port.
    #[must_use]
    pub fn report(&self) -> Report {
        Report {
            peerstore_requests: self.peerstore.requests(),
            durable_commits: self.journal.commits(),
            pending_service_signatures: self.signatures.len(),
            pending_address_publications: usize::from(self.publication.is_some()),
            ..self.report
        }
    }
    /// Drain an original native PILS notice, also after a fatal permanent close.
    /// This grants no current key authority and performs no IO or subscription.
    pub fn take_pils_notice(&mut self) -> Option<pils::Progress<'a>> {
        self.pending_pils_notice.take()
    }
    /// Take the actual original own-publication refusal, including after close.
    pub fn take_own_notice(&mut self) -> Option<Error> {
        let cause = self
            .pending_own_notice
            .take()
            .or_else(|| self.own.as_mut().and_then(Publisher::take_error));
        let cause = cause.or_else(|| {
            self.deferred.as_mut().and_then(|original| {
                if matches!(
                    original.outcome(),
                    Some(gnunet_transport::own::CommitOutcome::Unknown(_)) | None
                ) {
                    None
                } else {
                    original.take_failure().map(Error::Store)
                }
            })
        });
        if self
            .own
            .as_ref()
            .is_some_and(|own| own.retired() && !own.has_error())
        {
            self.own = None;
        }
        cause
    }
    /// Original actual storage cause while an unknown transaction remains owned.
    pub fn storage_failure(&self) -> Option<&peerstore::JournalFailure> {
        self.deferred
            .as_ref()
            .and_then(peerstore::JournalTransaction::failure)
            .or_else(|| self.own.as_ref().and_then(Publisher::storage_failure))
    }
    /// Failed best-effort foreign-address cache writes.
    pub const fn foreign_address_cache_failures(&self) -> u64 {
        self.journal.cache_failures()
    }
    /// Current actually verified transport identity, absent while unready/offline.
    #[must_use]
    pub fn identity(&self) -> Option<[u8; 32]> {
        if self.dv_rotation_pending() {
            return None;
        }
        self.actor.as_ref().and_then(|actor| actor.authority.peer())
    }
    /// Exact latest verified PILS observation. This does not grant an active
    /// transport lease or authenticate the reference profile's address claims.
    pub fn announcement(&self) -> Option<&[u8]> {
        self.pils.announcement().map(pc::Announcement::frame)
    }

    pub(crate) fn hold_address_publication(&mut self) {
        self.address_publication = AddressPublication::Held;
    }

    pub(crate) fn start_address_publication(&mut self) {
        if self.address_publication == AddressPublication::Held {
            self.address_publication = AddressPublication::Available;
        }
    }

    /// Stop service admission and drop original service clients before draining
    /// a fresh empty publication. Original partial PILS frames retain their FIFO
    /// cursors. The timeout uses the canonical clock; cancellation of a waiting
    /// drive future preserves this owner. Losing the original PILS connection
    /// fails an owed FEED drain. Same-stream peer announcements are observations
    /// while the original publisher withdraws its managed records.
    ///
    /// Poll `drive` until `Progress::Drained`, then call `close`. The resulting
    /// local full write is not a PILS application ACK. `close` remains immediate
    /// permanent retirement and may explicitly abandon a pending drain.
    pub fn begin_shutdown(&mut self, timeout_micros: NonZeroU64) -> Result<(), Error> {
        if self.closed {
            return Err(ProtocolError::Closed.into());
        }
        if self.draining.is_some() {
            return Ok(());
        }
        if self.dv_attached() {
            return Err(ProtocolError::NotReady.into());
        }
        let now = self.clock.sample()?.now.as_micros();
        let end = now
            .checked_add(timeout_micros.get())
            .ok_or(ProtocolError::Overflow)?;
        // Deadline reserves MAX for FOREVER; a bounded shutdown cannot accept
        // that sentinel, even though checked_add itself did not overflow.
        if end == u64::MAX {
            return Err(ProtocolError::InvalidInput.into());
        }
        let feed_epoch = if self.address_publication == AddressPublication::Owned {
            let actor = self.actor.as_ref().ok_or(ProtocolError::NotReady)?;
            let current = self.pils.identity().ok_or(ProtocolError::Stale)?;
            if actor.epoch != current.epoch() {
                return Err(ProtocolError::Stale.into());
            }
            Some(actor.epoch)
        } else {
            None
        };
        let deadline = Deadline::at(
            self.clock.clone(),
            gnunet_types::AbsoluteTime::from_micros(end),
        )?;
        self.draining = Some(Draining {
            feed_epoch,
            deadline,
            completed: false,
        });
        let stopped = (|| {
            if let Some(own) = &mut self.own {
                own.begin_retirement();
            }
            if let Some(actor) = &mut self.actor {
                actor.maintenance.reset();
                actor.server.shutdown()?;
                if feed_epoch.is_some() {
                    // A new current-resource effect; an older partial original
                    // stays owned and completes before this FIFO successor.
                    actor.server.refresh_address_publication()?;
                }
            }
            self.peerstore.shutdown()?;
            self.cancel_signatures()
        })();
        if let Err(error) = stopped {
            let _closed = self.close();
            return Err(error);
        }
        Ok(())
    }
    fn drained(&mut self) -> Poll<Result<Progress<'a>, Error>> {
        let draining = self.draining.as_mut().ok_or(ProtocolError::NotReady)?;
        if !draining.completed {
            draining.completed = true;
            self.report.graceful_drains = self.report.graceful_drains.saturating_add(1);
        }
        let local_empty_written = draining.feed_epoch.is_some();
        if let Some(original) = self.pending_pils_notice.take() {
            return self.ready(Progress::Pils(original));
        }
        if let Some(original) = self.take_own_notice() {
            return self.ready(Progress::OwnPublicationNotice(original));
        }
        self.ready(Progress::Drained {
            local_empty_written,
        })
    }
    pub(crate) fn drain_completed(&self) -> bool {
        self.draining.as_ref().is_some_and(|drain| {
            drain.completed || (drain.feed_epoch.is_none() && self.own.is_none())
        })
    }
    fn retire(&mut self) -> Result<bool, Error> {
        if let Some(own) = &mut self.own {
            own.begin_retirement();
        }
        if let Some(mut old) = self.actor.take() {
            let clients = old.server.engine().client_count();
            if old.authority.peer().is_some() {
                self.report.retirements = self.report.retirements.saturating_add(1);
            }
            let retired = old.server.shutdown();
            if clients > 0 {
                self.accept_state.client_closed();
            }
            let cancelled = self.cancel_signatures();
            if self.address_publication == AddressPublication::Owned {
                self.reset_publication = true;
            }
            let publication = self.retire_publication();
            retired?;
            cancelled?;
            publication?;
            return Ok(true);
        }
        Ok(false)
    }

    fn dv_attached(&self) -> bool {
        self.actor
            .as_ref()
            .is_some_and(|actor| actor.server.dv_source_active())
    }

    /// An attached source keeps its original Server until its worker and
    /// native obligations have settled. Withdrawing authority keeps this fence
    /// set even if PILS announces the original peer again on the same MQ.
    pub(crate) fn dv_rotation_pending(&self) -> bool {
        let Some(actor) = self.actor.as_ref() else {
            return false;
        };
        actor.server.dv_source_active()
            && self.pils.identity().is_none_or(|identity| {
                identity.epoch() != actor.epoch
                    || actor.authority.peer().as_ref() != Some(identity.peer().as_bytes())
            })
    }

    fn reconcile(&mut self, now: u64) -> Result<Option<Progress<'a>>, Error> {
        #[cfg(not(feature = "local-key"))]
        let _ = now;
        let current = self.pils.identity();
        if self
            .actor
            .as_ref()
            .is_some_and(|a| current.is_none_or(|i| i.epoch() != a.epoch))
        {
            if self.dv_attached() {
                return Ok(Some(Progress::Activity));
            }
            self.retire()?;
            return Ok(Some(Progress::Retired));
        }
        if let (Some(actor), Some(identity)) = (&mut self.actor, current)
            && let Authority::Active(peer) = actor.authority
            && *identity.peer().as_bytes() != peer
        {
            // Fence the original authority on the first verified mismatch.
            // DV settlement may span several PILS announcements on this MQ;
            // they cannot let the original CORE, signing or publication skip
            // withdrawal. The next branch delays native reconciliation only.
            actor.authority = Authority::Withdrawing(OriginalOutput::Pending);
            actor.maintenance.reset();
            self.deadline = None;
            if let Some(own) = &mut self.own {
                own.begin_retirement();
            }
            self.report.retirements = self.report.retirements.saturating_add(1);
            self.cancel_signatures()?;
            return Ok(Some(Progress::Retired));
        }
        if self.dv_rotation_pending() {
            return Ok(Some(Progress::Activity));
        }
        #[cfg(feature = "local-key")]
        self.signing
            .refresh(&mut self.pils, now, &mut self.report.local_key_mismatches)?;
        if self
            .actor
            .as_ref()
            .is_none_or(|actor| actor.authority == Authority::Withdrawing(OriginalOutput::Settled))
            && self.own.is_none()
            && self.publication.is_none()
            && self.signing.retry_at(&self.pils).is_none()
            && let Some(identity) = self.pils.identity()
        {
            let peer = *identity.peer().as_bytes();
            let publisher = Publisher::new(identity, self.own_bounds)?;
            if let Some(actor) = &mut self.actor {
                actor.server.replace_local_peer(PeerId(peer))?;
                actor.authority = Authority::Active(peer);
                self.reconcile_addresses()?;
            } else {
                let mut engine = Engine::new(PeerId(peer), self.limits.transport)?;
                if self.reset_publication {
                    engine.refresh_address_publication()?;
                    self.reset_publication = false;
                }
                let server = Server::new(
                    engine,
                    self.limits.transport_clients,
                    self.limits.transport_pending_bytes,
                )?;
                self.actor = Some(Actor {
                    epoch: identity.epoch(),
                    authority: Authority::Active(peer),
                    server,
                    feed_delay: FeedDelay::default(),
                    maintenance: Maintenance::new(MAINTENANCE_INTERVAL)?,
                });
            }
            self.own = Some(publisher);
            self.deadline = None;
            self.report.activations = self.report.activations.saturating_add(1);
            return Ok(Some(Progress::Activated(peer)));
        }
        Ok(None)
    }
    fn cancel_signatures(&mut self) -> Result<(), Error> {
        let mut first = None;
        for pending in self.signatures.drain(..) {
            if pending.result.is_some() {
                continue;
            }
            match self.pils.cancel(pending.operation) {
                Ok(()) => {
                    self.report.canceled_pils_operations =
                        self.report.canceled_pils_operations.saturating_add(1)
                }
                Err(pils::Error::Protocol(ProtocolError::Stale)) => {}
                Err(error) => {
                    first.get_or_insert(error);
                }
            }
        }
        first.map_or(Ok(()), |e| Err(e.into()))
    }
    fn record_signature_result(&mut self) -> Result<(), Error> {
        let Some(pils::Progress::Inbound(pc::Inbound::Complete(completion))) =
            self.pending_pils_notice.as_ref()
        else {
            return Ok(());
        };
        let Some(index) = self
            .signatures
            .iter()
            .position(|p| p.operation == completion.operation())
        else {
            return Ok(());
        };
        match completion {
            pc::Completion::Signature {
                peer, signature, ..
            } => {
                let original = &mut self.signatures[index];
                if *peer != original.identity.peer() {
                    return Err(ProtocolError::Authentication.into());
                }
                original.result = Some((PeerId(*peer.as_bytes()), *signature.as_bytes()));
            }
            pc::Completion::Failed { .. } => {
                let original = self.signatures.remove(index);
                if let Some(actor) = &mut self.actor
                    && actor.server.validation_live(original.request.id())
                {
                    actor.server.cancel_validation(original.request.id())?;
                }
                self.report.service_signature_failures =
                    self.report.service_signature_failures.saturating_add(1);
            }
            _ => return Err(ProtocolError::Authentication.into()),
        }
        Ok(())
    }
    fn drive_signatures(&mut self, times: Times) -> Result<bool, Error> {
        let Some(actor) = &mut self.actor else {
            return Ok(false);
        };
        let Authority::Active(peer) = actor.authority else {
            return Ok(false);
        };
        if let Some(index) = self.signatures.iter().position(|p| {
            !actor.server.validation_live(p.request.id())
                || p.identity.epoch() != actor.epoch
                || *p.identity.peer().as_bytes() != peer
        }) {
            let original = self.signatures.remove(index);
            if original.result.is_none() {
                match self.pils.cancel(original.operation) {
                    Ok(()) => {
                        self.report.canceled_pils_operations =
                            self.report.canceled_pils_operations.saturating_add(1)
                    }
                    Err(pils::Error::Protocol(ProtocolError::Stale)) => {}
                    Err(error) => return Err(error.into()),
                }
            }
            return Ok(true);
        }
        if let Some(index) = self.signatures.iter().position(|p| p.result.is_some()) {
            let original = &self.signatures[index];
            let (peer, signature) = original.result.ok_or(ProtocolError::Stale)?;
            match actor
                .server
                .complete_validation_at(original.request.id(), peer, signature, times)
            {
                Ok(()) => {
                    self.signatures.remove(index);
                    self.report.validation_signatures =
                        self.report.validation_signatures.saturating_add(1);
                    return Ok(true);
                }
                Err(ProtocolError::Capacity | ProtocolError::WouldBlock) => return Ok(false),
                Err(ProtocolError::Stale) => {
                    let original = self.signatures.remove(index);
                    if actor.server.validation_live(original.request.id()) {
                        actor.server.cancel_validation(original.request.id())?;
                    }
                    self.report.service_signature_failures =
                        self.report.service_signature_failures.saturating_add(1);
                    return Ok(true);
                }
                Err(error) => return Err(error.into()),
            }
        }
        if !self.signing.uses_service()
            || self.signatures.len() == self.limits.transport.control_messages
        {
            return Ok(false);
        }
        let Some(request) = actor.server.validation_request().cloned() else {
            return Ok(false);
        };
        let identity = self.pils.identity().ok_or(ProtocolError::NotReady)?;
        if identity.epoch() != actor.epoch || request.signer().0 != *identity.peer().as_bytes() {
            return Err(ProtocolError::Authentication.into());
        }
        let operation = match self
            .pils
            .sign(request.region(), pc::KeyTarget::Exact(identity))
        {
            Ok(operation) => operation,
            Err(pils::Error::Protocol(ProtocolError::Capacity | ProtocolError::WouldBlock)) => {
                return Ok(false);
            }
            Err(error) => return Err(error.into()),
        };
        if let Err(error) = actor.server.claim_validation(request.id()) {
            let _cancelled = self.pils.cancel(operation);
            return Err(error.into());
        }
        self.signatures.push(PendingSignature {
            request,
            operation,
            identity,
            result: None,
        });
        self.report.service_signature_requests =
            self.report.service_signature_requests.saturating_add(1);
        Ok(true)
    }
    fn retire_publication(&mut self) -> Result<(), Error> {
        let Some(original) = self.publication.take() else {
            return Ok(());
        };
        match self.pils.cancel(original.operation) {
            Ok(()) => {}
            Err(pils::Error::Protocol(ProtocolError::Stale)) => {}
            Err(error) => return Err(error.into()),
        }
        self.report.address_publication_retirements = self
            .report
            .address_publication_retirements
            .saturating_add(1);
        Ok(())
    }
    fn record_publication_write(&mut self) -> Result<(), Error> {
        let Some(pils::Progress::Written(written)) = self.pending_pils_notice.as_ref() else {
            return Ok(());
        };
        if !self
            .publication
            .as_ref()
            .is_some_and(|p| p.operation == written.operation)
        {
            return Ok(());
        }
        let original = self.publication.take().ok_or(ProtocolError::Stale)?;
        if written.kind != pc::OperationKind::Feed {
            return Err(ProtocolError::Authentication.into());
        }
        if written.canceled {
            return Err(ProtocolError::Closed.into());
        }
        if let Some(actor) = &mut self.actor {
            if actor.epoch != original.epoch {
                return Err(ProtocolError::Stale.into());
            }
            actor.server.address_publication_written(&original.id)?;
            self.report.address_publication_writes =
                self.report.address_publication_writes.saturating_add(1);
        }
        Ok(())
    }
    fn reconcile_publication_observation(&mut self) -> Result<(), Error> {
        if matches!(
            &self.pending_pils_notice,
            Some(pils::Progress::Inbound(pc::Inbound::Identity { .. }))
        ) {
            self.reconcile_addresses()?;
        }
        Ok(())
    }
    fn reconcile_addresses(&mut self) -> Result<(), Error> {
        if self.address_publication != AddressPublication::Owned || self.publication.is_some() {
            return Ok(());
        }
        let Some(actor) = &mut self.actor else {
            return Ok(());
        };
        let Authority::Active(peer) = actor.authority else {
            return Ok(());
        };
        if actor.server.address_publication()?.is_some() {
            return Ok(());
        }
        let announcement = self.pils.announcement().ok_or(ProtocolError::NotReady)?;
        let hello = self
            .publication_input
            .parse_block(announcement.block(), self.publication_limits)
            .map_err(ProtocolError::from)?;
        if *hello.peer().as_bytes() != peer {
            return Err(ProtocolError::Authentication.into());
        }
        // FEED has no application ACK or expected-key field. A late prior
        // submission may be observed after reconnect; reconcile a fresh snapshot
        // of current resources instead of replaying the retired original body.
        if !actor.server.addresses_match(hello) {
            actor.server.refresh_address_publication()?;
            self.report.address_reconciliations =
                self.report.address_reconciliations.saturating_add(1);
        }
        Ok(())
    }
    fn drive_publication(&mut self, cx: &mut Context<'_>) -> Result<bool, Error> {
        if self.address_publication == AddressPublication::Held || self.publication.is_some() {
            return Ok(false);
        }
        let Some(actor) = &mut self.actor else {
            return Ok(false);
        };
        let Some(offered) = actor.server.address_publication()? else {
            return Ok(false);
        };
        if self.draining.is_none() && !actor.feed_delay.ready(cx) {
            return Ok(false);
        }
        let identity = self.pils.identity().ok_or(ProtocolError::NotReady)?;
        let admitted = match &self.draining {
            Some(drain) => drain.feed_epoch == Some(identity.epoch()),
            None => match actor.authority {
                Authority::Active(peer) => *identity.peer().as_bytes() == peer,
                Authority::Withdrawing(_) => return Ok(false),
            },
        };
        if identity.epoch() != actor.epoch || !admitted {
            return Err(ProtocolError::Authentication.into());
        }
        let id = offered.id().clone();
        let addresses = offered.addresses(self.publication_limits)?;
        let operation = match self.pils.feed_addresses(addresses) {
            Ok(operation) => operation,
            Err(pils::Error::Protocol(ProtocolError::Capacity | ProtocolError::WouldBlock)) => {
                return Ok(false);
            }
            Err(error) => return Err(error.into()),
        };
        if let Err(error) = actor.server.claim_address_publication(&id) {
            let _original = self.pils.cancel(operation);
            return Err(error.into());
        }
        self.publication = Some(PendingPublication {
            id,
            operation,
            epoch: identity.epoch(),
        });
        self.address_publication = AddressPublication::Owned;
        self.report.address_publication_requests =
            self.report.address_publication_requests.saturating_add(1);
        Ok(true)
    }
    fn record_own_completion(&mut self, now: u64) -> Result<(), Error> {
        if let Some(pils::Progress::Inbound(pc::Inbound::Complete(completion))) =
            &self.pending_pils_notice
            && let Some(own) = &mut self.own
        {
            own.observe(completion, &self.pils, now)?;
        }
        Ok(())
    }
    fn collect_own_notice(&mut self) {
        if self.pending_own_notice.is_none() {
            self.pending_own_notice = self.own.as_mut().and_then(Publisher::take_error);
        }
        if self
            .own
            .as_ref()
            .is_some_and(|own| own.retired() && !own.has_error())
        {
            self.own = None;
        }
    }
    fn drive_own(&mut self, now: u64, writable: bool) -> Result<bool, Error> {
        let Some(own) = &mut self.own else {
            return Ok(false);
        };
        let server = self.actor.as_ref().map(|actor| &actor.server);
        let result = own.advance(
            server,
            &mut self.pils,
            &mut self.journal,
            now,
            writable.then_some(&mut self.address_stamps),
        );
        self.collect_own_notice();
        let progressed = result?;
        if progressed {
            self.deadline = None;
        }
        Ok(progressed)
    }
    /// Whether the original managed transaction still quarantines fresh writes.
    pub fn own_storage_pending(&self) -> bool {
        self.own.as_ref().is_some_and(Publisher::storage_pending)
    }
    fn ready(&mut self, progress: Progress<'a>) -> Poll<Result<Progress<'a>, Error>> {
        self.yield_due = true;
        Poll::Ready(Ok(progress))
    }
    /// Drive one fair original operation. Dropped waiting futures retain cursors,
    /// clock/PILS attempts and fairness state; a new single-poll future can advance.
    pub async fn drive(
        &mut self,
        tr: &[Listener<'_>],
        ps: &[Listener<'_>],
        observe: &mut impl FnMut(SocketEvent),
    ) -> Result<Progress<'a>, Error> {
        poll_fn(|cx| self.poll_drive(cx, tr, ps, observe)).await
    }

    pub(crate) fn poll_drive(
        &mut self,
        cx: &mut Context<'_>,
        tr: &[Listener<'_>],
        ps: &[Listener<'_>],
        observe: &mut impl FnMut(SocketEvent),
    ) -> Poll<Result<Progress<'a>, Error>> {
        match self.poll_with_native(cx, tr, ps, observe, &mut |cx, turn| {
            turn.poll(cx)
                .map_ok(TurnProgress::Settled)
                .map_err(Error::from)
        }) {
            Poll::Ready(Err(error)) => {
                let _closed = self.close();
                Poll::Ready(Err(error))
            }
            other => other,
        }
    }

    fn notify_peerstore_commits(&mut self) -> Result<(), ProtocolError> {
        let committed = self.journal.sequence();
        if self.notified_peerstore_sequence != committed {
            for row in self
                .journal
                .committed_after(self.notified_peerstore_sequence)
            {
                self.peerstore.externally_committed(row.record)?;
            }
            self.notified_peerstore_sequence = committed;
        }
        Ok(())
    }

    /// Drive the runtime with a session-scoped observer. The foreground
    /// retains the original server on error so it can retire the observer.
    pub(crate) fn poll_with_native(
        &mut self,
        cx: &mut Context<'_>,
        tr: &[Listener<'_>],
        ps: &[Listener<'_>],
        observe: &mut impl FnMut(SocketEvent),
        native: &mut (
                 impl FnMut(
            &mut Context<'_>,
            TransportTurn<'_, '_, 'a>,
        ) -> Poll<Result<TurnProgress, Error>>
                 + ?Sized
             ),
    ) -> Poll<Result<Progress<'a>, Error>> {
        if self.closed {
            return Poll::Ready(Ok(Progress::Closed));
        }
        if self.yield_due {
            self.yield_due = false;
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        if let Some(draining) = &mut self.draining {
            if draining.completed || (draining.feed_epoch.is_none() && self.own.is_none()) {
                return self.drained();
            }
            match Pin::new(&mut draining.deadline).poll(cx) {
                Poll::Ready(Ok(())) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "original PILS publication drain deadline",
                    )
                    .into()));
                }
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                Poll::Pending => {}
            }
        }
        let mut activity = false;
        if self.draining.is_none()
            && let Some(actor) = &mut self.actor
        {
            let before = actor.native_state();
            let guard = actor.server.poll_native_guard(cx);
            let accounting = actor.observe_native(before, &mut self.accept_state);
            activity = guard?.is_some();
            accounting?;
        }
        let mut sample = self.clock.sample()?;
        if let Some(original) = self.pending_pils_notice.take() {
            return self.ready(Progress::Pils(original));
        }
        if let Some(original) = self.take_own_notice() {
            return self.ready(Progress::OwnPublicationNotice(original));
        }
        if sample.revision != self.revision {
            self.revision = sample.revision;
            self.deadline = None;
        }
        if let Some(subscription) = &mut self.subscription {
            match subscription.poll_changed(cx, self.revision) {
                Poll::Ready(Ok(changed)) => {
                    self.revision = changed.revision;
                    sample = changed;
                    self.deadline = None;
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Pending => {}
            }
        }
        // Retire logical own operations before the native client can reconnect
        // or copy them onto a later MQ. Cursor drain remains with that client.
        if let Some(own) = &mut self.own {
            let result = own.preflight(
                self.actor.as_ref().map(|actor| &actor.server),
                &mut self.pils,
                sample.now.as_micros(),
            );
            self.collect_own_notice();
            activity |= result?;
        }
        let pils_progress = {
            let mut driving = std::pin::pin!(self.pils.drive(None));
            driving.as_mut().poll(cx)
        };
        match pils_progress {
            Poll::Ready(Ok(pils::Progress::Closed)) => {
                return Poll::Ready(Err(ProtocolError::Closed.into()));
            }
            Poll::Ready(Ok(original)) => {
                if matches!(&original, pils::Progress::Lost { .. }) {
                    self.report.pils_losses = self.report.pils_losses.saturating_add(1);
                }
                self.pending_pils_notice = Some(original);
                activity = true;
            }
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
            Poll::Pending => {}
        }
        if let Some(draining) = &self.draining {
            if let Some(epoch) = draining.feed_epoch
                && self
                    .pils
                    .identity()
                    .is_none_or(|current| current.epoch() != epoch)
            {
                return Poll::Ready(Err(ProtocolError::Stale.into()));
            }
        } else if let Some(progress) = self.reconcile(sample.now.as_micros())? {
            return self.ready(progress);
        }
        self.record_signature_result()?;
        self.record_publication_write()?;
        self.record_own_completion(sample.now.as_micros())?;
        if self.draining.is_some() {
            // No new service work, address ownership or signatures can enter.
            // Observe writes of original operations, then submit the fresh final
            // empty set. Reconciliation is disabled: FIFO submission is the
            // closing guarantee; a late old announcement is not an ACK failure.
            let own_progress = self.drive_own(sample.now.as_micros(), false)?;
            let required = self
                .draining
                .as_ref()
                .ok_or(ProtocolError::Stale)?
                .feed_epoch
                .is_some();
            let feed_done = !required
                || (self.publication.is_none()
                    && self
                        .actor
                        .as_ref()
                        .ok_or(ProtocolError::NotReady)?
                        .server
                        .address_publication()?
                        .is_none());
            if self.own.is_none() && feed_done {
                return self.drained();
            }
            if (required && self.own.is_none() && self.drive_publication(cx)?)
                || activity
                || own_progress
            {
                return self.ready(Progress::Activity);
            }
            if self.deadline.is_none()
                && let Some(when) = self.own.as_ref().and_then(Publisher::next_deadline)
            {
                self.deadline = Some(Deadline::at(
                    self.clock.clone(),
                    gnunet_types::AbsoluteTime::from_micros(when),
                )?);
            }
            if let Some(deadline) = &mut self.deadline {
                match Pin::new(deadline).poll(cx) {
                    Poll::Ready(Ok(())) => {
                        self.deadline = None;
                        cx.waker().wake_by_ref();
                    }
                    Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
                    Poll::Pending => {}
                }
            }
            return Poll::Pending;
        }
        self.reconcile_publication_observation()?;
        self.notify_peerstore_commits()?;
        let storage_blocked = self.own_storage_pending();
        let active = self.identity().is_some();
        let writable = active && !storage_blocked;
        let times = self.transport_clock.times_at(sample.now)?;
        for _ in WorkLane::ORDER {
            let lane = WorkLane::ORDER[self.actor_cursor];
            self.actor_cursor = (self.actor_cursor + 1) % WorkLane::ORDER.len();
            match lane {
                WorkLane::Transport => {
                    if let Some(host) = &mut self.actor {
                        let before = host.native_state();
                        let step = if let Authority::Withdrawing(original) = host.authority {
                            match original {
                                OriginalOutput::Pending if !storage_blocked => host
                                    .server
                                    .poll_identity_outputs(cx, &mut self.journal)
                                    .map(|result| {
                                        result
                                            .map(|()| {
                                                host.authority =
                                                    Authority::Withdrawing(OriginalOutput::Settled);
                                                TurnProgress::Settled(Step::Progress)
                                            })
                                            .map_err(Error::from)
                                    }),
                                _ => Poll::Pending,
                            }
                        } else if writable && let Some(identity) = self.pils.identity() {
                            let mut signer = self.signing.validation(
                                &identity,
                                &self.pils,
                                &mut self.report.validation_signatures,
                            )?;
                            native(
                                cx,
                                NativeTurn {
                                    server: &mut host.server,
                                    times,
                                    work: NativeWork::Io(&mut signer),
                                    entropy: &mut Random,
                                    store: &mut self.journal,
                                },
                            )
                        } else {
                            Poll::Pending
                        };
                        let accounting = host.observe_native(before, &mut self.accept_state);
                        match native_poll_result(step, accounting, &self.journal) {
                            Poll::Ready(Ok(turn)) => {
                                if let TurnProgress::Settled(step) = turn {
                                    host.maintenance.observe_io(&step);
                                    if let Step::AddressRejected(original) = step {
                                        self.report.address_rejections =
                                            self.report.address_rejections.saturating_add(1);
                                        return self.ready(Progress::AddressRejected(original));
                                    }
                                }
                                return self.ready(Progress::Activity);
                            }
                            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                            Poll::Pending => {}
                        }
                    }
                }
                WorkLane::Peerstore => {
                    self.notify_peerstore_commits()?;
                    let now = sample.now.as_micros();
                    if !storage_blocked
                        && self.next_peerstore_expiry != u64::MAX
                        && now >= self.next_peerstore_expiry
                    {
                        self.journal.expire(now)?;
                        self.next_peerstore_expiry = now.saturating_add(DEFAULT_MAINTENANCE_MICROS);
                        self.deadline = None;
                    }
                    let before = self.peerstore.clients();
                    let step = self
                        .peerstore
                        .poll_step(cx, (!storage_blocked).then_some(&mut self.journal));
                    // The service has already notified monitors of its own STORE.
                    self.notified_peerstore_sequence = self.journal.sequence();
                    if self.peerstore.clients() < before {
                        self.accept_state.client_closed();
                    }
                    if self.journal.authority_lost() && !matches!(step, Poll::Ready(Err(_))) {
                        return Poll::Ready(Err(ProtocolError::Storage.into()));
                    }
                    match step {
                        Poll::Ready(Ok(())) => return self.ready(Progress::Activity),
                        Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                        Poll::Pending => {}
                    }
                }
                WorkLane::AcceptTransport => {
                    if self.actor.as_ref().is_some_and(|a| {
                        active && a.server.engine().client_count() < self.limits.transport_clients
                    }) && self.accept_state.ready()
                        && let Poll::Ready(connection) = accept(
                            cx,
                            tr,
                            &mut self.tr_cursor,
                            &self.tr_policy,
                            &mut self.accept_state,
                            observe,
                        )
                    {
                        if let Some(connection) = connection {
                            self.actor
                                .as_mut()
                                .ok_or(ProtocolError::NotReady)?
                                .server
                                .admit(connection)?;
                            self.report.transport_connections =
                                self.report.transport_connections.saturating_add(1);
                            return self.ready(Progress::Activity);
                        }
                        activity = true;
                    }
                }
                WorkLane::AcceptPeerstore => {
                    if self.peerstore.clients() < self.limits.peerstore_clients
                        && self.accept_state.ready()
                        && let Poll::Ready(connection) = accept(
                            cx,
                            ps,
                            &mut self.ps_cursor,
                            &self.ps_policy,
                            &mut self.accept_state,
                            observe,
                        )
                    {
                        if let Some(connection) = connection {
                            self.peerstore.admit(connection)?;
                            self.report.peerstore_connections =
                                self.report.peerstore_connections.saturating_add(1);
                            return self.ready(Progress::Activity);
                        }
                        activity = true;
                    }
                }
                WorkLane::Discover => {
                    if writable && let Some(host) = &mut self.actor {
                        let step = host.server.discover_at(
                            times,
                            &mut self.journal,
                            self.limits.discovery_quantum,
                        )?;
                        if step != gnunet_transport_ipc_host::discovery::DiscoveryStep::Idle {
                            return self.ready(Progress::Activity);
                        }
                    }
                }
                WorkLane::Sign => {
                    if writable && self.drive_signatures(times)? {
                        return self.ready(Progress::Activity);
                    }
                }
                WorkLane::PublishAddresses => {
                    if self.drive_publication(cx)? {
                        return self.ready(Progress::Activity);
                    }
                }

                WorkLane::PublishOwn => {
                    if self.drive_own(sample.now.as_micros(), writable)? {
                        return self.ready(Progress::Activity);
                    }
                }
                WorkLane::Maintain => {
                    if writable
                        && let Some(host) = &mut self.actor
                        && let Some(work) = host.maintenance.poll_due(cx)
                    {
                        let before = host.native_state();
                        let result = native(
                            cx,
                            NativeTurn {
                                server: &mut host.server,
                                times,
                                work: NativeWork::Maintenance(work),
                                entropy: &mut Random,
                                store: &mut self.journal,
                            },
                        );
                        let accounting = host.observe_native(before, &mut self.accept_state);
                        let result = native_poll_result(result, accounting, &self.journal);
                        if let Poll::Ready(step) = result {
                            let turn = step?;
                            host.maintenance.observe_turn(&turn)?;
                            if matches!(turn, TurnProgress::Settled(_)) {
                                sender_time::advance_flow(
                                    &mut host.server,
                                    &mut self.journal,
                                    &mut self.transport_clock,
                                )?;
                            }
                            return self.ready(Progress::Activity);
                        }
                    }
                }
            }
        }
        if self.deadline.is_none() {
            let mut when = self.own.as_ref().and_then(Publisher::next_deadline);
            if storage_blocked && when.is_none() {
                return Poll::Ready(Err(ProtocolError::OutcomeUnknown.into()));
            }
            if !storage_blocked && self.next_peerstore_expiry != u64::MAX {
                when = Some(when.map_or(self.next_peerstore_expiry, |bound| {
                    bound.min(self.next_peerstore_expiry)
                }));
            }
            if let Some(retry_at) = self.signing.retry_at(&self.pils) {
                when = Some(when.map_or(retry_at, |bound| bound.min(retry_at)));
            }
            if let Some(when) = when {
                self.deadline = Some(Deadline::at(
                    self.clock.clone(),
                    gnunet_types::AbsoluteTime::from_micros(when),
                )?);
            }
        }
        if let Some(deadline) = &mut self.deadline {
            match Pin::new(deadline).poll(cx) {
                Poll::Ready(Ok(())) => {
                    self.deadline = None;
                    cx.waker().wake_by_ref();
                }
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e.into())),
                Poll::Pending => {}
            }
        }
        if activity {
            self.ready(Progress::Activity)
        } else {
            Poll::Pending
        }
    }
    /// Permanently close original physical owners. No recovery resubscribes a
    /// clock or replays accepted application/peerstore/signature side effects.
    pub fn close(&mut self) -> Result<(), Error> {
        if self.dv_attached() {
            return Err(ProtocolError::NotReady.into());
        }
        self.close_runtime()
    }

    /// The foreground has joined the original DV worker and will not resume.
    /// Even if bridge settlement failed, retire the remaining physical owners.
    pub(crate) fn close_foreground(&mut self) -> Result<(), Error> {
        let unsettled = self.dv_attached();
        self.close_runtime()?;
        if unsettled {
            return Err(ProtocolError::OutcomeUnknown.into());
        }
        Ok(())
    }

    fn close_runtime(&mut self) -> Result<(), Error> {
        if self.closed {
            return if self.own.as_ref().is_some_and(|own| !own.retired()) || self.deferred.is_some()
            {
                Err(ProtocolError::OutcomeUnknown.into())
            } else {
                Ok(())
            };
        }
        self.closed = true;
        let retired = self.retire();
        let peerstore_stopped = self.peerstore.shutdown();
        let cancelled = self.pils.close();
        if self.deferred.is_none() {
            self.deferred = self.journal.take_deferred();
        }
        self.report.canceled_pils_operations = self
            .report
            .canceled_pils_operations
            .saturating_add(cancelled.iter().filter(|x| x.is_some()).count() as u64);
        self.deadline = None;
        self.draining = None;
        self.subscription = None;
        retired?;
        peerstore_stopped?;
        if self.deferred.is_some() {
            return Err(ProtocolError::OutcomeUnknown.into());
        }
        if self.own.as_ref().is_none_or(Publisher::retired) {
            return Ok(());
        }
        let now = self.clock.sample()?.now.as_micros();
        let bound = self
            .own_bounds
            .address_records()
            .checked_add(16)
            .ok_or(ProtocolError::Capacity)?;
        for _ in 0..bound {
            if self.own.as_ref().is_none_or(Publisher::retired) {
                return Ok(());
            }
            if !self.drive_own(now, false)? {
                break;
            }
        }
        if self.own.as_ref().is_some_and(|own| !own.retired()) {
            Err(ProtocolError::OutcomeUnknown.into())
        } else {
            Ok(())
        }
    }
    /// Advance exact retained managed storage after a permanent close. This
    /// cannot reopen a native service or issue new signing work.
    pub fn recover_own_storage(&mut self) -> Result<bool, Error> {
        if !self.closed {
            return Err(ProtocolError::Conflict.into());
        }
        let now = self.clock.sample()?.now.as_micros();
        if self.deferred.is_none() {
            self.deferred = self.journal.take_deferred();
        }
        if let Some(original) = &mut self.deferred {
            let outcome = match original.outcome() {
                Some(gnunet_transport::own::CommitOutcome::Unknown(_)) => {
                    self.journal.recover(original)
                }
                Some(known) => known,
                None => return Err(ProtocolError::Conflict.into()),
            };
            if matches!(outcome, gnunet_transport::own::CommitOutcome::Unknown(_)) {
                return Ok(false);
            }
            if original.failure().is_some() {
                if self.pending_own_notice.is_some() {
                    return Ok(false);
                }
                self.pending_own_notice = original.take_failure().map(Error::Store);
            }
            self.deferred = None;
            return Ok(true);
        }
        self.drive_own(now, false)
    }
}
impl Drop for Runtime<'_> {
    fn drop(&mut self) {
        let _closed = self.close_runtime();
    }
}
fn accept(
    cx: &mut Context<'_>,
    listeners: &[Listener<'_>],
    cursor: &mut usize,
    policy: &EndpointPolicy,
    state: &mut AcceptState,
    observe: &mut impl FnMut(SocketEvent),
) -> Poll<Option<Connection>> {
    let mut rejected = false;
    for _ in 0..listeners.len() {
        let i = *cursor % listeners.len();
        *cursor = (*cursor + 1) % listeners.len();
        match listeners[i].poll_canonical_connection(cx) {
            Poll::Ready(Ok(accepted)) => {
                let (connection, peer, diagnostics) = accepted.into_parts();
                for diagnostic in diagnostics {
                    observe(SocketEvent::Diagnostic(diagnostic));
                }
                let allowed = match peer {
                    PeerAddress::Unix => policy.unix.admits(&connection, &mut *observe),
                    PeerAddress::Tcp(address) => policy.options.access.allows(address.ip()),
                };
                if allowed {
                    return Poll::Ready(Some(connection));
                }
                rejected = true;
            }
            Poll::Ready(Err(e)) => {
                observe(state.failed(e));
                break;
            }
            Poll::Pending => {}
        }
    }
    // An actual refusal may leave another stream queued on the same listener.
    // Report that finite work so the driver continues without requiring a new
    // readiness notification or claiming an application connection.
    if rejected {
        Poll::Ready(None)
    } else {
        Poll::Pending
    }
}
