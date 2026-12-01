use crate::{
    PeerId, Times,
    communicator::{self, Queue},
    flow_timing::{KEEPALIVE_MICROS as FLOW_KEEPALIVE, MIN_MICROS as FLOW_MIN},
    fragment::Expiry,
    outbound::{
        self, Book, Coverage, FragmentSend, Job, Packet, Payload, SendPrefix, Span, Traffic,
    },
    p2p::{self, Challenge, Flow, Validation},
    receive_body::ReceiveBody,
    slots,
};
use alloc::{collections::VecDeque, sync::Arc, vec::Vec};
use callbacks::{Attempt, Callbacks, Key as AttemptKey, Located as LocatedAttempt};
use gnunet_client::transport::{Request as CoreRequest, Response as CoreResponse};
use gnunet_crypto::Entropy;
use gnunet_types::{Error, MonoInstant};
use gnunet_wire::official::{
    AbsoluteTime, Frame, FrameInput, FrameStorage, OwnedFrame, RelativeTime,
};
use ingress::{FragmentAcks, InboundAllocation, IncomingPacket, MAX_FRAGMENT_ACKS};
use jobs::Jobs;
use peers::{Peer, Peers};
use reassembly::Assemblies;
use routes::{Route, Routes};

/// Signatures are authorized by the node's actual persistent identity owner.
pub trait Signer {
    /// Current public identity, shared by CORE and the communicators.
    fn identity(&self) -> PeerId;
    /// Sign the complete exact purpose35 region for an address challenge.
    fn sign_validation(&mut self, region: &[u8; 48]) -> Result<[u8; 64], Error>;
    /// Defer to original owned effects when the identity service is asynchronous.
    fn validation_mode(&self) -> crate::signing::ValidationMode {
        crate::signing::ValidationMode::Immediate
    }
}
/// Explicit finite service resource policy, independent of C container choices.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum physical local IPC clients.
    pub clients: usize,
    /// Maximum communicator peer queues.
    pub queues: usize,
    /// Maximum known peers, confirmed or not. Also bounds a separate pool of
    /// fixed-size application suggestion metadata across all local clients.
    pub peers: usize,
    /// Maximum ordinary local transmissions and queued messages per class.
    pub messages: usize,
    /// Maximum buffered network payload and receive assembly coverage bytes.
    /// Jobs charge retained capacity beyond one fixed communicator prefix;
    /// CORE receive receipts charge retained capacity beyond one CORE prefix;
    /// staged virtual frames charge their full retained capacity.
    /// Fixed framing reservations are bounded by message counts.
    /// Outgoing retry bitmap metadata has a separate messages*8192 bound.
    pub bytes: usize,
    /// Additional control jobs/attempts, kept available beyond ordinary work.
    /// Also bounds separate pools of original address-create, validation-signing and local-address metadata.
    pub control_messages: usize,
    /// Additional buffered control bytes, independent of payload RAM.
    /// Also separately bounds retained original address-create bytes,48byte signing snapshots and original local native+URI bytes.
    pub control_bytes: usize,
    /// Maximum simultaneous original-message reassemblies across all peers.
    pub assemblies: usize,
    /// Maximum simultaneous reassemblies attributed to one validated peer.
    pub assemblies_per_peer: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            clients: 32,
            queues: 128,
            peers: 64,
            messages: 256,
            bytes: 4 * 1024 * 1024,
            control_messages: 8,
            control_bytes: 4096,
            assemblies: 64,
            assemblies_per_peer: 32,
        }
    }
}
/// An instance-branded local IPC owner; these bytes never enter any wire frame.
#[derive(Clone, Debug)]
pub struct ClientId {
    instance: Arc<()>,
    serial: u64,
}
impl PartialEq for ClientId {
    fn eq(&self, other: &Self) -> bool {
        self.serial == other.serial && Arc::ptr_eq(&self.instance, &other.instance)
    }
}
impl Eq for ClientId {}
impl ClientId {
    /// Admission order within one engine. Use the complete ID for ownership checks.
    #[must_use]
    pub const fn diagnostic(&self) -> u64 {
        self.serial
    }

    pub(crate) fn serial_in(&self, instance: &Arc<()>) -> Option<u64> {
        Arc::ptr_eq(&self.instance, instance).then_some(self.serial)
    }
}
/// Nonfatal rejection of one fully parsed update to an existing original queue.
/// It creates no wire ACK and leaves that queue's state unchanged.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct QueueRejection {
    /// Original physical local communicator owner.
    pub client: ClientId,
    /// Original queue destination.
    pub peer: PeerId,
    /// Original local queue identifier.
    pub queue: u32,
    /// Exact checked resource/arithmetic refusal.
    pub reason: Error,
}
/// A retained original whose transmission preflight refused local resources.
/// Numeric operation identity is diagnostic only; it grants no ACK/cancel authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct WorkDeferral {
    /// Original job's local diagnostic serial.
    pub operation: u64,
    /// Original destination; it does not identify a replacement queue/owner.
    pub peer: PeerId,
    /// Exact preflight failure; no frame, credit or attempt was committed.
    pub reason: Error,
}
/// Result of a scheduled work pass, independent of remote delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WorkStatus {
    /// No transmission job newly refused resource preflight. Maintenance may
    /// still be waiting for space in the bounded output FIFO.
    Ready,
    /// This original is retained and skipped until explicit retry or retirement.
    Deferred(WorkDeferral),
}
/// Outcome of one complete original IPC request, separate from fatal role errors.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ReceiveOutcome {
    /// Original request was handled; this asserts no remote delivery.
    Accepted,
    /// The input was consumed once; later TX preflight refused local resources.
    WorkDeferred(WorkDeferral),
    /// A known queue update was refused without retiring its physical owner.
    Rejected(QueueRejection),
    /// Original ADD refused local address quota without changing the set or MQ.
    AddressRejected(crate::addresses::AddressRejection),
}
/// Work handed to the host after protocol state has admitted it.
#[derive(Debug)]
pub enum Output {
    /// Enqueue one complete official frame on its original physical connection.
    Frame {
        /// Original local connection owner.
        client: ClientId,
        /// Complete current-profile official IPC bytes, wiped on last drop.
        bytes: FrameStorage,
    },
    /// Persist a newly authenticated address before processing further output.
    Validated {
        /// Authenticated identity.
        peer: PeerId,
        /// Reachable queue address.
        address: Vec<u8>,
        /// Exact GNUnet logical absolute expiration in microseconds, sampled
        /// when this validation succeeded. It is not a scheduling/remote stamp.
        /// Use `validated_expiration` for the typed view; do not rebase at STORE.
        until: u64,
    },
}
impl Output {
    /// Exact absolute cache expiration on a successful validation effect. Local
    /// queue/write delay cannot remint this value or turn it into a mono target.
    #[must_use]
    pub const fn validated_expiration(&self) -> Option<AbsoluteTime> {
        match self {
            Self::Validated { until, .. } => Some(AbsoluteTime::from_micros(*until)),
            Self::Frame { .. } => None,
        }
    }
}
/// Bounded last-drop diagnostic. It never retains payload or secret key bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RemoteDrop {
    /// Original authenticated communicator sender.
    pub peer: PeerId,
    /// Logical rejected message type, including a reassembled inner control.
    pub message_type: u16,
    /// Exact protocol/resource rejection reason.
    pub reason: Error,
}
/// Observable state for supervision and acceptance; no fabricated delivery count.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Snapshot {
    /// Original remote acknowledgement spans retained for unreliable delivery.
    pub pending_remote_acks: usize,
    /// Outgoing settled-byte metadata, separate from the payload byte budget.
    pub retry_bitmap_bytes: usize,
    /// Admitted retry1209 envelopes, not native writes or application deliveries.
    pub retransmissions: u64,
    /// Local resource-retention expiries, never successful remote delivery.
    pub expired_messages: u64,
    /// Timed-out unreliable local callback records; packet grants stay spent.
    pub expired_attempts: u64,
    /// Unknown delayed local callbacks ignored without granting any authority.
    pub ignored_local_callbacks: u64,
    /// Physical local connection owners.
    pub clients: usize,
    /// Live communicator queues.
    pub queues: usize,
    /// Peers whose original CORE connection has not yet been retired.
    pub connected: usize,
    /// Malformed or unsupported remote network frames dropped in isolation.
    pub remote_dropped: u64,
    /// Best-effort direct backchannel effects not admitted to a route/target/FIFO.
    pub backchannel_dropped: u64,
    /// Exact last backchannel resource/route refusal; not remote malformed data.
    pub last_backchannel_drop: Option<Error>,
    /// Last isolated remote rejection, retained in one fixed-size record.
    pub last_remote_drop: Option<RemoteDrop>,
    /// Authenticated challenges successfully validated.
    pub validations: u64,
    /// Bounded original address creates awaiting actual queue setup or retirement.
    pub pending_address_creates: usize,
    /// Original fixed-size purpose35 effects awaiting completion or retirement.
    pub pending_validation_signatures: usize,
    /// Live application connection demands, retired by cancellation or original MQ EOF.
    pub application_suggestions: usize,
    /// Original address bytes retained by these communicator-MQ operations.
    pub address_create_bytes: usize,
    /// Monotonic official u32 create IDs issued in this engine instance.
    pub address_creates_issued: u32,
    /// Pending local send attempts awaiting the communicator's original ACK.
    pub attempts: usize,
    /// Data messages waiting for route, window or queue capacity.
    pub pending: usize,
    /// Owned outputs that the host must still process.
    pub outputs: usize,
    /// Retained incomplete original-message reassemblies.
    pub reassemblies: usize,
    /// Logical body and coverage bytes charged for those reassemblies.
    pub reassembly_bytes: usize,
    /// Received fragment attempts still waiting for an outgoing cumulative ACK.
    pub pending_fragment_acks: usize,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Role {
    Unregistered,
    Application,
    Core,
    Communicator,
    Monitor,
}
struct Client {
    id: ClientId,
    role: Role,
    reliable: bool,
    payload: bool,
    prefix: Option<Vec<u8>>,
    can_burst: bool,
}
// One original communicator-MQ request. A positive create response is only
// admission of its attempt; actual QueueSetup and signed validation stay separate.
struct AddressCreate {
    owner: ClientId,
    wire: [u8; 4],
    peer: PeerId,
    address: Vec<u8>,
    expires: u64,
    accepted: bool,
}
// Local bounded admission policy, not an official protocol timeout/default.
const ADDRESS_CREATE_LIFETIME: u64 = 60_000_000;
#[derive(Clone, Copy, Eq, PartialEq)]
enum PathState {
    Absent,
    Unvalidated,
    Reachable,
}

impl PathState {
    fn direct<'a>(routes: impl Iterator<Item = &'a Route>, now: u64) -> Self {
        let mut state = Self::Absent;
        for route in routes {
            if route.valid_until() > now {
                return Self::Reachable;
            }
            state = Self::Unvalidated;
        }
        state
    }
}

pub mod burst;
mod callbacks;
/// Actual DV bridge ports, independent of the route/Flow implementation.
pub mod dv_bridge;
mod ingress;
mod jobs;
mod maintenance;
/// Physical observation subscriptions, independent of route authority.
pub mod monitor;
mod peers;
mod reassembly;
mod routes;
struct Held {
    dv: Option<dv_bridge::HeldSource>,
    owner: ClientId,
    peer: PeerId,
    message: ReceiveBody,
    token: Option<[u8; 8]>,
}
const HELD_PER_PEER: usize = 16;
enum NetworkStep {
    LocalFailure(Error),
    Processed(bool),
    Decapsulated { inner: InnerMessage, expiry: Expiry },
    Diverted,
}
enum InnerMessage {
    /// The supplied input view now starts at the validated inner frame.
    Suffix,
    Owned(ReceiveBody),
}
#[derive(Clone, Copy)]
enum PacketOrigin<'a> {
    Communicator(&'a ClientId),
    AuthenticatedBox,
}
#[derive(Clone, Copy)]
struct PacketTiming {
    validity: u64,
    native_expiry: Option<Expiry>,
}
impl PacketTiming {
    const fn unbound(validity: u64) -> Self {
        Self {
            validity,
            native_expiry: None,
        }
    }
}
enum ReceiveMode<'a> {
    Domain(Option<dv_bridge::NativeOrigin<'a>>),
    Maintenance(Option<dv_bridge::NativeOrigin<'a>>),
}
impl ReceiveMode<'_> {
    fn native(&self) -> Option<&dv_bridge::NativeOrigin<'_>> {
        match self {
            Self::Domain(native) | Self::Maintenance(native) => native.as_ref(),
        }
    }
}
const RETRY: u64 = 1_000_000;
const UNCONFIRMED: u64 = 300_000_000;
const LIVENESS: u64 = 900_000_000;
/// One process-level protocol engine: shared service owners, independent peers.
pub struct Engine {
    dv_bridge: dv_bridge::Book,
    burst: burst::Book,
    monitor: monitor::Book,
    instance: Arc<()>,
    identity: PeerId,
    limits: Limits,
    serial: u64,
    route_serial: u64,
    message_serial: u64,
    job_serial: u64,
    ack_serial: u64,
    remote_acks: Book,
    retransmissions: u64,
    expired_messages: u64,
    expired_attempts: u64,
    ignored_local_callbacks: u64,
    fragment_seed: Option<u64>,
    fragment_serial: u64,
    // Appended in admission serial order; close preserves that order.
    clients: Vec<Client>,
    demands: crate::application::Demands,
    address_creates: Vec<AddressCreate>,
    local_addresses: crate::addresses::Book,
    signing: crate::signing::Requests,
    address_create_bytes: usize,
    address_create_serial: u32,
    routes: Routes,
    peers: Peers,
    jobs: Jobs,
    assemblies: Assemblies,
    held: VecDeque<Held>,
    callbacks: Callbacks,
    output: VecDeque<Output>,
    // The reassembly table owns its charge separately.
    buffered_other: usize,
    last_monotonic: u64,
    wire_monotime: u64,
    sender_ranges: crate::monotime::Book,
    dropped: u64,
    backchannel_dropped: u64,
    last_backchannel_drop: Option<Error>,
    last_remote_drop: Option<RemoteDrop>,
    validations: u64,
}
fn copy(input: &[u8]) -> Result<Vec<u8>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(input.len())
        .map_err(|_| Error::Capacity)?;
    v.extend_from_slice(input);
    Ok(v)
}
fn message(kind: u16, size: usize) -> Result<Vec<u8>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(size).map_err(|_| Error::Capacity)?;
    v.resize(size, 0);
    p2p::header(&mut v, kind, size)?;
    Ok(v)
}
impl Engine {
    /// Create an engine with bounded direct reliable or acknowledged queues.
    /// No OS resources or global services are opened. Original local callbacks
    /// and remote acknowledgement records have separate finite ownership.
    pub fn new(identity: PeerId, limits: Limits) -> Result<Self, Error> {
        if limits.clients == 0
            || limits.queues == 0
            || limits.peers == 0
            || limits.messages < 8
            || limits.bytes < 65535
            || limits.control_messages == 0
            || limits.control_bytes < 120
            || limits.assemblies == 0
            || limits.assemblies_per_peer == 0
        {
            return Err(Error::InvalidInput);
        }
        let queue_limit = limits
            .messages
            .checked_add(limits.control_messages)
            .ok_or(Error::Capacity)?;
        limits
            .bytes
            .checked_add(limits.control_bytes)
            .ok_or(Error::Capacity)?;
        limits
            .messages
            .checked_mul(usize::from(u16::MAX).div_ceil(8))
            .ok_or(Error::Capacity)?;
        slots::check_limit::<Client>(limits.clients)?;
        slots::check_limit::<Route>(limits.queues)?;
        slots::check_limit::<Peer>(limits.peers)?;
        let assemblies = Assemblies::new(limits.assemblies)?;
        slots::check_limit::<Held>(limits.messages)?;
        slots::check_limit::<AddressCreate>(limits.control_messages)?;

        // Leave output slots ready for acknowledgements and teardown frames.
        let mut output = VecDeque::new();
        output
            .try_reserve_exact(queue_limit)
            .map_err(|_| Error::Capacity)?;
        let instance = Arc::new(());
        Ok(Self {
            dv_bridge: dv_bridge::Book::new(limits, queue_limit)?,
            burst: burst::Book::new(limits.peers),
            monitor: monitor::Book::new(limits)?,
            instance: instance.clone(),
            identity,
            limits,
            serial: 0,
            route_serial: 0,
            message_serial: 0,
            job_serial: 0,
            ack_serial: 0,
            remote_acks: Book::new(limits.messages)?,
            retransmissions: 0,
            expired_messages: 0,
            expired_attempts: 0,
            ignored_local_callbacks: 0,
            fragment_seed: None,
            fragment_serial: 0,
            clients: Vec::new(),
            demands: crate::application::Demands::new(instance.clone(), limits.peers)?,
            address_creates: Vec::new(),
            local_addresses: crate::addresses::Book::new(
                instance.clone(),
                limits.control_messages,
                limits.control_bytes,
            )?,
            signing: crate::signing::Requests::new(
                instance.clone(),
                limits.control_messages,
                limits.control_bytes,
            )?,
            address_create_bytes: 0,
            address_create_serial: 0,
            routes: Routes::default(),
            peers: Peers::default(),
            jobs: Jobs::new(queue_limit, limits.peers)?,
            assemblies,
            held: VecDeque::new(),
            callbacks: Callbacks::new(queue_limit, limits.messages)?,
            output,
            buffered_other: 0,
            last_monotonic: 0,
            wire_monotime: 0,
            sender_ranges: crate::monotime::Book::new(instance),
            dropped: 0,
            backchannel_dropped: 0,
            last_backchannel_drop: None,
            last_remote_drop: None,
            validations: 0,
        })
    }
    /// Current dirty aggregate, borrowed until a real PILS operation copies it.
    pub fn address_publication(&self) -> Result<Option<crate::addresses::Publication<'_>>, Error> {
        self.local_addresses.publication()
    }
    /// Current physical resource set even after its aggregate FEED is settled.
    /// A cached HELLO cannot manufacture one of these original ADD leases.
    pub fn local_addresses(&self) -> impl Iterator<Item = crate::addresses::LocalAddress<'_>> {
        self.local_addresses.records()
    }
    /// Whether the exact original ADD still belongs to this engine.
    pub fn owns_local_address(&self, lease: &crate::addresses::AddressLease) -> bool {
        self.local_addresses.contains(lease)
    }
    /// Immutable aggregate view independently of whether an original FEED is
    /// pending or settled. Its ID changes on URI set changes or an explicit refresh.
    pub fn address_snapshot(&self) -> Result<crate::addresses::Publication<'_>, Error> {
        self.local_addresses.snapshot()
    }
    /// Compare address set revisions on this engine only. Use a publication ID
    /// for operation ownership and completion.
    pub const fn address_set_revision(&self) -> u64 {
        self.local_addresses.revision()
    }
    /// Compare operational address claims with the current local resource set.
    /// This comparison grants no peer/address authentication or dial authority.
    pub fn addresses_match(&self, hello: gnunet_hello::Hello<'_>) -> bool {
        self.local_addresses.matches(hello)
    }
    /// Explicitly publish the current resource set (including empty) under a new
    /// enclosing identity epoch or refresh. This is a new effect, not old-body replay.
    pub fn refresh_address_publication(&mut self) -> Result<(), Error> {
        self.local_addresses.refresh()
    }
    /// Claim only after the original current-PILS operation is actually admitted.
    pub fn claim_address_publication(
        &mut self,
        id: &crate::addresses::PublicationId,
    ) -> Result<(), Error> {
        self.local_addresses.claim(id)
    }
    /// Record only the original local full write, never remote application/durability.
    /// A newer current aggregate remains pending after this older write settles.
    pub fn address_publication_written(
        &mut self,
        id: &crate::addresses::PublicationId,
    ) -> Result<(), Error> {
        self.local_addresses.written(id)
    }
    /// Admit a new physical connection with no protocol role yet.
    pub fn accept(&mut self) -> Result<ClientId, Error> {
        slots::reserve_vec(&mut self.clients, self.limits.clients)?;
        self.serial = self.serial.checked_add(1).ok_or(Error::Overflow)?;
        let id = ClientId {
            instance: self.instance.clone(),
            serial: self.serial,
        };
        self.clients.push(Client {
            id: id.clone(),
            role: Role::Unregistered,
            reliable: false,
            payload: false,
            prefix: None,
            can_burst: false,
        });
        Ok(id)
    }
    fn client(&self, id: &ClientId) -> Result<usize, Error> {
        let index = self
            .clients
            .binary_search_by_key(&id.serial, |client| client.id.serial)
            .map_err(|_| Error::Stale)?;
        (self.clients[index].id == *id)
            .then_some(index)
            .ok_or(Error::Stale)
    }
    /// Whether the original CORE registration is bound to the local peer.
    pub fn is_core_client(&self, id: &ClientId) -> Result<bool, Error> {
        Ok(self.clients[self.client(id)?].role == Role::Core)
    }
    /// Replace the signer identity after the host retires original CORE
    /// streams and signing operations. Existing communicator queues and
    /// their original send/receive correlations retain their ownership.
    pub fn replace_local_peer(&mut self, peer: PeerId) -> Result<(), Error> {
        if self.dv_source_active() || self.clients.iter().any(|client| client.role == Role::Core) {
            return Err(Error::Conflict);
        }
        self.signing.retire(|_, _| false, self.last_monotonic);
        self.sender_ranges.retire_authority();
        self.jobs.retain(|job| {
            let old_response = job.traffic.is_control() && Validation::decode(&job.message).is_ok();
            if old_response {
                self.buffered_other -= job.charge();
                self.remote_acks.remove_job(job.id);
                self.dv_bridge.job_retired(job);
            }
            !old_response
        });
        loop {
            let Some(route) = self.routes.for_peer(peer).next() else {
                break;
            };
            let owner = route.owner.clone();
            self.route_down(&owner, peer, route.description.id)?;
        }
        self.identity = peer;
        Ok(())
    }
    /// Preflight an explicitly shared-coordinate embedding profile. This does
    /// not infer an absolute clock from a genuinely independent monotonic one.
    pub fn validate_time(&self, now: u64) -> Result<(), Error> {
        self.validate_times(Times::shared_coordinate(now))
    }
    /// Preflight both finite clock inputs before native IO without advancing
    /// state. Only the local monotonic coordinate is required not to regress;
    /// legitimate absolute-time correction cannot retire a valid mono lease.
    pub fn validate_times(&self, times: Times) -> Result<(), Error> {
        times.validate()?;
        if times.monotonic().0 < self.last_monotonic {
            Err(Error::TimeUncertain)
        } else {
            Ok(())
        }
    }
    /// Last committed local monotonic scheduling coordinate, without a source
    /// authorization claim or conversion to an absolute record expiration.
    #[must_use]
    pub const fn monotonic_now(&self) -> MonoInstant {
        MonoInstant(self.last_monotonic)
    }
    fn time_at(&mut self, times: Times) -> Result<(), Error> {
        self.validate_times(times)?;
        self.commit_time(times);
        Ok(())
    }
    fn commit_time(&mut self, times: Times) {
        self.last_monotonic = times.monotonic().0;
        self.monitor.invalidate();
    }
    /// Configure the finite original storage demand budget before first use.
    /// A host without a durable provider safely defers FLOW; no RAM fallback
    /// or restart floor is manufactured by this library.
    pub fn configure_monotime(&mut self, policy: crate::monotime::Policy) -> Result<(), Error> {
        self.sender_ranges.configure(policy)
    }
    /// Current original Engine-branded demand for a genuinely persisted span.
    pub fn monotime_demand(&self) -> Option<&crate::monotime::Demand> {
        self.sender_ranges.demand()
    }
    /// Read-only representation; this is not a persistence receipt.
    pub fn monotime_state(&self) -> crate::monotime::State {
        self.sender_ranges.state()
    }
    /// Install only a matching original provider result. The caller owns the
    /// actual durable-commit assurance; numeric endpoints alone do not prove it.
    pub fn supply_monotime(
        &mut self,
        id: &crate::monotime::DemandId,
        span: crate::monotime::Span,
        times: Times,
    ) -> Result<(), Error> {
        self.validate_times(times)?;
        self.sender_ranges
            .install(id, span, times, self.wire_monotime)?;
        self.time_at(times)?;
        for peer in self.peers.iter_mut() {
            if peer.flow_waiting_range {
                peer.flow_next = peer.flow_next.min(times.monotonic().0);
                peer.flow_waiting_range = false;
            }
        }
        Ok(())
    }
    /// Retire only the exact original demand; never renew its deadlines.
    pub fn retire_monotime(&mut self, id: &crate::monotime::DemandId) -> Result<(), Error> {
        self.sender_ranges.retire(id)
    }
    /// Burn an actually committed but unusable original span, never grant it.
    pub fn burn_monotime(
        &mut self,
        id: &crate::monotime::DemandId,
        span: crate::monotime::Span,
    ) -> Result<(), Error> {
        self.sender_ranges.burn(id, span)
    }
    fn stamp(&mut self, times: Times) -> Result<Option<u64>, Error> {
        self.sender_ranges.next(&mut self.wire_monotime, times)
    }
    fn emit(&mut self, client: ClientId, bytes: Vec<u8>) -> Result<(), Error> {
        if self.output.len() >= self.limits.messages + self.limits.control_messages {
            return Err(Error::Capacity);
        }
        self.output.push_back(Output::Frame {
            client,
            bytes: OwnedFrame::new(bytes).into(),
        });
        Ok(())
    }
    fn output_room(&self, needed: usize) -> bool {
        self.output
            .len()
            .checked_add(needed)
            .is_some_and(|n| n <= self.limits.messages + self.limits.control_messages)
    }
    fn remove_address_create(&mut self, index: usize) {
        let request = self.address_creates.remove(index);
        self.address_create_bytes -= request.address.len();
    }
    fn expire_address_creates(&mut self, now: u64) {
        let mut i = 0;
        while i < self.address_creates.len() {
            if self.address_creates[i].expires <= now {
                self.remove_address_create(i);
            } else {
                i += 1;
            }
        }
    }
    fn validate_address(
        &mut self,
        request: crate::application::ValidateAddress<'_>,
        now: u64,
    ) -> Result<crate::application::AddressAdmission, Error> {
        use crate::application::AddressAdmission;
        // Official application_validate has no result and may decline work due
        // to pressure or a recent attempt. A hint never creates a validated route.
        let Some(separator) = request.address.iter().position(|b| *b == b'-') else {
            return Ok(AddressAdmission::Unsupported);
        };
        let Some(owner) = self
            .clients
            .iter()
            .find(|c| {
                c.role == Role::Communicator
                    && c.prefix.as_deref() == Some(&request.address[..separator])
            })
            .map(|c| c.id.clone())
        else {
            return Ok(AddressAdmission::Unsupported);
        };
        if request.peer == self.identity {
            return Ok(AddressAdmission::Unsupported);
        }
        if self
            .routes
            .for_peer(request.peer)
            .any(|r| r.address == request.address)
            || self
                .address_creates
                .iter()
                .any(|r| r.owner == owner && r.peer == request.peer && r.address == request.address)
        {
            return Ok(AddressAdmission::Existing);
        }
        if request.address.len() > self.limits.control_bytes {
            return Ok(AddressAdmission::Declined(Error::Capacity));
        }
        if self.address_creates.len() == self.limits.control_messages
            || request.address.len()
                > self
                    .limits
                    .control_bytes
                    .saturating_sub(self.address_create_bytes)
            || self.output.len() >= self.limits.messages + self.limits.control_messages
        {
            return Ok(AddressAdmission::Deferred);
        }
        let Some(serial) = self.address_create_serial.checked_add(1) else {
            return Ok(AddressAdmission::Declined(Error::Overflow));
        };
        slots::reserve_vec(&mut self.address_creates, self.limits.control_messages)?;
        let wire = serial.to_be_bytes();
        let address = copy(request.address)?;
        let mut output = message(1206, 41 + address.len())?;
        output[4..8].copy_from_slice(&wire);
        output[8..40].copy_from_slice(&request.peer.0);
        output[40..40 + address.len()].copy_from_slice(&address);
        self.emit(owner.clone(), output)?;
        self.address_create_serial = serial;
        self.address_create_bytes += address.len();
        self.address_creates.push(AddressCreate {
            owner,
            wire,
            peer: request.peer,
            address,
            expires: now.saturating_add(ADDRESS_CREATE_LIFETIME),
            accepted: false,
        });
        Ok(AddressAdmission::Issued)
    }
    /// Lease one fair original connection demand. The caller must drive its
    /// address source and complete the same lease; no native work occurs here.
    /// `now` explicitly selects Times::shared_coordinate; use discovery_at for independent clocks.
    pub fn discovery(&mut self, now: u64) -> Result<Option<crate::application::Discovery>, Error> {
        self.discovery_at(Times::shared_coordinate(now))
    }
    /// Lease a demand using an independent finite local scheduling coordinate.
    /// Address providers must check record expiry with `times.absolute()`.
    pub fn discovery_at(
        &mut self,
        times: Times,
    ) -> Result<Option<crate::application::Discovery>, Error> {
        let now = times.monotonic().0;
        self.time_at(times)?;
        self.demands.next(now)
    }
    /// Whether the original application connection/request is still live.
    #[must_use]
    pub fn discovery_live(&self, id: &crate::application::Discovery) -> bool {
        self.demands.live(id)
    }
    /// Consider an untrusted address only for its original live peer/request.
    /// A late/foreign/canceled discovery cannot create work for a replacement.
    /// `now` asserts the shared-coordinate embedding profile; independent clocks use discovered_address_at.
    pub fn discovered_address(
        &mut self,
        id: &crate::application::Discovery,
        address: &[u8],
        now: u64,
    ) -> Result<crate::application::AddressAdmission, Error> {
        self.discovered_address_at(id, address, Times::shared_coordinate(now))
    }
    /// Admit a candidate only for its original live demand. Create/retry
    /// deadlines use local mono; the provider checks cache expiration with the
    /// independent absolute coordinate before offering these opaque bytes.
    pub fn discovered_address_at(
        &mut self,
        id: &crate::application::Discovery,
        address: &[u8],
        times: Times,
    ) -> Result<crate::application::AddressAdmission, Error> {
        let now = times.monotonic().0;
        if !self.demands.live(id) {
            return Err(Error::Stale);
        }
        self.time_at(times)?;
        if address.contains(&0) {
            return Err(Error::Malformed);
        }
        if address.len() > u16::MAX as usize - 41 {
            return Err(Error::TooLarge);
        }
        self.expire_address_creates(now);
        self.validate_address(
            crate::application::ValidateAddress {
                network: 0,
                peer: id.peer(),
                address,
            },
            now,
        )
    }
    /// Settle one source pass, retaining a bounded continuation position or
    /// scheduling another lookup for as long as this application still wants it.
    /// `now` asserts shared coordinates; use discovery_complete_at for independent clocks.
    pub fn discovery_complete(
        &mut self,
        id: &crate::application::Discovery,
        now: u64,
        cursor: usize,
        finished: bool,
    ) -> Result<(), Error> {
        self.discovery_complete_at(id, Times::shared_coordinate(now), cursor, finished)
    }
    /// Complete an original enumeration pass without mixing its local retry
    /// schedule with real cache expiration. Source ownership checks precede time.
    pub fn discovery_complete_at(
        &mut self,
        id: &crate::application::Discovery,
        times: Times,
        cursor: usize,
        finished: bool,
    ) -> Result<(), Error> {
        let now = times.monotonic().0;
        if !self.demands.live(id) {
            return Err(Error::Stale);
        }
        self.time_at(times)?;
        self.demands.complete(id, now, cursor, finished)
    }
    fn core_frame(&mut self, client: ClientId, response: CoreResponse<'_>) -> Result<(), Error> {
        let size = match response {
            CoreResponse::Received { message, .. } => 36 + message.len(),
            _ => 40,
        };
        let mut out = message(0, size)?;
        response.encode(&mut out)?;
        self.emit(client, out)
    }
    fn notify(&mut self, peer: PeerId, connected: bool) -> Result<(), Error> {
        for i in 0..self.clients.len() {
            if self.clients[i].role == Role::Core {
                let id = self.clients[i].id.clone();
                self.core_frame(
                    id,
                    if connected {
                        CoreResponse::Connected(peer)
                    } else {
                        CoreResponse::Disconnected(peer)
                    },
                )?;
            }
        }
        Ok(())
    }
    fn ensure_peer(&mut self, id: PeerId, now: u64) -> Result<usize, Error> {
        let admission = self.reserve_peer(id)?;
        Ok(self.peers.commit(admission, now))
    }
    fn reserve_peer(&mut self, id: PeerId) -> Result<peers::Admission, Error> {
        if id == self.identity {
            return Err(Error::Authentication);
        }
        self.peers.reserve(id, self.limits.peers)
    }
    fn backchannel_drop(&mut self, reason: Error) {
        self.backchannel_dropped = self.backchannel_dropped.saturating_add(1);
        self.last_backchannel_drop = Some(reason);
    }
    fn buffered_bytes(&self) -> usize {
        self.buffered_other + self.assemblies.bytes()
    }
    fn control_room(&self, bytes: usize) -> bool {
        self.jobs.len() < self.limits.messages + self.limits.control_messages
            && bytes
                <= (self.limits.bytes + self.limits.control_bytes)
                    .saturating_sub(self.buffered_bytes())
    }
    fn control_route_fits(&self, peer: &Peer, bytes: usize) -> bool {
        peer.virtual_mtu(self.last_monotonic)
            .is_some_and(|mtu| bytes <= mtu.inner())
            || self.routes.for_peer(peer.id()).any(|q| {
                bytes <= (q.description.mtu as usize).min(communicator::MAX_INCOMING_MESSAGE_LEN)
            })
    }
    fn enqueue(
        &mut self,
        route: Option<u64>,
        peer: PeerId,
        input: &[u8],
        core: Option<ClientId>,
        traffic: Traffic,
    ) -> Result<(), Error> {
        let slot = self.peers.position(peer).ok_or(Error::Stale)?;
        let job = self.prepare_job(route, slot, input.into(), core, traffic)?;
        self.commit_job(job);
        Ok(())
    }
    fn prepare_job(
        &mut self,
        route: Option<u64>,
        peer_slot: usize,
        input: FrameInput<'_>,
        core: Option<ClientId>,
        traffic: Traffic,
    ) -> Result<Job, Error> {
        let control = traffic.is_control();
        let extra_messages = if control {
            self.limits.control_messages
        } else {
            0
        };
        let extra_bytes = if control {
            self.limits.control_bytes
        } else {
            0
        };
        let room = (self.limits.bytes + extra_bytes)
            .checked_sub(self.buffered_bytes())
            .ok_or(Error::Capacity)?;
        if self.jobs.len() >= self.limits.messages + extra_messages || input.bytes().len() > room {
            return Err(Error::Capacity);
        }
        let job_id = self.job_serial.checked_add(1).ok_or(Error::Overflow)?;
        let expires = if control {
            u64::MAX
        } else {
            self.last_monotonic
                .checked_add(outbound::RETENTION)
                .filter(|n| *n != u64::MAX)
                .ok_or(Error::Overflow)?
        };
        self.jobs.reserve(
            self.limits.messages + extra_messages,
            core.is_some() && !traffic.bypasses_flow(),
        )?;
        Ok(Job {
            id: job_id,
            preferences: 0,
            coverage: None,
            whole_sent: false,
            expires,
            deferred: None,
            route,
            peer_slot,
            // Only an admitted original may detach the native receive allocation.
            message: Payload::retain(input, room)?,
            fragment: None,
            origin: core.clone(),
            core,
            traffic,
        })
    }
    fn commit_job(&mut self, job: Job) {
        self.job_serial = job.id;
        self.buffered_other += job.charge();
        self.jobs.push(job);
    }
    fn reserve_held(&mut self, peer: PeerId, bytes: usize) -> Result<(), Error> {
        if self.held.len() == self.limits.messages
            || bytes > self.limits.bytes.saturating_sub(self.buffered_bytes())
            || self
                .held
                .iter()
                .filter(|h| h.peer == peer)
                .nth(HELD_PER_PEER - 1)
                .is_some()
        {
            return Err(Error::Capacity);
        }
        slots::reserve_deque(&mut self.held, self.limits.messages)
    }
    fn commit_held(&mut self, held: Held) {
        self.buffered_other += held.message.len();
        self.held.push_back(held);
    }
    fn ack(&mut self, owner: ClientId, peer: PeerId, id: [u8; 8]) -> Result<(), Error> {
        let mut out = message(1203, 48)?;
        out[8..16].copy_from_slice(&id);
        out[16..48].copy_from_slice(&peer.0);
        self.emit(owner, out)
    }
    /// Process one complete local frame. Local role/framing errors belong to this
    /// connection; remote malformed frames are acknowledged/dropped in isolation.
    /// `now` asserts shared coordinates; independent clocks must use receive_at.
    pub fn receive(
        &mut self,
        id: &ClientId,
        input: &[u8],
        now: u64,
        signer: &mut impl Signer,
        entropy: &mut impl Entropy,
    ) -> Result<ReceiveOutcome, Error> {
        self.receive_at(id, input, Times::shared_coordinate(now), signer, entropy)
    }
    /// Process an actual original local frame with independent clock inputs.
    /// Mono owns every scheduling/RTT/retention comparison; actual absolute
    /// owns the successful validation's exact cache expiration. Original source,
    /// role, opaque-message and signature boundaries are unchanged.
    pub fn receive_at(
        &mut self,
        id: &ClientId,
        input: &[u8],
        times: Times,
        signer: &mut impl Signer,
        entropy: &mut impl Entropy,
    ) -> Result<ReceiveOutcome, Error> {
        self.receive_from_at(id, input.into(), times, signer, entropy)
    }
    /// Process complete IPC input whose backing storage may transfer on admission.
    /// A CORE SEND with matching headroom can move into the TX queue. Direct
    /// communicator payloads, including reliable inner messages, can transfer
    /// through receive staging to CORE after admission.
    ///
    /// # Errors
    ///
    /// Returns framing, role, time or resource errors. Pumping the queue can
    /// separately report a deferral or error after the input is already admitted.
    pub fn receive_from_at(
        &mut self,
        id: &ClientId,
        input: FrameInput<'_>,
        times: Times,
        signer: &mut impl Signer,
        entropy: &mut impl Entropy,
    ) -> Result<ReceiveOutcome, Error> {
        self.receive_inner(id, input, times, signer, entropy, ReceiveMode::Domain(None))
    }
    /// Process one original communicator input which can depend on this DV
    /// source. The same bounded framing, reassembly and inbox retain the
    /// original flow-control token and first-byte targets.
    pub fn receive_dv_at(
        &mut self,
        input: dv_bridge::NativeInput<'_>,
        times: Times,
        signer: &mut impl Signer,
        entropy: &mut impl Entropy,
    ) -> Result<ReceiveOutcome, Error> {
        self.check_native_input(&input, times)?;
        let original = input.origin();
        self.receive_inner(
            input.owner,
            input.frame,
            times,
            signer,
            entropy,
            ReceiveMode::Domain(Some(original)),
        )
    }
    fn check_native_input<'a>(
        &self,
        input: &'a dv_bridge::NativeInput<'_>,
        times: Times,
    ) -> Result<communicator::Request<'a>, Error> {
        self.validate_times(times)?;
        self.dv_check_source(input.source)?;
        if input.until.0 == u64::MAX
            || times.monotonic().0 >= input.until.0
            || input.absolute_until.as_micros() == u64::MAX
            || times.absolute() >= input.absolute_until
        {
            return Err(Error::Deadline);
        }
        let request = communicator::Request::decode(input.frame.bytes())?;
        let communicator::Request::Incoming {
            flow_control,
            flow_id,
            peer,
            message,
            ..
        } = request
        else {
            return Err(Error::Unsupported);
        };
        if p2p::DvFrame::classify(message).is_none() {
            return Err(Error::Unsupported);
        }
        // A duplicate token cannot acquire a second debt or acknowledge away
        // the original retained envelope. Refuse before any shared mutation.
        if flow_control && self.dv_flow_in_use(input.owner, peer, flow_id) {
            return Err(Error::Conflict);
        }
        Ok(request)
    }
    fn receive_inner(
        &mut self,
        id: &ClientId,
        frame: FrameInput<'_>,
        times: Times,
        signer: &mut impl Signer,
        entropy: &mut impl Entropy,
        mode: ReceiveMode<'_>,
    ) -> Result<ReceiveOutcome, Error> {
        let input = frame.bytes();
        let native = mode.native();
        let now = times.monotonic().0;
        // Preserve clock-error preflight without letting rejected ownership or
        // signing authority commit shared logical time for another live owner.
        self.validate_times(times)?;
        if signer.identity() != self.identity {
            return Err(Error::Authentication);
        }
        let client = self.client(id)?;
        self.time_at(times)?;
        self.burst_maintenance(times)?;
        self.expire_address_creates(now);
        let kind = Frame::decode(input)?.header().message_type().value();
        if matches!(kind, 1250 | 1255) {
            if kind == 1255 {
                return self.receive_links_at(id, input, times, signer, monitor::Links::direct());
            }
            return self.monitor_start(
                id,
                gnunet_wire::official::transport_monitor::Request::decode(input)?,
            );
        }
        if self.clients[client].role == Role::Monitor {
            return Err(Error::PermissionDenied);
        }
        if self.clients[client].role == Role::Core || kind == 360 {
            let request = CoreRequest::decode(input)?;
            match request {
                CoreRequest::Start(start) => {
                    if self.clients[client].role != Role::Unregistered {
                        return Err(Error::Malformed);
                    }
                    if start.options & 1 != 0 && start.identity != self.identity {
                        return Err(Error::Authentication);
                    }
                    self.clients[client].role = Role::Core;
                    self.clients[client].payload = start.options & 2 != 0;
                    for i in 0..self.peers.len() {
                        if self.peers[i].is_connected() {
                            self.core_frame(
                                id.clone(),
                                CoreResponse::Connected(self.peers[i].id()),
                            )?;
                        }
                    }
                }
                CoreRequest::Send { peer, priority, .. } => {
                    if self.clients[client].role != Role::Core {
                        return Err(Error::PermissionDenied);
                    }
                    if let Some(slot) = self.peers.position(peer)
                        && self.peers[slot].is_connected()
                    {
                        let mut frame = frame;
                        frame.skip_prefix(gnunet_client::transport::SEND_PREFIX_LEN)?;
                        let mut job = self.prepare_job(
                            None,
                            slot,
                            frame,
                            Some(id.clone()),
                            Traffic::Payload,
                        )?;
                        job.preferences = priority;
                        self.commit_job(job);
                    } else {
                        self.core_frame(id.clone(), CoreResponse::SendCredit(peer))?;
                    }
                }
                CoreRequest::ReceiveContinue { peer, increase } => {
                    if self.clients[client].role != Role::Core {
                        return Err(Error::PermissionDenied);
                    }
                    // A late aggregate delta for a lost link releases no debt.
                    if let Some(p) = self
                        .peers
                        .position(peer)
                        .filter(|&p| self.peers[p].is_connected())
                    {
                        self.grant_receive_window(p, id, increase)?;
                    }
                }
            }
        } else if self.clients[client].role == Role::Application || matches!(kind, 1300..=1302) {
            if kind == 1302 {
                let request = crate::application::ValidateAddress::decode(input)?;
                let _admission = self.validate_address(request, now)?;
            } else {
                if !matches!(
                    self.clients[client].role,
                    Role::Unregistered | Role::Application
                ) {
                    return Err(Error::PermissionDenied);
                }
                let (preference, cancel) = crate::application::Preference::decode(input)?;
                if cancel {
                    self.demands.cancel(id, preference.peer)?;
                } else if preference.peer != self.identity {
                    let connected = self
                        .peers
                        .find(preference.peer)
                        .is_some_and(Peer::is_connected);
                    self.demands.add(id, preference, now, connected)?;
                }
            }
            if self.clients[client].role == Role::Unregistered {
                self.clients[client].role = Role::Application;
            }
        } else {
            let request = communicator::Request::decode(input)?;
            if let communicator::Request::Register {
                characteristics,
                prefix,
                can_burst,
            } = request
            {
                if self.clients[client].role != Role::Unregistered {
                    return Err(Error::Malformed);
                }
                // A registered receive-only communicator has the empty C
                // prefix, distinct from an unregistered/missing prefix. It may
                // still receive a backchannel addressed to that exact word.
                self.clients[client].prefix = Some(copy(prefix)?);
                self.clients[client].role = Role::Communicator;
                self.clients[client].can_burst = can_burst;
                self.clients[client].reliable =
                    characteristics == communicator::Characteristics::Reliable;
            } else {
                if self.clients[client].role != Role::Communicator {
                    return Err(Error::PermissionDenied);
                }
                match request {
                    communicator::Request::QueueSetup { queue, address } => {
                        if queue.mtu <= 32 {
                            return Err(Error::Unsupported);
                        }
                        if self.routes.len() == self.limits.queues
                            || self.routes.queue_index(id, queue.peer, queue.id).is_some()
                        {
                            return Err(Error::Capacity);
                        }
                        let peer_admission = self.reserve_peer(queue.peer)?;
                        self.routes.reserve(self.limits.queues)?;
                        let mut nonce = [0; 32];
                        entropy.fill(&mut nonce)?;
                        let route = self.route_serial.checked_add(1).ok_or(Error::Overflow)?;
                        let route_index = self.routes.len();
                        let inherited = self
                            .routes
                            .for_peer(queue.peer)
                            .map(Route::valid_until)
                            .filter(|&until| until > now)
                            .max()
                            .unwrap_or(0);
                        let native_address = copy(address)?;
                        let challenge = if queue.mtu >= 48 && queue.length > 0 {
                            Some(self.prepare_job(
                                Some(route),
                                peer_admission.slot(),
                                Challenge { nonce, origin: now }.encode().as_slice().into(),
                                None,
                                Traffic::Control,
                            )?)
                        } else {
                            None
                        };
                        // SETUP owns its peer, route and original challenge
                        // only after every required slot and frame is ready.
                        let _slot = self.peers.commit(peer_admission, now);
                        self.route_serial = route;
                        self.routes.push(Route::new(
                            id.clone(),
                            queue,
                            native_address,
                            route,
                            nonce,
                            times,
                            inherited,
                        ));
                        if let Some(i) = self.address_creates.iter().position(|r| {
                            r.owner == *id && r.peer == queue.peer && r.address == address
                        }) {
                            self.remove_address_create(i);
                        }
                        if let Some(job) = challenge {
                            self.commit_job(job);
                            self.note_queued_challenge(route_index, times);
                        }
                    }
                    communicator::Request::QueueUpdate(queue) => {
                        if queue.mtu <= 32 {
                            return Err(Error::Unsupported);
                        }
                        let index = self
                            .routes
                            .queue_index(id, queue.peer, queue.id)
                            .ok_or(Error::Stale)?;
                        let q = &mut self.routes[index];
                        let (available, unlimited) = if queue.length == u64::MAX {
                            (u64::MAX, true)
                        } else {
                            let Some(available) = q.available.checked_add(queue.length) else {
                                return Ok(ReceiveOutcome::Rejected(QueueRejection {
                                    client: id.clone(),
                                    peer: queue.peer,
                                    queue: queue.id,
                                    reason: Error::Overflow,
                                }));
                            };
                            (available, false)
                        };
                        let previously_usable =
                            q.description.mtu >= 48 && (q.unlimited || q.available > 0);
                        q.description = Queue {
                            peer: q.description.peer,
                            id: q.description.id,
                            ..queue
                        };
                        q.available = available;
                        q.unlimited = unlimited;
                        if !previously_usable
                            && queue.mtu >= 48
                            && queue.length > 0
                            && q.valid_until() <= now
                        {
                            // Packet credit recovery does not invalidate an
                            // already checked address or advance its renewal.
                            q.schedule_challenge(times, now);
                            if q.valid_until() == 0
                                && now.saturating_sub(q.challenge_first) > UNCONFIRMED
                            {
                                q.challenge_pending = false;
                                q.challenge_first = now;
                                q.challenge_last = now;
                            }
                        }
                    }
                    communicator::Request::QueueDown { peer, id: qid } => {
                        self.route_down(id, peer, qid)?
                    }
                    communicator::Request::Incoming {
                        flow_control,
                        flow_id,
                        validity,
                        peer,
                        ..
                    } => self.receive_incoming(
                        id,
                        IncomingPacket {
                            peer,
                            validity,
                            token: flow_control.then_some(flow_id),
                        },
                        frame,
                        native,
                        times,
                        signer,
                    )?,
                    communicator::Request::Sent {
                        message_id,
                        queue,
                        peer,
                        status,
                    } => {
                        let original = self.callbacks.lookup(message_id);
                        if original
                            .as_ref()
                            .is_some_and(|a| !a.key().matches_queue(&self.peers, id, peer, queue))
                        {
                            // A known MID belongs to a different original
                            // owner/peer/queue; it has no authority here.
                            return Err(Error::Stale);
                        }
                        // A DV send can still own a late callback after the
                        // ordinary attempt history has been evicted.
                        self.dv_bridge.sent(id, peer, queue, message_id, status);
                        if let Some(original) = original {
                            if let LocatedAttempt::Active(i, _) = original {
                                // The physical callback has been consumed even
                                // if later route cleanup reports an error.
                                let attempt = self.callbacks.complete(i)?;
                                if let Some(record) = attempt.remote_record {
                                    self.remote_acks.local_done(record, attempt.message_id);
                                }
                                if !attempt.retired {
                                    if let Some(q) = self.routes.by_serial_mut(attempt.route) {
                                        q.inflight =
                                            q.inflight.checked_sub(1).ok_or(Error::Overflow)?;
                                    }
                                    if status != 1 {
                                        self.route_down(id, peer, queue)?;
                                    }
                                }
                            }
                        } else {
                            // A delayed callback may outlive its bounded
                            // tombstone or old physical owner. Unknown IDs do
                            // not mutate a replacement or close a shared MQ.
                            self.ignored_local_callbacks =
                                self.ignored_local_callbacks.saturating_add(1);
                        }
                    }
                    communicator::Request::Backchannel {
                        peer,
                        message: inner,
                        communicator: target,
                    } => {
                        let size = 4usize
                            .checked_add(inner.len())
                            .and_then(|n| n.checked_add(target.len()))
                            .and_then(|n| n.checked_add(1))
                            .ok_or(Error::Overflow)?;
                        // The official backchannel is best effort. No route or
                        // no fitting direct control route creates no pending job.
                        if !self
                            .peers
                            .find(peer)
                            .is_some_and(|p| self.control_route_fits(p, size))
                        {
                            self.backchannel_drop(Error::NotReady);
                        } else if !self.control_room(size) {
                            self.backchannel_drop(Error::Capacity);
                        } else {
                            let mut out = message(1213, size)?;
                            p2p::Backchannel {
                                message: inner,
                                communicator: target,
                            }
                            .encode(&mut out)?;
                            self.enqueue(None, peer, &out, None, Traffic::Control)?;
                        }
                    }
                    communicator::Request::Created {
                        request_id,
                        success,
                    } => {
                        if let Some(i) = self
                            .address_creates
                            .iter()
                            .position(|r| r.owner == *id && r.wire == request_id && !r.accepted)
                        {
                            if success {
                                self.address_creates[i].accepted = true;
                            } else {
                                self.remove_address_create(i);
                            }
                        }
                    }
                    communicator::Request::AddAddress {
                        id,
                        validity,
                        network,
                        address,
                    } => {
                        match self.local_addresses.add(
                            &self.clients[client].id,
                            id,
                            address,
                            network,
                            validity,
                        ) {
                            Ok(()) => {}
                            Err(Error::Capacity) => {
                                return Ok(ReceiveOutcome::AddressRejected(
                                    crate::addresses::AddressRejection {
                                        client: self.clients[client].id.clone(),
                                        address_id: id,
                                        reason: Error::Capacity,
                                    },
                                ));
                            }
                            Err(error) => return Err(error),
                        }
                    }
                    communicator::Request::DeleteAddress(id) => {
                        self.local_addresses.remove(&self.clients[client].id, id)
                    }
                    communicator::Request::BurstFinished => {
                        if !self.burst_finished(id) {
                            self.ignored_local_callbacks =
                                self.ignored_local_callbacks.saturating_add(1);
                        }
                    }
                    communicator::Request::Register { .. } => return Err(Error::Malformed),
                }
            }
        }
        let status = match mode {
            ReceiveMode::Domain(_) => self.pump(now, entropy, false)?,
            ReceiveMode::Maintenance(_) => WorkStatus::Ready,
        };
        self.refresh_monitors();
        Ok(match status {
            WorkStatus::Ready => ReceiveOutcome::Accepted,
            WorkStatus::Deferred(reason) => ReceiveOutcome::WorkDeferred(reason),
        })
    }
    fn network(
        &mut self,
        owner: &ClientId,
        peer: PeerId,
        input: &mut FrameInput<'_>,
        timing: PacketTiming,
        times: Times,
        signer: &mut impl Signer,
    ) -> Result<NetworkStep, Error> {
        if !self.routes.for_peer(peer).any(|q| q.owner == *owner) {
            return Err(Error::Authentication);
        }
        self.network_peer_from(
            PacketOrigin::Communicator(owner),
            peer,
            input,
            timing,
            times,
            signer,
        )
    }
    fn network_box(
        &mut self,
        peer: PeerId,
        input: &mut FrameInput<'_>,
        times: Times,
        signer: &mut impl Signer,
    ) -> Result<NetworkStep, Error> {
        self.network_peer_from(
            PacketOrigin::AuthenticatedBox,
            peer,
            input,
            PacketTiming::unbound(0),
            times,
            signer,
        )
    }
    fn network_peer_from(
        &mut self,
        origin: PacketOrigin<'_>,
        peer: PeerId,
        frame: &mut FrameInput<'_>,
        timing: PacketTiming,
        times: Times,
        signer: &mut impl Signer,
    ) -> Result<NetworkStep, Error> {
        let input = frame.bytes();
        let now = times.monotonic().0;
        let p = self.ensure_peer(peer, now)?;
        self.peers[p].last_inbound = now;
        self.peers[p].liveness_expired = false;
        match Frame::decode(input)?.header().message_type().value() {
            1303 => {
                let PacketOrigin::Communicator(owner) = origin else {
                    return Err(Error::Unsupported);
                };
                let challenge = Challenge::decode(input)?;
                if !self.control_route_fits(&self.peers[p], 120) || !self.control_room(120) {
                    return Ok(NetworkStep::Processed(false));
                }
                let lifetime = timing.validity.min(p2p::MAX_VALIDITY);
                if signer.validation_mode() == crate::signing::ValidationMode::Deferred {
                    let route = self
                        .routes
                        .for_peer(peer)
                        .find(|q| q.owner == *owner)
                        .ok_or(Error::Stale)?
                        .serial;
                    self.signing.stage(crate::signing::Context {
                        owner: owner.clone(),
                        peer,
                        route,
                        signer: self.identity,
                        nonce: challenge.nonce,
                        origin: challenge.origin,
                        lifetime,
                        now,
                    })?;
                    return Ok(NetworkStep::Processed(false));
                }
                let signature = signer
                    .sign_validation(&Validation::signed_region(&challenge.nonce, lifetime))?;
                self.enqueue(
                    None,
                    peer,
                    &Validation {
                        signature,
                        nonce: challenge.nonce,
                        origin: challenge.origin,
                        validity: lifetime,
                    }
                    .encode(),
                    None,
                    Traffic::Control,
                )?;
            }
            1304 => {
                // A response may return through an authenticated DV BOX. Its
                // signature, challenge and origin still select the original
                // pending direct queue below; the carrier grants no route.
                let response = Validation::decode(input)?;
                response.verify(peer.0)?;
                let q = self
                    .routes
                    .peer_indices(peer)
                    .find(|&index| {
                        let q = &self.routes[index];
                        q.challenge_pending
                            && q.nonce == response.nonce
                            && q.challenge_first <= response.origin
                            && response.origin <= q.challenge_last
                    })
                    .ok_or(Error::Replay)?;
                // Official cache permission and local reachability validation
                // have different duration caps, as well as different clocks.
                let cache_lifetime = response.validity.min(p2p::MAX_VALIDITY);
                let lifetime = cache_lifetime.min(p2p::VALIDATION_INTERVAL);
                if lifetime == 0 {
                    return Err(Error::Authentication);
                }
                let until = match times.monotonic_after(RelativeTime::from_micros(lifetime)) {
                    Ok(value) => value.0,
                    Err(error) => return Ok(NetworkStep::LocalFailure(error)),
                };
                let cache_until =
                    match times.absolute_after(RelativeTime::from_micros(cache_lifetime)) {
                        Ok(value) => value,
                        Err(error) => return Ok(NetworkStep::LocalFailure(error)),
                    };
                if self.output.len() >= self.limits.messages {
                    return Err(Error::Capacity);
                }
                self.output.push_back(Output::Validated {
                    peer,
                    address: copy(&self.routes[q].address)?,
                    until: cache_until.as_micros(),
                });
                self.routes.set_valid_until(q, until);
                self.routes[q].monitor_last_validation = times.absolute().as_micros();
                self.routes[q].monitor_valid_until =
                    cache_until.as_micros() - cache_lifetime + lifetime;
                self.routes[q].monitor_rtt = Some(now.saturating_sub(response.origin));
                self.routes[q].schedule_challenge(times, until.saturating_sub(lifetime / 8));
                self.routes[q].challenge_pending = false;
                self.peers[p].rtt = now.saturating_sub(response.origin);
                self.validations = self.validations.saturating_add(1);
                if self.set_peer_connected(p, true) {
                    self.notify(peer, true)?;
                }
                self.peers[p].flow_dirty = true;
            }
            1221 => {
                let update = Flow::decode(input)?;
                if update.sender_time < self.peers[p].remote_time {
                    return Err(Error::Replay);
                }
                // C computes used + (reported - used). Store unsigned anchors
                // instead: DEFAULT + reported + newly released bytes. This also
                // handles a legal reverse counter after the other direction reset.
                let outstanding = self.peers[p]
                    .inbound_used
                    .checked_sub(self.peers[p].inbound_released)
                    .ok_or(Error::Overflow)?;
                p2p::DEFAULT_WINDOW
                    .checked_add(update.outbound_sent)
                    .and_then(|n| n.checked_add(outstanding))
                    .ok_or(Error::Overflow)?;
                let reset = self.peers[p]
                    .remote_sequence
                    .is_some_and(|s| update.sequence < s);
                let changed = self.peers[p].outbound_window != update.inbound_window;
                let released = self.peers[p].inbound_released;
                self.peers[p].remote_sequence = Some(update.sequence);
                self.peers[p].remote_time = update.sender_time;
                self.peers[p].remote_burst_rtt = update.rtt;
                self.peers[p].loss_anchor_sent = update.outbound_sent;
                self.peers[p].loss_anchor_released = released;
                if reset {
                    self.peers[p].outbound_used = 0;
                }
                self.peers[p].outbound_window = update.inbound_window;
                // Burst readiness is synchronization metadata, not a FLOW
                // acknowledgement. Stable direct peers may remain not ready.
                if changed || update.outbound_window != self.inbound_window(p)? {
                    self.peers[p].flow_dirty = true;
                }
                if let Err(error) = self.burst_flow(peer, update, times) {
                    return Ok(NetworkStep::LocalFailure(error));
                }
            }
            1213 => {
                let envelope = p2p::Backchannel::decode(input)?;
                // Delivery goes to one currently registered target prefix, not
                // the network carrier or a remembered/disconnected client token.
                if let Some(target) = self.clients.iter().find(|c| {
                    c.role == Role::Communicator
                        && c.prefix.as_deref() == Some(envelope.communicator)
                }) {
                    let target = target.id.clone();
                    if self.output.len() >= self.limits.messages + self.limits.control_messages {
                        self.backchannel_drop(Error::Capacity);
                    } else {
                        let mut out = match message(1220, 40 + envelope.message.len()) {
                            Ok(out) => out,
                            Err(error) => return Ok(NetworkStep::LocalFailure(error)),
                        };
                        out[8..40].copy_from_slice(&peer.0);
                        out[40..].copy_from_slice(envelope.message);
                        self.output.push_back(Output::Frame {
                            client: target,
                            bytes: OwnedFrame::new(out).into(),
                        });
                    }
                } else {
                    self.backchannel_drop(Error::NotFound);
                }
            }
            1214 => return self.fragment(p, input, times, timing.native_expiry),
            1216 => {
                let boxed = p2p::Reliable::decode(input)?;
                let inner = Frame::decode(boxed.message)?
                    .header()
                    .message_type()
                    .value();
                if matches!(inner, 1214 | 1216) {
                    return Err(Error::Unsupported);
                }
                let uuid = boxed.uuid;
                let expiry = Expiry::monotonic(
                    now.checked_add(crate::fragment::EXPIRY)
                        .ok_or(Error::Overflow)?,
                );
                frame.skip_prefix(p2p::RELIABLE_HEADER_LEN)?;
                // Countdown is an upper bound, and the protocol permits an
                // earlier ACK. Keep the bounded immediate batching policy.
                self.peers[p].fragment_acks.record(uuid, now);
                return Ok(NetworkStep::Decapsulated {
                    inner: InnerMessage::Suffix,
                    expiry,
                });
            }
            1217 => {
                for (delay, uuid) in p2p::acknowledgements(input)? {
                    let Some(ack) = self.remote_acks.acknowledged(p, uuid, delay, now) else {
                        continue;
                    };
                    if let Some(job) = self
                        .jobs
                        .iter_mut()
                        .find(|j| j.id == ack.job && j.peer_slot == p)
                        && let Some(coverage) = job.coverage.as_mut()
                    {
                        coverage.mark(ack.span);
                        self.remote_acks.settled(job.id, coverage, ack.span, now);
                        if let Some(rtt) = ack.rtt {
                            self.peers[p].rtt = rtt;
                        }
                    }
                }
            }
            // These active network families remain explicit required branches;
            // refusing them never converts a control envelope into CORE plaintext.
            1218 | 1219 => {
                if matches!(origin, PacketOrigin::Communicator(_)) && self.dv_accepting() {
                    return Ok(NetworkStep::Diverted);
                }
                return Err(Error::Unsupported);
            }
            _ => return self.deliver(p, peer, frame).map(NetworkStep::Processed),
        }
        Ok(NetworkStep::Processed(false))
    }
    fn fragment(
        &mut self,
        p: usize,
        input: &[u8],
        times: Times,
        native_expiry: Option<Expiry>,
    ) -> Result<NetworkStep, Error> {
        let now = times.monotonic();
        if !self.peers[p].is_connected() {
            return Err(Error::Authentication);
        }
        let fragment = p2p::Fragment::decode(input)?;
        let source = self.dv_current_source().map(dv_bridge::Source::epoch);
        let completed = self.assemblies.receive(
            reassembly::Input {
                peer: p,
                source,
                now,
                native_expiry,
                fragment,
            },
            &self.limits,
            self.buffered_other,
        )?;
        let step = if let Some(reassembly::Complete {
            body,
            mut expiry,
            native_expiry,
        }) = completed
        {
            let kind = Frame::decode(body.bytes())?.header().message_type().value();
            if matches!(kind, 1214 | 1216) {
                return Err(Error::Unsupported);
            }
            // Preserve the protocol reassembly TTL for ordinary payloads.
            // DV admission uses the earliest original native fragment bounds.
            if matches!(kind, crate::dv::LEARN_TYPE | crate::dv::BOX_TYPE)
                && let Some(native) = native_expiry
            {
                expiry = expiry.tighten(native);
                if expiry.expired(times) {
                    return Err(Error::Deadline);
                }
            }
            NetworkStep::Decapsulated {
                inner: InnerMessage::Owned(body),
                expiry,
            }
        } else {
            NetworkStep::Processed(false)
        };
        // This records the attempt, independently of assembly or delivery.
        self.peers[p].fragment_acks.record(fragment.ack, now.0);
        Ok(step)
    }
    fn flush_fragment_acks(&mut self, now: u64) -> Result<(), Error> {
        for p in 0..self.peers.len() {
            let peer = self.peers[p].id();
            // ACKs are best effort; their original receipt cannot become an
            // immortal control Job while a return carrier shrinks or vanishes.
            self.peers[p].fragment_acks.expire(now);
            if self.peers[p].fragment_acks.is_empty() {
                continue;
            }
            let direct_mtu = self
                .routes
                .for_peer(peer)
                .filter(|q| {
                    self.clients.iter().any(|c| c.id == q.owner) && (q.unlimited || q.available > 0)
                })
                .map(|q| {
                    usize::try_from(q.description.mtu)
                        .unwrap_or(usize::MAX)
                        .min(communicator::MAX_INCOMING_MESSAGE_LEN)
                })
                .max();
            // Ultimate DV peers have no physical communicator queue. Their
            // actual installed path also carries standard reliability ACKs.
            // A small direct fallback cannot hide a usable virtual carrier;
            // transmit_job still rechecks which current route fits this control.
            let virtual_mtu = self.peers[p].virtual_mtu(now).map(|mtu| mtu.inner());
            let Some(mtu) = direct_mtu.into_iter().chain(virtual_mtu).max() else {
                continue;
            };
            let count = self.peers[p]
                .fragment_acks
                .len()
                .min(mtu.saturating_sub(8) / 24)
                .min(
                    (self.limits.bytes + self.limits.control_bytes)
                        .saturating_sub(self.buffered_bytes())
                        .saturating_sub(8)
                        / 24,
                );
            let size = 8 + count * 24;
            if count == 0
                || self.jobs.len() >= self.limits.messages + self.limits.control_messages
                || self
                    .buffered_bytes()
                    .checked_add(size)
                    .ok_or(Error::Overflow)?
                    > self.limits.bytes + self.limits.control_bytes
            {
                continue;
            }
            let first = self.peers[p]
                .fragment_acks
                .iter()
                .take(count)
                .map(|ack| ack.received)
                .min()
                .ok_or(Error::NotFound)?;
            let expires = first
                .saturating_add(crate::fragment::EXPIRY)
                .min(u64::MAX - 1);
            let job = self.job_serial.checked_add(1).ok_or(Error::Overflow)?;
            self.jobs
                .reserve(self.limits.messages + self.limits.control_messages, false)?;
            let mut entries = [(0, [0; 16]); MAX_FRAGMENT_ACKS];
            for (slot, pending) in entries
                .iter_mut()
                .zip(self.peers[p].fragment_acks.iter())
                .take(count)
            {
                *slot = (now.saturating_sub(pending.received), pending.id);
            }
            let counter = self.peers[p].ack_counter.wrapping_add(count as u32);
            let mut body = Payload::zeroed(size)?;
            p2p::encode_acknowledgements(counter, &entries[..count], body.as_mut_slice())?;
            self.commit_job(Job {
                id: job,
                preferences: 0,
                coverage: None,
                whole_sent: false,
                expires,
                deferred: None,
                route: None,
                peer_slot: p,
                message: body,
                fragment: None,
                origin: None,
                core: None,
                traffic: Traffic::Control,
            });
            self.peers[p].fragment_acks.release(count);
            self.peers[p].ack_counter = counter;
        }
        Ok(())
    }
    fn release_callbacks(&mut self, p: usize) -> Result<(), Error> {
        if self.peers[p].core_window <= 0 {
            return Ok(());
        }
        let peer = self.peers[p].id();
        for i in 0..self.peers[p].received.len() {
            if let Some((owner, token)) = self.peers[p].received[i].ack.take()
                && self.client(&owner).is_ok()
            {
                self.ack(owner, peer, token)?;
            }
        }
        Ok(())
    }
    fn window_after_release(&self, p: usize, released: u64) -> Result<u64, Error> {
        p2p::DEFAULT_WINDOW
            .checked_add(self.peers[p].loss_anchor_sent)
            .and_then(|n| {
                released
                    .checked_sub(self.peers[p].loss_anchor_released)
                    .and_then(|release| n.checked_add(release))
            })
            .ok_or(Error::Overflow)
    }
    fn inbound_window(&self, p: usize) -> Result<u64, Error> {
        self.window_after_release(p, self.peers[p].inbound_released)
    }
    fn route_down(&mut self, owner: &ClientId, peer: PeerId, id: u32) -> Result<(), Error> {
        self.routes.remove_queue(owner, peer, id);
        for attempt in self.callbacks.iter_mut() {
            if attempt.key.matches_queue(&self.peers, owner, peer, id) {
                attempt.retired = true;
                if let Some(record) = attempt.remote_record {
                    self.remote_acks.local_done(record, attempt.key.message_id);
                }
            }
        }
        self.retire_signing(self.last_monotonic);
        if let Some(slot) = self.peers.position(peer) {
            self.refresh_peer(slot, self.peer_paths(slot, self.last_monotonic))?;
        }
        Ok(())
    }
    fn peer_paths(&self, slot: usize, now: u64) -> PathState {
        let peer = &self.peers[slot];
        if peer.virtual_mtu(now).is_some() {
            return PathState::Reachable;
        }
        self.routes.direct_paths(peer.id(), now)
    }
    // Exact output count for the existing refresh transition. Both native
    // queue retirement and virtual-path withdrawal preflight this same policy.
    fn refresh_outputs(&self, slot: usize, paths: PathState) -> Result<usize, Error> {
        let p = &self.peers[slot];
        let peer = p.id();
        let lost = p.is_connected() && paths != PathState::Reachable;
        if !lost && paths != PathState::Absent {
            return Ok(0);
        }
        let notifications = if lost {
            self.clients.iter().filter(|c| c.role == Role::Core).count()
        } else {
            0
        };
        let received = p
            .received
            .iter()
            .filter(|r| {
                r.ack
                    .as_ref()
                    .is_some_and(|(owner, _)| self.client(owner).is_ok())
            })
            .count();
        let held = self
            .held
            .iter()
            .filter(|h| h.peer == peer && h.token.is_some() && self.client(&h.owner).is_ok())
            .count();
        let credits = self
            .jobs
            .iter()
            .filter(|j| {
                j.peer_slot == slot
                    && (!j.traffic.is_control() || paths == PathState::Absent)
                    && j.core
                        .as_ref()
                        .is_some_and(|owner| self.client(owner).is_ok())
            })
            .count();
        notifications
            .checked_add(received)
            .and_then(|n| n.checked_add(held))
            .and_then(|n| n.checked_add(credits))
            .ok_or(Error::Overflow)
    }
    fn refresh_peer(&mut self, p: usize, paths: PathState) -> Result<(), Error> {
        let peer = self.peers[p].id();
        let lost = paths != PathState::Reachable && self.set_peer_connected(p, false);
        if lost {
            self.notify(peer, false)?;
        }
        if lost || paths == PathState::Absent {
            self.assemblies.discard_peer(p);
            self.peers[p].fragment_acks = FragmentAcks::default();
            while let Some(receipt) = self.peers[p].received.pop_front() {
                self.buffered_other -= receipt.charge;
                if let Some((owner, token)) = receipt.ack
                    && self.client(&owner).is_ok()
                {
                    self.ack(owner, peer, token)?;
                }
            }
            self.peers[p].received = VecDeque::new();
            let count = self.held.len();
            for _ in 0..count {
                if let Some(held) = self.held.pop_front() {
                    if held.peer == peer {
                        self.buffered_other -= held.message.len();
                        if let Some(token) = held.token
                            && self.client(&held.owner).is_ok()
                        {
                            self.ack(held.owner, peer, token)?;
                        }
                    } else {
                        self.held.push_back(held);
                    }
                }
            }
            let count = self.jobs.len();
            for _ in 0..count {
                let Some(job) = self.jobs.front() else {
                    break;
                };
                if job.peer_slot != p || (job.traffic.is_control() && paths != PathState::Absent) {
                    self.jobs.rotate_front();
                    continue;
                }
                let job = self.jobs.remove(0).ok_or(Error::Stale)?;
                self.buffered_other -= job.charge();
                self.remote_acks.remove_job(job.id);
                self.dv_bridge.job_retired(&job);
                if let Some(core) = job.core
                    && self.client(&core).is_ok()
                {
                    self.core_frame(core, CoreResponse::SendCredit(peer))?;
                }
            }
            self.peers[p].core_window = 4;
            if paths == PathState::Absent {
                self.peers[p].remote_sequence = None;
                self.peers[p].remote_time = 0;
                self.peers[p].outbound_window = p2p::DEFAULT_WINDOW;
                self.peers[p].outbound_used = 0;
                self.peers[p].inbound_used = 0;
                self.peers[p].inbound_released = 0;
                self.peers[p].loss_anchor_sent = 0;
                self.peers[p].loss_anchor_released = 0;
                self.peers[p].flow_dirty = true;
            }
        }
        Ok(())
    }
    // All fallible storage/entropy/wire preflight precedes the original commit.
    fn transmit_job(
        &mut self,
        job: &mut Job,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Option<bool>, Error> {
        if job.complete() {
            return Ok(Some(true));
        }
        let control = job.traffic.is_control();
        let bypass = job.traffic.bypasses_flow();
        let p = job.peer_slot;
        let peer = self.peers[p].id();
        let attempt_limit = self.limits.messages
            + if control {
                self.limits.control_messages
            } else {
                0
            };
        if self.callbacks.len() >= attempt_limit {
            return Ok(None);
        }
        // Keep the original first eligible physical communicator. Its queue
        // priorities are comparable within that actual owner, not a global
        // transport preference supplied by an unrelated communicator. This
        // lets an ACK-backed UDP BOX queue supersede its KX fallback without
        // crossing owners or retargeting an explicitly route-bound control.
        let eligible = |candidate: &Route| {
            self.clients.iter().any(|c| c.id == candidate.owner)
                && (candidate.unlimited || candidate.available > 0)
                && (!control
                    || job.message.len()
                        <= (candidate.description.mtu as usize)
                            .min(communicator::MAX_INCOMING_MESSAGE_LEN))
                && (control || candidate.valid_until() > now)
        };
        let q = if let Some(serial) = job.route {
            self.routes.position(serial).filter(|&index| {
                let candidate = &self.routes[index];
                candidate.description.peer == peer && eligible(candidate)
            })
        } else {
            self.routes
                .peer_indices(peer)
                .fold(None, |selected: Option<usize>, index| {
                    let candidate = &self.routes[index];
                    if let Some(current) = selected
                        && (candidate.owner != self.routes[current].owner
                            || candidate.description.priority
                                <= self.routes[current].description.priority)
                    {
                        return selected;
                    }
                    if eligible(candidate) {
                        Some(index)
                    } else {
                        selected
                    }
                })
        };
        let virtual_path = if q.is_none() && job.route.is_none() {
            self.virtual_path(p, now)
        } else {
            None
        };
        if q.is_none() && virtual_path.is_none() {
            return Ok(None);
        }
        let reliable_direct = q.is_some_and(|q| {
            self.clients
                .iter()
                .any(|c| c.id == self.routes[q].owner && c.reliable)
        });
        let needs_ack = !control && !reliable_direct && job.preferences & 16 == 0;
        let fresh_offset = job.fresh_offset();
        let retry = if job.fresh() && (!needs_ack || self.remote_acks.room(job.id, p)) {
            None
        } else {
            let Some(c) = job.coverage.as_ref() else {
                return Ok(None);
            };
            let Some(r) = self.remote_acks.next(job.id, now, c) else {
                return Ok(None);
            };
            Some(r)
        };
        let candidate = retry.map_or(
            Span {
                start: fresh_offset,
                end: job.message.len(),
            },
            |r| r.span,
        );
        let mtu = q.map_or_else(
            || virtual_path.as_ref().map_or(0, |(_, mtu)| mtu.inner()),
            |q| {
                (self.routes[q].description.mtu as usize)
                    .min(communicator::MAX_INCOMING_MESSAGE_LEN)
            },
        );
        let reliable_prefix = if needs_ack {
            p2p::RELIABLE_HEADER_LEN
        } else {
            0
        };
        let fragmented = job.fragment.is_some() || job.message.len() + reliable_prefix > mtu;
        if control && fragmented {
            return Ok(None);
        }
        if fragmented && mtu <= p2p::FRAGMENT_HEADER_LEN {
            return Err(Error::TooLarge);
        }
        let boxed = needs_ack && !fragmented;
        let chunk = if fragmented {
            candidate.len().min(mtu - p2p::FRAGMENT_HEADER_LEN)
        } else {
            job.message.len()
        };
        let span = if fragmented {
            Span {
                start: candidate.start,
                end: candidate.start + chunk,
            }
        } else {
            Span {
                start: 0,
                end: job.message.len(),
            }
        };
        if span.end > job.message.len() || span.len() == 0 {
            return Err(Error::InvalidInput);
        }
        let network_len = chunk
            + if fragmented {
                p2p::FRAGMENT_HEADER_LEN
            } else {
                reliable_prefix
            };
        let debit = if bypass {
            self.peers[p].outbound_used
        } else {
            self.peers[p]
                .outbound_used
                .checked_add(network_len as u64)
                .ok_or(Error::Overflow)?
        };
        if !bypass && debit > self.peers[p].outbound_window {
            // The peer needs an actual FLOW exchange to correct observed loss;
            // do not wait for the long keepalive while a real window is blocked.
            self.peers[p].flow_dirty = true;
            self.peers[p].flow_next = self.peers[p].flow_next.min(now);
            return Ok(None);
        }
        let output_limit = self.limits.messages
            + if control {
                self.limits.control_messages
            } else {
                0
            };
        if self
            .output
            .len()
            .checked_add(usize::from(q.is_some()) + usize::from(job.core.is_some()))
            .ok_or(Error::Overflow)?
            > output_limit
        {
            return Ok(None);
        }
        let (staging_room, headroom) = if let Some((_, mtu)) = &virtual_path {
            let limit = self.limits.bytes
                + if control {
                    self.limits.control_bytes
                } else {
                    0
                };
            let room = limit.saturating_sub(self.buffered_bytes());
            let Some(spare) = room.checked_sub(network_len) else {
                return Ok(None);
            };
            if !self.dv_bridge.virtual_room(output_limit) {
                return Ok(None);
            }
            let box_prefix = mtu.overhead();
            let both = box_prefix + communicator::SEND_PREFIX_LEN;
            let headroom = if spare >= both {
                both
            } else if spare >= box_prefix {
                box_prefix
            } else {
                0
            };
            (Some(room), headroom)
        } else {
            (None, 0)
        };
        // Prepare any needed bitmap before publishing the send. This metadata
        // does not compete with the original's already promised payload bytes.
        let coverage = match (&job.coverage, needs_ack) {
            (Some(coverage), _) => coverage.prepare_span(span)?,
            (None, true) => {
                let coverage = Coverage::new(job.message.len(), fresh_offset)?;
                Some(coverage.prepare_span(span)?.unwrap_or(coverage))
            }
            (None, false) => None,
        };
        if !bypass
            && fragmented
            && job.fragment.is_none()
            && !needs_ack
            && job.coverage.is_none()
            && span.end < job.message.len()
        {
            self.jobs.reserve_fragment()?;
        }
        let next_mid = self.message_serial.checked_add(1).ok_or(Error::Overflow)?;
        let message_id = next_mid.to_be_bytes();
        let prefix = q
            .map(|q| SendPrefix::new(self.routes[q].description.id, message_id, peer, network_len))
            .transpose()?;
        let mut seed_to_commit = None;
        let mut serial_to_commit = None;
        let mut state = job.fragment.unwrap_or(FragmentSend {
            id: [0; 8],
            offset: fresh_offset,
        });
        if fragmented && job.fragment.is_none() {
            let seed = if let Some(seed) = self.fragment_seed {
                seed
            } else {
                let mut bytes = [0; 8];
                entropy.fill(&mut bytes)?;
                u64::from_be_bytes(bytes)
            };
            let serial = self.fragment_serial.checked_add(1).ok_or(Error::Overflow)?;
            state.id = seed.wrapping_add(serial).to_be_bytes();
            seed_to_commit = Some(seed);
            serial_to_commit = Some(serial);
        }
        let mut ack_to_commit = None;
        let ack = if boxed && retry.and_then(|r| r.uuid).is_some() {
            retry.and_then(|r| r.uuid).ok_or(Error::Stale)?
        } else if fragmented || boxed {
            let serial = self.ack_serial.checked_add(1).ok_or(Error::Overflow)?;
            let mut random = [0; 16];
            let mut selected = None;
            for _ in 0..8 {
                entropy.fill(&mut random)?;
                let hash = gnunet_crypto::hash256_parts(&[&random, &serial.to_be_bytes()]);
                let mut uuid = [0; 16];
                uuid.copy_from_slice(&hash[..16]);
                if self.remote_acks.unique(uuid) {
                    selected = Some(uuid);
                    break;
                }
            }
            let uuid = selected.ok_or(Error::Entropy)?;
            ack_to_commit = Some(serial);
            uuid
        } else {
            [0; 16]
        };
        let remote = if needs_ack {
            match self.remote_acks.prepare(retry, job.id, p, ack, span) {
                Ok(prepared) => Some(prepared),
                Err(Error::WouldBlock) => return Ok(None),
                Err(e) => return Err(e),
            }
        } else {
            None
        };
        let remote_id = remote.as_ref().map(outbound::PreparedRecord::id);
        let packet = match prefix {
            Some(prefix) if !fragmented && !boxed => Packet::DirectOriginal(prefix),
            prefix => Packet::encode(prefix, network_len, headroom, |out| {
                if fragmented {
                    p2p::Fragment {
                        offset: u16::try_from(span.start).map_err(|_| Error::Overflow)?,
                        total: u16::try_from(job.message.len()).map_err(|_| Error::TooLarge)?,
                        ack,
                        message_id: state.id,
                        body: &job.message[span.start..span.end],
                    }
                    .encode(out)?;
                } else if boxed {
                    p2p::Reliable {
                        countdown: 0,
                        uuid: ack,
                        message: &job.message,
                    }
                    .encode(out)?;
                } else {
                    out.copy_from_slice(&job.message);
                }
                Ok(())
            })?,
        };
        if let (Some(room), Packet::Encoded(bytes)) = (staging_room, &packet)
            && bytes.retained_bytes() > room
        {
            return Ok(None);
        }
        let credit = if job.core.is_some() {
            let mut bytes = message(364, 40)?;
            CoreResponse::SendCredit(peer).encode(&mut bytes)?;
            Some(bytes)
        } else {
            None
        };
        let expires = if job.expires == u64::MAX {
            now.checked_add(outbound::RETENTION)
                .ok_or(Error::Overflow)?
        } else {
            job.expires
        };
        let virtual_prepared = if let Some((path, _)) = virtual_path {
            Some(self.prepare_virtual(
                dv_bridge::VirtualPlan {
                    path,
                    job: job.id,
                    mid: message_id,
                    remote: remote_id,
                    expires,
                    control: bypass,
                    origin: job.origin.clone(),
                },
                output_limit,
            )?)
        } else {
            None
        };
        let direct_chunk = if let Some(q) = q
            && job.traffic.is_transfer()
        {
            Some(self.dv_prepare_chunk(job.id, q, message_id, span)?)
        } else {
            None
        };
        let attempt_slot = q
            .map(|_| self.callbacks.reserve(attempt_limit))
            .transpose()?;
        // This commit can reject only a stale prepared record, before mutation;
        // every later operation is over already reserved original storage.
        if let Some(prepared) = remote {
            self.remote_acks
                .commit(prepared, message_id, now, self.peers[p].rtt, boxed)?;
        }
        if let Some(coverage) = coverage {
            job.coverage = Some(coverage);
        }
        if retry.is_none() {
            if fragmented {
                state.offset = span.end;
            } else {
                job.whole_sent = true;
            }
        }
        if fragmented {
            job.fragment = Some(state);
        }
        if !needs_ack && let Some(c) = job.coverage.as_mut() {
            c.mark(span);
            self.remote_acks.settled(job.id, c, span, now);
        }
        let complete = job.complete();
        debug_assert!(complete || !matches!(&packet, Packet::DirectOriginal(_)));
        if let Some(q) = q {
            self.output.push_back(Output::Frame {
                client: self.routes[q].owner.clone(),
                bytes: packet.finish(&mut job.message).freeze().into(),
            });
        } else if let Some(prepared) = virtual_prepared {
            let bytes = packet.finish(&mut job.message);
            self.buffered_other += bytes.retained_bytes();
            let _key = self.dv_bridge.commit_virtual(prepared, bytes);
            job.expires = expires;
        }
        if let Some(bytes) = credit
            && let Some(core) = job.core.take()
        {
            self.output.push_back(Output::Frame {
                client: core,
                bytes: OwnedFrame::new(bytes).into(),
            });
        }
        if let Some((q, slot)) = q.zip(attempt_slot) {
            self.routes[q].inflight += 1;
            if !self.routes[q].unlimited {
                self.routes[q].available -= 1;
            }
            slot.commit(Attempt {
                key: AttemptKey {
                    owner: self.routes[q].owner.clone(),
                    peer_slot: p,
                    queue: self.routes[q].description.id,
                    route: self.routes[q].serial,
                    message_id,
                },
                retired: false,
                remote_record: remote_id,
                bytes: network_len,
                expires: if reliable_direct {
                    u64::MAX
                } else {
                    now.saturating_add(outbound::LOCAL_HANDOFF_TIMEOUT)
                },
            });
        }
        if let Some(chunk) = direct_chunk {
            self.dv_bridge.commit_chunk(chunk);
        }
        self.peers[p].outbound_used = debit;
        self.message_serial = next_mid;
        if let Some(seed) = seed_to_commit {
            self.fragment_seed = Some(seed);
        }
        if let Some(serial) = serial_to_commit {
            self.fragment_serial = serial;
        }
        if let Some(serial) = ack_to_commit {
            self.ack_serial = serial;
        }
        if needs_ack && job.expires == u64::MAX {
            job.expires = now.saturating_add(outbound::RETENTION);
        }
        if retry.is_some() {
            self.retransmissions = self.retransmissions.saturating_add(1);
        }
        Ok(Some(complete))
    }
    fn pump_held(&mut self) -> Result<(), Error> {
        let held_count = self.held.len();
        for _ in 0..held_count {
            let Some(mut held) = self.held.pop_front() else {
                break;
            };
            self.buffered_other -= held.message.len();
            if held.dv.is_some() {
                match self.dv_stage_inbox(held) {
                    Ok(()) => {}
                    Err(refused) => {
                        let held = refused.value;
                        if matches!(
                            refused.reason,
                            Error::WouldBlock | Error::NotReady | Error::Capacity
                        ) {
                            self.buffered_other += held.message.len();
                            self.held.push_back(held);
                        } else if let Some(token) = held.token
                            && self.client(&held.owner).is_ok()
                        {
                            self.ack(held.owner, held.peer, token)?;
                        }
                    }
                }
                continue;
            }
            let result = self
                .peers
                .position(held.peer)
                .ok_or(Error::Stale)
                .and_then(|p| self.deliver(p, held.peer, &mut held.message.input()?));
            match result {
                Ok(hold) => {
                    if let Some(token) = held.token {
                        self.settle_core_input(held.owner, held.peer, token, hold)?;
                    }
                }
                Err(Error::WouldBlock | Error::NotReady) => {
                    self.buffered_other += held.message.len();
                    self.held.push_back(held);
                }
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
    fn pump(
        &mut self,
        now: u64,
        entropy: &mut impl Entropy,
        retry: bool,
    ) -> Result<WorkStatus, Error> {
        self.flush_fragment_acks(now)?;
        self.pump_held()?;
        let count = self.jobs.len();
        let mut first_deferral = None;
        for _ in 0..count {
            let Some(mut work) = self.jobs.checkout(now, retry) else {
                continue;
            };
            let job = &mut work.job;
            let charge = job.charge();
            match self.transmit_job(job, now, entropy) {
                Ok(Some(true)) => {
                    let job = self.jobs.finish(work);
                    self.buffered_other -= charge;
                    self.remote_acks.remove_job(job.id);
                    self.dv_bridge.job_finished(&job);
                }
                Ok(None | Some(false)) => self.jobs.requeue(work),
                Err(error) => {
                    // transmit_job's fallible preflight precedes every commit.
                    // Retain the original and rotate it out of the runnable set;
                    // unrelated IPC must not retry this same resource refusal.
                    job.deferred = Some(error);
                    let refusal = WorkDeferral {
                        operation: job.id,
                        peer: self.peers[job.peer_slot].id(),
                        reason: error,
                    };
                    self.jobs.requeue(work);
                    first_deferral.get_or_insert(refusal);
                }
            }
        }
        Ok(first_deferral.map_or(WorkStatus::Ready, WorkStatus::Deferred))
    }
    /// Inspect retained TX refusals without allocating or granting operation authority.
    pub fn deferred_work(&self) -> impl Iterator<Item = WorkDeferral> + '_ {
        self.jobs.iter().filter_map(|j| {
            j.deferred.map(|reason| WorkDeferral {
                operation: j.id,
                peer: self.peers[j.peer_slot].id(),
                reason,
            })
        })
    }
    /// Explicitly retry retained TX preflight after the caller's resource policy permits it.
    /// This never replays an accepted IPC request. Normal receive/tick skip blocked jobs.
    /// `now` asserts shared coordinates; use retry_deferred_at for independent clocks.
    pub fn retry_deferred(
        &mut self,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<WorkStatus, Error> {
        self.retry_deferred_at(Times::shared_coordinate(now), entropy)
    }
    /// Retry bounded retained preflight using the original monotonic schedule;
    /// a wall correction cannot reopen or extend a local retained attempt.
    pub fn retry_deferred_at(
        &mut self,
        times: Times,
        entropy: &mut impl Entropy,
    ) -> Result<WorkStatus, Error> {
        self.time_at(times)?;
        self.pump(times.monotonic().0, entropy, true)
    }
    // Expiry retires retained local state; it never fabricates remote ACKs or
    // returns spent finite packet grant. Original callback tombstones remain.
    fn expire_outbound(&mut self, now: u64) -> Result<(), Error> {
        let count = self.jobs.len();
        for _ in 0..count {
            let Some(job) = self.jobs.front() else {
                break;
            };
            if job.expires != u64::MAX && now >= job.expires {
                if let Some(core) = job.core.as_ref()
                    && self.client(core).is_ok()
                {
                    if !self.output_room(1) {
                        self.jobs.rotate_front();
                        continue;
                    }
                    self.core_frame(
                        core.clone(),
                        CoreResponse::SendCredit(self.peers[job.peer_slot].id()),
                    )?;
                }
                let job = self.jobs.remove(0).ok_or(Error::Stale)?;
                self.buffered_other -= job.charge();
                self.remote_acks.remove_job(job.id);
                self.dv_bridge.job_retired(&job);
                self.expired_messages = self.expired_messages.saturating_add(1);
            } else {
                self.jobs.rotate_front();
            }
        }
        let mut i = 0;
        while let Some(a) = self.callbacks.get(i) {
            if a.expires == u64::MAX || now < a.expires {
                i += 1;
                continue;
            }
            if !a.retired
                && let Some(q) = self.routes.by_serial(a.key.route)
                && q.inflight == 0
            {
                return Err(Error::Overflow);
            }
            let a = self.callbacks.complete(i)?;
            if !a.retired
                && let Some(q) = self.routes.by_serial_mut(a.route)
            {
                q.inflight -= 1;
            }
            if let Some(record) = a.remote_record {
                self.remote_acks.local_done(record, a.message_id);
            }
            self.expired_attempts = self.expired_attempts.saturating_add(1);
        }
        Ok(())
    }
    fn enqueue_challenge(&mut self, route: usize, times: Times) -> Result<(), Error> {
        let now = times.monotonic().0;
        self.enqueue(
            Some(self.routes[route].serial),
            self.routes[route].description.peer,
            &Challenge {
                nonce: self.routes[route].nonce,
                origin: now,
            }
            .encode(),
            None,
            Traffic::Control,
        )?;
        self.note_queued_challenge(route, times);
        Ok(())
    }
    fn note_queued_challenge(&mut self, route: usize, times: Times) {
        let now = times.monotonic().0;
        // Advance only after the real immutable48B job was locally admitted.
        // Native bytes/ACKs retain their existing separate original owners.
        self.routes[route].challenge_not_before = now.saturating_add(RETRY);
        self.routes[route].schedule_challenge(times, now.saturating_add(RETRY));
    }
    /// Advance liveness, validation retransmission and bounded flow updates.
    /// `now` asserts shared coordinates; independent clocks must use tick_at.
    pub fn tick(&mut self, now: u64, entropy: &mut impl Entropy) -> Result<WorkStatus, Error> {
        self.tick_at(Times::shared_coordinate(now), entropy)
    }
    /// Advance local liveness, validation, flow, retransmission and retention on
    /// mono alone. An absolute clock step does not synthesize elapsed duration.
    pub fn tick_at(
        &mut self,
        times: Times,
        entropy: &mut impl Entropy,
    ) -> Result<WorkStatus, Error> {
        let now = times.monotonic().0;
        self.time_at(times)?;
        self.burst_maintenance(times)?;
        self.expire_address_creates(now);
        self.retire_signing(now);
        self.expire_outbound(now)?;
        self.callbacks.release_idle_storage();
        self.assemblies.expire(times.monotonic());
        // Retire reachability once before sending this turn's challenges. An
        // unanswered original challenge keeps its nonce and retry/lifetime
        // bounds; later ticks cannot turn it into a new attempt or invalidate
        // its matching response. Only a route without such an attempt starts
        // this new bounded recovery period.
        for p in 0..self.peers.len() {
            if self.peers[p].liveness_expired
                || now.saturating_sub(self.peers[p].last_inbound) <= LIVENESS
            {
                continue;
            }
            self.peers[p].liveness_expired = true;
            self.routes.expire_peer(self.peers[p].id(), times);
        }
        for q in 0..self.routes.len() {
            if self.routes[q].challenge_next != u64::MAX && self.routes[q].challenge_next <= now {
                // Queue-credit recovery, short positive validation TTLs and
                // liveness recovery cannot undercut an original admitted
                // challenge's rate floor. A first not-yet-admitted challenge
                // keeps floor0 and can still start immediately when usable.
                if now < self.routes[q].challenge_not_before {
                    self.routes[q].schedule_challenge(times, now);
                    continue;
                }
                self.routes[q].schedule_challenge(times, now.saturating_add(RETRY));
                let route = self.routes[q].serial;
                if self.routes[q].description.mtu < 48
                    || (!self.routes[q].unlimited && self.routes[q].available == 0)
                    || self.jobs.iter().any(|job| {
                        job.traffic.is_control()
                            && job.route == Some(route)
                            && Frame::decode(&job.message)
                                .is_ok_and(|f| f.header().message_type().value() == 1303)
                    })
                    || !self.control_room(48)
                {
                    continue;
                }
                if self.routes[q].valid_until() == 0
                    && now.saturating_sub(self.routes[q].challenge_first) > UNCONFIRMED
                {
                    continue;
                }
                if !self.routes[q].challenge_pending {
                    entropy.fill(&mut self.routes[q].nonce)?;
                    self.routes[q].challenge_first = now;
                    self.routes[q].challenge_pending = true;
                }
                self.routes[q].challenge_last = now;
                self.enqueue_challenge(q, times)?;
            }
        }
        for p in 0..self.peers.len() {
            let paths = self.peer_paths(p, now);
            if !self.output_room(self.refresh_outputs(p, paths)?) {
                continue;
            }
            self.refresh_peer(p, paths)?;
            if now.saturating_sub(self.peers[p].last_inbound) > LIVENESS {
                continue;
            }
            if self.peers[p].flow_next != u64::MAX
                && self.peers[p].flow_next <= now
                && (self.peers[p].flow_dirty
                    || now.saturating_sub(self.peers[p].flow_time) >= FLOW_KEEPALIVE)
            {
                let peer = self.peers[p].id();
                if !self.control_route_fits(&self.peers[p], 60)
                    || !self.control_room(60)
                    || self.jobs.iter().any(|job| {
                        job.traffic.is_control()
                            && job.peer_slot == p
                            && Frame::decode(&job.message)
                                .is_ok_and(|f| f.header().message_type().value() == 1221)
                    })
                {
                    self.peers[p].flow_next = now.saturating_add(FLOW_MIN);
                    continue;
                }
                let Some(stamp) = self.stamp(times)? else {
                    self.peers[p].flow_waiting_range = true;
                    self.peers[p].flow_next = now.saturating_add(FLOW_MIN);
                    continue;
                };
                let (burst_rtt, burst_ready) = self.burst_flow_status(peer, now);
                let flow = Flow {
                    sequence: self.peers[p].flow_sequence,
                    inbound_window: self.inbound_window(p)?,
                    outbound_sent: self.peers[p].outbound_used,
                    outbound_window: self.peers[p].outbound_window,
                    sender_time: stamp,
                    rtt: burst_rtt,
                    sync_ready: burst_ready,
                };
                self.enqueue(None, peer, &flow.encode(), None, Traffic::Control)?;
                self.peers[p].flow_sequence = self.peers[p]
                    .flow_sequence
                    .checked_add(1)
                    .ok_or(Error::Overflow)?;
                self.peers[p].flow_time = now;
                self.peers[p].monitor_last_flow = times.absolute().as_micros();
                self.peers[p].monitor_incoming_window = flow.inbound_window;
                self.peers[p].flow_next = now.saturating_add(FLOW_MIN);
                self.peers[p].flow_dirty = false;
            }
        }
        let result = self.pump(now, entropy, false);
        self.refresh_monitors();
        result
    }
    /// Remove one physical owner and all routes/attempts it owned. Peer loss is
    /// announced once when its final validated route disappears.
    pub fn close(&mut self, id: &ClientId) -> Result<(), Error> {
        let client = self.client(id)?;
        if matches!(
            self.clients[client].role,
            Role::Monitor | Role::Unregistered
        ) {
            self.monitor.close(id);
            self.clients.remove(client);
            return Ok(());
        }
        if self.clients[client].role == Role::Application {
            self.demands.close(id);
        }
        self.burst_closed(id);
        self.monitor.close(id);
        self.monitor.invalidate();
        self.dv_bridge.source_lost(id);
        self.clients.retain(|c| &c.id != id);
        self.local_addresses.close(id);
        let mut i = 0;
        while i < self.address_creates.len() {
            if &self.address_creates[i].owner == id {
                self.remove_address_create(i);
            } else {
                i += 1;
            }
        }
        self.routes.remove_owner(id);
        self.retire_signing(self.last_monotonic);
        for a in self.callbacks.iter().filter(|a| &a.key.owner == id) {
            if let Some(record) = a.remote_record {
                self.remote_acks.local_done(record, a.key.message_id);
            }
        }
        self.callbacks.forget(|key| &key.owner == id);
        self.output
            .retain(|o| !matches!(o,Output::Frame{client,..}if client==id));
        for p in 0..self.peers.len() {
            let mut r = 0;
            while r < self.peers[p].received.len() {
                if self.peers[p].received[r].capacity_users.contains(id) {
                    self.peers[p].core_window = self.peers[p]
                        .core_window
                        .checked_add(1)
                        .ok_or(Error::Overflow)?;
                }
                self.peers[p].received[r].capacity_users.remove(id);
                if self.peers[p].received[r]
                    .ack
                    .as_ref()
                    .is_some_and(|(owner, _)| owner == id)
                {
                    self.peers[p].received[r].ack = None;
                }
                if self.peers[p].received[r].capacity_users.is_empty() {
                    self.release_receive(p, r)?;
                } else {
                    r += 1;
                }
            }
            self.release_callbacks(p)?;
            self.refresh_peer(p, self.peer_paths(p, self.last_monotonic))?;
        }
        let count = self.held.len();
        for _ in 0..count {
            if let Some(held) = self.held.pop_front() {
                if &held.owner == id {
                    self.buffered_other -= held.message.len();
                } else {
                    self.held.push_back(held);
                }
            }
        }
        self.jobs.retain(|job| {
            if job.origin.as_ref() == Some(id)
                || job
                    .route
                    .is_some_and(|serial| self.routes.by_serial(serial).is_none())
            {
                self.buffered_other -= job.charge();
                self.remote_acks.remove_job(job.id);
                self.dv_bridge.job_retired(job);
                false
            } else {
                true
            }
        });
        // Close never invents an entropy source. Original receive/callback
        // release effects are immediate; remaining network jobs resume on the
        // next explicit receive/tick that supplies the real entropy port.
        self.pump_held()
    }
    fn retire_signing(&mut self, now: u64) {
        let routes = &self.routes;
        self.signing.retire(
            |owner, route| routes.by_serial(route).is_some_and(|q| q.owner == *owner),
            now,
        );
    }
    /// Borrow one unclaimed original effect. Failed service admission leaves it
    /// unchanged; accepted IPC input is never replayed to recreate this request.
    pub fn validation_request(&self) -> Option<&crate::signing::ValidationRequest> {
        self.signing.next()
    }
    /// Mark only the original effect after actual signing-service admission.
    pub fn claim_validation(&mut self, id: &crate::signing::ValidationId) -> Result<(), Error> {
        self.signing.claim(id)
    }
    /// Whether the original communicator/route effect still owns this token.
    #[must_use]
    pub fn validation_live(&self, id: &crate::signing::ValidationId) -> bool {
        self.signing.get(id).is_some()
    }
    /// Retire an original effect without a response; never a remote cancellation.
    pub fn cancel_validation(&mut self, id: &crate::signing::ValidationId) -> Result<(), Error> {
        self.signing.remove(id)
    }
    /// Verify and enqueue a signature for the exact original effect and route.
    /// An error leaves the effect retained and admits no response. Success is
    /// local bounded admission, never physical write or remote delivery.
    /// `now` asserts shared coordinates; independent clocks use complete_validation_at.
    pub fn complete_validation(
        &mut self,
        id: &crate::signing::ValidationId,
        signer: PeerId,
        signature: [u8; 64],
        now: u64,
    ) -> Result<(), Error> {
        self.complete_validation_at(id, signer, signature, Times::shared_coordinate(now))
    }
    /// Complete only the original signature/route effect, using mono for its
    /// retention TTL. Remote echoed origin stays opaque and is not UTC.
    pub fn complete_validation_at(
        &mut self,
        id: &crate::signing::ValidationId,
        signer: PeerId,
        signature: [u8; 64],
        times: Times,
    ) -> Result<(), Error> {
        let now = times.monotonic().0;
        self.validate_times(times)?;
        let original = self.signing.get(id).ok_or(Error::Stale)?.clone();
        if original.expired(now) {
            return Err(Error::Stale);
        }
        if signer != self.identity || signer != original.signer() {
            return Err(Error::Authentication);
        }
        gnunet_crypto::EddsaPublicKey::from_bytes(signer.0).verify(
            35,
            original.region(),
            &gnunet_crypto::EddsaSignature::from_bytes(signature),
        )?;
        if !self
            .routes
            .by_serial(original.route)
            .is_some_and(|q| q.owner == *original.client())
        {
            return Err(Error::Stale);
        }
        self.enqueue(
            Some(original.route),
            original.peer(),
            &original.response(signature),
            None,
            Traffic::Control,
        )?;
        self.time_at(times)?;
        self.signing.remove(id)
    }
    /// Take the next owned output; the host preserves per-connection FIFO order.
    pub fn output(&mut self) -> Option<Output> {
        self.refresh_monitors();
        self.output.pop_front().or_else(|| self.monitor.output())
    }
    /// Read finite resource and state counts without advancing the protocol.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            pending_remote_acks: self.remote_acks.len(),
            retry_bitmap_bytes: self
                .jobs
                .iter()
                .map(|job| job.coverage.as_ref().map_or(0, Coverage::charge))
                .sum(),
            retransmissions: self.retransmissions,
            expired_messages: self.expired_messages,
            expired_attempts: self.expired_attempts,
            ignored_local_callbacks: self.ignored_local_callbacks,
            clients: self.clients.len(),
            queues: self.routes.len(),
            connected: self.peers.iter().filter(|p| p.is_connected()).count(),
            remote_dropped: self.dropped,
            backchannel_dropped: self.backchannel_dropped,
            last_backchannel_drop: self.last_backchannel_drop,
            last_remote_drop: self.last_remote_drop,
            validations: self.validations,
            pending_address_creates: self.address_creates.len(),
            pending_validation_signatures: self.signing.len(),
            application_suggestions: self.demands.len(),
            address_create_bytes: self.address_create_bytes,
            address_creates_issued: self.address_create_serial,
            attempts: self.callbacks.len(),
            pending: self.jobs.len() + self.held.len(),
            outputs: self.output.len(),
            reassemblies: self.assemblies.len(),
            reassembly_bytes: self.assemblies.bytes(),
            pending_fragment_acks: self.peers.iter().map(|p| p.fragment_acks.len()).sum(),
        }
    }
}

#[cfg(test)]
#[test]
fn replacing_peer_retires_signatures_and_unused_monotime() -> Result<(), Error> {
    let mut engine = Engine::new(PeerId([1; 32]), Limits::default())?;
    let remote = PeerId([2; 32]);
    let challenge = Challenge {
        nonce: [4; 32],
        origin: 5,
    };
    let validation = Validation {
        signature: [6; 64],
        nonce: challenge.nonce,
        origin: challenge.origin,
        validity: 100,
    };
    engine.ensure_peer(remote, 0)?;
    engine.enqueue(None, remote, &challenge.encode(), None, Traffic::Control)?;
    engine.enqueue(None, remote, &validation.encode(), None, Traffic::Control)?;
    let times = Times::shared_coordinate(1);
    if engine.stamp(times)?.is_some() {
        return Err(Error::Conflict);
    }
    let demand = engine
        .monotime_demand()
        .ok_or(Error::NotReady)?
        .id()
        .clone();
    let span = crate::monotime::Span::checked(2, 100)?;
    engine.supply_monotime(&demand, span, times)?;
    engine.replace_local_peer(PeerId([3; 32]))?;
    if engine.jobs.len() != 1
        || engine.buffered_bytes() != challenge.encode().len()
        || Challenge::decode(&engine.jobs[0].message)? != challenge
        || engine.monotime_state().greatest_upper != span.last()
        || engine.stamp(times)?.is_some()
        || engine
            .monotime_demand()
            .is_none_or(|current| current.id() == &demand)
    {
        return Err(Error::Conflict);
    }
    Ok(())
}

#[cfg(test)]
mod challenge_tests;

#[cfg(test)]
mod source_order_tests;
