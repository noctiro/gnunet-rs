//! Bounded CORE-neighbor routing and connection ownership for CADET peer frames.
//!
//! CID is a route label, never endpoint authentication. A current actual CORE
//! neighbor generation must authorize every input direction before CID lookup
//! can grant endpoint/forwarding authority. Tunnel KX/AEAD remains a separate port.
use core::{fmt, num::NonZeroU64, ptr};
use gnunet_eddsa::{EddsaPublicKey, EddsaSignature};
use gnunet_types::Entropy;
use gnunet_types::{Error, MonoInstant};
#[cfg(feature = "shared-frame")]
use gnunet_wire::official::SharedFrame;
use gnunet_wire::official::{
    MAX_MESSAGE_SIZE,
    cadet_peer::{
        CONNECTION_CREATE_PREFIX, CONNECTION_INITIATOR_PURPOSE, ConnectionInitiatorPurpose,
        ENCRYPTED_PREFIX, MAC_LEN, PathPeers, PeerMessage,
    },
};

mod dispatch;
mod frames;
mod lifecycle;
mod links;
mod maintenance;
mod neighbors;
mod path;
mod pool;
mod receive;
mod routes;
use crate::statistics::{Gauge, GaugeChange, Metric, OwnedStore, Snapshot};
use frames::{FrameRecord, FrameState, FrameType, RouteFrames, RouteIndex, Terminal};
pub use frames::{FrameSlot, Kind, Outcome};
use lifecycle::{Hop, Retirement, Retry, RouteState};
use links::FrameIndex;
use maintenance::OutputBackoff;
pub use neighbors::NeighborSlot;
use neighbors::Neighbors;
use path::RoutePath;
use pool::{FramePool, ReservedSlot, StageError};
pub use routes::{RouteStorage, RouteWorkSlot};
use routes::{Routes, Vacancy};

const UNMEASURED_LATENCY_MICROS: u64 = 1_000_000;

fn encrypted_size(plaintext_len: usize) -> Result<usize, Error> {
    plaintext_len
        .checked_add(ENCRYPTED_PREFIX + MAC_LEN)
        .ok_or(Error::Overflow)
}

/// Distinct exclusively borrowed identity for one original routing book.
#[derive(Default)]
pub struct Instance {
    marker: u8,
}
impl Instance {
    /// Construct local identity without a global counter.
    #[must_use]
    pub const fn new() -> Self {
        Self { marker: 0 }
    }
}
#[derive(Clone, Copy)]
struct Brand<'a>(&'a Instance);
impl PartialEq for Brand<'_> {
    fn eq(&self, other: &Self) -> bool {
        ptr::eq(self.0, other.0)
    }
}
impl Eq for Brand<'_> {}
impl fmt::Debug for Brand<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _marker = self.0.marker;
        f.write_str("ConnectionBook")
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NeighborAllocation {
    slot: usize,
    serial: NonZeroU64,
}
impl NeighborAllocation {
    const fn with_peer(self, peer: [u8; 32]) -> NeighborRef {
        NeighborRef {
            allocation: self,
            peer,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct NeighborRef {
    allocation: NeighborAllocation,
    peer: [u8; 32],
}
/// Current actual CORE peer announcement, including its original generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Neighbor<'a> {
    brand: Brand<'a>,
    reference: NeighborRef,
}
impl Neighbor<'_> {
    /// Actual announced CORE peer identity, not a CID lookup.
    #[must_use]
    pub const fn identity(self) -> [u8; 32] {
        self.reference.peer
    }
}
/// Local request capacity shared by all neighbors of one Book.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputCapacity {
    /// The port has room to try admitting a request.
    Available,
    /// The port cannot currently admit any request.
    Blocked,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct RouteRef {
    slot: usize,
    serial: u64,
    connection: [u8; 32],
}
/// Original local route allocation. Equal raw CIDs cannot replace this authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route<'a> {
    brand: Brand<'a>,
    reference: RouteRef,
}
impl Route<'_> {
    /// Actual opaque connection label; not an authenticated peer.
    #[must_use]
    pub const fn connection(self) -> [u8; 32] {
        self.reference.connection
    }
}
/// Original retained immutable frame generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Frame<'a> {
    brand: Brand<'a>,
    index: FrameIndex,
    serial: u64,
}
/// Original CORE send attempt, retaining its target and optional route epoch.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Attempt<'a> {
    frame: Frame<'a>,
    serial: NonZeroU64,
    neighbor: Neighbor<'a>,
    route: Option<Route<'a>>,
}
impl<'a> Attempt<'a> {
    /// Original immutable frame, not merely its route CID.
    #[must_use]
    pub const fn frame(self) -> Frame<'a> {
        self.frame
    }
    /// Exact original CORE peer generation that owns this physical attempt.
    #[must_use]
    pub const fn neighbor(self) -> Neighbor<'a> {
        self.neighbor
    }
    /// Original route allocation, absent for an unknown-route BROKEN reply.
    #[must_use]
    pub const fn route(self) -> Option<Route<'a>> {
        self.route
    }
}
/// One async PILS signature request scoped to original route and monotime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignRequest<'a> {
    route: Route<'a>,
    monotime: u64,
}
impl<'id> SignRequest<'id> {
    /// Original route capability; neither CID nor a numeric slot is authority.
    #[must_use]
    pub const fn route(self) -> Route<'id> {
        self.route
    }
    /// Original exact signed monotime, without sampling or extending its value.
    #[must_use]
    pub const fn monotime(self) -> u64 {
        self.monotime
    }
    /// Encode exactly purpose38 and the original monotime.
    pub fn purpose(self, output: &mut [u8]) -> Result<usize, Error> {
        ConnectionInitiatorPurpose {
            monotime: self.monotime,
        }
        .encode(output)
    }
}
/// Initial outgoing CREATE authentication selected by the actual tunnel owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Authentication {
    /// Ordinary CREATE when no tunnel-reset request is needed.
    Unsigned,
    /// Async PILS must sign the exact original initiator monotime.
    Monotime(u64),
}
/// Original local connection-book authority, never an on-wire credential.
/// A containing controller can bind reset proofs to this exact source domain.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResetAuthority<'a> {
    brand: Brand<'a>,
    local: [u8; 32],
}
impl ResetAuthority<'_> {
    /// Actual local identity originally bound to this book.
    #[must_use]
    pub const fn local(self) -> [u8; 32] {
        self.local
    }
}
/// Non-forgeable evidence of an actually verified original origin signature and
/// strict replay high-water advancement at this destination's connection book.
/// Copies remain the same observation; controllers must suppress repeated use.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResetProof<'a> {
    authority: ResetAuthority<'a>,
    origin: [u8; 32],
    monotime: NonZeroU64,
}

/// Authenticated monotime eligible for publication at the original recipient.
/// This view does not authorize a tunnel reset. The book produces that proof
/// only after the reset store accepts the observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResetObservation {
    local: [u8; 32],
    origin: [u8; 32],
    monotime: NonZeroU64,
}

impl ResetObservation {
    /// Original destination whose book verified the signed CREATE.
    #[must_use]
    pub const fn local(self) -> [u8; 32] {
        self.local
    }

    /// Original verified signing identity.
    #[must_use]
    pub const fn origin(self) -> [u8; 32] {
        self.origin
    }

    /// Nonzero signed value above the book's recovered high-water mark.
    #[must_use]
    pub const fn monotime(self) -> NonZeroU64 {
        self.monotime
    }
}
impl<'a> ResetProof<'a> {
    /// Original exact local connection-book source domain.
    #[must_use]
    pub const fn authority(self) -> ResetAuthority<'a> {
        self.authority
    }
    /// Actual signed original origin identity, not an adjacent-hop identity.
    #[must_use]
    pub const fn origin(self) -> [u8; 32] {
        self.origin
    }
    /// Strictly newer verified monotime in the origin's domain.
    #[must_use]
    pub const fn monotime(self) -> u64 {
        self.monotime.get()
    }
}
/// Actual initiator observation; this authorizes only a fresh reset request,
/// never path ownership, endpoint identity or successful tunnel crypto.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reset<'a> {
    /// No recognized native presence flag requested a signed reset.
    Absent,
    /// Actual verified signature and strictly newer origin observation.
    Fresh(ResetProof<'a>),
    /// Verified but old/equal monotime cannot trigger another reset.
    Replayed,
}

/// Read-only disposition of the reset material in an incoming CREATE.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IncomingReset {
    /// No signed reset was requested.
    Absent,
    /// A verified nonzero value is newer than the book's current observation.
    Fresh(NonZeroU64),
    /// Verified signed material cannot advance the current observation.
    Replayed,
}

/// First local CREATE suitable for endpoint selection at the time of inspection.
/// Route allocation, ACK and reset authority require normal receipt afterward.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IncomingCreate {
    origin: [u8; 32],
    connection: [u8; 32],
    reset: IncomingReset,
}

impl IncomingCreate {
    /// Claimed origin at the front of the validated route.
    #[must_use]
    pub const fn origin(self) -> [u8; 32] {
        self.origin
    }

    /// Opaque CID of the inspected original CREATE.
    #[must_use]
    pub const fn connection(self) -> [u8; 32] {
        self.connection
    }

    /// Reset material verified against this book's current observations.
    #[must_use]
    pub const fn reset(self) -> IncomingReset {
        self.reset
    }
}

/// Native C integer representation used for the two opaque CREATE fields.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum NativeOrder {
    /// Pinned current native little-endian C representation.
    Little,
    /// Big-endian C representation, without inventing a new wire field.
    Big,
}
impl NativeOrder {
    fn number(self, number: u32) -> [u8; 4] {
        match self {
            Self::Little => number.to_le_bytes(),
            Self::Big => number.to_be_bytes(),
        }
    }
}
/// Explicit local routing limits and monotonic timer policy.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum encoded outer message, at most 65535 bytes.
    pub frame_bytes: usize,
    /// Initial CREATE retry in canonical microseconds.
    pub retry_micros: u64,
    /// Maximum capped retry interval.
    pub maximum_retry_micros: u64,
    /// Endpoint keepalive-request interval; relays expire after three periods.
    pub keepalive_micros: u64,
    /// Native fields for locally generated CREATE messages.
    pub native_order: NativeOrder,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            frame_bytes: MAX_MESSAGE_SIZE,
            retry_micros: 250_000,
            maximum_retry_micros: 900_000_000,
            keepalive_micros: 30_000_000,
            native_order: NativeOrder::Little,
        }
    }
}
#[derive(Clone, Copy)]
struct Observation {
    origin: [u8; 32],
    monotime: u64,
}
/// Non-evicting bounded original-origin replay high-water observation.
#[derive(Clone, Copy, Default)]
pub struct OriginSlot {
    record: Option<Observation>,
}
impl OriginSlot {
    /// Empty replay observation; persistence is supplied explicitly.
    #[must_use]
    pub const fn new() -> Self {
        Self { record: None }
    }
    /// Restore the actual persisted original origin's high-water value.
    #[must_use]
    pub const fn restored(origin: [u8; 32], monotime: u64) -> Self {
        Self {
            record: Some(Observation { origin, monotime }),
        }
    }
}
/// Local role in a validated complete origin-to-destination path.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Path position0.
    Origin,
    /// Last path position, reached from the original preceding neighbor.
    Destination,
    /// Strict intermediate position with two original adjacent peers.
    Relay,
}
/// Actual route establishment/retirement phase.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Original async PILS request has not returned its signature.
    Signing,
    /// CREATE queued/emitted, waiting for actual reverse confirmation.
    Opening,
    /// Destination accepted CREATE; its original CREATE_ACK is pending.
    AckPending,
    /// Actual route ACK or authorized reverse payload established it.
    Ready,
    /// Original route retired, retained until its work drains and the caller releases it.
    Retired,
}
#[derive(Clone, Copy)]
struct Material {
    options: [u8; 4],
    has_monotime: [u8; 4],
    monotime: u64,
    signature: [u8; 64],
}

#[derive(Clone, Copy)]
struct RouteRecord<const P: usize> {
    serial: u64,
    connection: [u8; 32],
    path: RoutePath<P>,
    role: Role,
    state: RouteState,
    prev: Option<NeighborAllocation>,
    next: Option<NeighborAllocation>,
    material: Material,
    last_use: MonoInstant,
    opening_deadline: Option<MonoInstant>,
    latency: Option<u64>,
    samples: u8,
}
impl<const P: usize> RouteRecord<P> {
    // A route's validated path owns the identity bytes for each adjacent hop.
    fn previous_neighbor(&self) -> Option<NeighborRef> {
        Some(self.prev?.with_peer(*self.path.previous()?))
    }

    fn next_neighbor(&self) -> Option<NeighborRef> {
        Some(self.next?.with_peer(*self.path.next()?))
    }

    fn outgoing_neighbor(&self) -> Option<NeighborRef> {
        self.next_neighbor().or_else(|| self.previous_neighbor())
    }

    fn endpoint_peer(&self) -> Option<&[u8; 32]> {
        match self.role {
            Role::Origin => Some(self.path.destination()),
            Role::Destination => Some(self.path.origin()),
            Role::Relay => None,
        }
    }
}
/// Caller-owned route metadata and a fixed maximum whole-path capacity.
#[derive(Clone, Copy)]
pub struct RouteSlot<const P: usize = 16> {
    record: Option<RouteRecord<P>>,
    frames: RouteFrames,
}
impl<const P: usize> RouteSlot<P> {
    /// Empty bounded route metadata.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            record: None,
            frames: RouteFrames::EMPTY,
        }
    }
}
impl<const P: usize> Default for RouteSlot<P> {
    fn default() -> Self {
        Self::new()
    }
}
// The buffer is encoded but has no public frame identity until linked and
// committed. The receive path can withdraw a staged ACK if reset storage fails.
struct StagedFrame {
    slot: ReservedSlot,
    serial: u64,
    target: NeighborRef,
    kind: FrameType,
}

/// Borrowed eligible frame before admission by the enclosing IO owner.
pub struct Queued<'id, 'bytes> {
    /// Original immutable retained frame.
    pub frame: Frame<'id>,
    /// Original route epoch, if known.
    pub route: Option<Route<'id>>,
    /// Exact current CORE neighbor generation.
    pub neighbor: Neighbor<'id>,
    /// Actual outer frame, with unchanged relay bytes.
    pub bytes: &'bytes [u8],
    /// Correct CORE scheduling class.
    pub kind: Kind,
}
/// One original frame's retained terminal facts. release_frame explicitly frees it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion<'id> {
    /// Original retained frame.
    pub frame: Frame<'id>,
    /// Original target, even after that neighbor was retired.
    pub neighbor: Neighbor<'id>,
    /// Original route epoch, even if retired.
    pub route: Option<Route<'id>>,
    /// Original physical attempt, absent if never started.
    pub attempt: Option<Attempt<'id>>,
    /// Actual physical outcome, never a peer receipt.
    pub outcome: Outcome,
    /// Whether actual original output was ever exposed.
    pub exposed: bool,
}
/// Actual local route observations. expected_peer remains unverified by tunnel crypto.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteInfo {
    /// Actual local role.
    pub role: Role,
    /// Actual establishment/retirement phase.
    pub phase: Phase,
    /// Expected opposite endpoint from the validated whole path.
    pub expected_peer: Option<[u8; 32]>,
    /// Number of identities including both endpoints.
    pub path_length: usize,
    /// Actual local path position.
    pub position: usize,
    /// Actual most recent authorized route activity.
    pub last_use: MonoInstant,
}
/// Receipt minted only after the actual original CORE Neighbor and route
/// direction passed Book::receive checks. It does not authenticate the far
/// endpoint; the original tunnel context must still verify KX/AEAD.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Endpoint<'id, 'message> {
    authority: ResetAuthority<'id>,
    route: Route<'id>,
    source: Neighbor<'id>,
    expected_peer: [u8; 32],
    message: PeerMessage<'message>,
    implicit_ready: bool,
}
impl<'id, 'message> Endpoint<'id, 'message> {
    /// Original exact connection-book source domain.
    #[must_use]
    pub const fn authority(self) -> ResetAuthority<'id> {
        self.authority
    }
    /// Original route generation which authorized the actual incoming direction.
    #[must_use]
    pub const fn route(self) -> Route<'id> {
        self.route
    }
    /// Original actual adjacent CORE peer generation, never a raw identity lookup.
    #[must_use]
    pub const fn source(self) -> Neighbor<'id> {
        self.source
    }
    /// Expected opposite identity from the validated path, not KX authentication.
    #[must_use]
    pub const fn expected_peer(self) -> [u8; 32] {
        self.expected_peer
    }
    /// Actual original structurally decoded packet; only tunnel crypto authenticates it.
    #[must_use]
    pub const fn message(self) -> PeerMessage<'message> {
        self.message
    }
    /// Whether this actual authorized reverse payload confirmed an opening route.
    #[must_use]
    pub const fn implicit_ready(self) -> bool {
        self.implicit_ready
    }
}
/// Actual incoming route disposition. Endpoint packets remain unauthenticated
/// until their separate original tunnel session verifies KX/AEAD.
#[expect(
    clippy::large_enum_variant,
    reason = "Return the bounded original endpoint receipt and borrowed peer message without heap allocation after accepting original authorized neighbor input"
)]
pub enum Event<'id, 'message> {
    /// New endpoint or relay state; actual forward/ACK is retained.
    Created {
        /// Original route allocation.
        route: Route<'id>,
        /// Verified origin reset observation, not automatic key replacement.
        reset: Reset<'id>,
    },
    /// Duplicate CREATE on the same exact original path/source.
    Duplicate {
        /// Original route allocation.
        route: Route<'id>,
        /// Verified fresh/replayed reset observation.
        reset: Reset<'id>,
    },
    /// Original complete raw frame retained for the opposite adjacent peer.
    Forwarded {
        /// Original route allocation.
        route: Route<'id>,
        /// Actual queued immutable frame.
        frame: Frame<'id>,
    },
    /// Actual endpoint reverse ACK established this original route.
    Ready(Route<'id>),
    /// Actual endpoint packet with an unforgeable original source/direction receipt.
    Endpoint(Endpoint<'id, 'message>),
    /// Actual authorized remote teardown/failure.
    Retired(Route<'id>),
    /// Real BROKEN reply is retained for the original sender.
    Rejected {
        /// Actual queued control frame.
        reply: Frame<'id>,
    },
    /// Unknown late DESTROY/BROKEN or terminal route input.
    Ignored,
}
/// One local origin request and any original async signing work.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Opened<'id> {
    /// Original new route.
    pub route: Route<'id>,
    /// Exact original monotime-purpose request, if requested.
    pub sign: Option<SignRequest<'id>>,
}
/// Native CORE boundary. Implementations retain original external peer/send IDs,
/// final immutable frames and partial cursors; no default success is supplied.
pub trait CorePort<'id> {
    /// Actual original native/resource refusal.
    type Error;
    /// Preflight original current peer permission and immutable frame capacity.
    fn reserve(&mut self, neighbor: Neighbor<'id>, bytes: usize) -> Result<(), Self::Error>;
    /// Queue the exact original retained bytes after Book::start. Only later
    /// positive/full original CORE output may call exposed/settle on this attempt.
    fn submit(
        &mut self,
        attempt: Attempt<'id>,
        bytes: &[u8],
        kind: Kind,
    ) -> Result<(), Self::Error>;
}
/// Explicit fresh discovery/DHT boundary; this book starts no lookup itself.
/// Results must retain this original operation token in the containing owner,
/// then supply a bounded whole PathPeers candidate to open. Discovery evidence
/// never manufactures a current CORE Neighbor or authenticated tunnel identity.
pub trait DiscoveryPort {
    /// Opaque original lookup generation, not just its requested peer bytes.
    type Query: Copy + Eq;
    /// Actual original lookup/resource refusal.
    type Error;
    /// Start one real caller-budgeted query with its original canonical deadline.
    fn start(&mut self, peer: [u8; 32], deadline: MonoInstant) -> Result<Self::Query, Self::Error>;
    /// Cancel only this original query's callbacks; copied/native IO remains with
    /// the actual underlying owner until its own completion or retirement.
    fn cancel(&mut self, query: Self::Query) -> Result<(), Self::Error>;
}
/// Obtain a fresh real 256-bit CID from the caller's explicit entropy port.
pub fn fresh_connection(entropy: &mut impl Entropy) -> Result<[u8; 32], Error> {
    let mut connection = [0; 32];
    entropy.fill(&mut connection)?;
    Ok(connection)
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum RouteOutput {
    Confirmed,
    Retired,
}

/// Caller-owned storage for the neighbors, routes, replay records and frames of a [`Book`].
pub struct BookStorage<'slots, 'bytes, const P: usize = 16> {
    /// Empty slots for active CORE neighbor generations.
    pub neighbors: &'slots mut [NeighborSlot],
    /// Empty route slots and their lookup and work indexes.
    pub routes: RouteStorage<'slots, P>,
    /// Slots for replay observations, optionally preloaded from persistence.
    pub origins: &'slots mut [OriginSlot],
    /// Empty frame slots with fixed or lazy payload storage.
    pub frames: &'slots mut [FrameSlot<'bytes>],
}

impl<const P: usize> fmt::Debug for BookStorage<'_, '_, P> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BookStorage")
            .field("neighbors", &self.neighbors.len())
            .field("routes", &self.routes)
            .field("origins", &self.origins.len())
            .field("frames", &self.frames.len())
            .finish()
    }
}

/// One bounded routing/path book, borrowing all metadata and immutable-frame buffers.
/// Fixed buffers need no allocation; lazy slots allocate only for admitted frames.
/// The book has no resolver, DHT client, native CORE connection or hidden task.
pub struct Book<'id, 'slots, 'bytes, const P: usize = 16> {
    brand: Brand<'id>,
    local: [u8; 32],
    neighbors: Neighbors<'slots>,
    routes: Routes<'slots, P>,
    origins: &'slots mut [OriginSlot],
    reset_fenced: bool,
    frames: FramePool<'slots, 'bytes>,
    limits: Limits,
    next_route: u64,
    next_frame: u64,
    next_attempt: u64,
    last_now: MonoInstant,
    output_backoff: OutputBackoff,
    statistics: OwnedStore,
    // Diagnostic causality only: a native consumed input may settle this once.
    #[cfg(feature = "shared-frame")]
    frame_capacity_refused: bool,
}
impl<'id, 'slots, 'bytes, const P: usize> Book<'id, 'slots, 'bytes, P> {
    /// Bind a local identity, caller storage and initial monotonic time.
    /// A local identity alone grants no CORE peer.
    ///
    /// # Errors
    /// Returns `InvalidInput` for invalid limits or insufficient storage,
    /// `Capacity` if the frame or neighbor pool exceeds `u32::MAX` slots, or
    /// `Conflict` for occupied neighbor or frame slots or duplicate origins.
    pub fn new(
        instance: &'id mut Instance,
        local: [u8; 32],
        storage: BookStorage<'slots, 'bytes, P>,
        now: MonoInstant,
        limits: Limits,
    ) -> Result<Self, Error> {
        let BookStorage {
            neighbors,
            routes,
            origins,
            frames,
        } = storage;
        let frame_capacity = frames
            .iter()
            .map(|slot| slot.bytes.limit())
            .max()
            .unwrap_or(0)
            .min(limits.frame_bytes);
        if P < 2
            || frame_capacity < CONNECTION_CREATE_PREFIX + 64
            || !((CONNECTION_CREATE_PREFIX + 64)..=MAX_MESSAGE_SIZE).contains(&limits.frame_bytes)
            || limits.retry_micros == 0
            || limits.maximum_retry_micros < limits.retry_micros
            || limits.keepalive_micros == 0
        {
            return Err(Error::InvalidInput);
        }
        let neighbors = Neighbors::new(neighbors)?;
        for (index, slot) in origins.iter().enumerate() {
            if let Some(record) = slot.record
                && origins[..index]
                    .iter()
                    .any(|slot| slot.record.is_some_and(|old| old.origin == record.origin))
            {
                return Err(Error::Conflict);
            }
        }
        Ok(Self {
            brand: Brand(instance),
            local,
            neighbors,
            routes: Routes::new(routes, limits.keepalive_micros.saturating_mul(3)),
            origins,
            reset_fenced: false,
            frames: FramePool::new(
                frames,
                u16::try_from(frame_capacity).map_err(|_| Error::InvalidInput)?,
            )?,
            limits,
            next_route: 0,
            next_frame: 0,
            next_attempt: 0,
            last_now: now,
            output_backoff: OutputBackoff::None,
            statistics: OwnedStore::new(),
            #[cfg(feature = "shared-frame")]
            frame_capacity_refused: false,
        })
    }
    fn time(&mut self, now: MonoInstant) -> Result<(), Error> {
        if now < self.last_now {
            return Err(Error::TimeUncertain);
        }
        self.last_now = now;
        Ok(())
    }
    fn neighbor(&self, reference: NeighborRef) -> Neighbor<'id> {
        Neighbor {
            brand: self.brand,
            reference,
        }
    }
    fn route(&self, reference: RouteRef) -> Route<'id> {
        Route {
            brand: self.brand,
            reference,
        }
    }
    fn route_ref(slot: usize, record: &RouteRecord<P>) -> RouteRef {
        RouteRef {
            slot,
            serial: record.serial,
            connection: record.connection,
        }
    }
    fn neighbor_slot(&self, neighbor: Neighbor<'id>) -> Result<&NeighborSlot, Error> {
        if neighbor.brand != self.brand {
            return Err(Error::StaleGeneration);
        }
        self.neighbor_ref(neighbor.reference)
    }
    fn neighbor_ref(&self, reference: NeighborRef) -> Result<&NeighborSlot, Error> {
        self.neighbors.get(reference)
    }
    fn route_record(&self, route: Route<'id>) -> Result<&RouteRecord<P>, Error> {
        if route.brand != self.brand {
            return Err(Error::StaleGeneration);
        }
        self.routes
            .get(route.reference.slot)
            .and_then(|slot| slot.record.as_ref())
            .filter(|record| {
                record.serial == route.reference.serial
                    && record.connection == route.reference.connection
            })
            .ok_or(Error::StaleGeneration)
    }
    fn live_route_record_mut(&mut self, route: RouteRef) -> Result<&mut RouteRecord<P>, Error> {
        let record = self
            .routes
            .get_mut(route.slot)
            .and_then(|slot| slot.record.as_mut())
            .filter(|record| record.serial == route.serial && record.connection == route.connection)
            .ok_or(Error::StaleGeneration)?;
        if record.state.is_retired() {
            return Err(Error::Closed);
        }
        Ok(record)
    }
    fn frame_record(&self, frame: Frame<'id>) -> Result<&FrameRecord, Error> {
        if frame.brand != self.brand {
            return Err(Error::StaleGeneration);
        }
        self.frames
            .record(frame.index)
            .filter(|record| record.serial == frame.serial)
            .ok_or(Error::StaleGeneration)
    }
    fn attached_route(&self, frame: &FrameRecord) -> Result<Option<Route<'id>>, Error> {
        frame
            .route
            .map(|index| {
                let slot = index.slot();
                let record = self.routes[slot]
                    .record
                    .as_ref()
                    .ok_or(Error::StaleGeneration)?;
                Ok(self.route(Self::route_ref(slot, record)))
            })
            .transpose()
    }
    fn find_route(&self, connection: [u8; 32]) -> Option<Route<'id>> {
        let slot = self.routes.search(&connection).ok()?;
        let record = self.routes.get(slot)?.record.as_ref()?;
        Some(self.route(Self::route_ref(slot, record)))
    }
    /// Commit only an actual CORE peer-connected announcement. The neighbor
    /// cannot send until its own readiness is observed.
    pub fn neighbor_up(&mut self, peer: [u8; 32]) -> Result<Neighbor<'id>, Error> {
        if peer == self.local {
            return Err(Error::Conflict);
        }
        let reference = self.neighbors.connect(peer)?;
        Ok(self.neighbor(reference))
    }
    /// Current request admission observation for this exact live neighbor,
    /// including the port's shared capacity.
    /// This validates the original Book brand and neighbor generation; it grants
    /// neither a wire send permit nor peer acknowledgement.
    pub fn neighbor_is_ready(&self, neighbor: Neighbor<'id>) -> Result<bool, Error> {
        Ok(self.neighbor_slot(neighbor)?.output.observed_ready() && self.neighbors.has_capacity())
    }
    /// Observe whether this generation can accept a request independently
    /// of shared capacity. An active write still prevents another start.
    /// [`Self::start`] consumes the observation; actual admission can still refuse.
    pub fn neighbor_ready(&mut self, neighbor: Neighbor<'id>, ready: bool) -> Result<(), Error> {
        self.neighbor_slot(neighbor)?;
        self.neighbors.edit_output(
            neighbor.reference.allocation.slot,
            &mut self.frames,
            |output, _| output.observe(ready),
        );
        Ok(())
    }
    /// Observe shared request capacity without changing any peer's readiness or
    /// its queued frames. Returns true when the port becomes available again.
    /// A standalone Book starts with shared capacity available.
    pub fn observe_output_capacity(&mut self, capacity: OutputCapacity) -> bool {
        self.neighbors.observe_capacity(capacity)
    }
    /// Original local authority to which a tunnel controller binds reset proofs.
    #[must_use]
    pub const fn reset_authority(&self) -> ResetAuthority<'id> {
        ResetAuthority {
            brand: self.brand,
            local: self.local,
        }
    }
    /// Current original CORE token for an actually live announced peer.
    /// Use this for outgoing lookup. Incoming frames must carry the original
    /// token retained with their actual CORE peer/epoch, never be relabeled by
    /// looking up a raw peer identity after a disconnect/reconnect.
    #[must_use]
    pub fn current_neighbor(&self, peer: [u8; 32]) -> Option<Neighbor<'id>> {
        self.neighbors
            .find(peer)
            .map(|reference| self.neighbor(reference))
    }
    /// Original currently retained live neighbor identities for a synchronous
    /// management capture. No lookup, new permission or physical fact is minted.
    pub fn known_neighbors(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.neighbors.known()
    }
    /// Actual retained route allocations for a synchronous read-only capture.
    /// Inspect phase separately; retired routes still own their original drain.
    pub fn retained_routes(&self) -> impl Iterator<Item = Route<'id>> + '_ {
        self.routes
            .retained()
            .iter()
            .enumerate()
            .filter_map(|(slot, s)| {
                s.record
                    .as_ref()
                    .map(|r| self.route(Self::route_ref(slot, r)))
            })
    }
    /// Unallocated route slots. Retired originals continue to occupy their slot
    /// until their actual frames are settled and the route is released.
    #[must_use]
    pub fn available_routes(&self) -> usize {
        self.routes.available()
    }
    /// Exact original whole path backing a retained route. Snapshot code may
    /// copy it before this immutable borrow ends; it cannot mutate route state.
    pub fn route_peers(&self, route: Route<'id>) -> Result<&[[u8; 32]], Error> {
        let record = self.route_record(route)?;
        Ok(record.path.as_slice())
    }
    /// Actual route metadata; this never treats its expected peer as authenticated.
    pub fn route_info(&self, route: Route<'id>) -> Result<RouteInfo, Error> {
        let record = self.route_record(route)?;
        Ok(RouteInfo {
            role: record.role,
            phase: record.state.phase(),
            expected_peer: record.endpoint_peer().copied(),
            path_length: record.path.len(),
            position: record.path.position(),
            last_use: record.last_use,
        })
    }
    /// Whether an original endpoint path is established or being opened.
    /// Temporary send-credit loss does not remove a live path.
    #[must_use]
    pub fn has_endpoint_path(&self, peer: [u8; 32]) -> bool {
        self.endpoint_paths(peer)
            .any(|record| !record.state.is_retired())
    }
    /// Whether an actual endpoint path has been confirmed, independent of
    /// temporary native send credit.
    #[must_use]
    pub fn has_ready_endpoint_path(&self, peer: [u8; 32]) -> bool {
        self.endpoint_paths(peer)
            .any(|record| matches!(record.state, RouteState::Ready))
    }
    fn endpoint_paths(&self, peer: [u8; 32]) -> impl Iterator<Item = &RouteRecord<P>> {
        self.routes
            .endpoints(peer)
            .filter_map(|(_, slot)| slot.record.as_ref())
    }
    /// Actual persisted/recent high-water value for one original origin.
    #[must_use]
    pub fn observed_monotime(&self, origin: [u8; 32]) -> Option<u64> {
        self.origins.iter().find_map(|slot| {
            slot.record
                .filter(|record| record.origin == origin)
                .map(|record| record.monotime)
        })
    }
    fn enqueue(
        &mut self,
        target: NeighborRef,
        route: Option<RouteRef>,
        kind: FrameType,
        message: PeerMessage<'_>,
    ) -> Result<Frame<'id>, Error> {
        if let Some(route) = route {
            self.route_record(self.route(route))?;
        }
        let frame = self.encode_frame(target, kind, message)?;
        Ok(self.commit_frame(frame, route))
    }

    fn encode_frame(
        &mut self,
        target: NeighborRef,
        kind: FrameType,
        message: PeerMessage<'_>,
    ) -> Result<StagedFrame, Error> {
        let length = message.encoded_len()?;
        self.stage_frame(target, kind, length, |bytes| {
            message.encode(bytes).map(|_| ())
        })
    }

    fn stage_frame(
        &mut self,
        target: NeighborRef,
        kind: FrameType,
        length: usize,
        write: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<StagedFrame, Error> {
        self.reserve_frame(target, kind, length, |frames| frames.stage(length, write))
    }

    fn reserve_frame(
        &mut self,
        target: NeighborRef,
        kind: FrameType,
        length: usize,
        stage: impl FnOnce(&mut FramePool<'slots, 'bytes>) -> Result<ReservedSlot, StageError>,
    ) -> Result<StagedFrame, Error> {
        self.neighbor_ref(target)?;
        if length > self.frame_capacity() {
            return Err(Error::TooLarge);
        }
        let serial = self.next_frame.checked_add(1).ok_or(Error::Overflow)?;
        let slot = match stage(&mut self.frames) {
            Ok(slot) => slot,
            Err(StageError::Storage(error)) => {
                #[cfg(feature = "shared-frame")]
                {
                    self.frame_capacity_refused |= error == Error::Capacity;
                }
                return Err(error);
            }
            Err(StageError::Write(error)) => return Err(error),
        };
        Ok(StagedFrame {
            slot,
            serial,
            target,
            kind,
        })
    }

    fn commit_frame(&mut self, frame: StagedFrame, route: Option<RouteRef>) -> Frame<'id> {
        let StagedFrame {
            slot,
            serial,
            target,
            kind,
        } = frame;
        let route = route.map(|route| {
            debug_assert!(self.route_record(self.route(route)).is_ok());
            RouteIndex::new(route.slot)
        });
        let index = self.frames.publish(
            slot,
            FrameRecord {
                serial,
                target,
                route,
                kind,
                state: FrameState::Queued,
            },
        );
        if let Some(route) = route {
            self.routes[route.slot()]
                .frames
                .push(self.frames.rows_mut(), index);
        }
        self.neighbors
            .edit_output(target.allocation.slot, &mut self.frames, |output, rows| {
                output.enqueue(rows, index, kind)
            });
        self.queued_frame_changed(route, GaugeChange::Added);
        self.next_frame = serial;
        Frame {
            brand: self.brand,
            index,
            serial,
        }
    }

    fn queued_frame_changed(&mut self, route: Option<RouteIndex>, change: GaugeChange) {
        // A retired relay can still own queued teardown notices.
        if let Some(route) = route
            && self.routes[route.slot()]
                .record
                .as_ref()
                .is_some_and(|record| record.role == Role::Relay)
        {
            self.statistics.change(Gauge::RELAY_FRAMES, change);
        }
    }

    fn publish_route(
        &mut self,
        vacancy: Vacancy,
        record: RouteRecord<P>,
        initial: Option<StagedFrame>,
    ) -> Route<'id> {
        let reference = Self::route_ref(vacancy.slot(), &record);
        if record.role == Role::Relay && !record.state.is_retired() {
            self.statistics
                .change(Gauge::RELAY_ROUTES, GaugeChange::Added);
        }
        self.routes.insert(vacancy, record);
        if let Some(frame) = initial {
            self.commit_frame(frame, Some(reference));
        }
        self.routes.refresh_work(reference.slot);
        self.next_route = reference.serial;
        self.route(reference)
    }
    /// Borrow the exact original retained wire frame in Queued, Active or
    /// Complete state. Released/stale generations refuse; no mutable view exists.
    pub fn frame_bytes(&self, frame: Frame<'id>) -> Result<&[u8], Error> {
        self.frame_record(frame)?;
        Ok(self.frames.slot(frame.index).bytes.as_slice())
    }
    /// Share an original retained heap frame without copying or changing its state.
    /// Caller-owned fixed storage returns `None`. A returned handle keeps its
    /// immutable bytes alive after the slot is released or reused.
    ///
    /// # Errors
    /// A stale frame cannot share storage. Allocation failure leaves the original
    /// allocation in the slot with no change to the frame's admission or outcome.
    #[cfg(feature = "shared-frame")]
    pub fn try_share_frame(&mut self, frame: Frame<'id>) -> Result<Option<SharedFrame>, Error> {
        self.frame_record(frame)?;
        self.frames.try_share(frame.index)
    }
    /// Actual endpoint routes for this peer still own retained control/frame
    /// state. Includes retired routes until explicit original release.
    #[must_use]
    pub fn peer_has_work(&self, peer: [u8; 32]) -> bool {
        self.routes.endpoints(peer).next().is_some()
    }
    /// Retire every actual endpoint route for this peer, preserving active
    /// original frames and genuine bounded teardown notifications.
    pub fn close_peer(&mut self, peer: [u8; 32]) -> Result<usize, Error> {
        let mut closed = 0;
        for rank in self.routes.endpoint_ranks(&peer) {
            let slot = self.routes.endpoint_slot(rank);
            if let Some(record) = self.routes[slot].record.as_ref()
                && !record.state.is_retired()
            {
                self.close_route(self.route(Self::route_ref(slot, record)))?;
                closed += 1;
            }
        }
        Ok(closed)
    }
    /// Actual original route allocation for this retained frame.
    pub fn frame_route(&self, frame: Frame<'id>) -> Result<Option<Route<'id>>, Error> {
        self.attached_route(self.frame_record(frame)?)
    }
    /// Fixed elapsed deadline of an original local CREATE, including retries.
    pub fn create_deadline(&self, frame: Frame<'id>) -> Result<Option<MonoInstant>, Error> {
        let record = self.frame_record(frame)?;
        if record.kind == FrameType::Create
            && let Some(route) = self.attached_route(record)?
        {
            return Ok(self.route_record(route)?.opening_deadline);
        }
        Ok(None)
    }
    /// Take the earliest pending request to cancel a bounded local CREATE
    /// because its route retired. The original active attempt still owns the
    /// frame and must settle through its actual physical result.
    pub fn take_create_cancellation(&mut self) -> Result<Option<Attempt<'id>>, Error> {
        let Some(index) = self.frames.first_create_cancellation() else {
            return Ok(None);
        };
        let record = self.frames.record(index).ok_or(Error::StaleGeneration)?;
        let FrameState::Active {
            serial,
            cancel_create: true,
            ..
        } = record.state
        else {
            return Err(Error::StaleGeneration);
        };
        let attempt = Attempt {
            frame: Frame {
                brand: self.brand,
                index,
                serial: record.serial,
            },
            serial,
            neighbor: self.neighbor(record.target),
            route: self.attached_route(record)?,
        };
        self.frames.clear_create_cancellation(index);
        Ok(Some(attempt))
    }
    /// Original terminal fact read from this actual Book, not caller labels.
    pub fn frame_completion(&self, frame: Frame<'id>) -> Result<Completion<'id>, Error> {
        self.completion_for(frame)
    }
    /// Check logical slot availability for one local encrypted/control frame.
    /// Queued and active frames block the route. Terminal frames still occupy
    /// storage until released, but no longer block another send on the route.
    pub fn payload_capacity(&self, route: Route<'id>, bytes: usize) -> Result<bool, Error> {
        let record = self.route_record(route)?;
        if !matches!(record.state, RouteState::Ready) || record.role == Role::Relay {
            return Err(Error::NotReady);
        }
        if bytes > self.frame_capacity() {
            return Err(Error::TooLarge);
        }
        if self.routes[route.reference.slot].frames.has_pending() {
            return Ok(false);
        }
        Ok(self.frames.can_stage(bytes))
    }

    /// Check whether one exact plaintext length can fit an encrypted frame.
    pub fn encrypted_capacity(
        &self,
        route: Route<'id>,
        plaintext_len: usize,
    ) -> Result<bool, Error> {
        self.payload_capacity(route, encrypted_size(plaintext_len)?)
    }

    // Reserve the actual final slot before the tunnel can advance its send key.
    // Successful sealing commits the original immutable frame infallibly.
    pub(crate) fn queue_encrypted(
        &mut self,
        route: Route<'id>,
        peer: &[u8; 32],
        now: MonoInstant,
        plaintext_len: usize,
        seal: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<Frame<'id>, Error> {
        let length = encrypted_size(plaintext_len)?;
        self.time(now)?;
        let record = self.route_record(route)?;
        if record.endpoint_peer() != Some(peer) {
            return Err(Error::StaleGeneration);
        }
        let target = self
            .ready_endpoint_target(record, &self.routes[route.reference.slot].frames)
            .ok_or(Error::WouldBlock)?;
        let frame = self.stage_frame(target, FrameType::Payload(Kind::Encrypted), length, seal)?;
        Ok(self.commit_frame(frame, Some(route.reference)))
    }
    /// Whether original retained route/frame work still needs explicit drain.
    #[must_use]
    pub fn has_work(&self) -> bool {
        !self.routes.retained().is_empty() || !self.frames.is_empty()
    }
    /// Effective largest original output frame supported by the slot limits.
    #[must_use]
    pub const fn frame_capacity(&self) -> usize {
        self.frames.capacity()
    }
    fn create_message<'path>(record: &'path RouteRecord<P>) -> PeerMessage<'path> {
        PeerMessage::ConnectionCreate {
            options_bytes: record.material.options,
            has_monotime_bytes: record.material.has_monotime,
            monotime: record.material.monotime,
            monotime_signature: record.material.signature,
            connection: record.connection,
            path: PathPeers::new(record.path.as_slice()),
        }
    }
    /// Begin a real whole-path request from the actual local origin. CID must be
    /// fresh caller entropy; no discovered path alone creates a CORE neighbor.
    pub fn open(
        &mut self,
        path: PathPeers<'_>,
        connection: [u8; 32],
        authentication: Authentication,
        now: MonoInstant,
    ) -> Result<Opened<'id>, Error> {
        self.open_with_deadline(path, connection, authentication, now, None)
    }
    /// Begin a whole-path request with an optional caller-owned elapsed
    /// deadline. Signing, retries and reverse confirmation share that bound.
    pub fn open_with_deadline(
        &mut self,
        path: PathPeers<'_>,
        connection: [u8; 32],
        authentication: Authentication,
        now: MonoInstant,
        deadline: Option<MonoInstant>,
    ) -> Result<Opened<'id>, Error> {
        self.time(now)?;
        if deadline.is_some_and(|deadline| now >= deadline) {
            return Err(Error::Deadline);
        }
        let at = self
            .routes
            .search(&connection)
            .err()
            .ok_or(Error::Conflict)?;
        let path = RoutePath::new(path, self.local)?;
        if !path.at_origin() {
            return Err(Error::Authentication);
        }
        let next_peer = path.next().ok_or(Error::Malformed)?;
        let next = self.neighbors.find(*next_peer).ok_or(Error::NotReady)?;
        let vacancy = self.routes.vacancy(at).ok_or(Error::Capacity)?;
        let serial = self.next_route.checked_add(1).ok_or(Error::Overflow)?;
        let material = Material {
            options: self.limits.native_order.number(2),
            has_monotime: [0; 4],
            monotime: match authentication {
                Authentication::Unsigned => 0,
                Authentication::Monotime(monotime) => monotime,
            },
            signature: [0; 64],
        };
        let record = RouteRecord {
            serial,
            connection,
            path,
            role: Role::Origin,
            state: if matches!(authentication, Authentication::Unsigned) {
                RouteState::OriginOpening(Retry::new(now, self.limits.retry_micros))
            } else {
                RouteState::Signing
            },
            prev: None,
            next: Some(next.allocation),
            material,
            last_use: now,
            opening_deadline: deadline,
            latency: None,
            samples: 0,
        };
        let initial = matches!(authentication, Authentication::Unsigned)
            .then(|| self.encode_frame(next, FrameType::Create, Self::create_message(&record)))
            .transpose()?;
        let route = self.publish_route(vacancy, record, initial);
        Ok(Opened {
            route,
            sign: match authentication {
                Authentication::Unsigned => None,
                Authentication::Monotime(monotime) => Some(SignRequest { route, monotime }),
            },
        })
    }
    /// Check a live original asynchronous signing request without mutating it.
    /// A native signer uses this plus its original book domain before admission;
    /// old/closed/reused routes cannot authorize another backend operation.
    pub fn signing_local(&self, request: SignRequest<'id>) -> Result<[u8; 32], Error> {
        let record = self.route_record(request.route)?;
        if !matches!(record.state, RouteState::Signing)
            || record.material.monotime != request.monotime
        {
            return Err(Error::StaleGeneration);
        }
        Ok(self.local)
    }
    /// Accept only the original async PILS completion, actual local identity and
    /// exact purpose38 signature. Capacity refusal retains the original request.
    pub fn signed(
        &mut self,
        request: SignRequest<'id>,
        identity: [u8; 32],
        signature: [u8; 64],
        now: MonoInstant,
    ) -> Result<Frame<'id>, Error> {
        self.time(now)?;
        let mut record = *self.route_record(request.route)?;
        if !matches!(record.state, RouteState::Signing)
            || record.material.monotime != request.monotime
        {
            return Err(Error::StaleGeneration);
        }
        if Self::opening_expired(&record, now) {
            self.close_route(request.route)?;
            return Err(Error::Deadline);
        }
        if identity != self.local {
            return Err(Error::Authentication);
        }
        let mut purpose = [0; 16];
        request.purpose(&mut purpose)?;
        EddsaPublicKey::from_bytes(identity).verify(
            CONNECTION_INITIATOR_PURPOSE,
            &purpose,
            &EddsaSignature::from_bytes(signature),
        )?;
        record.material.signature = signature;
        record.material.has_monotime = self.limits.native_order.number(1);
        record.state = RouteState::OriginOpening(Retry::new(now, self.limits.retry_micros));
        let next = record.next_neighbor().ok_or(Error::NotReady)?;
        let frame = self.enqueue(
            next,
            Some(request.route.reference),
            FrameType::Create,
            Self::create_message(&record),
        )?;
        self.routes[request.route.reference.slot].record = Some(record);
        self.routes.refresh_work(request.route.reference.slot);
        Ok(frame)
    }
    /// Queue an actual locally generated KX/KX_AUTH/encrypted packet only on an
    /// established endpoint route and its real current adjacent CORE neighbor.
    pub fn queue_payload(
        &mut self,
        route: Route<'id>,
        message: PeerMessage<'_>,
        now: MonoInstant,
    ) -> Result<Frame<'id>, Error> {
        if connection_id(message) != route.connection() {
            return Err(Error::Authentication);
        }
        let kind = match message {
            PeerMessage::KeyExchange { .. } | PeerMessage::KeyExchangeAuth { .. } => {
                Kind::KeyExchange
            }
            PeerMessage::Encrypted { .. } => Kind::Encrypted,
            _ => return Err(Error::InvalidInput),
        };
        let target = self.payload_target(route, now)?;
        self.enqueue(
            target,
            Some(route.reference),
            FrameType::Payload(kind),
            message,
        )
    }
    fn payload_target(
        &mut self,
        route: Route<'id>,
        now: MonoInstant,
    ) -> Result<NeighborRef, Error> {
        self.time(now)?;
        let record = self.route_record(route)?;
        if !matches!(record.state, RouteState::Ready) || record.role == Role::Relay {
            return Err(Error::NotReady);
        }
        if self.routes[route.reference.slot].frames.has_pending() {
            return Err(Error::WouldBlock);
        }
        record.outgoing_neighbor().ok_or(Error::NotReady)
    }
    /// Preview one immutable eligible frame before fallible native admission.
    /// Both actual neighbor generation and actual CORE availability are required.
    /// Control and key exchange precede encrypted frames. Each class is FIFO
    /// across the neighbors currently able to send.
    #[must_use]
    pub fn next_frame(&self) -> Option<Queued<'id, '_>> {
        let index = self.neighbors.first_eligible()?;
        let frame = self.frames.record(index)?;
        Some(Queued {
            frame: Frame {
                brand: self.brand,
                index,
                serial: frame.serial,
            },
            route: self.attached_route(frame).ok()?,
            neighbor: self.neighbor(frame.target),
            bytes: self.frames.slot(index).bytes.as_slice(),
            kind: match frame.kind {
                FrameType::Payload(kind) => kind,
                _ => Kind::Control,
            },
        })
    }
    /// Commit only after immutable frame admission succeeded on the actual
    /// original CORE port. This consumes availability, not physical exposure.
    pub fn start(&mut self, frame: Frame<'id>) -> Result<Attempt<'id>, Error> {
        let record = *self.frame_record(frame)?;
        if !matches!(record.state, FrameState::Queued)
            || !self.neighbors.can_start(record.target)?
        {
            return Err(Error::WouldBlock);
        }
        let route = self.attached_route(&record)?;
        let serial = self
            .next_attempt
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Overflow)?;
        self.frames
            .record_mut(frame.index)
            .ok_or(Error::StaleGeneration)?
            .state = FrameState::Active {
            serial,
            exposed: false,
            cancel_create: false,
        };
        self.neighbors.edit_output(
            record.target.allocation.slot,
            &mut self.frames,
            |output, rows| output.start(rows, frame.index, record.kind),
        );
        self.queued_frame_changed(record.route, GaugeChange::Removed);
        self.next_attempt = serial.get();
        Ok(Attempt {
            frame,
            serial,
            neighbor: self.neighbor(record.target),
            route,
        })
    }
    fn attempt_record(&self, attempt: Attempt<'id>) -> Result<&FrameRecord, Error> {
        let record = self.frame_record(attempt.frame)?;
        if record.target != attempt.neighbor.reference
            || attempt.neighbor.brand != self.brand
            || self.attached_route(record)? != attempt.route
            || !matches!(record.state, FrameState::Active { serial, .. } if serial == attempt.serial)
        {
            return Err(Error::StaleGeneration);
        }
        Ok(record)
    }
    /// Record only an actual positive original CORE_SEND payload-frame write.
    /// INIT/CORE_SEND_REQUEST bytes, wire SendReady and queue admission do not
    /// establish this exposure; native per-send receipts retain the original ID.
    pub fn exposed(&mut self, attempt: Attempt<'id>) -> Result<(), Error> {
        if self.attempt_record(attempt)?.kind == FrameType::Create
            && let Some(route) = attempt.route
            && let Some(record) = self.routes[route.reference.slot].record.as_mut()
            && let RouteState::OriginOpening(retry) = &mut record.state
        {
            retry.expose();
        }
        let record = self
            .frames
            .record_mut(attempt.frame.index)
            .ok_or(Error::StaleGeneration)?;
        if let FrameState::Active { exposed, .. } = &mut record.state {
            *exposed = true;
        }
        Ok(())
    }
    /// Settle an original full-write or actual physically retired send failure.
    /// This grants no remote receipt and does not replenish CORE availability.
    pub fn settle(
        &mut self,
        attempt: Attempt<'id>,
        fully_written: bool,
        now: MonoInstant,
    ) -> Result<Completion<'id>, Error> {
        let frame = *self.attempt_record(attempt)?;
        let FrameState::Active { exposed, .. } = frame.state else {
            return Err(Error::StaleGeneration);
        };
        if fully_written && !exposed {
            return Err(Error::NotReady);
        }
        let index = attempt.frame.index;
        if self.neighbor_ref(frame.target)?.output.active() != Some(index) {
            return Err(Error::StaleGeneration);
        }
        let outcome = if fully_written {
            Outcome::Written
        } else if exposed {
            Outcome::Unknown
        } else {
            Outcome::Unsent
        };
        self.time(now)?;
        self.finish_frame(
            index,
            Terminal {
                attempt: Some(attempt.serial),
                outcome,
            },
        )?;
        if let Some(route) = attempt.route
            && let Some(record) = self.routes[route.reference.slot].record.as_mut()
            && !record.state.is_retired()
        {
            if fully_written {
                record.last_use = now;
                if frame.kind == FrameType::Ack && record.role == Role::Destination {
                    record.state = RouteState::Ready;
                }
            }
            let retry_changed = if frame.kind == FrameType::Create
                && let RouteState::OriginOpening(retry) = &mut record.state
            {
                retry.defer(now, self.limits.maximum_retry_micros);
                true
            } else {
                false
            };
            if retry_changed || (fully_written && record.role == Role::Relay) {
                self.routes.refresh_work(route.reference.slot);
            }
        }
        self.completion_for(attempt.frame)
    }
    fn finish_frame(&mut self, index: FrameIndex, terminal: Terminal) -> Result<(), Error> {
        let frame = self.frames.record(index).ok_or(Error::StaleGeneration)?;
        let slot = frame.target.allocation.slot;
        let (kind, state, route) = (frame.kind, frame.state, frame.route);
        if matches!(state, FrameState::Complete(_)) {
            return Err(Error::StaleGeneration);
        }
        if matches!(
            state,
            FrameState::Active {
                cancel_create: true,
                ..
            }
        ) {
            self.frames.clear_create_cancellation(index);
        }
        self.frames
            .record_mut(index)
            .ok_or(Error::StaleGeneration)?
            .finish(&mut self.routes, terminal);
        let queued = matches!(state, FrameState::Queued);
        self.neighbors
            .edit_output(slot, &mut self.frames, |output, rows| {
                if queued {
                    output.dequeue(rows, index, kind);
                } else {
                    output.finish(index);
                }
            });
        if queued {
            self.queued_frame_changed(route, GaugeChange::Removed);
        }
        self.frames.complete(index);
        Ok(())
    }
    fn completion_for(&self, frame: Frame<'id>) -> Result<Completion<'id>, Error> {
        self.terminal_completion(frame, self.frame_record(frame)?)
    }
    fn terminal_completion(
        &self,
        frame: Frame<'id>,
        record: &FrameRecord,
    ) -> Result<Completion<'id>, Error> {
        let FrameState::Complete(terminal) = record.state else {
            return Err(Error::NotReady);
        };
        let neighbor = self.neighbor(record.target);
        let route = self.attached_route(record)?;
        Ok(Completion {
            frame,
            neighbor,
            route,
            attempt: terminal.attempt.map(|serial| Attempt {
                frame,
                serial,
                neighbor,
                route,
            }),
            outcome: terminal.outcome,
            exposed: terminal.exposed(),
        })
    }
    /// Oldest terminal transition still retained; original bytes remain until release_frame.
    #[must_use]
    pub fn completion(&self) -> Option<Completion<'id>> {
        let index = self.frames.first_completed()?;
        let record = self.frames.record(index)?;
        self.terminal_completion(
            Frame {
                brand: self.brand,
                index,
                serial: record.serial,
            },
            record,
        )
        .ok()
    }
    /// Cancel only an original frame that has never started on a CORE owner.
    /// This suppresses that immutable frame, not its route's retry policy; close
    /// the route explicitly when canceling logical connection establishment.
    pub fn cancel_frame(&mut self, frame: Frame<'id>) -> Result<(), Error> {
        let record = self.frame_record(frame)?;
        if !matches!(record.state, FrameState::Queued) {
            return Err(Error::WouldBlock);
        }
        let retry = record.route.filter(|_| record.kind == FrameType::Create);
        self.finish_frame(frame.index, Terminal::UNSENT)?;
        if let Some(route) = retry {
            self.routes.refresh_work(route.slot());
        }
        Ok(())
    }
    /// Release the exact terminal frame and its storage. Shared bytes are
    /// wiped when their last owner drops; fixed buffers are wiped here.
    pub fn release_frame(&mut self, frame: Frame<'id>) -> Result<(), Error> {
        let record = *self.frame_record(frame)?;
        if !matches!(record.state, FrameState::Complete(_)) {
            return Err(Error::WouldBlock);
        }
        if let Some(route) = record.route {
            self.routes[route.slot()]
                .frames
                .unlink(self.frames.rows_mut(), frame.index);
        }
        self.frames.release(frame.index);
        self.output_backoff = OutputBackoff::None;
        if let Some(route) = record.route {
            self.routes.mark_releasable(route)?;
        }
        Ok(())
    }
    fn confirm_route(&mut self, route: RouteRef, now: MonoInstant) -> Result<(), Error> {
        let record = self.live_route_record_mut(route)?;
        let timed = record.role == Role::Relay || !matches!(record.state, RouteState::Ready);
        record.state = RouteState::Ready;
        record.last_use = now;
        self.update_route_output(route.slot, RouteOutput::Confirmed)?;
        if timed {
            self.routes.refresh_work(route.slot);
        }
        Ok(())
    }
    fn retire_route(&mut self, route: RouteRef, reason: Retirement) -> Result<(), Error> {
        let record = self.live_route_record_mut(route)?;
        record.state = RouteState::Retiring(reason.notices(record));
        let relay = record.role == Role::Relay;
        if relay {
            self.statistics
                .change(Gauge::RELAY_ROUTES, GaugeChange::Removed);
        }
        let canceled = self.update_route_output(route.slot, RouteOutput::Retired)?;
        if relay && canceled != 0 {
            self.statistics.add(Metric::RouteDestroyed, canceled);
        }
        self.routes.mark_releasable(RouteIndex::new(route.slot))?;
        self.routes.refresh_work(route.slot);
        Ok(())
    }

    fn update_route_output(&mut self, route: usize, change: RouteOutput) -> Result<u64, Error> {
        let bounded = change == RouteOutput::Retired
            && self.routes[route]
                .record
                .as_ref()
                .is_some_and(|record| record.opening_deadline.is_some());
        let mut canceled = 0;
        let mut next = self.routes[route].frames.first();
        while let Some(index) = next {
            let entry = self.frames.slot(index);
            next = entry.next_on_route();
            if let Some(frame) = entry.record.as_ref() {
                match (frame.state, frame.kind, change) {
                    (FrameState::Queued, FrameType::Create, RouteOutput::Confirmed) => {
                        self.finish_frame(index, Terminal::UNSENT)?;
                        canceled += 1;
                    }
                    (FrameState::Queued, kind, RouteOutput::Retired)
                        if kind != FrameType::Notice =>
                    {
                        self.finish_frame(index, Terminal::UNSENT)?;
                        canceled += 1;
                    }
                    (FrameState::Active { .. }, FrameType::Create, RouteOutput::Retired)
                        if bounded =>
                    {
                        self.frames.request_create_cancellation(index);
                    }
                    _ => {}
                }
            }
        }
        Ok(canceled)
    }
    /// Actual original CORE neighbor loss. Call only after its original native
    /// sends/cursors stopped. Active attempts on other peers still settle there.
    pub fn neighbor_lost(
        &mut self,
        neighbor: Neighbor<'id>,
        now: MonoInstant,
    ) -> Result<usize, Error> {
        self.neighbor_slot(neighbor)?;
        self.time(now)?;
        let allocation = neighbor.reference.allocation;
        let lost = allocation.slot;
        self.neighbors
            .edit_output(lost, &mut self.frames, |output, _| output.observe(false));
        let mut retired = 0;
        for slot in self.routes.indices() {
            let Some(record) = self.routes[slot].record.as_ref() else {
                continue;
            };
            let hop = if record.prev == Some(allocation) {
                Hop::Previous
            } else if record.next == Some(allocation) {
                Hop::Next
            } else {
                continue;
            };
            if let RouteState::Retiring(notices) = record.state {
                if notices.for_hop(hop).is_some() {
                    self.routes.notice_done(RouteIndex::new(slot), hop)?;
                }
                continue;
            }
            if record.state.is_retired() {
                continue;
            }
            let route = Self::route_ref(slot, record);
            self.retire_route(route, Retirement::NeighborLost(hop))?;
            retired += 1;
        }
        // Route retirement also cancels superseded frames bound to surviving
        // neighbors. Drain the lost owner's remaining notices and active frame.
        while let Some(index) = self.neighbors.output(lost).first_queued() {
            self.finish_frame(index, Terminal::UNSENT)?;
        }
        if let Some(index) = self.neighbors.output(lost).active() {
            let terminal = self
                .frames
                .record(index)
                .and_then(|record| record.state.interrupted_attempt())
                .ok_or(Error::StaleGeneration)?;
            self.finish_frame(index, terminal)?;
        }
        self.neighbors.remove(lost);
        Ok(retired)
    }
    /// Queue authenticated local route teardown intent, preserving original active
    /// physical attempts and retaining notifications until bounded storage frees.
    pub fn close_route(&mut self, route: Route<'id>) -> Result<(), Error> {
        self.route_record(route)?;
        self.retire_route(route.reference, Retirement::LocalClose)
    }
    /// Explicitly free only a retired route after its original frames/notifications
    /// drained, so stale local callbacks cannot mutate a reused route slot.
    pub fn release_route(&mut self, route: Route<'id>) -> Result<(), Error> {
        let record = self.route_record(route)?;
        if !matches!(record.state, RouteState::Releasable(_)) {
            return Err(Error::WouldBlock);
        }
        self.routes.remove(route.reference.slot)
    }

    fn opening_expired(record: &RouteRecord<P>, now: MonoInstant) -> bool {
        matches!(
            record.state,
            RouteState::Signing | RouteState::OriginOpening(_)
        ) && record
            .opening_deadline
            .is_some_and(|deadline| now >= deadline)
    }

    /// One actual established endpoint needing a genuine encrypted channel
    /// KEEPALIVE from its separate tunnel session. No plaintext keepalive is sent.
    #[must_use]
    pub fn keepalive_due(&self, now: MonoInstant) -> Option<Route<'id>> {
        if !self.neighbors.has_capacity() {
            return None;
        }
        self.routes
            .retained()
            .iter()
            .enumerate()
            .find_map(|(slot, route)| self.due_keepalive(slot, route, now))
    }
    /// An eligible keepalive for one original end-to-end peer.
    #[must_use]
    pub fn keepalive_due_for(&self, peer: [u8; 32], now: MonoInstant) -> Option<Route<'id>> {
        if !self.neighbors.has_capacity() {
            return None;
        }
        self.routes
            .endpoints(peer)
            .find_map(|(slot, route)| self.due_keepalive(slot, route, now))
    }

    /// Earliest keepalive deadline on a peer's currently eligible endpoint
    /// routes. CORE readiness or frame settlement can make another route eligible.
    #[must_use]
    pub fn next_keepalive_for(&self, peer: [u8; 32]) -> Option<MonoInstant> {
        if !self.neighbors.has_capacity() {
            return None;
        }
        self.routes
            .endpoints(peer)
            .filter_map(|(_, slot)| {
                let record = slot.record.as_ref()?;
                if !self.endpoint_output_ready(record, &slot.frames) {
                    return None;
                }
                record
                    .last_use
                    .0
                    .checked_add(self.limits.keepalive_micros)
                    .map(MonoInstant)
            })
            .min()
    }

    /// Check eligibility on the same original route without selecting another.
    #[must_use]
    pub fn keepalive_ready(&self, route: Route<'id>, now: MonoInstant) -> bool {
        self.route_record(route).is_ok_and(|record| {
            self.keepalive_allowed(record, &self.routes[route.reference.slot].frames, now)
        })
    }
    fn due_keepalive(
        &self,
        slot: usize,
        route: &RouteSlot<P>,
        now: MonoInstant,
    ) -> Option<Route<'id>> {
        let record = route.record.as_ref()?;
        self.keepalive_allowed(record, &route.frames, now)
            .then(|| self.route(Self::route_ref(slot, record)))
    }
    fn keepalive_allowed(
        &self,
        record: &RouteRecord<P>,
        frames: &RouteFrames,
        now: MonoInstant,
    ) -> bool {
        now.0.saturating_sub(record.last_use.0) >= self.limits.keepalive_micros
            && self.endpoint_output_ready(record, frames)
    }
    fn endpoint_output_ready(&self, record: &RouteRecord<P>, frames: &RouteFrames) -> bool {
        self.ready_endpoint_target(record, frames).is_some()
    }

    fn ready_endpoint_target(
        &self,
        record: &RouteRecord<P>,
        frames: &RouteFrames,
    ) -> Option<NeighborRef> {
        if !matches!(record.state, RouteState::Ready)
            || record.role == Role::Relay
            || frames.has_pending()
        {
            return None;
        }
        record
            .outgoing_neighbor()
            .filter(|target| self.neighbors.can_start(*target).unwrap_or(false))
    }
    /// The next retired route whose notices and retained frames have drained.
    /// Repeated observation returns the same route until it is released.
    #[must_use]
    pub fn releasable_route(&self) -> Option<Route<'id>> {
        self.routes
            .releasable()
            .map(|(slot, record)| self.route(Self::route_ref(slot, record)))
    }
    /// Select a real established endpoint path only when its original adjacent
    /// CORE peer is live, has observed local request-admission capacity, and owns
    /// no pending retained route frame. This grants no wire SendReady or ACK.
    #[must_use]
    pub fn select(&self, expected_peer: [u8; 32]) -> Option<Route<'id>> {
        if !self.neighbors.has_capacity() {
            return None;
        }
        let mut best = None;
        for (slot, route) in self.routes.endpoints(expected_peer) {
            let Some(record) = route.record.as_ref() else {
                continue;
            };
            let rank = (
                record.latency.unwrap_or(UNMEASURED_LATENCY_MICROS),
                record.last_use,
                record.serial,
            );
            if best.is_none_or(|(current, _, _)| rank < current)
                && self.endpoint_output_ready(record, &route.frames)
            {
                best = Some((rank, slot, record));
            }
        }
        best.map(|(_, slot, record)| self.route(Self::route_ref(slot, record)))
    }
    /// Actual relay-only current queues/routes and original cumulative observations.
    #[must_use]
    pub fn statistics(&self) -> Snapshot {
        self.statistics.snapshot()
    }
    /// Actual unambiguous end-to-end latency observation supplied by the channel
    /// ACK owner, scoped to this original route epoch rather than a raw reused CID.
    pub fn latency_observed(&mut self, route: Route<'id>, micros: u64) -> Result<(), Error> {
        self.route_record(route)?;
        let record = self.routes[route.reference.slot]
            .record
            .as_mut()
            .ok_or(Error::StaleGeneration)?;
        if !matches!(record.state, RouteState::Ready) {
            return Err(Error::NotReady);
        }
        let weight = u128::from(record.samples.min(7));
        record.latency = Some(match record.latency {
            Some(old) => ((u128::from(old) * weight + u128::from(micros)) / (weight + 1)) as u64,
            None => micros,
        });
        record.samples = record.samples.saturating_add(1).min(7);
        self.statistics.add(Metric::Latencies, 1);
        Ok(())
    }
}
fn connection_id(message: PeerMessage<'_>) -> [u8; 32] {
    match message {
        PeerMessage::ConnectionCreate { connection, .. }
        | PeerMessage::ConnectionCreateAck { connection, .. }
        | PeerMessage::ConnectionBroken { connection, .. }
        | PeerMessage::ConnectionDestroy { connection, .. }
        | PeerMessage::KeyExchange { connection, .. }
        | PeerMessage::KeyExchangeAuth { connection, .. }
        | PeerMessage::Encrypted { connection, .. } => connection,
    }
}
#[cfg(test)]
#[path = "connection_tests.rs"]
mod tests;
