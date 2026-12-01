//! Bounded official FS queries over explicit local and peer effects.
//!
//! A native host must retain an original datastore operation until it settles,
//! and admit an encoded result to its original socket queue before commit_reply.
//! Disconnect invalidates every query/lease for that physical client. There is
//! no local search END, negative reply or per-query wire cancellation message.
mod seen;
mod slot_list;

use core::num::NonZeroU64;
use gnunet_crypto::hash512;
use gnunet_types::Error;
use gnunet_wire::official::{
    AbsoluteTime, FrameParts, MAX_MESSAGE_SIZE,
    datastore::Data,
    fs::{BlockType, CLIENT_PUT_PREFIX, ClientPut, SEARCH_CONTINUED, SEARCH_LOOPBACK_ONLY, Search},
};
use subtle::ConstantTimeEq;

use seen::Seen;
use slot_list::{Links, List, Slot};

/// Exclusive identity storage borrowed while this service and its tokens exist.
#[derive(Debug, Default)]
pub struct Instance {
    _private: u8,
}
impl Instance {
    /// Construct fresh local identity storage, never encoded as an FS field.
    #[must_use]
    pub const fn new() -> Self {
        Self { _private: 0 }
    }
}
/// One caller-provided physical client slot.
#[derive(Clone, Copy, Debug)]
pub struct ClientSlot(ClientSlotState);

#[derive(Clone, Copy, Debug)]
enum ClientSlotState {
    Free(Option<Slot>),
    Active { serial: NonZeroU64, queries: List },
}

impl Default for ClientSlot {
    fn default() -> Self {
        Self(ClientSlotState::Free(None))
    }
}

impl ClientSlot {
    fn owned_queries(&mut self, expected: u64) -> Result<&mut List, Error> {
        match &mut self.0 {
            ClientSlotState::Active { serial, queries } if serial.get() == expected => Ok(queries),
            _ => Err(Error::Stale),
        }
    }
}
/// Original physical client authority; its diagnostic number is not a wire RID.
#[derive(Clone, Copy, Debug)]
pub struct ClientId<'id> {
    owner: &'id Instance,
    slot: Slot,
    serial: u64,
}
impl PartialEq for ClientId<'_> {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.owner, other.owner)
            && self.slot == other.slot
            && self.serial == other.serial
    }
}
impl Eq for ClientId<'_> {}
impl ClientId<'_> {
    /// Monotonic local diagnostic only; it cannot construct or authorize an ID.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.serial
    }
    /// Index for parallel host storage. Compare the full ID before using a row:
    /// another connection can later occupy the same slot.
    #[must_use]
    pub const fn slot_index(self) -> usize {
        self.slot.index()
    }
}
/// One original query, scoped to this instance and physical client lifetime.
#[derive(Clone, Copy, Debug)]
pub struct QueryId<'id> {
    owner: &'id Instance,
    slot: Slot,
    serial: u64,
}
impl PartialEq for QueryId<'_> {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.owner, other.owner)
            && self.slot == other.slot
            && self.serial == other.serial
    }
}
impl Eq for QueryId<'_> {}
impl QueryId<'_> {
    /// Monotonic local diagnostic, never transmitted as a request identifier.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.serial
    }
}
/// Public query fields retained independently of the original input frame.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Descriptor<'id> {
    /// Actual original physical client.
    pub client: ClientId<'id>,
    /// Requested concrete FS type, or official ANY.
    pub block_type: BlockType,
    /// Caller-requested anonymity level for real peer routing.
    pub anonymity: u32,
    /// Requested peer for D/I, otherwise all zeros.
    pub target: [u8; 32],
    /// Exact official lookup key.
    pub query: [u8; 64],
    /// Do not start peer effects after the local sweep.
    pub local_only: bool,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Local {
    Assembling,
    Ready(u64),
    // The original lookup lease carries the cursor while the attempt is pending.
    Pending(u64),
    Interrupted,
    Exhausted,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Network {
    None,
    Ready,
    Active(u64),
    Retiring(u64),
    Dormant,
}
impl Network {
    fn owner(self) -> Option<u64> {
        match self {
            Self::Active(serial) | Self::Retiring(serial) => Some(serial),
            _ => None,
        }
    }
}
#[derive(Clone, Copy, Debug)]
struct State {
    serial: u64,
    // A client may reuse its slot only after all queries on its list retire.
    client_slot: Slot,
    block_type: BlockType,
    anonymity: u32,
    target: [u8; 32],
    query: [u8; 64],
    local_only: bool,
    local: Local,
    network: Network,
    complete: bool,
    revision: u64,
}
impl State {
    fn local_ready(&self) -> bool {
        !self.complete && matches!(self.local, Local::Ready(_))
    }

    fn route_ready(&self) -> bool {
        !self.complete && !self.local_only && self.network == Network::Ready
    }

    fn retry_route(&mut self) -> Result<(), Error> {
        if self.complete || self.local_only || self.local == Local::Assembling {
            return Err(Error::InvalidInput);
        }
        if self.network.owner().is_some()
            || (self.network == Network::None && self.local != Local::Exhausted)
        {
            return Err(Error::WouldBlock);
        }
        self.network = Network::Ready;
        Ok(())
    }

    fn rescan(&mut self) -> Result<(), Error> {
        if self.complete {
            return Err(Error::InvalidInput);
        }
        match self.local {
            Local::Interrupted => {}
            _ if !matches!(self.block_type, BlockType::ANY | BlockType::UBLOCK) => {
                return Err(Error::InvalidInput);
            }
            Local::Exhausted => {}
            _ => return Err(Error::WouldBlock),
        }
        self.local = Local::Ready(0);
        Ok(())
    }
}

#[derive(Default)]
struct Work {
    free: Option<Slot>,
    local: List,
    route: List,
    owned_routes: usize,
}

impl Work {
    fn replace(&mut self, slots: &mut [QuerySlot<'_>], item: Slot, next: Option<State>) {
        let before = slots[item.index()].state.as_ref();
        let after = next.as_ref();
        let local = (
            before.is_some_and(State::local_ready),
            after.is_some_and(State::local_ready),
        );
        let route = (
            before.is_some_and(State::route_ready),
            after.is_some_and(State::route_ready),
        );
        let owns_route = |state: &State| state.network.owner().is_some();
        match (
            before.is_some_and(owns_route),
            after.is_some_and(owns_route),
        ) {
            (false, true) => self.owned_routes += 1,
            (true, false) => self.owned_routes -= 1,
            _ => {}
        }
        match local {
            (false, true) => self
                .local
                .push_back(slots, item, |slot| &mut slot.links.local),
            (true, false) => self.local.remove(slots, item, |slot| &mut slot.links.local),
            _ => {}
        }
        match route {
            (false, true) => self
                .route
                .push_back(slots, item, |slot| &mut slot.links.route),
            (true, false) => self.route.remove(slots, item, |slot| &mut slot.links.route),
            _ => {}
        }
        slots[item.index()].state = next;
    }
}

struct QueryLinks {
    owner: Links,
    local: Links,
    route: Links,
}
impl QueryLinks {
    const EMPTY: Self = Self {
        owner: Links::EMPTY,
        local: Links::EMPTY,
        route: Links::EMPTY,
    };
}

/// Query state and its sorted, bounded set of exact whole-block digests.
pub struct QuerySlot<'seen> {
    seen: Seen<'seen>,
    state: Option<State>,
    links: QueryLinks,
}
impl<'seen> QuerySlot<'seen> {
    /// Empty query slot using this exact hash buffer. No allocation occurs.
    #[must_use]
    pub const fn new(seen: &'seen mut [[u8; 64]]) -> Self {
        Self {
            seen: Seen::borrowed(seen),
            state: None,
            links: QueryLinks::EMPTY,
        }
    }

    /// Empty query slot that allocates hashes as needed, up to `limit` digests.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub const fn lazy(limit: usize) -> Self {
        Self {
            seen: Seen::lazy(limit),
            state: None,
            links: QueryLinks::EMPTY,
        }
    }

    fn reset(&mut self, next: Option<Slot>) {
        self.seen.clear();
        self.state = None;
        self.links = QueryLinks::EMPTY;
        self.links.owner = Links::free(next);
    }
}
/// Explicit block/expiry policy, separate from socket and datastore resources.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum body allowed in a complete official ClientPutMessage.
    pub max_block_bytes: usize,
    /// Optional source-UTC UBLOCK expiration filtering before seen-set admission.
    /// False preserves the pinned service's local result behavior; D/I are not filtered.
    pub expire_ublocks: bool,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_block_bytes: MAX_MESSAGE_SIZE - 32,
            expire_ublocks: false,
        }
    }
}
/// Successful admission or extension of one assembling official search.
#[derive(Clone, Copy, Debug)]
pub struct Admission<'id> {
    /// Retained original query authority.
    pub query: QueryId<'id>,
    /// Additional CONTINUED fragments must arrive before lookup starts.
    pub assembling: bool,
    /// True when extending the matching still-assembling search.
    pub merged: bool,
}
/// One leased original local datastore GET. It cannot authorize another attempt.
#[derive(Clone, Copy, Debug)]
pub struct Lookup<'id> {
    query: QueryId<'id>,
    client: ClientId<'id>,
    attempt: u64,
    key: [u8; 64],
    kind: BlockType,
    next_uid: u64,
}
impl<'id> Lookup<'id> {
    /// Query authority retained until original local operation settlement.
    #[must_use]
    pub const fn query_id(self) -> QueryId<'id> {
        self.query
    }
    /// Original physical client, which may already have disconnected.
    #[must_use]
    pub const fn client(self) -> ClientId<'id> {
        self.client
    }
    /// Exact datastore key.
    #[must_use]
    pub const fn key(&self) -> &[u8; 64] {
        &self.key
    }
    /// Datastore selector. DBLOCK maps to ANY so type6 on-demand records are visible.
    #[must_use]
    pub const fn block_type(self) -> BlockType {
        self.kind
    }
    /// Inclusive UID cursor; this deterministic sweep does not wrap.
    #[must_use]
    pub const fn next_uid(self) -> u64 {
        self.next_uid
    }
}
/// Original active peer-route authority. One route may produce many UBLOCKs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Route<'id> {
    query: QueryId<'id>,
    client: ClientId<'id>,
    serial: u64,
}
impl<'id> Route<'id> {
    /// Original query owner, invalidated by physical disconnect.
    #[must_use]
    pub const fn query_id(self) -> QueryId<'id> {
        self.query
    }
    /// Original physical client.
    #[must_use]
    pub const fn client(self) -> ClientId<'id> {
        self.client
    }
    /// Correlation value for the original provider attempt within this service.
    /// Values increase across attempts and never appear in GNUnet frames.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.serial
    }
}
/// Why a real candidate was not emitted. No variant encodes an FS negative reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SkipReason {
    /// Its whole signed UBLOCK digest was already present.
    Duplicate,
    /// Explicit UBLOCK source-UTC expiration policy rejected the candidate.
    Expired,
    /// Original candidate key, type, shape, signature or resource refusal.
    Invalid(Error),
}
/// Original local result advancement, prepared without changing the query cursor.
#[derive(Clone, Copy, Debug)]
pub struct Advance<'id> {
    lookup: Lookup<'id>,
    revision: u64,
    next_uid: Option<u64>,
    reason: SkipReason,
}
impl<'id> Advance<'id> {
    /// Original query authority.
    #[must_use]
    pub const fn query_id(self) -> QueryId<'id> {
        self.lookup.query
    }
    /// Original diagnostic; native hosts can retain it before committing advancement.
    #[must_use]
    pub const fn reason(self) -> SkipReason {
        self.reason
    }
}
#[derive(Clone, Copy, Debug)]
enum Origin {
    Local { attempt: u64, advance: Option<u64> },
    Peer { attempt: u64 },
}
/// Exact encoded reply prefix with deferred seen/cursor changes. Queue it with
/// the original validated block on its client socket before committing it.
#[derive(Clone, Copy, Debug)]
pub struct PreparedReply<'id> {
    query: QueryId<'id>,
    client: ClientId<'id>,
    revision: u64,
    origin: Origin,
    digest: Option<[u8; 64]>,
    terminal: bool,
    prefix: [u8; CLIENT_PUT_PREFIX],
}
impl<'id> PreparedReply<'id> {
    /// Complete wire prefix, including the total length for the original block.
    #[must_use]
    pub const fn prefix(&self) -> &[u8; CLIENT_PUT_PREFIX] {
        &self.prefix
    }
    /// Copy the prefix and the original validated block into caller-owned output.
    ///
    /// # Errors
    /// A mismatched block length or insufficient space leaves output unchanged.
    pub fn encode(&self, block: &[u8], output: &mut [u8]) -> Result<usize, Error> {
        FrameParts::new(&self.prefix, block)?.encode(output)
    }
    /// Original query authority.
    #[must_use]
    pub const fn query_id(self) -> QueryId<'id> {
        self.query
    }
    /// Original physical client for output admission.
    #[must_use]
    pub const fn client(self) -> ClientId<'id> {
        self.client
    }
    /// True only for a terminal actual D/I result, never for a keyword hit.
    #[must_use]
    pub const fn completed(self) -> bool {
        self.terminal
    }
}
/// An actual type6 datastore descriptor requiring native indexed-file access.
/// The original Lookup remains pending while the host resolves and encodes it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct OnDemand {
    /// Whole plaintext file identifier.
    pub file_id: [u8; 64],
    /// Big-endian decoded byte offset within that original indexed file.
    pub offset: u64,
}

impl OnDemand {
    /// Official DATASTORE block type of a file-backed DBLOCK.
    pub const KIND: u32 = 6;
    /// Exact bytes in the official `OnDemandBlock` value.
    pub const BYTES: usize = 72;

    /// Decode the original file hash and the big-endian plaintext offset.
    pub fn decode(value: &[u8]) -> Result<Self, Error> {
        let original: &[u8; Self::BYTES] = value.try_into().map_err(|_| Error::Malformed)?;
        let (file, position) = original.split_at(64);
        Ok(Self {
            file_id: file.try_into().map_err(|_| Error::Malformed)?,
            offset: u64::from_be_bytes(position.try_into().map_err(|_| Error::Malformed)?),
        })
    }
}
/// Pure preparation result for one original actual local datastore DATA.
#[derive(Clone, Copy, Debug)]
pub enum LocalResult<'id> {
    /// Reply prefix prepared for the original value; the query has not advanced.
    Reply(PreparedReply<'id>),
    /// No output bytes; commit this original candidate's UID advancement explicitly.
    Skip(Advance<'id>),
    /// Resolve actual source bytes, then prepare Local again as a real DBLOCK
    /// using the original UID/key/expiry, or explicitly skip_local on failure.
    OnDemand(OnDemand),
}
/// Pure preparation of a candidate from the original real peer route.
#[derive(Clone, Copy, Debug)]
pub enum PeerResult<'id> {
    /// Reply prefix prepared; commit after queueing it with the original block.
    Reply(PreparedReply<'id>),
    /// An irrelevant, duplicate or invalid result; no query mutation or wire reply.
    Ignored(SkipReason),
}
/// Shared query owner with explicit connection, query and digest limits.
pub struct Service<'id, 'slots, 'seen> {
    owner: &'id Instance,
    clients: &'slots mut [ClientSlot],
    queries: &'slots mut [QuerySlot<'seen>],
    limits: Limits,
    client_serial: u64,
    query_serial: u64,
    attempt_serial: u64,
    free_clients: Option<Slot>,
    route_slot_span: u64,
    work: Work,
}
impl<'id, 'slots, 'seen> Service<'id, 'slots, 'seen> {
    /// Number of caller client slots.
    #[must_use]
    pub fn client_capacity(&self) -> usize {
        self.clients.len()
    }
    /// Slot the next successful connection will claim. The host can reserve
    /// storage here before attaching the physical connection.
    #[must_use]
    pub fn next_client_slot(&self) -> Option<usize> {
        self.free_clients.map(Slot::index)
    }
    /// Number of caller query slots.
    #[must_use]
    pub fn query_capacity(&self) -> usize {
        self.queries.len()
    }
    /// Validate policy before resetting caller slots for this new instance. The
    /// exclusive Instance borrow prevents old tokens from authorizing a new owner.
    pub fn new(
        owner: &'id mut Instance,
        clients: &'slots mut [ClientSlot],
        queries: &'slots mut [QuerySlot<'seen>],
        limits: Limits,
    ) -> Result<Self, Error> {
        if limits.max_block_bytes == 0 || limits.max_block_bytes > MAX_MESSAGE_SIZE - 32 {
            return Err(Error::InvalidInput);
        }
        if [clients.len(), queries.len()].into_iter().any(|len| {
            len.checked_sub(1)
                .is_some_and(|last| Slot::from_index(last).is_none())
        }) {
            return Err(Error::Capacity);
        }
        let route_slot_span = queries
            .len()
            .checked_next_power_of_two()
            .ok_or(Error::Overflow)? as u64;
        let mut free_clients = None;
        for (index, client) in clients.iter_mut().enumerate().rev() {
            *client = ClientSlot(ClientSlotState::Free(free_clients));
            free_clients = Slot::from_index(index);
        }
        let mut work = Work::default();
        for (index, query) in queries.iter_mut().enumerate().rev() {
            query.reset(work.free);
            work.free = Slot::from_index(index);
        }
        Ok(Self {
            owner,
            clients,
            queries,
            limits,
            client_serial: 0,
            query_serial: 0,
            attempt_serial: 0,
            free_clients,
            route_slot_span,
            work,
        })
    }
    fn set_state(&mut self, slot: Slot, state: State) {
        self.work.replace(self.queries, slot, Some(state));
    }
    fn clear_query(&mut self, slot: Slot, client: ClientId<'id>) -> Result<(), Error> {
        let owned = self.clients[client.slot.index()].owned_queries(client.serial)?;
        owned.remove(self.queries, slot, |query| &mut query.links.owner);
        self.work.replace(self.queries, slot, None);
        self.queries[slot.index()].reset(self.work.free);
        self.work.free = Some(slot);
        Ok(())
    }
    fn client(&self, client: ClientId<'id>) -> Result<&List, Error> {
        if !core::ptr::eq(self.owner, client.owner) {
            return Err(Error::Stale);
        }
        match self.clients.get(client.slot.index()) {
            Some(ClientSlot(ClientSlotState::Active { serial, queries }))
                if serial.get() == client.serial =>
            {
                Ok(queries)
            }
            _ => Err(Error::Stale),
        }
    }
    fn state(&self, query: QueryId<'id>) -> Result<State, Error> {
        if !core::ptr::eq(self.owner, query.owner) {
            return Err(Error::Stale);
        }
        self.queries
            .get(query.slot.index())
            .and_then(|slot| slot.state)
            .filter(|state| state.serial == query.serial)
            .ok_or(Error::Stale)
    }
    fn id(&self, slot: Slot, state: &State) -> QueryId<'id> {
        QueryId {
            owner: self.owner,
            slot,
            serial: state.serial,
        }
    }
    fn client_id(&self, slot: Slot) -> Result<ClientId<'id>, Error> {
        match self.clients.get(slot.index()) {
            Some(ClientSlot(ClientSlotState::Active { serial, .. })) => Ok(ClientId {
                owner: self.owner,
                slot,
                serial: serial.get(),
            }),
            _ => Err(Error::Stale),
        }
    }
    fn route_id(
        &self,
        slot: Slot,
        state: &State,
        client: ClientId<'id>,
        serial: u64,
    ) -> Route<'id> {
        Route {
            query: self.id(slot, state),
            client,
            serial,
        }
    }
    fn description(&self, state: &State) -> Result<Descriptor<'id>, Error> {
        Ok(Descriptor {
            client: self.client_id(state.client_slot)?,
            block_type: state.block_type,
            anonymity: state.anonymity,
            target: state.target,
            query: state.query,
            local_only: state.local_only,
        })
    }
    fn lookup_state(&self, lookup: Lookup<'id>) -> Result<State, Error> {
        let state = self.state(lookup.query)?;
        self.client(lookup.client)?;
        if state.complete
            || state.client_slot != lookup.client.slot
            || state.local != Local::Pending(lookup.attempt)
        {
            return Err(Error::Stale);
        }
        Ok(state)
    }
    fn route_state(&self, route: Route<'id>) -> Result<State, Error> {
        let state = self.state(route.query)?;
        self.client(route.client)?;
        if state.complete
            || state.client_slot != route.client.slot
            || state.network != Network::Active(route.serial)
        {
            return Err(Error::Stale);
        }
        Ok(state)
    }
    /// Admit one actual physical client. Exhaustion leaves all caller state unchanged.
    pub fn connect(&mut self) -> Result<ClientId<'id>, Error> {
        let slot = self.free_clients.ok_or(Error::Capacity)?;
        let ClientSlotState::Free(next) = self.clients[slot.index()].0 else {
            return Err(Error::Stale);
        };
        let serial = self
            .client_serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Overflow)?;
        self.client_serial = serial.get();
        self.free_clients = next;
        self.clients[slot.index()] = ClientSlot(ClientSlotState::Active {
            serial,
            queries: List::default(),
        });
        Ok(ClientId {
            owner: self.owner,
            slot,
            serial: serial.get(),
        })
    }
    /// Invalidate all queries/leases for a physically closed client. The host
    /// still drains its original datastore operation before reusing that MQ.
    pub fn disconnect(&mut self, client: ClientId<'id>) -> Result<(), Error> {
        self.disconnect_with_routes(client, |_| {})
    }
    /// Invalidate one physical client and pass each revoked lease to its host
    /// for native cancellation. A stale client cannot revoke a replacement.
    pub fn disconnect_with_routes(
        &mut self,
        client: ClientId<'id>,
        mut retire: impl FnMut(Route<'id>),
    ) -> Result<(), Error> {
        while let Some(slot) = self.client(client)?.front() {
            let state = self.queries[slot.index()].state.ok_or(Error::Stale)?;
            if state.client_slot != client.slot {
                return Err(Error::Stale);
            }
            let route = state
                .network
                .owner()
                .map(|serial| self.route_id(slot, &state, client, serial));
            self.clear_query(slot, client)?;
            if let Some(route) = route {
                retire(route);
            }
        }
        self.clients[client.slot.index()] = ClientSlot(ClientSlotState::Free(self.free_clients));
        self.free_clients = Some(client.slot);
        Ok(())
    }
    fn continuation(&self, mut cursor: Option<Slot>, search: Search<'_>) -> Option<(Slot, State)> {
        // Only unfinished searches occupy the prefix of each client's list.
        while let Some(slot) = cursor {
            let row = &self.queries[slot.index()];
            let state = row
                .state
                .as_ref()
                .filter(|state| state.local == Local::Assembling)?;
            if state.block_type == search.block_type && state.query == search.query {
                return Some((slot, *state));
            }
            cursor = row.links.owner.next;
        }
        None
    }
    /// Retain or extend a real Search. CONTINUED fragments assemble only the same
    /// still-unstarted query/type and must preserve its other routing fields.
    /// This follows the public comment, fixing the pinned C unequal-query bug.
    pub fn admit(
        &mut self,
        client: ClientId<'id>,
        search: Search<'_>,
    ) -> Result<Admission<'id>, Error> {
        let owned_head = self.client(client)?.front();
        search.validate()?;
        if !matches!(search.block_type.value(), 0 | 1 | 2 | 9) {
            return Err(Error::Unsupported);
        }
        let local_only = search.options & SEARCH_LOOPBACK_ONLY != 0;
        let assembling = search.options & SEARCH_CONTINUED != 0;
        let hashes = search.seen.as_chunks::<64>().0;
        if let Some((slot, mut state)) = self.continuation(owned_head, search) {
            if state.anonymity != search.anonymity
                || state.target != search.target
                || state.local_only != local_only
            {
                return Err(Error::Conflict);
            }
            let owned = self.clients[client.slot.index()].owned_queries(client.serial)?;
            self.queries[slot.index()].seen.extend(hashes)?;
            if !assembling {
                owned.remove(self.queries, slot, |query| &mut query.links.owner);
                owned.push_back(self.queries, slot, |query| &mut query.links.owner);
                state.local = Local::Ready(0);
                self.set_state(slot, state);
            }
            return Ok(Admission {
                query: self.id(slot, &state),
                assembling,
                merged: true,
            });
        }
        let slot = self.work.free.ok_or(Error::Capacity)?;
        let serial = self.query_serial.checked_add(1).ok_or(Error::Overflow)?;
        let owned = self.clients[client.slot.index()].owned_queries(client.serial)?;
        let row = &mut self.queries[slot.index()];
        row.seen.extend(hashes)?;
        self.work.free = row.links.owner.next;
        let state = State {
            serial,
            client_slot: client.slot,
            block_type: search.block_type,
            anonymity: search.anonymity,
            target: search.target,
            query: search.query,
            local_only,
            local: if assembling {
                Local::Assembling
            } else {
                Local::Ready(0)
            },
            network: Network::None,
            complete: false,
            revision: 0,
        };
        if assembling {
            owned.push_front(self.queries, slot, |query| &mut query.links.owner);
        } else {
            owned.push_back(self.queries, slot, |query| &mut query.links.owner);
        }
        self.query_serial = serial;
        self.set_state(slot, state);
        Ok(Admission {
            query: self.id(slot, &state),
            assembling,
            merged: false,
        })
    }
    /// Copy routing fields for one still-retained original query.
    pub fn descriptor(&self, query: QueryId<'id>) -> Result<Descriptor<'id>, Error> {
        self.description(&self.state(query)?)
    }
    /// Borrow the committed, sorted set of exact whole-UBLOCK digests.
    pub fn seen(&self, query: QueryId<'id>) -> Result<&[[u8; 64]], Error> {
        self.state(query)?;
        Ok(self.queries[query.slot.index()].seen.as_slice())
    }
    /// Iterate retained query authorities without allocating an ID list.
    pub fn query_ids(&self) -> impl Iterator<Item = QueryId<'id>> + '_ {
        self.queries
            .iter()
            .enumerate()
            .filter_map(|(index, query)| {
                Some(self.id(Slot::from_index(index)?, query.state.as_ref()?))
            })
    }
    /// Lease one next real local GET fairly. Allocate/admit native command storage
    /// before calling; the resulting original lease must settle exactly once.
    pub fn next_local(&mut self) -> Result<Option<Lookup<'id>>, Error> {
        self.next_local_if(|_| true)
    }
    /// Lease the oldest ready GET whose client can receive another result.
    /// Ineligible queries keep their position and do not consume an attempt.
    pub fn next_local_if(
        &mut self,
        mut eligible: impl FnMut(ClientId<'id>) -> bool,
    ) -> Result<Option<Lookup<'id>>, Error> {
        let mut cursor = self.work.local.front();
        while let Some(slot) = cursor {
            let row = &self.queries[slot.index()];
            let state = row.state.as_ref().ok_or(Error::Stale)?;
            let Local::Ready(next_uid) = state.local else {
                return Err(Error::Stale);
            };
            let client = self.client_id(state.client_slot)?;
            if !eligible(client) {
                cursor = row.links.local.next;
                continue;
            }
            let attempt = self.attempt_serial.checked_add(1).ok_or(Error::Overflow)?;
            let query = self.id(slot, state);
            let mut state = *state;
            state.local = Local::Pending(attempt);
            self.set_state(slot, state);
            self.attempt_serial = attempt;
            return Ok(Some(Lookup {
                query,
                client,
                attempt,
                key: state.query,
                kind: if state.block_type == BlockType::DBLOCK {
                    BlockType::ANY
                } else {
                    state.block_type
                },
                next_uid,
            }));
        }
        Ok(None)
    }
    /// Restore an original failed local GET's cursor after the host settled/drained
    /// that operation. This does not replay PUTs or synthesize DATA_END.
    pub fn local_failed(&mut self, lookup: Lookup<'id>) -> Result<(), Error> {
        let mut state = self.lookup_state(lookup)?;
        state.local = Local::Ready(lookup.next_uid);
        self.set_state(lookup.query.slot, state);
        Ok(())
    }
    fn finish_local(state: &mut State) {
        state.local = Local::Exhausted;
        if state.local_only {
            state.complete = true;
        } else if state.network == Network::None {
            state.network = Network::Ready;
        }
    }
    /// Commit an actual local DATA_END without emitting any FS END/negative frame.
    pub fn local_end(&mut self, lookup: Lookup<'id>) -> Result<(), Error> {
        let mut state = self.lookup_state(lookup)?;
        Self::finish_local(&mut state);
        self.set_state(lookup.query.slot, state);
        Ok(())
    }
    /// Stop this local phase after a permanent dependency failure while
    /// preserving peer-routing opportunity.
    pub fn local_unavailable(&mut self, lookup: Lookup<'id>) -> Result<(), Error> {
        self.local_end(lookup)
    }
    /// Settle an interrupted read without treating it as DATA_END. The host
    /// may schedule a new sweep after the original native operation retires.
    pub fn local_interrupted(&mut self, lookup: Lookup<'id>) -> Result<(), Error> {
        let mut state = self.lookup_state(lookup)?;
        state.local = Local::Interrupted;
        if !state.local_only && state.network == Network::None {
            state.network = Network::Ready;
        }
        self.set_state(lookup.query.slot, state);
        Ok(())
    }
    /// Prepare explicit advancement for a native on-demand failure, retaining the
    /// actual candidate UID. No cursor or seen state changes until skip().
    pub fn skip_local(
        &self,
        lookup: Lookup<'id>,
        uid: u64,
        reason: SkipReason,
    ) -> Result<Advance<'id>, Error> {
        let state = self.lookup_state(lookup)?;
        if uid < lookup.next_uid {
            return Err(Error::Malformed);
        }
        Ok(Advance {
            lookup,
            revision: state.revision,
            next_uid: uid.checked_add(1),
            reason,
        })
    }
    /// Validate actual local DATA and encode the reply prefix. Preparation may reserve space for
    /// a digest; the cursor and seen set change only after queue admission.
    /// A type 6 descriptor remains pending while indexed-file work completes.
    pub fn prepare_local(
        &mut self,
        lookup: Lookup<'id>,
        record: Data<'_>,
        now: AbsoluteTime,
    ) -> Result<LocalResult<'id>, Error> {
        let state = self.lookup_state(lookup)?;
        if record.uid < lookup.next_uid {
            return Err(Error::Malformed);
        }
        let invalid = |reason| {
            LocalResult::Skip(Advance {
                lookup,
                revision: state.revision,
                next_uid: record.uid.checked_add(1),
                reason,
            })
        };
        if !bool::from(record.key.ct_eq(&state.query)) {
            return Ok(invalid(SkipReason::Invalid(Error::Authentication)));
        }
        if record.kind == OnDemand::KIND {
            if !matches!(state.block_type.value(), 0 | 1) || record.value.len() != OnDemand::BYTES {
                return Ok(invalid(SkipReason::Invalid(Error::Malformed)));
            }
            return Ok(LocalResult::OnDemand(OnDemand::decode(record.value)?));
        }
        let result = ClientPut {
            block_type: BlockType::new(record.kind),
            expiration: record.expiration,
            last_transmission: AbsoluteTime::NEVER,
            num_transmissions: 0,
            respect_offered: 0,
            block: record.value,
        };
        match self.prepare(
            state,
            lookup.query,
            Origin::Local {
                attempt: lookup.attempt,
                advance: record.uid.checked_add(1),
            },
            result,
            now,
        )? {
            Preparation::Reply(reply) => Ok(LocalResult::Reply(reply)),
            Preparation::Skip(reason) => Ok(invalid(reason)),
        }
    }
    fn prepare(
        &mut self,
        state: State,
        query: QueryId<'id>,
        origin: Origin,
        result: ClientPut<'_>,
        now: AbsoluteTime,
    ) -> Result<Preparation<'id>, Error> {
        state.revision.checked_add(1).ok_or(Error::Overflow)?;
        let kind = result.block_type;
        if !matches!(kind.value(), 1 | 2 | 9)
            || (state.block_type != BlockType::ANY && state.block_type != kind)
        {
            return Ok(Preparation::Skip(SkipReason::Invalid(
                Error::Authentication,
            )));
        }
        if result.block.len() > self.limits.max_block_bytes {
            return Ok(Preparation::Skip(SkipReason::Invalid(Error::TooLarge)));
        }
        let digest = hash512(result.block);
        if kind == BlockType::UBLOCK {
            if let Err(error) = crate::ublock::verify_envelope(result.block, &state.query) {
                return Ok(Preparation::Skip(SkipReason::Invalid(error)));
            }
            if self.limits.expire_ublocks && result.expiration <= now {
                return Ok(Preparation::Skip(SkipReason::Expired));
            }
            let seen = &self.queries[query.slot.index()].seen;
            if seen.contains(&digest) {
                return Ok(Preparation::Skip(SkipReason::Duplicate));
            }
        } else if !bool::from(digest.ct_eq(&state.query)) {
            return Ok(Preparation::Skip(SkipReason::Invalid(
                Error::Authentication,
            )));
        }
        let mut prefix = [0; CLIENT_PUT_PREFIX];
        result.encode_prefix(&mut prefix)?;
        if kind == BlockType::UBLOCK {
            self.queries[query.slot.index()].seen.reserve(1)?;
        }
        Ok(Preparation::Reply(PreparedReply {
            query,
            client: self.client_id(state.client_slot)?,
            revision: state.revision,
            origin,
            digest: (kind == BlockType::UBLOCK).then_some(digest),
            terminal: kind != BlockType::UBLOCK,
            prefix,
        }))
    }
    /// Commit a prepared response only after the native host retained its bytes on
    /// the original physical output queue. Returns whether that actual D/I hit is
    /// terminal. Failed/canceled queue admission must leave this preparation uncommitted.
    pub fn commit_reply(&mut self, reply: PreparedReply<'id>) -> Result<bool, Error> {
        let mut state = self.state(reply.query)?;
        self.client(reply.client)?;
        if state.complete || state.client_slot != reply.client.slot {
            return Err(Error::Stale);
        }
        let original = match reply.origin {
            Origin::Local { attempt, .. } => state.local == Local::Pending(attempt),
            Origin::Peer { attempt } => state.network == Network::Active(attempt),
        };
        if !original {
            return Err(Error::Stale);
        }
        if state.revision != reply.revision {
            return Err(Error::Stale);
        }
        let revision = state.revision.checked_add(1).ok_or(Error::Overflow)?;
        if let Some(digest) = reply.digest {
            self.queries[reply.query.slot.index()]
                .seen
                .insert_reserved(digest)?;
        }
        state.revision = revision;
        if reply.terminal {
            state.complete = true;
            state.local = Local::Exhausted;
            state.network = match state.network {
                Network::Active(serial) => Network::Retiring(serial),
                _ => Network::Dormant,
            };
        } else if let Origin::Local { advance, .. } = reply.origin {
            match advance {
                Some(uid) => state.local = Local::Ready(uid),
                None => Self::finish_local(&mut state),
            }
        }
        self.set_state(reply.query.slot, state);
        Ok(state.complete)
    }
    /// Commit one prepared local skip after retaining its original diagnostic.
    pub fn skip(&mut self, advance: Advance<'id>) -> Result<(), Error> {
        let mut state = self.lookup_state(advance.lookup)?;
        if state.revision != advance.revision {
            return Err(Error::Stale);
        }
        state.revision = state.revision.checked_add(1).ok_or(Error::Overflow)?;
        match advance.next_uid {
            Some(uid) => state.local = Local::Ready(uid),
            None => Self::finish_local(&mut state),
        }
        self.set_state(advance.lookup.query.slot, state);
        Ok(())
    }
    /// Lease one route only after the real local phase concluded. A port with no
    /// connected peers should park it with route_idle rather than manufacture a
    /// successful route or spin. Future topology availability can retry_route.
    pub fn next_route(&mut self) -> Result<Option<Route<'id>>, Error> {
        let Some(slot) = self.work.route.front() else {
            return Ok(None);
        };
        let mut state = self.queries[slot.index()].state.ok_or(Error::Stale)?;
        let attempt = self.attempt_serial.checked_add(1).ok_or(Error::Overflow)?;
        // Leave enough low bits to recover the query slot in constant time.
        // The upper bits increase even when a lower slot is reused.
        let serial = attempt
            .checked_mul(self.route_slot_span)
            .and_then(|base| base.checked_add(slot.index() as u64))
            .ok_or(Error::Overflow)?;
        let route = self.route_id(slot, &state, self.client_id(state.client_slot)?, serial);
        state.network = Network::Active(serial);
        self.set_state(slot, state);
        self.attempt_serial = attempt;
        Ok(Some(route))
    }
    /// Resolve a provider observation to its live original query and client.
    /// Values from retired attempts, even in a reused slot, resolve to nothing.
    #[must_use]
    pub fn current_route(&self, serial: u64) -> Option<Route<'id>> {
        let slot = Slot::from_index((serial & (self.route_slot_span - 1)) as usize)?;
        let state = self.queries.get(slot.index())?.state.as_ref()?;
        if state.complete || state.network != Network::Active(serial) {
            return None;
        }
        let client = self.client_id(state.client_slot).ok()?;
        Some(self.route_id(slot, state, client, serial))
    }
    /// Count routes retained for provider delivery or awaiting terminal release.
    #[must_use]
    pub const fn owned_routes(&self) -> usize {
        self.work.owned_routes
    }
    /// Park an original real route after no peer/dependency availability or after
    /// its actual termination. No synthetic peer result or wire frame is emitted.
    pub fn route_idle(&mut self, route: Route<'id>) -> Result<(), Error> {
        let mut state = self.route_state(route)?;
        state.network = Network::Dormant;
        self.set_state(route.query.slot, state);
        Ok(())
    }
    /// Park routes when their provider retires, passing each revoked route to
    /// the host. A retained result can keep its original route until it settles.
    pub fn park_peer_routes(
        &mut self,
        retained: Option<Route<'id>>,
        mut retire: impl FnMut(Route<'id>),
    ) {
        if self.work.owned_routes == 0 {
            return;
        }
        for index in 0..self.queries.len() {
            let Some(mut state) = self.queries[index].state else {
                continue;
            };
            let Some(serial) = state.network.owner() else {
                continue;
            };
            let Some(slot) = Slot::from_index(index) else {
                continue;
            };
            let Ok(client) = self.client_id(state.client_slot) else {
                continue;
            };
            let route = self.route_id(slot, &state, client, serial);
            if retained == Some(route) {
                continue;
            }
            state.network = Network::Dormant;
            self.set_state(slot, state);
            retire(route);
        }
    }
    /// Re-arm inactive peer routing after an explicit topology or port retry.
    /// An active attempt must settle through route_idle before it can be retried.
    pub fn retry_route(&mut self, query: QueryId<'id>) -> Result<(), Error> {
        let mut state = self.state(query)?;
        state.retry_route()?;
        self.set_state(query.slot, state);
        Ok(())
    }
    /// Read the still-active original route and its current whole-result seen
    /// set without changing its attempt, client, revision or routing state.
    /// Disconnected clients, completed queries and stale attempts are rejected.
    pub fn route_snapshot(
        &self,
        route: Route<'id>,
    ) -> Result<(Search<'static>, &[[u8; 64]]), Error> {
        let state = self.route_state(route)?;
        let search = Search {
            options: 0,
            block_type: state.block_type,
            anonymity: state.anonymity,
            target: state.target,
            query: state.query,
            seen: &[],
        };
        Ok((
            search,
            self.queries[route.query.slot.index()].seen.as_slice(),
        ))
    }
    /// Validate a candidate from the active peer route and encode its reply prefix. The
    /// explicit local composition supplies transmission counters and timestamps;
    /// this method forwards them and reserves any digest space before admission.
    pub fn prepare_peer(
        &mut self,
        route: Route<'id>,
        result: ClientPut<'_>,
        now: AbsoluteTime,
    ) -> Result<PeerResult<'id>, Error> {
        let state = self.route_state(route)?;
        match self.prepare(
            state,
            route.query,
            Origin::Peer {
                attempt: route.serial,
            },
            result,
            now,
        )? {
            Preparation::Reply(reply) => Ok(PeerResult::Reply(reply)),
            Preparation::Skip(reason) => Ok(PeerResult::Ignored(reason)),
        }
    }
    /// Start an explicit local sweep for an interrupted query or an ongoing
    /// multi-result query. A replacement backend may use different UIDs.
    /// Preserve the whole-block seen set and any original peer route.
    pub fn rescan(&mut self, query: QueryId<'id>) -> Result<(), Error> {
        let mut state = self.state(query)?;
        state.rescan()?;
        self.set_state(query.slot, state);
        Ok(())
    }
    /// Schedule eligible local rescans and inactive route retries in one pass.
    /// Already admitted local and peer work retains its original authority.
    pub fn rescan_queries(&mut self) {
        for index in 0..self.queries.len() {
            let Some(mut state) = self.queries[index].state else {
                continue;
            };
            let network = state.network;
            let routing_changed = state.retry_route().is_ok() && network != state.network;
            let local_scheduled = state.rescan().is_ok();
            if (routing_changed || local_scheduled)
                && let Some(slot) = Slot::from_index(index)
            {
                self.set_state(slot, state);
            }
        }
    }
    /// Whether a real terminal D/I result or local-only exhaustion completed this query.
    pub fn completed(&self, query: QueryId<'id>) -> Result<bool, Error> {
        self.state(query).map(|state| state.complete)
    }
    /// Release a completed query after retaining any terminal output bytes.
    /// Returns its revoked peer route, if any, for the host to cancel.
    pub fn release(&mut self, query: QueryId<'id>) -> Result<Option<Route<'id>>, Error> {
        let state = self.state(query)?;
        if !state.complete {
            return Err(Error::WouldBlock);
        }
        let client = self.client_id(state.client_slot)?;
        let route = state
            .network
            .owner()
            .map(|serial| self.route_id(query.slot, &state, client, serial));
        self.clear_query(query.slot, client)?;
        Ok(route)
    }
}
enum Preparation<'id> {
    Reply(PreparedReply<'id>),
    Skip(SkipReason),
}
