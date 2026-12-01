//! Bounded v0.29.1 DNSSTUB operation owner, with caller-provided I/O and RNG.
//!
//! This raw UDP transfer layer does not validate DNS ID/QR or terminate after a
//! response. Callers receive explicitly unverified datagrams and must cancel
//! after their own validation. Retry is independent of any caller deadline.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

use core::net::{IpAddr, SocketAddr};
use gnunet_types::{Duration, Error, GenerationalId, MonoInstant};
mod schedule;
mod storage;
use schedule::{Ranks, Schedule, Work};
pub use storage::QueryStorage;
use storage::Table;

/// Actual `DNS_RETRANSMIT_DELAY`, in microseconds.
pub const DEFAULT_RETRY: Duration = Duration(250_000);
/// Maximum random slot probes before replacing the last occupied choice.
pub const SELECTION_ATTEMPTS: usize = 256;
/// DNS header length required by the original raw receive handler.
pub const MINIMUM_RESPONSE_LEN: usize = 12;

fn matches_configured_peer(expected: SocketAddr, received: SocketAddr) -> bool {
    match (expected, received) {
        (SocketAddr::V4(expected), SocketAddr::V4(received)) => expected == received,
        (SocketAddr::V6(expected), SocketAddr::V6(received)) => {
            let ip = expected.ip();
            let prefix = ip.segments()[0];
            let scoped = ip.is_unicast_link_local()
                || prefix & 0xffc0 == 0xfec0
                || (ip.is_multicast() && prefix & 0x0f != 0x0e);
            // Flow labels and scope bits on unscoped addresses are not peer identity.
            expected.ip() == received.ip()
                && expected.port() == received.port()
                && (!scoped || expected.scope_id() == received.scope_id())
        }
        _ => false,
    }
}

/// Request identity scoped to its original stub owner; never serialized.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct RequestId(GenerationalId);
impl RequestId {
    /// Local slot/generation, not a DNS transaction ID.
    #[must_use]
    pub const fn resource_id(self) -> GenerationalId {
        self.0
    }
}
/// Local stable configured server entry, including duplicate addresses.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct ServerId(u32);
/// Native socket family, never an extra DNS field.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Family {
    /// IPv4 datagrams.
    V4,
    /// IPv6 datagrams.
    V6,
}
impl Family {
    const fn index(self) -> usize {
        match self {
            Self::V4 => 0,
            Self::V6 => 1,
        }
    }
    const fn of(address: SocketAddr) -> Self {
        match address {
            SocketAddr::V4(_) => Self::V4,
            SocketAddr::V6(_) => Self::V6,
        }
    }
}
/// Cached socket identity, distinct from the request currently using that slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct SocketId {
    slot: u32,
    family: Family,
    generation: u64,
}
impl SocketId {
    /// Zero-based request-pool slot whose socket is cached.
    #[must_use]
    pub const fn slot(self) -> u32 {
        self.slot
    }
    /// Actual socket address family.
    #[must_use]
    pub const fn family(self) -> Family {
        self.family
    }
    /// Nonreused local socket generation.
    #[must_use]
    pub const fn generation(self) -> u64 {
        self.generation
    }
}
/// One immutable send attempt identity; a stale result cannot finish a later one.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub struct AttemptId {
    slot: u32,
    serial: u64,
}
/// Resolve returns both the new request and the old request's failure, when full.
/// The evicted token was retired before return and corresponds to C's NULL
/// callback. It never means a successful response or silent cancellation.
#[must_use = "Inspect evicted to notify the replaced request of failure"]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admission {
    /// Newly admitted copied request.
    pub request: RequestId,
    /// Replaced request requiring its explicit failure notification.
    pub evicted: Option<RequestId>,
}
/// Actual work for the host. Socket opening must report its real result.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action {
    /// Bind an ephemeral wildcard UDP socket for this family.
    OpenSocket {
        /// Newly issued cache token, not proof a socket exists yet.
        socket: SocketId,
    },
    /// Attempt one raw DNS datagram send and report `sent` even on syscall error.
    Send {
        /// Original local attempt.
        attempt: AttemptId,
        /// Original request, whose bytes are available from `query`.
        request: RequestId,
        /// An actually opened cache token.
        socket: SocketId,
        /// Exact configured destination, including native IPv6 scope/flow.
        destination: SocketAddr,
        /// Copied original request length.
        len: usize,
    },
}
/// Raw callback data. Neither the request token nor matching peer authenticates
/// the DNS contents, and a cached socket can receive a previous query's reply.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UnverifiedDatagram<'a> {
    /// Active callback owner at arrival, not a DNS-ID match.
    pub request: RequestId,
    /// Actual sender supplied by the host.
    pub source: SocketAddr,
    /// Exact datagram bytes, borrowing only the host's receive buffer.
    pub bytes: &'a [u8],
}
/// Why a raw datagram was ignored; no terminal callback is manufactured.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DropReason {
    /// Socket belongs to a retired or unknown generation.
    StaleSocket,
    /// Host supplied a source address from a different native socket family.
    WrongFamily,
    /// Receive interest was canceled or never scheduled.
    NotReading,
    /// No active request/callback remains in this slot.
    Cancelled,
    /// Sender IP/port is not in the current configured list.
    UnknownPeer,
    /// Fewer than twelve DNS header bytes.
    ShortPacket,
}
/// Logical stop facts. The host must also close all its actual socket owners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Stopped {
    /// Active requests retired without synthetic callbacks.
    pub requests: usize,
    /// Open/opening cached socket tokens invalidated.
    pub socket_tokens: usize,
}
#[derive(Clone, Copy)]
struct Server {
    address: SocketAddr,
    next: Option<ServerId>,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum SocketState {
    Closed,
    Opening,
    Open,
}
#[derive(Clone, Copy)]
struct Cache {
    generation: u64,
    state: SocketState,
}
impl Cache {
    const EMPTY: Self = Self {
        generation: 0,
        state: SocketState::Closed,
    };
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    AwaitSocket,
    Ready,
    Emitted,
}
#[derive(Clone, Copy)]
struct Pending {
    socket: SocketId,
    server: ServerId,
    phase: Phase,
    at: MonoInstant,
}

struct Request {
    len: usize,
    generation: u32,
    next_server: ServerId,
    retry_at: Option<MonoInstant>,
    order: u64,
    reading: [bool; 2],
    pending: Option<Pending>,
}

impl Request {
    const fn id(&self, index: usize) -> RequestId {
        RequestId(GenerationalId {
            index: index as u32,
            generation: self.generation,
        })
    }
}

struct Slot<Q> {
    query: Q,
    next_generation: Option<u32>,
    sockets: [Cache; 2],
    request: Option<Request>,
    ranks: Ranks,
}

impl<Q> Slot<Q> {
    fn new(query: Q) -> Self {
        Self {
            query,
            next_generation: Some(0),
            sockets: [Cache::EMPTY; 2],
            request: None,
            ranks: Ranks::default(),
        }
    }
}
/// All seven DNSSTUB operations with explicit request, byte and server bounds.
/// R limits request-pool slots (up to two cached sockets each), N copied query
/// bytes and S configured server entries. The default keeps bytes and tables
/// inline. The optional heap profile shares the same protocol behavior.
/// No global RNG or clock is consulted.
pub struct DnsStub<const R: usize, const N: usize, const S: usize, Q: QueryStorage = [u8; N]> {
    slots: Table<Q, Slot<Q>, R>,
    count: usize,
    active: usize,
    schedule: Schedule,
    servers: Table<Q, Option<Server>, S>,
    server_count: usize,
    head: Option<ServerId>,
    retry: Duration,
    order: u64,
    closed: bool,
}
/// Heap-backed request slots and server entries with on-demand query storage.
#[cfg(feature = "alloc")]
pub type HeapDnsStub<const R: usize, const N: usize, const S: usize> =
    DnsStub<R, N, S, alloc::boxed::Box<[u8]>>;
impl<const R: usize, const N: usize, const S: usize> DnsStub<R, N, S> {
    /// Start using the full compile-time request-pool capacity.
    pub fn new() -> Result<Self, Error> {
        Self::start(R)
    }
    /// Start an inline, allocation-free request and query pool.
    pub fn start(num_sockets: usize) -> Result<Self, Error> {
        Self::validate_count(num_sockets)?;
        Ok(Self::with_tables(
            num_sockets,
            core::array::from_fn(|_| Slot::new([0; N])),
            [None; S],
        ))
    }
}
#[cfg(feature = "alloc")]
impl<const R: usize, const N: usize, const S: usize> DnsStub<R, N, S> {
    /// Start with bounded heap metadata and no query buffer allocations.
    pub fn start_heap(num_sockets: usize) -> Result<HeapDnsStub<R, N, S>, Error> {
        Self::validate_count(num_sockets)?;
        let mut slots = alloc::vec::Vec::new();
        slots
            .try_reserve_exact(num_sockets)
            .map_err(|_| Error::Capacity)?;
        let mut servers = alloc::vec::Vec::new();
        servers.try_reserve_exact(S).map_err(|_| Error::Capacity)?;
        servers.resize(S, None);
        slots.resize_with(num_sockets, || Slot::new(Default::default()));
        Ok(HeapDnsStub::with_tables(num_sockets, slots, servers))
    }
}
impl<const R: usize, const N: usize, const S: usize, Q: QueryStorage> DnsStub<R, N, S, Q> {
    fn validate_count(num_sockets: usize) -> Result<(), Error> {
        if num_sockets == 0 || num_sockets > R {
            return Err(Error::Capacity);
        }
        if R > u32::MAX as usize || S > u32::MAX as usize {
            return Err(Error::TooLarge);
        }
        Ok(())
    }
    fn with_tables(
        count: usize,
        slots: Q::Table<Slot<Q>, R>,
        servers: Q::Table<Option<Server>, S>,
    ) -> Self {
        Self {
            slots: Table::new(slots),
            count,
            active: 0,
            schedule: Schedule::default(),
            servers: Table::new(servers),
            server_count: 0,
            head: None,
            retry: DEFAULT_RETRY,
            order: 0,
            closed: false,
        }
    }
    fn open(&self) -> Result<(), Error> {
        if self.closed {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }
    /// Add a literal numeric IP at port53. No hostname or OS resolution occurs.
    pub fn add_dns_ip(&mut self, address: &str) -> Result<ServerId, Error> {
        self.open()?;
        let ip: IpAddr = address.parse().map_err(|_| Error::InvalidInput)?;
        self.add_dns_sa(SocketAddr::new(ip, 53))
    }
    /// Add a copied endpoint at the head, as the official DLL insert does.
    /// Duplicate addresses and port0 remain representable; I/O errors are real
    /// host results, not fabricated configuration success/failure guesses.
    pub fn add_dns_sa(&mut self, address: SocketAddr) -> Result<ServerId, Error> {
        self.open()?;
        let index = self.server_count;
        let entry = self.servers.get_mut(index).ok_or(Error::Capacity)?;
        let id = ServerId(index as u32);
        *entry = Some(Server {
            address,
            next: self.head,
        });
        self.head = Some(id);
        self.server_count += 1;
        Ok(id)
    }
    /// Replace all upstreams in the supplied preference order. An empty list
    /// disables new admission until a server is configured. Success invalidates
    /// every original request, socket and send effect without emitting callbacks.
    /// Capacity refusal leaves the previous configuration and work intact.
    pub fn replace_servers(&mut self, endpoints: &[SocketAddr]) -> Result<(), Error> {
        self.open()?;
        if endpoints.len() > S {
            return Err(Error::Capacity);
        }
        self.retire_requests_and_sockets();
        for (index, (entry, &address)) in self.servers.iter_mut().zip(endpoints).enumerate() {
            let next = index + 1;
            *entry = Some(Server {
                address,
                next: (next < endpoints.len()).then_some(ServerId(next as u32)),
            });
        }
        if endpoints.len() < self.server_count {
            self.servers[endpoints.len()..self.server_count].fill(None);
        }
        self.server_count = endpoints.len();
        self.head = (!endpoints.is_empty()).then_some(ServerId(0));
        Ok(())
    }
    /// Change subsequent retry periods, including for existing requests. A
    /// previously scheduled wakeup is not moved. FOREVER stops later retries.
    pub fn set_retry(&mut self, retry: Duration) -> Result<(), Error> {
        self.open()?;
        self.retry = retry;
        Ok(())
    }
    /// Original retry period; separate from higher-layer DNS query deadlines.
    #[must_use]
    pub const fn retry(&self) -> Duration {
        self.retry
    }
    fn server(&self, id: ServerId) -> Result<Server, Error> {
        self.servers[id.0 as usize].ok_or(Error::NotReady)
    }
    fn reschedule(&mut self, index: usize) {
        self.schedule.update(&mut self.slots[..self.count], index);
    }
    fn request_index(&self, id: RequestId) -> Result<usize, Error> {
        let i = id.0.index as usize;
        if !self.closed
            && i < self.count
            && self.slots[i]
                .request
                .as_ref()
                .is_some_and(|request| request.generation == id.0.generation)
        {
            Ok(i)
        } else {
            Err(Error::StaleGeneration)
        }
    }
    /// Copy and admit a request using up to 256 caller-generated random indices.
    /// If all sampled slots are occupied, replace the final choice and return
    /// its failure token. Every fallible preflight precedes business mutation.
    pub fn resolve(
        &mut self,
        request: &[u8],
        now: MonoInstant,
        mut random_index: impl FnMut(u32) -> Result<u32, Error>,
    ) -> Result<Admission, Error> {
        let (head, order) = self.check_admission(request)?;
        let mut selected = None;
        for _ in 0..SELECTION_ATTEMPTS {
            let i = random_index(self.count as u32)? as usize;
            if i >= self.count {
                return Err(Error::InvalidInput);
            }
            if self.slots[i].next_generation.is_none() {
                continue;
            }
            selected = Some(i);
            if self.slots[i].request.is_none() {
                break;
            }
        }
        let i = selected.ok_or(Error::Capacity)?;
        let evicted = self.slots[i].request.as_ref().map(|request| request.id(i));
        let request = self.install(i, request, now, head, order)?;
        Ok(Admission { request, evicted })
    }

    /// Copy and admit a request into an empty slot using a caller-selected rank
    /// among reusable vacancies. Never replaces a live request.
    ///
    /// # Errors
    /// Returns [`Error::WouldBlock`] when a reusable slot must first finish a
    /// live request, or [`Error::Capacity`] if all generations are exhausted.
    /// Other admission errors leave existing requests and retries intact.
    pub fn resolve_vacant(
        &mut self,
        request: &[u8],
        now: MonoInstant,
        random_index: impl FnOnce(u32) -> Result<u32, Error>,
    ) -> Result<RequestId, Error> {
        let (head, order) = self.check_admission(request)?;
        let vacancies = self.vacant_slots().count();
        if vacancies == 0 {
            return Err(if self.vacant_admission_blocked() {
                Error::WouldBlock
            } else {
                Error::Capacity
            });
        }
        let rank = random_index(vacancies as u32)? as usize;
        let index = self.vacant_slots().nth(rank).ok_or(Error::InvalidInput)?;
        self.install(index, request, now, head, order)
    }

    /// Whether admission needs to wait for a live request to release a slot.
    /// Exhausted generations cause a permanent refusal rather than a wait.
    #[must_use]
    pub fn vacant_admission_blocked(&self) -> bool {
        let mut reusable = self.reusable_slots();
        reusable.next().is_some_and(|(_, first)| {
            first.request.is_some() && reusable.all(|(_, slot)| slot.request.is_some())
        })
    }

    fn reusable_slots(&self) -> impl Iterator<Item = (usize, &Slot<Q>)> {
        self.slots[..self.count]
            .iter()
            .enumerate()
            .filter(|(_, slot)| slot.next_generation.is_some())
    }

    fn vacant_slots(&self) -> impl Iterator<Item = usize> {
        self.reusable_slots()
            .filter_map(|(index, slot)| slot.request.is_none().then_some(index))
    }

    fn check_admission(&self, request: &[u8]) -> Result<(ServerId, u64), Error> {
        self.open()?;
        let head = self.head.ok_or(Error::Unavailable)?;
        if request.len() > N {
            return Err(Error::Capacity);
        }
        let order = self.order.checked_add(1).ok_or(Error::Overflow)?;
        Ok((head, order))
    }

    fn install(
        &mut self,
        i: usize,
        request: &[u8],
        now: MonoInstant,
        head: ServerId,
        order: u64,
    ) -> Result<RequestId, Error> {
        let slot = &mut self.slots[i];
        let generation = slot.next_generation.ok_or(Error::Capacity)?;
        slot.query.store(request, N)?;
        slot.next_generation = generation.checked_add(1);
        let request = Request {
            len: request.len(),
            generation,
            next_server: head,
            retry_at: Some(now),
            order,
            reading: [false; 2],
            pending: None,
        };
        let id = request.id(i);
        self.active += usize::from(slot.request.replace(request).is_none());
        self.order = order;
        self.reschedule(i);
        Ok(id)
    }
    /// Cancel without callback or wire message. Cached sockets stay available
    /// for reuse. The heap profile releases large query buffers on cancellation.
    pub fn resolve_cancel(&mut self, id: RequestId) -> Result<(), Error> {
        let i = self.request_index(id)?;
        let slot = &mut self.slots[i];
        slot.request = None;
        slot.query.release_large();
        self.active -= 1;
        self.reschedule(i);
        Ok(())
    }
    /// Borrow the exact owned original bytes, not a rebuilt DNS packet.
    pub fn query(&self, id: RequestId) -> Result<&[u8], Error> {
        let i = self.request_index(id)?;
        let slot = &self.slots[i];
        let request = slot.request.as_ref().ok_or(Error::StaleGeneration)?;
        Ok(&slot.query.as_ref()[..request.len])
    }
    fn socket_index(&self, socket: SocketId) -> Result<(usize, usize), Error> {
        let i = socket.slot as usize;
        let family = socket.family.index();
        if self.closed || i >= self.count {
            return Err(Error::StaleGeneration);
        }
        let cache = self.slots[i].sockets[family];
        if cache.generation != socket.generation || cache.state == SocketState::Closed {
            return Err(Error::StaleGeneration);
        }
        Ok((i, family))
    }
    /// Whether this exact cache generation has a successful opening receipt.
    pub fn owns_socket(&self, socket: SocketId) -> bool {
        self.socket_index(socket)
            .is_ok_and(|(slot, family)| self.slots[slot].sockets[family].state == SocketState::Open)
    }
    /// Exact pending destination for this original opening cache generation.
    /// This is a read-only scheduling observation, not a socket-open receipt.
    ///
    /// # Errors
    /// Refuses stale cache generations and caches without an active original
    /// send awaiting opening, including separately prepared startup sockets.
    pub fn pending_destination(&self, socket: SocketId) -> Result<SocketAddr, Error> {
        let (index, _) = self.socket_index(socket)?;
        let pending = self.slots[index]
            .request
            .as_ref()
            .and_then(|request| request.pending)
            .ok_or(Error::NotReady)?;
        if pending.socket != socket || pending.phase != Phase::AwaitSocket {
            return Err(Error::NotReady);
        }
        Ok(self.server(pending.server)?.address)
    }
    /// Reserve a cache generation during startup without inventing a query or
    /// datagram send. The host must report its actual bind through socket_opened.
    /// Active requests or an already opening/open cache refuse this operation.
    pub fn prepare_socket(&mut self, slot: usize, family: Family) -> Result<SocketId, Error> {
        self.open()?;
        if slot >= self.count {
            return Err(Error::InvalidInput);
        }
        if self.slots[slot].next_generation.is_none() {
            return Err(Error::Capacity);
        }
        if self.active != 0 {
            return Err(Error::Conflict);
        }
        let cache = &mut self.slots[slot].sockets[family.index()];
        if cache.state != SocketState::Closed {
            return Err(Error::Conflict);
        }
        let generation = cache.generation.checked_add(1).ok_or(Error::Overflow)?;
        cache.generation = generation;
        cache.state = SocketState::Opening;
        Ok(SocketId {
            slot: slot as u32,
            family,
            generation,
        })
    }
    /// Report an actual socket bind result. A late result cannot resurrect a
    /// closed token or send data for a retired request.
    pub fn socket_opened(&mut self, socket: SocketId, success: bool) -> Result<(), Error> {
        let (i, family) = self.socket_index(socket)?;
        if self.slots[i].sockets[family].state != SocketState::Opening {
            return Err(Error::StaleGeneration);
        }
        let slot = &mut self.slots[i];
        slot.sockets[family].state = if success {
            SocketState::Open
        } else {
            SocketState::Closed
        };
        if let Some(request) = slot.request.as_mut()
            && let Some(pending) = request.pending.as_mut()
            && pending.socket == socket
            && pending.phase == Phase::AwaitSocket
        {
            if success {
                pending.phase = Phase::Ready;
            } else {
                request.pending = None;
            }
            self.reschedule(i);
        }
        Ok(())
    }
    fn send_action(request: &Request, pending: Pending, destination: SocketAddr) -> Action {
        let index = pending.socket.slot;
        Action::Send {
            attempt: AttemptId {
                slot: index,
                serial: request.order,
            },
            request: request.id(index as usize),
            socket: pending.socket,
            destination,
            len: request.len,
        }
    }
    /// Produce one lazy open/send effect in due-time/insertion order. The next
    /// retry and round-robin cursor advance before I/O, including on bind failure.
    pub fn next_action(&mut self, now: MonoInstant) -> Result<Option<Action>, Error> {
        self.open()?;
        let Some((i, work)) = self.schedule.first(&self.slots) else {
            return Ok(None);
        };
        match work {
            Work::Send(_) => {
                let request = self.slots[i].request.as_ref().ok_or(Error::NotReady)?;
                let mut pending = request.pending.ok_or(Error::NotReady)?;
                let destination = self.server(pending.server)?.address;
                let action = Self::send_action(request, pending, destination);
                pending.phase = Phase::Emitted;
                self.slots[i]
                    .request
                    .as_mut()
                    .ok_or(Error::NotReady)?
                    .pending = Some(pending);
                self.reschedule(i);
                return Ok(Some(action));
            }
            Work::Retry(at, _) if at > now => return Ok(None),
            Work::Retry(..) => {}
        }
        let order = self.order.checked_add(1).ok_or(Error::Overflow)?;
        let server_id = self.slots[i]
            .request
            .as_ref()
            .ok_or(Error::NotReady)?
            .next_server;
        let server = self.server(server_id)?;
        let next_server = server.next.or(self.head).ok_or(Error::NotReady)?;
        let family = Family::of(server.address);
        let fi = family.index();
        let cache = self.slots[i].sockets[fi];
        let generation = if cache.state == SocketState::Closed {
            cache.generation.checked_add(1).ok_or(Error::Overflow)?
        } else {
            cache.generation
        };
        let socket = SocketId {
            slot: i as u32,
            family,
            generation,
        };
        let phase = match cache.state {
            SocketState::Closed | SocketState::Opening => Phase::AwaitSocket,
            SocketState::Open => Phase::Emitted,
        };
        let pending = Pending {
            socket,
            server: server_id,
            phase,
            at: now,
        };
        let retry = now.0.saturating_add(self.retry.0);
        let slot = &mut self.slots[i];
        let request = slot.request.as_mut().ok_or(Error::NotReady)?;
        request.next_server = next_server;
        request.retry_at = (retry != u64::MAX).then_some(MonoInstant(retry));
        request.order = order;
        request.pending = Some(pending);
        self.order = order;
        let action = match cache.state {
            SocketState::Closed => {
                slot.sockets[fi] = Cache {
                    generation,
                    state: SocketState::Opening,
                };
                Some(Action::OpenSocket { socket })
            }
            SocketState::Open => Some(Self::send_action(request, pending, server.address)),
            SocketState::Opening => None,
        };
        self.reschedule(i);
        Ok(action)
    }
    /// Record that a real send syscall was attempted, including its failures.
    /// No send outcome is a response; retry remains scheduled in every case.
    /// Return the cached sockets that gained read interest for this request.
    /// Sockets that were already readable do not need to be armed again.
    pub fn sent(&mut self, attempt: AttemptId) -> Result<[Option<SocketId>; 2], Error> {
        self.open()?;
        let i = attempt.slot as usize;
        let slot = self.slots[..self.count]
            .get_mut(i)
            .ok_or(Error::StaleGeneration)?;
        let request = slot
            .request
            .as_mut()
            .filter(|request| {
                request.order == attempt.serial
                    && request.pending.is_some_and(|p| p.phase == Phase::Emitted)
            })
            .ok_or(Error::StaleGeneration)?;
        request.pending = None;
        let newly_readable = [Family::V4, Family::V6].map(|family| {
            let index = family.index();
            let cache = slot.sockets[index];
            let readable = cache.state == SocketState::Open;
            let was_readable = core::mem::replace(&mut request.reading[index], readable);
            (readable && !was_readable).then_some(SocketId {
                slot: attempt.slot,
                family,
                generation: cache.generation,
            })
        });
        self.reschedule(i);
        Ok(newly_readable)
    }
    /// A receive failure invalidates only that actual socket token; the request
    /// and periodic retry remain live, and a future retry can reopen its family.
    pub fn socket_failed(&mut self, socket: SocketId) -> Result<(), Error> {
        let (i, family) = self.socket_index(socket)?;
        let slot = &mut self.slots[i];
        slot.sockets[family].state = SocketState::Closed;
        if let Some(request) = &mut slot.request {
            request.reading[family] = false;
            if request.pending.is_some_and(|p| p.socket == socket) {
                request.pending = None;
                self.reschedule(i);
            }
        }
        Ok(())
    }
    /// Check the original socket and a configured source address, port and
    /// IPv6 scope. DNS ID, QR and payload validation belong to the caller.
    pub fn receive<'a>(
        &self,
        socket: SocketId,
        source: SocketAddr,
        bytes: &'a [u8],
    ) -> Result<UnverifiedDatagram<'a>, DropReason> {
        let (i, fi) = self
            .socket_index(socket)
            .map_err(|_| DropReason::StaleSocket)?;
        let slot = &self.slots[i];
        if Family::of(source) != socket.family {
            return Err(DropReason::WrongFamily);
        }
        let request = slot.request.as_ref().ok_or(DropReason::Cancelled)?;
        if !request.reading[fi] || slot.sockets[fi].state != SocketState::Open {
            return Err(DropReason::NotReading);
        }
        if !self.servers[..self.server_count]
            .iter()
            .flatten()
            .any(|server| matches_configured_peer(server.address, source))
        {
            return Err(DropReason::UnknownPeer);
        }
        if bytes.len() < MINIMUM_RESPONSE_LEN {
            return Err(DropReason::ShortPacket);
        }
        Ok(UnverifiedDatagram {
            request: request.id(i),
            source,
            bytes,
        })
    }
    /// Earliest scheduler work, excluding outstanding host effects and FOREVER.
    #[must_use]
    pub fn next_wakeup(&self) -> Option<MonoInstant> {
        self.schedule.next_wakeup(&self.slots)
    }
    /// Actual opened sockets with active read interest; no fake bind completion.
    pub fn readable_sockets(&self) -> impl Iterator<Item = SocketId> + '_ {
        (0..self.count).flat_map(move |slot| {
            [Family::V4, Family::V6]
                .into_iter()
                .filter_map(move |family| self.readable_socket_at(slot, family))
        })
    }
    /// Stop logically, invalidate every token and emit no response callbacks.
    /// Host owners must close all cached sockets, including canceled slots.
    pub fn stop(&mut self) -> Stopped {
        let retired = self.retire_requests_and_sockets();
        self.servers[..self.server_count].fill(None);
        self.server_count = 0;
        self.head = None;
        self.closed = true;
        retired
    }
    fn retire_requests_and_sockets(&mut self) -> Stopped {
        let mut socket_tokens = 0;
        for s in &mut self.slots[..self.count] {
            s.request = None;
            s.ranks = Ranks::default();
            s.query.release_all();
            for c in &mut s.sockets {
                socket_tokens += usize::from(c.state != SocketState::Closed);
                c.state = SocketState::Closed;
            }
        }
        self.schedule = Schedule::default();
        let requests = core::mem::take(&mut self.active);
        Stopped {
            requests,
            socket_tokens,
        }
    }
    /// Number of active original callbacks, not received datagrams.
    #[must_use]
    pub fn pending_requests(&self) -> usize {
        self.active
    }
    /// Whether an original-owner request token is still live.
    #[must_use]
    pub fn owns_request(&self, id: RequestId) -> bool {
        self.request_index(id).is_ok()
    }
    /// Configured request-pool size, within the caller's fixed capacity.
    #[must_use]
    pub const fn slot_count(&self) -> usize {
        self.count
    }
    /// Whether stop invalidated this context permanently.
    #[must_use]
    pub const fn is_stopped(&self) -> bool {
        self.closed
    }
    /// Copy one socket's actual current read interest without borrowing an
    /// iterator across the host's subsequent socket-result update.
    #[must_use]
    pub fn readable_socket_at(&self, slot: usize, family: Family) -> Option<SocketId> {
        let state = self.slots[..self.count].get(slot)?;
        let request = state.request.as_ref()?;
        let cache = state.sockets[family.index()];
        (request.reading[family.index()] && cache.state == SocketState::Open).then_some(SocketId {
            slot: slot as u32,
            family,
            generation: cache.generation,
        })
    }
}

#[cfg(test)]
mod tests;
