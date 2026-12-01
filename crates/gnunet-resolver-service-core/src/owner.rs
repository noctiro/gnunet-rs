//! Borrowed-buffer Resolver owner. Metadata/payload storage belongs to the caller;
//! no maximum-width record arrays or allocator are hidden in this core.
//! Transitions that need rollback use a distinct typed Scratch. Admission checks
//! finish before lookup metadata is updated in place. Effects retain local byte
//! leases until release after host copying or admission.
use crate::{
    cache::{Cache, CacheBuffers, Hit, NameRef},
    pool::{BlobId, BlobStorage, BytePool, ByteStorage},
    storage::{BoundedStorage, Limits, TextScratch},
};
use core::net::IpAddr;
use gnunet_client::resolver::{Family, Query as ResolverQuery, Request, WireId};
use gnunet_dns::{AbsoluteTime, Idna, Packet, Type};
use gnunet_dnsstub::{Admission, RequestId as StubId};
use gnunet_types::{Error, GenerationalId, MonoInstant};
use gnunet_wire::official::{HEADER_LEN, MessageHeader, message_type};
mod admission;
mod cache_reply;
mod cancellations;
mod client;
mod clients;
mod datagram;
mod deadline;
mod lookups;
mod questions;
mod queue;
pub use clients::ClientSlot;
use clients::Clients;
mod system;
use admission::first_question_kind;
use cache_reply::CachedRequest;
use cancellations::Cancellations;
pub use lookups::LookupSlot;
use lookups::Lookups;
pub use questions::{QUERY_BYTES, QuestionBuffers};
use questions::{Question, Questions};
use queue::Effects;
pub use system::{SystemAnswer, SystemQuery, SystemQuestion};

/// Official service lookup duration, microseconds.
pub const DNS_TIMEOUT: u64 = 30_000_000;
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct PairId {
    epoch: u64,
    origin: usize,
}
/// Original local service client identity; never a wire protocol field.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientId {
    scope: PairId,
    id: GenerationalId,
}
/// Original lookup identity, independent from duplicate opaque client IDs.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LookupId {
    scope: PairId,
    id: GenerationalId,
}
impl ClientId {
    /// Original internal slot/generation.
    pub const fn resource_id(self) -> GenerationalId {
        self.id
    }
}
impl LookupId {
    /// Original internal slot/generation.
    pub const fn resource_id(self) -> GenerationalId {
        self.id
    }
}
/// Scoped original effect ownership ticket, not a send/remote completion token.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectTicket {
    scope: PairId,
    serial: u64,
}
/// One original DNS exchange admitted by an external native transport.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct NativeDnsId {
    lookup: LookupId,
    attempt: DnsAttempt,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum UdpPhase {
    Queued,
    AwaitAdmission,
    Active(Option<DnsOwner>),
    UpstreamChanged,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DnsOwner {
    Stub(StubId),
    Native(DnsAttempt),
}

// The containing lookup supplies scope and generation. Only the attempt needs
// to be stored in its phase to fence an earlier native exchange.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct DnsAttempt(u64);

enum DnsAdmission {
    Stub(Admission),
    Native(DnsAttempt),
    Unavailable,
}

impl DnsOwner {
    const fn cancellation(self, lookup: LookupId) -> QueryCancellation {
        match self {
            Self::Stub(id) => QueryCancellation::Stub(id),
            Self::Native(attempt) => QueryCancellation::NativeDns(NativeDnsId { lookup, attempt }),
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SystemPhase {
    Queued,
    AwaitAdmission,
    Active,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LookupName {
    Original(BlobId),
    Cname { original: BlobId, target: BlobId },
}
impl LookupName {
    const fn current(self) -> BlobId {
        match self {
            Self::Original(name) | Self::Cname { target: name, .. } => name,
        }
    }
    const fn original(self) -> BlobId {
        match self {
            Self::Original(name) | Self::Cname { original: name, .. } => name,
        }
    }
    fn forget_target(&mut self, pool: &mut BytePool<'_>) -> Result<(), Error> {
        if let Self::Cname { original, target } = *self {
            pool.release(target)?;
            *self = Self::Original(original);
        }
        Ok(())
    }
    const fn pins(self) -> [Option<BlobId>; 2] {
        match self {
            Self::Original(name) => [Some(name), None],
            Self::Cname { original, target } => [Some(target), Some(original)],
        }
    }
    fn release(self, pool: &mut BytePool<'_>) -> Result<(), Error> {
        pool.reserve_releases(self.pins())?.publish();
        Ok(())
    }
}
#[derive(Clone, Copy)]
enum InitialCache {
    Check,
    OriginalMiss,
}

#[derive(Clone, Copy)]
enum LookupStart<'a> {
    Client { name: &'a [u8], cache: InitialCache },
    Cname { original: BlobId, target: BlobId },
}

enum Expansion {
    Original(usize),
    Search(usize),
}

impl Expansion {
    fn len(self) -> usize {
        match self {
            Self::Original(len) | Self::Search(len) => len,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct UdpLookup {
    name: LookupName,
    desired: u16,
    second: bool,
    dns_id: [u8; 2],
    phase: UdpPhase,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StoredSystemQuestion {
    Forward { family: Family, hostname: BlobId },
    Reverse(IpAddr),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LookupSource {
    Udp(UdpLookup),
    System {
        question: StoredSystemQuestion,
        phase: SystemPhase,
    },
}
impl LookupSource {
    const fn pins(self) -> [Option<BlobId>; 2] {
        match self {
            Self::Udp(udp) => udp.name.pins(),
            Self::System {
                question: StoredSystemQuestion::Forward { hostname, .. },
                ..
            } => [Some(hostname), None],
            Self::System {
                question: StoredSystemQuestion::Reverse(_),
                ..
            } => [None; 2],
        }
    }

    const fn cancellation(self, lookup: LookupId) -> Option<QueryCancellation> {
        match self {
            Self::Udp(UdpLookup {
                phase: UdpPhase::Active(Some(owner)),
                ..
            }) => Some(owner.cancellation(lookup)),
            Self::System {
                phase: SystemPhase::Active,
                ..
            } => Some(QueryCancellation::System(lookup)),
            _ => None,
        }
    }

    fn await_admission(&mut self) -> Result<(), Error> {
        match self {
            Self::Udp(udp) if udp.phase == UdpPhase::Queued => {
                udp.phase = UdpPhase::AwaitAdmission;
            }
            Self::System { phase, .. } if *phase == SystemPhase::Queued => {
                *phase = SystemPhase::AwaitAdmission;
            }
            _ => return Err(Error::Conflict),
        }
        Ok(())
    }

    fn admission_pending(self) -> bool {
        matches!(
            self,
            Self::Udp(UdpLookup {
                phase: UdpPhase::AwaitAdmission,
                ..
            }) | Self::System {
                phase: SystemPhase::AwaitAdmission,
                ..
            }
        )
    }

    const fn stub(&self) -> Option<StubId> {
        match self {
            Self::Udp(UdpLookup {
                phase: UdpPhase::Active(Some(DnsOwner::Stub(stub))),
                ..
            }) => Some(*stub),
            _ => None,
        }
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Active {
    client: ClientId,
    wire: WireId,
    source: LookupSource,
    deadline: MonoInstant,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StoredPayload {
    End,
    Raw(BlobId),
    Hostname(BlobId),
    Ipv4([u8; 4]),
    Ipv6([u8; 16]),
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StoredEffect {
    Output {
        client: ClientId,
        wire: WireId,
        payload: StoredPayload,
    },
    Query {
        lookup: LookupId,
        question: Question,
    },
    SystemQuery(LookupId),
    Cancel(QueryCancellation),
    Close {
        client: ClientId,
        reason: Error,
    },
    Stop,
}
impl StoredEffect {
    fn query_lookup(&self) -> Option<LookupId> {
        match self {
            Self::Query { lookup, .. } | Self::SystemQuery(lookup) => Some(*lookup),
            _ => None,
        }
    }

    fn payload_pin(&self) -> Option<BlobId> {
        match self {
            Self::Output {
                payload: StoredPayload::Raw(id) | StoredPayload::Hostname(id),
                ..
            } => Some(*id),
            _ => None,
        }
    }

    fn question_pin(&self) -> Option<Question> {
        match self {
            Self::Query { question, .. } => Some(*question),
            _ => None,
        }
    }
}
/// Storage for one effect. Variable data stays in the associated byte pool.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct EffectSlot {
    value: Option<StoredEffect>,
}
impl EffectSlot {
    /// Vacant metadata for caller vector/static initialization.
    pub const EMPTY: Self = Self { value: None };
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct InFlight {
    serial: u64,
    effect: StoredEffect,
}
/// Borrowed real response payload, without an independently forgeable raw length.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Payload<'a> {
    /// Final daemon response has no payload.
    End,
    /// Exact raw A/AAAA data; no fabricated address width validation.
    Raw(&'a [u8]),
    /// Native PTR hostname before one appended NUL.
    Hostname(&'a [u8]),
}
/// Response5 view tied to original client generation and unchanged opaque ID.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Output<'a> {
    /// Original physical client identity.
    pub client: ClientId,
    /// Four native opaque echo bytes.
    pub wire_id: WireId,
    /// Borrowed pinned result bytes.
    pub payload: Payload<'a>,
}
impl Output<'_> {
    /// Borrow the encoded prefix, original payload and optional hostname NUL
    /// for one write into caller-owned storage. Invalid lengths never call the
    /// writer; no payload bytes are copied before the writer runs.
    pub fn with_wire_slices<T>(
        &self,
        write: impl FnOnce([&[u8]; 3]) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let (payload, suffix): (&[u8], &[u8]) = match self.payload {
            Payload::End => (&[], &[]),
            Payload::Raw(bytes) => (bytes, &[]),
            Payload::Hostname(bytes) => (bytes, &[0]),
        };
        let mut prefix = [0; 8];
        let size = prefix
            .len()
            .checked_add(payload.len())
            .and_then(|size| size.checked_add(suffix.len()))
            .ok_or(Error::Overflow)?;
        MessageHeader::from_total_size(message_type::RESOLVER_RESPONSE, size)?
            .encode(&mut prefix)?;
        prefix[HEADER_LEN..].copy_from_slice(&self.wire_id.0);
        write([&prefix, payload, suffix])
    }

    /// Preflight frame length before any mutation; oversized/short-output errors
    /// leave destination unchanged. No application status/cancel field is added.
    pub fn encode(&self, out: &mut [u8]) -> Result<usize, Error> {
        self.with_wire_slices(|slices| {
            let size = slices.into_iter().map(<[u8]>::len).sum();
            let mut out = out.get_mut(..size).ok_or(Error::Capacity)?;
            for slice in slices {
                let (part, rest) = out.split_at_mut(slice.len());
                part.copy_from_slice(slice);
                out = rest;
            }
            Ok(size)
        })
    }
}
/// Borrowed official DNS query view. Stub resolve copies these bytes before host
/// reports admission and releases the local effect ticket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartQuery<'a> {
    /// Original lookup generation.
    pub lookup: LookupId,
    /// Original client generation.
    pub client: ClientId,
    /// Native effective query name, pinned independently of cache.
    pub hostname: &'a [u8],
    /// A/AAAA/PTR question type.
    pub kind: u16,
    /// Original30s deadline shared by Any phases.
    pub deadline: MonoInstant,
    /// Complete official DNS packet, with no private fields.
    pub bytes: &'a [u8],
}
/// Exact original backend association to retire through reserved cleanup storage.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum QueryCancellation {
    /// DNSSTUB request generation.
    Stub(StubId),
    /// Actual connected native DNS exchange generation.
    NativeDns(NativeDnsId),
    /// Native lookup generation.
    System(LookupId),
}
/// One effect view borrowed for immediate local execution/copy only. Do not hold
/// this borrow across await: copy into a real bounded TX queue before release.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Effect<'a> {
    /// Genuine result or END.
    Output(Output<'a>),
    /// Packed query requiring real stub admission.
    StartQuery(StartQuery<'a>),
    /// Query requiring real native system admission.
    StartSystemQuery(SystemQuery<'a>),
    /// Exact original stub generation to cancel.
    CancelQuery(StubId),
    /// Cancel the original native DNS exchange, without affecting replacement.
    CancelNativeDns(NativeDnsId),
    /// Cancel the exact native lookup.
    CancelSystemQuery(LookupId),
    /// Close this original client, not a replacement generation.
    DropClient {
        /// Original client.
        client: ClientId,
        /// Actual source/resource failure.
        reason: Error,
    },
    /// Stop real stub/client owners; no remote flush claim.
    Stop,
}
/// Explicit caller clocks, entropy, native backend and temporary text storage.
/// No field is an OS resolver or production fallback backend.
pub struct Evaluation<'a, I: Idna, R: FnMut(u32) -> Result<u32, Error>> {
    /// Current monotonic service time.
    pub mono: MonoInstant,
    /// Current absolute TTL time.
    pub utc: AbsoluteTime,
    /// Complete explicitly selected native IDNA capability.
    pub idna: &'a I,
    /// Unbiased integer source below the supplied bound.
    pub random: &'a mut R,
    /// Independent caller temporary conversion buffers.
    pub text: TextScratch<'a>,
}
/// How an actual parsed datagram affected its original lookup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    /// Parser failure or mismatching transaction ID.
    Ignored,
    /// First nonempty Any result cached; original deadline remains.
    AwaitingAaaa,
    /// Original lookup retired; output or CNAME continuation is queued.
    Completed,
}
/// All caller storage, independently allocated with safe vector reserve/resize or
/// static slices. No self-referential backing+core structure is necessary.
pub struct Buffers<'a> {
    /// At least one physical client metadata slot.
    pub clients: &'a mut [ClientSlot],
    /// Lookup backing with a logical capacity of at least one.
    pub lookups: BoundedStorage<'a, LookupSlot>,
    /// Hosts/bucket/record metadata.
    pub cache: CacheBuffers<'a>,
    /// Ordinary effect backing with a logical capacity of at least one.
    pub effects: BoundedStorage<'a, EffectSlot>,
    /// Independent DNS question backing; `None` disallows starting datagram queries.
    pub questions: Option<QuestionBuffers<'a>>,
    /// Reserved cancel slots, at least lookup count.
    pub cleanups: &'a mut [Option<QueryCancellation>],
    /// Variable-byte object metadata, independent from max RDATA width.
    pub blobs: BlobStorage<'a>,
    /// Aggregate byte backing with a fixed logical capacity.
    pub bytes: ByteStorage<'a>,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Lifecycle {
    Open,
    Draining,
    StopPending,
    Closed,
}

impl Lifecycle {
    const fn is_closed(self) -> bool {
        matches!(self, Self::StopPending | Self::Closed)
    }
}

#[derive(PartialEq, Eq)]
struct State<'a> {
    clients: Clients<'a>,
    lookups: Lookups<'a>,
    cache: Cache<'a>,
    questions: Questions<'a>,
    // Pending queues are dense prefixes. The leased effect is stored separately.
    effects: Effects<'a>,
    cleanups: Cancellations<'a>,
    current: Option<InFlight>,
    ticket_serial: u64,
    search: Option<BlobId>,
    search_ignored: bool,
    lifecycle: Lifecycle,
}
/// Small logical owner borrowing all metadata/byte buffers. The caller keeps
/// backing vectors/static arrays alive outside the host driver/reactor.
pub struct Resolver<'a> {
    scope: PairId,
    limits: Limits,
    state: State<'a>,
}
/// Typed staging/snapshot storage. It has no connect/request/effect/IO ports and
/// therefore cannot accidentally be another live service owner during commit.
///
/// The type has no client admission authority:
///
/// ```compile_fail,E0599
/// use gnunet_resolver_service_core::owner::Scratch;
/// fn cannot_connect(scratch: &mut Scratch<'_>) {
///     scratch.connect();
/// }
/// ```
///
/// Matching backing is supplied from a separate caller allocation:
///
/// ```
/// use gnunet_resolver_service_core::owner::{Buffers, Resolver, Scratch};
/// use gnunet_types::Error;
/// fn staging<'a>(owner: &Resolver<'a>, backing: Buffers<'a>) -> Result<Scratch<'a>, Error> {
///     owner.make_scratch(backing)
/// }
/// ```
pub struct Scratch<'a> {
    scope: PairId,
    limits: Limits,
    state: State<'a>,
}
impl PartialEq<Scratch<'_>> for Resolver<'_> {
    fn eq(&self, o: &Scratch<'_>) -> bool {
        self.scope == o.scope && self.limits == o.limits && self.state == o.state
    }
}
impl PartialEq for Scratch<'_> {
    fn eq(&self, o: &Self) -> bool {
        self.scope == o.scope && self.limits == o.limits && self.state == o.state
    }
}
impl Eq for Scratch<'_> {}

impl<'a> State<'a> {
    fn new(b: Buffers<'a>, limits: Limits, epoch: u64) -> Result<Self, Error> {
        if b.cleanups.len() < b.lookups.capacity() {
            return Err(Error::Capacity);
        }
        let clients = Clients::new(b.clients)?;
        let lookups = Lookups::new(b.lookups)?;
        let effects = Effects::new(b.effects)?;
        let pool = BytePool::with_storage(b.blobs, b.bytes, epoch)?;
        let cache = Cache::new(b.cache, pool, limits)?;
        let questions = Questions::new(b.questions, epoch)?;
        Ok(Self {
            clients,
            lookups,
            cache,
            questions,
            effects,
            cleanups: Cancellations::new(b.cleanups),
            current: None,
            ticket_serial: 0,
            search: None,
            search_ignored: false,
            lifecycle: Lifecycle::Open,
        })
    }
    fn same_geometry(&self, o: &Self) -> bool {
        self.clients.capacity() == o.clients.capacity()
            && self.lookups.capacity() == o.lookups.capacity()
            && self.effects.capacity() == o.effects.capacity()
            && self.cleanups.capacity() == o.cleanups.capacity()
            && self.cache.same_geometry(&o.cache)
            && self.questions.same_geometry(&o.questions)
    }

    fn reset_epoch(&mut self, epoch: u64) {
        self.clients.reset();
        self.lookups.reset();
        self.cache.reset_epoch(epoch);
        self.questions.reset_epoch(epoch);
        self.effects.clear();
        self.cleanups.clear();
        self.current = None;
        self.ticket_serial = 0;
        self.search = None;
        self.search_ignored = false;
        self.lifecycle = Lifecycle::Open;
    }
    fn copy_from(&mut self, o: &Self) -> Result<(), Error> {
        if !self.same_geometry(o) {
            return Err(Error::Capacity);
        }
        self.cache.copy_from(&o.cache)?;
        self.questions.copy_from(&o.questions)?;
        self.effects.copy_from(&o.effects)?;
        self.lookups.copy_from(&o.lookups)?;
        self.clients.copy_from(&o.clients);
        self.cleanups.copy_from(&o.cleanups);
        self.current = o.current;
        self.ticket_serial = o.ticket_serial;
        self.search = o.search;
        self.search_ignored = o.search_ignored;
        self.lifecycle = o.lifecycle;
        Ok(())
    }
    fn open(&self) -> Result<(), Error> {
        if self.lifecycle.is_closed() {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }
    fn client(&self, scope: PairId, id: ClientId) -> Result<(), Error> {
        if !self.lifecycle.is_closed() && scope == id.scope && self.clients.is_active(id.id) {
            Ok(())
        } else {
            Err(Error::StaleGeneration)
        }
    }
    fn known_client(&self, scope: PairId, id: ClientId) -> Result<clients::Index, Error> {
        if self.lifecycle.is_closed() || scope != id.scope {
            return Err(Error::StaleGeneration);
        }
        self.clients.present(id.id).ok_or(Error::StaleGeneration)
    }
    fn check_lookup_scope(&self, scope: PairId, id: LookupId) -> Result<(), Error> {
        if !self.lifecycle.is_closed() && scope == id.scope {
            Ok(())
        } else {
            Err(Error::StaleGeneration)
        }
    }
    fn lookup(&self, scope: PairId, id: LookupId) -> Result<&Active, Error> {
        self.check_lookup_scope(scope, id)?;
        self.lookups.get(id.id)
    }
    fn active(&self, scope: PairId, id: LookupId) -> Result<Active, Error> {
        self.lookup(scope, id).copied()
    }
    fn source_mut(&mut self, scope: PairId, id: LookupId) -> Result<&mut LookupSource, Error> {
        self.check_lookup_scope(scope, id)?;
        self.lookups.source_mut(id.id)
    }
    fn cancel(&mut self, id: QueryCancellation) -> Result<(), Error> {
        self.cleanups
            .reserve([id], self.current.as_ref())?
            .publish();
        Ok(())
    }
    fn release_stored(
        pool: &mut BytePool<'_>,
        questions: &mut Questions<'_>,
        e: StoredEffect,
    ) -> Result<(), Error> {
        if let Some(id) = e.payload_pin() {
            pool.release(id)?;
        }
        if let Some(question) = e.question_pin() {
            questions.release(question)?;
        }
        Ok(())
    }
    fn discard_queries(&mut self, matches: impl Fn(&StoredEffect) -> bool) -> Result<(), Error> {
        let questions = self
            .effects
            .including_lease(&self.current)
            .filter(|effect| matches(effect))
            .filter_map(StoredEffect::question_pin);
        if let Some(questions) = self.questions.reserve_release_batch(questions)? {
            questions.publish();
        }
        self.effects.discard(&mut self.current, matches);
        Ok(())
    }
    fn take_lookup(&mut self, scope: PairId, id: LookupId) -> Result<Active, Error> {
        self.check_lookup_scope(scope, id)?;
        Ok(self.lookups.reserve_retirement(id.id)?.publish())
    }
    fn remove_lookup(&mut self, scope: PairId, id: LookupId) -> Result<Active, Error> {
        let active = self.take_lookup(scope, id)?;
        self.discard_queries(|effect| effect.query_lookup() == Some(id))?;
        Ok(active)
    }
    fn retire(&mut self, scope: PairId, id: LookupId) -> Result<Active, Error> {
        let active = self.remove_lookup(scope, id)?;
        self.cancel_lookup(id, active.source)?;
        Ok(active)
    }
    fn cancel_lookup(&mut self, id: LookupId, source: LookupSource) -> Result<(), Error> {
        if let Some(cancel) = source.cancellation(id) {
            self.cancel(cancel)?;
        }
        Ok(())
    }
    fn output(
        &mut self,
        client: ClientId,
        wire: WireId,
        payload: StoredPayload,
    ) -> Result<(), Error> {
        self.effects.push(StoredEffect::Output {
            client,
            wire,
            payload,
        })
    }
    fn draw(random: &mut impl FnMut(u32) -> Result<u32, Error>) -> Result<[u8; 2], Error> {
        let n = random(65535)?;
        if n >= 65535 {
            return Err(Error::InvalidInput);
        }
        Ok((n as u16).to_be_bytes())
    }
    fn content(e: Error) -> bool {
        matches!(e, Error::Malformed | Error::InvalidInput | Error::TooLarge)
    }
    fn expanded(&self, name: NameRef<'_>, out: &mut [u8]) -> Result<Expansion, Error> {
        let name = self.cache.name(name)?;
        let search = self.search.map(|id| self.cache.pool.get(id)).transpose()?;
        if let Some(search) = search
            && !name.contains(&b'.')
            && name
                .len()
                .checked_add(search.len())
                .is_some_and(|n| n <= 253)
        {
            let n = name.len() + search.len() + 1;
            if n > out.len() {
                return Err(Error::Capacity);
            }
            out[..name.len()].copy_from_slice(name);
            out[name.len()] = b'.';
            out[name.len() + 1..n].copy_from_slice(search);
            Ok(Expansion::Search(n))
        } else {
            if name.len() >= 255 {
                return Err(Error::TooLarge);
            }
            if name.len() > out.len() {
                return Err(Error::Capacity);
            }
            out[..name.len()].copy_from_slice(name);
            Ok(Expansion::Original(name.len()))
        }
    }
    #[expect(
        clippy::too_many_arguments,
        reason = "Original client/ID, lookup name, query type and evaluation ports remain independently visible."
    )]
    fn process<I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
        &mut self,
        scope: PairId,
        client: ClientId,
        wire: WireId,
        start: LookupStart<'_>,
        desired: u16,
        p: &mut Evaluation<'_, I, R>,
        limits: Limits,
    ) -> Result<Option<LookupId>, Error> {
        let (mut name, mut owned, mut initial) = match start {
            LookupStart::Client { name, cache } => (NameRef::External(name), None, cache),
            LookupStart::Cname { target, .. } => {
                (NameRef::Stored(target), Some(target), InitialCache::Check)
            }
        };
        for _ in 0..=limits.cname_hops {
            let cache = core::mem::replace(&mut initial, InitialCache::Check);
            if matches!(cache, InitialCache::Check) {
                match self.cached(client, wire, name, desired, p.utc)? {
                    Hit::Rows => {
                        if let Some(id) = owned {
                            self.cache.pool.release(id)?;
                        }
                        return Ok(None);
                    }
                    Hit::Follow(id) => {
                        if let Some(old) = owned {
                            self.cache.pool.release(old)?;
                        }
                        owned = Some(id);
                        name = NameRef::Stored(id);
                        continue;
                    }
                    Hit::Miss => {}
                }
            }
            let expanded = match self.expanded(name, p.text.work) {
                Ok(expanded) => expanded,
                Err(Error::TooLarge) => {
                    if let Some(id) = owned {
                        self.cache.pool.release(id)?;
                    }
                    self.disconnect(scope, client, Some(Error::TooLarge))?;
                    return Ok(None);
                }
                Err(e) => return Err(e),
            };
            if let Expansion::Search(n) = expanded {
                match self.cached(
                    client,
                    wire,
                    NameRef::External(&p.text.work[..n]),
                    desired,
                    p.utc,
                )? {
                    Hit::Rows => {
                        if let Some(id) = owned {
                            self.cache.pool.release(id)?;
                        }
                        return Ok(None);
                    }
                    Hit::Follow(id) => {
                        if let Some(old) = owned {
                            self.cache.pool.release(old)?;
                        }
                        owned = Some(id);
                        name = NameRef::Stored(id);
                        continue;
                    }
                    Hit::Miss => {}
                }
            }
            let effective = self.cache.text(&p.text.work[..expanded.len()])?;
            let name = match start {
                LookupStart::Client { name: original, .. } if owned.is_some() => {
                    let expanded = self.expanded(NameRef::External(original), p.text.work)?;
                    LookupName::Cname {
                        original: self.cache.text(&p.text.work[..expanded.len()])?,
                        target: effective,
                    }
                }
                LookupStart::Client { .. } => LookupName::Original(effective),
                LookupStart::Cname { original, .. } => {
                    self.cache.pool.retain(original)?;
                    LookupName::Cname {
                        original,
                        target: effective,
                    }
                }
            };
            if let Some(id) = owned {
                self.cache.pool.release(id)?;
            }
            return self.start(client, wire, name, desired, p);
        }
        Err(Error::Capacity)
    }
    fn complete_cache<I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
        &mut self,
        scope: PairId,
        active: Active,
        udp: UdpLookup,
        p: &mut Evaluation<'_, I, R>,
        limits: Limits,
    ) -> Result<(), Error> {
        match self.cached(
            active.client,
            active.wire,
            NameRef::Stored(udp.name.current()),
            udp.desired,
            p.utc,
        )? {
            Hit::Rows => {}
            Hit::Miss => self.output(active.client, active.wire, StoredPayload::End)?,
            Hit::Follow(target) => {
                self.process(
                    scope,
                    active.client,
                    active.wire,
                    LookupStart::Cname {
                        original: udp.name.original(),
                        target,
                    },
                    udp.desired,
                    p,
                    limits,
                )?;
            }
        }
        udp.name.release(&mut self.cache.pool)
    }
    fn admit_dns(
        &mut self,
        scope: PairId,
        id: LookupId,
        admission: DnsAdmission,
    ) -> Result<(), Error> {
        let LookupSource::Udp(
            mut udp @ UdpLookup {
                phase: UdpPhase::AwaitAdmission,
                ..
            },
        ) = self.lookup(scope, id)?.source
        else {
            return Err(Error::InvalidInput);
        };
        let owner = match admission {
            DnsAdmission::Stub(Admission { request, evicted }) => {
                if evicted == Some(request) {
                    return Err(Error::InvalidInput);
                }
                if self
                    .lookups
                    .iter()
                    .any(|(_, live)| live.source.stub() == Some(request))
                {
                    return Err(Error::Conflict);
                }
                if let Some(old) = evicted {
                    self.detach(old);
                }
                Some(DnsOwner::Stub(request))
            }
            DnsAdmission::Native(native) => Some(DnsOwner::Native(native)),
            DnsAdmission::Unavailable => None,
        };
        udp.phase = UdpPhase::Active(owner);
        *self.lookups.source_mut(id.id)? = LookupSource::Udp(udp);
        Ok(())
    }
    fn detach(&mut self, stub: StubId) -> usize {
        let mut count = 0;
        for source in self.lookups.sources_mut() {
            if let LookupSource::Udp(udp) = source
                && udp.phase == UdpPhase::Active(Some(DnsOwner::Stub(stub)))
            {
                udp.phase = UdpPhase::Active(None);
                count += 1;
            }
        }
        count
    }
    fn authority(
        &self,
        scope: PairId,
        id: LookupId,
        owner: DnsOwner,
    ) -> Result<(Active, UdpLookup), Error> {
        let active = self.active(scope, id)?;
        self.client(scope, active.client)?;
        match active.source {
            LookupSource::Udp(udp) if udp.phase == UdpPhase::Active(Some(owner)) => {
                Ok((active, udp))
            }
            _ => Err(Error::StaleGeneration),
        }
    }
}
impl<'a> Resolver<'a> {
    /// Borrow caller storage. Epoch must be nonzero and never
    /// reused for a reset of the same backing; no OS entropy is consumed here.
    pub fn new(buffers: Buffers<'a>, limits: Limits, epoch: u64) -> Result<Self, Error> {
        let limits = limits.validate()?;
        if epoch == 0 {
            return Err(Error::InvalidInput);
        }
        let scope = PairId {
            epoch,
            origin: buffers.clients.as_ptr() as usize,
        };
        let state = State::new(buffers, limits, epoch)?;
        Ok(Self {
            scope,
            limits,
            state,
        })
    }
    /// Create distinct typed staging or snapshot buffers with exactly equal
    /// geometry. No self-reference or giant Core temporary is constructed.
    pub fn make_scratch(&self, buffers: Buffers<'a>) -> Result<Scratch<'a>, Error> {
        let state = State::new(buffers, self.limits, self.scope.epoch)?;
        if !self.state.same_geometry(&state) {
            return Err(Error::Capacity);
        }
        Ok(Scratch {
            scope: self.scope,
            limits: self.limits,
            state,
        })
    }
    fn check_scratch(&self, scratch: &Scratch<'a>) -> Result<(), Error> {
        if scratch.scope != self.scope
            || scratch.limits != self.limits
            || !self.state.same_geometry(&scratch.state)
        {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
    fn stage<T>(
        &mut self,
        scratch: &mut Scratch<'a>,
        f: impl FnOnce(&mut State<'a>, PairId, Limits) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.check_scratch(scratch)?;
        self.stage_matching(scratch, f)
    }
    fn stage_matching<T>(
        &mut self,
        scratch: &mut Scratch<'a>,
        f: impl FnOnce(&mut State<'a>, PairId, Limits) -> Result<T, Error>,
    ) -> Result<T, Error> {
        scratch.state.copy_from(&self.state)?;
        let value = f(&mut scratch.state, self.scope, self.limits)?;
        core::mem::swap(&mut self.state, &mut scratch.state);
        Ok(value)
    }
    /// Deep logical snapshot into matching typed scratch, for explicit checkpoints.
    pub fn copy_logical_state_to(&self, scratch: &mut Scratch<'a>) -> Result<(), Error> {
        if scratch.scope != self.scope || scratch.limits != self.limits {
            return Err(Error::InvalidInput);
        }
        scratch.state.copy_from(&self.state)
    }
    /// Small inline control structure only; payload/metadata slice RAM is separate.
    pub const fn control_bytes() -> usize {
        core::mem::size_of::<Self>()
    }
    /// Aggregate actual variable byte capacity, not multiplied by record count.
    pub fn byte_capacity(&self) -> usize {
        self.state.cache.byte_capacity()
    }
    /// Borrow cache metrics without exposing mutable pool authority.
    pub fn cache(&self) -> &Cache<'a> {
        &self.state.cache
    }
    /// Exact current client generation authority.
    pub fn owns_client(&self, id: ClientId) -> bool {
        self.state.client(self.scope, id).is_ok()
    }
    /// Exact current lookup generation authority.
    pub fn owns_lookup(&self, id: LookupId) -> bool {
        self.state.lookup(self.scope, id).is_ok()
    }
    /// Active lookup count; queued output has separate ownership.
    pub fn lookup_count(&self) -> usize {
        self.state.lookups.len()
    }
    /// Current original deadline, not the caller drive wait budget.
    pub fn lookup_deadline(&self, id: LookupId) -> Result<MonoInstant, Error> {
        Ok(self.state.active(self.scope, id)?.deadline)
    }
    /// Exact associated current real stub generation.
    pub fn lookup_stub(&self, id: LookupId) -> Result<Option<StubId>, Error> {
        Ok(self.state.active(self.scope, id)?.source.stub())
    }
    /// Earliest service timer, including still-due callbacks after bounded tick.
    pub fn next_wakeup(&self) -> Option<MonoInstant> {
        if self.is_closed() {
            return None;
        }
        self.state.lookups.next_deadline()
    }
    /// Dedicated cleanup tokens not yet moved into the current effect lease.
    pub const fn pending_cleanups(&self) -> usize {
        self.state.cleanups.len()
    }
    /// Room for ordinary effects, independent of cleanup and close obligations.
    pub fn ordinary_effects_remaining(&self) -> usize {
        self.state.effects.capacity() - self.state.effects.len()
    }
    /// Total pending logical obligations; closing and in-flight close count once.
    pub fn effect_count(&self) -> usize {
        self.state.effects.len()
            + self.state.cleanups.len()
            + usize::from(self.state.lifecycle == Lifecycle::StopPending)
            + self.state.clients.closing_count()
            + usize::from(
                self.state
                    .current
                    .is_some_and(|c| !matches!(c.effect, StoredEffect::Close { .. })),
            )
    }
    /// Whether final shutdown revoked every original authority.
    pub const fn is_closed(&self) -> bool {
        self.state.lifecycle.is_closed()
    }
    /// Admit one actual connection generation. Pending physical close prevents
    /// slot reuse, independently from output/effect queue capacity.
    pub fn connect(&mut self) -> Result<ClientId, Error> {
        self.state.open()?;
        if self.state.lifecycle == Lifecycle::Draining {
            return Err(Error::Closed);
        }
        Ok(ClientId {
            scope: self.scope,
            id: self.state.clients.connect()?,
        })
    }
    /// Parse owned machine-file bytes; only search/hosts are logical state. The
    /// host separately passes ResolverFile nameservers to the actual stub owner.
    pub fn load_machine_files(
        &mut self,
        s: &mut Scratch<'a>,
        hosts: &[u8],
        resolv: &[u8],
    ) -> Result<(), Error> {
        self.stage(s, |v, _, _| {
            v.open()?;
            v.cache.load_hosts(hosts)?;
            for f in crate::files::ResolverFile::new(resolv) {
                if let crate::files::ResolverField::Search(text) = f
                    && v.search.is_none()
                    && !v.search_ignored
                {
                    if text.len() > 253 {
                        v.search_ignored = true
                    } else {
                        v.search = Some(v.cache.text(text)?);
                    }
                }
            }
            Ok(())
        })
    }
    /// Explicit embedding/test search capability, not an invented official key.
    pub fn set_search(&mut self, s: &mut Scratch<'a>, search: Option<&[u8]>) -> Result<(), Error> {
        self.stage(s, |v, _, _| {
            v.open()?;
            if let Some(old) = v.search.take() {
                v.cache.pool.release(old)?;
            }
            let search = search.map(|b| &b[..b.iter().position(|x| *x == 0).unwrap_or(b.len())]);
            v.search_ignored = search.is_some_and(|b| b.len() > 253);
            if !v.search_ignored {
                v.search = search.map(|b| v.cache.text(b)).transpose()?;
            }
            Ok(())
        })
    }
    /// Admit one decoded request, preserving each original wire ID.
    ///
    /// Complete cache responses and starts on an unchanged cache publish without
    /// a snapshot. Cache expiry and alias traversal can use scratch.
    ///
    /// # Errors
    /// Foreign scratch, stale clients and failed storage or evaluation leave
    /// the owner unchanged.
    pub fn request<I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
        &mut self,
        s: &mut Scratch<'a>,
        client: ClientId,
        request: Request<'_>,
        p: &mut Evaluation<'_, I, R>,
    ) -> Result<Option<LookupId>, Error> {
        self.check_scratch(s)?;
        self.state.client(self.scope, client)?;
        let wire = request.id();
        let mut reverse = [0; 80];
        let (name, desired) = match request.query() {
            ResolverQuery::Forward { family, hostname } => (
                hostname,
                match family {
                    Family::Any => Type::ALL.0,
                    Family::V4 => Type::A.0,
                    Family::V6 => Type::AAAA.0,
                },
            ),
            ResolverQuery::Reverse(address) => {
                let n = crate::lookup::reverse_name(address, &mut reverse)?;
                (&reverse[..n], Type::PTR.0)
            }
        };

        let original = NameRef::External(name);
        let cache = match self
            .state
            .try_cached_request(client, wire, original, desired, p.utc)?
        {
            CachedRequest::Answered => return Ok(None),
            CachedRequest::Deferred => InitialCache::Check,
            CachedRequest::Miss => {
                let expanded = match self.state.expanded(original, p.text.work) {
                    Ok(expanded) => expanded,
                    Err(Error::TooLarge) => {
                        self.state
                            .disconnect(self.scope, client, Some(Error::TooLarge))?;
                        return Ok(None);
                    }
                    Err(error) => return Err(error),
                };
                if let Expansion::Search(n) = expanded {
                    match self.state.try_cached_request(
                        client,
                        wire,
                        NameRef::External(&p.text.work[..n]),
                        desired,
                        p.utc,
                    )? {
                        CachedRequest::Answered => return Ok(None),
                        CachedRequest::Deferred => InitialCache::OriginalMiss,
                        CachedRequest::Miss => {
                            return self.state.start_uncached(client, wire, n, desired, p);
                        }
                    }
                } else {
                    return self
                        .state
                        .start_uncached(client, wire, expanded.len(), desired, p);
                }
            }
        };
        self.stage_matching(s, |v, scope, limits| {
            v.process(
                scope,
                client,
                wire,
                LookupStart::Client { name, cache },
                desired,
                p,
                limits,
            )
        })
    }
    /// Report actual copied stub admission after Start was leased. Rejected
    /// admission leaves original state unchanged; caller still owns its actual
    /// returned token and must cancel it if it cannot be adopted.
    ///
    /// # Errors
    /// Returns `StaleGeneration` for a stale lookup, `InvalidInput` for a wrong
    /// phase or self-eviction, and `Conflict` if the new stub token is in use.
    pub fn query_admitted(&mut self, id: LookupId, admission: Admission) -> Result<(), Error> {
        self.state
            .admit_dns(self.scope, id, DnsAdmission::Stub(admission))
    }
    /// Bind a real native transport to the original currently leased DNS start.
    /// The returned generation distinguishes every attempt phase of one lookup.
    ///
    /// # Errors
    /// Returns `StaleGeneration` for an expired ticket or lookup and
    /// `InvalidInput` if the lease is not a DNS start awaiting admission.
    pub fn query_admitted_native(&mut self, ticket: EffectTicket) -> Result<NativeDnsId, Error> {
        let StoredEffect::Query { lookup, .. } = self.leased_effect(ticket)? else {
            return Err(Error::InvalidInput);
        };
        let id = NativeDnsId {
            lookup: *lookup,
            attempt: DnsAttempt(ticket.serial),
        };
        self.state
            .admit_dns(self.scope, id.lookup, DnsAdmission::Native(id.attempt))?;
        Ok(id)
    }
    /// Report an unavailable DNS transport while keeping the original deadline.
    ///
    /// # Errors
    /// Returns `StaleGeneration` for a stale lookup and `InvalidInput` if it
    /// is not a DNS lookup awaiting admission.
    pub fn query_unavailable(&mut self, id: LookupId) -> Result<(), Error> {
        self.state
            .admit_dns(self.scope, id, DnsAdmission::Unavailable)
    }
    /// Original NULL/0 eviction detaches only that old generation, without END.
    pub fn stub_evicted(&mut self, id: StubId) -> usize {
        self.state.detach(id)
    }
    /// Revoke the previous network's DNS queries and dynamic cache. The caller
    /// must retire their actual DNSSTUB owner associations at the same boundary.
    /// Original IPC clients, lookup deadlines, hosts and queued results remain.
    pub fn replace_upstreams(
        &mut self,
        scratch: &mut Scratch<'a>,
        has_servers: bool,
    ) -> Result<(), Error> {
        self.stage(scratch, |state, _, _| {
            if state.lifecycle.is_closed() {
                return Err(Error::Closed);
            }
            state.cache.clear_dynamic()?;
            state.discard_queries(|effect| matches!(effect, StoredEffect::Query { .. }))?;
            for source in state.lookups.sources_mut() {
                if let LookupSource::Udp(udp) = source {
                    udp.name.forget_target(&mut state.cache.pool)?;
                    udp.second = false;
                    udp.phase = if has_servers {
                        UdpPhase::UpstreamChanged
                    } else {
                        UdpPhase::Active(None)
                    };
                }
            }
            Ok(())
        })
    }
    /// Prepare one previous lookup for the current upstream set with a fresh
    /// DNS transaction draw and its original absolute deadline.
    ///
    /// # Errors
    /// Returns an error if encoding or question storage fails. The lookup
    /// stays eligible for retry, with its original deadline.
    pub fn resume_upstream_lookup(
        &mut self,
        now: MonoInstant,
        idna: &impl Idna,
        random: &mut impl FnMut(u32) -> Result<u32, Error>,
        text: &mut TextScratch<'_>,
    ) -> Result<bool, Error> {
        let state = &mut self.state;
        if state.lifecycle.is_closed() || state.effects.is_full() {
            return Ok(false);
        }
        let candidate = state
            .lookups
            .oldest_first()
            .find_map(|(id, active)| match active.source {
                LookupSource::Udp(udp)
                    if udp.phase == UdpPhase::UpstreamChanged && now < active.deadline =>
                {
                    Some((id, udp))
                }
                _ => None,
            });
        let Some((id, mut udp)) = candidate else {
            return Ok(false);
        };
        let lookup = LookupId {
            scope: self.scope,
            id,
        };
        let kind = first_question_kind(udp.desired);
        // Exclude the old wire ID even when the new network uses the same
        // server addresses. Each old UDP socket is retired independently.
        let draw = random(65534)?;
        if draw >= 65534 {
            return Err(Error::InvalidInput);
        }
        let previous = u32::from(u16::from_be_bytes(udp.dns_id));
        let dns_id = ((draw + u32::from(draw >= previous)) as u16).to_be_bytes();
        let effect = state.effects.reserve()?;
        let source = state.lookups.source_mut(id)?;
        let name = state.cache.pool.get(udp.name.original())?;
        let question = state.questions.pack(name, kind, dns_id, idna, text)?;
        effect.publish(StoredEffect::Query { lookup, question });
        udp.dns_id = dns_id;
        udp.phase = UdpPhase::Queued;
        *source = LookupSource::Udp(udp);
        Ok(true)
    }
    /// Parser failure is ignored only for the exact original live association.
    pub fn malformed_dns(&self, id: LookupId, stub: StubId) -> Result<Disposition, Error> {
        self.state.authority(self.scope, id, DnsOwner::Stub(stub))?;
        Ok(Disposition::Ignored)
    }
    /// Cache all actual sections, preserve Any/CNAME clocks and reject capability
    /// or aggregate storage errors atomically without a fabricated result.
    pub fn dns_result<I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
        &mut self,
        s: &mut Scratch<'a>,
        id: LookupId,
        stub: StubId,
        packet: Packet<'_, '_>,
        p: &mut Evaluation<'_, I, R>,
    ) -> Result<Disposition, Error> {
        self.network_result(s, id, DnsOwner::Stub(stub), packet, p)
    }

    /// Apply a parsed, matched response from the exact admitted native DNS phase.
    pub fn native_dns_result<I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
        &mut self,
        s: &mut Scratch<'a>,
        original: NativeDnsId,
        packet: Packet<'_, '_>,
        p: &mut Evaluation<'_, I, R>,
    ) -> Result<Disposition, Error> {
        self.network_result(
            s,
            original.lookup,
            DnsOwner::Native(original.attempt),
            packet,
            p,
        )
    }

    /// Reopen the original backing with no clients, lookups, hosts or cache.
    ///
    /// The host must have retired every original native port and released the
    /// shutdown `Stop` effect. Old client, lookup, payload and effect IDs cannot
    /// regain authority even when the new service uses the same slots.
    ///
    /// # Errors
    ///
    /// Rejects a foreign scratch pair, an unsettled shutdown or exhausted epochs.
    pub fn restart(&mut self, s: &mut Scratch<'a>) -> Result<(), Error> {
        self.check_scratch(s)?;
        if self.state.lifecycle != Lifecycle::Closed
            || self.state.current.is_some()
            || !self.state.effects.is_empty()
            || !self.state.cleanups.is_empty()
        {
            return Err(Error::NotReady);
        }
        let epoch = self.scope.epoch.checked_add(1).ok_or(Error::Overflow)?;
        self.state.reset_epoch(epoch);
        s.state.reset_epoch(epoch);
        self.scope.epoch = epoch;
        s.scope = self.scope;
        Ok(())
    }
    /// Recover the exact current effect after a canceled host drive future.
    pub fn current_effect(&self) -> Option<EffectTicket> {
        self.state.current.map(|c| EffectTicket {
            scope: self.scope,
            serial: c.serial,
        })
    }
    /// Lease reserved cleanup/close first, then the oldest ordinary effect. No
    /// payload is copied or dropped; repeated call returns the same current ticket.
    pub fn take_effect(&mut self) -> Result<Option<EffectTicket>, Error> {
        self.take_effect_with_output(|_| true)
    }

    /// Lease the oldest effect whose original destination can accept it.
    /// Cleanup and close retain priority. A blocked output stays queued in
    /// order for its client, while other clients and DNS starts can progress.
    /// An already leased ticket retains its original authority.
    pub fn take_effect_with_output(
        &mut self,
        mut can_write: impl FnMut(ClientId) -> bool,
    ) -> Result<Option<EffectTicket>, Error> {
        if let Some(t) = self.current_effect() {
            return Ok(Some(t));
        }
        let stop = self.state.lifecycle == Lifecycle::StopPending;
        let closing = self.state.clients.first_close();
        let ordinary = (self.state.cleanups.is_empty() && closing.is_none())
            .then(|| {
                self.state.effects.position(|effect| match effect {
                    StoredEffect::Output { client, .. } => can_write(*client),
                    _ => true,
                })
            })
            .flatten();
        if self.state.cleanups.is_empty() && closing.is_none() && ordinary.is_none() && !stop {
            return Ok(None);
        }
        let serial = self
            .state
            .ticket_serial
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        let effect = if !self.state.cleanups.is_empty() {
            StoredEffect::Cancel(self.state.cleanups.pop_front()?)
        } else if let Some((id, reason)) = closing {
            StoredEffect::Close {
                client: ClientId {
                    scope: self.scope,
                    id,
                },
                reason,
            }
        } else if stop {
            self.state.lifecycle = Lifecycle::Closed;
            StoredEffect::Stop
        } else {
            self.state
                .effects
                .remove(ordinary.ok_or(Error::Malformed)?)
                .ok_or(Error::Malformed)?
        };
        if let Some(lookup) = effect.query_lookup() {
            self.state
                .source_mut(self.scope, lookup)?
                .await_admission()?;
        }
        self.state.ticket_serial = serial;
        self.state.current = Some(InFlight { serial, effect });
        Ok(Some(EffectTicket {
            scope: self.scope,
            serial,
        }))
    }

    fn leased_effect(&self, ticket: EffectTicket) -> Result<&StoredEffect, Error> {
        if ticket.scope != self.scope {
            return Err(Error::StaleGeneration);
        }
        self.state
            .current
            .as_ref()
            .filter(|current| current.serial == ticket.serial)
            .map(|current| &current.effect)
            .ok_or(Error::StaleGeneration)
    }

    /// Borrow pinned effect bytes only for synchronous execution/copy. End this
    /// borrow before any await or subsequent mutable core operation.
    ///
    /// A view cannot outlive release of its byte lease:
    ///
    /// ```compile_fail,E0502
    /// use gnunet_resolver_service_core::owner::{Effect, EffectTicket, Resolver};
    /// use gnunet_types::Error;
    /// fn escape(owner: &mut Resolver<'_>, ticket: EffectTicket) -> Result<(), Error> {
    ///     let view = owner.effect(ticket)?;
    ///     owner.release_effect(ticket)?;
    ///     if let Effect::StartQuery(query) = view { assert!(!query.bytes.is_empty()); }
    ///     Ok(())
    /// }
    /// ```
    ///
    /// Copy into caller-owned bounded frame storage before releasing output:
    ///
    /// ```
    /// use gnunet_resolver_service_core::owner::{Effect, EffectTicket, Resolver};
    /// use gnunet_types::Error;
    /// fn copy_output(owner: &mut Resolver<'_>, ticket: EffectTicket,
    ///                persistent_tx: &mut [u8]) -> Result<usize, Error> {
    ///     let length = match owner.effect(ticket)? {
    ///         Effect::Output(output) => output.encode(persistent_tx)?,
    ///         _ => return Err(Error::InvalidInput),
    ///     };
    ///     owner.release_effect(ticket)?;
    ///     Ok(length)
    /// }
    /// ```
    pub fn effect(&self, ticket: EffectTicket) -> Result<Effect<'_>, Error> {
        Ok(match self.leased_effect(ticket)? {
            StoredEffect::Output {
                client,
                wire,
                payload,
            } => Effect::Output(Output {
                client: *client,
                wire_id: *wire,
                payload: match payload {
                    StoredPayload::End => Payload::End,
                    StoredPayload::Raw(id) => Payload::Raw(self.state.cache.pool.get(*id)?),
                    StoredPayload::Ipv4(address) => Payload::Raw(address),
                    StoredPayload::Ipv6(address) => Payload::Raw(address),
                    StoredPayload::Hostname(id) => {
                        Payload::Hostname(self.state.cache.pool.get(*id)?)
                    }
                },
            }),
            StoredEffect::Query { lookup, question } => {
                let active = self.state.active(self.scope, *lookup)?;
                let LookupSource::Udp(udp) = active.source else {
                    return Err(Error::Malformed);
                };
                Effect::StartQuery(StartQuery {
                    lookup: *lookup,
                    client: active.client,
                    hostname: self.state.cache.pool.get(udp.name.current())?,
                    kind: question.kind,
                    deadline: active.deadline,
                    bytes: self.state.questions.bytes(*question)?,
                })
            }
            StoredEffect::SystemQuery(lookup) => {
                let lookup = *lookup;
                let active = self.state.active(self.scope, lookup)?;
                let LookupSource::System { question, .. } = active.source else {
                    return Err(Error::Malformed);
                };
                Effect::StartSystemQuery(SystemQuery {
                    lookup,
                    deadline: active.deadline,
                    question: match question {
                        StoredSystemQuestion::Forward { family, hostname } => {
                            let hostname = self.state.cache.pool.get(hostname)?;
                            SystemQuestion::Forward {
                                family,
                                hostname: core::str::from_utf8(hostname)
                                    .map_err(|_| Error::Malformed)?,
                            }
                        }
                        StoredSystemQuestion::Reverse(address) => SystemQuestion::Reverse(address),
                    },
                })
            }
            StoredEffect::Cancel(QueryCancellation::Stub(id)) => Effect::CancelQuery(*id),
            StoredEffect::Cancel(QueryCancellation::NativeDns(id)) => Effect::CancelNativeDns(*id),
            StoredEffect::Cancel(QueryCancellation::System(id)) => Effect::CancelSystemQuery(*id),
            StoredEffect::Close { client, reason } => Effect::DropClient {
                client: *client,
                reason: *reason,
            },
            StoredEffect::Stop => Effect::Stop,
        })
    }
    /// Release LOCAL effect ownership after the host copied/admitted it. This is
    /// never OS send success, remote processing or DNS completion. Query lease
    /// cannot be released before actual admission/unavailability was reported.
    pub fn release_effect(&mut self, ticket: EffectTicket) -> Result<(), Error> {
        let effect = *self.leased_effect(ticket)?;
        if let Some(lookup) = effect.query_lookup()
            && self
                .state
                .active(self.scope, lookup)?
                .source
                .admission_pending()
        {
            return Err(Error::NotReady);
        }
        State::release_stored(
            &mut self.state.cache.pool,
            &mut self.state.questions,
            effect,
        )?;
        if let StoredEffect::Close { client, .. } = effect {
            let index = self.state.known_client(self.scope, client)?;
            self.state.clients.retire(index, None);
        }
        self.state.current = None;
        self.state.finish_draining();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::cache::{BucketSlot, HostSlot, RecordSlot};
    use crate::pool::BlobSlot;
    use std::{format, vec::Vec};
    fn vector<T>(n: usize, mut value: impl FnMut() -> T) -> Result<Vec<T>, Error> {
        let mut v = Vec::new();
        v.try_reserve_exact(n).map_err(|_| Error::Capacity)?;
        v.resize_with(n, &mut value);
        Ok(v)
    }
    struct Backing {
        clients: Vec<ClientSlot>,
        lookups: Vec<LookupSlot>,
        hosts: Vec<HostSlot>,
        buckets: Vec<BucketSlot>,
        records: Vec<RecordSlot>,
        effects: Vec<EffectSlot>,
        cleanups: Vec<Option<QueryCancellation>>,
        blobs: Vec<BlobSlot>,
        bytes: Vec<u8>,
    }
    impl Backing {
        fn new() -> Result<Self, Error> {
            Ok(Self {
                clients: vector(1, || ClientSlot::EMPTY)?,
                lookups: vector(2, || LookupSlot::EMPTY)?,
                hosts: Vec::new(),
                buckets: vector(1026, || BucketSlot::EMPTY)?,
                records: vector(1026, || RecordSlot::EMPTY)?,
                effects: vector(8, || EffectSlot::EMPTY)?,
                cleanups: vector(2, || None)?,
                blobs: vector(5000, || BlobSlot::EMPTY)?,
                bytes: vector(17000, || 0)?,
            })
        }
        fn buffers(&mut self) -> Buffers<'_> {
            Buffers {
                clients: &mut self.clients,
                lookups: BoundedStorage::fixed(&mut self.lookups),
                cache: CacheBuffers::fixed(&mut self.hosts, &mut self.buckets, &mut self.records),
                effects: BoundedStorage::fixed(&mut self.effects),
                questions: None,
                cleanups: &mut self.cleanups,
                blobs: BlobStorage::fixed(&mut self.blobs),
                bytes: ByteStorage::fixed(&mut self.bytes),
            }
        }
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Verify a partial reservation leaves the whole owner unchanged"
    )]
    fn failed_client_retirement_keeps_older_cancellation_and_live_lookups() -> Result<(), Error> {
        let mut live = Backing::new()?;
        let mut staging = Backing::new()?;
        let mut checkpoint = Backing::new()?;
        let mut core = Resolver::new(
            live.buffers(),
            Limits {
                max_name_bytes: 255,
                max_record_bytes: 65535,
                cname_hops: 4,
            },
            1,
        )?;
        let mut scratch = core.make_scratch(staging.buffers())?;
        let mut before = core.make_scratch(checkpoint.buffers())?;
        let client = core.connect()?;
        let mut admit = |tag, mono| -> Result<LookupId, Error> {
            let request = Request::forward(WireId([tag; 4]), Family::V4, b"system.example")?;
            let lookup = core
                .request_system(&mut scratch, client, request, MonoInstant(mono))?
                .ok_or(Error::NotReady)?;
            let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
            core.system_admitted(lookup)?;
            core.release_effect(ticket)?;
            Ok(lookup)
        };
        let first = admit(1, 20)?;
        let second = admit(2, 10)?;
        // Represent a previously retired lookup with cancellation still pending.
        let old = LookupId {
            scope: core.scope,
            id: GenerationalId {
                index: 0,
                generation: 5,
            },
        };
        core.state.cancel(QueryCancellation::System(old))?;
        core.copy_logical_state_to(&mut before)?;

        assert_eq!(core.disconnect(client), Err(Error::Capacity));
        assert!(core == before);
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert_eq!(core.effect(ticket)?, Effect::CancelSystemQuery(old));
        core.release_effect(ticket)?;

        core.disconnect(client)?;
        assert!(!core.owns_client(client));
        assert_eq!(core.lookup_count(), 0);
        assert_eq!(core.cache().live_bytes(), 0);
        for lookup in [second, first] {
            let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
            assert_eq!(core.effect(ticket)?, Effect::CancelSystemQuery(lookup));
            core.release_effect(ticket)?;
        }
        Ok(())
    }
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assert the native lookup scope, exact response frames and retirement."
    )]
    fn system_lookup_uses_original_name_and_ordinary_resolver_frames() -> Result<(), Error> {
        let mut owner = Backing::new()?;
        let mut staging = Backing::new()?;
        let mut core = Resolver::new(
            owner.buffers(),
            Limits {
                max_name_bytes: 1024,
                max_record_bytes: 65535,
                cname_hops: 8,
            },
            1,
        )?;
        let mut stage = core.make_scratch(staging.buffers())?;
        let client = core.connect()?;
        core.set_search(&mut stage, Some(b"different.suffix"))?;
        let wire_id = WireId([10, 20, 30, 40]);
        let lookup = core
            .request_system(
                &mut stage,
                client,
                Request::forward(wire_id, Family::Any, b"source")?,
                MonoInstant(37),
            )?
            .ok_or(Error::NotReady)?;
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert_eq!(
            core.effect(ticket)?,
            Effect::StartSystemQuery(SystemQuery {
                lookup,
                deadline: MonoInstant(37 + DNS_TIMEOUT),
                question: SystemQuestion::Forward {
                    family: Family::Any,
                    hostname: "source",
                },
            }),
        );
        assert_eq!(core.release_effect(ticket), Err(Error::NotReady));
        core.system_admitted(lookup)?;
        core.release_effect(ticket)?;

        let v4 = core::net::Ipv4Addr::new(192, 0, 2, 1);
        let v6 = core::net::Ipv6Addr::LOCALHOST;
        core.system_result(
            &mut stage,
            lookup,
            [SystemAnswer::V4(v4), SystemAnswer::V6(v6)],
        )?;
        assert_eq!(core.pending_cleanups(), 0);
        assert_eq!(core.cache().bucket_count(), 0);
        for expected in [
            Payload::Raw(&v4.octets()),
            Payload::Raw(&v6.octets()),
            Payload::End,
        ] {
            let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
            assert_eq!(
                core.effect(ticket)?,
                Effect::Output(Output {
                    client,
                    wire_id,
                    payload: expected,
                }),
            );
            core.release_effect(ticket)?;
        }
        assert_eq!(core.take_effect()?, None);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assert exact cancellation and stale result rejection across lookup reuse."
    )]
    fn native_expiry_and_unavailable_start_retire_only_their_original_lookup() -> Result<(), Error>
    {
        let mut owner = Backing::new()?;
        let mut staging = Backing::new()?;
        let mut core = Resolver::new(
            owner.buffers(),
            Limits {
                max_name_bytes: 1024,
                max_record_bytes: 65535,
                cname_hops: 8,
            },
            1,
        )?;
        let mut stage = core.make_scratch(staging.buffers())?;
        let client = core.connect()?;
        let addr = IpAddr::V6(core::net::Ipv6Addr::LOCALHOST);
        let request = Request::reverse(WireId([1, 3, 5, 7]), addr);
        let lookup = core
            .request_system(&mut stage, client, request, MonoInstant(0))?
            .ok_or(Error::NotReady)?;
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert!(matches!(
            core.effect(ticket)?,
            Effect::StartSystemQuery(q) if q.question == SystemQuestion::Reverse(addr)
        ));
        core.system_admitted(lookup)?;
        core.release_effect(ticket)?;
        assert_eq!(core.tick(&mut stage, MonoInstant(DNS_TIMEOUT))?, 1);

        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert_eq!(core.effect(ticket)?, Effect::CancelSystemQuery(lookup));
        core.release_effect(ticket)?;
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert!(matches!(
            core.effect(ticket)?,
            Effect::Output(out) if out.payload == Payload::End && out.wire_id == request.id()
        ));
        core.release_effect(ticket)?;

        let next = core
            .request_system(&mut stage, client, request, MonoInstant(DNS_TIMEOUT))?
            .ok_or(Error::NotReady)?;
        assert_eq!(lookup.resource_id().index, next.resource_id().index);
        assert_ne!(lookup, next);
        assert_eq!(
            core.system_result(&mut stage, lookup, [SystemAnswer::Name(b"old.example")]),
            Err(Error::StaleGeneration),
        );
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        core.system_unavailable(&mut stage, next)?;
        assert_eq!(core.release_effect(ticket), Err(Error::StaleGeneration));
        assert_eq!(core.pending_cleanups(), 0);
        let ticket = core.take_effect()?.ok_or(Error::NotReady)?;
        assert!(matches!(
            core.effect(ticket)?,
            Effect::Output(out) if out.payload == Payload::End && out.wire_id == request.id()
        ));
        core.release_effect(ticket)?;
        assert_eq!(core.take_effect()?, None);
        Ok(())
    }

    struct UnavailableText;
    impl Idna for UnavailableText {
        fn to_ascii(&self, _: &[u8], _: &mut [u8]) -> Result<usize, Error> {
            Err(Error::Unavailable)
        }
        fn to_unicode_label(&self, _: &[u8], _: &mut [u8]) -> Result<usize, Error> {
            Err(Error::Unavailable)
        }
    }
    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "A real queued output pin must survive source-exact LRU release plus in-place byte compaction."
    )]
    fn queued_output_pin_survives_1025_bucket_lru_eviction_and_pool_compaction() -> Result<(), Error>
    {
        let mut owner = Backing::new()?;
        let mut staging = Backing::new()?;
        let mut c = Resolver::new(
            owner.buffers(),
            Limits {
                max_name_bytes: 1024,
                max_record_bytes: 65535,
                cname_hops: 8,
            },
            1,
        )?;
        let mut s = c.make_scratch(staging.buffers())?;
        let client = c.connect()?;
        // Reachable prior-cache fixture: exact production cache insertion, no claim of
        // actual OS/DNS packets or a1025-way native resolver process in this unit test.
        c.stage(&mut s, |v, _, _| {
            v.cache
                .insert_raw(b"q", b"q", 1, 1, u64::MAX, &[7, 8, 9, 10], None)
        })?;
        let mut work = [0; 1024];
        let mut wire = [0; 255];
        let mut rng = |_| Err(Error::Entropy);
        let mut p = Evaluation {
            mono: MonoInstant(0),
            utc: AbsoluteTime::from_micros(0),
            idna: &UnavailableText,
            random: &mut rng,
            text: TextScratch {
                work: &mut work,
                wire_name: &mut wire,
            },
        };
        assert_eq!(
            c.request(
                &mut s,
                client,
                Request::forward(WireId([1; 4]), Family::V4, b"q")?,
                &mut p
            )?,
            None
        );
        assert_eq!(c.effect_count(), 2);
        c.stage(&mut s, |v, _, _| {
            for n in 0..1024 {
                let name = format!("k{n}");
                v.cache.begin_batch()?;
                v.cache.insert_raw(
                    name.as_bytes(),
                    name.as_bytes(),
                    1,
                    1,
                    u64::MAX,
                    &[1; 4],
                    None,
                )?;
            }
            Ok(())
        })?;
        assert_eq!(c.cache().bucket_count(), 1025);
        c.stage(&mut s, |v, _, _| {
            v.cache.begin_batch()?;
            v.cache
                .insert_raw(b"last", b"last", 1, 1, u64::MAX, &[2; 4], None)?;
            let free = v.cache.pool.capacity() - v.cache.pool.live_bytes();
            let pressure = v.cache.pool.allocate(free)?;
            v.cache.pool.release(pressure)?;
            Ok(())
        })?;
        assert_eq!(c.cache().bucket_count(), 1025);
        let ticket = c.take_effect()?.ok_or(Error::NotReady)?;
        assert!(
            matches!(c.effect(ticket)?,Effect::Output(o)if o.payload==Payload::Raw(&[7,8,9,10]))
        );
        let mut out = [0; 32];
        let n = match c.effect(ticket)? {
            Effect::Output(o) => o.encode(&mut out)?,
            _ => return Err(Error::Malformed),
        };
        assert_eq!(&out[..n], b"\0\x0c\0\x05\x01\x01\x01\x01\x07\x08\x09\x0a");
        c.release_effect(ticket)?;
        Ok(())
    }
}
