//! Real volatile DHT local IPC state. Native IO and network routes are separate.
mod cache;
mod local_put;
/// Bounded R5N GET/PUT/RESULT owner over original peer capabilities.
pub mod network;
mod output;
mod payloads;
mod replies;
mod storage;
use alloc::vec::Vec;
use cache::Cache;
use core::{fmt, ptr};
use gnunet_block::{
    BlockType, Reply as BlockReply, ReplyEvaluation, ReturnValue,
    bloom::BloomGroup,
    plugins::{Context, Work},
};
use gnunet_resources::{reclaim_sparse, try_reserve_bounded, validate_array_capacity};
use gnunet_types::Error;
use gnunet_wire::official::dht::{
    Path,
    ipc::{self, Request, RequestId},
};
pub use output::{
    BlockDelivery, BlockRecipients, Delivery, Destination, Directed, MonitorRecipients, Output,
};
use output::{Credit, Observation, Queue as OutputQueue, Stage};
use payloads::{Payload, Payloads};
use replies::Disposition;
pub use storage::OutputBytes;

/// Caller-owned nonzero-sized lifetime brand; one live owner borrows it exclusively.
///
/// ```compile_fail
/// use gnunet_dht::service::{Instance,Limits,LocalOwner};
/// let mut instance=Instance::new();
/// let first=LocalOwner::new(&mut instance,Limits::default()).unwrap();
/// let second=LocalOwner::new(&mut instance,Limits::default()).unwrap();
/// drop(first);
/// drop(second);
/// ```
pub struct Instance {
    _nonzero_size: u8,
}
impl Instance {
    /// Create storage before constructing an owner; no hidden allocator/global ID.
    #[must_use]
    pub const fn new() -> Self {
        Self { _nonzero_size: 0 }
    }
}
impl Default for Instance {
    fn default() -> Self {
        Self::new()
    }
}
#[derive(Clone, Copy)]
struct Brand<'id>(&'id Instance);
impl PartialEq for Brand<'_> {
    fn eq(&self, other: &Self) -> bool {
        ptr::eq(self.0, other.0)
    }
}
impl Eq for Brand<'_> {}
impl fmt::Debug for Brand<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("OriginalInstance")
    }
}
/// Original physical local MQ identity. Numeric diagnostics cannot construct one.
///
/// ```compile_fail
/// use gnunet_dht::service::ClientId;
/// let fabricated=ClientId { serial:1 };
/// ```
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ClientId<'id> {
    brand: Brand<'id>,
    serial: u64,
}
impl ClientId<'_> {
    /// Diagnostic counter, without authority to reconstruct a client.
    #[must_use]
    pub const fn diagnostic(self) -> u64 {
        self.serial
    }
}
/// Original local GET, distinct from its opaque wire ID and all network keys.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueryId<'id> {
    brand: Brand<'id>,
    serial: u64,
}
/// Explicit bounded local resources. Wire framing limits remain independent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Limits {
    /// Concurrent physical clients.
    pub clients: usize,
    /// Active original GETs.
    pub queries: usize,
    /// Original monitor registrations.
    pub monitors: usize,
    /// Stored volatile blocks, including different values under one key.
    pub cache_records: usize,
    /// Total payload allocation capacity charged to volatile cache rows.
    pub cache_bytes: usize,
    /// Per-block payload bound, also the actual allocation-capacity ceiling
    /// for the one separate validated own-HELLO payload.
    pub block_bytes: usize,
    /// Known payload hashes per original GET.
    pub seen_hashes: usize,
    /// Queued local frames, counted per original recipient.
    pub output_frames: usize,
    /// Queued local wire bytes, charged per original recipient.
    pub output_bytes: usize,
    /// Nearest distinct keys considered for approximate cache lookup; must be nonzero.
    pub approximate_keys: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            clients: 64,
            queries: 64,
            monitors: 64,
            cache_records: 64,
            cache_bytes: 1024 * 1024,
            block_bytes: 65535,
            seen_hashes: 128,
            output_frames: 128,
            output_bytes: 1024 * 1024,
            approximate_keys: 4,
        }
    }
}
/// Data classification, separate from a fallible validation resource/port error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Validity {
    /// Concrete block and key association validated.
    Valid,
    /// Concrete data is invalid or no longer valid at the operation time.
    Invalid,
    /// No installed concrete operation can validate the block.
    Unsupported,
}
/// Independent fact about the actual selected BLOCK registry, not validation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TypeCapability {
    /// A selected concrete handler exists; every operation failure remains a failure.
    Installed,
    /// No selected handler owns the concrete type. Opaque transport and original
    /// query correlation do not assert payload validity or trusted cache admission.
    Absent,
}
/// A concrete candidate accepted by the DHT's validator at this operation time.
///
/// Only the DHT owner can construct this view. It binds the concrete type,
/// validated key, exact payload and operation time for reply classification.
#[derive(Debug)]
pub struct ValidatedReply<'a> {
    kind: u32,
    input: BlockReply<'a>,
    now: u64,
}
impl<'a> ValidatedReply<'a> {
    const fn new(kind: u32, input: BlockReply<'a>, now: u64) -> Self {
        Self { kind, input, now }
    }
    /// Concrete block type, even for a wildcard subscription.
    #[must_use]
    pub const fn kind(&self) -> u32 {
        self.kind
    }
    /// Exact payload, associated key and original extended query.
    #[must_use]
    pub const fn input(&self) -> BlockReply<'a> {
        self.input
    }
    /// The operation time for the original validation.
    #[must_use]
    pub const fn now(&self) -> u64 {
        self.now
    }
}
/// Trusted configured Rust BLOCK operations. No default accept-all implementation.
/// Resource failures retain their cause and never become an invalid-block success.
pub trait Blocks {
    /// Inspect the actual registry independently of query/block execution. An
    /// unavailable provider must return its error, never default to `Absent`.
    /// ANY is a query wildcard and must not be passed as a concrete type here.
    fn type_capability(&self, kind: u32) -> Result<TypeCapability, Error>;
    /// Validate original query semantics; ANY handling remains explicit.
    fn query(&mut self, kind: u32, key: &[u8; 64], xquery: &[u8]) -> Result<(), Error>;
    /// Validate complete block and any derived key association at this time.
    fn validate(
        &mut self,
        kind: u32,
        key: &[u8; 64],
        payload: &[u8],
        now: u64,
    ) -> Result<Validity, Error>;
    /// Evaluate an already validated candidate against the original query.
    /// For ANY, an installed candidate's explicit query rejection is only
    /// Irrelevant to that candidate; operation/provider errors remain errors.
    fn reply(
        &mut self,
        requested: u32,
        candidate: ValidatedReply<'_>,
    ) -> Result<ReplyEvaluation, Error>;
}
/// Adapter to the existing real BLOCK plugins with caller-owned work memory.
pub struct BuiltinBlocks<'a, 'w> {
    /// Immutable configured registry, not a filesystem plugin loader.
    pub context: Context<'a>,
    /// Exact HELLO/PoW scratch and compilation profile.
    pub work: Work<'w>,
}
impl BuiltinBlocks<'_, '_> {
    // ANY itself has no concrete query validation. Check applicability only
    // for this installed concrete candidate, before invoking its reply codec.
    // NO is precise query rejection; never catch generic reply/crypto errors.
    fn candidate_query_applies(
        &self,
        requested: u32,
        key: &[u8; 64],
        xquery: &[u8],
        kind: u32,
    ) -> Result<bool, Error> {
        if requested != 0 {
            return Ok(true);
        }
        match self.context.check_query(BlockType(kind), key, xquery) {
            ReturnValue::Yes => Ok(true),
            ReturnValue::No => Ok(false),
            ReturnValue::SysErr => Err(Error::Unsupported),
        }
    }

    fn classify_reply(
        &mut self,
        requested: u32,
        candidate: ValidatedReply<'_>,
        group: Option<&mut BloomGroup<'_>>,
    ) -> Result<ReplyEvaluation, Error> {
        let input = candidate.input();
        let kind = candidate.kind();
        if !self.candidate_query_applies(
            requested,
            input.query,
            input.xquery.unwrap_or_default(),
            kind,
        )? {
            return Ok(ReplyEvaluation::Irrelevant);
        }
        if BlockType(kind) == BlockType::DHT_HELLO {
            if !self.context.has_type(BlockType::DHT_HELLO) {
                return Ok(ReplyEvaluation::Unsupported);
            }
            // HELLO filters by validated peer key, not the payload digest or
            // the routed query key. Signature and expiry were checked above
            // this boundary for the same operation time.
            return Ok(if group.is_some_and(|g| g.test_and_set(input.query)) {
                ReplyEvaluation::Duplicate
            } else {
                ReplyEvaluation::More
            });
        }
        let mut clock = || candidate.now();
        let result =
            self.context
                .check_reply(BlockType(kind), group, input, &mut self.work, &mut clock)?;
        Ok(if requested == 0 && result == ReplyEvaluation::Last {
            ReplyEvaluation::More
        } else {
            result
        })
    }
}
impl Blocks for BuiltinBlocks<'_, '_> {
    fn type_capability(&self, kind: u32) -> Result<TypeCapability, Error> {
        if kind == 0 {
            return Err(Error::InvalidInput);
        }
        Ok(if self.context.has_type(BlockType(kind)) {
            TypeCapability::Installed
        } else {
            TypeCapability::Absent
        })
    }
    fn query(&mut self, kind: u32, key: &[u8; 64], xquery: &[u8]) -> Result<(), Error> {
        if kind == 0 {
            return if xquery.is_empty() {
                Ok(())
            } else {
                Err(Error::Unsupported)
            };
        }
        match self.context.check_query(BlockType(kind), key, xquery) {
            ReturnValue::Yes => Ok(()),
            ReturnValue::No => Err(Error::InvalidInput),
            ReturnValue::SysErr => Err(Error::Unsupported),
        }
    }
    fn validate(
        &mut self,
        kind: u32,
        key: &[u8; 64],
        payload: &[u8],
        now: u64,
    ) -> Result<Validity, Error> {
        let mut clock = || now;
        if BlockType(kind) == BlockType::DHT_HELLO {
            return match self
                .context
                .check_hello(payload, &mut self.work, &mut clock)
            {
                Ok(Some(actual)) if actual == *key => Ok(Validity::Valid),
                Ok(_) => Ok(Validity::Invalid),
                Err(Error::Unsupported) => Ok(Validity::Unsupported),
                Err(error) => Err(error),
            };
        }
        match self
            .context
            .check_block(BlockType(kind), payload, &mut self.work, &mut clock)?
        {
            ReturnValue::Yes => {}
            ReturnValue::No => return Ok(Validity::Invalid),
            ReturnValue::SysErr => return Ok(Validity::Unsupported),
        }
        let derived = self
            .context
            .get_key(BlockType(kind), payload, &mut self.work, &mut clock)?;
        Ok(match (derived.status, derived.key) {
            (ReturnValue::No, _) => Validity::Valid,
            (ReturnValue::Yes, Some(actual)) if actual == *key => Validity::Valid,
            (ReturnValue::Yes, Some(_)) => Validity::Invalid,
            _ => Validity::Unsupported,
        })
    }
    fn reply(
        &mut self,
        requested: u32,
        candidate: ValidatedReply<'_>,
    ) -> Result<ReplyEvaluation, Error> {
        self.classify_reply(requested, candidate, None)
    }
}
struct Query<'id> {
    token: QueryId<'id>,
    client: ClientId<'id>,
    key: [u8; 64],
    id: RequestId,
    kind: u32,
    options: u32,
    replication: u32,
    xquery: Vec<u8>,
    seen: Vec<[u8; 64]>,
}
// Borrowed reply metadata, without a validated/cache-entry capability. Unknown
// results can use the original IPC correlation without manufacturing an Entry.
struct Reply<'a, Body = &'a [u8]> {
    key: &'a [u8; 64],
    kind: u32,
    options: u32,
    expiration: u64,
    payload: Body,
    put: Path<'a>,
    get: Path<'a>,
    truncated: Option<&'a [u8; 32]>,
}

// A concrete BLOCK that passed the installed handler. Keep the original
// payload and both verified path segments borrowed until storage is chosen.
struct ValidatedBlock<'a, Body = &'a [u8]> {
    reply: Reply<'a, Body>,
    hash: [u8; 64],
}

impl<'a, Body> Reply<'a, Body> {
    fn local(key: &'a [u8; 64], kind: u32, options: u32, expiration: u64, payload: Body) -> Self {
        Self {
            key,
            kind,
            options,
            expiration,
            payload,
            put: Path::empty(),
            get: Path::empty(),
            truncated: None,
        }
    }
}

impl<'a> ValidatedBlock<'a> {
    fn metadata(&self) -> ValidatedBlock<'a, ()> {
        let Reply {
            key,
            kind,
            options,
            expiration,
            put,
            get,
            truncated,
            ..
        } = self.reply;
        ValidatedBlock {
            reply: Reply {
                key,
                kind,
                options,
                expiration,
                put,
                get,
                truncated,
                payload: (),
            },
            hash: self.hash,
        }
    }
}

impl<Body> ValidatedBlock<'_, Body> {
    fn retain_path(&self) -> Result<Vec<u8>, Error> {
        let put = self.reply.put.as_bytes();
        let get = self.reply.get.as_bytes();
        let mut path = reserved(put.len().checked_add(get.len()).ok_or(Error::Overflow)?)?;
        path.extend_from_slice(put);
        path.extend_from_slice(get);
        Ok(path)
    }
}

struct Entry {
    key: [u8; 64],
    kind: u32,
    options: u32,
    expiration: u64,
    payload: Payload,
    hash: [u8; 64],
    put_path: Vec<u8>,
    truncated_peer: Option<[u8; 32]>,
}

impl Entry {
    fn new<Body>(block: &ValidatedBlock<'_, Body>, payload: Payload, put_path: Vec<u8>) -> Self {
        let reply = &block.reply;
        Self {
            key: *reply.key,
            kind: reply.kind,
            options: reply.options,
            expiration: reply.expiration,
            payload,
            hash: block.hash,
            put_path,
            truncated_peer: reply.truncated.copied(),
        }
    }

    fn view<'a>(&'a self, pool: &'a Payloads) -> Result<ValidatedBlock<'a>, Error> {
        Ok(ValidatedBlock {
            hash: self.hash,
            reply: Reply {
                key: &self.key,
                kind: self.kind,
                options: self.options,
                expiration: self.expiration,
                payload: pool.bytes(&self.payload),
                put: Path::new(&self.put_path)?,
                get: Path::empty(),
                truncated: self.truncated_peer.as_ref(),
            },
        })
    }
}
#[derive(Clone, Copy, Eq, PartialEq)]
struct Monitor<'id> {
    client: ClientId<'id>,
    kind: u32,
    get: u16,
    result: u16,
    put: u16,
    key: Option<[u8; 64]>,
}
/// Local transition only. None of these values asserts network replication.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome<'id> {
    /// The validated value is retained in the volatile cache.
    Cached,
    /// Validated PUT remains eligible for forwarding. It was not retained by
    /// this node's cache placement or quota policy.
    UncachedPut,
    /// A concrete type has no installed local BLOCK handler. This original
    /// PUT may be forwarded by the containing network owner, but acquired no
    /// validated cache entry, local query result or replication acknowledgement.
    OpaquePut,
    /// Original block was already expired, so no data was stored.
    Expired,
    /// Original GET admitted; BLOCK Last may already have completed it.
    /// Network routing remains a separate capability.
    Get(QueryId<'id>),
    /// The same original request was already active, without duplicate admission.
    Duplicate(QueryId<'id>),
    /// Matching original local operations were stopped (possibly zero).
    Stopped(usize),
    /// Original known-result filter was updated.
    Known,
    /// An original monitor registration was installed.
    MonitorStarted,
    /// One matching monitor registration was removed, if any.
    MonitorStopped(bool),
    /// Actual current absence of a self HELLO was queued as header-only159.
    HelloAbsent,
}
/// Bounded memory state; counts are diagnostics rather than capabilities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// Active physical MQs.
    pub clients: usize,
    /// Active original GETs, including those awaiting network work.
    pub queries: usize,
    /// Monitor registrations.
    pub monitors: usize,
    /// Actual volatile blocks.
    pub cache_records: usize,
    /// Payload allocation capacity charged to the volatile cache.
    pub cache_bytes: usize,
    /// Current own-HELLO payload allocation capacity, separate from cache.
    pub own_hello_bytes: usize,
    /// Queued local frames, counted per original recipient.
    pub output_frames: usize,
    /// Their per-recipient wire byte charge.
    pub output_bytes: usize,
    /// Closed owners refuse all new operations.
    pub closed: bool,
}
/// Bounded local IPC/cache owner. It does not pretend to be a complete R5N host.
/// No external store completion or network packet can be injected through an
/// unchecked successful callback; those original ports are separate next work.
pub struct LocalOwner<'id> {
    brand: Brand<'id>,
    limits: Limits,
    serial: u64,
    clients: Vec<ClientId<'id>>,
    // Original token order; completion and cancellation preserve it.
    queries: Vec<Query<'id>>,
    monitors: Vec<Monitor<'id>>,
    cache: Cache,
    payloads: Payloads,
    // Only NetworkOwner can install an actual validated local-peer HELLO.
    // It cannot consume ordinary cache records or their payload quota.
    own_hello: Option<Entry>,
    output: OutputQueue<'id>,
    closed: bool,
}

impl<'id> LocalOwner<'id> {
    /// Validate metadata bounds; grow backing as clients and work are admitted.
    pub fn new(instance: &'id mut Instance, limits: Limits) -> Result<Self, Error> {
        validate_array_capacity::<ClientId<'id>>(limits.clients)?;
        validate_array_capacity::<Query<'id>>(limits.queries)?;
        validate_array_capacity::<Monitor<'id>>(limits.monitors)?;
        let cache = Cache::new(limits)?;
        Ok(Self {
            brand: Brand(instance),
            limits,
            serial: 0,
            clients: Vec::new(),
            queries: Vec::new(),
            monitors: Vec::new(),
            cache,
            payloads: Payloads::default(),
            own_hello: None,
            output: OutputQueue::new(limits.output_frames, limits.output_bytes)?,
            closed: false,
        })
    }
    /// Register one new physical MQ. Reconnect is always a fresh token.
    pub fn connect(&mut self) -> Result<ClientId<'id>, Error> {
        self.open()?;
        if self.clients.len() == self.limits.clients {
            return Err(Error::Capacity);
        }
        let next = self.serial.checked_add(1).ok_or(Error::Overflow)?;
        let needed = self.clients.len() + 1;
        reserve_rows(&mut self.clients, needed, self.limits.clients)?;
        let id = ClientId {
            brand: self.brand,
            serial: next,
        };
        self.clients.push(id);
        self.serial = next;
        Ok(id)
    }
    /// Retire only this MQ's queries, monitors and not-yet-transferred frames.
    /// Published cache blocks survive their original publisher's disconnect.
    pub fn disconnect(&mut self, client: ClientId<'id>) -> Result<(), Error> {
        let index = self.client(client)?;
        self.clients.remove(index);
        if self.clients.is_empty() {
            self.clients = Vec::new();
        }
        self.queries.retain(|q| q.client != client);
        self.monitors.retain(|m| m.client != client);
        reclaim_sparse(&mut self.queries);
        reclaim_sparse(&mut self.monitors);
        self.output
            .retain(|output| output.destination.disconnect(client));
        Ok(())
    }
    /// Interpret one complete original frame only after checking its physical MQ.
    pub fn ingest(
        &mut self,
        client: ClientId<'id>,
        input: &[u8],
        now: u64,
        blocks: &mut impl Blocks,
    ) -> Result<Outcome<'id>, Error> {
        self.client(client)?;
        self.ingest_request(client, Request::decode(input)?, now, blocks)
    }

    fn ingest_request(
        &mut self,
        client: ClientId<'id>,
        request: Request<'_>,
        now: u64,
        blocks: &mut impl Blocks,
    ) -> Result<Outcome<'id>, Error> {
        match request {
            Request::Put(p) => self.put(p, now, blocks),
            Request::Get(g) => self.get(client, g, now, blocks),
            Request::Stop(s) => {
                let before = self.queries.len();
                self.queries
                    .retain(|q| !(q.client == client && q.key == *s.key && q.id == s.id));
                reclaim_sparse(&mut self.queries);
                self.output
                    .retain(|output| output.destination.cancel_query(client, s));
                Ok(Outcome::Stopped(before - self.queries.len()))
            }
            Request::Known(k) => {
                let q = self
                    .queries
                    .iter_mut()
                    .find(|q| q.client == client && q.key == *k.key && q.id == k.id)
                    .ok_or(Error::NotFound)?;
                let extra = k
                    .hashes
                    .iter()
                    .enumerate()
                    .filter(|(i, h)| {
                        !q.seen.contains(h)
                            && !k.hashes.iter().take(*i).any(|previous| previous == *h)
                    })
                    .count();
                if q.seen.len().checked_add(extra).ok_or(Error::Overflow)? > self.limits.seen_hashes
                {
                    return Err(Error::Capacity);
                }
                try_reserve_bounded(&mut q.seen, self.limits.seen_hashes, extra)?;
                for h in k.hashes.iter() {
                    if !q.seen.contains(h) {
                        q.seen.push(*h);
                    }
                }
                Ok(Outcome::Known)
            }
            Request::MonitorStart(m) => {
                try_reserve_bounded(&mut self.monitors, self.limits.monitors, 1)?;
                self.monitors.push(Monitor {
                    client,
                    kind: m.block_type,
                    get: m.get,
                    result: m.get_response,
                    put: m.put,
                    key: m.key.copied(),
                });
                Ok(Outcome::MonitorStarted)
            }
            Request::MonitorStop(m) => {
                let wanted = Monitor {
                    client,
                    kind: m.block_type,
                    get: m.get,
                    result: m.get_response,
                    put: m.put,
                    key: m.key.copied(),
                };
                let found = self.monitors.iter().position(|r| *r == wanted);
                if let Some(i) = found {
                    self.monitors.remove(i);
                    reclaim_sparse(&mut self.monitors);
                    self.prune_monitor_targets();
                }
                Ok(Outcome::MonitorStopped(found.is_some()))
            }
            Request::HelloGet => {
                let mut stage = Stage::default();
                let mut frame = self.frame(&mut stage, 4)?;
                ipc::encode_hello(None, false, &mut frame)?;
                stage.push(Output::directed(Directed::client_only(client), frame));
                self.output.prepare(stage)?.commit();
                Ok(Outcome::HelloAbsent)
            }
            Request::HelloUrl(_) => Err(Error::Unsupported),
        }
    }
    /// Remove expired volatile entries. Equality remains valid as in reference time.
    /// Logical time may move backwards; removed expired entries are not resurrected.
    pub fn tick(&mut self, now: u64) -> Result<(), Error> {
        self.open()?;
        self.cache.expire(now, &mut self.payloads);
        if self.own_hello.as_ref().is_some_and(|e| e.expiration < now) {
            self.replace_own_hello(None);
        }
        Ok(())
    }
    /// Transfer one original output group in local FIFO order.
    /// Taking it does not claim a native write or client receipt.
    pub fn take_output(&mut self) -> Option<Output<'id>> {
        self.output.take()
    }
    /// Read bounded diagnostic counts.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        let output = self.output.used();
        Snapshot {
            clients: self.clients.len(),
            queries: self.queries.len(),
            monitors: self.monitors.len(),
            cache_records: self.cache.len(),
            cache_bytes: self.cache.payload_bytes(),
            own_hello_bytes: self
                .own_hello
                .as_ref()
                .map_or(0, |e| self.payloads.capacity(&e.payload)),
            output_frames: output.frames,
            output_bytes: output.bytes,
            closed: self.closed,
        }
    }
    /// Release only owned memory. This is not native socket/backend quiescence.
    pub fn close(&mut self) {
        self.closed = true;
        self.clients = Vec::new();
        self.queries = Vec::new();
        self.monitors = Vec::new();
        self.cache.clear(&mut self.payloads);
        self.replace_own_hello(None);
        self.output.clear();
    }
    fn replace_own_hello(&mut self, replacement: Option<Entry>) {
        if let Some(old) = core::mem::replace(&mut self.own_hello, replacement) {
            self.payloads.release(old.payload);
        }
    }
    fn open(&self) -> Result<(), Error> {
        if self.closed {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }
    fn client(&self, c: ClientId<'id>) -> Result<usize, Error> {
        self.open()?;
        if c.brand != self.brand {
            return Err(Error::InvalidInput);
        }
        self.clients
            .binary_search_by_key(&c.serial, |client| client.serial)
            .map_err(|_| Error::Stale)
    }
    fn query(&self, id: QueryId<'id>) -> Option<&Query<'id>> {
        if id.brand != self.brand {
            return None;
        }
        let index = self
            .queries
            .binary_search_by_key(&id.serial, |query| query.token.serial)
            .ok()?;
        self.queries.get(index)
    }
    fn prune_monitor_targets(&mut self) {
        self.output
            .retain(|f| f.destination.retain_monitors(&self.monitors));
    }
    fn frame(&self, stage: &mut Stage<'id>, n: usize) -> Result<Vec<u8>, Error> {
        self.output_credit(stage).check(1, n)?;
        stage.reserve()?;
        bytes(n)
    }
    fn output_credit(&self, stage: &Stage<'id>) -> Credit {
        self.output.credit(stage)
    }
    fn stage_monitor(
        &self,
        stage: &mut Stage<'id>,
        observation: Observation<'_>,
    ) -> Result<(), Error> {
        if let Some(frame) = observation.prepare(&self.monitors, self.output_credit(stage))? {
            stage.reserve()?;
            stage.push(frame.into());
        }
        Ok(())
    }
    fn get(
        &mut self,
        client: ClientId<'id>,
        g: ipc::Get<'_>,
        now: u64,
        blocks: &mut impl Blocks,
    ) -> Result<Outcome<'id>, Error> {
        if let Some(q) = self
            .queries
            .iter()
            .find(|q| q.client == client && q.key == *g.key && q.id == g.id)
        {
            return if q.kind == g.block_type
                && q.options == g.options
                && q.replication == g.replication
                && q.xquery == g.extended_query
            {
                Ok(Outcome::Duplicate(q.token))
            } else {
                Err(Error::Conflict)
            };
        }
        if self.queries.len() == self.limits.queries {
            return Err(Error::Capacity);
        }
        // ANY has no concrete query codec. An absent type retains its exact
        // opaque XQUERY; installed query errors are never an absence bypass.
        let installed =
            g.block_type != 0 && blocks.type_capability(g.block_type)? == TypeCapability::Installed;
        if installed {
            blocks.query(g.block_type, g.key, g.extended_query)?;
        }
        let next = self.serial.checked_add(1).ok_or(Error::Overflow)?;
        let token = QueryId {
            brand: self.brand,
            serial: next,
        };
        let mut q = Query {
            token,
            client,
            key: *g.key,
            id: g.id,
            kind: g.block_type,
            options: g.options,
            replication: g.replication,
            xquery: copy(g.extended_query)?,
            seen: Vec::new(),
        };
        let mut stage = Stage::default();
        let mut credit = self.output_credit(&stage);
        let mut complete = false;
        let cache_eligible = installed || q.kind == 0;
        if cache_eligible {
            self.cache.select(&q.key, q.kind, q.options, now);
        }
        // Retain local GET access to the actual self announcement without
        // placing another copy in the ordinary volatile cache. The existing
        // deliver gate keeps exact/approximate IPC query-key semantics.
        let own_hello = self
            .own_hello
            .iter()
            .filter(|_| cache_eligible && matches!(q.kind, 0 | 13));
        let cached = cache_eligible
            .then(|| self.cache.selected())
            .into_iter()
            .flatten();
        for e in own_hello.chain(cached) {
            if let Some(disposition) =
                e.stage_local_reply(&mut self.payloads, &q, now, blocks, &mut stage, &mut credit)?
            {
                if let Disposition::Last = disposition {
                    complete = true;
                    break;
                }
                try_reserve_bounded(&mut q.seen, self.limits.seen_hashes, 1)?;
                q.seen.push(e.hash);
            }
        }
        self.stage_monitor(
            &mut stage,
            Observation::Get(ipc::MonitorGet {
                options: q.options,
                block_type: q.kind,
                hop_count: 0,
                replication: q.replication,
                key: &q.key,
            }),
        )?;
        let output = self.output.prepare(stage)?;
        if !complete {
            try_reserve_bounded(&mut self.queries, self.limits.queries, 1)?;
            self.queries.push(q);
        }
        self.serial = next;
        output.commit();
        Ok(Outcome::Get(token))
    }
}
fn reserved<T>(n: usize) -> Result<Vec<T>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).map_err(|_| Error::Capacity)?;
    Ok(v)
}
fn reserve_rows<T>(rows: &mut Vec<T>, needed: usize, limit: usize) -> Result<(), Error> {
    if needed > limit {
        return Err(Error::Capacity);
    }
    if needed > rows.capacity() {
        let capacity = rows.capacity().saturating_mul(2).max(needed).min(limit);
        rows.try_reserve_exact(capacity - rows.len())
            .map_err(|_| Error::Capacity)?;
    }
    Ok(())
}
fn bytes(n: usize) -> Result<Vec<u8>, Error> {
    let mut v = reserved(n)?;
    v.resize(n, 0);
    Ok(v)
}
fn copy(value: &[u8]) -> Result<Vec<u8>, Error> {
    let mut v = reserved(value.len())?;
    v.extend_from_slice(value);
    Ok(v)
}
