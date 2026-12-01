use crate::records::filled;
use crate::{
    BoxSelector, DnsPolicy, Error, Failure, Lookup, Policy, Record, RecordData, RecordType,
    ZoneKey, validate_name,
};
use alloc::{string::String, vec::Vec};
use core::net::IpAddr;
use gnunet_gnscrypto::{
    Authority, Block, LabelBuf, MAX_WIRE_BLOCK_SIZE, OwnedSignedFrame, SignedFrame,
};
use gnunet_resources::{PackedSlot, PackedSlots};
use gnunet_wire::official::OwnedFrame;

mod candidate;
mod dns;
mod reply;
mod resolution;

use candidate::Candidate;
pub use dns::{DnsAttempt, DnsQuestion};
use reply::ReplyRecords;
use resolution::{Entry, Resolution};

/// Stable exclusively borrowed identity storage; not a transport or wire ID.
#[derive(Debug)]
pub struct Instance {
    identity: u8,
}
impl Instance {
    /// New non-zero-sized owner identity.
    pub const fn new() -> Self {
        Self { identity: 1 }
    }
}
impl Default for Instance {
    fn default() -> Self {
        Self::new()
    }
}
macro_rules! token {
    ($name:ident,$doc:literal) => {
        #[doc=$doc]
        #[derive(Clone, Copy, Debug)]
        pub struct $name<'a> {
            owner: &'a Instance,
            slot: PackedSlot,
            serial: u64,
        }
        impl PartialEq for $name<'_> {
            fn eq(&self, other: &Self) -> bool {
                core::ptr::eq(self.owner, other.owner)
                    && self.slot == other.slot
                    && self.serial == other.serial
            }
        }
        impl Eq for $name<'_> {}
    };
}
token!(
    QueryId,
    "Original logical lookup identity; never a wire correlation value."
);
impl QueryId<'_> {
    /// Resolver-local storage coordinate for caller-owned query metadata.
    /// Compare the full query ID to establish identity. A slot can be reused
    /// as soon as the original result is taken.
    #[must_use]
    pub const fn slot(self) -> PackedSlot {
        self.slot
    }
}
token!(
    EffectId,
    "Original dependency attempt, tied to its resolver instance."
);
/// Finite admission, storage, recursion and externally visible dependency limits.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Simultaneously admitted queries, including untaken completions.
    pub queries: usize,
    /// Bytes of one logical GNS name or label; not a DNS protocol limit.
    pub name_bytes: usize,
    /// Applicable records accepted from one block or dependency.
    pub records: usize,
    /// Total payload bytes in one result set. Owned dependency replies also
    /// cap the retained capacity of their payload buffers.
    pub record_bytes: usize,
    /// Maximum configurable suffix mappings admitted by lookup_name.
    pub mappings: usize,
    /// Maximum authority frames per original query, including its root.
    pub frames: usize,
    /// Maximum GNS2DNS servers and resolved addresses per server.
    pub servers: usize,
    /// Global effect/candidate work units per query, including invalid remote
    /// blocks and children; a stream of bad signatures cannot run unbounded.
    pub steps: u32,
    /// Enable DNS/OS resolution; direct requested GNS2DNS data still works.
    pub dns: DnsPolicy,
    /// Enable namecache reads and validated remote-block cache writes.
    pub cache: bool,
    /// Match GNUnet C's DNS address-following treatment of stored CNAME.
    pub follow_cname: bool,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            queries: 32,
            name_bytes: 4096,
            records: 2048,
            record_bytes: 64512,
            mappings: 64,
            frames: 16,
            servers: 32,
            steps: 256,
            dns: DnsPolicy::Allow,
            cache: true,
            follow_cname: true,
        }
    }
}
/// Original immutable dependency action. Re-reading it does not generate a new
/// attempt. Only the matching receipt method can retire this effect.
#[derive(Debug)]
pub struct Effect<'a> {
    /// Exact original attempt ID to return in the receipt.
    pub id: EffectId<'a>,
    /// Original logical owner of this work (also for nested server lookups).
    pub query: QueryId<'a>,
    /// Typed dependency request.
    pub kind: EffectKind,
}
/// Dependencies are data ports, not an implicit native networking runtime.
#[derive(Debug)]
pub enum EffectKind {
    /// Check the local revocation list for this exact authoritative zone.
    Revocation {
        /// Original zone.
        zone: ZoneKey,
    },
    /// Find a cached encrypted block; bytes are always reauthenticated here.
    Cache {
        /// Derived SHA512 storage key.
        key: [u8; 64],
    },
    /// Stream candidate encrypted remote blocks until valid data or exhausted.
    Remote {
        /// Derived SHA512 storage key.
        key: [u8; 64],
    },
    /// Optional store of a block already authenticated for this zone and label.
    CachePut {
        /// Exact original signed block, retained across the store receipt.
        block: SignedFrame,
    },
    /// Resolve a DNS nameserver hostname through ordinary DNS, with no GNS
    /// fallback. Receipt is a bounded set of IPv4/IPv6 addresses.
    Nameserver {
        /// IDNA ASCII hostname.
        name: String,
        /// Work available to the recursive dependency.
        remaining_steps: u32,
    },
    /// Query one delegated server using DNS recursion, never GNS recursion.
    Dns(DnsAttempt),
    /// Default-system resolution after absolute REDIRECT/CNAME. If it calls
    /// GNS again, it MUST propagate this finite allowance and account spent work.
    System {
        /// Effective target: REDIRECT prepends remaining labels; CNAME replaces them.
        name: String,
        /// Original desired type.
        record_type: RecordType,
        /// Shared remaining work allowance.
        remaining_steps: u32,
    },
    /// Resolve the protocol and service through the provider, including decimal
    /// service labels. An unmapped pair can still match a literal SBOX prefix.
    Service {
        /// Original service component without underscore.
        service: String,
        /// Original protocol component without underscore.
        protocol: String,
    },
}
/// Official near-expiry cache refresh threshold, in absolute-time microseconds.
pub const CACHE_REFRESH_THRESHOLD: u64 = 300_000_000;
/// An independently owned optional refresh of one authenticated cache binding.
/// It contains no caller QueryId/EffectId or authority to complete that query.
pub struct CacheRefresh {
    authority: Authority<LabelBuf>,
    key: [u8; 64],
    expiration: u64,
    created_at: u64,
    remaining: u32,
}
impl core::fmt::Debug for CacheRefresh {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("CacheRefresh([QUERY REDACTED])")
    }
}
impl CacheRefresh {
    /// Original public DHT query key, for explicit deduplication and dispatch.
    pub const fn key(&self) -> &[u8; 64] {
        &self.key
    }
    /// Expiration of the original authenticated cache entry.
    pub const fn expiration(&self) -> u64 {
        self.expiration
    }
    /// Canonical receipt time of this new optional intent. A delayed/dropped
    /// waiter cannot obtain another complete refresh budget when it resumes.
    pub const fn created_at(&self) -> u64 {
        self.created_at
    }
    /// Remaining independent candidate-validation work; no foreground recursion
    /// allowance is extended or consumed by this owner.
    pub const fn remaining(&self) -> u32 {
        self.remaining
    }
    /// Obtain the remote lookup effect without a foreground identity.
    #[must_use]
    pub const fn effect(&self) -> EffectKind {
        EffectKind::Remote { key: self.key }
    }
    /// Accept only a strictly fresher, currently valid block for the exact
    /// original zone/normalized label. Signature, decryption and full record
    /// framing are checked before the original allocation can leave this owner
    /// as a signed frame. Its expiration must be rechecked at cache admission.
    pub fn candidate(
        &mut self,
        input: OwnedFrame,
        now: u64,
        limits: Limits,
    ) -> Result<Option<SignedFrame>, Error> {
        self.remaining = self.remaining.checked_sub(1).ok_or(Error::Capacity)?;
        if input.len() > MAX_WIRE_BLOCK_SIZE {
            return Err(Error::TooLarge);
        }
        if limits.name_bytes == 0
            || limits.name_bytes > 64512
            || self.authority.label()?.as_str().len() > limits.name_bytes
            || limits.record_bytes > 64512
            || limits.records == 0
            || limits.records > gnunet_gnscrypto::MAX_RECORDS
        {
            return Err(Error::InvalidInput);
        }
        let raw = Block::decode(input.bytes())?;
        let expiration = raw.expiration()?;
        if expiration <= self.expiration || expiration <= now {
            return Ok(None);
        }
        let verified = self.authority.prepared()?.verify_owned(input)?;
        let mut plain = filled(verified.plaintext_len().min(limits.record_bytes), 0_u8)?;
        let opened = verified.open_at(now, &mut plain)?;
        let mut count = 0_usize;
        let mut bytes = 0_usize;
        for record in opened.iter() {
            let record = record?;
            count = count.checked_add(1).ok_or(Error::Overflow)?;
            bytes = bytes
                .checked_add(record.data.len())
                .ok_or(Error::Overflow)?;
            if count > limits.records || bytes > limits.record_bytes {
                return Err(Error::Capacity);
            }
        }
        Ok(Some(verified.into_signed_frame(MAX_WIRE_BLOCK_SIZE)?))
    }
}
/// Bounded multi-query pure resolver. No wall clock, socket, C ABI, global task
/// queue or user callback is hidden inside this owner. Trusted UTC is explicit
/// on data receipts; transport loss/deadline must produce `failed` receipts.
///
/// The original instance cannot be reused while an old query token survives:
///
/// ```compile_fail,E0499
/// use gnunet_gns::{Instance,Resolver,Limits,Lookup,Policy,RecordType,ZoneKey};
/// use gnunet_gnsrecord::ZoneKeyType;
/// let mut instance=Instance::new();
/// let mut first=Resolver::new(&mut instance,Limits::default()).unwrap();
/// let old=first.lookup(Lookup { zone:ZoneKey::new(ZoneKeyType::Edkey,[7;32]),name:"host",record_type:RecordType::A,policy:Policy::LocalOnly,recursion_limit:1 }).unwrap();
/// drop(first);
/// let second=Resolver::new(&mut instance,Limits::default()).unwrap();
/// let _ = second.effect(old);
/// ```
///
/// Effect receipts cannot outlive the storage that brands their owner:
///
/// ```compile_fail,E0597
/// use gnunet_gns::{Instance,Resolver,Limits,Lookup,Policy,RecordType,ZoneKey};
/// use gnunet_gnsrecord::ZoneKeyType;
/// let receipt;
/// { let mut instance=Instance::new();
/// let mut resolver=Resolver::new(&mut instance,Limits::default()).unwrap();
/// let query=resolver.lookup(Lookup {zone:ZoneKey::new(ZoneKeyType::Edkey,[7;32]),name:"host",record_type:RecordType::A,policy:Policy::LocalOnly,recursion_limit:1}).unwrap();
/// receipt=resolver.effect(query).unwrap().unwrap().id; }
/// let _ = receipt;
/// ```
pub struct Resolver<'a> {
    owner: &'a Instance,
    queries: PackedSlots<Entry<'a>>,
    serial: u64,
    resolution: Resolution,
    closed: bool,
    refresh_enabled: bool,
    refresh: Option<CacheRefresh>,
}

impl<'a> Resolver<'a> {
    /// Validate limits; query storage grows on admission up to the configured limit.
    pub fn new(owner: &'a mut Instance, limits: Limits) -> Result<Self, Error> {
        if owner.identity != 1
            || limits.queries == 0
            || limits.name_bytes == 0
            || limits.name_bytes > 64512
            || limits.records == 0
            || limits.records > gnunet_gnscrypto::MAX_RECORDS
            || limits.record_bytes > 64512
            || limits.frames == 0
            || limits.servers == 0
            || limits.steps == 0
        {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            owner,
            queries: PackedSlots::new(limits.queries)?,
            serial: 0,
            resolution: Resolution::new(limits),
            closed: false,
            refresh_enabled: false,
            refresh: None,
        })
    }
    /// Enable optional independently owned refresh hints. Disabled by default
    /// for a pure caller without an explicit background owner. Disabling drops
    /// only an unadmitted hint, never an original native operation.
    pub fn enable_cache_refresh(&mut self, enabled: bool) {
        self.refresh_enabled = enabled;
        if !enabled {
            self.refresh = None;
        }
    }
    /// Take the sole optional pending hint. Capacity/allocation refusal while
    /// creating it never changes an already-authenticated foreground answer.
    pub fn take_cache_refresh(&mut self) -> Option<CacheRefresh> {
        self.refresh.take()
    }

    fn check_admission(&self) -> Result<(), Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if self.queries.is_full() {
            return Err(Error::WouldBlock);
        }
        Ok(())
    }

    /// Admit original intent and emit its first zone revocation check.
    pub fn lookup(&mut self, request: Lookup<'_>) -> Result<QueryId<'a>, Error> {
        self.check_admission()?;
        validate_name(request.name)?;
        if request.name.len() > self.resolution.limits.name_bytes {
            return Err(Error::TooLarge);
        }
        let serial = self.serial.checked_add(1).ok_or(Error::Overflow)?;
        let reserved = self.queries.reserve_entry()?;
        let id = QueryId {
            owner: self.owner,
            slot: reserved.slot(),
            serial,
        };
        let entry = self.resolution.admit(id, request)?;
        reserved.insert(entry);
        self.serial = serial;
        Ok(id)
    }
    /// Normalize a configured GNS name and suffix mappings to NFC, select its
    /// authoritative Start Zone, then admit one ordinary explicit-zone lookup.
    /// Failure to select GNS is an error, never permission to leak the name to DNS.
    pub fn lookup_name(
        &mut self,
        name: &str,
        mappings: &[crate::Mapping<'_>],
        record_type: RecordType,
        policy: Policy,
        recursion_limit: u16,
    ) -> Result<QueryId<'a>, Error> {
        self.check_admission()?;
        if mappings.len() > self.resolution.limits.mappings {
            return Err(Error::Capacity);
        }
        let normalize = |input: &str| LabelBuf::normalize(input, self.resolution.limits.name_bytes);
        let name = normalize(name)?;
        let mut suffixes = Vec::new();
        suffixes
            .try_reserve_exact(mappings.len())
            .map_err(|_| Error::Capacity)?;
        for mapping in mappings {
            suffixes.push(normalize(mapping.suffix)?);
        }
        let mut normalized = Vec::new();
        normalized
            .try_reserve_exact(mappings.len())
            .map_err(|_| Error::Capacity)?;
        for (mapping, suffix) in mappings.iter().zip(&suffixes) {
            normalized.push(crate::Mapping {
                suffix: suffix.as_str(),
                zone: mapping.zone,
            });
        }
        let selected = crate::select_start_zone(name.as_str(), &normalized)?;
        self.lookup(Lookup {
            zone: selected.zone,
            name: selected.name,
            record_type,
            policy,
            recursion_limit,
        })
    }
    /// Borrow the current original dependency intent without leasing new work.
    pub fn effect(&self, query: QueryId<'_>) -> Result<Option<&Effect<'a>>, Error> {
        Ok(self.entry(query)?.effect())
    }
    /// Observe completion without releasing the result or its original slot.
    pub fn is_finished(&self, query: QueryId<'_>) -> Result<bool, Error> {
        Ok(self.entry(query)?.is_finished())
    }
    /// Take a completed owned result and retire its logical query exactly once.
    pub fn take_result(
        &mut self,
        query: QueryId<'_>,
    ) -> Result<Option<Result<Vec<Record>, Failure>>, Error> {
        if !self.entry(query)?.is_finished() {
            return Ok(None);
        }
        let entry = self
            .queries
            .remove_retaining_initial_capacity(query.slot)
            .ok_or(Error::Stale)?;
        self.queries.reclaim_sparse_capacity();
        Ok(entry.into_result())
    }
    /// Cancel all current/nested effects. Later receipts are stale immediately.
    pub fn cancel(&mut self, query: QueryId<'_>) -> Result<(), Error> {
        let entry = self
            .queries
            .get_mut(query.slot)
            .filter(|entry| entry.id == query && !entry.is_finished())
            .ok_or(Error::Stale)?;
        entry.finish(Err(Failure::Cancelled));
        Ok(())
    }
    /// Permanently close, suppressing all effects and producing canceled results.
    pub fn close(&mut self) {
        self.closed = true;
        self.enable_cache_refresh(false);
        for entry in self.queries.values_mut() {
            if !entry.is_finished() {
                entry.finish(Err(Failure::Cancelled));
            }
        }
    }
    fn entry(&self, query: QueryId<'_>) -> Result<&Entry<'a>, Error> {
        self.queries
            .get(query.slot)
            .filter(|entry| entry.id == query)
            .ok_or(Error::Stale)
    }
    fn receipt(
        &mut self,
        id: EffectId<'_>,
        expected: fn(&EffectKind) -> bool,
    ) -> Result<(&mut Resolution, &mut Entry<'a>), Error> {
        let entry = self.queries.get_mut(id.slot).ok_or(Error::Stale)?;
        let effect = entry
            .effect()
            .filter(|effect| effect.id == id)
            .ok_or(Error::Stale)?;
        if !expected(&effect.kind) {
            return Err(Error::InvalidInput);
        }
        Ok((&mut self.resolution, entry))
    }
    /// Complete original revocation check. Errors must use `failed`, not `true`.
    pub fn revoked(&mut self, id: EffectId<'_>, revoked: bool) -> Result<(), Error> {
        let (state, entry) =
            self.receipt(id, |kind| matches!(kind, EffectKind::Revocation { .. }))?;
        state.revoked(entry, revoked)
    }
    /// Cached candidate. Invalid cache bytes become a miss, respecting policy;
    /// plaintext is never accepted here as a substitute for an encrypted block.
    pub fn cached(
        &mut self,
        id: EffectId<'_>,
        block: Option<&[u8]>,
        now: u64,
    ) -> Result<(), Error> {
        self.cached_candidate(id, block.map(Candidate::Borrowed), now)
    }
    /// Apply a cache hit that already passed the carried-key signature check.
    /// The resolver still checks this lookup's zone and label, expiration and records.
    ///
    /// # Errors
    /// Returns an invalid receipt or a resource error. An invalid hit becomes a miss.
    pub fn cached_signed(
        &mut self,
        id: EffectId<'_>,
        block: Option<&OwnedSignedFrame>,
        now: u64,
    ) -> Result<(), Error> {
        self.cached_candidate(id, block.map(Candidate::Signed), now)
    }
    fn cached_candidate(
        &mut self,
        id: EffectId<'_>,
        block: Option<Candidate<'_>>,
        now: u64,
    ) -> Result<(), Error> {
        let refresh_available = self.refresh_enabled && self.refresh.is_none();
        let (state, entry) = self.receipt(id, |kind| matches!(kind, EffectKind::Cache { .. }))?;
        if let Some(refresh) = state.cached(entry, block, now, refresh_available)? {
            self.refresh = Some(refresh);
        }
        Ok(())
    }
    /// Candidate from the current original remote GET. Invalid candidates are
    /// ignored without consuming the effect; `failed` exhausts that GET.
    pub fn remote_block(&mut self, id: EffectId<'_>, block: &[u8], now: u64) -> Result<(), Error> {
        let (state, entry) = self.receipt(id, |kind| matches!(kind, EffectKind::Remote { .. }))?;
        state.remote_block(entry, Candidate::Borrowed(block), now)
    }
    /// Validate a candidate from the current remote GET and retain its original
    /// allocation for an optional cache store when the retained capacity fits.
    ///
    /// # Errors
    /// Returns the original receipt, validation or resource error. Invalid
    /// candidates do not advance the current GET and still consume work budget.
    pub fn remote_block_owned(
        &mut self,
        id: EffectId<'_>,
        block: OwnedFrame,
        now: u64,
    ) -> Result<(), Error> {
        let (state, entry) = self.receipt(id, |kind| matches!(kind, EffectKind::Remote { .. }))?;
        state.remote_block(entry, Candidate::Owned(block), now)
    }
    /// Finish optional validated cache insertion; a store failure is nonfatal.
    pub fn cache_stored(&mut self, id: EffectId<'_>, now: u64) -> Result<(), Error> {
        let (state, entry) =
            self.receipt(id, |kind| matches!(kind, EffectKind::CachePut { .. }))?;
        state.cache_stored(entry, now)
    }
    /// Protocol and service receipt for BOX selection. A `None` receipt keeps
    /// literal SBOX selection.
    pub fn service(
        &mut self,
        id: EffectId<'_>,
        selector: Option<BoxSelector>,
    ) -> Result<(), Error> {
        let (state, entry) = self.receipt(id, |kind| matches!(kind, EffectKind::Service { .. }))?;
        state.service(entry, selector)
    }
    /// Nameserver address receipt. Every configured server is tried
    /// serially until an actual successful recursive DNS result is received.
    pub fn addresses(
        &mut self,
        id: EffectId<'_>,
        addresses: &[IpAddr],
        spent: u32,
    ) -> Result<(), Error> {
        let (state, entry) =
            self.receipt(id, |kind| matches!(kind, EffectKind::Nameserver { .. }))?;
        state.addresses(entry, addresses, spent)
    }
    /// Actual DNS/system result receipt. DNS results may contain only DNS type
    /// numbers and cannot trigger GNS delegation; supplied spent work is charged
    /// to the same original query budget. Empty means try the next DNS server.
    pub fn resolved(
        &mut self,
        id: EffectId<'_>,
        records: &[RecordData<'_>],
        spent: u32,
        now: u64,
    ) -> Result<(), Error> {
        self.resolve_records(id, ReplyRecords::Borrowed(records), spent, now)
    }

    /// Apply a DNS/system receipt using its existing record and payload storage.
    ///
    /// The original effect determines the records' origin. Expired absolute
    /// records are removed and excess allocation capacity is compacted.
    ///
    /// # Errors
    /// Stale, malformed or oversized inputs are rejected before consuming the
    /// attempt. The receipt can still fail once accepted if its remaining work
    /// or the final result, including synthetic records, exceeds its limit.
    pub fn resolved_owned(
        &mut self,
        id: EffectId<'_>,
        records: Vec<Record>,
        spent: u32,
        now: u64,
    ) -> Result<(), Error> {
        self.resolve_records(id, ReplyRecords::Owned(records), spent, now)
    }

    fn resolve_records(
        &mut self,
        id: EffectId<'_>,
        records: ReplyRecords<'_>,
        spent: u32,
        now: u64,
    ) -> Result<(), Error> {
        let (state, entry) = self.receipt(id, |kind| {
            matches!(kind, EffectKind::Dns(_) | EffectKind::System { .. })
        })?;
        state.resolved(entry, records, spent, now)
    }
    /// Exhaust/fail an original effect. Cache failures fall back by policy;
    /// DNS/server failures try remaining candidates; other dependency failures
    /// are explicit terminal failures. CachePut failure still releases records.
    pub fn failed(&mut self, id: EffectId<'_>, error: Error, now: u64) -> Result<(), Error> {
        self.failed_counted(id, error, 0, now)
    }
    /// Fail the original effect while charging actual recursive work already
    /// performed by its dependency. Failed DNS/TCP/referral attempts do not
    /// restore the original query's budget before trying another candidate.
    pub fn failed_counted(
        &mut self,
        id: EffectId<'_>,
        error: Error,
        spent: u32,
        now: u64,
    ) -> Result<(), Error> {
        let (state, entry) = self.receipt(id, |_| true)?;
        state.failed(entry, error, spent, now)
    }
}
