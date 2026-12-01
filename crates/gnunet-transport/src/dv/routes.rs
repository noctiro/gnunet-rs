//! Bounded DV route, probe and replay-source state. Source observations and
//! durable completion declarations must come from the original providers.
use super::{MAX_HOPS, VerifiedLearn};
use crate::{PeerId, time::DeadlineSweep};
use core::{cell::Cell, cmp::Ordering, fmt, num::NonZeroU64, ptr};
use gnunet_types::{Duration, Error, MonoInstant};

mod storage;
mod table;
pub use storage::RouteSlot;
use storage::Slots;
#[cfg(feature = "alloc")]
pub use storage::{CompactMemory, CompactStorage};
use table::Table;

/// Maximum peers after the local source: one direct receiver and at most
/// sixteen additional box route entries, including the ultimate target.
pub const MAX_ROUTE_PEERS: usize = MAX_HOPS + 1;

/// Maximum retained alternatives for one final peer.
pub const MAX_PATHS_PER_TARGET: usize = 3;

/// Caller-owned identity domain. Serial allocation is local metadata, not entropy.
pub struct Instance {
    next: Cell<NonZeroU64>,
}
impl Default for Instance {
    fn default() -> Self {
        Self::new()
    }
}
impl Instance {
    /// New independent domain with no process-global state.
    pub const fn new() -> Self {
        Self {
            next: Cell::new(NonZeroU64::MIN),
        }
    }
    fn next(&self) -> Result<NonZeroU64, Error> {
        let n = self.next.get();
        self.next.set(n.checked_add(1).ok_or(Error::Overflow)?);
        Ok(n)
    }
}
macro_rules! identity {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy)]
        pub struct $name<'id> {
            domain: &'id Instance,
            index: usize,
            serial: NonZeroU64,
        }
        impl PartialEq for $name<'_> {
            fn eq(&self, other: &Self) -> bool {
                self.index == other.index
                    && self.serial == other.serial
                    && ptr::eq(self.domain, other.domain)
            }
        }
        impl Eq for $name<'_> {}
        impl fmt::Debug for $name<'_> {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_tuple(stringify!($name))
                    .field(&self.serial)
                    .finish()
            }
        }
    };
}
identity!(
    ProbeId,
    "One original discovery operation; a replacement cannot reuse its identity."
);
identity!(
    SourceId,
    "One original replay-store load/commit owner, invalidated on physical loss."
);
identity!(
    RouteId,
    "One route admission generation, distinct from reused caller slots."
);
/// Distinguish nonce-confirmed routes from passively observed signed routes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Freshness {
    /// Actual matching locally transmitted probe returned before its target.
    Confirmed,
    /// Hop signatures verified, but the local peer did not issue this challenge.
    Passive,
}
/// Required route evidence for an actual transmission. Selection does not
/// manufacture local nonce freshness, RTT, a native write or remote delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendPolicy {
    /// Require an original whole-written local probe to have returned in time.
    Confirmed,
    /// Also permit a signature-verified inverse path whose every selected hop
    /// was bidirectional and whose original admission stamp was durably accepted
    /// by its still-live source. A newer watermark does not revoke that lease.
    /// Such a path stays Passive and has no locally measured RTT.
    Bidirectional,
}
impl SendPolicy {
    fn permits(self, freshness: Freshness) -> bool {
        self == Self::Bidirectional || freshness == Freshness::Confirmed
    }
}
// Private admission provenance. A raw peer/stamp or public Freshness value
// cannot install a path or bind it to a replacement source generation.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Evidence {
    Probe {
        serial: NonZeroU64,
        rtt: Duration,
    },
    Reverse {
        index: usize,
        source: NonZeroU64,
        stamp: u64,
    },
}
impl Evidence {
    fn freshness(self) -> Freshness {
        match self {
            Self::Probe { .. } => Freshness::Confirmed,
            Self::Reverse { .. } => Freshness::Passive,
        }
    }

    fn rtt(self) -> Option<Duration> {
        match self {
            Self::Probe { rtt, .. } => Some(rtt),
            Self::Reverse { .. } => None,
        }
    }

    fn same_admission(self, other: Self) -> bool {
        match (self, other) {
            (Self::Probe { serial: left, .. }, Self::Probe { serial: right, .. }) => left == right,
            _ => self == other,
        }
    }
}

fn evidence_live(sources: &[SourceSlot], evidence: Evidence) -> bool {
    match evidence {
        Evidence::Probe { .. } => true,
        Evidence::Reverse {
            index,
            source,
            stamp,
        } => sources.get(index).is_some_and(|s| {
            s.id == Some(source)
                && s.loaded
                && s.committed.is_some_and(|committed| committed >= stamp)
        }),
    }
}
/// Finite local policy. It changes no external message or signature format.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Original probe creation through accepted return, never renewed on write.
    pub probe_lifetime: Duration,
    /// Maximum retained route lifetime in this process's monotonic coordinates.
    pub route_lifetime: Duration,
    /// At most three alternative paths per target, matching the active default.
    pub paths_per_target: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            probe_lifetime: Duration(60_000_000),
            route_lifetime: Duration(300_000_000),
            paths_per_target: MAX_PATHS_PER_TARGET,
        }
    }
}
/// Caller-provided original probe storage. Expiration does not prove native stop.
#[derive(Clone)]
pub struct ProbeSlot {
    id: Option<NonZeroU64>,
    challenge: [u8; 32],
    stamp: u64,
    sent: Option<MonoInstant>,
    until: MonoInstant,
}
impl Default for ProbeSlot {
    fn default() -> Self {
        Self::empty()
    }
}
impl ProbeSlot {
    /// An unused slot. No nonce is generated by zero initialization.
    pub const fn empty() -> Self {
        Self {
            id: None,
            challenge: [0; 32],
            stamp: 0,
            sent: None,
            until: MonoInstant(0),
        }
    }
}
/// Caller-provided persistent-source state. Missing data is distinct from zero.
#[derive(Clone)]
pub struct SourceSlot {
    id: Option<NonZeroU64>,
    peer: PeerId,
    loaded: bool,
    committed: Option<u64>,
    pending: Option<u64>,
}
impl Default for SourceSlot {
    fn default() -> Self {
        Self::empty()
    }
}
impl SourceSlot {
    /// One unused source slot, requiring a real load before passive admission.
    pub const fn empty() -> Self {
        Self {
            id: None,
            peer: PeerId([0; 32]),
            loaded: false,
            committed: None,
            pending: None,
        }
    }
}
/// Original source work; declarations are not native admission or persistence receipts.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SourceWork<'id> {
    /// Load the actual persisted monotime for this source; retain original packet.
    Load {
        /// Original provider owner.
        source: SourceId<'id>,
        /// Actual peer whose watermark is required.
        peer: PeerId,
    },
    /// Commit the exact source watermark before applying the retained packet.
    Store {
        /// Original provider owner.
        source: SourceId<'id>,
        /// Actual source peer.
        peer: PeerId,
        /// Eight-byte network-order monotime value to persist.
        stamp: u64,
    },
}
/// Result of accepting one actually signature-verified learn packet.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Admission<'id> {
    /// Native work is required; no path was admitted by this call.
    Source(SourceWork<'id>),
    /// Existing original load/commit is pending; do not create another operation.
    Pending,
    /// Completed local route admissions, not remote reachability acknowledgements.
    Routes {
        /// Number of slots added/refreshed/replaced.
        changed: usize,
        /// Freshness of this packet's route evidence.
        freshness: Freshness,
    },
}
/// Borrowed original route. The mutable table cannot change it while borrowed.
pub struct Route<'id, 'a> {
    /// Exact admission generation.
    pub id: RouteId<'id>,
    /// Path after the local peer, including the direct first hop and final target.
    pub path: &'a [PeerId],
    /// Original monotonic expiration, never a remote signed stamp or UTC.
    pub until: MonoInstant,
    /// Measured local nonce round-trip estimate; passive evidence has no fake RTT.
    pub rtt: Option<Duration>,
    /// Whether this route was freshly probed by this process.
    pub freshness: Freshness,
}

/// Borrowed route candidate for bulk ranking without copying path metadata.
#[derive(Clone, Copy)]
pub struct Candidate<'id, 'table> {
    domain: &'id Instance,
    index: usize,
    stored: storage::Stored<'table>,
}

impl<'id, 'table> Candidate<'id, 'table> {
    /// Admitted final peer.
    pub fn target(&self) -> &'table PeerId {
        self.stored.target()
    }

    /// Compare alternatives for the same target. The preferred route sorts
    /// first; ties retain original caller slot order.
    pub fn cmp_preference(&self, other: &Self) -> Ordering {
        self.stored
            .rank()
            .cmp(&other.stored.rank())
            .then_with(|| self.index.cmp(&other.index))
    }

    /// Original immutable route lease.
    pub fn route(self) -> Route<'id, 'table> {
        self.stored.view(self.domain, self.index)
    }
}

fn rank(freshness: Freshness, len: usize, rtt: Option<Duration>) -> (bool, usize, u64) {
    (
        freshness == Freshness::Passive,
        len,
        rtt.map_or(u64::MAX, |Duration(rtt)| rtt),
    )
}

/// Identity of the live route metadata in one book, after applying expiration.
/// Equality says nothing about the caller's first-hop providers.
#[derive(Clone, Copy)]
pub struct Revision<'id> {
    domain: &'id Instance,
    book: NonZeroU64,
    changes: NonZeroU64,
}

impl PartialEq for Revision<'_> {
    fn eq(&self, other: &Self) -> bool {
        ptr::eq(self.domain, other.domain)
            && self.book == other.book
            && self.changes == other.changes
    }
}

impl Eq for Revision<'_> {}

impl fmt::Debug for Revision<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("RouteRevision")
            .field(&self.book)
            .field(&self.changes)
            .finish()
    }
}

#[derive(Clone, Copy)]
struct Observation<'id, 'table> {
    domain: &'id Instance,
    sources: &'table [SourceSlot],
    now: MonoInstant,
    revision: Option<Revision<'id>>,
}

/// Read multiple routes against one monotonic sample and one immutable book.
/// Exact send admission must still check the current route and first hop.
pub struct View<'id, 'table> {
    table: table::View<'table>,
    observation: Observation<'id, 'table>,
}

impl<'id, 'table> View<'id, 'table> {
    /// Return the version usable for local change detection, if available.
    pub const fn revision(&self) -> Option<Revision<'id>> {
        self.observation.revision
    }

    /// Retained route targets in original slot order. Alternatives may repeat
    /// a target; this does not check the caller's first-hop reachability.
    pub fn targets(&self) -> impl Iterator<Item = PeerId> + use<'table> {
        let sources = self.observation.sources;
        self.table.targets(self.observation.now, move |evidence| {
            evidence_live(sources, evidence)
        })
    }

    /// Select the best eligible route at this observation's original time.
    pub fn select(
        &self,
        target: PeerId,
        policy: SendPolicy,
        reachable: impl FnMut(PeerId) -> bool,
    ) -> Option<Route<'id, 'table>> {
        self.candidate(target, policy, reachable)
            .map(Candidate::route)
    }

    /// Select one preferred eligible alternative without copying its metadata.
    pub fn candidate(
        &self,
        target: PeerId,
        policy: SendPolicy,
        reachable: impl FnMut(PeerId) -> bool,
    ) -> Option<Candidate<'id, 'table>> {
        self.table.select(
            self.observation.domain,
            target,
            policy,
            self.observation.now,
            |evidence| evidence_live(self.observation.sources, evidence),
            reachable,
        )
    }

    /// Enumerate eligible routes in one pass, including alternatives.
    /// Use [`Candidate::cmp_preference`] to choose one per target.
    pub fn candidates(
        &self,
        policy: SendPolicy,
        reachable: impl FnMut(PeerId) -> bool,
    ) -> impl Iterator<Item = Candidate<'id, 'table>> {
        self.table.candidates(
            self.observation.domain,
            policy,
            self.observation.now,
            |evidence| evidence_live(self.observation.sources, evidence),
            reachable,
        )
    }

    /// Use the same observation's compact destination index. Inline backing
    /// returns None; it keeps no per-target index.
    #[cfg(feature = "alloc")]
    pub fn indexed(self) -> Option<IndexedView<'id, 'table>> {
        Some(IndexedView {
            table: self.table.indexed()?,
            observation: self.observation,
        })
    }
}

/// A route observation with a borrowed destination index.
#[cfg(feature = "alloc")]
pub struct IndexedView<'id, 'table> {
    table: table::Indexed<'table>,
    observation: Observation<'id, 'table>,
}

#[cfg(feature = "alloc")]
impl<'id, 'table> IndexedView<'id, 'table> {
    /// Return the version usable for local change detection, if available.
    pub const fn revision(&self) -> Option<Revision<'id>> {
        self.observation.revision
    }

    /// Select a target's preferred eligible route from this observation.
    pub fn candidate(
        &self,
        target: PeerId,
        policy: SendPolicy,
        reachable: impl FnMut(PeerId) -> bool,
    ) -> Option<Candidate<'id, 'table>> {
        View {
            table: self.table.as_view(),
            observation: self.observation,
        }
        .candidate(target, policy, reachable)
    }

    /// Yield the preferred eligible route per target in ascending peer order.
    /// Visits the indexed routes once without allocating or sorting.
    pub fn preferred(
        &self,
        policy: SendPolicy,
        reachable: impl FnMut(PeerId) -> bool,
    ) -> impl Iterator<Item = Candidate<'id, 'table>> {
        let observation = self.observation;
        self.table.preferred(
            observation.domain,
            policy,
            observation.now,
            move |evidence| evidence_live(observation.sources, evidence),
            reachable,
        )
    }
}

/// Route book over caller-provided storage. It owns no sockets, keys or workers.
pub struct Routes<'id, 'slots> {
    instance: &'id Instance,
    book: NonZeroU64,
    local: PeerId,
    table: Table<'slots>,
    probes: &'slots mut [ProbeSlot],
    sources: &'slots mut [SourceSlot],
    limits: Limits,
    now: MonoInstant,
    probe_expiry: DeadlineSweep,
}
impl<'id, 'slots> Routes<'id, 'slots> {
    /// Retained candidate targets, without allocation or reachability claims.
    /// Caller must still select current usable evidence under original time.
    pub fn targets(&self) -> impl Iterator<Item = PeerId> + '_ {
        self.current_view().targets()
    }
    /// Adopt empty caller directories. Reinitialization cannot silently discard
    /// still-live native obligations or persisted-source load state.
    pub fn new(
        instance: &'id Instance,
        local: PeerId,
        slots: &'slots mut [RouteSlot],
        probes: &'slots mut [ProbeSlot],
        sources: &'slots mut [SourceSlot],
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::with_slots(
            instance,
            local,
            Slots::Inline(slots),
            probes,
            sources,
            limits,
        )
    }

    /// Adopt empty compact slots. Paths are allocated fallibly on admission
    /// and released on retirement; probe and source storage stays caller-owned.
    #[cfg(feature = "alloc")]
    pub fn new_compact(
        instance: &'id Instance,
        local: PeerId,
        slots: &'slots mut CompactStorage,
        probes: &'slots mut [ProbeSlot],
        sources: &'slots mut [SourceSlot],
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::with_slots(
            instance,
            local,
            Slots::Compact(slots),
            probes,
            sources,
            limits,
        )
    }

    fn with_slots(
        instance: &'id Instance,
        local: PeerId,
        slots: Slots<'slots>,
        probes: &'slots mut [ProbeSlot],
        sources: &'slots mut [SourceSlot],
        limits: Limits,
    ) -> Result<Self, Error> {
        if slots.len() == 0 || probes.is_empty() || sources.is_empty() {
            return Err(Error::Capacity);
        }
        if limits.probe_lifetime.0 == 0
            || limits.route_lifetime.0 == 0
            || !(1..=MAX_PATHS_PER_TARGET).contains(&limits.paths_per_target)
        {
            return Err(Error::InvalidInput);
        }
        if probes.iter().any(|s| s.id.is_some()) || sources.iter().any(|s| s.id.is_some()) {
            return Err(Error::Conflict);
        }
        let table = Table::new(slots)?;
        Ok(Self {
            instance,
            book: instance.next()?,
            local,
            table,
            probes,
            sources,
            limits,
            now: MonoInstant(0),
            probe_expiry: DeadlineSweep::default(),
        })
    }

    /// Apply expiration once and borrow the result for a batch of lookups.
    pub fn view(&mut self, now: MonoInstant) -> Result<View<'id, '_>, Error> {
        self.advance(now)?;
        Ok(self.current_view())
    }

    fn current_view(&self) -> View<'id, '_> {
        View {
            table: self.table.view(),
            observation: Observation {
                domain: self.instance,
                sources: self.sources,
                now: self.now,
                revision: self.table.revision().map(|changes| Revision {
                    domain: self.instance,
                    book: self.book,
                    changes,
                }),
            },
        }
    }

    fn advance(&mut self, now: MonoInstant) -> Result<(), Error> {
        if now.0 < self.now.0 {
            return Err(Error::TimeUncertain);
        }
        self.now = now;
        self.table.advance(now);
        Ok(())
    }
    fn check_domain(&self, domain: &Instance) -> Result<(), Error> {
        if ptr::eq(self.instance, domain) {
            Ok(())
        } else {
            Err(Error::StaleGeneration)
        }
    }
    /// Admit an actual caller-generated fresh public nonce and durably reserved
    /// signed stamp, before calling the signer or native sender. No send is claimed.
    pub fn begin_probe(
        &mut self,
        challenge: [u8; 32],
        stamp: u64,
        now: MonoInstant,
    ) -> Result<ProbeId<'id>, Error> {
        self.advance(now)?;
        if self
            .probes
            .iter()
            .any(|p| p.id.is_some() && p.challenge == challenge)
        {
            return Err(Error::Replay);
        }
        let i = self
            .probes
            .iter()
            .position(|p| p.id.is_none())
            .ok_or(Error::Capacity)?;
        let until = now.after(self.limits.probe_lifetime)?;
        let serial = self.instance.next()?;
        self.probes[i] = ProbeSlot {
            id: Some(serial),
            challenge,
            stamp,
            sent: None,
            until,
        };
        self.probe_expiry.include(until);
        Ok(ProbeId {
            domain: self.instance,
            index: i,
            serial,
        })
    }
    /// Declare an actual whole native transmission of this original discovery.
    /// Broadcast copies keep the first actual write time and never renew the
    /// deadline anchored at begin_probe. The host retains all original send debt.
    pub fn probe_written(&mut self, id: ProbeId<'id>, now: MonoInstant) -> Result<(), Error> {
        self.check_domain(id.domain)?;
        self.advance(now)?;
        let slot = self
            .probes
            .get_mut(id.index)
            .filter(|p| p.id == Some(id.serial))
            .ok_or(Error::StaleGeneration)?;
        if slot.until.0 <= now.0 {
            return Err(Error::Deadline);
        }
        if slot.sent.is_none() {
            slot.sent = Some(now);
        }
        Ok(())
    }
    /// Return one expired original operation requiring actual host retirement.
    /// Merely reaching its deadline does not free/rebind the native obligation.
    pub fn expired_probe(&mut self, now: MonoInstant) -> Result<Option<ProbeId<'id>>, Error> {
        self.advance(now)?;
        if !self.probe_expiry.due(now) {
            return Ok(None);
        }
        let mut next_expiry = DeadlineSweep::default();
        for (index, probe) in self.probes.iter().enumerate() {
            let Some(serial) = probe.id else {
                continue;
            };
            if probe.until <= now {
                // Until the host retires this probe, the sweep stays due.
                return Ok(Some(ProbeId {
                    domain: self.instance,
                    index,
                    serial,
                }));
            }
            next_expiry.include(probe.until);
        }
        self.probe_expiry = next_expiry;
        Ok(None)
    }
    /// Retire only after the original native operation has stopped or completed.
    pub fn retire_probe(&mut self, id: ProbeId<'id>) -> Result<(), Error> {
        self.check_domain(id.domain)?;
        let slot = self
            .probes
            .get_mut(id.index)
            .filter(|p| p.id == Some(id.serial))
            .ok_or(Error::StaleGeneration)?;
        *slot = ProbeSlot::empty();
        Ok(())
    }
    fn source(&mut self, peer: PeerId) -> Result<(usize, bool), Error> {
        if let Some(i) = self
            .sources
            .iter()
            .position(|s| s.id.is_some() && s.peer == peer)
        {
            return Ok((i, false));
        }
        let i = self
            .sources
            .iter()
            .position(|s| s.id.is_none())
            .ok_or(Error::Capacity)?;
        self.sources[i] = SourceSlot {
            id: Some(self.instance.next()?),
            peer,
            loaded: false,
            committed: None,
            pending: None,
        };
        Ok((i, true))
    }
    fn source_index(&self, id: SourceId<'id>) -> Result<usize, Error> {
        self.check_domain(id.domain)?;
        self.sources
            .get(id.index)
            .filter(|s| s.id == Some(id.serial))
            .map(|_| id.index)
            .ok_or(Error::StaleGeneration)
    }
    /// Read the public peer bound to this exact live source generation. A
    /// provider uses this to reject a receipt for a differently declared key.
    pub fn source_peer(&self, id: SourceId<'id>) -> Result<PeerId, Error> {
        let i = self.source_index(id)?;
        Ok(self.sources[i].peer)
    }
    /// Apply only the matching original actual PEERSTORE load result. None means
    /// an actual completed empty iteration, not a guessed zero watermark.
    pub fn source_loaded(
        &mut self,
        id: SourceId<'id>,
        persisted: Option<u64>,
    ) -> Result<(), Error> {
        let i = self.source_index(id)?;
        let s = &mut self.sources[i];
        if s.loaded || s.pending.is_some() {
            return Err(Error::Replay);
        }
        s.loaded = true;
        s.committed = persisted;
        Ok(())
    }
    /// A real matching STORE_RESULT completed successfully for this exact source
    /// and proposed value. Queue admission/whole writing are insufficient.
    pub fn source_committed(&mut self, id: SourceId<'id>, stamp: u64) -> Result<(), Error> {
        let i = self.source_index(id)?;
        let s = &mut self.sources[i];
        if !s.loaded || s.pending != Some(stamp) {
            return Err(Error::StaleGeneration);
        }
        s.committed = Some(stamp);
        s.pending = None;
        // This floor controls admission of new LEARN packets. Existing signed
        // routes already passed their own durable barrier and retain their
        // original lease until actual source loss, replacement or expiration.
        Ok(())
    }
    /// Original source was physically retired after failure/unknown mutation.
    /// A later source requires a fresh identity and actual load, never replay.
    pub fn source_lost(&mut self, id: SourceId<'id>) -> Result<(), Error> {
        let i = self.source_index(id)?;
        self.sources[i] = SourceSlot::empty();
        self.table.source_lost(id.serial);
        Ok(())
    }
    fn reverse_evidence(&self, peer: PeerId, stamp: u64) -> Result<Evidence, Error> {
        let (index, source) = self
            .sources
            .iter()
            .enumerate()
            .find(|(_, s)| {
                s.id.is_some()
                    && s.peer == peer
                    && s.loaded
                    && s.pending.is_none()
                    && s.committed == Some(stamp)
            })
            .and_then(|(index, s)| s.id.map(|source| (index, source)))
            .ok_or(Error::StaleGeneration)?;
        Ok(Evidence::Reverse {
            index,
            source,
            stamp,
        })
    }
    fn source_gate(&mut self, peer: PeerId, stamp: u64) -> Result<Option<Admission<'id>>, Error> {
        let (i, fresh) = self.source(peer)?;
        let s = &mut self.sources[i];
        let source = SourceId {
            domain: self.instance,
            index: i,
            serial: s.id.ok_or(Error::Conflict)?,
        };
        if fresh {
            return Ok(Some(Admission::Source(SourceWork::Load { source, peer })));
        }
        if !s.loaded || s.pending.is_some() {
            return Ok(Some(Admission::Pending));
        }
        match s.committed {
            Some(old) if stamp < old => return Err(Error::Replay),
            Some(old) if stamp == old => return Ok(None),
            _ => {}
        }
        s.pending = Some(stamp);
        Ok(Some(Admission::Source(SourceWork::Store {
            source,
            peer,
            stamp,
        })))
    }
    fn insert(
        &mut self,
        path: &[PeerId],
        until: MonoInstant,
        evidence: Evidence,
    ) -> Result<bool, Error> {
        self.table.insert(
            self.instance,
            self.limits.paths_per_target,
            self.local,
            path,
            until,
            evidence,
        )
    }
    /// Admit signed routes only after original probe freshness or actual source
    /// watermark load/commit. A signed inverse path is usable only through
    /// actually bidirectional hops and its same still-current source generation.
    /// It remains Passive with no fabricated RTT. The host independently checks
    /// the exact current direct first-hop lease before actual transmission.
    pub fn accept(
        &mut self,
        proof: VerifiedLearn<'_>,
        reverse_link: bool,
        now: MonoInstant,
    ) -> Result<Admission<'id>, Error> {
        if proof.local() != self.local {
            return Err(Error::Authentication);
        }
        self.advance(now)?;
        let packet = proof.packet();
        let initiator = packet.initiator()?;
        let until = now.after(self.limits.route_lifetime)?;
        let mut path = [PeerId([0; 32]); MAX_ROUTE_PEERS];
        let mut changed = 0;
        if initiator == self.local {
            let challenge = packet.challenge()?;
            let stamp = packet.stamp()?;
            let probe = self
                .probes
                .iter()
                .find(|p| {
                    p.id.is_some()
                        && p.challenge == challenge
                        && p.stamp == stamp
                        && p.sent.is_some()
                        && p.until.0 > now.0
                })
                .ok_or(Error::StaleGeneration)?;
            let serial = probe.id.ok_or(Error::Conflict)?;
            let start = probe.sent.ok_or(Error::NotReady)?;
            let elapsed = now.duration_since(start)?.0;
            let network = elapsed
                .checked_sub(packet.delay()?)
                .ok_or(Error::TimeUncertain)?;
            let per_hop = network
                .checked_div(packet.hop_count() as u64)
                .ok_or(Error::Malformed)?;
            for i in 0..packet.hop_count() {
                path[i] = packet.hop(i)?.peer;
                if i > 0
                    && self.insert(
                        &path[..i + 1],
                        until,
                        Evidence::Probe {
                            serial,
                            rtt: Duration(per_hop.saturating_mul((i + 1) as u64)),
                        },
                    )?
                {
                    changed += 1;
                }
            }
            return Ok(Admission::Routes {
                changed,
                freshness: Freshness::Confirmed,
            });
        }
        if let Some(pending) = self.source_gate(initiator, packet.stamp()?)? {
            return Ok(pending);
        }
        if reverse_link && packet.hop_count() > 0 {
            let evidence = self.reverse_evidence(initiator, packet.stamp()?)?;
            path[0] = proof.predecessor();
            let history = packet.bidirectional()?;
            for i in 0..packet.hop_count() {
                if history & (1u16 << i) == 0 {
                    break;
                }
                path[i + 1] = if i + 1 == packet.hop_count() {
                    initiator
                } else {
                    packet.hop(packet.hop_count() - i - 2)?.peer
                };
                if self.insert(&path[..i + 2], until, evidence)? {
                    changed += 1;
                }
            }
        }
        Ok(Admission::Routes {
            changed,
            freshness: Freshness::Passive,
        })
    }
    /// Pick the best live path with a current actual first hop. The false
    /// profile includes only eligible signed bidirectional inverse paths; it
    /// never treats a raw passive observation as transmission authority.
    pub fn best(
        &mut self,
        target: PeerId,
        require_confirmed: bool,
        now: MonoInstant,
        reachable: impl FnMut(PeerId) -> bool,
    ) -> Result<Option<Route<'id, '_>>, Error> {
        self.select(
            target,
            if require_confirmed {
                SendPolicy::Confirmed
            } else {
                SendPolicy::Bidirectional
            },
            now,
            reachable,
        )
    }
    /// Select actual usable route evidence. Local nonce confirmation is ranked
    /// first; signed inverse evidence retains Passive freshness and absent RTT.
    /// Advancing a source watermark gates new packets without revoking an
    /// already admitted route's original lease. Actual source loss still revokes
    /// that source generation, and selection always checks the current first hop.
    pub fn select(
        &mut self,
        target: PeerId,
        policy: SendPolicy,
        now: MonoInstant,
        reachable: impl FnMut(PeerId) -> bool,
    ) -> Result<Option<Route<'id, '_>>, Error> {
        Ok(self.view(now)?.select(target, policy, reachable))
    }
    /// Revalidate the SAME selected generation and final target before actual
    /// send admission. A new best route cannot silently replace this one.
    pub fn select_id(
        &mut self,
        id: RouteId<'id>,
        target: PeerId,
        policy: SendPolicy,
        now: MonoInstant,
        mut reachable: impl FnMut(PeerId) -> bool,
    ) -> Result<Route<'id, '_>, Error> {
        self.check_domain(id.domain)?;
        self.advance(now)?;
        let route = self
            .table
            .current(id, now, |evidence| evidence_live(self.sources, evidence))?;
        if route.path.last() != Some(&target) {
            return Err(Error::Authentication);
        }
        if !policy.permits(route.freshness) || !reachable(route.path[0]) {
            return Err(Error::NotReady);
        }
        Ok(route)
    }
    /// Exact still-current route generation; expiration/removal cannot retag a
    /// previously admitted native send under the reused path slot.
    pub fn route(&mut self, id: RouteId<'id>, now: MonoInstant) -> Result<Route<'id, '_>, Error> {
        self.check_domain(id.domain)?;
        self.advance(now)?;
        self.table
            .current(id, now, |evidence| evidence_live(self.sources, evidence))
    }
    /// Invalidate all paths whose actual first-hop provider was lost.
    pub fn neighbour_lost(&mut self, peer: PeerId) -> usize {
        self.table.neighbour_lost(peer)
    }
}
