//! In-memory facts from the immutable pages selected by a verified root.

use super::epochs::EpochFact;
use super::sessions::{SettledSession, TransitionProof};
use super::{
    ArchiveHistoryCell, CommittedGraphPage, CommittedGraphPageBytes, CommittedGraphPages,
    CommittedRoomHistory, DagWorkspace, DecodedHistory, DetachedDeletion, DetachedEpoch,
    DetachedKind, GraphPageIdentity, MessageRecord, Recovered, page::DeletionTarget,
};
use crate::{
    Error, Hash, MessagePhase, OriginalLayout, OriginalSigner, ServiceBootstrap, ShortHash, Slot,
    epoch::{
        EpochMutation,
        members::{EpochMemberCell, MemberSet},
    },
    room_history::AcceptedFacts,
    state::{Authentication, Owner, SessionKey, SessionRow},
    wire::envelope::Kind,
};
use alloc::{boxed::Box, vec::Vec};
use core::{fmt, num::NonZeroU64};
use gnunet_types::Error as Fault;
use hashbrown::HashTable;

mod sessions;
mod update;
use sessions::Sessions;
pub use update::GraphPageUsage;
use update::StagedPage;

/// Provisional graph recovery. It validates one selected object at a time and
/// keeps its graph facts after the storage owner releases the original bytes.
pub struct GraphRecovery<'id> {
    working: DecodedHistory<'id, 0>,
    index: GraphIndex,
    last_page: Option<(NonZeroU64, u8)>,
}

impl<'id> GraphRecovery<'id> {
    pub(super) const fn new(working: DecodedHistory<'id, 0>, namespace: [u8; 16]) -> Self {
        let index = GraphIndex::empty(namespace, working.generation, working.historical_peer);
        Self {
            working,
            index,
            last_page: None,
        }
    }

    /// Verify and index one exact original selected by the same root. Supply
    /// pages in increasing order of their storage emission and ordinal.
    ///
    /// # Errors
    /// Rejects a foreign, unordered or malformed page, invalid attribution or
    /// signatures, and insufficient storage. An error invalidates recovery.
    pub fn add_page(
        self,
        bytes: &impl CommittedGraphPageBytes,
        expected: GraphPageIdentity,
    ) -> Result<Self, Error> {
        let core = &self.working.core;
        let mut cells = [ArchiveHistoryCell::EMPTY; u8::MAX as usize];
        let page = CommittedGraphPage::open(bytes, expected, core.limits, &mut cells)?;
        self.add_checked_page(page)
    }

    /// Verify signed rows from an already decoded exact selected object.
    ///
    /// # Errors
    /// See [`Self::add_page`].
    pub fn add_checked_page(mut self, page: CommittedGraphPage<'_, '_>) -> Result<Self, Error> {
        let expected = *page.identity();
        let order = (expected.emission(), expected.ordinal());
        if expected.namespace() != &self.index.namespace
            || expected.emission() > self.index.generation
            || self.last_page.is_some_and(|last| last >= order)
        {
            return Err(Fault::StaleGeneration.into());
        }
        let core = &self.working.core;
        let (at, room) = core
            .rooms
            .iter()
            .find(|(_, room)| &room.key == expected.room())
            .ok_or(Fault::StaleGeneration)?;
        if page.room_position() != (at.index, at.generation)
            || page.accepted_through() > room.sequence
        {
            return Err(Fault::StaleGeneration.into());
        }
        let selected = self.index.room_for_page(expected, at, room.sequence)?;
        selected.load_page(&page, |record| core.check_detached_record(at, room, record))?;
        selected.revision = expected.emission();
        self.last_page = Some(order);
        Ok(self)
    }

    /// Join the working and indexed graphs and accept their shared root. The
    /// resulting index owns no original frame or live source.
    ///
    /// # Errors
    /// Rejects duplicate graph facts, invalid ancestry or working state, and
    /// insufficient validation workspace.
    pub fn accept(mut self) -> Result<(Recovered<'id>, GraphIndex), Error> {
        for room in &mut self.index.rooms {
            room.index_recovery()?;
        }
        let recovered = self.working.validate(
            DagWorkspace::owned(),
            None,
            CommittedGraphPages::indexed(&self.index),
        )?;
        Ok((recovered, self.index))
    }
}

impl fmt::Debug for GraphRecovery<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GraphRecovery")
            .field("index", &self.index)
            .finish_non_exhaustive()
    }
}

/// Signed graph metadata for the immutable pages of one verified storage root.
/// Message bodies stay with the storage owner. Each room indexes stable row
/// positions for exact lookup and keeps an acceptance-order index for replay.
pub struct GraphIndex {
    namespace: [u8; 16],
    generation: NonZeroU64,
    historical_peer: Option<ShortHash>,
    rooms: Vec<IndexedRoom>,
    staged: Option<StagedPage>,
}

impl GraphIndex {
    /// Plan a due detached deletion even if the room has no live sources.
    ///
    /// # Errors
    /// Refuses inconsistent retained timer coordinates.
    pub fn expire_deletion(&self, now: u64) -> Result<Option<DetachedDeletion>, Error> {
        let earliest = self
            .rooms
            .iter()
            .filter_map(|room| room.next_deletion().map(|at| (at, room)))
            .min_by_key(|(at, _)| *at);
        match earliest {
            Some((_, room)) => room.expire_deletion(now),
            None => Ok(None),
        }
    }

    /// Earliest detached DELETE schedule across all retained rooms.
    #[must_use]
    pub fn next_deletion(&self) -> Option<u64> {
        self.rooms
            .iter()
            .filter_map(IndexedRoom::next_deletion)
            .min()
    }

    /// Whether the selected root has no detached graph rooms.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.rooms.is_empty()
    }

    /// Borrow the detached facts for one room in the selected graph. This
    /// view does not lend bytes and cannot authorize serving an original.
    #[must_use]
    pub fn room_history(&self, key: &Hash) -> Option<CommittedRoomHistory<'_, '_>> {
        let room = self.room(key)?;
        Some(CommittedRoomHistory::from_index(
            self.generation,
            self.historical_peer,
            room,
        ))
    }

    pub(super) fn room(&self, key: &Hash) -> Option<&IndexedRoom> {
        let index = self.rooms.binary_search_by_key(key, |room| room.key).ok()?;
        self.rooms.get(index)
    }

    fn room_for_page(
        &mut self,
        page: GraphPageIdentity,
        at: Slot,
        sequence: u64,
    ) -> Result<&mut IndexedRoom, Error> {
        let key = *page.room();
        let index = match self.rooms.binary_search_by_key(&key, |room| room.key) {
            Ok(index) => index,
            Err(index) => {
                self.rooms.try_reserve(1).map_err(|_| Fault::Capacity)?;
                self.rooms
                    .insert(index, IndexedRoom::new(page, at, sequence));
                index
            }
        };
        Ok(&mut self.rooms[index])
    }
}

impl fmt::Debug for GraphIndex {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GraphIndex")
            .field("generation", &self.generation)
            .field("rooms", &self.rooms.len())
            .finish_non_exhaustive()
    }
}

pub(crate) struct IndexedRoom {
    pub(super) key: Hash,
    pub(super) at: Slot,
    namespace: [u8; 16],
    pub(super) sequence: u64,
    pub(super) revision: NonZeroU64,
    pub(super) rows: Vec<IndexedRow>,
    by_hash: HashTable<usize>,
    sessions: Sessions,
    bootstrap_rows: Vec<usize>,
    timers: Vec<Timer>,
    next_timer: Option<usize>,
}

struct Timer {
    hash: Hash,
    deadline: u64,
    cause: Hash,
}

impl IndexedRoom {
    fn load_page(
        &mut self,
        page: &CommittedGraphPage<'_, '_>,
        mut check_record: impl FnMut(&MessageRecord<'_>) -> Result<Option<TransitionProof>, Error>,
    ) -> Result<(), Error> {
        self.rows
            .try_reserve(page.len())
            .map_err(|_| Fault::Capacity)?;
        let mut epochs = page.epochs();
        let mut next_epoch = epochs.next().transpose()?;
        for position in 0..page.len() {
            let record = page.record(position)?;
            let transition = check_record(&record)?;
            if let Some((deadline, cause)) = record.pending_deletion()? {
                self.timers.try_reserve(1).map_err(|_| Fault::Capacity)?;
                self.timers.push(Timer {
                    hash: record.hash,
                    deadline,
                    cause,
                });
            }
            let epoch = if next_epoch.is_some_and(|epoch| epoch.hash == record.hash) {
                core::mem::replace(&mut next_epoch, epochs.next().transpose()?)
            } else {
                None
            };
            self.rows.push(IndexedRow::from_record(
                *page.identity(),
                &record,
                epoch,
                transition,
            )?);
        }
        self.sessions.load_page(page)
    }

    pub(super) fn settled(&self, key: SessionKey) -> Option<SettledSession> {
        self.sessions.get(key)
    }

    pub(super) fn latest_settled(&self, lineage: u64) -> Option<SettledSession> {
        self.sessions.latest(lineage)
    }

    pub(super) fn settled_sessions(&self) -> impl Iterator<Item = SettledSession> + '_ {
        self.sessions.iter()
    }

    pub(super) fn epoch(&self, hash: &Hash) -> Option<EpochFact<'_>> {
        self.get(hash)?.epoch_fact()
    }

    pub(super) fn epochs(&self) -> impl Iterator<Item = EpochFact<'_>> {
        self.rows.iter().filter_map(IndexedRow::epoch_fact)
    }

    fn new(page: GraphPageIdentity, at: Slot, sequence: u64) -> Self {
        Self {
            key: *page.room(),
            at,
            namespace: *page.namespace(),
            sequence,
            revision: page.emission(),
            rows: Vec::new(),
            by_hash: HashTable::new(),
            sessions: Sessions::new(),
            bootstrap_rows: Vec::new(),
            timers: Vec::new(),
            next_timer: None,
        }
    }

    fn index_recovery(&mut self) -> Result<(), Error> {
        self.reserve_hash_index(self.rows.len())?;
        for at in 0..self.rows.len() {
            if self.locate(&self.rows[at].hash).is_some() {
                return Err(Fault::Conflict.into());
            }
            self.index_row(at);
        }
        self.sessions.index_recovery()?;
        self.reserve_bootstrap_rows(self.rows.iter().filter(|row| row.bootstraps()).count())?;
        self.rebuild_bootstrap_rows();
        self.index_timers();
        Ok(())
    }

    fn index_timers(&mut self) {
        self.timers.sort_unstable_by_key(|timer| timer.hash);
        self.next_timer = self
            .timers
            .iter()
            .enumerate()
            .min_by_key(|(_, timer)| timer.deadline)
            .map(|(index, _)| index);
    }

    fn reserve_bootstrap_rows(&mut self, total_rows: usize) -> Result<(), Error> {
        self.bootstrap_rows
            .try_reserve(total_rows.saturating_sub(self.bootstrap_rows.len()))
            .map_err(|_| Fault::Capacity.into())
    }

    fn rebuild_bootstrap_rows(&mut self) {
        self.bootstrap_rows.clear();
        self.bootstrap_rows.extend(
            self.rows
                .iter()
                .enumerate()
                .filter_map(|(i, row)| row.bootstraps().then_some(i)),
        );
        self.bootstrap_rows
            .sort_unstable_by_key(|&i| self.rows[i].sequence);
    }

    pub(super) fn bootstrap_after(
        &self,
        after: u64,
    ) -> impl Iterator<Item = (Kind, GraphOriginal)> {
        let start = self
            .bootstrap_rows
            .partition_point(|&i| self.rows[i].sequence.get() <= after);
        self.bootstrap_rows[start..].iter().map(|&i| {
            let row = &self.rows[i];
            (
                row.kind,
                GraphOriginal {
                    page: self.page(row),
                    hash: row.hash,
                    sequence: row.sequence,
                },
            )
        })
    }

    pub(super) fn locate(&self, hash: &Hash) -> Option<usize> {
        self.by_hash
            .find(hash_bucket(hash), |&at| self.rows[at].hash == *hash)
            .copied()
    }

    fn reserve_hash_index(&mut self, additional: usize) -> Result<(), Error> {
        self.by_hash
            .try_reserve(additional, |&at| hash_bucket(&self.rows[at].hash))
            .map_err(|_| Fault::Capacity.into())
    }

    fn index_row(&mut self, at: usize) {
        self.by_hash
            .insert_unique(hash_bucket(&self.rows[at].hash), at, |&at| {
                hash_bucket(&self.rows[at].hash)
            });
    }

    pub(super) fn get(&self, hash: &Hash) -> Option<&IndexedRow> {
        self.rows.get(self.locate(hash)?)
    }

    pub(super) const fn page(&self, row: &IndexedRow) -> GraphPageIdentity {
        GraphPageIdentity::new(self.namespace, self.key, row.emission, row.ordinal)
    }

    pub(super) fn original(&self, hash: &Hash) -> Option<GraphOriginal> {
        let row = self.get(hash)?;
        (row.phase == MessagePhase::Applied).then(|| GraphOriginal {
            page: self.page(row),
            hash: row.hash,
            sequence: row.sequence,
        })
    }

    pub(super) fn plan_deletion(
        &self,
        row: &IndexedRow,
        session: &SessionRow,
        deadline: u64,
        cause: Hash,
        now: u64,
    ) -> Result<Option<DetachedDeletion>, Error> {
        let pending = self
            .timers
            .binary_search_by(|timer| timer.hash.cmp(&row.hash))
            .ok();
        DeletionTarget {
            hash: row.hash,
            sequence: row.sequence,
            kind: row.kind,
            phase: row.phase,
            owner: row.owner,
            deadline: pending.map(|index| self.timers[index].deadline),
        }
        .plan(self.page(row), session, deadline, cause, now)
    }

    pub(super) fn next_deletion(&self) -> Option<u64> {
        Some(self.timers.get(self.next_timer?)?.deadline)
    }

    pub(super) fn expire_deletion(&self, now: u64) -> Result<Option<DetachedDeletion>, Error> {
        let Some(timer) = self
            .next_timer
            .and_then(|at| self.timers.get(at))
            .filter(|timer| timer.deadline <= now)
        else {
            return Ok(None);
        };
        let row = self.get(&timer.hash).ok_or(Fault::Conflict)?;
        Ok(Some(DetachedDeletion::expired(
            self.page(row),
            row.hash,
            row.sequence,
            timer.deadline,
            timer.cause,
        )))
    }
}

fn hash_bucket(hash: &Hash) -> u64 {
    // The message key is already a canonical SHA-512 digest. Buckets store
    // only positions; lookups still compare the complete digest.
    u64::from_le_bytes(hash.as_chunks::<8>().0[0])
}

/// An original's storage coordinates within one selected graph. These facts
/// identify a read but carry no source, session or delivery authority.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct GraphOriginal {
    page: GraphPageIdentity,
    hash: Hash,
    sequence: NonZeroU64,
}

impl GraphOriginal {
    /// Logical identity of the original page; the storage owner supplies the
    /// corresponding exact selected object ID.
    #[must_use]
    pub const fn page(self) -> GraphPageIdentity {
        self.page
    }

    /// Canonical message hash inside the page.
    #[must_use]
    pub const fn hash(&self) -> &Hash {
        &self.hash
    }

    /// Stable acceptance sequence in the original room.
    #[must_use]
    pub const fn sequence(self) -> NonZeroU64 {
        self.sequence
    }
}

impl fmt::Debug for GraphOriginal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GraphOriginal")
            .field("emission", &self.page.emission())
            .field("sequence", &self.sequence)
            .finish_non_exhaustive()
    }
}

pub(super) struct IndexedRow {
    pub(super) hash: Hash,
    previous: Hash,
    // Only a MERGE needs a second message parent. Keep the other rows small.
    second_parent: Option<Box<Hash>>,
    transition: Option<Box<[TransitionProof; 1]>>,
    membership: Option<Box<[EpochMembership]>>,
    pub(super) epoch: Hash,
    pub(super) sequence: NonZeroU64,
    pub(super) kind: Kind,
    pub(super) phase: MessagePhase,
    semantic_applied: bool,
    pub(super) signer: OriginalSigner,
    pub(super) layout: OriginalLayout,
    pub(super) owner: Option<Owner>,
    emission: NonZeroU64,
    ordinal: u8,
}

impl IndexedRow {
    fn preserved_by(&self, successor: &Self) -> bool {
        self.previous == successor.previous
            && self.second_parent == successor.second_parent
            && self.sequence == successor.sequence
            && self.kind == successor.kind
            && self.signer == successor.signer
            && self.owner == successor.owner
            && self.epoch == successor.epoch
            && self.layout == successor.layout
            && self.semantic_applied == successor.semantic_applied
            && (self.transition == successor.transition || successor.phase == MessagePhase::Deleted)
            && match (self.epoch_fact(), successor.epoch_fact()) {
                (Some(a), Some(b)) => a.matches(b),
                (None, None) => true,
                _ => false,
            }
            && (self.phase == successor.phase || successor.phase == MessagePhase::Deleted)
    }

    pub(super) fn epoch_link(&self) -> DetachedEpoch {
        DetachedEpoch::from_row(self.kind, self.epoch, self.previous)
    }

    fn bootstraps(&self) -> bool {
        self.phase == MessagePhase::Applied && ServiceBootstrap::includes(self.kind)
    }

    fn from_record(
        page: GraphPageIdentity,
        row: &MessageRecord<'_>,
        epoch: Option<EpochFact<'_>>,
        transition: Option<TransitionProof>,
    ) -> Result<Self, Error> {
        let signer = DetachedKind::of(row.kind)
            .ok_or(Fault::Malformed)?
            .signer(row.auth())?;
        Ok(Self {
            hash: row.hash,
            previous: row.parents[0],
            second_parent: second_parent(&row.parents[1])?,
            transition: transition.map(owned_one).transpose()?,
            membership: epoch.map(EpochMembership::owned).transpose()?,
            epoch: row.epoch,
            sequence: NonZeroU64::new(row.sequence).ok_or(Fault::Malformed)?,
            kind: row.kind,
            phase: row.phase,
            semantic_applied: row.semantic_applied,
            signer,
            layout: row.layout,
            owner: row.owner,
            emission: page.emission(),
            ordinal: page.ordinal(),
        })
    }

    pub(super) fn transition(&self) -> Option<TransitionProof> {
        self.transition.as_ref().map(|proof| proof[0])
    }

    pub(super) fn member_auth(&self) -> Option<Authentication> {
        match self.signer {
            OriginalSigner::Member(public) if self.owner.is_some() => Some(Authentication {
                owner: self.owner,
                session: None,
                public,
                peer: None,
            }),
            _ => None,
        }
    }

    fn epoch_fact(&self) -> Option<EpochFact<'_>> {
        let epoch = self.membership.as_deref()?.first()?;
        Some(EpochFact {
            hash: self.hash,
            parents: epoch.parents,
            mutation: epoch.mutation,
            members: MemberSet::Cells(&epoch.members),
        })
    }

    pub(super) fn facts(&self) -> AcceptedFacts {
        AcceptedFacts {
            hash: self.hash,
            parents: [
                self.previous,
                self.second_parent.as_deref().copied().unwrap_or([0; 64]),
            ],
            phase: self.phase,
            kind: self.kind,
            sequence: self.sequence.get(),
            complete: true,
            semantic_applied: self.semantic_applied,
            epoch_indexed: true,
            has_original: self.phase != MessagePhase::Deleted,
        }
    }
}

struct EpochMembership {
    parents: [Hash; 2],
    mutation: EpochMutation,
    members: Box<[EpochMemberCell]>,
}

impl EpochMembership {
    fn owned(fact: EpochFact<'_>) -> Result<Box<[Self]>, Error> {
        let mut members = Vec::new();
        members
            .try_reserve_exact(fact.members.len())
            .map_err(|_| Fault::Capacity)?;
        members.extend(fact.members.cells());
        let mut snapshot = Vec::new();
        snapshot.try_reserve_exact(1).map_err(|_| Fault::Capacity)?;
        snapshot.push(Self {
            parents: fact.parents,
            mutation: fact.mutation,
            members: members.into_boxed_slice(),
        });
        Ok(snapshot.into_boxed_slice())
    }
}

fn second_parent(hash: &Hash) -> Result<Option<Box<Hash>>, Error> {
    if *hash == [0; 64] {
        return Ok(None);
    }
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(hash.len())
        .map_err(|_| Fault::Capacity)?;
    bytes.extend_from_slice(hash);
    Ok(Some(
        bytes
            .into_boxed_slice()
            .try_into()
            .map_err(|_| Fault::Conflict)?,
    ))
}

fn owned_one<T>(value: T) -> Result<Box<[T; 1]>, Error> {
    let mut values = Vec::new();
    values.try_reserve_exact(1).map_err(|_| Fault::Capacity)?;
    values.push(value);
    values
        .into_boxed_slice()
        .try_into()
        .map_err(|_| Fault::Conflict.into())
}
