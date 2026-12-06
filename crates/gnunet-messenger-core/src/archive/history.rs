//! Borrowed, revision-qualified graph facts without a resident message table.

#[cfg(feature = "alloc")]
use super::index::IndexedRoom;
use super::*;
use crate::room_history::AcceptedFacts;
use crate::room_history::{HistoryEntry, HistoryId, HistoryRead};
use core::num::NonZeroU64;

/// Caller-owned index cell for one committed message record. Its two byte
/// offsets grant no capability without their original archive.
#[derive(Clone, Copy)]
pub struct ArchiveHistoryCell {
    pub(super) row: u32,
    pub(super) sequence: u32,
}

impl ArchiveHistoryCell {
    /// Initialize a cell before lending it to [`CommittedRoomHistory`].
    pub const EMPTY: Self = Self {
        row: 0,
        sequence: 0,
    };

    pub(super) fn read_row<'a>(
        &mut self,
        decoder: &mut Decoder<'a>,
        limits: Limits,
        through: u64,
        room: Slot,
    ) -> Result<MessageRecord<'a>, Error> {
        let offset = decoder.position();
        let (row, sequence) = MessageRecord::read_indexed(decoder, limits, through)?;
        if row.provenance.room != room {
            return Err(Fault::Malformed.into());
        }
        *self = Self {
            row: u32::try_from(offset).map_err(|_| Fault::Overflow)?,
            sequence: u32::try_from(sequence).map_err(|_| Fault::Overflow)?,
        };
        Ok(row)
    }
}

/// Stable acceptance order in one room's retained history. The current
/// checkpoint generation, sorted lookup position, and resident slot are all
/// independent of this number. It is comparable within one room's continuing
/// history and does not serve as a global identifier or authorization.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct CommittedGraphSequence(NonZeroU64);

impl CommittedGraphSequence {
    /// Return the nonzero acceptance order written to the committed row.
    #[must_use]
    pub const fn get(self) -> NonZeroU64 {
        self.0
    }
}

/// A read-only graph from one exact native checkpoint. This view does not
/// restore original frames, verify peer signatures again, or establish live
/// membership or signing authority. Network and IPC ingress cannot supply
/// the trusted [`CommittedArchive`] boundary.
#[derive(Clone, Copy)]
pub struct CommittedRoomHistory<'archive, 'index> {
    source: HistorySource<'archive, 'index>,
    page_revision: Option<NonZeroU64>,
    width: usize,
    generation: NonZeroU64,
    coordinates: NonZeroU64,
    historical_peer: Option<ShortHash>,
    room_key: Hash,
    room_position: (usize, u64),
    sequence: u64,
}

#[derive(Clone, Copy)]
enum HistorySource<'archive, 'index> {
    Borrowed(Checkpoint<'archive, 'index>),
    #[cfg(feature = "alloc")]
    Indexed {
        room: &'index IndexedRoom,
        page: Option<CommittedGraphPage<'archive, 'index>>,
    },
}

#[derive(Clone, Copy)]
struct Checkpoint<'archive, 'index> {
    archive: &'archive [u8],
    offsets: &'index [ArchiveHistoryCell],
    detached: &'index [CommittedGraphPage<'archive, 'index>],
    limits: Limits,
}

/// Only the immutable pages; checkpoints mirror the working room here.
#[derive(Clone, Copy)]
pub(crate) struct DetachedHistory<'view, 'archive, 'index> {
    room: &'view CommittedRoomHistory<'archive, 'index>,
}

/// Facts lent to SERVICE after selecting the exact local checkpoint. The
/// archived authentication only describes the signer of these bytes.
pub(crate) struct ArchivedLocalOriginal<'archive> {
    pub(crate) original: crate::graph::CommittedServiceOriginal<'archive>,
    pub(crate) auth: Authentication,
    pub(crate) position: Slot,
    pub(crate) provenance: crate::SourceObservation,
    pub(crate) epoch: Hash,
    pub(crate) sequence: NonZeroU64,
    pub(crate) semantic_applied: bool,
    pub(crate) requested: bool,
}

pub(crate) struct DetachedParent {
    pub(crate) complete: bool,
    pub(crate) epoch: DetachedEpoch,
}

pub(crate) enum DetachedEpoch {
    Recorded(Hash),
    Inherit(Hash),
}

impl DetachedEpoch {
    pub(super) fn from_row(kind: wire::envelope::Kind, epoch: Hash, previous: Hash) -> Self {
        if crate::graph::discourse_kind(kind) {
            Self::Inherit(previous)
        } else {
            Self::Recorded(epoch)
        }
    }
}

/// One located row of the current borrowed page directory.
struct DetachedRow<'view, 'archive, 'index> {
    page: &'view CommittedGraphPage<'archive, 'index>,
    row: usize,
    start: usize,
}

impl<'archive> DetachedRow<'_, 'archive, '_> {
    fn coordinate(&self) -> usize {
        self.start + self.row
    }

    fn record(&self) -> Result<MessageRecord<'archive>, Error> {
        self.page.record(self.row)
    }
}

impl<'archive, 'index> CommittedRoomHistory<'archive, 'index> {
    #[cfg(feature = "alloc")]
    pub(crate) fn bootstrap_after(
        self,
        after: u64,
    ) -> Result<impl Iterator<Item = (wire::envelope::Kind, GraphOriginal)> + use<'index>, Error>
    {
        match self.source {
            HistorySource::Indexed { room, .. } => Ok(room.bootstrap_after(after)),
            HistorySource::Borrowed(_) => Err(Fault::InvalidInput.into()),
        }
    }

    #[cfg(feature = "alloc")]
    pub(super) fn from_index(
        generation: NonZeroU64,
        historical_peer: Option<ShortHash>,
        room: &'index IndexedRoom,
    ) -> Self {
        Self {
            source: HistorySource::Indexed { room, page: None },
            page_revision: Some(room.revision),
            width: room.rows.len(),
            generation,
            coordinates: room.revision,
            historical_peer,
            room_key: room.key,
            room_position: (room.at.index, room.at.generation),
            sequence: room.sequence,
        }
    }

    fn checkpoint(self) -> Option<Checkpoint<'archive, 'index>> {
        match self.source {
            HistorySource::Borrowed(checkpoint) => Some(checkpoint),
            #[cfg(feature = "alloc")]
            HistorySource::Indexed { .. } => None,
        }
    }

    fn working_len(self) -> usize {
        self.checkpoint()
            .map_or(0, |checkpoint| checkpoint.offsets.len())
    }

    pub(crate) fn detached_len(self) -> usize {
        self.width - self.working_len()
    }

    fn borrowed_pages(self) -> &'index [CommittedGraphPage<'archive, 'index>] {
        self.checkpoint()
            .map_or(&[], |checkpoint| checkpoint.detached)
    }

    pub(crate) fn epochs(&self) -> super::ArchivedEpochs<'_> {
        match self.source {
            HistorySource::Borrowed(checkpoint) => super::ArchivedEpochs::Pages {
                key: &self.room_key,
                pages: checkpoint.detached,
            },
            #[cfg(feature = "alloc")]
            HistorySource::Indexed { room, .. } => super::ArchivedEpochs::Index(room),
        }
    }

    pub(crate) fn sessions(&self) -> super::ArchivedSessions<'_> {
        match self.source {
            HistorySource::Borrowed(checkpoint) => super::ArchivedSessions::Pages {
                key: &self.room_key,
                pages: checkpoint.detached,
            },
            #[cfg(feature = "alloc")]
            HistorySource::Indexed { room, .. } => super::ArchivedSessions::Index(room),
        }
    }

    /// Locate the exact selected page for a detached original. A tombstone
    /// has no location. Selection and delivery rights are checked separately.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub fn detached_original_location(self, hash: &Hash) -> Option<GraphOriginal> {
        match self.source {
            HistorySource::Indexed { room, .. } => room.original(hash),
            HistorySource::Borrowed(_) => None,
        }
    }

    /// Lend the verified bytes of a single selected object to an indexed room
    /// view. The owner checks that the exact object is still selected before
    /// lending it, and the current room and source authorize use separately.
    ///
    /// # Errors
    /// Rejects a replaced page, removed original or incorrect room incarnation.
    #[cfg(feature = "alloc")]
    pub fn with_indexed_page(
        mut self,
        original: GraphOriginal,
        page: CommittedGraphPage<'archive, 'index>,
    ) -> Result<Self, Error> {
        let HistorySource::Indexed { room, .. } = self.source else {
            return Err(Fault::InvalidInput.into());
        };
        if room.original(original.hash()) != Some(original)
            || *page.identity() != original.page()
            || page.room_position() != self.room_position
            || page.accepted_through() > self.sequence
        {
            return Err(Fault::StaleGeneration.into());
        }
        self.source = HistorySource::Indexed {
            room,
            page: Some(page),
        };
        Ok(self)
    }

    /// Authenticated producer layout from the selected history, including a
    /// tombstone. Relay padding belongs to the current transport separately.
    ///
    /// # Errors
    /// Refuses an inconsistent borrowed page.
    pub fn detached_layout(
        &self,
        hash: &Hash,
    ) -> Result<Option<(wire::envelope::Kind, OriginalLayout)>, Error> {
        #[cfg(feature = "alloc")]
        if let HistorySource::Indexed { room, .. } = self.source {
            return Ok(room.get(hash).map(|row| (row.kind, row.layout)));
        }
        Ok(self
            .detached_record(hash)?
            .map(|row| (row.kind, row.layout)))
    }

    /// Select one room and index its immutable archived message records. A
    /// single scan reads the existing archive; only the selected room consumes
    /// caller cells. Original frames remain borrowed from the native guard.
    ///
    /// # Errors
    /// Rejects an invalid generation, oversized or malformed archive, and a
    /// selected room with more records than the supplied index can hold.
    pub fn from_committed(
        store: &'archive impl CommittedArchive,
        limits: Limits,
        maximum: usize,
        room: &Hash,
        index: &'index mut [ArchiveHistoryCell],
    ) -> Result<Option<Self>, Error> {
        let archive = store.expose_committed();
        let generation = NonZeroU64::new(store.generation()).ok_or(Fault::InvalidInput)?;
        if archive.len() > maximum || u32::try_from(archive.len()).is_err() {
            return Err(Fault::Capacity.into());
        }
        let mut r = Decoder::new(archive);
        let (peer, signers) = read_header(&mut r, limits)?;
        let _contact_generation = r.u64()?;
        let contacts = r.size(limits.contacts)?;
        for _ in 0..contacts {
            ContactRecord::read(&mut r, limits, 0)?;
        }
        let rooms = r.size(limits.rooms)?;
        if peer.is_none() && (contacts != 0 || rooms != 0 || !signers.is_empty()) {
            return Err(Fault::Malformed.into());
        }
        let mut found = None;
        for _ in 0..rooms {
            let record = RoomRecord::read(&mut r, limits)?;
            for _ in 0..r.size(limits.sessions_per_room)? {
                SessionRecord::read(&mut r, limits, &record)?;
            }
            let count = r.size(limits.messages_per_room)?;
            if record.key == *room {
                if found.is_some() {
                    return Err(Fault::Conflict.into());
                }
                let offsets = index.get_mut(..count).ok_or(Fault::Capacity)?;
                for cell in offsets.iter_mut() {
                    cell.read_row(&mut r, limits, record.sequence, record.at)?;
                }
                sort_unique(archive, offsets, sequence_at)?;
                sort_unique(archive, offsets, hash_at)?;
                found = Some((count, record.sequence, record.at));
            } else {
                for _ in 0..count {
                    MessageRecord::read(&mut r, limits, record.sequence)?;
                }
            }
            skip_room_tail(&mut r, limits)?;
        }
        r.end()?;
        Ok(found.map(|(count, sequence, at)| Self {
            source: HistorySource::Borrowed(Checkpoint {
                archive,
                offsets: &index[..count],
                detached: &[],
                limits,
            }),
            page_revision: None,
            width: count,
            generation,
            coordinates: generation,
            historical_peer: peer,
            room_key: *room,
            room_position: (at.index, at.generation),
            sequence,
        }))
    }

    /// Extend the exact working checkpoint with pages from its committed
    /// directory. The native owner supplies pages in stable directory order
    /// and changes `coordinates` whenever previously accepted indexes may
    /// move. An added or replaced page has an emission above every page in
    /// the previous directory. A live directory does not remove pages. Empty
    /// working history is valid; working room metadata still binds the pages
    /// to the actual room generation and acceptance cursor.
    ///
    /// # Errors
    /// Refuses foreign pages, pages past the working room's acceptance cursor,
    /// replacing attached pages, duplicate page identities, and repeated hashes
    /// or acceptance sequences across the selected working and detached rows.
    pub fn with_detached_pages(
        mut self,
        namespace: &[u8; 16],
        coordinates: NonZeroU64,
        pages: &'index [CommittedGraphPage<'archive, 'index>],
    ) -> Result<Self, Error> {
        let mut checkpoint = self.checkpoint().ok_or(Fault::Conflict)?;
        if !checkpoint.detached.is_empty() {
            return Err(Fault::Conflict.into());
        }
        let mut width = self.width;
        let mut page_revision = None;
        for (index, page) in pages.iter().enumerate() {
            let id = page.identity();
            if id.namespace() != namespace
                || id.room() != &self.room_key
                || page.room_position() != self.room_position
                || page.accepted_through() > self.sequence
            {
                return Err(Fault::StaleGeneration.into());
            }
            let earlier = &pages[..index];
            for old in earlier {
                if old.identity() == id {
                    return Err(Fault::Conflict.into());
                }
                page.check_disjoint_sessions(old)?;
            }
            width = width.checked_add(page.len()).ok_or(Fault::Overflow)?;
            page_revision = page_revision.max(Some(id.emission()));
            for (hash, sequence) in page.index_keys() {
                if find_offset(checkpoint.archive, checkpoint.offsets, hash).is_some()
                    || checkpoint
                        .offsets
                        .iter()
                        .any(|offset| sequence_at(checkpoint.archive, *offset) == sequence)
                    || earlier.iter().any(|old| old.contains_key(hash, sequence))
                {
                    return Err(Fault::Conflict.into());
                }
            }
        }
        checkpoint.detached = pages;
        self.source = HistorySource::Borrowed(checkpoint);
        self.page_revision = page_revision;
        self.width = width;
        self.coordinates = coordinates;
        Ok(self)
    }

    /// The native checkpoint's generation. This is diagnostic; callers use
    /// the original storage receipt to select the exact committed image.
    #[must_use]
    pub const fn generation(self) -> NonZeroU64 {
        self.generation
    }

    /// Read the acceptance sequence of an exact message in this checkpoint.
    /// A deleted original keeps its sequence; a row still awaiting publication
    /// has no entry in this view.
    ///
    /// # Errors
    /// Refuses an inconsistent index or a malformed sequence in the image.
    pub fn sequence_for(self, hash: &Hash) -> Result<Option<CommittedGraphSequence>, Error> {
        self.find(hash)
            .map(|index| {
                let sequence =
                    NonZeroU64::new(self.graph_facts(index)?.sequence).ok_or(Fault::Malformed)?;
                Ok(CommittedGraphSequence(sequence))
            })
            .transpose()
    }

    pub(crate) fn detached_parent(&self, hash: &Hash) -> Result<Option<DetachedParent>, Error> {
        #[cfg(feature = "alloc")]
        if let HistorySource::Indexed { room, .. } = self.source {
            return Ok(room.get(hash).map(|row| DetachedParent {
                complete: true,
                epoch: row.epoch_link(),
            }));
        }
        Ok(self.detached_record(hash)?.map(|row| DetachedParent {
            complete: row.complete,
            epoch: DetachedEpoch::from_row(row.kind, row.epoch, row.parents[0]),
        }))
    }

    pub(crate) const fn detached_history(&self) -> DetachedHistory<'_, 'archive, 'index> {
        // Routine working writes do not move a page. Restarting a walk on
        // every checkpoint could starve it across bounded service turns.
        DetachedHistory { room: self }
    }

    pub(crate) fn detached_sequence(&self, hash: &Hash) -> Result<Option<u64>, Error> {
        #[cfg(feature = "alloc")]
        if let HistorySource::Indexed { room, .. } = self.source {
            return Ok(room.get(hash).map(|row| row.sequence.get()));
        }
        Ok(self.detached_record(hash)?.map(|row| row.sequence))
    }

    /// The earliest admitted detached DELETE timer from the selected pages.
    /// The native owner combines this with the room's working deadline.
    #[must_use]
    pub fn next_detached_deletion(&self) -> Option<u64> {
        #[cfg(feature = "alloc")]
        if let HistorySource::Indexed { room, .. } = self.source {
            return room.next_deletion();
        }
        self.borrowed_pages()
            .iter()
            .filter_map(CommittedGraphPage::next_deletion)
            .min()
    }

    /// Plan expiry of at most one elapsed timer from the selected pages. This
    /// reuses the committed DELETE cause without granting membership or replaying
    /// the original semantic handler. The owner pins the exact page receipt.
    ///
    /// # Errors
    /// Refuses an inconsistent committed page or invalid timer row.
    pub fn expire_detached_deletion(&self, now: u64) -> Result<Option<DetachedDeletion>, Error> {
        #[cfg(feature = "alloc")]
        if let HistorySource::Indexed { room, .. } = self.source {
            return room.expire_deletion(now);
        }
        let earliest = self
            .borrowed_pages()
            .iter()
            .filter_map(|page| page.next_deletion().map(|at| (at, page)))
            .min_by_key(|(at, _)| *at);
        match earliest {
            Some((_, page)) => page.expire_deletion(now),
            None => Ok(None),
        }
    }

    /// Prepare one authorized replacement from its original selected page.
    /// The current native receipt still controls publication and the caller
    /// cannot use a different page carrying the same message hash.
    ///
    /// # Errors
    /// Refuses a stale mutation, an invalid destination, or insufficient output.
    pub fn prepare_detached_deletion<'output>(
        &self,
        deletion: &DetachedDeletion,
        destination: GraphPageIdentity,
        output: &'output mut [u8],
    ) -> Result<PreparedGraphPageRef<'output>, Error> {
        #[cfg(feature = "alloc")]
        if let HistorySource::Indexed { page, .. } = self.source {
            return deletion.prepare_into(&page.ok_or(Fault::NotReady)?, destination, output);
        }
        let page = self
            .borrowed_pages()
            .iter()
            .find(|page| *page.identity() == deletion.page())
            .ok_or(Fault::StaleGeneration)?;
        deletion.prepare_into(page, destination, output)
    }

    /// The original signer of an exact detached row, including member
    /// tombstones. This lends no live source or session authority.
    pub(crate) fn detached_signer(
        &self,
        hash: &Hash,
    ) -> Result<Option<(wire::envelope::Kind, OriginalSigner)>, Error> {
        #[cfg(feature = "alloc")]
        if let HistorySource::Indexed { room, .. } = self.source {
            return Ok(room.get(hash).map(|row| (row.kind, row.signer)));
        }
        self.detached_record(hash)?
            .map(|row| {
                let signer = DetachedKind::of(row.kind)
                    .ok_or(Fault::Malformed)?
                    .signer(row.auth())?;
                row.layout.check_signer(row.public, row.peer)?;
                Ok((row.kind, signer))
            })
            .transpose()
    }

    fn detached_record(&self, hash: &Hash) -> Result<Option<MessageRecord<'archive>>, Error> {
        #[cfg(feature = "alloc")]
        if let HistorySource::Indexed { room, .. } = self.source {
            return room.locate(hash).map(|at| self.record(at)).transpose();
        }
        self.find_detached(hash)
            .map(|located| {
                let row = located.record()?;
                if row.hash != *hash {
                    return Err(Fault::Conflict.into());
                }
                Ok(row)
            })
            .transpose()
    }

    fn find_detached(&self, hash: &Hash) -> Option<DetachedRow<'_, 'archive, 'index>> {
        let mut start = 0;
        for page in self.borrowed_pages() {
            if let Some(row) = page.position(hash) {
                return Some(DetachedRow { page, row, start });
            }
            start += page.len();
        }
        None
    }

    // A found target is already deleted or has its authorized mutation
    // staged in the caller's original transaction slot.
    pub(crate) fn stage_detached_deletion(
        &self,
        hash: &Hash,
        session: &SessionRow,
        deadline: u64,
        cause: Hash,
        now: u64,
        stage: impl FnOnce(DetachedDeletion) -> Result<(), Error>,
    ) -> Result<bool, Error> {
        #[cfg(feature = "alloc")]
        if let HistorySource::Indexed { room, .. } = self.source {
            let Some(row) = room.get(hash) else {
                return Ok(false);
            };
            if let Some(mutation) = room.plan_deletion(row, session, deadline, cause, now)? {
                stage(mutation)?;
            }
            return Ok(true);
        }
        let Some(row) = self.find_detached(hash) else {
            return Ok(false);
        };
        if let Some(mutation) = row
            .page
            .plan_deletion(row.row, session, deadline, cause, now)?
        {
            stage(mutation)?;
        }
        Ok(true)
    }

    /// Lend the original for an authorized leaf from this same history view.
    /// A traversal coordinate is never an independent storage capability.
    pub(crate) fn original(
        self,
        id: HistoryId,
    ) -> Result<Option<crate::graph::CommittedServiceOriginal<'archive>>, Error> {
        if id != HistoryId::new(id.index(), self.coordinates) {
            return Err(Fault::StaleGeneration.into());
        }
        let row = self.record(id.index())?;
        Ok(self.original_from(&row))
    }

    pub(crate) fn local_original(
        self,
        hash: &Hash,
    ) -> Result<Option<ArchivedLocalOriginal<'archive>>, Error> {
        let row = self.record(self.find(hash).ok_or(Fault::NotFound)?)?;
        self.local_original_from(&row)
    }

    pub(crate) fn detached_local_original(
        self,
        hash: &Hash,
    ) -> Result<Option<ArchivedLocalOriginal<'archive>>, Error> {
        match self.detached_record(hash)? {
            Some(row) => self.local_original_from(&row),
            None => Ok(None),
        }
    }

    /// Select one committed original in acceptance order, independent of row
    /// placement. The caller checks delivery rights and request provenance.
    pub(crate) fn next_applied_original(
        self,
        after: u64,
        through: u64,
        mut select: impl FnMut(&ArchivedLocalOriginal<'archive>) -> Result<bool, Error>,
    ) -> Result<Option<ArchivedLocalOriginal<'archive>>, Error> {
        if after >= through {
            return Ok(None);
        }
        let checkpoint = self.checkpoint().ok_or(Fault::NotReady)?;
        let working = (0..checkpoint.offsets.len()).map(|index| self.record(index));
        let detached = self
            .borrowed_pages()
            .iter()
            .flat_map(|page| (0..page.len()).map(move |index| page.record(index)));
        let mut next: Option<ArchivedLocalOriginal<'archive>> = None;
        for row in working.chain(detached) {
            let row = row?;
            if after < row.sequence
                && row.sequence <= through
                && next
                    .as_ref()
                    .is_none_or(|item| row.sequence < item.sequence.get())
                && !matches!(row.phase, MessagePhase::Deleted | MessagePhase::Rejected)
                && row.semantic_applied
                && !crate::graph::discourse_kind(row.kind)
                && let Some(original) = self.local_original_from(&row)?
                && select(&original)?
            {
                next = Some(original);
            }
        }
        Ok(next)
    }

    fn local_original_from(
        self,
        row: &MessageRecord<'archive>,
    ) -> Result<Option<ArchivedLocalOriginal<'archive>>, Error> {
        let Some(original) = self.original_from(row) else {
            return Ok(None);
        };
        if crate::graph::discourse_kind(row.kind) {
            return Err(Fault::Malformed.into());
        }
        Ok(Some(ArchivedLocalOriginal {
            original,
            auth: row.auth(),
            position: row.at,
            provenance: row.provenance,
            epoch: row.epoch,
            sequence: NonZeroU64::new(row.sequence).ok_or(Fault::Malformed)?,
            semantic_applied: row.semantic_applied,
            requested: row.requested,
        }))
    }

    pub(crate) fn retained_original(
        self,
        range: ArchiveOriginalRange,
    ) -> Result<&'archive [u8], Error> {
        let checkpoint = self.checkpoint().ok_or(Fault::NotReady)?;
        let bytes = range.in_image(checkpoint.archive)?;
        range.verify(bytes)?;
        Ok(bytes)
    }

    fn original_from(
        self,
        row: &MessageRecord<'archive>,
    ) -> Option<crate::graph::CommittedServiceOriginal<'archive>> {
        if row.phase == MessagePhase::Rejected {
            return None;
        }
        row.frame
            .map(|(_, bytes)| crate::graph::CommittedServiceOriginal {
                hash: row.hash,
                kind: row.kind,
                layout: row.layout,
                padding: row.padding,
                bytes,
                generation: self.generation,
            })
    }

    fn find(self, hash: &Hash) -> Option<usize> {
        let working = self
            .checkpoint()
            .and_then(|checkpoint| find_offset(checkpoint.archive, checkpoint.offsets, hash));
        working.or_else(|| {
            self.find_detached_position(hash)
                .map(|at| self.working_len() + at)
        })
    }

    fn find_detached_position(&self, hash: &Hash) -> Option<usize> {
        #[cfg(feature = "alloc")]
        if let HistorySource::Indexed { room, .. } = self.source {
            return room.locate(hash);
        }
        self.find_detached(hash).map(|row| row.coordinate())
    }

    fn record(self, index: usize) -> Result<MessageRecord<'archive>, Error> {
        #[cfg(feature = "alloc")]
        if let HistorySource::Indexed { room, page } = self.source {
            let expected = room.rows.get(index).ok_or(Fault::Conflict)?;
            let page = page
                .filter(|page| *page.identity() == room.page(expected))
                .ok_or(Fault::NotReady)?;
            let at = page
                .position(&expected.hash)
                .ok_or(Fault::StaleGeneration)?;
            let record = page.record(at)?;
            if record.sequence != expected.sequence.get()
                || record.phase != expected.phase
                || record.layout != expected.layout
            {
                return Err(Fault::StaleGeneration.into());
            }
            return Ok(record);
        }
        let checkpoint = self.checkpoint().ok_or(Fault::NotReady)?;
        if let Some(offset) = checkpoint.offsets.get(index) {
            let mut decoder = Decoder::at(checkpoint.archive, offset.row as usize);
            return MessageRecord::read(&mut decoder, checkpoint.limits, self.sequence);
        }
        self.detached_at(index - checkpoint.offsets.len())
    }

    fn graph_facts(self, index: usize) -> Result<AcceptedFacts, Error> {
        #[cfg(feature = "alloc")]
        if let HistorySource::Indexed { room, .. } = self.source {
            return Ok(room.rows.get(index).ok_or(Fault::Conflict)?.facts());
        }
        Ok(self.record(index)?.graph_facts())
    }

    fn detached_at(&self, mut at: usize) -> Result<MessageRecord<'archive>, Error> {
        for page in self.borrowed_pages() {
            if at < page.len() {
                return page.record(at);
            }
            at -= page.len();
        }
        Err(Fault::Conflict.into())
    }

    /// Whether a strictly earlier finalized vertex is reachable from the
    /// child via finalized records. A deleted payload still supplies its
    /// retained parents. A missing or unfinished vertex cannot prove a path.
    ///
    /// # Errors
    /// Refuses an insufficient traversal workspace or malformed metadata.
    pub fn is_ancestor(
        self,
        ancestor: &Hash,
        child: &Hash,
        workspace: &mut HistoryWorkspace<'_>,
    ) -> Result<bool, Error> {
        if ancestor == child {
            return Ok(false);
        }
        let Some(root) = self.find(child) else {
            return Ok(false);
        };
        let mut walk = workspace.start_history(self, HistoryId::new(root, self.coordinates))?;
        while let Some((_, HistoryEntry::Accepted(facts))) = walk.pop()? {
            if !facts.complete
                || !facts.semantic_applied
                || !facts.epoch_indexed
                || !matches!(facts.phase, MessagePhase::Applied | MessagePhase::Deleted)
            {
                continue;
            }
            if facts.hash == *ancestor {
                return Ok(true);
            }
            for parent in &facts.parents {
                if let Some(id) = walk.locate(parent)? {
                    walk.schedule(id)?;
                }
            }
        }
        Ok(false)
    }
}

impl<const ROOMS: usize> Core<'_, ROOMS> {
    /// Use detached graph facts across a local identity change. The native
    /// caller must still pin the exact committed root, and live operations
    /// establish their own authority independently.
    pub(crate) fn check_working_history(
        &self,
        at: Slot,
        history: &CommittedRoomHistory<'_, '_>,
    ) -> Result<(), Error> {
        let room = self.rooms.get(at)?;
        if history.room_key != room.key
            || !history
                .historical_peer
                .is_some_and(|peer| self.is_own_signer(&peer))
        {
            return Err(Error::Permission);
        }
        if history.room_position != (at.index, at.generation) || history.sequence > room.sequence {
            return Err(Fault::StaleGeneration.into());
        }
        Ok(())
    }

    /// A borrowed checkpoint may lend the working originals and therefore
    /// must describe the current cut. An indexed detached directory supplies
    /// only older, already settled rows while the working graph advances.
    pub(crate) fn check_service_history(
        &self,
        at: Slot,
        history: Option<CommittedRoomHistory<'_, '_>>,
    ) -> Result<(), Error> {
        let Some(history) = history else {
            return Ok(());
        };
        #[cfg(feature = "alloc")]
        if matches!(history.source, HistorySource::Indexed { .. }) {
            return self.check_working_history(at, &history);
        }
        let room = self.rooms.get(at)?;
        if history.room_key != room.key || history.historical_peer != self.local_peer {
            return Err(Error::Permission);
        }
        if history.room_position != (at.index, at.generation) || history.sequence != room.sequence {
            return Err(Fault::StaleGeneration.into());
        }
        Ok(())
    }
}

impl HistoryRead for CommittedRoomHistory<'_, '_> {
    fn limit(&self) -> usize {
        self.width
    }

    fn coordinate_revision(&self) -> Option<NonZeroU64> {
        Some(self.coordinates)
    }

    fn locate(&mut self, hash: &Hash) -> Result<Option<HistoryId>, Error> {
        Ok(self
            .find(hash)
            .map(|index| HistoryId::new(index, self.coordinates)))
    }

    fn read(&mut self, index: usize) -> Result<(HistoryId, HistoryEntry), Error> {
        Ok((
            HistoryId::new(index, self.coordinates),
            HistoryEntry::Accepted(self.graph_facts(index)?),
        ))
    }
}

impl HistoryRead for DetachedHistory<'_, '_, '_> {
    fn limit(&self) -> usize {
        self.room.detached_len()
    }

    fn coordinate_revision(&self) -> Option<NonZeroU64> {
        self.room.page_revision
    }

    fn locate(&mut self, hash: &Hash) -> Result<Option<HistoryId>, Error> {
        Ok(self
            .room
            .find_detached_position(hash)
            .zip(self.room.page_revision)
            .map(|(index, generation)| HistoryId::new(index, generation)))
    }

    fn read(&mut self, index: usize) -> Result<(HistoryId, HistoryEntry), Error> {
        Ok((
            HistoryId::new(index, self.room.page_revision.ok_or(Fault::Conflict)?),
            HistoryEntry::Accepted(self.room.graph_facts(self.room.working_len() + index)?),
        ))
    }
}

fn find_offset(archive: &[u8], offsets: &[ArchiveHistoryCell], hash: &[u8]) -> Option<usize> {
    offsets
        .binary_search_by(|offset| hash_at(archive, *offset).cmp(hash))
        .ok()
}

pub(super) fn sort_unique<'archive>(
    archive: &'archive [u8],
    offsets: &mut [ArchiveHistoryCell],
    key: impl Fn(&'archive [u8], ArchiveHistoryCell) -> &'archive [u8],
) -> Result<(), Error> {
    offsets.sort_unstable_by(|a, b| key(archive, *a).cmp(key(archive, *b)));
    if offsets
        .windows(2)
        .any(|pair| key(archive, pair[0]) == key(archive, pair[1]))
    {
        return Err(Fault::Conflict.into());
    }
    Ok(())
}

pub(super) fn hash_at(archive: &[u8], offset: ArchiveHistoryCell) -> &[u8] {
    // The decoder checked the row before the private index became visible.
    // The message hash follows its encoded slot (index and generation).
    let start = offset.row as usize + 2 * core::mem::size_of::<u64>();
    &archive[start..start + core::mem::size_of::<Hash>()]
}

pub(super) fn sequence_at(archive: &[u8], offset: ArchiveHistoryCell) -> &[u8] {
    let start = offset.sequence as usize;
    &archive[start..start + core::mem::size_of::<u64>()]
}

fn skip_room_tail(r: &mut Decoder<'_>, limits: Limits) -> Result<(), Error> {
    const HASH_BYTES: usize = core::mem::size_of::<Hash>();
    let frontier = r.size(limits.messages_per_room)?;
    r.raw(frontier.checked_mul(HASH_BYTES).ok_or(Fault::Overflow)?)?;
    let aliases = alias_count(r, limits)?;
    r.raw(aliases.checked_mul(2 * HASH_BYTES).ok_or(Fault::Overflow)?)?;
    for _ in 0..r.size(limits.epochs_per_room)? {
        let record = EpochRecord::read(r, limits)?;
        for _ in 0..record.members {
            r.contact()?;
        }
        record.finish(r)?;
    }
    no_subscriptions(r, limits)?;
    for _ in 0..r.size(limits.sources_per_room)? {
        let _ = read_peer(r)?;
    }
    Ok(())
}
