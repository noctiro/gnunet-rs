//! Logical coordinates and access to resident and committed history.

#[cfg(feature = "alloc")]
mod decryption;
mod resident;
mod retained;
#[cfg(feature = "alloc")]
pub(crate) use decryption::DecryptionQueue;

use crate::{
    Brand, Error, Hash, MessagePhase, MessageRef, Slot, Source,
    state::{FrameStore, Node, RoomRow},
    wire::envelope::Kind,
};
use core::num::NonZeroU64;
use gnunet_types::Error as Fault;
pub(crate) use resident::{Frontier, PendingDiscourses, RoomHistory, WorkState};
pub use resident::{HistoryMaintenanceCell, HistoryNodeCell, RoomHistoryStorage};
pub use retained::{RetainedCursor, RetainedId, RetainedPosition};

/// A vertex coordinate in one immutable room history revision. Only its
/// reader may resolve it to a working slot or a committed record.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct HistoryId {
    index: usize,
    generation: NonZeroU64,
}

impl HistoryId {
    pub(crate) const fn new(index: usize, generation: NonZeroU64) -> Self {
        Self { index, generation }
    }

    pub(crate) const fn index(self) -> usize {
        self.index
    }

    const fn with_index(self, index: usize) -> Self {
        Self { index, ..self }
    }

    fn from_resident(slot: Slot) -> Result<Self, Error> {
        let generation = NonZeroU64::new(slot.generation).ok_or(Fault::Conflict)?;
        Ok(Self::new(slot.index, generation))
    }

    const fn resident(self) -> Slot {
        Slot {
            index: self.index,
            generation: self.generation.get(),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) enum HistoryEntry {
    Pending(Hash),
    Accepted(AcceptedFacts),
}

/// Authenticated graph facts, without a work slot or access to original bytes.
#[derive(Clone, Copy)]
pub(crate) struct AcceptedFacts {
    pub hash: Hash,
    pub parents: [Hash; 2],
    pub phase: MessagePhase,
    pub kind: Kind,
    pub sequence: u64,
    pub complete: bool,
    pub semantic_applied: bool,
    pub epoch_indexed: bool,
    pub has_original: bool,
}

/// The backed prefix and the detached suffix of one logical history. The
/// detached coordinates begin after the entire reserved resident range.
#[derive(Clone, Copy)]
pub(crate) struct HistoryLayout {
    resident_slots: usize,
    detached_start: usize,
    detached_slots: usize,
}

impl HistoryLayout {
    pub(crate) const fn limit(self) -> usize {
        self.detached_start + self.detached_slots
    }

    pub(crate) const fn widths(self) -> (usize, usize) {
        (self.resident_slots, self.detached_slots)
    }

    pub(crate) fn compact_offset(self, index: usize, prefix: usize) -> Option<usize> {
        if index < self.resident_slots {
            Some(index)
        } else if (self.detached_start..self.limit()).contains(&index) {
            prefix.checked_add(index - self.detached_start)
        } else {
            None
        }
    }

    pub(crate) fn logical_index(self, offset: usize) -> Option<usize> {
        if offset < self.resident_slots {
            Some(offset)
        } else {
            let offset = offset - self.resident_slots;
            (offset < self.detached_slots).then(|| self.detached_start + offset)
        }
    }
}

/// One immutable and integrity-checked room directory, whether supplied by
/// resident state or a committed image. Reading may use caller-owned scratch
/// or native I/O, but must not change the selected revision during a walk.
pub(crate) trait HistoryRead {
    /// Exclusive upper bound on logical indices in this revision.
    fn limit(&self) -> usize;
    /// Allocation geometry for a walk over the same logical coordinates.
    fn layout(&self) -> HistoryLayout {
        let limit = self.limit();
        HistoryLayout {
            resident_slots: limit,
            detached_start: limit,
            detached_slots: 0,
        }
    }
    /// Version of the index mapping for resumable walks. `None` means
    /// accepted positions cannot be moved or reused during the room lifetime.
    /// A mutable directory changes its version before any accepted index can
    /// be reassigned, including promotion from a working slot to a page.
    fn coordinate_revision(&self) -> Option<NonZeroU64>;
    fn locate(&mut self, hash: &Hash) -> Result<Option<HistoryId>, Error>;
    /// Resolve an index previously returned by `locate`. Facts and identity
    /// are returned together, so committed metadata only needs one fetch.
    fn read(&mut self, index: usize) -> Result<(HistoryId, HistoryEntry), Error>;

    fn get(&mut self, hash: &Hash) -> Result<Option<(HistoryId, HistoryEntry)>, Error> {
        let Some(id) = self.locate(hash)? else {
            return Ok(None);
        };
        let (resolved, entry) = self.read(id.index())?;
        if id != resolved {
            return Err(Fault::StaleGeneration.into());
        }
        let actual = match &entry {
            HistoryEntry::Pending(hash) => hash,
            HistoryEntry::Accepted(facts) => &facts.hash,
        };
        if actual != hash {
            return Err(Fault::Conflict.into());
        }
        Ok(Some((id, entry)))
    }
}

/// ID relative to its original reader, before composing graph coordinates.
pub(crate) enum HistoryLocation {
    Resident(HistoryId),
    Committed(HistoryId),
}

/// Read current room observations first and consult the exact committed room
/// only on a miss. A resident tombstone or pending observation also shadows
/// its historical twin. The two index ranges cannot share workspace marks.
#[derive(Clone, Copy)]
pub(crate) struct LayeredHistory<L, C> {
    resident: L,
    committed: Option<C>,
    resident_width: usize,
    width: usize,
}

impl<L: HistoryRead, C: HistoryRead> LayeredHistory<L, C> {
    pub(crate) fn new(resident: L, committed: Option<C>) -> Result<Self, Error> {
        // The committed directory owns relocation for the combined view.
        // The resident reader cannot independently renumber its indices.
        if resident.coordinate_revision().is_some() {
            return Err(Fault::InvalidInput.into());
        }
        let resident_width = resident.limit();
        let width = resident_width
            .checked_add(committed.as_ref().map_or(0, HistoryRead::limit))
            .ok_or(Fault::Overflow)?;
        Ok(Self {
            resident,
            committed,
            resident_width,
            width,
        })
    }

    pub(crate) fn location(&self, id: HistoryId) -> Result<HistoryLocation, Error> {
        if id.index() >= self.width {
            return Err(Fault::Conflict.into());
        }
        Ok(match id.index().checked_sub(self.resident_width) {
            None => HistoryLocation::Resident(id),
            Some(index) => HistoryLocation::Committed(id.with_index(index)),
        })
    }

    fn rebase(&self, id: HistoryId) -> Result<HistoryId, Error> {
        let index = self
            .resident_width
            .checked_add(id.index())
            .filter(|index| *index < self.width)
            .ok_or(Fault::Conflict)?;
        Ok(id.with_index(index))
    }
}

impl<L: HistoryRead, C: HistoryRead> HistoryRead for LayeredHistory<L, C> {
    fn limit(&self) -> usize {
        self.width
    }

    fn layout(&self) -> HistoryLayout {
        HistoryLayout {
            resident_slots: self.resident.layout().resident_slots,
            detached_start: self.resident_width,
            detached_slots: self.width - self.resident_width,
        }
    }

    fn coordinate_revision(&self) -> Option<NonZeroU64> {
        self.committed
            .as_ref()
            .and_then(HistoryRead::coordinate_revision)
    }

    fn locate(&mut self, hash: &Hash) -> Result<Option<HistoryId>, Error> {
        if let Some(id) = self.resident.locate(hash)? {
            if id.index() >= self.resident_width {
                return Err(Fault::Conflict.into());
            }
            return Ok(Some(id));
        }
        let Some(committed) = &mut self.committed else {
            return Ok(None);
        };
        committed
            .locate(hash)?
            .map(|id| self.rebase(id))
            .transpose()
    }

    fn read(&mut self, index: usize) -> Result<(HistoryId, HistoryEntry), Error> {
        if index >= self.width {
            return Err(Fault::Conflict.into());
        }
        let (id, entry) = if let Some(at) = index.checked_sub(self.resident_width) {
            let (id, entry) = self.committed.as_mut().ok_or(Fault::Conflict)?.read(at)?;
            (self.rebase(id)?, entry)
        } else {
            self.resident.read(index)?
        };
        if id.index() != index {
            return Err(Fault::Conflict.into());
        }
        Ok((id, entry))
    }
}

/// Immutable directory of working records without a borrow of unrelated
/// room state. Bounded graph work can hold this directory and its separate
/// cursor at the same time.
#[derive(Clone, Copy)]
pub(crate) struct HistorySnapshot<'room, 'id> {
    history: &'room RoomHistory<'id>,
}

impl<'room, 'id> HistorySnapshot<'room, 'id> {
    pub(crate) const fn new(history: &'room RoomHistory<'id>) -> Self {
        Self { history }
    }

    fn id_at(self, index: usize) -> Result<HistoryId, Error> {
        let slot = self.history.slot_at(index).ok_or(Fault::Conflict)?;
        HistoryId::from_resident(slot)
    }

    fn entry(self, id: HistoryId) -> Result<HistoryEntry, Error> {
        let node = self.history.get(id.resident())?;
        if node.auth.is_none() {
            return Ok(HistoryEntry::Pending(node.hash));
        }
        Ok(HistoryEntry::Accepted(AcceptedFacts {
            hash: node.hash,
            parents: node.parents,
            phase: node.phase,
            kind: node.kind,
            sequence: node.sequence,
            complete: node.complete,
            semantic_applied: node.semantic_applied,
            epoch_indexed: node.epoch_indexed,
            has_original: node.has_original(),
        }))
    }
}

impl HistoryRead for HistorySnapshot<'_, '_> {
    fn limit(&self) -> usize {
        self.history.logical_limit()
    }

    fn layout(&self) -> HistoryLayout {
        let limit = self.limit();
        HistoryLayout {
            resident_slots: self.history.backed_slots(),
            detached_start: limit,
            detached_slots: 0,
        }
    }

    fn coordinate_revision(&self) -> Option<NonZeroU64> {
        None
    }

    fn locate(&mut self, hash: &Hash) -> Result<Option<HistoryId>, Error> {
        self.history
            .find(hash)
            .map(HistoryId::from_resident)
            .transpose()
    }

    fn read(&mut self, index: usize) -> Result<(HistoryId, HistoryEntry), Error> {
        let id = self.id_at(index)?;
        Ok((id, self.entry(id)?))
    }
}

pub(crate) struct UnverifiedInputs<'room, 'id> {
    room: &'room mut RoomRow<'id>,
    source: Source<'id>,
    charge: usize,
}

impl<'id> RoomRow<'id> {
    pub(crate) const fn history_snapshot(&self) -> HistorySnapshot<'_, 'id> {
        HistorySnapshot::new(&self.history)
    }

    /// Adapt a selected working coordinate after applying history rights.
    pub(crate) fn history_message<'room>(
        &'room self,
        id: HistoryId,
        frames: &'room FrameStore<'id>,
        brand: Brand<'id>,
    ) -> Result<MessageRef<'room, 'id>, Error> {
        let node = self.history.get(id.resident())?;
        if node.auth.is_none() {
            return Err(Fault::NotReady.into());
        }
        MessageRef::new(node, self, frames, brand)
    }

    /// Check frame custody and the absence of published graph facts before
    /// clearing observations and returning unused history slots.
    pub(crate) fn unverified_inputs(
        &mut self,
        source: Source<'id>,
        frames: &FrameStore<'id>,
    ) -> Result<Option<UnverifiedInputs<'_, 'id>>, Error> {
        let mut charge: Option<usize> = None;
        for (_, node) in self.history.iter() {
            if !unverified_from(node, source) {
                continue;
            }
            if node.sequence != 0
                || node.frontier_applied
                || node.semantic_applied
                || node.complete
                || node.phase == MessagePhase::Deleted
            {
                return Err(Fault::Conflict.into());
            }
            node.original(frames)?;
            charge = Some(
                charge
                    .unwrap_or_default()
                    .checked_add(node.payload_bytes())
                    .ok_or(Fault::Overflow)?,
            );
        }
        Ok(charge.map(|charge| UnverifiedInputs {
            room: self,
            source,
            charge,
        }))
    }
}

impl<'id> UnverifiedInputs<'_, 'id> {
    pub(crate) const fn charge(&self) -> usize {
        self.charge
    }

    pub(crate) fn contains(&self, hash: &Hash) -> bool {
        self.room
            .find_node(hash)
            .and_then(|slot| self.room.history.get(slot).ok())
            .is_some_and(|node| unverified_from(node, self.source))
    }

    pub(crate) fn reclaim(self, frames: &mut FrameStore<'id>) -> Result<(), Error> {
        // Compact each list once while every exact generation can still be
        // resolved. Authenticated nodes, including deleted and rejected ones,
        // keep their positions in the graph independently of their source.
        let Self { room, source, .. } = self;
        room.history.remove_matching(
            |_, node| unverified_from(node, source),
            |node| {
                if let Some(frame) = node.frame {
                    frames.remove(frame)?;
                }
                Ok(())
            },
        )
    }
}

fn unverified_from(node: &Node, source: Source<'_>) -> bool {
    node.auth.is_none() && node.origin.live(source.core) == Some(source)
}
