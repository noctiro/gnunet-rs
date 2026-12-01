//! Resumable reads of original coordinates in a retained room.

use super::HistoryId;
use crate::{Core, Error, Hash, MessageRef, Room, Slot, wire::envelope::Kind};
use core::{fmt, num::NonZeroU64};
use gnunet_types::Error as Fault;

/// A bounded walk over the originals that existed at a room's acceptance cut.
/// The cursor carries no read authority and never pins a payload.
#[derive(Clone, Copy, Debug)]
pub struct RetainedCursor<'id> {
    room: Room<'id>,
    next: usize,
    end: usize,
    through: NonZeroU64,
}

/// A read-only coordinate for one generation of a resident original.
/// It never pins bytes or resolves to another original in a reused slot.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct RetainedId<'id> {
    room: Room<'id>,
    slot: Slot,
}

impl fmt::Debug for RetainedId<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RetainedId")
            .field("room", &self.room)
            .field("index", &self.slot.index)
            .field("generation", &self.slot.generation)
            .finish()
    }
}

impl<'id> RetainedId<'id> {
    pub(crate) const fn from_slot(room: Room<'id>, slot: Slot) -> Self {
        Self { room, slot }
    }

    pub(crate) const fn from_resident(room: Room<'id>, id: HistoryId) -> Self {
        Self::from_slot(room, id.resident())
    }

    /// Room generation that owns the original.
    pub const fn room(self) -> Room<'id> {
        self.room
    }

    pub(crate) const fn slot(self) -> Slot {
        self.slot
    }
}

/// The position of an original after an acceptance sequence is assigned.
#[derive(Clone, Copy, Debug)]
pub struct RetainedPosition<'id> {
    original: RetainedId<'id>,
    sequence: NonZeroU64,
}

impl<'id> RetainedPosition<'id> {
    pub(crate) const fn room(self) -> Room<'id> {
        self.original.room
    }

    pub(crate) const fn sequence(self) -> NonZeroU64 {
        self.sequence
    }
}

impl<'id> RetainedCursor<'id> {
    /// Whether this original is in the part of the cut not yet examined.
    /// A new admission in a reused slot does not enter an older cut.
    #[must_use]
    pub fn covers(self, position: RetainedPosition<'id>) -> bool {
        self.room == position.original.room
            && (self.next..self.end).contains(&position.original.slot.index)
            && position.sequence <= self.through
    }
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    /// Capture the backed extent and acceptance watermark of a retained room.
    /// Subsequent admissions do not extend this walk. Removed originals may
    /// disappear while a caller is parked, and no state transition is replayed.
    ///
    /// # Errors
    /// Refuses an invalid room generation.
    pub fn retained_cursor(&self, room: Room<'id>) -> Result<Option<RetainedCursor<'id>>, Error> {
        let row = self.rooms.get(self.check_room(room)?)?;
        let end = row.history.backed_slots();
        Ok(NonZeroU64::new(row.sequence)
            .filter(|_| end != 0)
            .map(|through| RetainedCursor {
                room,
                next: 0,
                end,
                through,
            }))
    }

    /// Examine at most the configured work quantum and return the first
    /// selected original's ID and the successor cursor. A step can return
    /// progress without an original. Keep the supplied cursor if the selected
    /// original could not be admitted by the consumer.
    ///
    /// Selection uses metadata only. It does not resolve original bytes or
    /// check caller attribution or history rights.
    ///
    /// # Errors
    /// Refuses an invalid room generation or inconsistent history slot.
    pub fn step_retained(
        &self,
        mut cursor: RetainedCursor<'id>,
        mut select: impl FnMut(Kind, RetainedId<'id>, &Hash) -> bool,
    ) -> Result<(Option<RetainedCursor<'id>>, Option<RetainedId<'id>>), Error> {
        let row = self.rooms.get(self.check_room(cursor.room)?)?;
        let end = cursor
            .next
            .saturating_add(self.limits.work_per_turn)
            .min(cursor.end);
        let mut found = None;
        while cursor.next < end {
            let index = cursor.next;
            cursor.next += 1;
            let Some(slot) = row.history.slot_at(index) else {
                continue;
            };
            let node = row.history.get(slot)?;
            let id = RetainedId {
                room: cursor.room,
                slot,
            };
            if node.sequence != 0
                && node.sequence <= cursor.through.get()
                && node.has_original()
                && select(node.kind, id, &node.hash)
            {
                found = Some(id);
                break;
            }
        }
        Ok(((cursor.next < cursor.end).then_some(cursor), found))
    }

    /// Look up an original generation without reading its bytes.
    ///
    /// # Errors
    /// Refuses an invalid room or inconsistent history slot.
    pub fn retained_id(
        &self,
        room: Room<'id>,
        hash: &Hash,
    ) -> Result<Option<RetainedId<'id>>, Error> {
        let row = self.rooms.get(self.check_room(room)?)?;
        let Some(slot) = row.find_node(hash) else {
            return Ok(None);
        };
        Ok(row
            .history
            .get(slot)?
            .has_original()
            .then_some(RetainedId { room, slot }))
    }

    /// Borrow the original only while the exact coordinate is still occupied.
    ///
    /// # Errors
    /// Refuses an invalid room or failure to resolve retained bytes.
    pub fn read_retained(&self, id: RetainedId<'id>) -> Result<Option<MessageRef<'_, 'id>>, Error> {
        let row = self.rooms.get(self.check_room(id.room)?)?;
        let node = match row.history.get(id.slot) {
            Ok(node) => node,
            Err(Error::Protocol(Fault::StaleGeneration)) => return Ok(None),
            Err(error) => return Err(error),
        };
        if !node.has_original() {
            return Ok(None);
        }
        MessageRef::new(node, row, &self.frames, self.instance).map(Some)
    }

    /// Whether the exact admitted original is queued for another room turn.
    /// Originals waiting for input or released from working storage are not queued.
    ///
    /// # Errors
    /// Refuses an invalid room generation.
    pub fn retained_needs_turn(&self, id: RetainedId<'id>) -> Result<bool, Error> {
        let row = self.rooms.get(self.check_room(id.room)?)?;
        match row.history.get(id.slot) {
            Ok(node) => Ok(node.work == super::WorkState::Ready),
            Err(Error::Protocol(Fault::StaleGeneration)) => Ok(false),
            Err(error) => Err(error),
        }
    }

    /// Resolve the exact original's acceptance position without reading bytes.
    ///
    /// # Errors
    /// Refuses an invalid room, stale slot or unassigned acceptance sequence.
    pub fn retained_position(
        &self,
        original: RetainedId<'id>,
    ) -> Result<RetainedPosition<'id>, Error> {
        let row = self.rooms.get(self.check_room(original.room)?)?;
        let node = row.history.get(original.slot)?;
        let sequence = NonZeroU64::new(node.sequence).ok_or(Fault::NotReady)?;
        if !node.has_original() {
            return Err(Fault::NotFound.into());
        }
        Ok(RetainedPosition { original, sequence })
    }
}
