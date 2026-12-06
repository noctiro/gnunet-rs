//! Admission and retirement of caller-owned wire frame slots.

use super::{
    frames::{FrameRecord, FrameSlot, FrameState},
    links::{self, FrameIndex, Links, Queue},
};
use crate::payload::Payload;
use gnunet_types::Error;
#[cfg(feature = "shared-frame")]
use gnunet_wire::official::{FrameView, SharedFrame};

#[cfg(test)]
mod tests;

// The wire header encodes the total frame length in a u16.
const CAPACITY_CLASSES: usize = u16::BITS as usize;

struct Vacancies {
    heads: [Option<FrameIndex>; CAPACITY_CLASSES],
    nonempty: u16,
}

impl Vacancies {
    const EMPTY: Self = Self {
        heads: [None; CAPACITY_CLASSES],
        nonempty: 0,
    };

    fn class(bytes: usize) -> usize {
        bytes.max(1).ilog2() as usize
    }

    fn fitting(&self, slots: &[FrameSlot<'_>], length: usize) -> Option<FrameIndex> {
        let class = Self::class(length);
        // Only the requested class might contain buffers smaller than length.
        let mut next = self.heads[class];
        while let Some(index) = next {
            let slot = &slots[index.slot()];
            if slot.bytes.limit() >= length {
                return Some(index);
            }
            next = slot.next_vacancy();
        }
        let larger = self.nonempty & (u16::MAX << class) & !(1 << class);
        self.heads
            .get(larger.trailing_zeros() as usize)
            .copied()
            .flatten()
    }

    fn insert(&mut self, slots: &mut [FrameSlot<'_>], index: FrameIndex, limit: u16) {
        let class = Self::class(slots[index.slot()].bytes.limit().min(usize::from(limit)));
        links::insert(
            slots,
            index,
            Links {
                previous: None,
                next: self.heads[class],
            },
            FrameSlot::queue_links,
        );
        self.heads[class] = Some(index);
        self.nonempty |= 1 << class;
    }

    fn remove(&mut self, slots: &mut [FrameSlot<'_>], index: FrameIndex, limit: u16) {
        let class = Self::class(slots[index.slot()].bytes.limit().min(usize::from(limit)));
        let adjacent = links::remove(slots, index, FrameSlot::queue_links);
        if adjacent.previous.is_none() {
            debug_assert_eq!(self.heads[class], Some(index));
            self.heads[class] = adjacent.next;
            if adjacent.next.is_none() {
                self.nonempty &= !(1 << class);
            }
        }
    }
}

// Successful encoding takes the slot out of the vacancy index. Only publishing
// the frame or rolling it back can consume this reservation.
#[must_use = "publish the encoded frame or return its slot to the pool"]
pub(super) struct ReservedSlot(FrameIndex);

#[derive(Debug)]
pub(super) enum StageError {
    Storage(Error),
    Write(Error),
}

// The slot is still indexed as vacant until the writer succeeds.
struct FrameDraft<'slot, 'bytes> {
    payload: &'slot mut Payload<'bytes>,
    rollback: bool,
}

impl Drop for FrameDraft<'_, '_> {
    fn drop(&mut self) {
        if self.rollback {
            self.payload.clear();
        }
    }
}

pub(super) struct FramePool<'slots, 'bytes> {
    slots: &'slots mut [FrameSlot<'bytes>],
    vacant: Vacancies,
    retained: u32,
    capacity: u16,
    completions: Queue,
    create_cancellations: Queue,
}

impl<'slots, 'bytes> FramePool<'slots, 'bytes> {
    pub(super) fn new(
        slots: &'slots mut [FrameSlot<'bytes>],
        capacity: u16,
    ) -> Result<Self, Error> {
        u32::try_from(slots.len()).map_err(|_| Error::Capacity)?;
        if slots.iter().any(|slot| slot.record.is_some()) {
            return Err(Error::Conflict);
        }
        let mut vacant = Vacancies::EMPTY;
        for slot in (0..slots.len()).rev() {
            let index = FrameIndex::from_slot(slot).ok_or(Error::Capacity)?;
            vacant.insert(slots, index, capacity);
        }
        Ok(Self {
            slots,
            vacant,
            retained: 0,
            capacity,
            completions: Queue::EMPTY,
            create_cancellations: Queue::EMPTY,
        })
    }

    pub(super) const fn capacity(&self) -> usize {
        self.capacity as usize
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.retained == 0
    }

    pub(super) fn can_stage(&self, length: usize) -> bool {
        self.fitting(length).is_some()
    }

    fn fitting(&self, length: usize) -> Option<FrameIndex> {
        if length > self.capacity() {
            return None;
        }
        self.vacant.fitting(self.slots, length)
    }

    pub(super) fn stage(
        &mut self,
        length: usize,
        write: impl FnOnce(&mut [u8]) -> Result<(), Error>,
    ) -> Result<ReservedSlot, StageError> {
        self.stage_into(length, |payload| {
            let mut draft = FrameDraft {
                payload,
                rollback: false,
            };
            let bytes = draft.payload.prepare(length).map_err(StageError::Storage)?;
            draft.rollback = true;
            write(bytes).map_err(StageError::Write)?;
            draft.rollback = false;
            Ok(())
        })
    }

    #[cfg(feature = "shared-frame")]
    pub(super) fn stage_input(
        &mut self,
        input: &mut FrameView<'_>,
    ) -> Result<ReservedSlot, StageError> {
        self.stage_into(input.bytes().len(), |payload| {
            payload.retain_frame(input).map_err(StageError::Storage)
        })
    }

    fn stage_into(
        &mut self,
        length: usize,
        fill: impl FnOnce(&mut Payload<'bytes>) -> Result<(), StageError>,
    ) -> Result<ReservedSlot, StageError> {
        let index = self
            .fitting(length)
            .ok_or(StageError::Storage(Error::Capacity))?;
        fill(&mut self.slots[index.slot()].bytes)?;
        self.vacant.remove(self.slots, index, self.capacity);
        Ok(ReservedSlot(index))
    }

    pub(super) fn discard(&mut self, ReservedSlot(index): ReservedSlot) {
        self.slots[index.slot()].bytes.clear();
        self.vacant.insert(self.slots, index, self.capacity);
    }

    pub(super) fn publish(
        &mut self,
        ReservedSlot(index): ReservedSlot,
        record: FrameRecord,
    ) -> FrameIndex {
        self.slots[index.slot()].record = Some(record);
        self.retained += 1;
        index
    }

    pub(super) fn first_completed(&self) -> Option<FrameIndex> {
        self.completions.first()
    }

    pub(super) fn first_create_cancellation(&self) -> Option<FrameIndex> {
        self.create_cancellations.first()
    }

    pub(super) fn request_create_cancellation(&mut self, index: FrameIndex) {
        if let Some(FrameState::Active { cancel_create, .. }) =
            self.record_mut(index).map(|frame| &mut frame.state)
            && !*cancel_create
        {
            *cancel_create = true;
            self.create_cancellations
                .append(self.slots, index, FrameSlot::queue_links);
        }
    }

    pub(super) fn clear_create_cancellation(&mut self, index: FrameIndex) {
        if let Some(FrameState::Active { cancel_create, .. }) =
            self.record_mut(index).map(|frame| &mut frame.state)
            && *cancel_create
        {
            *cancel_create = false;
            self.create_cancellations
                .remove(self.slots, index, FrameSlot::queue_links);
        }
    }

    pub(super) fn complete(&mut self, index: FrameIndex) {
        self.completions
            .append(self.slots, index, FrameSlot::queue_links);
    }

    pub(super) fn release(&mut self, index: FrameIndex) {
        self.completions
            .remove(self.slots, index, FrameSlot::queue_links);
        let slot = &mut self.slots[index.slot()];
        slot.bytes.clear();
        slot.record = None;
        self.retained -= 1;
        self.vacant.insert(self.slots, index, self.capacity);
    }

    pub(super) fn slot(&self, index: FrameIndex) -> &FrameSlot<'bytes> {
        &self.slots[index.slot()]
    }

    #[cfg(feature = "shared-frame")]
    pub(super) fn try_share(&mut self, index: FrameIndex) -> Result<Option<SharedFrame>, Error> {
        self.slots[index.slot()].bytes.try_share()
    }

    pub(super) fn record(&self, index: FrameIndex) -> Option<&FrameRecord> {
        self.slots.get(index.slot())?.record.as_ref()
    }

    pub(super) fn record_mut(&mut self, index: FrameIndex) -> Option<&mut FrameRecord> {
        self.slots.get_mut(index.slot())?.record.as_mut()
    }

    pub(super) fn rows_mut(&mut self) -> &mut [FrameSlot<'bytes>] {
        self.slots
    }
}
