//! Original CORE neighbor generations and their eligible send heads.

use super::{
    NeighborAllocation, NeighborRef, OutputCapacity, dispatch::Output, frames::FrameSlot,
    links::FrameIndex, pool::FramePool,
};
use core::num::NonZeroU64;
use gnunet_types::{
    Error,
    slot_heap::{Cell, Heap},
};

#[derive(Clone, Copy)]
struct Record {
    serial: NonZeroU64,
    peer: [u8; 32],
}

/// Fixed caller slot for one actual CORE neighbor generation.
#[derive(Clone, Copy, Default)]
pub struct NeighborSlot {
    record: Option<Record>,
    pub(super) output: Output,
    ready: Cell,
}

impl NeighborSlot {
    /// Empty metadata without allocation.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            record: None,
            output: Output::EMPTY,
            ready: Cell::EMPTY,
        }
    }
}

pub(super) struct Neighbors<'slots> {
    rows: &'slots mut [NeighborSlot],
    end: usize,
    last_serial: u64,
    ready: Heap,
    capacity: OutputCapacity,
}

impl<'slots> Neighbors<'slots> {
    pub(super) fn new(rows: &'slots mut [NeighborSlot]) -> Result<Self, Error> {
        if rows.is_empty() {
            return Err(Error::InvalidInput);
        }
        u32::try_from(rows.len()).map_err(|_| Error::Capacity)?;
        if rows.iter().any(|row| row.record.is_some()) {
            return Err(Error::Conflict);
        }
        rows.fill(NeighborSlot::new());
        Ok(Self {
            rows,
            end: 0,
            last_serial: 0,
            ready: Heap::default(),
            capacity: OutputCapacity::Available,
        })
    }

    pub(super) fn get(&self, reference: NeighborRef) -> Result<&NeighborSlot, Error> {
        self.rows
            .get(reference.allocation.slot)
            .filter(|slot| {
                slot.record.as_ref().is_some_and(|record| {
                    record.serial == reference.allocation.serial && record.peer == reference.peer
                })
            })
            .ok_or(Error::StaleGeneration)
    }

    pub(super) fn observe_capacity(&mut self, capacity: OutputCapacity) -> bool {
        let reopened = !self.has_capacity() && capacity == OutputCapacity::Available;
        self.capacity = capacity;
        reopened
    }

    pub(super) fn has_capacity(&self) -> bool {
        self.capacity == OutputCapacity::Available
    }

    pub(super) fn can_start(&self, reference: NeighborRef) -> Result<bool, Error> {
        Ok(self.get(reference)?.output.can_start() && self.has_capacity())
    }

    pub(super) fn find(&self, peer: [u8; 32]) -> Option<NeighborRef> {
        self.rows[..self.end]
            .iter()
            .enumerate()
            .find_map(|(slot, row)| {
                let record = row.record.as_ref()?;
                (record.peer == peer).then(|| {
                    NeighborAllocation {
                        slot,
                        serial: record.serial,
                    }
                    .with_peer(peer)
                })
            })
    }

    pub(super) fn known(&self) -> impl Iterator<Item = [u8; 32]> + '_ {
        self.rows[..self.end]
            .iter()
            .filter_map(|row| row.record.as_ref().map(|r| r.peer))
    }

    pub(super) fn connect(&mut self, peer: [u8; 32]) -> Result<NeighborRef, Error> {
        if self.find(peer).is_some() {
            return Err(Error::Conflict);
        }
        let slot = self
            .rows
            .iter()
            .position(|row| row.record.is_none())
            .ok_or(Error::Capacity)?;
        let serial = self
            .last_serial
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Overflow)?;
        self.rows[slot].record = Some(Record { serial, peer });
        self.end = self.end.max(slot + 1);
        self.last_serial = serial.get();
        Ok(NeighborAllocation { slot, serial }.with_peer(peer))
    }

    pub(super) fn remove(&mut self, slot: usize) {
        let row = &mut self.rows[slot];
        debug_assert!(row.output.first_queued().is_none() && row.output.active().is_none());
        // This cell's rank may belong to another live neighbor.
        row.record = None;
        row.output = Output::EMPTY;
        if slot + 1 == self.end {
            self.end = self.rows[..slot]
                .iter()
                .rposition(|row| row.record.is_some())
                .map_or(0, |row| row + 1);
        }
    }

    pub(super) fn output(&self, slot: usize) -> &Output {
        &self.rows[slot].output
    }

    pub(super) fn edit_output<'bytes>(
        &mut self,
        slot: usize,
        frames: &mut FramePool<'_, 'bytes>,
        edit: impl FnOnce(&mut Output, &mut [FrameSlot<'bytes>]),
    ) {
        let output = &mut self.rows[slot].output;
        let previous = output.eligible();
        edit(output, frames.rows_mut());
        if output.eligible() != previous {
            self.ready.update(
                self.rows,
                slot,
                |row| &mut row.ready,
                |row, _| {
                    let frame = frames.record(row.output.eligible()?)?;
                    Some((frame.kind.encrypted(), frame.serial))
                },
            );
        }
    }

    pub(super) fn first_eligible(&self) -> Option<FrameIndex> {
        if !self.has_capacity() {
            return None;
        }
        let slot = self.ready.first(self.rows, |row| &row.ready)?;
        self.rows[slot].output.eligible()
    }
}
