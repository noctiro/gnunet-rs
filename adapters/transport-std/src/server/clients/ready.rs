//! Schedule original native directions and complete inputs retained by a barrier.

use super::{ClientSlot, Error};
use gnunet_resources::PackedSlotSet;
use gnunet_service_runtime::readiness::ReadySlots;
use std::task::Waker;

pub(super) struct Ports {
    pub(super) read: Waker,
    pub(super) write: Waker,
}

pub(super) struct Ready {
    reads: ReadySlots,
    writes: ReadySlots,
    blocked: PackedSlotSet,
    dv: PackedSlotSet,
}

impl Ready {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            reads: ReadySlots::new(limit)?,
            writes: ReadySlots::new(limit)?,
            blocked: PackedSlotSet::new(limit)?,
            dv: PackedSlotSet::new(limit)?,
        })
    }

    pub(super) fn reserve(&mut self, slot: ClientSlot) -> Result<(), Error> {
        self.reads.reserve(slot.offset())?;
        self.writes.reserve(slot.offset())?;
        self.blocked.reserve(slot)?;
        self.dv.reserve(slot)
    }

    pub(super) fn install(&self, slot: ClientSlot) -> Result<Ports, Error> {
        let offset = slot.offset();
        let read = self.reads.install(offset)?;
        match self.writes.install_parked(offset) {
            Ok(write) => Ok(Ports { read, write }),
            Err(error) => {
                self.reads.remove(offset);
                Err(error)
            }
        }
    }

    pub(super) fn begin(&self, waker: &Waker) -> (bool, bool) {
        // A protocol barrier can clear on an external port, without a new
        // socket edge. Retry each retained head once per turn.
        let mut offset = 0;
        while let Some(slot) = self.blocked.first_from(offset) {
            self.reads.schedule(slot.offset());
            offset = slot.after();
        }
        (self.reads.begin(waker), self.begin_writes(waker))
    }

    pub(super) fn begin_writes(&self, waker: &Waker) -> bool {
        self.writes.begin(waker)
    }

    pub(super) fn next_read(&self) -> Option<ClientSlot> {
        ClientSlot::from_offset(self.reads.pop()?)
    }

    pub(super) fn next_write(&self) -> Option<ClientSlot> {
        ClientSlot::from_offset(self.writes.pop()?)
    }

    pub(super) fn read_progress(&mut self, slot: ClientSlot, direct_dv: bool) {
        if direct_dv {
            self.dv.insert_reserved(slot);
        }
        self.reads.schedule(slot.offset());
    }

    pub(super) fn block_input(&mut self, slot: ClientSlot) {
        self.blocked.insert_reserved(slot);
    }

    pub(super) fn release_input(&mut self, slot: ClientSlot) {
        self.blocked.remove(slot);
        self.dv.remove(slot);
        self.reads.schedule(slot.offset());
    }

    pub(super) fn schedule_write(&self, slot: ClientSlot) {
        self.writes.schedule(slot.offset());
    }

    pub(super) fn next_dv(&self, cursor: &mut usize) -> Option<ClientSlot> {
        let slot = self.dv.first_from(*cursor).or_else(|| self.dv.first())?;
        *cursor = slot.after();
        Some(slot)
    }

    pub(super) fn remove(&mut self, slot: ClientSlot, extent: usize) {
        self.reads.remove(slot.offset());
        self.writes.remove(slot.offset());
        self.blocked.remove(slot);
        self.dv.remove(slot);
        if extent == 0 {
            self.blocked.clear();
            self.dv.clear();
        } else {
            self.blocked.reclaim(extent);
            self.dv.reclaim(extent);
        }
    }
}
