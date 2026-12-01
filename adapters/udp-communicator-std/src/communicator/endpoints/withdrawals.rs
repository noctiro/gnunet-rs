//! Retiring routes parked until every DOWN can fit on their original MQ.

use super::{QueueDowns, Slot};
use gnunet_resources::PackedSlotSet;
use gnunet_service_runtime::framing::Budget;
use gnunet_types::Error;

pub(super) struct Withdrawals {
    kx: PackedSlotSet,
    kx_and_box: PackedSlotSet,
    len: usize,
}

impl Withdrawals {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            kx: PackedSlotSet::new(limit)?,
            kx_and_box: PackedSlotSet::new(limit)?,
            len: 0,
        })
    }

    pub(super) fn reserve(&mut self, slot: Slot) -> Result<(), Error> {
        self.kx.reserve(slot)?;
        self.kx_and_box.reserve(slot)
    }

    pub(super) const fn len(&self) -> usize {
        self.len
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub(super) fn first_from(&self, offset: usize, room: Option<Budget>) -> Option<Slot> {
        if room.is_some_and(|room| !QueueDowns::Kx.fits(room)) {
            return None;
        }
        let kx = self.kx.first_from(offset);
        if room.is_some_and(|room| !QueueDowns::KxAndBox.fits(room)) {
            return kx;
        }
        [kx, self.kx_and_box.first_from(offset)]
            .into_iter()
            .flatten()
            .min()
    }

    fn for_downs(&mut self, downs: QueueDowns) -> &mut PackedSlotSet {
        match downs {
            QueueDowns::Kx => &mut self.kx,
            QueueDowns::KxAndBox => &mut self.kx_and_box,
        }
    }

    pub(super) fn insert(&mut self, slot: Slot, downs: QueueDowns) {
        self.for_downs(downs).insert_reserved(slot);
        self.len += 1;
    }

    pub(super) fn remove(&mut self, slot: Slot, downs: QueueDowns) {
        self.for_downs(downs).remove(slot);
        self.len -= 1;
    }

    pub(super) fn reclaim(&mut self, extent: usize) {
        if extent == 0 {
            self.clear();
        } else {
            self.kx.reclaim(extent);
            self.kx_and_box.reclaim(extent);
        }
    }

    pub(super) fn clear(&mut self) {
        self.kx.clear();
        self.kx_and_box.clear();
        self.len = 0;
    }
}
