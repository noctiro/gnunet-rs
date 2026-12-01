//! Secondary indexes for multiplexed requests.

use super::{
    order::{Order, Schedule},
    row::Request,
};
use gnunet_resources::{PackedSlot, PackedSlots};
use gnunet_types::Error;
use std::collections::{
    HashMap,
    hash_map::{Entry, VacantEntry},
};

#[derive(Default)]
pub(super) struct Index {
    by_rid: HashMap<u32, PackedSlot>,
    pub(super) order: Order,
}

pub(super) struct Pending<'a> {
    rid: VacantEntry<'a, u32, PackedSlot>,
    order: &'a mut Order,
}

impl Index {
    pub(super) fn reserve(
        &mut self,
        id: u32,
        slot: PackedSlot,
        limit: usize,
    ) -> Result<Pending<'_>, Error> {
        self.order.reserve(slot, limit)?;
        self.by_rid.try_reserve(1).map_err(|_| Error::Capacity)?;
        let Entry::Vacant(rid) = self.by_rid.entry(id) else {
            return Err(Error::Conflict);
        };
        Ok(Pending {
            rid,
            order: &mut self.order,
        })
    }

    pub(super) fn find(&self, rid: u32) -> Option<PackedSlot> {
        self.by_rid.get(&rid).copied()
    }

    pub(super) fn remove(
        &mut self,
        rows: &PackedSlots<Request<'_>>,
        slot: PackedSlot,
        row: &Request<'_>,
    ) {
        let removed = self.by_rid.remove(&row.rid());
        debug_assert_eq!(removed, Some(slot));
        self.order
            .update(rows, slot, row.schedule(), Schedule::Absent);
        self.order.trim(rows.extent());
        let len = rows.len();
        let capacity = self.by_rid.capacity();
        if capacity > 7 && len <= capacity / 4 {
            self.by_rid.shrink_to((len * 2).max(4));
        }
    }
}

impl Pending<'_> {
    pub(super) fn commit(
        self,
        rows: &PackedSlots<Request<'_>>,
        slot: PackedSlot,
        schedule: Schedule,
    ) {
        self.rid.insert(slot);
        self.order.update(rows, slot, Schedule::Absent, schedule);
    }
}
