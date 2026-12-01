//! An ordered index over stable packed slots with keys kept by their owners.

use super::{PackedSlot, PackedSlots};
use crate::{reclaim_sparse, try_reserve_bounded};
use alloc::vec::Vec;
use gnunet_types::{
    Error,
    slot_heap::{Cell, Heap},
};

/// Minimum index over one [`PackedSlots`] table. A row can be absent from the
/// index while remaining live in the table. Update the index when a key changes.
#[derive(Debug, Default)]
pub struct PackedSlotHeap {
    ranks: Vec<Cell>,
    heap: Heap,
}

impl PackedSlotHeap {
    /// Reserve metadata for a slot before admitting the original row.
    ///
    /// # Errors
    /// Returns a capacity error if the metadata cannot fit within `limit`.
    pub fn reserve(&mut self, slot: PackedSlot, limit: usize) -> Result<(), Error> {
        if slot.after() > limit {
            return Err(Error::Capacity);
        }
        let additional = slot.after().saturating_sub(self.ranks.len());
        try_reserve_bounded(&mut self.ranks, limit, additional)
    }

    /// Attach an admitted slot using the space reserved for this index.
    ///
    /// # Panics
    /// Panics if this index's storage was not reserved for the slot.
    pub fn attach(&mut self, slot: PackedSlot) {
        assert!(
            slot.after() <= self.ranks.capacity(),
            "packed heap slot was not reserved"
        );
        if self.ranks.len() < slot.after() {
            self.ranks.resize(slot.after(), Cell::EMPTY);
        }
    }

    /// Reindex an attached slot after its key changes. `None` disarms it.
    ///
    /// # Panics
    /// Panics if `slot` has not been attached to this index.
    pub fn update<T, K: Ord>(
        &mut self,
        rows: &PackedSlots<T>,
        slot: PackedSlot,
        deadline: impl Fn(&T) -> Option<K>,
    ) {
        self.heap.update(
            &mut self.ranks,
            slot.offset(),
            |rank| rank,
            |_, index| {
                rows.get(PackedSlot::from_offset(index)?)
                    .and_then(&deadline)
            },
        );
    }

    /// Forget a slot after its row leaves the table and reclaim unused metadata.
    ///
    /// # Panics
    /// Panics if `slot` has not been attached to this index.
    pub fn remove<T, K: Ord>(
        &mut self,
        rows: &PackedSlots<T>,
        slot: PackedSlot,
        deadline: impl Fn(&T) -> Option<K>,
    ) {
        self.update(rows, slot, deadline);
        self.ranks.truncate(rows.extent());
        reclaim_sparse(&mut self.ranks);
    }

    /// Return the minimum key and its slot, breaking ties by slot order.
    #[must_use]
    pub fn first<T, K: Ord>(
        &self,
        rows: &PackedSlots<T>,
        deadline: impl FnOnce(&T) -> Option<K>,
    ) -> Option<(K, PackedSlot)> {
        let slot = PackedSlot::from_offset(self.heap.first(&self.ranks, |rank| rank)?)?;
        Some((deadline(rows.get(slot)?)?, slot))
    }
}
