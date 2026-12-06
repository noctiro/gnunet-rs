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
    /// Prepare empty metadata through this slot before admitting the row.
    /// A prepared slot enters the index only when it is given a key by
    /// [`Self::update`]. If admission is abandoned, any new metadata is
    /// available for reuse.
    ///
    /// # Errors
    /// Returns a capacity error if the metadata cannot fit within `limit`.
    pub fn reserve(&mut self, slot: PackedSlot, limit: usize) -> Result<(), Error> {
        let extent = slot.after();
        let additional = extent.saturating_sub(self.ranks.len());
        try_reserve_bounded(&mut self.ranks, limit, additional)?;
        if additional != 0 {
            self.ranks.resize(extent, Cell::EMPTY);
        }
        Ok(())
    }

    /// Reindex a prepared slot after its key changes. `None` disarms it.
    ///
    /// # Panics
    /// Panics if this index has no prepared metadata for `slot`.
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
    /// Panics if this index has no prepared metadata for `slot`.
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn abandoned_reservation_leaves_existing_deadlines_and_slot_reusable() -> Result<(), Error> {
        let mut rows = PackedSlots::new(2)?;
        let mut deadlines = PackedSlotHeap::default();
        let key = |deadline: &u64| Some(*deadline);

        let entry = rows.reserve_entry()?;
        deadlines.reserve(entry.slot(), 2)?;
        let first = entry.insert(20);
        deadlines.update(&rows, first, key);

        let abandoned = {
            let entry = rows.reserve_entry()?;
            assert_eq!(deadlines.reserve(entry.slot(), 1), Err(Error::Capacity));
            deadlines.reserve(entry.slot(), 2)?;
            entry.slot()
        };
        assert_eq!(deadlines.first(&rows, key), Some((20, first)));
        assert_eq!(rows.len(), 1);

        let entry = rows.reserve_entry()?;
        assert_eq!(entry.slot(), abandoned);
        deadlines.reserve(entry.slot(), 2)?;
        let sooner = entry.insert(10);
        deadlines.update(&rows, sooner, key);
        assert_eq!(deadlines.first(&rows, key), Some((10, sooner)));

        assert_eq!(rows.remove(sooner), Some(10));
        deadlines.remove(&rows, sooner, key);
        assert_eq!(deadlines.first(&rows, key), Some((20, first)));
        assert_eq!(rows.remove(first), Some(20));
        deadlines.remove(&rows, first, key);
        assert_eq!(deadlines.first(&rows, key), None);
        Ok(())
    }
}
