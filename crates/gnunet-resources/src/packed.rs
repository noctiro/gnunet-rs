//! Locally owned rows with reusable slot numbers and packed live values.
mod fifo;
mod heap;
mod order;
mod queued;
mod set;

use super::allocation::{
    INITIAL_CAPACITY, reclaim_sparse_above, try_reserve_bounded_with_floor, validate_array_capacity,
};
use alloc::vec::Vec;
use core::num::NonZeroU32;
pub use fifo::{SlotFifo, SlotLinks, SlotRows};
use gnunet_types::{Error, Rejected};
pub use heap::PackedSlotHeap;
use order::{Order, WIDTH};
pub use queued::{QueuedEntry, QueuedSlots};
pub use set::PackedSlotSet;

/// Reusable location in a packed table. Keep the owner's separate identity
/// whenever a location can outlive its original row.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct PackedSlot(NonZeroU32);

impl PackedSlot {
    /// Reconstruct a location from an offset below `u32::MAX`, the largest
    /// table limit. A location does not prove that a row still has its owner.
    #[must_use]
    pub fn from_offset(offset: usize) -> Option<Self> {
        let one_based = u32::try_from(offset).ok()?.checked_add(1)?;
        NonZeroU32::new(one_based).map(Self)
    }

    /// The location's offset in slot order.
    #[must_use]
    pub const fn offset(self) -> usize {
        self.after() - 1
    }

    /// The starting offset for resuming an ordered walk after this slot.
    #[must_use]
    pub const fn after(self) -> usize {
        self.0.get() as usize
    }
}

struct Row<T> {
    slot: PackedSlot,
    value: T,
}

/// One circular pass over live slots without holding a borrow of the table.
/// Use the original table. Removals skip vacant slots; start a new pass after
/// inserting rows if they must be visited.
pub struct PackedRound {
    start: usize,
    next: usize,
    wrapped: bool,
}

impl PackedRound {
    fn upcoming<T>(&self, table: &PackedSlots<T>) -> Option<PackedSlot> {
        if !self.wrapped
            && let Some(slot) = table.first_slot_from(self.next)
        {
            return Some(slot);
        }
        let offset = if self.wrapped { self.next } else { 0 };
        table
            .first_slot_from(offset)
            .filter(|slot| slot.offset() < self.start)
    }

    /// Whether there is another live slot in the current pass.
    #[must_use]
    pub fn has_next<T>(&self, table: &PackedSlots<T>) -> bool {
        self.upcoming(table).is_some()
    }

    /// Visit the next live slot, wrapping to the lowest slot once per pass.
    pub fn next<T>(&mut self, table: &PackedSlots<T>) -> Option<PackedSlot> {
        let slot = self.upcoming(table)?;
        self.wrapped |= slot.offset() < self.start;
        self.next = slot.after();
        Some(slot)
    }
}

/// The locator uses four-byte entries with summaries of vacant ranges. Packed
/// iteration visits only live rows; removing the last row releases the backing
/// storage by default. Users that retain a slot across steps must also retain
/// its owner identity.
pub struct PackedSlots<T> {
    positions: Vec<Option<NonZeroU32>>,
    rows: Vec<Row<T>>,
    order: Order,
    first_vacant: u32,
    limit: u32,
}

/// A vacant slot with storage reserved for one row. Holding this entry
/// prevents other changes to the table. Dropping it leaves the slot vacant.
pub struct PackedEntry<'a, T> {
    table: &'a mut PackedSlots<T>,
    slot: PackedSlot,
    position: NonZeroU32,
}

impl<'a, T> PackedEntry<'a, T> {
    /// The stable location the new row will occupy.
    #[must_use]
    pub const fn slot(&self) -> PackedSlot {
        self.slot
    }

    /// Publish the new row without allocating or rechecking capacity.
    pub fn insert(self, value: T) -> PackedSlot {
        self.insert_with_table(value).0
    }

    /// Publish the row and return the table borrow to update an owner's indexes.
    pub fn insert_with_table(self, value: T) -> (PackedSlot, &'a mut PackedSlots<T>) {
        self.table.fill_reserved(self.slot, self.position, value);
        (self.slot, self.table)
    }

    /// Construct and publish the row at this entry's fixed location.
    ///
    /// # Errors
    /// If construction fails, the entry is left vacant.
    pub fn try_insert_with<E>(
        self,
        build: impl FnOnce(PackedSlot) -> Result<T, E>,
    ) -> Result<PackedSlot, E> {
        let value = build(self.slot)?;
        Ok(self.insert(value))
    }
}

impl<T> PackedSlots<T> {
    /// Set the maximum number of live rows without allocating storage.
    pub fn new(limit: usize) -> Result<Self, Error> {
        let slot_limit = u32::try_from(limit).map_err(|_| Error::Capacity)?;
        validate_array_capacity::<Row<T>>(limit)?;
        validate_array_capacity::<Option<NonZeroU32>>(limit)?;
        Ok(Self {
            positions: Vec::new(),
            rows: Vec::new(),
            order: Order::default(),
            first_vacant: 0,
            limit: slot_limit,
        })
    }

    /// Number of live rows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rows.len()
    }

    /// Number of values the packed row allocation can hold, distinct from
    /// the size or capacity of the stable locator.
    #[must_use]
    pub fn row_capacity(&self) -> usize {
        self.rows.capacity()
    }

    /// Number of slot locations through the highest live slot, including holes.
    #[must_use]
    pub fn extent(&self) -> usize {
        self.positions.len()
    }

    /// Maximum number of live rows allowed by this table.
    #[must_use]
    pub const fn limit(&self) -> usize {
        self.limit as usize
    }

    /// Whether no row remains.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    /// Whether the limit prevents another insertion.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.rows.len() == self.limit()
    }

    /// Prepare capacity and report the current lowest vacant slot. Use
    /// [`Self::reserve_entry`] to hold the placement through construction.
    pub fn reserve_slot(&mut self) -> Result<PackedSlot, Error> {
        Ok(self.reserve_entry()?.slot())
    }

    /// Reserve a row before creating a resource that cannot be returned
    /// once admitted.
    ///
    /// # Errors
    /// Refuses a full table or failed storage reservation.
    pub fn reserve_entry(&mut self) -> Result<PackedEntry<'_, T>, Error> {
        self.reserve_entry_with_floor(INITIAL_CAPACITY)
    }

    /// Reserve a row with a caller-selected minimum allocation on growth.
    /// The hard table limit still caps allocations. Use a floor of one to
    /// avoid reserving spare rows for a large, infrequently used value type.
    ///
    /// # Errors
    /// Refuses a full table or failed storage reservation.
    pub fn reserve_entry_with_floor(&mut self, floor: usize) -> Result<PackedEntry<'_, T>, Error> {
        let (slot, position) = match self.reserved_placement() {
            Ok(placement) => placement,
            Err(_) => {
                self.grow_slot_storage(floor)?;
                self.reserved_placement()?
            }
        };
        Ok(self.entry_at(slot, position))
    }

    #[cold]
    fn grow_slot_storage(&mut self, floor: usize) -> Result<(), Error> {
        let limit = self.limit();
        try_reserve_bounded_with_floor(&mut self.rows, limit, 1, floor)?;
        if !self.order.covers(self.first_vacant) {
            try_reserve_bounded_with_floor(&mut self.positions, limit, 1, floor)?;
            self.order
                .reserve(self.positions.capacity().min(limit) as u32)?;
        }
        Ok(())
    }

    /// Insert into already allocated capacity. On refusal, return the row
    /// without changing the table or allocating memory.
    pub fn insert_reserved(&mut self, value: T) -> Result<PackedSlot, Rejected<T>> {
        match self.reserved_entry() {
            Ok(entry) => Ok(entry.insert(value)),
            Err(reason) => Err(Rejected { value, reason }),
        }
    }

    /// Claim a vacant entry using storage allocated by an earlier preflight.
    ///
    /// # Errors
    /// Returns `Error::Capacity` if the insertion would require an allocation
    /// or exceed the table's limit.
    pub fn reserved_entry(&mut self) -> Result<PackedEntry<'_, T>, Error> {
        let (slot, position) = self.reserved_placement()?;
        Ok(self.entry_at(slot, position))
    }

    fn entry_at(&mut self, slot: PackedSlot, position: NonZeroU32) -> PackedEntry<'_, T> {
        PackedEntry {
            table: self,
            slot,
            position,
        }
    }

    fn reserved_placement(&self) -> Result<(PackedSlot, NonZeroU32), Error> {
        let len = self.rows.len();
        if len == self.limit()
            || len == self.rows.capacity()
            || !self.order.covers(self.first_vacant)
        {
            return Err(Error::Capacity);
        }
        let slot = PackedSlot::from_offset(self.first_vacant as usize).ok_or(Error::Capacity)?;
        let position = NonZeroU32::new((len + 1) as u32).ok_or(Error::Capacity)?;
        Ok((slot, position))
    }

    fn fill_reserved(&mut self, slot: PackedSlot, position: NonZeroU32, value: T) {
        let index = slot.offset();
        if index == self.positions.len() {
            self.positions.push(Some(position));
            self.order.unmark(index);
            self.first_vacant = slot.0.get();
        } else {
            self.positions[index] = Some(position);
            self.order.unmark(index);
            self.first_vacant = if position.get() as usize == self.positions.len() {
                self.positions.len() as u32
            } else {
                self.order
                    .first_marked_from(slot.after())
                    .unwrap_or(self.positions.len()) as u32
            };
        }
        self.rows.push(Row { slot, value });
    }

    /// Borrow the row currently occupying this location.
    #[must_use]
    pub fn get(&self, slot: PackedSlot) -> Option<&T> {
        let position = self.positions.get(slot.offset()).copied().flatten()?;
        Some(&self.rows[position.get() as usize - 1].value)
    }

    /// Borrow the row currently occupying this location exclusively.
    pub fn get_mut(&mut self, slot: PackedSlot) -> Option<&mut T> {
        let position = self.positions.get(slot.offset()).copied().flatten()?;
        Some(&mut self.rows[position.get() as usize - 1].value)
    }

    /// Borrow two distinct rows, in the requested order. Missing or identical
    /// locations return `None`; authority checks remain with the table owner.
    pub fn get_pair_mut(
        &mut self,
        first: PackedSlot,
        second: PackedSlot,
    ) -> Option<(&mut T, &mut T)> {
        let [first, second] = self.get_disjoint_mut([first, second])?;
        Some((first, second))
    }

    fn get_disjoint_mut<const N: usize>(&mut self, slots: [PackedSlot; N]) -> Option<[&mut T; N]> {
        let mut positions = [0; N];
        for (position, slot) in positions.iter_mut().zip(slots) {
            *position = self.positions.get(slot.offset()).copied().flatten()?.get() as usize - 1;
        }
        self.rows
            .get_disjoint_mut(positions)
            .ok()
            .map(|rows| rows.map(|row| &mut row.value))
    }

    /// Remove a row without changing the slots of other rows.
    pub fn remove(&mut self, slot: PackedSlot) -> Option<T> {
        self.remove_retaining_capacity(slot, 0)
    }

    /// Remove a row, keeping the small initial allocation when the table empties.
    /// If either backing array has grown beyond its initial capacity, release the table storage.
    pub fn remove_retaining_initial_capacity(&mut self, slot: PackedSlot) -> Option<T> {
        self.remove_retaining_capacity(slot, INITIAL_CAPACITY)
    }

    /// Release excess backing storage after a burst. Each allocation is trimmed
    /// only when it is at most a quarter full, leaving space for regrowth. A
    /// failed allocation leaves the table intact. Live slots and iteration order
    /// are preserved, so a high live slot can still keep the locator wide.
    pub fn reclaim_sparse_capacity(&mut self) {
        self.reclaim_sparse_capacity_above(INITIAL_CAPACITY);
    }

    /// Like [`Self::reclaim_sparse_capacity`], with a caller-owned reuse floor.
    /// An allocation already below the floor is left as is.
    pub fn reclaim_sparse_capacity_above(&mut self, floor: usize) {
        reclaim_sparse_above(&mut self.rows, floor);
        reclaim_sparse_above(&mut self.positions, floor);
        let capacity = self.positions.capacity().min(self.limit()) as u32;
        self.order.reclaim(capacity);
    }

    /// Remove a row, keeping an empty table's backing allocations only if both
    /// the row and locator capacities are within `keep` rows. This preserves
    /// every other live slot.
    pub fn remove_retaining_capacity(&mut self, slot: PackedSlot, keep: usize) -> Option<T> {
        let index = slot.offset();
        let position = self.positions.get_mut(index)?.take()?;
        let row_index = position.get() as usize - 1;
        let removed = self.rows.swap_remove(row_index);
        if let Some(moved) = self.rows.get(row_index) {
            self.positions[moved.slot.offset()] = Some(position);
        }
        if self.rows.is_empty() {
            if self.rows.capacity() > keep || self.positions.capacity() > keep {
                self.clear();
            } else {
                // Retain the prepared index too. Appending clears old vacancy
                // marks before making those offsets visible again.
                self.positions.clear();
                self.first_vacant = 0;
            }
        } else {
            if slot.after() == self.positions.len() {
                let extent = if self.positions[index - 1].is_some() {
                    index
                } else {
                    self.order
                        .last_live_before(index)
                        .map_or(0, |last| last + 1)
                };
                self.positions.truncate(extent);
                self.first_vacant = self.first_vacant.min(extent as u32);
            } else {
                self.order.mark(index);
                self.first_vacant = self.first_vacant.min(index as u32);
            }
        }
        Some(removed.value)
    }

    /// Borrow a live row by its position in packed storage. Positions can
    /// change on removal; use the returned slot for stable lookup.
    #[must_use]
    pub fn at(&self, position: usize) -> Option<(PackedSlot, &T)> {
        self.rows.get(position).map(|row| (row.slot, &row.value))
    }

    /// Mutably borrow a live row by its current packed position.
    pub fn at_mut(&mut self, position: usize) -> Option<(PackedSlot, &mut T)> {
        self.rows
            .get_mut(position)
            .map(|row| (row.slot, &mut row.value))
    }

    /// The slot of the last packed row, useful for draining without moving rows.
    #[must_use]
    pub fn last_slot(&self) -> Option<PackedSlot> {
        self.rows.last().map(|row| row.slot)
    }

    /// Capture one round of packed positions from a rotating cursor. The round
    /// does not borrow the rows; stop it if an operation changes their order.
    pub fn positions_from(&self, start: usize) -> impl Iterator<Item = usize> + use<T> {
        let len = self.len();
        let start = start.checked_rem(len).unwrap_or(0);
        (start..len).chain(0..start)
    }

    /// Start a circular pass in slot order, skipping vacant slots.
    /// Use this when each step needs mutable access to the owner of this table.
    #[must_use]
    pub fn round_from(&self, offset: usize) -> PackedRound {
        PackedRound {
            start: offset,
            next: offset,
            wrapped: false,
        }
    }

    /// Borrow the live slots and rows in packed storage order.
    pub fn iter(&self) -> impl Iterator<Item = (PackedSlot, &T)> {
        self.rows.iter().map(|row| (row.slot, &row.value))
    }

    /// Mutably borrow the live slots and rows in packed storage order.
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (PackedSlot, &mut T)> {
        self.rows.iter_mut().map(|row| (row.slot, &mut row.value))
    }

    /// Borrow live rows in packed storage order.
    pub fn values(&self) -> impl Iterator<Item = &T> {
        self.rows.iter().map(|row| &row.value)
    }

    /// Mutably borrow live rows in packed storage order.
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.rows.iter_mut().map(|row| &mut row.value)
    }

    /// Find the first live slot at or after this offset without borrowing a row.
    #[must_use]
    pub fn first_slot_from(&self, offset: usize) -> Option<PackedSlot> {
        if self.positions.get(offset)?.is_some() {
            return PackedSlot::from_offset(offset);
        }
        let (base, live) = self.order.live_word_from(offset, self.positions.len())?;
        PackedSlot::from_offset(base + live.trailing_zeros() as usize)
    }

    /// Borrow live rows in slot order starting at the given slot offset.
    pub fn ordered_from(&self, offset: usize) -> impl Iterator<Item = (PackedSlot, &T)> {
        let dense = self.rows.len() == self.positions.len();
        let mut next = offset;
        let mut base = 0;
        let mut live = 0_u64;
        core::iter::from_fn(move || {
            if next >= self.positions.len() && live == 0 {
                return None;
            }
            let slot = if dense {
                let slot = next;
                next += 1;
                slot
            } else {
                if live == 0 {
                    (base, live) = self.order.live_word_from(next, self.positions.len())?;
                    next = base + WIDTH;
                }
                let slot = base + live.trailing_zeros() as usize;
                live &= live - 1;
                slot
            };
            let position = self.positions.get(slot).copied().flatten()?;
            let row = &self.rows[position.get() as usize - 1];
            Some((row.slot, &row.value))
        })
    }

    /// Remove all rows and release the table's allocations.
    pub fn clear(&mut self) {
        let rows = core::mem::take(&mut self.rows);
        self.positions = Vec::new();
        self.order = Order::default();
        self.first_vacant = 0;
        drop(rows);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_skips_removed_slots_without_revisiting_survivors() -> Result<(), Error> {
        let mut table = PackedSlots::new(5)?;
        let mut slots = Vec::new();
        for value in 0..5 {
            slots.push(table.reserve_entry()?.insert(value));
        }
        let mut round = table.round_from(slots[2].offset());
        assert_eq!(round.next(&table), Some(slots[2]));
        assert_eq!(table.remove(slots[2]), Some(2));
        assert_eq!(table.remove(slots[3]), Some(3));
        assert_eq!(round.next(&table), Some(slots[4]));
        assert_eq!(table.remove(slots[1]), Some(1));
        assert!(round.has_next(&table));
        assert_eq!(round.next(&table), Some(slots[0]));
        assert!(!round.has_next(&table));
        assert_eq!(round.next(&table), None);
        Ok(())
    }

    #[test]
    fn uncommitted_entry_leaves_the_original_slot_available() -> Result<(), Error> {
        let mut table = PackedSlots::new(1)?;
        let abandoned = table.reserve_entry()?.slot();
        assert!(table.is_empty());
        let entry = table.reserve_entry()?;
        assert_eq!(entry.slot(), abandoned);
        let inserted = entry.insert(7);
        assert_eq!(table.get(inserted), Some(&7));
        assert!(matches!(table.reserve_entry(), Err(Error::Capacity)));
        Ok(())
    }

    #[test]
    fn removal_preserves_other_slots_and_releases_empty_storage() -> Result<(), Error> {
        let mut table = PackedSlots::new(2)?;
        let refusal = table.insert_reserved(1).err().ok_or(Error::Conflict)?;
        assert_eq!((refusal.value, refusal.reason), (1, Error::Capacity));
        table.reserve_slot()?;
        let first = table.insert_reserved(1).map_err(|r| r.reason)?;
        let second = table.insert_reserved(2).map_err(|r| r.reason)?;
        assert!(table.is_full());
        assert_eq!(table.remove(first), Some(1));
        assert_eq!(table.at(0), Some((second, &2)));
        assert_eq!(table.get(first), None);
        assert_eq!(table.insert_reserved(3).map_err(|r| r.reason)?, first);
        assert_eq!(table.get(second), Some(&2));
        assert_eq!(table.remove(second), Some(2));
        assert_eq!(table.remove(first), Some(3));
        assert!(table.is_empty());
        assert!(table.insert_reserved(4).is_err());
        Ok(())
    }

    #[test]
    fn retain_initial_capacity_reuses_small_storage_but_releases_a_larger_empty_table()
    -> Result<(), Error> {
        let limit = INITIAL_CAPACITY + 1;
        let mut table = PackedSlots::new(limit)?;
        table.reserve_slot()?;
        let slot = table.insert_reserved(1).map_err(|r| r.reason)?;
        assert_eq!(table.remove_retaining_initial_capacity(slot), Some(1));
        assert_eq!(table.insert_reserved(2).map_err(|r| r.reason)?, slot);

        for value in 1..limit {
            table.reserve_slot()?;
            table.insert_reserved(value).map_err(|r| r.reason)?;
        }
        while let Some(slot) = table.last_slot() {
            assert!(table.remove_retaining_initial_capacity(slot).is_some());
        }
        assert!(table.insert_reserved(3).is_err());
        Ok(())
    }

    #[test]
    fn retained_layered_table_reuses_every_slot_after_draining() -> Result<(), Error> {
        const LIMIT: usize = WIDTH * WIDTH + 3;
        const VACANCIES: [usize; 3] = [WIDTH - 1, WIDTH, WIDTH * WIDTH];
        let slot = |index| PackedSlot::from_offset(index).ok_or(Error::Capacity);
        let mut table = PackedSlots::new(LIMIT)?;
        table.reserve_entry_with_floor(LIMIT)?;
        let keep = table.row_capacity().max(table.positions.capacity());
        for value in 0..LIMIT {
            table.insert_reserved(value).map_err(|r| r.reason)?;
        }
        for index in 0..LIMIT {
            assert_eq!(
                table.remove_retaining_capacity(slot(index)?, keep),
                Some(index)
            );
        }
        assert!(table.is_empty());
        for value in 0..LIMIT {
            assert_eq!(
                table.insert_reserved(value).map_err(|r| r.reason)?,
                slot(value)?
            );
        }

        for index in VACANCIES.into_iter().rev() {
            assert_eq!(table.remove(slot(index)?), Some(index));
        }
        assert_eq!(table.first_slot_from(WIDTH - 1), Some(slot(WIDTH + 1)?));
        assert_eq!(
            table.first_slot_from(WIDTH * WIDTH),
            Some(slot(WIDTH * WIDTH + 1)?)
        );
        assert!(
            table
                .ordered_from(WIDTH - 1)
                .map(|(slot, &value)| (slot.offset(), value))
                .eq((WIDTH - 1..LIMIT)
                    .filter(|index| !VACANCIES.contains(index))
                    .map(|index| (index, index)))
        );
        for index in (LIMIT - 2..LIMIT).rev() {
            assert_eq!(table.remove(slot(index)?), Some(index));
        }
        assert_eq!(table.extent(), WIDTH * WIDTH);
        for index in VACANCIES.into_iter().chain(LIMIT - 2..LIMIT) {
            assert_eq!(
                table.insert_reserved(index).map_err(|r| r.reason)?,
                slot(index)?
            );
        }
        assert!(table.is_full());
        Ok(())
    }

    #[test]
    fn sparse_reclamation_keeps_live_slots_and_frees_a_retired_locator_tail() -> Result<(), Error> {
        let limit = 32;
        let mut table = PackedSlots::new(limit)?;
        let mut slots = Vec::new();
        for value in 0..limit {
            table.reserve_slot()?;
            slots.push(table.insert_reserved(value).map_err(|r| r.reason)?);
        }
        let first = slots.first().copied().ok_or(Error::Stale)?;
        let last = slots.pop().ok_or(Error::Stale)?;
        for &slot in &slots[1..] {
            table.remove(slot).ok_or(Error::Stale)?;
        }
        table.reclaim_sparse_capacity();
        assert_eq!(table.rows.capacity(), INITIAL_CAPACITY);
        assert_eq!(table.get(first), Some(&0));
        assert_eq!(table.get(last), Some(&(limit - 1)));
        table.remove(last).ok_or(Error::Stale)?;
        table.reclaim_sparse_capacity();
        assert_eq!(table.positions.capacity(), INITIAL_CAPACITY);
        table.reserve_slot()?;
        let new = table.insert_reserved(limit).map_err(|r| r.reason)?;
        assert_eq!(table.get(first), Some(&0));
        assert_eq!(table.get(new), Some(&limit));
        Ok(())
    }

    #[test]
    fn reappending_over_retired_holes_restores_ordered_visibility() -> Result<(), Error> {
        let mut table = PackedSlots::new(WIDTH * 2)?;
        let slot = |index| PackedSlot::from_offset(index).ok_or(Error::Capacity);
        for value in 0..table.limit() {
            table.reserve_slot()?;
            table.insert_reserved(value).map_err(|r| r.reason)?;
        }
        for index in WIDTH - 2..table.limit() {
            assert_eq!(table.remove(slot(index)?), Some(index));
        }
        assert_eq!(table.extent(), WIDTH - 2);

        // Refill both sides of the first word boundary. The tail is still
        // allocated, so this uses the original reservation.
        for value in WIDTH - 2..WIDTH + 2 {
            assert_eq!(
                table.insert_reserved(value).map_err(|r| r.reason)?,
                slot(value)?
            );
        }
        assert_eq!(table.remove(slot(WIDTH - 3)?), Some(WIDTH - 3));
        assert!(
            table
                .ordered_from(WIDTH - 3)
                .map(|(slot, &value)| (slot.offset(), value))
                .eq((WIDTH - 2..WIDTH + 2).map(|value| (value, value)))
        );
        Ok(())
    }

    #[test]
    fn vacancies_and_ordered_walks_survive_sparse_churn_across_summary_layers() -> Result<(), Error>
    {
        const LIMIT: usize = 8194;
        const KEEP: [usize; 6] = [2, 63, 64, 4095, 4096, LIMIT - 1];
        let slot = |index| PackedSlot::from_offset(index).ok_or(Error::Capacity);
        let mut table = PackedSlots::new(LIMIT)?;
        for value in 0..LIMIT {
            let reserved = table.reserve_slot()?;
            let inserted = table.insert_reserved(value).map_err(|r| r.reason)?;
            assert_eq!(inserted, reserved, "reserved slot must match insertion");
        }
        for index in [8192, 4096, 63] {
            assert_eq!(table.remove(slot(index)?), Some(index), "slot {index}");
        }
        for index in [63, 4096, 8192] {
            let entry = table.reserve_entry()?;
            let reserved = entry.slot();
            assert_eq!(reserved, slot(index)?, "admit the lowest current vacancy");
            let rejected = entry.try_insert_with(|_| Err(Error::Cancelled));
            assert_eq!(
                rejected,
                Err(Error::Cancelled),
                "failed build keeps the vacancy"
            );
            let inserted = table.reserved_entry()?.insert(index);
            assert_eq!(inserted, reserved, "reuse the original reserved location");
        }

        for index in 0..LIMIT {
            if !KEEP.contains(&index) {
                assert_eq!(table.remove(slot(index)?), Some(index), "slot {index}");
            }
        }
        for offset in [0, 3, 63, 64, 65, 4095, 4096, 4097, LIMIT, usize::MAX] {
            let actual: Vec<_> = table
                .ordered_from(offset)
                .map(|(slot, &v)| (slot.offset(), v))
                .collect();
            let expected: Vec<_> = KEEP
                .iter()
                .copied()
                .filter(|&index| index >= offset)
                .map(|index| (index, index))
                .collect();
            assert_eq!(actual, expected, "ordered walk starting at {offset}");
            assert_eq!(
                table.first_slot_from(offset).map(PackedSlot::offset),
                expected.first().map(|&(index, _)| index),
                "next live slot from {offset}"
            );
        }
        let mut round = table.round_from(64);
        for index in [64, 4095, 4096, LIMIT - 1, 2, 63] {
            assert_eq!(round.next(&table), Some(slot(index)?));
        }
        assert_eq!(round.next(&table), None);
        for (&index, expected_extent) in KEEP[1..].iter().rev().zip([4097, 4096, 65, 64, 3]) {
            assert_eq!(table.remove(slot(index)?), Some(index), "slot {index}");
            assert_eq!(
                table.extent(),
                expected_extent,
                "extent after removing {index}"
            );
        }
        table.reclaim_sparse_capacity();
        assert_eq!(
            table.get(slot(2)?),
            Some(&2),
            "original slot after index compaction"
        );
        assert_eq!(
            table.reserve_slot()?,
            slot(0)?,
            "lowest vacancy after compaction"
        );
        assert_eq!(
            table.insert_reserved(0).map_err(|r| r.reason)?,
            slot(0)?,
            "reclaimed table still admits in slot order"
        );
        Ok(())
    }
}
