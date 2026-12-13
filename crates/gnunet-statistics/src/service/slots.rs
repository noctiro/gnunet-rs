//! Stable slots with an in-place free list for each bounded table.

use crate::storage::{Growth, Table};
use core::{
    marker::PhantomData,
    num::NonZeroU32,
    ops::{Index, IndexMut},
};
use gnunet_types::Error;

// The notification record uses the high bit of a subscription slot for flags.
pub(super) const FLAG_BIT: u32 = 1 << (u32::BITS - 1);
pub(super) const MAX_SLOTS: usize = (FLAG_BIT - 1) as usize;

pub(super) struct Slot<T>(NonZeroU32, PhantomData<fn() -> T>);

impl<T> Copy for Slot<T> {}

impl<T> Clone for Slot<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> Slot<T> {
    pub(super) const fn from_word(number: NonZeroU32) -> Self {
        Self(number, PhantomData)
    }

    pub(super) const fn word(self) -> NonZeroU32 {
        self.0
    }

    pub(super) const fn index(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

pub(super) trait Cell: Copy {
    const EMPTY: Self;

    fn recycled(next: Option<Slot<Self>>) -> Self;
    fn next_free(&self) -> Option<Slot<Self>>;
}

pub(super) struct Slots<T, const N: usize> {
    cells: Table<T, N>,
    free: Option<Slot<T>>,
    fresh: u32,
    live: usize,
}

impl<T: Cell, const N: usize> Slots<T, N> {
    pub(super) const fn new() -> Self {
        Self {
            cells: Table::fixed([T::EMPTY; N]),
            free: None,
            fresh: 0,
            live: 0,
        }
    }

    #[cfg(feature = "alloc")]
    pub(super) fn allocated() -> Self {
        Self {
            cells: Table::allocated(),
            ..Self::new()
        }
    }

    pub(super) const fn len(&self) -> usize {
        self.live
    }

    pub(super) fn needed(&self, additional: usize) -> Result<usize, Error> {
        let live = self.live.checked_add(additional).ok_or(Error::Overflow)?;
        if live > MAX_SLOTS {
            return Err(Error::Capacity);
        }
        Ok(self.cells.len().min(MAX_SLOTS).max(live))
    }

    pub(super) fn retained_bytes(&self) -> Result<usize, Error> {
        self.cells.retained_bytes()
    }

    pub(super) fn prepared(&self, needed: usize) -> bool {
        needed <= self.cells.len()
    }

    pub(super) fn prepare(
        &self,
        needed: usize,
        limit: usize,
        geometric: bool,
        remaining: &mut usize,
    ) -> Result<Growth<T>, Error> {
        self.cells.prepare(needed, limit, geometric, remaining)
    }

    pub(super) fn commit(&mut self, plan: Growth<T>, needed: usize) {
        self.cells.commit(plan, needed, || T::EMPTY);
    }

    /// Insert after the caller has reserved and committed capacity for this row.
    pub(super) fn insert(&mut self, cell: T) -> Slot<T> {
        debug_assert!(self.live < self.cells.len() && self.live < MAX_SLOTS);
        let slot = if let Some(slot) = self.free {
            self.free = self[slot].next_free();
            slot
        } else {
            let slot = Slot::from_word(NonZeroU32::MIN.saturating_add(self.fresh));
            self.fresh += 1;
            slot
        };
        self[slot] = cell;
        self.live += 1;
        slot
    }

    /// Remove only after the caller has unlinked the row from its owners.
    pub(super) fn remove(&mut self, slot: Slot<T>) {
        self.live -= 1;
        if self.live == 0 {
            self.free = None;
            self.fresh = 0;
        } else if slot.word().get() == self.fresh {
            self.fresh -= 1;
        } else {
            let recycled = T::recycled(self.free.replace(slot));
            self[slot] = recycled;
        }
    }

    #[cfg(feature = "alloc")]
    pub(super) fn reclaim(&mut self, floor: usize, copy_limit: usize) {
        let prefix = self.fresh as usize;
        if let Table::Allocated(cells) = &mut self.cells
            && prefix <= copy_limit
            && floor.max(prefix) <= cells.capacity() / 4
        {
            cells.truncate(prefix);
            gnunet_resources::reclaim_sparse_above(cells, floor);
        }
    }
}

impl<T, const N: usize> Index<Slot<T>> for Slots<T, N> {
    type Output = T;

    fn index(&self, slot: Slot<T>) -> &T {
        &self.cells[slot.index()]
    }
}

impl<T, const N: usize> IndexMut<Slot<T>> for Slots<T, N> {
    fn index_mut(&mut self, slot: Slot<T>) -> &mut T {
        &mut self.cells[slot.index()]
    }
}
