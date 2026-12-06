//! Minimum heap over stable caller-owned slots, without allocating a second table.

use core::num::NonZeroU32;

/// Heap metadata stored next to a record in its original slot.
///
/// A cell can hold another slot's rank entry even when its own record is absent.
/// Leave it in place when releasing or reusing the record.
#[derive(Clone, Copy, Debug, Default)]
pub struct Cell {
    slot_at_rank: u32,
    rank_of_slot: Option<NonZeroU32>,
}

impl Cell {
    /// A cell for a newly initialized heap and table.
    pub const EMPTY: Self = Self {
        slot_at_rank: 0,
        rank_of_slot: None,
    };

    /// Whether this slot currently has a key in its heap.
    #[must_use]
    pub const fn is_indexed(&self) -> bool {
        self.rank_of_slot.is_some()
    }
}

/// Allocation-free minimum heap with direct rank lookup for each stable slot.
///
/// Use one heap and one set of cells with one original table of at most
/// `u32::MAX` rows. Initialize all cells empty before the first insertion.
#[derive(Debug, Default)]
pub struct Heap {
    len: usize,
}

impl Heap {
    /// Number of slots with a key in this index.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Whether there are no indexed slots.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Return the slot with the smallest key, breaking ties by slot index.
    ///
    /// # Panics
    ///
    /// Panics if the supplied table is empty while the heap contains entries.
    pub fn first<T>(&self, rows: &[T], cell: impl FnOnce(&T) -> &Cell) -> Option<usize> {
        (!self.is_empty()).then(|| cell(&rows[0]).slot_at_rank as usize)
    }

    /// Visit indexed slots with parents before children. Return false to skip a subtree.
    ///
    /// For a deadline cutoff, stop descending when a slot is past the cutoff:
    /// every key below it is at least as large. Use the same cells as for updates.
    ///
    /// # Panics
    ///
    /// Panics if the table does not contain the heap's cells.
    pub fn visit<T>(
        &self,
        rows: &[T],
        cell: impl Fn(&T) -> &Cell,
        mut descend: impl FnMut(usize) -> bool,
    ) {
        fn subtree<T>(
            ranks: &[T],
            rank: usize,
            cell: &impl Fn(&T) -> &Cell,
            descend: &mut impl FnMut(usize) -> bool,
        ) {
            if descend(cell(&ranks[rank]).slot_at_rank as usize) && rank < ranks.len() / 2 {
                let left = rank * 2 + 1;
                subtree(ranks, left, cell, descend);
                if left + 1 < ranks.len() {
                    subtree(ranks, left + 1, cell, descend);
                }
            }
        }

        if !self.is_empty() {
            subtree(&rows[..self.len], 0, &cell, &mut descend);
        }
    }

    /// Update one slot after its key changes. A key of `None` removes the slot.
    /// Other slots must retain their previous keys until their own updates.
    ///
    /// # Panics
    ///
    /// Panics if the slot is outside the table or if the table and cells do not
    /// belong to this heap.
    pub fn update<T, K: Ord>(
        &mut self,
        rows: &mut [T],
        slot: usize,
        cell: impl Fn(&mut T) -> &mut Cell,
        key: impl Fn(&T, usize) -> Option<K>,
    ) {
        debug_assert!(u32::try_from(rows.len()).is_ok());
        let old_rank = cell(&mut rows[slot]).rank_of_slot;
        let priority = key(&rows[slot], slot);
        let (rank, moved, priority) = match (old_rank, priority) {
            (None, None) => return,
            (None, desired @ Some(_)) => {
                let rank = self.len;
                self.len += 1;
                (rank, slot, desired)
            }
            (Some(rank), desired @ Some(_)) => (rank.get() as usize - 1, slot, desired),
            (Some(rank), None) => {
                cell(&mut rows[slot]).rank_of_slot = None;
                let rank = rank.get() as usize - 1;
                self.len -= 1;
                if rank == self.len {
                    return;
                }
                let moved = cell(&mut rows[self.len]).slot_at_rank as usize;
                (rank, moved, key(&rows[moved], moved))
            }
        };
        debug_assert!(priority.is_some());
        let priority = (priority, moved);
        let put = |rows: &mut [T], rank: usize, slot: usize| {
            cell(&mut rows[rank]).slot_at_rank = slot as u32;
            cell(&mut rows[slot]).rank_of_slot = NonZeroU32::new(rank as u32 + 1);
        };
        let mut hole = rank;
        while hole != 0 {
            let parent = (hole - 1) / 2;
            let above = cell(&mut rows[parent]).slot_at_rank as usize;
            if priority >= (key(&rows[above], above), above) {
                break;
            }
            put(rows, hole, above);
            hole = parent;
        }
        if hole == rank {
            while hole < self.len / 2 {
                let left = hole * 2 + 1;
                let right = left + 1;
                let mut child = left;
                let below = cell(&mut rows[left]).slot_at_rank as usize;
                let mut child_key = (key(&rows[below], below), below);
                if right < self.len {
                    let sibling = cell(&mut rows[right]).slot_at_rank as usize;
                    let sibling_key = (key(&rows[sibling], sibling), sibling);
                    if sibling_key < child_key {
                        child = right;
                        child_key = sibling_key;
                    }
                }
                if priority <= child_key {
                    break;
                }
                put(rows, hole, child_key.1);
                hole = child;
            }
        }
        put(rows, hole, moved);
    }
}
