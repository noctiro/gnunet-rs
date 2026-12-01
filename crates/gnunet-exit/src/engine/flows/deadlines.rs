//! A minimum heap of live flow slots; each record owns its inverse rank.

use super::{PackedSlot, PackedSlots, Record, Vec, reclaim_sparse, try_reserve_bounded};
use crate::engine::retirement::Wake;
use gnunet_types::Error;

#[derive(Default)]
pub(super) struct Deadlines {
    slots: Vec<PackedSlot>,
}

impl Deadlines {
    pub(super) fn reserve(&mut self, limit: usize) -> Result<(), Error> {
        try_reserve_bounded(&mut self.slots, limit, 1)
    }

    pub(super) fn insert(&mut self, rows: &mut PackedSlots<Record>, slot: PackedSlot) {
        let rank = self.slots.len();
        self.slots.push(slot);
        Self::locate(rows, slot, rank);
        self.sift_up(rows, rank);
    }

    pub(super) fn first(&self, rows: &PackedSlots<Record>) -> Option<(PackedSlot, Wake)> {
        let slot = *self.slots.first()?;
        Some((slot, rows.get(slot)?.wake()?))
    }

    pub(super) fn update(&mut self, rows: &mut PackedSlots<Record>, rank: usize) {
        if !self.sift_up(rows, rank) {
            self.sift_down(rows, rank);
        }
    }

    pub(super) fn remove_first(&mut self, rows: &mut PackedSlots<Record>) {
        self.slots.swap_remove(0);
        if let Some(&moved) = self.slots.first() {
            Self::locate(rows, moved, 0);
            self.sift_down(rows, 0);
        }
    }

    pub(super) fn rebuild(&mut self, rows: &mut PackedSlots<Record>) {
        for rank in (0..self.slots.len() / 2).rev() {
            self.sift_down(rows, rank);
        }
    }

    pub(super) fn reclaim(&mut self) {
        reclaim_sparse(&mut self.slots);
    }

    fn locate(rows: &mut PackedSlots<Record>, slot: PackedSlot, rank: usize) {
        if let Some(record) = rows.get_mut(slot) {
            record.rank = rank as u32;
        } else {
            debug_assert!(false, "deadline slot must own a live flow");
        }
    }

    fn precedes(&self, rows: &PackedSlots<Record>, a: usize, b: usize) -> bool {
        let priority = |slot| {
            let at = rows.get(slot).and_then(Record::wake).map(Wake::at);
            (at.is_none(), at.unwrap_or_default(), slot)
        };
        priority(self.slots[a]) < priority(self.slots[b])
    }

    fn swap(&mut self, rows: &mut PackedSlots<Record>, a: usize, b: usize) {
        self.slots.swap(a, b);
        Self::locate(rows, self.slots[a], a);
        Self::locate(rows, self.slots[b], b);
    }

    fn sift_up(&mut self, rows: &mut PackedSlots<Record>, mut rank: usize) -> bool {
        let original = rank;
        while rank != 0 {
            let parent = (rank - 1) / 2;
            if !self.precedes(rows, rank, parent) {
                break;
            }
            self.swap(rows, rank, parent);
            rank = parent;
        }
        rank != original
    }

    fn sift_down(&mut self, rows: &mut PackedSlots<Record>, mut rank: usize) {
        while rank < self.slots.len() / 2 {
            let left = 2 * rank + 1;
            let right = left + 1;
            let child = if right < self.slots.len() && self.precedes(rows, right, left) {
                right
            } else {
                left
            };
            if !self.precedes(rows, child, rank) {
                break;
            }
            self.swap(rows, rank, child);
            rank = child;
        }
    }
}
