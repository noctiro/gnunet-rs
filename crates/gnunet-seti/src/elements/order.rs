//! Best-fit vacancy lookup over a fixed capacity order.

use super::ElementSlot;
use gnunet_types::slot_vacancies::{Cell as VacancyBits, Vacancies};

pub(super) struct Cell {
    row_at_rank: u32,
    bits: VacancyBits,
}

impl Cell {
    pub(super) const EMPTY: Self = Self {
        row_at_rank: 0,
        bits: VacancyBits::EMPTY,
    };
}

pub(super) struct Vacancy {
    pub(super) row: usize,
    rank: usize,
}

pub(super) struct CapacityOrder(Vacancies);

impl CapacityOrder {
    pub(super) fn new(slots: &mut [ElementSlot<'_>], count: u32) -> Self {
        for (row, slot) in (0..count).zip(slots.iter_mut()) {
            slot.order.row_at_rank = row;
        }
        if slots
            .windows(2)
            .any(|pair| pair[0].bytes.limit() > pair[1].bytes.limit())
        {
            sort_ranks(slots);
        }
        Self(Vacancies::new(slots, |slot| &mut slot.order.bits))
    }

    pub(super) fn first(&self, slots: &[ElementSlot<'_>], length: usize) -> Option<Vacancy> {
        let minimum = slots.partition_point(|slot| key(slots, slot.order.row_at_rank).0 < length);
        let rank = self
            .0
            .first_at_or_after(slots, minimum, |slot| &slot.order.bits)?;
        Some(Vacancy {
            row: slots[rank].order.row_at_rank as usize,
            rank,
        })
    }

    pub(super) fn occupy(&mut self, slots: &mut [ElementSlot<'_>], vacancy: Vacancy) {
        self.0
            .occupy(slots, vacancy.rank, |slot| &mut slot.order.bits);
    }

    pub(super) fn release(&mut self, slots: &mut [ElementSlot<'_>], row: usize) {
        let row = row as u32;
        let released = key(slots, row);
        let rank = slots.partition_point(|slot| key(slots, slot.order.row_at_rank) < released);
        debug_assert_eq!(slots[rank].order.row_at_rank, row);
        self.0.release(slots, rank, |slot| &mut slot.order.bits);
    }
}

fn key(slots: &[ElementSlot<'_>], row: u32) -> (usize, u32) {
    (slots[row as usize].bytes.limit(), row)
}

// Heapsort only the rank-to-row fields; element buffers stay in their original slots.
fn sort_ranks(slots: &mut [ElementSlot<'_>]) {
    let len = slots.len();
    for root in (0..len / 2).rev() {
        sift(slots, root, len);
    }
    for end in (1..len).rev() {
        let (head, tail) = slots.split_at_mut(end);
        core::mem::swap(
            &mut head[0].order.row_at_rank,
            &mut tail[0].order.row_at_rank,
        );
        sift(slots, 0, end);
    }
}

fn sift(slots: &mut [ElementSlot<'_>], mut root: usize, end: usize) {
    let row = slots[root].order.row_at_rank;
    let rank_key = key(slots, row);
    while root < end / 2 {
        let mut child = 2 * root + 1;
        let mut below = slots[child].order.row_at_rank;
        if child + 1 < end {
            let right = slots[child + 1].order.row_at_rank;
            if key(slots, right) > key(slots, below) {
                child += 1;
                below = right;
            }
        }
        if rank_key >= key(slots, below) {
            break;
        }
        slots[root].order.row_at_rank = below;
        root = child;
    }
    slots[root].order.row_at_rank = row;
}
