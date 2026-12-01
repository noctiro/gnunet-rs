//! Two fixed indexes over original route slots: alarm time and output size.

use gnunet_types::slot_heap::{Cell, Heap};

/// Scratch space for one route's timer and deferred output indexes.
#[derive(Clone, Copy, Debug, Default)]
pub struct RouteWorkSlot([Cell; 2]);

impl RouteWorkSlot {
    /// An empty pair of index entries.
    #[must_use]
    pub const fn new() -> Self {
        Self([Cell::EMPTY; 2])
    }
}

#[derive(Clone, Copy)]
pub(super) enum Order {
    Alarm,
    Output,
}

pub(super) struct Work<'a> {
    rows: &'a mut [RouteWorkSlot],
    indexes: [Heap; 2],
}

impl<'a> Work<'a> {
    pub(super) fn new(rows: &'a mut [RouteWorkSlot]) -> Self {
        rows.fill(RouteWorkSlot::new());
        Self {
            rows,
            indexes: Default::default(),
        }
    }

    pub(super) fn first(&self, order: Order) -> Option<usize> {
        let order = order as usize;
        self.indexes[order].first(self.rows, |row| &row.0[order])
    }

    pub(super) fn update<K: Ord>(
        &mut self,
        order: Order,
        slot: usize,
        key: impl Fn(usize) -> Option<K>,
    ) {
        let order = order as usize;
        self.indexes[order].update(
            self.rows,
            slot,
            |row| &mut row.0[order],
            |_, index| key(index),
        );
    }
}
