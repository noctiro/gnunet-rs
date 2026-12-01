//! Deadline and admission-order indexes over the same dense callback rows.

use super::{Callback, Reply};
use gnunet_types::slot_heap::{Cell, Heap};
use tokio::time::Instant;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Membership {
    Live,
    Removed,
}

pub(super) struct Entry {
    pub(super) callback: Callback,
    native: Cell,
    canonical: Cell,
    drop_ready: Cell,
    reply_ready: Cell,
}

impl Entry {
    pub(super) const fn new(callback: Callback) -> Self {
        Self {
            callback,
            native: Cell::EMPTY,
            canonical: Cell::EMPTY,
            drop_ready: Cell::EMPTY,
            reply_ready: Cell::EMPTY,
        }
    }
}

#[derive(Default)]
pub(super) struct Schedule {
    native: Heap,
    canonical: Heap,
    drop_ready: Heap,
    reply_ready: Heap,
}

fn update<K: Ord>(
    heap: &mut Heap,
    rows: &mut [Entry],
    index: usize,
    membership: Membership,
    cell: impl Fn(&mut Entry) -> &mut Cell,
    key: impl Fn(&Callback) -> Option<K>,
) {
    heap.update(rows, index, cell, |row, candidate| {
        if candidate == index && membership == Membership::Removed {
            None
        } else {
            key(&row.callback)
        }
    });
}

impl Schedule {
    pub(super) fn timing(&mut self, rows: &mut [Entry], index: usize, state: Membership) {
        update(
            &mut self.native,
            rows,
            index,
            state,
            |row| &mut row.native,
            |callback| Some(callback.native),
        );
        update(
            &mut self.canonical,
            rows,
            index,
            state,
            |row| &mut row.canonical,
            |callback| callback.canonical,
        );
    }

    pub(super) fn output(&mut self, rows: &mut [Entry], index: usize, state: Membership) {
        update(
            &mut self.drop_ready,
            rows,
            index,
            state,
            |row| &mut row.drop_ready,
            |callback| {
                (callback.canonical.is_none() && matches!(callback.reply, Reply::Awaiting))
                    .then_some(callback.key.serial)
            },
        );
        update(
            &mut self.reply_ready,
            rows,
            index,
            state,
            |row| &mut row.reply_ready,
            |callback| matches!(callback.reply, Reply::Ready(_)).then_some(callback.key.serial),
        );
    }

    pub(super) fn remove(&mut self, rows: &mut [Entry], index: usize) {
        self.timing(rows, index, Membership::Removed);
        self.output(rows, index, Membership::Removed);
    }

    pub(super) fn next_native(&self, rows: &[Entry]) -> Option<Instant> {
        let position = self.native.first(rows, |row| &row.native)?;
        Some(rows[position].callback.native)
    }

    pub(super) fn due(&self, rows: &[Entry], now: u64) -> Option<usize> {
        let position = self.canonical.first(rows, |row| &row.canonical)?;
        (rows[position].callback.canonical?.get() <= now).then_some(position)
    }

    pub(super) fn next_drop(&self, rows: &[Entry]) -> Option<usize> {
        self.drop_ready.first(rows, |row| &row.drop_ready)
    }

    pub(super) fn next_reply(&self, rows: &[Entry]) -> Option<usize> {
        self.reply_ready.first(rows, |row| &row.reply_ready)
    }
}
