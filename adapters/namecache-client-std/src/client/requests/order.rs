//! Exact indexes for the state projections that can wake or advance a request.

use super::Request;
use gnunet_resources::{PackedSlot, PackedSlots, reclaim_sparse, try_reserve_bounded};
use gnunet_types::{
    Error,
    slot_heap::{Cell, Heap},
};
use tokio::time::Instant;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
pub(super) enum Ready {
    Complete,
    Submit,
}

#[derive(Clone, Copy)]
pub(super) enum Schedule {
    Absent,
    Buffered(Instant),
    InFlight(Instant),
    Draining,
    Finished,
}

impl Schedule {
    pub(super) const fn ready(self) -> Option<Ready> {
        match self {
            Self::Buffered(_) => Some(Ready::Submit),
            Self::Finished => Some(Ready::Complete),
            _ => None,
        }
    }

    pub(super) const fn active(self) -> bool {
        self.hard().is_some()
    }

    pub(super) const fn hard(self) -> Option<Instant> {
        match self {
            Self::Buffered(at) | Self::InFlight(at) => Some(at),
            _ => None,
        }
    }
}

#[derive(Default)]
struct Ranks {
    ready: Cell,
    logical: Cell,
    hard: Cell,
}

#[derive(Default)]
pub(super) struct Order {
    ranks: Vec<Ranks>,
    ready: Heap,
    logical: Heap,
    hard: Heap,
    // Only the single physical write head can own a partial suffix.
    draining: Option<PackedSlot>,
}

impl Order {
    pub(super) fn reserve(&mut self, slot: PackedSlot, limit: usize) -> Result<(), Error> {
        let additional = slot.after().saturating_sub(self.ranks.len());
        if additional != 0 {
            try_reserve_bounded(&mut self.ranks, limit, additional)?;
            self.ranks.resize_with(slot.after(), Ranks::default);
        }
        Ok(())
    }

    pub(super) fn trim(&mut self, extent: usize) {
        self.ranks.truncate(extent);
        reclaim_sparse(&mut self.ranks);
    }

    pub(super) fn update(
        &mut self,
        rows: &PackedSlots<Request<'_>>,
        slot: PackedSlot,
        before: Schedule,
        after: Schedule,
    ) {
        let row = |offset| rows.get(PackedSlot::from_offset(offset)?);
        if before.ready() != after.ready() {
            self.ready.update(
                &mut self.ranks,
                slot.offset(),
                |rank| &mut rank.ready,
                |_, i| row(i)?.ready(),
            );
        }
        if before.active() != after.active() {
            self.logical.update(
                &mut self.ranks,
                slot.offset(),
                |rank| &mut rank.logical,
                |_, i| row(i)?.logical(),
            );
        }
        if before.hard() != after.hard() {
            self.hard.update(
                &mut self.ranks,
                slot.offset(),
                |rank| &mut rank.hard,
                |_, i| row(i)?.hard(),
            );
        }
        match (before, after) {
            (Schedule::Draining, Schedule::Draining) => {}
            (Schedule::Draining, _) => {
                debug_assert_eq!(self.draining, Some(slot));
                self.draining = None;
            }
            (_, Schedule::Draining) => {
                debug_assert!(self.draining.is_none());
                self.draining = Some(slot);
            }
            _ => {}
        }
    }

    fn first<'id, K>(
        &self,
        rows: &PackedSlots<Request<'id>>,
        heap: &Heap,
        cell: impl Fn(&Ranks) -> &Cell,
        key: impl FnOnce(&Request<'id>) -> Option<K>,
    ) -> Option<(K, PackedSlot)> {
        let slot = PackedSlot::from_offset(heap.first(&self.ranks, cell)?)?;
        Some((key(rows.get(slot)?)?, slot))
    }

    pub(super) fn next_ready(
        &self,
        rows: &PackedSlots<Request<'_>>,
    ) -> Option<(Ready, PackedSlot)> {
        self.first(rows, &self.ready, |rank| &rank.ready, Request::ready)
            .map(|((ready, _), slot)| (ready, slot))
    }

    pub(super) fn next_logical(
        &self,
        rows: &PackedSlots<Request<'_>>,
    ) -> Option<(u64, PackedSlot)> {
        self.first(rows, &self.logical, |rank| &rank.logical, Request::logical)
    }

    pub(super) fn next_hard(
        &self,
        rows: &PackedSlots<Request<'_>>,
    ) -> Option<(Instant, PackedSlot)> {
        self.first(rows, &self.hard, |rank| &rank.hard, Request::hard)
    }

    pub(super) fn drain_deadline(&self, rows: &PackedSlots<Request<'_>>) -> Option<Instant> {
        rows.get(self.draining?)?.drain()
    }
}
