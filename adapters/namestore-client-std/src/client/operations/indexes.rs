//! Allocation-order, RID, and deadline lookup for concurrent operations.
use super::State;
use gnunet_resources::{PackedSlot, PackedSlots, reclaim_sparse, try_reserve_bounded};
use gnunet_types::{
    Error as Fault,
    slot_heap::{Cell, Heap},
};
use std::{collections::HashMap, num::NonZeroU64};
use tokio::time::Instant;

#[derive(Clone, Copy)]
enum Queue {
    Send,
    Completion,
    Logical,
    Native,
}

const QUEUES: usize = Queue::Native as usize + 1;

// Each ordered view binds its heap position to the key that owns that order.
pub(super) struct Order<K> {
    queue: Queue,
    key: fn(&State) -> Option<K>,
}

impl<K> Order<K> {
    pub(super) fn key(&self, state: &State) -> Option<K> {
        (self.key)(state)
    }
}

pub(super) const SENDS: Order<NonZeroU64> = Order {
    queue: Queue::Send,
    key: State::send_order,
};
pub(super) const COMPLETIONS: Order<NonZeroU64> = Order {
    queue: Queue::Completion,
    key: State::completion_order,
};
pub(super) const LOGICAL: Order<u64> = Order {
    queue: Queue::Logical,
    key: State::logical,
};
pub(super) const NATIVE: Order<Instant> = Order {
    queue: Queue::Native,
    key: State::native,
};

#[derive(Default)]
pub(super) struct Indexes {
    rids: HashMap<u32, PackedSlot>,
    // All queue ranks for a slot grow in one bounded allocation.
    ranks: Vec<[Cell; QUEUES]>,
    heaps: [Heap; QUEUES],
}

impl Indexes {
    pub(super) fn for_rid(&self, rid: u32) -> Option<PackedSlot> {
        self.rids.get(&rid).copied()
    }

    pub(super) fn reserve(&mut self, slot: PackedSlot, limit: usize) -> Result<(), Fault> {
        self.rids.try_reserve(1).map_err(|_| Fault::Capacity)?;
        let additional = slot.after().saturating_sub(self.ranks.len());
        try_reserve_bounded(&mut self.ranks, limit, additional)
    }

    pub(super) fn attach(&mut self, rows: &PackedSlots<State>, slot: PackedSlot, state: &State) {
        if self.ranks.len() < slot.after() {
            self.ranks.resize(slot.after(), [Cell::EMPTY; QUEUES]);
        }
        if state.completion_order().is_some() {
            self.update(rows, slot, COMPLETIONS);
        } else {
            let previous = self.rids.insert(state.rid, slot);
            debug_assert!(previous.is_none());
            self.update(rows, slot, SENDS);
            self.update_deadlines(rows, slot);
        }
    }

    pub(super) fn first<K: Ord>(
        &self,
        rows: &PackedSlots<State>,
        order: Order<K>,
    ) -> Option<(K, PackedSlot)> {
        let index = order.queue as usize;
        let slot =
            PackedSlot::from_offset(self.heaps[index].first(&self.ranks, |row| &row[index])?)?;
        Some((order.key(rows.get(slot)?)?, slot))
    }

    pub(super) fn update<K: Ord>(
        &mut self,
        rows: &PackedSlots<State>,
        slot: PackedSlot,
        order: Order<K>,
    ) {
        let index = order.queue as usize;
        self.heaps[index].update(
            &mut self.ranks,
            slot.offset(),
            |row| &mut row[index],
            |_, offset| order.key(rows.get(PackedSlot::from_offset(offset)?)?),
        );
    }

    pub(super) fn update_deadlines(&mut self, rows: &PackedSlots<State>, slot: PackedSlot) {
        self.update(rows, slot, LOGICAL);
        self.update(rows, slot, NATIVE);
    }

    pub(super) fn finish(&mut self, rows: &PackedSlots<State>, slot: PackedSlot, rid: u32) {
        let previous = self.rids.remove(&rid);
        debug_assert_eq!(previous, Some(slot));
        self.update(rows, slot, SENDS);
        self.update_deadlines(rows, slot);
        self.update(rows, slot, COMPLETIONS);
    }

    pub(super) fn reclaim(&mut self, rows: &PackedSlots<State>, slot: PackedSlot) {
        // Terminal rows have already left the send and deadline queues.
        self.update(rows, slot, COMPLETIONS);
        self.ranks.truncate(rows.extent());
        reclaim_sparse(&mut self.ranks);
        let capacity = self.rids.capacity();
        if capacity > 7 && self.rids.len() <= capacity / 4 {
            let mut compact = HashMap::new();
            if compact.try_reserve((self.rids.len() * 2).max(4)).is_ok() {
                compact.extend(self.rids.drain());
                self.rids = compact;
            }
        }
    }
}
