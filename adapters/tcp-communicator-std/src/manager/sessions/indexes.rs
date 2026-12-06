//! Rank metadata has stable offsets; session rows can move independently.

use super::Row;
use gnunet_resources::{PackedSlot, PackedSlots, reclaim_sparse, try_reserve_bounded};
use gnunet_types::{
    Error,
    slot_heap::{Cell, Heap},
};
use std::alloc::Layout;
use tokio::time::Instant;

#[derive(Clone, Copy)]
#[repr(usize)]
enum Index {
    Native,
    Proto,
    Logical,
    Retirement,
    ReplayClose,
}

impl Index {
    const COUNT: usize = Self::ReplayClose as usize + 1;
}

type Ranks = [Cell; Index::COUNT];

pub(super) struct Indexes {
    ranks: Vec<Ranks>,
    heaps: [Heap; Index::COUNT],
}

impl Indexes {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Layout::array::<Ranks>(limit).map_err(|_| Error::Capacity)?;
        Ok(Self {
            ranks: Vec::new(),
            heaps: Default::default(),
        })
    }

    pub(super) fn reserve(&mut self, slot: PackedSlot, limit: usize) -> Result<(), Error> {
        let additional = slot.after().saturating_sub(self.ranks.len());
        try_reserve_bounded(&mut self.ranks, limit, additional)
    }

    pub(super) fn attach(&mut self, slot: PackedSlot) {
        debug_assert!(slot.after() <= self.ranks.capacity());
        // A vacant slot's cell can still hold another row's heap entry.
        if slot.after() > self.ranks.len() {
            self.ranks.resize(slot.after(), [Cell::EMPTY; Index::COUNT]);
        }
    }

    pub(super) fn forget(&mut self, slot: PackedSlot, extent: usize) {
        // Retirement removed all keys before the row left the table. Every
        // remaining rank and slot is inside the new extent.
        debug_assert!(
            self.ranks[slot.offset()]
                .iter()
                .all(|cell| !cell.is_indexed())
        );
        debug_assert!(self.heaps.iter().all(|heap| heap.len() <= extent));
        self.ranks.truncate(extent);
        if extent == 0 {
            self.ranks = Vec::new();
        } else {
            reclaim_sparse(&mut self.ranks);
        }
    }

    fn first(&self, index: Index) -> Option<PackedSlot> {
        let index = index as usize;
        PackedSlot::from_offset(self.heaps[index].first(&self.ranks, |ranks| &ranks[index])?)
    }

    fn indexed(&self, index: Index, slot: PackedSlot) -> bool {
        self.ranks[slot.offset()][index as usize].is_indexed()
    }

    fn update<K: Ord>(
        &mut self,
        index: Index,
        rows: &PackedSlots<Row<'_>>,
        slot: PackedSlot,
        key: impl Fn(PackedSlot, &Row<'_>) -> Option<K>,
    ) {
        let index = index as usize;
        self.heaps[index].update(
            &mut self.ranks,
            slot.offset(),
            |ranks| &mut ranks[index],
            |_, offset| {
                let current = PackedSlot::from_offset(offset)?;
                key(current, rows.get(current)?)
            },
        );
    }

    pub(super) fn update_initial(&mut self, rows: &PackedSlots<Row<'_>>, slot: PackedSlot) {
        self.update(Index::Native, rows, slot, |_, row| row.native_target());
        self.update(Index::Proto, rows, slot, |_, row| row.proto_target());
    }

    pub(super) fn update_logical(&mut self, rows: &PackedSlots<Row<'_>>, slot: PackedSlot) {
        self.update(Index::Logical, rows, slot, |_, row| row.logical_target());
    }

    pub(super) fn update_retirement(
        &mut self,
        rows: &PackedSlots<Row<'_>>,
        slot: PackedSlot,
        eligible: bool,
    ) {
        if self.indexed(Index::Retirement, slot) != eligible {
            self.update(Index::Retirement, rows, slot, |_, row| row.retirement_key());
        }
    }

    pub(super) fn update_replay_close(
        &mut self,
        rows: &PackedSlots<Row<'_>>,
        slot: PackedSlot,
        pending: bool,
    ) {
        if self.replay_close_pending(slot) != pending {
            self.update(Index::ReplayClose, rows, slot, |current, row| {
                (current != slot || pending).then_some(row.key)
            });
        }
    }

    pub(super) fn native(&self, rows: &PackedSlots<Row<'_>>) -> Option<(PackedSlot, Instant)> {
        let slot = self.first(Index::Native)?;
        Some((slot, rows.get(slot)?.native_target()?.0))
    }

    pub(super) fn proto(&self, rows: &PackedSlots<Row<'_>>) -> Option<(PackedSlot, u64)> {
        let slot = self.first(Index::Proto)?;
        Some((slot, rows.get(slot)?.proto_target()?.0))
    }

    pub(super) fn logical(&self, rows: &PackedSlots<Row<'_>>) -> Option<(PackedSlot, u64)> {
        let slot = self.first(Index::Logical)?;
        Some((slot, rows.get(slot)?.logical_at?))
    }

    pub(super) fn retirement(&self) -> Option<PackedSlot> {
        self.first(Index::Retirement)
    }

    pub(super) fn replay_close(&self) -> Option<PackedSlot> {
        self.first(Index::ReplayClose)
    }

    fn replay_close_pending(&self, slot: PackedSlot) -> bool {
        self.indexed(Index::ReplayClose, slot)
    }
}
