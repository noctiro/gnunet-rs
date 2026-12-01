//! Deadlines keep only their heap cells at the stable native slot offsets.

use super::{Client, ClientSlot, Error, Instant};
use gnunet_resources::{PackedSlots, reclaim_sparse, try_reserve_bounded};
use gnunet_types::slot_heap::{Cell, Heap};

#[derive(Default)]
struct Entry {
    native: Cell,
    dv: Cell,
}

#[derive(Default)]
pub(super) struct Alarms {
    entries: Vec<Entry>,
    native: Heap,
    dv: Heap,
}

impl Alarms {
    pub(super) fn reserve(&mut self, slot: ClientSlot, limit: usize) -> Result<(), Error> {
        let needed = slot.after().saturating_sub(self.entries.len());
        try_reserve_bounded(&mut self.entries, limit, needed)?;
        if needed != 0 {
            self.entries.resize_with(slot.after(), Entry::default);
        }
        Ok(())
    }

    pub(super) fn update_native(&mut self, rows: &PackedSlots<Client>, slot: ClientSlot) {
        self.native.update(
            &mut self.entries,
            slot.offset(),
            |entry| &mut entry.native,
            |_, offset| {
                rows.get(ClientSlot::from_offset(offset)?)
                    .map(Client::native_target)
            },
        );
    }

    pub(super) fn update_dv(&mut self, rows: &PackedSlots<Client>, slot: ClientSlot) {
        self.dv.update(
            &mut self.entries,
            slot.offset(),
            |entry| &mut entry.dv,
            |_, offset| {
                let client = rows.get(ClientSlot::from_offset(offset)?)?;
                Some((client.dv.first_target()?, client.id.diagnostic()))
            },
        );
    }

    pub(super) fn native_target(&self, rows: &PackedSlots<Client>) -> Option<Instant> {
        let offset = self.native.first(&self.entries, |entry| &entry.native)?;
        Some(rows.get(ClientSlot::from_offset(offset)?)?.native_target())
    }

    pub(super) fn first_dv(&self) -> Option<ClientSlot> {
        ClientSlot::from_offset(self.dv.first(&self.entries, |entry| &entry.dv)?)
    }

    pub(super) fn remove(&mut self, rows: &PackedSlots<Client>, slot: ClientSlot) {
        self.update_native(rows, slot);
        self.update_dv(rows, slot);
        if rows.is_empty() {
            self.entries = Vec::new();
        } else {
            self.entries.truncate(rows.extent());
            reclaim_sparse(&mut self.entries);
        }
    }
}
