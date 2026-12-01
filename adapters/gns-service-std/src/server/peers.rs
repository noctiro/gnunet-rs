//! Connection ownership, native readiness and admission credit.

use super::{Fault, Limits, Peer, PeerId, peer::Credit};
use crate::slot_fifo::{Fifo, Links};
use gnunet_resources::{PackedSlot, PackedSlotHeap, PackedSlots};
use gnunet_service_runtime::{connection::Connection, readiness::ReadySlots};
use std::task::Waker;
use tokio::time::Instant;

struct Row<'p> {
    peer: Peer<'p>,
    wake: Waker,
    admission: Links,
}

impl Row<'_> {
    fn deadline(&self) -> Option<Instant> {
        self.peer.deadline()
    }

    #[expect(
        clippy::expect_used,
        reason = "admission links only refer to live peer rows"
    )]
    fn admission(rows: &mut PackedSlots<Self>, slot: PackedSlot) -> &mut Links {
        &mut rows.get_mut(slot).expect("live admission waiter").admission
    }
}

pub(super) struct Peers<'p> {
    rows: PackedSlots<Row<'p>>,
    ready: ReadySlots,
    deadlines: PackedSlotHeap,
    admission: Fifo,
}

impl<'p> Peers<'p> {
    pub(super) fn new(limit: usize) -> Result<Self, Fault> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            ready: ReadySlots::new(limit)?,
            deadlines: PackedSlotHeap::default(),
            admission: Fifo::default(),
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn first_slot(&self) -> Option<PackedSlot> {
        self.rows.at(0).map(|(slot, _)| slot)
    }

    pub(super) fn attach(
        &mut self,
        owner: &'p u8,
        serial: u64,
        connection: Connection,
        limits: Limits,
    ) -> Result<PeerId<'p>, Fault> {
        let limit = self.rows.limit();
        let entry = self.rows.reserve_entry()?;
        let slot = entry.slot();
        let id = PeerId {
            owner,
            serial,
            slot,
        };
        self.ready.reserve(slot.offset())?;
        self.deadlines.reserve(slot, limit)?;
        let peer = Peer::new(id, connection, limits)?;
        let wake = self.ready.install(slot.offset())?;
        entry.insert(Row {
            peer,
            wake,
            admission: Links::default(),
        });
        self.deadlines.attach(slot);
        Ok(id)
    }

    pub(super) fn get(&self, slot: PackedSlot) -> Option<&Peer<'p>> {
        self.rows.get(slot).map(|row| &row.peer)
    }

    /// Mutations that change the current minimum must update its indexed key.
    pub(super) fn edit<T>(
        &mut self,
        slot: PackedSlot,
        edit: impl FnOnce(&mut Peer<'p>, &Waker) -> T,
    ) -> Option<T> {
        let row = self.rows.get_mut(slot)?;
        let previous = row.deadline();
        let result = edit(&mut row.peer, &row.wake);
        if row.deadline() != previous {
            self.deadlines.update(&self.rows, slot, Row::deadline);
        }
        Some(result)
    }

    pub(super) fn remove(&mut self, slot: PackedSlot) -> Option<Peer<'p>> {
        self.rows.get(slot)?;
        self.admission.remove(&mut self.rows, slot, Row::admission);
        self.ready.remove(slot.offset());
        let row = self.rows.remove_retaining_initial_capacity(slot)?;
        self.deadlines.remove(&self.rows, slot, Row::deadline);
        self.rows.reclaim_sparse_capacity();
        Some(row.peer)
    }

    pub(super) fn next_deadline(&self) -> Option<(Instant, PackedSlot)> {
        self.deadlines.first(&self.rows, Row::deadline)
    }

    pub(super) fn schedule(&self, slot: PackedSlot) {
        self.ready.schedule(slot.offset());
    }

    pub(super) fn schedule_all(&self) {
        self.ready.schedule_all();
    }

    pub(super) fn begin(&self, owner: &Waker) -> bool {
        !self.rows.is_empty() && self.ready.begin(owner)
    }

    pub(super) fn next_io(&self) -> Option<PackedSlot> {
        PackedSlot::from_offset(self.ready.pop()?)
    }

    pub(super) fn await_admission(&mut self, slot: PackedSlot) -> Result<(), Fault> {
        let row = self.rows.get_mut(slot).ok_or(Fault::Stale)?;
        row.peer.input.block(Credit::Admission)?;
        self.admission
            .schedule(&mut self.rows, slot, Row::admission);
        Ok(())
    }

    pub(super) fn next_admission(&mut self) -> Option<PackedSlot> {
        let slot = self.admission.pop(&mut self.rows, Row::admission)?;
        self.rows
            .get_mut(slot)?
            .peer
            .input
            .release_credit(Credit::Admission);
        Some(slot)
    }
}
