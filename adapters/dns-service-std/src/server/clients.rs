//! Native connections indexed by original core slots, with packed live rows.

use super::{Client, Effect, Engine, Fault, client::App};
use gnunet_resources::{reclaim_sparse, try_reserve_bounded};
use gnunet_service_runtime::{framing::Framed, readiness::ReadySlots};
use gnunet_types::slot_heap::{Cell, Heap};
use std::{num::NonZeroUsize, task::Waker};
use tokio::time::Instant;

#[derive(Default)]
struct Slot {
    position: Option<NonZeroUsize>,
    rank: Cell,
}

impl Slot {
    fn position(&self) -> Option<usize> {
        Some(self.position?.get() - 1)
    }
}

pub(super) struct Clients<'id> {
    slots: Vec<Slot>,
    rows: Vec<App<'id>>,
    ready: ReadySlots,
    deadlines: Heap,
    limit: usize,
}

impl<'id> Clients<'id> {
    pub(super) fn new(limit: usize) -> Result<Self, Fault> {
        Ok(Self {
            slots: Vec::new(),
            rows: Vec::new(),
            ready: ReadySlots::new(limit)?,
            deadlines: Heap::default(),
            limit,
        })
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.len() == self.limit
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn attach(
        &mut self,
        core: &mut Engine<'id>,
        io: Framed<Effect<'id>>,
        until: Instant,
    ) -> Result<Client<'id>, Fault> {
        let (client, wake) = core.attach_client_with(|index| {
            if self.position(index).is_some() {
                return Err(Fault::Conflict);
            }
            try_reserve_bounded(&mut self.rows, self.limit, 1)?;
            let additional = (index + 1).saturating_sub(self.slots.len());
            try_reserve_bounded(&mut self.slots, self.limit, additional)?;
            self.ready.reserve(index)?;
            self.ready.install(index)
        })?;
        let index = client.slot_index();
        if index >= self.slots.len() {
            self.slots.resize_with(index + 1, Slot::default);
        }
        self.slots[index].position = NonZeroUsize::new(self.rows.len() + 1);
        self.rows.push(App::new(client, io, wake, until));
        self.update_deadline(index);
        Ok(client)
    }

    fn position(&self, index: usize) -> Option<usize> {
        self.slots.get(index)?.position()
    }

    fn locate(&self, client: Client<'id>) -> Option<usize> {
        let position = self.position(client.slot_index())?;
        (self.rows[position].client == client).then_some(position)
    }

    pub(super) fn get_mut(&mut self, client: Client<'id>) -> Option<&mut App<'id>> {
        let position = self.locate(client)?;
        Some(&mut self.rows[position])
    }

    pub(super) fn remove(&mut self, client: Client<'id>) -> Option<App<'id>> {
        let position = self.locate(client)?;
        let index = client.slot_index();
        self.ready.remove(index);
        self.slots[index].position = None;
        self.update_deadline(index);

        let original = self.rows.swap_remove(position);
        if let Some(moved) = self.rows.get(position) {
            self.slots[moved.client.slot_index()].position = NonZeroUsize::new(position + 1);
        }
        if self.rows.is_empty() {
            self.rows = Vec::new();
            self.slots = Vec::new();
        } else {
            while self
                .slots
                .last()
                .is_some_and(|slot| slot.position.is_none())
            {
                self.slots.pop();
            }
            reclaim_sparse(&mut self.rows);
            reclaim_sparse(&mut self.slots);
        }
        Some(original)
    }

    pub(super) fn take_all(&mut self) -> Vec<App<'id>> {
        self.ready.clear();
        self.slots = Vec::new();
        self.deadlines = Heap::default();
        std::mem::take(&mut self.rows)
    }

    fn update_deadline(&mut self, index: usize) {
        let rows = &self.rows;
        self.deadlines.update(
            &mut self.slots,
            index,
            |slot| &mut slot.rank,
            |slot, _| rows[slot.position()?].deadline(),
        );
    }

    pub(super) fn next_deadline(&self) -> Option<(Instant, Client<'id>)> {
        let index = self.deadlines.first(&self.slots, |slot| &slot.rank)?;
        let app = &self.rows[self.position(index)?];
        Some((app.deadline()?, app.client))
    }

    pub(super) fn begin(&self, owner: &Waker) -> bool {
        !self.rows.is_empty() && self.ready.begin(owner)
    }

    pub(super) fn pop_ready(&self) -> Option<Client<'id>> {
        while let Some(index) = self.ready.pop() {
            if let Some(position) = self.position(index) {
                return Some(self.rows[position].client);
            }
        }
        None
    }

    pub(super) fn is_pending(&self) -> bool {
        self.ready.is_pending()
    }

    pub(super) fn made_progress(
        &mut self,
        client: Client<'id>,
        previous_deadline: Option<Instant>,
    ) {
        if let Some(position) = self.locate(client) {
            let index = client.slot_index();
            if self.rows[position].deadline() != previous_deadline {
                self.update_deadline(index);
            }
            self.ready.schedule(index);
        }
    }
}
