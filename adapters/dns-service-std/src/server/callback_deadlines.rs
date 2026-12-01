//! Monotonic deadlines for admitted callback effects in their original request slots.

use super::{Client, Effect, Fault, core::Destination};
use crate::core::Request;
use gnunet_resources::try_reserve_bounded;
use gnunet_types::slot_heap::{Cell, Heap};
use tokio::time::Instant;

#[derive(Clone, Copy)]
struct Pending<'id> {
    effect: Effect<'id>,
    until: Instant,
}

#[derive(Default)]
struct Slot<'id> {
    pending: Option<Pending<'id>>,
    rank: Cell,
}

pub(super) struct CallbackDeadlines<'id> {
    slots: Vec<Slot<'id>>,
    due: Heap,
    limit: usize,
}

impl<'id> CallbackDeadlines<'id> {
    pub(super) fn new(limit: usize) -> Self {
        Self {
            slots: Vec::new(),
            due: Heap::default(),
            limit,
        }
    }

    pub(super) fn reserve(&mut self, request: Request<'id>) -> Result<(), Fault> {
        let index = request.slot_index();
        if let Some(slot) = self.slots.get(index) {
            return if slot.pending.is_none() {
                Ok(())
            } else {
                Err(Fault::Conflict)
            };
        }
        let additional = index + 1 - self.slots.len();
        try_reserve_bounded(&mut self.slots, self.limit, additional)?;
        self.slots.resize_with(index + 1, Slot::default);
        Ok(())
    }

    pub(super) fn arm(&mut self, effect: Effect<'id>, until: Instant) {
        let index = effect.request().slot_index();
        self.slots[index].pending = Some(Pending { effect, until });
        self.reindex(index);
    }

    pub(super) fn remove(&mut self, effect: Effect<'id>) {
        let index = effect.request().slot_index();
        if let Some(slot) = self.slots.get_mut(index)
            && slot.pending.is_some_and(|pending| pending.effect == effect)
        {
            slot.pending = None;
            self.reindex(index);
        }
    }

    fn reindex(&mut self, index: usize) {
        self.due.update(
            &mut self.slots,
            index,
            |slot| &mut slot.rank,
            |slot, _| slot.pending.map(|pending| pending.until),
        );
    }

    pub(super) fn first(&self) -> Option<(Instant, Client<'id>)> {
        let index = self.due.first(&self.slots, |slot| &slot.rank)?;
        let pending = self.slots[index].pending?;
        let Destination::Client(client) = pending.effect.destination() else {
            return None;
        };
        Some((pending.until, client))
    }

    pub(super) fn clear(&mut self) {
        self.due = Heap::default();
        self.slots = Vec::new();
    }
}
