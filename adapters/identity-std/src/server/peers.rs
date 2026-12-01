//! Original sockets, indexed native deadlines, and parked input requests.

use super::{Client, Origin, Output};
use gnunet_resources::{PackedSlot, PackedSlotSet};
use gnunet_service_runtime::{framing::Framed, readiness::FramedSources};
use gnunet_types::Error;
use std::{task::Waker, time::Duration};
use tokio::time::Instant;

pub(super) struct Peer {
    pub(super) client: Client,
    pub(super) io: Framed<Origin>,
    pub(super) output: Output,
    pub(super) monitor: bool,
    pub(super) next_write: u64,
    pub(super) turn: Turn,
}

#[derive(Clone, Copy)]
pub(super) enum Turn {
    Read,
    Write,
}

impl Turn {
    pub(super) const fn other(self) -> Self {
        match self {
            Self::Read => Self::Write,
            Self::Write => Self::Read,
        }
    }
}

#[derive(Clone, Copy)]
pub(super) enum Wait {
    Storage,
    Inventory { retained: usize },
}

pub(super) struct Peers {
    rows: FramedSources<Peer>,
    eligible: PackedSlotSet,
    blocked: PackedSlotSet,
    blocked_at: Option<usize>,
    waiter_cursor: usize,
}

impl Peers {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: FramedSources::new(limit)?,
            eligible: PackedSlotSet::new(limit)?,
            blocked: PackedSlotSet::new(limit)?,
            blocked_at: None,
            waiter_cursor: 0,
        })
    }

    pub(super) fn insert(
        &mut self,
        first: Instant,
        build: impl FnOnce(PackedSlot) -> Result<Peer, Error>,
    ) -> Result<Client, Error> {
        let slot = self.rows.insert(first, |slot| {
            self.eligible.reserve(slot)?;
            self.blocked.reserve(slot)?;
            build(slot)
        })?;
        Ok(self.rows.get(slot).ok_or(Error::Stale)?.client.clone())
    }

    pub(super) fn remove(&mut self, slot: PackedSlot) -> Option<Peer> {
        let peer = self.rows.remove(slot)?;
        self.eligible.remove(slot);
        self.blocked.remove(slot);
        if self.blocked.first().is_none() {
            self.blocked_at = None;
        }
        if self.rows.is_empty() {
            self.eligible.clear();
            self.blocked.clear();
            self.waiter_cursor = 0;
        } else {
            let extent = self.rows.extent();
            self.eligible.reclaim(extent);
            self.blocked.reclaim(extent);
        }
        Some(peer)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn last_slot(&self) -> Option<PackedSlot> {
        self.rows.last_slot()
    }

    pub(super) fn get(&self, slot: PackedSlot) -> Option<&Peer> {
        self.rows.get(slot)
    }

    pub(super) fn get_mut(&mut self, slot: PackedSlot) -> Option<&mut Peer> {
        self.rows.get_mut(slot)
    }

    pub(super) fn at(&self, position: usize) -> Option<(PackedSlot, &Peer)> {
        self.rows.at(position)
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (PackedSlot, &Peer)> {
        self.rows.iter()
    }

    pub(super) fn find(&self, client: &Client) -> Option<PackedSlot> {
        (self.get(client.slot)?.client == *client).then_some(client.slot)
    }

    pub(super) fn begin(&self, owner: &Waker) -> bool {
        self.rows.begin(owner)
    }

    pub(super) fn next_ready(&self) -> Option<(PackedSlot, Waker)> {
        self.rows.next_ready()
    }

    pub(super) fn has_ready(&self) -> bool {
        self.rows.has_ready()
    }

    pub(super) fn schedule(&self, slot: PackedSlot) {
        self.rows.schedule(slot);
    }

    pub(super) fn schedule_all(&self) {
        self.rows.schedule_all();
    }

    pub(super) fn first_deadline(&self) -> Option<(Instant, PackedSlot)> {
        self.rows.first_deadline()
    }

    pub(super) fn expired(&self, slot: PackedSlot) -> bool {
        self.rows.expired(slot)
    }

    pub(super) fn received(
        &mut self,
        slot: PackedSlot,
        complete: bool,
        lifetime: Duration,
    ) -> Result<(), Error> {
        self.rows.received(slot, complete, lifetime)
    }

    pub(super) fn release_input(&mut self, slot: PackedSlot) -> Result<(), Error> {
        if !self
            .rows
            .get_mut(slot)
            .ok_or(Error::Stale)?
            .io
            .release_frame()
        {
            return Err(Error::Stale);
        }
        self.rows.settled_input(slot)
    }

    pub(super) fn arm_output(&mut self, slot: PackedSlot, lifetime: Duration) -> Result<(), Error> {
        self.rows.arm_output(slot, lifetime)
    }

    pub(super) fn settled_output(&mut self, slot: PackedSlot) -> Result<(), Error> {
        let peer = self.rows.get(slot).ok_or(Error::Stale)?;
        if peer.output.is_empty() && peer.io.queued_frames() == 0 {
            self.rows.settled_output(slot)?;
        }
        Ok(())
    }

    pub(super) fn park(&mut self, slot: PackedSlot, wait: Wait) -> Result<(), Error> {
        self.rows.get(slot).ok_or(Error::Stale)?;
        debug_assert!(
            !self.input_parked(slot),
            "only a dispatchable frame can park"
        );
        match wait {
            Wait::Storage => self.eligible.insert_reserved(slot),
            Wait::Inventory { retained } => {
                self.blocked.insert_reserved(slot);
                self.blocked_at = Some(self.blocked_at.map_or(retained, |used| used.max(retained)));
            }
        }
        Ok(())
    }

    pub(super) fn input_parked(&self, slot: PackedSlot) -> bool {
        self.eligible.first_from(slot.offset()) == Some(slot)
            || self.blocked.first_from(slot.offset()) == Some(slot)
    }

    pub(super) fn has_waiter(&self) -> bool {
        self.eligible.first().is_some()
    }

    pub(super) fn next_waiter(&mut self) -> Option<PackedSlot> {
        let slot = self
            .eligible
            .first_from(self.waiter_cursor)
            .or_else(|| self.eligible.first())?;
        self.eligible.remove(slot);
        self.waiter_cursor = slot.after();
        Some(slot)
    }

    pub(super) const fn inventory_blocked_at(&self) -> Option<usize> {
        self.blocked_at
    }

    pub(super) fn inventory_changed(&mut self) {
        // A blocked input gets one new attempt after an inventory change.
        // The eligible set is consumed one source at a time while storage is free.
        while let Some(slot) = self.blocked.first() {
            self.blocked.remove(slot);
            self.eligible.insert_reserved(slot);
        }
        self.blocked_at = None;
    }
}
