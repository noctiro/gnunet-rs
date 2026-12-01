//! Accepted IPC sources and their independently ordered clock bounds.

use super::{Bound, Error, Fault, Write, bound};
use gnunet_resources::{PackedSlot, PackedSlotHeap, PackedSlotSet};
use gnunet_service_runtime::{framing::Framed, readiness::ReadySources};
use std::{task::Waker, time::Duration};
use tokio::time::Instant;

#[derive(Default)]
struct Lifetimes {
    first: Option<Bound>,
    input: Option<Bound>,
    output: Option<Bound>,
}

impl Lifetimes {
    fn bounds(&self) -> impl Iterator<Item = Bound> {
        [self.first, self.input, self.output].into_iter().flatten()
    }
}

pub(super) struct Peer {
    pub(super) serial: u64,
    pub(super) io: Framed<Write>,
    pub(super) next_request: u64,
    pub(super) busy: Option<u64>,
    lifetimes: Lifetimes,
}

impl Peer {
    fn native_due(&self) -> Option<Instant> {
        self.lifetimes.bounds().map(|bound| bound.hard).min()
    }

    fn logical_due(&self) -> Option<u64> {
        self.lifetimes.bounds().map(|bound| bound.until).min()
    }

    pub(super) fn input_bound(&self) -> Result<Bound, Fault> {
        self.lifetimes.input.ok_or(Fault::Stale)
    }
}

pub(super) struct Peers {
    sockets: ReadySources<Peer>,
    native: PackedSlotHeap,
    logical: PackedSlotHeap,
    waiters: PackedSlotSet,
    waiter_cursor: usize,
}

impl Peers {
    pub(super) fn new(limit: usize) -> Result<Self, Fault> {
        Ok(Self {
            sockets: ReadySources::new(limit)?,
            native: PackedSlotHeap::default(),
            logical: PackedSlotHeap::default(),
            waiters: PackedSlotSet::new(limit)?,
            waiter_cursor: 0,
        })
    }

    pub(super) fn insert(
        &mut self,
        serial: u64,
        io: Framed<Write>,
        first: Bound,
    ) -> Result<PackedSlot, Fault> {
        let limit = self.sockets.rows().limit();
        let slot = self.sockets.insert(|slot| {
            self.native.reserve(slot, limit)?;
            self.logical.reserve(slot, limit)?;
            self.waiters.reserve(slot)?;
            Ok(Peer {
                serial,
                io,
                next_request: 0,
                busy: None,
                lifetimes: Lifetimes {
                    first: Some(first),
                    ..Lifetimes::default()
                },
            })
        })?;
        self.native.attach(slot);
        self.logical.attach(slot);
        self.native
            .update(self.sockets.rows(), slot, Peer::native_due);
        self.logical
            .update(self.sockets.rows(), slot, Peer::logical_due);
        Ok(slot)
    }

    pub(super) fn remove(&mut self, slot: PackedSlot) -> Option<Peer> {
        let peer = self.sockets.remove(slot)?;
        let rows = self.sockets.rows();
        self.native.remove(rows, slot, Peer::native_due);
        self.logical.remove(rows, slot, Peer::logical_due);
        self.waiters.remove(slot);
        if rows.is_empty() {
            self.waiter_cursor = 0;
            self.waiters.clear();
        } else {
            self.waiters.reclaim(rows.extent());
        }
        Some(peer)
    }

    pub(super) fn is_empty(&self) -> bool {
        self.sockets.rows().is_empty()
    }

    pub(super) fn is_full(&self) -> bool {
        self.sockets.rows().is_full()
    }

    pub(super) fn last_slot(&self) -> Option<PackedSlot> {
        self.sockets.rows().last_slot()
    }

    pub(super) fn get(&self, slot: PackedSlot) -> Option<&Peer> {
        self.sockets.rows().get(slot)
    }

    pub(super) fn get_mut(&mut self, slot: PackedSlot) -> Option<&mut Peer> {
        self.sockets.get_mut(slot)
    }

    pub(super) fn retire_sockets(&mut self) {
        for peer in self.sockets.values_mut() {
            peer.io.retire();
        }
    }

    pub(super) fn begin(&self, owner: &Waker) -> bool {
        self.sockets.begin(owner)
    }

    pub(super) fn next_ready(&self) -> Option<(PackedSlot, Waker)> {
        self.sockets.next_ready()
    }

    pub(super) fn has_ready(&self) -> bool {
        self.sockets.has_ready()
    }

    pub(super) fn schedule(&self, slot: PackedSlot) {
        self.sockets.schedule(slot);
    }

    pub(super) fn schedule_all(&self) {
        self.sockets.schedule_all();
    }

    pub(super) fn wait_for_verifier(&mut self, slot: PackedSlot) {
        self.waiters.insert_reserved(slot);
    }

    pub(super) fn resume_waiter(&mut self) {
        let Some(slot) = self
            .waiters
            .first_from(self.waiter_cursor)
            .or_else(|| self.waiters.first())
        else {
            return;
        };
        self.waiters.remove(slot);
        self.waiter_cursor = slot.after();
        self.sockets.schedule(slot);
    }

    pub(super) fn native_due(&self) -> Option<(Instant, PackedSlot)> {
        self.native.first(self.sockets.rows(), Peer::native_due)
    }

    pub(super) fn logical_due(&self) -> Option<(u64, PackedSlot)> {
        self.logical.first(self.sockets.rows(), Peer::logical_due)
    }

    fn change(
        &mut self,
        slot: PackedSlot,
        edit: impl FnOnce(&mut Lifetimes) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let peer = self.sockets.get_mut(slot).ok_or(Fault::Stale)?;
        let native = peer.native_due();
        let logical = peer.logical_due();
        edit(&mut peer.lifetimes)?;
        let native_changed = peer.native_due() != native;
        let logical_changed = peer.logical_due() != logical;
        if native_changed {
            self.native
                .update(self.sockets.rows(), slot, Peer::native_due);
        }
        if logical_changed {
            self.logical
                .update(self.sockets.rows(), slot, Peer::logical_due);
        }
        Ok(())
    }

    pub(super) fn received(
        &mut self,
        slot: PackedSlot,
        complete: bool,
        now: u64,
        lifetime: Duration,
    ) -> Result<(), Error> {
        self.change(slot, |times| {
            if times.input.is_none() {
                times.input = Some(bound(now, lifetime)?);
            }
            if complete {
                times.first = None;
            }
            Ok(())
        })
    }

    pub(super) fn release_input(&mut self, slot: PackedSlot) -> Result<(), Error> {
        let peer = self.get_mut(slot).ok_or(Fault::Stale)?;
        if !peer.io.release_frame() {
            return Err(Fault::Stale.into());
        }
        self.change(slot, |times| {
            times.input = None;
            Ok(())
        })
    }

    pub(super) fn set_output(
        &mut self,
        slot: PackedSlot,
        output: Option<Bound>,
    ) -> Result<(), Error> {
        self.change(slot, |times| {
            times.output = output;
            Ok(())
        })
    }
}
