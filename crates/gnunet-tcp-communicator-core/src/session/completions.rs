//! Indexed receive leases and their original TRANSPORT callbacks.
use crate::storage::Slots;
use core::num::NonZeroUsize;
use gnunet_types::Error;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(super) struct SlotId(NonZeroUsize);

impl SlotId {
    fn index(self) -> usize {
        self.0.get() - 1
    }
}

enum State {
    Free(Option<SlotId>),
    Leased,
    Queued(u64),
}

/// Caller-provided storage for one receive completion, without native authority.
pub struct CompletionSlot(State);

impl Default for CompletionSlot {
    fn default() -> Self {
        Self(State::Free(None))
    }
}

pub(super) type Backing<'a> = Slots<'a, CompletionSlot>;

pub(super) struct Completions<'a> {
    backing: Backing<'a>,
    limit: usize,
    used: usize,
    free: Option<SlotId>,
    queued: usize,
}

impl<'a> Completions<'a> {
    pub(super) fn new(backing: Backing<'a>, limit: usize) -> Self {
        debug_assert!(limit <= backing.limit());
        Self {
            backing,
            limit,
            used: 0,
            free: None,
            queued: 0,
        }
    }

    pub(super) const fn queued(&self) -> usize {
        self.queued
    }

    pub(super) const fn has_room(&self) -> bool {
        self.free.is_some() || self.used < self.limit
    }

    // Make room before handing the receive lease to a caller that can enqueue it.
    pub(super) fn reserve(&mut self) -> Result<SlotId, Error> {
        if let Some(id) = self.free {
            let slot = &mut self.backing[id.index()];
            let State::Free(next) = slot.0 else {
                return Err(Error::Conflict);
            };
            self.free = next;
            slot.0 = State::Leased;
            return Ok(id);
        }
        if self.used == self.limit {
            return Err(Error::Capacity);
        }
        let id = SlotId(NonZeroUsize::new(self.used + 1).ok_or(Error::Capacity)?);
        // Borrowed or recycled slots are initialized only when first leased.
        self.backing
            .initialize(self.used, self.limit, CompletionSlot(State::Leased))?;
        self.used += 1;
        Ok(id)
    }

    pub(super) fn acknowledge(&mut self, id: SlotId, queued: Option<u64>) -> Result<(), Error> {
        let slot = self.slot(id)?;
        if !matches!(slot.0, State::Leased) {
            return Err(Error::Stale);
        }
        if let Some(serial) = queued {
            slot.0 = State::Queued(serial);
            self.queued += 1;
        } else {
            self.release(id);
        }
        Ok(())
    }

    pub(super) fn complete(&mut self, id: SlotId, serial: u64) -> Result<(), Error> {
        if !matches!(self.slot(id)?.0, State::Queued(original) if original == serial) {
            return Err(Error::Stale);
        }
        self.release(id);
        self.queued -= 1;
        Ok(())
    }

    fn slot(&mut self, id: SlotId) -> Result<&mut CompletionSlot, Error> {
        self.backing[..self.used]
            .get_mut(id.index())
            .ok_or(Error::Stale)
    }

    fn release(&mut self, id: SlotId) {
        self.backing[id.index()].0 = State::Free(self.free);
        self.free = Some(id);
    }

    pub(super) fn take_backing(&mut self) -> Backing<'a> {
        debug_assert_eq!(self.queued, 0);
        core::mem::replace(self, Self::new(Backing::borrowed(&mut []), 0)).backing
    }
}
