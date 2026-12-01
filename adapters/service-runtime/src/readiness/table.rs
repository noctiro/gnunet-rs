//! Packed source ownership and source-specific native wake registration.

use super::ReadySlots;
use gnunet_resources::{PackedSlot, PackedSlots};
use gnunet_types::Error;
use std::task::Waker;

/// Packed native sources with generation-safe wake registration. An enclosing
/// owner can attach independent key indexes to the same stable slots.
pub struct ReadySources<T> {
    rows: PackedSlots<T>,
    ready: ReadySlots,
}

impl<T> ReadySources<T> {
    /// Set the source limit without reserving source rows.
    pub fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            ready: ReadySlots::new(limit)?,
        })
    }

    /// Reserve a slot, build its owner and enable its first readiness poll.
    /// A failed reservation or constructor admits no source.
    pub fn insert(
        &mut self,
        build: impl FnOnce(PackedSlot) -> Result<T, Error>,
    ) -> Result<PackedSlot, Error> {
        let entry = self.rows.reserve_entry()?;
        let slot = entry.slot();
        self.ready.reserve(slot.offset())?;
        let value = build(slot)?;
        drop(self.ready.install(slot.offset())?);
        Ok(entry.insert(value))
    }

    /// Invalidate the original wake registration before the slot can be reused.
    pub fn remove(&mut self, slot: PackedSlot) -> Option<T> {
        let value = self.rows.remove(slot)?;
        self.ready.remove(slot.offset());
        self.rows.reclaim_sparse_capacity();
        Some(value)
    }

    /// Borrow the source table for keyed lookups or side indexes.
    pub fn rows(&self) -> &PackedSlots<T> {
        &self.rows
    }

    /// Borrow a live source without changing its registration.
    pub fn get_mut(&mut self, slot: PackedSlot) -> Option<&mut T> {
        self.rows.get_mut(slot)
    }

    /// Borrow live values without changing their registrations.
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.rows.values_mut()
    }

    /// Register the caller's wake target and begin a turn over ready sources.
    pub fn begin(&self, owner: &Waker) -> bool {
        !self.rows.is_empty() && self.ready.begin(owner)
    }

    /// Take the next ready source in this turn and its original source waker.
    pub fn next_ready(&self) -> Option<(PackedSlot, Waker)> {
        let (offset, waker) = self.ready.pop_with_waker()?;
        Some((PackedSlot::from_offset(offset)?, waker))
    }

    /// Whether any source is queued, including wakes during the current turn.
    #[must_use]
    pub fn has_ready(&self) -> bool {
        self.ready.is_pending()
    }

    /// Queue another poll of a live source after local work or changed interest.
    pub fn schedule(&self, slot: PackedSlot) {
        self.ready.schedule(slot.offset());
    }

    /// Queue every live source after a service-wide transition.
    pub fn schedule_all(&self) {
        self.ready.schedule_all();
    }
}
