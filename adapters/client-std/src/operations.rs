//! Bounded local operations with space reserved for their end observations.

use gnunet_resources::{
    PackedEntry, PackedSlot, PackedSlots, try_reserve_bounded_deque, validate_array_capacity,
};
use gnunet_types::Error;
use std::collections::VecDeque;

const IDLE_END_CAPACITY: usize = 4;

/// Own live operations and undelivered local end observations. Admission
/// reserves room for every live operation to end without another allocation.
pub struct Operations<T, End> {
    active: PackedSlots<T>,
    ended: VecDeque<End>,
}

impl<T, End> Operations<T, End> {
    /// Set a concurrent operation limit without allocating rows.
    pub fn new(limit: usize) -> Result<Self, Error> {
        validate_array_capacity::<End>(limit)?;
        Ok(Self {
            active: PackedSlots::new(limit)?,
            ended: VecDeque::new(),
        })
    }

    /// Reserve an operation row and its local end. Drain already queued ends
    /// before starting another operation.
    pub fn reserve(&mut self) -> Result<PackedEntry<'_, T>, Error> {
        if !self.ended.is_empty() {
            return Err(Error::WouldBlock);
        }
        let limit = self.active.limit();
        let ends = self.active.len().checked_add(1).ok_or(Error::Capacity)?;
        let entry = self.active.reserve_entry()?;
        try_reserve_bounded_deque(&mut self.ended, limit, ends)?;
        Ok(entry)
    }

    /// Borrow the active rows. Slot numbers require a separate identity check.
    #[must_use]
    pub const fn active(&self) -> &PackedSlots<T> {
        &self.active
    }

    /// Update the currently active row at this location.
    pub fn get_mut(&mut self, slot: PackedSlot) -> Option<&mut T> {
        self.active.get_mut(slot)
    }

    /// Remove an operation without a local end, for a protocol result or a
    /// submission that was never enqueued.
    pub fn remove(&mut self, slot: PackedSlot) -> Option<T> {
        let state = self.active.remove_retaining_initial_capacity(slot)?;
        self.release_idle_ends();
        Some(state)
    }

    /// Remove a live operation and queue its end in the reserved storage.
    pub fn end(&mut self, slot: PackedSlot, report: impl FnOnce(T) -> End) -> Result<(), Error> {
        let state = self
            .active
            .remove_retaining_initial_capacity(slot)
            .ok_or(Error::Stale)?;
        self.ended.push_back(report(state));
        Ok(())
    }

    /// End all remaining operations in slot order, after previously queued ends.
    pub fn end_all(&mut self, mut report: impl FnMut(T) -> End) {
        let mut next = 0;
        while let Some(slot) = self.active.first_slot_from(next) {
            next = slot.after();
            if let Some(state) = self.active.remove_retaining_initial_capacity(slot) {
                self.ended.push_back(report(state));
            }
        }
    }

    /// Take the oldest retained local end.
    pub fn next_end(&mut self) -> Option<End> {
        let end = self.ended.pop_front()?;
        self.release_idle_ends();
        Some(end)
    }

    fn release_idle_ends(&mut self) {
        if self.active.is_empty()
            && self.ended.is_empty()
            && self.ended.capacity() > IDLE_END_CAPACITY
        {
            self.ended = VecDeque::new();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "End observations must match the original slot occupants and order"
    )]
    fn explicit_end_precedes_remaining_operations_in_slot_order() -> Result<(), Error> {
        let mut operations = Operations::new(6)?;
        let first = operations.reserve()?.insert(0);
        let vacancy = operations.reserve()?.insert(1);
        let third = operations.reserve()?.insert(2);
        let fourth = operations.reserve()?.insert(3);
        let fifth = operations.reserve()?.insert(4);
        let last = operations.reserve()?.insert(5);
        assert!(matches!(operations.reserve(), Err(Error::Capacity)));
        assert_eq!(operations.remove(vacancy), Some(1));
        assert_eq!(operations.remove(fourth), Some(3));
        assert_eq!(operations.reserve()?.insert(6), vacancy);
        operations.end(fifth, |state| state)?;
        assert!(matches!(operations.reserve(), Err(Error::WouldBlock)));
        operations.end_all(|state| state);

        for state in [4, 0, 6, 2, 5] {
            assert_eq!(operations.next_end(), Some(state));
        }
        assert_eq!(operations.next_end(), None);
        assert_eq!(operations.end(last, |state| state), Err(Error::Stale));
        assert!(operations.active().get(third).is_none());
        assert_eq!(operations.reserve()?.insert(7), first);
        Ok(())
    }
}
