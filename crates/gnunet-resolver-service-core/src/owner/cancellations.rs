//! Dedicated cancellation capacity, reserved before retiring the owning lookup.

use super::{InFlight, QueryCancellation, StoredEffect, queue::copy_pending};
use gnunet_types::Error;

#[derive(PartialEq, Eq)]
pub(super) struct Cancellations<'storage> {
    slots: &'storage mut [Option<QueryCancellation>],
    used: usize,
}

impl<'storage> Cancellations<'storage> {
    pub(super) fn new(slots: &'storage mut [Option<QueryCancellation>]) -> Self {
        slots.fill(None);
        Self { slots, used: 0 }
    }

    pub(super) fn capacity(&self) -> usize {
        self.slots.len()
    }

    pub(super) const fn len(&self) -> usize {
        self.used
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.used == 0
    }

    pub(super) fn clear(&mut self) {
        self.slots[..self.used].fill(None);
        self.used = 0;
    }

    pub(super) fn copy_from(&mut self, other: &Self) {
        copy_pending(self.slots, self.used, &other.slots[..other.used], None);
        self.used = other.used;
    }

    pub(super) fn reserve(
        &mut self,
        ids: impl IntoIterator<Item = QueryCancellation>,
        current: Option<&InFlight>,
    ) -> Result<ReservedCancellations<'_>, Error> {
        let end = self.used;
        let mut batch = ReservedCancellations {
            slots: self.slots,
            used: &mut self.used,
            end,
        };
        for id in ids {
            if batch.slots[..batch.end].contains(&Some(id))
                || current.is_some_and(|c| c.effect == StoredEffect::Cancel(id))
            {
                return Err(Error::Conflict);
            }
            let slot = batch.slots.get_mut(batch.end).ok_or(Error::Capacity)?;
            *slot = Some(id);
            batch.end += 1;
        }
        Ok(batch)
    }

    pub(super) fn pop_front(&mut self) -> Result<QueryCancellation, Error> {
        let pending = &mut self.slots[..self.used];
        let id = pending.first().copied().flatten().ok_or(Error::Malformed)?;
        pending.copy_within(1.., 0);
        self.used -= 1;
        self.slots[self.used] = None;
        Ok(id)
    }
}

pub(super) struct ReservedCancellations<'a> {
    slots: &'a mut [Option<QueryCancellation>],
    used: &'a mut usize,
    end: usize,
}

impl ReservedCancellations<'_> {
    pub(super) fn publish(self) {
        *self.used = self.end;
    }
}

impl Drop for ReservedCancellations<'_> {
    fn drop(&mut self) {
        self.slots[*self.used..self.end].fill(None);
    }
}
