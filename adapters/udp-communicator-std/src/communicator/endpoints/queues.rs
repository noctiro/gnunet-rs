//! Monotonic queue IDs and the active SEND index.
use super::Slot;
use gnunet_resources::{reclaim_sparse, try_reserve_bounded, validate_array_capacity};
use gnunet_types::Error;
use std::ops::Range;

struct Entry {
    id: u32,
    slot: Slot,
}

pub(super) struct Reservation(Range<u32>);

impl Reservation {
    pub(super) const fn first(&self) -> u32 {
        self.0.start
    }
}

pub(super) struct QueueIds {
    entries: Vec<Entry>,
    limit: usize,
    next: u32,
}

impl QueueIds {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        validate_array_capacity::<Entry>(limit)?;
        Ok(Self {
            entries: Vec::new(),
            limit,
            next: 1,
        })
    }

    #[cfg(test)]
    pub(super) fn next(&self) -> u32 {
        self.next
    }

    pub(super) fn reserve(&mut self, count: u32) -> Result<Reservation, Error> {
        let end = self.next.checked_add(count).ok_or(Error::Overflow)?;
        try_reserve_bounded(&mut self.entries, self.limit, count as usize)?;
        Ok(Reservation(self.next..end))
    }

    pub(super) fn install(&mut self, slot: Slot, Reservation(ids): Reservation) {
        debug_assert_eq!(ids.start, self.next);
        debug_assert!(ids.len() <= self.entries.capacity() - self.entries.len());
        self.next = ids.end;
        self.entries.extend(ids.map(|id| Entry { id, slot }));
    }

    fn rank(&self, id: u32) -> Option<usize> {
        self.entries
            .binary_search_by_key(&id, |entry| entry.id)
            .ok()
    }

    pub(super) fn slot(&self, id: u32) -> Option<Slot> {
        self.rank(id).map(|rank| self.entries[rank].slot)
    }

    pub(super) fn remove(&mut self, slot: Slot, id: u32) {
        if let Some(rank) = self.rank(id) {
            debug_assert_eq!(self.entries[rank].slot, slot);
            self.entries.remove(rank);
        }
    }

    pub(super) fn detach(&mut self) {
        self.entries.clear();
    }

    pub(super) fn reclaim(&mut self) {
        reclaim_sparse(&mut self.entries);
    }

    pub(super) fn release_storage(&mut self) {
        self.entries = Vec::new();
    }
}
