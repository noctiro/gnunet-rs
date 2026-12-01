//! Authenticated peer slots and their synchronous UDP BOX dispatch index.

use super::{
    Slot, Slots,
    liveness::{Deadlines, LastActivity},
};
use gnunet_resources::{
    PackedSlotSet, reclaim_sparse, try_reserve_bounded, validate_array_capacity,
};
use gnunet_types::Error;
use gnunet_udp_communicator_core::{
    PeerId,
    receive::{Receiver, SelectorChanges},
};
use std::{
    collections::{HashMap, hash_map::Entry},
    num::NonZeroU64,
};

pub(super) struct Peer {
    pub(super) id: PeerId,
    pub(super) receiver: Receiver,
    last_rx: u64,
}

impl Peer {
    pub(super) fn new(id: PeerId, receiver: Receiver, now: u64) -> Self {
        Self {
            id,
            receiver,
            last_rx: now,
        }
    }
}

impl LastActivity for Peer {
    fn last_activity(&self) -> u64 {
        self.last_rx
    }
}

pub(super) struct Receivers {
    rows: Slots<Peer>,
    by_id: Vec<Slot>,
    deadlines: Deadlines,
    unrouted: PackedSlotSet,
}

impl Receivers {
    fn new(limit: usize, lifetime: NonZeroU64) -> Result<Self, Error> {
        validate_array_capacity::<Slot>(limit)?;
        Ok(Self {
            rows: Slots::new(limit)?,
            by_id: Vec::new(),
            deadlines: Deadlines::new(limit, lifetime)?,
            unrouted: PackedSlotSet::new(limit)?,
        })
    }

    fn rank(&self, id: PeerId) -> usize {
        self.by_id
            .partition_point(|&slot| self.rows.get(slot).is_some_and(|peer| peer.id < id))
    }

    fn slot(&self, id: PeerId) -> Option<Slot> {
        let slot = *self.by_id.get(self.rank(id))?;
        (self.rows.get(slot)?.id == id).then_some(slot)
    }

    pub(super) fn reserve_slot(&mut self) -> Result<(), Error> {
        let slot = self.rows.reserve_slot()?;
        try_reserve_bounded(&mut self.by_id, self.rows.limit(), 1)?;
        self.unrouted.reserve(slot)?;
        self.deadlines.reserve(slot)
    }

    /// New receivers are admitted with a matching endpoint, so expiry stays
    /// parked until their final endpoint is removed.
    pub(super) fn insert_reserved(&mut self, peer: Peer) -> Result<Slot, Error> {
        let rank = self.rank(peer.id);
        debug_assert!(self.slot(peer.id).is_none());
        debug_assert!(self.by_id.len() < self.by_id.capacity());
        let slot = self.rows.insert_reserved(peer).map_err(|r| r.reason)?;
        self.by_id.insert(rank, slot);
        Ok(slot)
    }

    pub(super) fn get_mut(&mut self, slot: Slot) -> Option<&mut Peer> {
        self.rows.get_mut(slot)
    }

    fn remove(&mut self, slot: Slot) {
        if let Some(peer) = self.rows.get(slot) {
            let rank = self.rank(peer.id);
            debug_assert_eq!(self.by_id[rank], slot);
            self.by_id.remove(rank);
            self.unrouted.remove(slot);
            self.deadlines.disarm(&self.rows, slot);
            drop(self.rows.remove(slot));
            self.deadlines.reclaim(self.rows.extent());
            if self.rows.is_empty() {
                self.by_id = Vec::new();
                self.unrouted.clear();
            } else {
                reclaim_sparse(&mut self.by_id);
                self.unrouted.reclaim(self.rows.extent());
                self.rows.reclaim_sparse_capacity();
            }
        }
    }

    fn clear(&mut self) {
        for peer in self.rows.values_mut() {
            peer.receiver.close();
        }
        self.rows.clear();
        self.by_id = Vec::new();
        self.deadlines.clear();
        self.unrouted.clear();
    }
}

pub(super) struct Peers {
    receivers: Receivers,
    selectors: Option<Selectors>,
}

impl Peers {
    pub(super) fn new(limit: usize, lifetime: NonZeroU64) -> Result<Self, Error> {
        Ok(Self {
            receivers: Receivers::new(limit, lifetime)?,
            selectors: Some(Selectors::default()),
        })
    }

    pub(super) fn len(&self) -> usize {
        self.receivers.rows.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.receivers.rows.is_empty()
    }

    pub(super) fn slot(&self, peer: PeerId) -> Option<Slot> {
        self.receivers.slot(peer)
    }

    #[cfg(test)]
    pub(super) fn get(&self, slot: Slot) -> Option<&Peer> {
        self.receivers.rows.get(slot)
    }

    pub(super) fn touch(&mut self, slot: Slot, now: u64) -> Result<(), Error> {
        // The route already parks expiry before a packet can touch its peer.
        self.receivers.get_mut(slot).ok_or(Error::Stale)?.last_rx = now;
        Ok(())
    }

    pub(super) fn route_acquired(&mut self, peer: PeerId) {
        if let Some(slot) = self.slot(peer) {
            let Receivers {
                rows,
                deadlines,
                unrouted,
                ..
            } = &mut self.receivers;
            unrouted.remove(slot);
            deadlines.disarm(rows, slot);
        }
    }

    pub(super) fn routes_gone(&mut self, peer: PeerId, now: u64) {
        if let Some(slot) = self.slot(peer) {
            let Receivers {
                rows,
                deadlines,
                unrouted,
                ..
            } = &mut self.receivers;
            // Route ownership is independent of whether its expiry is finite.
            unrouted.insert_reserved(slot);
            deadlines.arm(rows, slot, now);
        }
    }

    pub(super) fn unrouted(&self) -> Option<Slot> {
        self.receivers.unrouted.first()
    }

    pub(super) fn begin_shutdown(&mut self) {
        self.receivers.deadlines.stop();
        self.selectors = None;
    }

    pub(super) fn next_wakeup(&self) -> Option<u64> {
        self.receivers.deadlines.next_wakeup()
    }

    pub(super) fn advance_liveness(&mut self, now: u64) {
        self.receivers.deadlines.advance(&self.receivers.rows, now);
    }

    pub(super) fn expired(&self) -> Option<Slot> {
        self.receivers.deadlines.due_from(0)
    }

    pub(super) fn candidate_after(&self, kid: &[u8; 32], previous: Option<Slot>) -> Option<Slot> {
        self.selectors
            .as_ref()?
            .candidate_after(Key::new(kid), previous)
    }

    // One synchronous receive borrows the slots and preflights its index edits
    // independently. These locators do not escape the receive/retire owner.
    pub(super) fn receive_parts(&mut self) -> Result<(&mut Receivers, &mut Selectors), Error> {
        Ok((
            &mut self.receivers,
            self.selectors.as_mut().ok_or(Error::Closed)?,
        ))
    }

    pub(super) fn retire(&mut self, slot: Slot) -> Result<(), Error> {
        let peer = self.receivers.get_mut(slot).ok_or(Error::Stale)?;
        if let Some(selectors) = &mut self.selectors {
            for kid in peer.receiver.key_ids() {
                selectors.remove(Key::new(kid), slot);
            }
            selectors.release_empty();
        }
        peer.receiver.close();
        self.receivers.remove(slot);
        Ok(())
    }

    pub(super) fn clear(&mut self) {
        self.receivers.clear();
        if let Some(selectors) = &mut self.selectors {
            *selectors = Selectors::default();
        }
    }
}

#[derive(Clone, Copy, Eq, Hash, Ord, PartialEq, PartialOrd)]
struct Key(u64);

impl Key {
    fn new(kid: &[u8; 32]) -> Self {
        Self(u64::from_ne_bytes(kid.as_chunks::<8>().0[0]))
    }
}

/// Index public prefixes for dispatch; the original receiver matches the full
/// KID and authenticates before admitting anything. Each window entry has one
/// row even if selectors share a prefix or belong to the same peer.
#[derive(Default)]
pub(super) struct Selectors {
    first: HashMap<Key, Slot>,
    // The lowest numbered slot for a prefix stays in the primary table.
    others: Vec<(Key, Slot)>,
    edits: Vec<Key>,
}

impl Selectors {
    fn candidate_after(&self, kid: Key, previous: Option<Slot>) -> Option<Slot> {
        if let Some(previous) = previous {
            self.others
                .iter()
                .filter_map(|&(key, slot)| (key == kid && slot > previous).then_some(slot))
                .min()
        } else {
            self.first.get(&kid).copied()
        }
    }

    pub(super) fn prepare(&mut self, changes: SelectorChanges<'_>) -> Result<Prepared<'_>, Error> {
        self.stage(
            changes.removed().map(Key::new),
            changes.added().map(Key::new),
            changes.removed_count(),
            changes.added_count(),
        )
    }

    fn stage(
        &mut self,
        removed: impl Iterator<Item = Key>,
        added: impl Iterator<Item = Key>,
        removed_count: usize,
        added_count: usize,
    ) -> Result<Prepared<'_>, Error> {
        self.edits.clear();
        let count = removed_count
            .checked_add(added_count)
            .ok_or(Error::Capacity)?;
        self.edits.try_reserve(count).map_err(|_| Error::Capacity)?;
        self.edits.extend(removed);
        self.edits.extend(added);
        if added_count != 0 {
            let additions = &mut self.edits[removed_count..];
            // Reserve any repeated prefixes up front. Removals can only reduce
            // how much space this edit needs.
            additions.sort_unstable();
            let repeats = additions
                .chunk_by(|a, b| a == b)
                .map(|keys| keys.len() - usize::from(!self.first.contains_key(&keys[0])))
                .sum();
            self.others
                .try_reserve(repeats)
                .map_err(|_| Error::Capacity)?;
            self.reserve_primary(added_count)?;
        }
        Ok(Prepared {
            index: self,
            removed_count,
        })
    }

    fn reserve_primary(&mut self, additional: usize) -> Result<(), Error> {
        let needed = self
            .first
            .len()
            .checked_add(additional)
            .ok_or(Error::Capacity)?;
        if needed <= self.first.capacity() {
            return Ok(());
        }
        // Deletions can exhaust insertion room without increasing live rows.
        // Size the replacement for this edit so steady refill churn does not
        // double the table to work around old tombstones.
        let mut compact = HashMap::with_hasher(self.first.hasher().clone());
        compact.try_reserve(needed).map_err(|_| Error::Capacity)?;
        compact.extend(self.first.drain());
        self.first = compact;
        Ok(())
    }

    fn add(&mut self, key: Key, slot: Slot) {
        match self.first.entry(key) {
            Entry::Vacant(first) => {
                first.insert(slot);
            }
            Entry::Occupied(mut first) => {
                let previous = *first.get();
                *first.get_mut() = previous.min(slot);
                self.others.push((key, previous.max(slot)));
            }
        }
    }

    fn remove(&mut self, key: Key, slot: Slot) {
        let Entry::Occupied(mut first) = self.first.entry(key) else {
            debug_assert!(false, "retiring a selector that was not indexed");
            return;
        };
        if *first.get() == slot {
            let next = self
                .others
                .iter()
                .enumerate()
                .filter(|(_, (other, _))| *other == key)
                .min_by_key(|(_, (_, slot))| *slot);
            if let Some((index, &(_, slot))) = next {
                self.others.swap_remove(index);
                *first.get_mut() = slot;
            } else {
                first.remove();
            }
        } else if let Some(index) = self.others.iter().position(|row| *row == (key, slot)) {
            self.others.swap_remove(index);
        } else {
            debug_assert!(false, "retiring a selector from the wrong owner");
        }
    }

    fn release_empty(&mut self) {
        if self.first.is_empty() {
            *self = Self::default();
        }
    }
}

#[must_use = "Apply the selector edits only after the original receive commits"]
pub(super) struct Prepared<'index> {
    index: &'index mut Selectors,
    removed_count: usize,
}

impl Prepared<'_> {
    /// Install the preallocated edits after the original receive commits.
    pub(super) fn apply(self, slot: Slot) {
        if self.index.edits.is_empty() {
            return;
        }
        for at in 0..self.removed_count {
            self.index.remove(self.index.edits[at], slot);
        }
        for at in self.removed_count..self.index.edits.len() {
            self.index.add(self.index.edits[at], slot);
        }
        self.index.edits.clear();
        self.index.release_empty();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assertions compare original colliding selector owners"
    )]
    fn shared_prefixes_survive_single_removals_and_refused_updates() -> Result<(), Error> {
        let early = Slot::from_offset(0).ok_or(Error::Capacity)?;
        let late = Slot::from_offset(1).ok_or(Error::Capacity)?;
        let shared = Key(7);
        let neighbor = Key(8);
        let none = std::iter::empty;
        let mut index = Selectors::default();

        index.stage(none(), [shared].into_iter(), 0, 1)?.apply(late);
        index
            .stage(none(), [shared, neighbor, shared].into_iter(), 0, 3)?
            .apply(early);
        assert_eq!(index.candidate_after(shared, None), Some(early));
        assert_eq!(index.candidate_after(shared, Some(early)), Some(late));
        assert_eq!(index.candidate_after(shared, Some(late)), None);

        // Refusal leaves both original memberships in place.
        {
            let _refused = index.stage([shared].into_iter(), [neighbor].into_iter(), 1, 1)?;
        }
        index
            .stage([shared].into_iter(), none(), 1, 0)?
            .apply(early);
        assert_eq!(index.candidate_after(shared, None), Some(early));
        index
            .stage([shared, neighbor].into_iter(), none(), 2, 0)?
            .apply(early);
        assert_eq!(index.candidate_after(shared, None), Some(late));
        assert_eq!(index.candidate_after(neighbor, None), None);
        index.stage([shared].into_iter(), none(), 1, 0)?.apply(late);
        assert_eq!(index.candidate_after(shared, None), None);
        Ok(())
    }
}
