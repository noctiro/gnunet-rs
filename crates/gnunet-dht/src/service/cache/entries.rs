//! Stable rows with a key directory and an on-demand live eviction index.

use super::{Admission, Entry, Payloads, Priority, ValidatedBlock, priority};
use crate::routing;
use crate::service::reserve_rows;
use alloc::vec::Vec;
use core::{cmp::Reverse, ops::ControlFlow};
use gnunet_resources::{PackedEntry, PackedSlot, PackedSlotHeap, PackedSlots, reclaim_sparse};
use gnunet_types::Error;
use gnunet_wire::official::dht::{PATH_ELEMENT_LEN, PathElement, RouteOptions};

pub(super) type Slot = PackedSlot;

pub(super) struct Stored {
    pub entry: Entry,
    serial: u64,
}

impl Stored {
    fn rank(&self, anchor: Option<&[u8; 64]>, now: u64) -> (Priority, u64) {
        (
            priority(&self.entry.key, self.entry.expiration, anchor, now),
            self.serial,
        )
    }
}

pub(super) struct Entries {
    rows: PackedSlots<Stored>,
    by_key: Vec<Slot>,
    anchor: Option<[u8; 64]>,
    by_priority: Option<PackedSlotHeap>,
    earliest: Option<u64>,
}

impl Entries {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            by_key: Vec::new(),
            anchor: None,
            by_priority: None,
            earliest: None,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn get(&self, slot: Slot) -> Option<&Stored> {
        self.rows.get(slot)
    }

    /// Unordered live rows. Search results use the separate key index.
    pub(super) fn iter(&self) -> impl Iterator<Item = (Slot, &Stored)> {
        self.rows.iter()
    }

    pub(super) fn set_anchor(&mut self, key: [u8; 64]) {
        self.anchor = Some(key);
        self.by_priority = None;
    }

    pub(super) fn priority(&self, key: &[u8; 64], expiration: u64, now: u64) -> Priority {
        priority(key, expiration, self.anchor.as_ref(), now)
    }

    pub(super) fn rank(&self, stored: &Stored, now: u64) -> (Priority, u64) {
        stored.rank(self.anchor.as_ref(), now)
    }

    /// The live order is valid until a row might expire. Without a routing
    /// anchor, expiration alone orders both expired and live rows.
    pub(super) fn first_victim(
        &mut self,
        now: u64,
        eligible: impl Fn(Slot, &Entry) -> bool,
    ) -> Option<Slot> {
        if (self.anchor.is_none() || self.earliest.is_some_and(|earliest| earliest >= now))
            && let Some(slot) = self.first_live_victim()
            && eligible(slot, &self.get(slot)?.entry)
        {
            return Some(slot);
        }
        self.iter()
            .filter(|(slot, stored)| eligible(*slot, &stored.entry))
            .min_by_key(|(_, stored)| self.rank(stored, now))
            .map(|(slot, _)| slot)
    }

    fn first_live_victim(&mut self) -> Option<Slot> {
        if self.rows.len() <= 1 {
            return self.rows.last_slot();
        }
        if self.by_priority.is_none() {
            let mut index = PackedSlotHeap::default();
            let last = Slot::from_offset(self.rows.extent() - 1)?;
            index.reserve(last, self.rows.limit()).ok()?;
            for (slot, _) in self.rows.iter() {
                index.update(&self.rows, slot, live_rank(self.anchor.as_ref()));
            }
            self.by_priority = Some(index);
        }
        self.by_priority
            .as_ref()?
            .first(&self.rows, |_| Some(()))
            .map(|(_, slot)| slot)
    }

    fn reindex(&mut self, slot: Slot, expiration: u64) {
        lower(&mut self.earliest, expiration);
        let Some(index) = &mut self.by_priority else {
            return;
        };
        if index.reserve(slot, self.rows.limit()).is_err() {
            self.by_priority = None;
            return;
        }
        index.update(&self.rows, slot, live_rank(self.anchor.as_ref()));
    }

    pub(super) fn truncate_paths(&mut self) {
        for stored in self.rows.values_mut() {
            let entry = &mut stored.entry;
            if let Some(last) = entry.put_path.last_chunk::<PATH_ELEMENT_LEN>() {
                entry.truncated_peer = Some(*PathElement::from_bytes(last).signer());
                entry.options |= u32::from(RouteOptions::TRUNCATED.bits());
            }
            entry.put_path = Vec::new();
        }
    }

    pub(super) fn exact(&self, key: &[u8; 64]) -> &[Slot] {
        self.group(key).1
    }

    pub(super) fn group(&self, key: &[u8; 64]) -> (usize, &[Slot]) {
        let first = self
            .by_key
            .partition_point(|&slot| self.key(slot).is_some_and(|other| other < key));
        let rest = &self.by_key[first..];
        let end = match rest {
            [] => 0,
            [slot, ..] if self.key(*slot) != Some(key) => 0,
            [_, next, ..] if self.key(*next) == Some(key) => {
                rest.partition_point(|&slot| self.key(slot) == Some(key))
            }
            _ => 1,
        };
        (first, &rest[..end])
    }

    pub(super) fn nearest<B>(
        &self,
        target: &[u8; 64],
        mut visit_key: impl FnMut(&[Slot]) -> ControlFlow<B>,
    ) -> ControlFlow<B> {
        self.visit(self.by_key.as_slice(), target, &mut visit_key)
    }

    fn visit<B>(
        &self,
        mut range: &[Slot],
        target: &[u8; 64],
        visit_key: &mut impl FnMut(&[Slot]) -> ControlFlow<B>,
    ) -> ControlFlow<B> {
        while let Some((first, last)) = range.first().zip(range.last()) {
            if first == last {
                return visit_key(range);
            }
            let Some((first, last)) = self.key(*first).zip(self.key(*last)) else {
                break;
            };
            let Some(bit) = routing::bucket(first, last) else {
                return visit_key(range);
            };
            // The first differing bit is the highest one that can affect XOR
            // order here. Every child shares that bit, so depth is at most 512.
            let byte = bit / 8;
            let mask = 0x80 >> (bit % 8);
            let (zero, one) =
                range.split_at(range.partition_point(|&slot| {
                    self.key(slot).is_some_and(|key| key[byte] & mask == 0)
                }));
            let (near, far) = if target[byte] & mask == 0 {
                (zero, one)
            } else {
                (one, zero)
            };
            self.visit(near, target, visit_key)?;
            range = far;
        }
        ControlFlow::Continue(())
    }

    /// Reserve a growing row, or reuse a row vacated by the eviction plan.
    /// Release old payloads before installing the new payload interest.
    pub(super) fn commit(
        &mut self,
        admission: Admission<'_>,
        victims: &[Slot],
        block: &ValidatedBlock<'_, ()>,
        path: Vec<u8>,
        pool: &mut Payloads,
    ) -> Result<Option<u64>, Error> {
        match admission {
            Admission::Insert {
                body,
                serial,
                group,
            } => {
                let order = (block.reply.key, Reverse(block.reply.expiration), serial);
                let mut at = group.start
                    + self.by_key[group].partition_point(|&old| self.order(old) < Some(order));
                let placement = if victims.is_empty() {
                    reserve_rows(&mut self.by_key, self.rows.len() + 1, self.rows.limit())?;
                    self.rows.reserve_entry_with_floor(1)?
                } else {
                    for &victim in victims {
                        let removed = self.order(victim).ok_or(Error::Stale)?;
                        at -= usize::from(removed < order);
                    }
                    self.evict(victims, pool);
                    self.replacement_entry()
                };
                let slot = placement.insert(Stored {
                    entry: Entry::new(block, body.commit(pool), path),
                    serial,
                });
                self.by_key.insert(at, slot);
                self.reindex(slot, block.reply.expiration);
                Ok(Some(serial))
            }
            Admission::Refresh { slot, position } => {
                if victims.contains(&slot) {
                    return Err(Error::Conflict);
                }
                self.refresh(slot, position, block, path)?;
                self.reindex(slot, block.reply.expiration);
                self.evict(victims, pool);
                Ok(None)
            }
        }
    }

    #[expect(
        clippy::expect_used,
        reason = "The eviction committed a live victim and retained its row and locator allocations"
    )]
    fn replacement_entry(&mut self) -> PackedEntry<'_, Stored> {
        self.rows
            .reserved_entry()
            .expect("live eviction leaves a reusable cache row")
    }

    fn refresh(
        &mut self,
        slot: Slot,
        at: usize,
        block: &ValidatedBlock<'_, ()>,
        path: Vec<u8>,
    ) -> Result<(), Error> {
        let previous = self.order(slot).ok_or(Error::Stale)?;
        let updated = (previous.0, Reverse(block.reply.expiration), previous.2);
        let preceding = &self.by_key[..at];
        let destination = if preceding
            .last()
            .is_some_and(|&old| self.order(old) > Some(updated))
        {
            preceding.partition_point(|&old| self.order(old) < Some(updated))
        } else {
            at
        };

        let entry = &mut self.rows.get_mut(slot).ok_or(Error::Stale)?.entry;
        entry.expiration = block.reply.expiration;
        entry.options = block.reply.options;
        entry.put_path = path;
        entry.truncated_peer = block.reply.truncated.copied();

        if destination < at {
            self.by_key[destination..=at].rotate_right(1);
        }
        Ok(())
    }

    /// Keep the row and index reservations even if admission evicts every row.
    fn evict(&mut self, slots: &[Slot], pool: &mut Payloads) {
        if let [slot] = slots {
            self.unlink(*slot);
        }
        for &slot in slots {
            if let Some(stored) = self.rows.remove_retaining_capacity(slot, usize::MAX) {
                if let Some(index) = &mut self.by_priority {
                    index.remove(&self.rows, slot, live_rank(self.anchor.as_ref()));
                }
                pool.release(stored.entry.payload);
            }
        }
        if slots.len() > 1 {
            self.by_key.retain(|&slot| self.rows.get(slot).is_some());
        }
    }

    /// A removed or refreshed minimum can trigger one early sweep.
    pub(super) fn expire(&mut self, now: u64, mut removed: impl FnMut(Entry)) -> bool {
        if self.earliest.is_none_or(|earliest| earliest >= now) {
            return false;
        }
        self.earliest = None;
        let previous = self.rows.len();
        self.by_key.retain(|&slot| {
            if let Some(stored) = self.rows.get(slot)
                && stored.entry.expiration >= now
            {
                lower(&mut self.earliest, stored.entry.expiration);
                true
            } else {
                if let Some(stored) = self.rows.remove(slot) {
                    self.by_priority = None;
                    removed(stored.entry);
                }
                false
            }
        });
        self.rows.len() != previous
    }

    pub(super) fn reclaim_sparse_capacity(&mut self) {
        self.rows.reclaim_sparse_capacity();
        reclaim_sparse(&mut self.by_key);
    }

    pub(super) fn clear(&mut self, mut removed: impl FnMut(Entry)) {
        while let Some(slot) = self.rows.last_slot() {
            if let Some(stored) = self.rows.remove(slot) {
                removed(stored.entry);
            }
        }
        self.rows.clear();
        self.by_key = Vec::new();
        self.by_priority = None;
        self.earliest = None;
    }

    #[cfg(test)]
    pub(super) fn row_capacity(&self) -> usize {
        self.rows.row_capacity()
    }

    fn key(&self, slot: Slot) -> Option<&[u8; 64]> {
        self.get(slot).map(|stored| &stored.entry.key)
    }

    fn order(&self, slot: Slot) -> Option<(&[u8; 64], Reverse<u64>, u64)> {
        let stored = self.get(slot)?;
        Some((
            &stored.entry.key,
            Reverse(stored.entry.expiration),
            stored.serial,
        ))
    }

    fn unlink(&mut self, slot: Slot) {
        let order = self.order(slot);
        if let Ok(at) = self
            .by_key
            .binary_search_by(|&old| self.order(old).cmp(&order))
        {
            self.by_key.remove(at);
        }
    }
}

fn live_rank(anchor: Option<&[u8; 64]>) -> impl Fn(&Stored) -> Option<(Priority, u64)> {
    move |stored| Some(stored.rank(anchor, 0))
}

fn lower(earliest: &mut Option<u64>, expiration: u64) {
    *earliest = Some(earliest.map_or(expiration, |old| old.min(expiration)));
}
