//! Stable rows with one compact key and expiration order.

use super::{Admission, Entry, Payloads, ValidatedBlock};
use crate::routing;
use crate::service::reserve_rows;
use alloc::vec::Vec;
use core::{cmp::Reverse, ops::ControlFlow};
use gnunet_resources::{PackedEntry, PackedSlot, PackedSlots, reclaim_sparse};
use gnunet_types::Error;
use gnunet_wire::official::dht::{PATH_ELEMENT_LEN, PathElement, RouteOptions};

pub(super) type Slot = PackedSlot;

pub(super) struct Stored {
    pub entry: Entry,
    pub serial: u64,
}

pub(super) struct Entries {
    rows: PackedSlots<Stored>,
    by_key: Vec<Slot>,
}

impl Entries {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            by_key: Vec::new(),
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
        let first = self
            .by_key
            .partition_point(|&slot| self.key(slot).is_some_and(|other| other < key));
        let rest = &self.by_key[first..];
        if rest.first().and_then(|&slot| self.key(slot)) != Some(key) {
            return &[];
        }
        let end = rest.partition_point(|&slot| self.key(slot) == Some(key));
        &rest[..end]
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
            Admission::Insert { body, serial } => {
                let placement = if let Some(&first) = victims.first() {
                    // A live victim guarantees both a vacant row and key index capacity.
                    self.rows.get(first).ok_or(Error::Stale)?;
                    self.evict(victims, pool);
                    self.replacement_entry()
                } else {
                    reserve_rows(&mut self.by_key, self.rows.len() + 1, self.rows.limit())?;
                    self.rows.reserve_entry_with_floor(1)?
                };
                let slot = placement.insert(Stored {
                    entry: Entry::new(block, body.commit(pool), path),
                    serial,
                });
                self.link(slot);
                Ok(Some(serial))
            }
            Admission::Refresh(slot) => {
                if victims.contains(&slot) {
                    return Err(Error::Conflict);
                }
                self.refresh(slot, block, path)?;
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
        block: &ValidatedBlock<'_, ()>,
        path: Vec<u8>,
    ) -> Result<(), Error> {
        let previous = self.order(slot).ok_or(Error::Stale)?;
        let at = self
            .by_key
            .binary_search_by_key(&Some(previous), |&old| self.order(old))
            .map_err(|_| Error::Conflict)?;
        let updated = (previous.0, Reverse(block.reply.expiration), previous.2);
        let destination = self
            .by_key
            .partition_point(|&old| self.order(old) < Some(updated));

        let entry = &mut self.rows.get_mut(slot).ok_or(Error::Stale)?.entry;
        entry.expiration = block.reply.expiration;
        entry.options = block.reply.options;
        entry.put_path = path;
        entry.truncated_peer = block.reply.truncated.copied();

        // Only the affected part of this key's index moves. A later destination
        // includes the original slot in the partition, so it is exclusive.
        if destination < at {
            self.by_key[destination..=at].rotate_right(1);
        } else if destination > at + 1 {
            self.by_key[at..destination].rotate_left(1);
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
                pool.release(stored.entry.payload);
            }
        }
        if slots.len() > 1 {
            self.by_key.retain(|&slot| self.rows.get(slot).is_some());
        }
    }

    pub(super) fn retain(
        &mut self,
        mut keep: impl FnMut(&Entry) -> bool,
        mut removed: impl FnMut(Entry),
    ) {
        self.by_key.retain(|&slot| {
            if self
                .rows
                .get(slot)
                .is_some_and(|stored| keep(&stored.entry))
            {
                true
            } else {
                if let Some(stored) = self.rows.remove(slot) {
                    removed(stored.entry);
                }
                false
            }
        });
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

    fn link(&mut self, slot: Slot) {
        let order = self.order(slot);
        let at = self.by_key.partition_point(|&old| self.order(old) < order);
        self.by_key.insert(at, slot);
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
