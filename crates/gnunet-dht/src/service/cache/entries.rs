//! Stable rows with one compact key and expiration order.

use super::{Entry, reserve_rows};
use crate::routing;
use alloc::vec::Vec;
use core::{alloc::Layout, cmp::Reverse};
use gnunet_types::Error;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct Slot(u32);

impl Slot {
    fn index(self) -> usize {
        self.0 as usize
    }
}

pub(super) struct Stored {
    pub entry: Entry,
    pub serial: u64,
}

#[expect(
    clippy::large_enum_variant,
    reason = "Cache rows stay contiguous and a vacant row reuses the same storage for its free link"
)]
enum Cell {
    Occupied(Stored),
    Vacant(Option<Slot>),
}

impl Cell {
    fn stored(&self) -> Option<&Stored> {
        match self {
            Self::Occupied(stored) => Some(stored),
            Self::Vacant(_) => None,
        }
    }
}

#[derive(Default)]
pub(super) struct Entries {
    cells: Vec<Cell>,
    by_key: Vec<Slot>,
    free: Option<Slot>,
}

impl Entries {
    pub(super) fn check_limit(limit: usize) -> Result<(), Error> {
        u32::try_from(limit).map_err(|_| Error::Capacity)?;
        Layout::array::<Cell>(limit).map_err(|_| Error::Capacity)?;
        Ok(())
    }

    pub(super) fn reserve(&mut self, limit: usize) -> Result<(), Error> {
        if self.free.is_none() {
            let needed = self.cells.len() + 1;
            reserve_rows(&mut self.cells, needed, limit)?;
        }
        let needed = self.by_key.len() + 1;
        reserve_rows(&mut self.by_key, needed, limit)
    }

    pub(super) fn len(&self) -> usize {
        self.by_key.len()
    }

    pub(super) fn get(&self, slot: Slot) -> Option<&Stored> {
        self.cells[slot.index()].stored()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (Slot, &Stored)> {
        self.by_key
            .iter()
            .filter_map(|&slot| self.get(slot).map(|value| (slot, value)))
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = &mut Entry> {
        self.cells.iter_mut().filter_map(|cell| match cell {
            Cell::Occupied(stored) => Some(&mut stored.entry),
            Cell::Vacant(_) => None,
        })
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

    pub(super) fn nearest(&self, target: &[u8; 64], mut visit_key: impl FnMut(&[Slot]) -> bool) {
        self.visit(self.by_key.as_slice(), target, &mut visit_key);
    }

    fn visit(
        &self,
        mut range: &[Slot],
        target: &[u8; 64],
        visit_key: &mut impl FnMut(&[Slot]) -> bool,
    ) -> bool {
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
            if !self.visit(near, target, visit_key) {
                return false;
            }
            range = far;
        }
        true
    }

    /// Reservation for a growing population precedes any mutation. An eviction
    /// also leaves a reusable row and an index cell for the admitted replacement.
    pub(super) fn insert(&mut self, stored: Stored) {
        let slot = if let Some(slot) = self.free
            && let Cell::Vacant(next) = &self.cells[slot.index()]
        {
            self.free = *next;
            self.cells[slot.index()] = Cell::Occupied(stored);
            slot
        } else {
            // Construction validates the maximum row count for this slot width.
            let slot = Slot(self.cells.len() as u32);
            self.cells.push(Cell::Occupied(stored));
            slot
        };
        self.link(slot);
    }

    pub(super) fn edit(&mut self, slot: Slot, edit: impl FnOnce(&mut Entry)) {
        self.unlink(slot);
        if let Cell::Occupied(stored) = &mut self.cells[slot.index()] {
            edit(&mut stored.entry);
            self.link(slot);
        }
    }

    pub(super) fn remove(&mut self, slots: &[Slot], mut removed: impl FnMut(Entry)) {
        match slots {
            [] => {}
            [slot] => {
                self.unlink(*slot);
                if let Some(entry) = Self::vacate(&mut self.cells, &mut self.free, *slot) {
                    removed(entry);
                }
            }
            _ => {
                for &slot in slots {
                    if let Some(entry) = Self::vacate(&mut self.cells, &mut self.free, slot) {
                        removed(entry);
                    }
                }
                self.by_key
                    .retain(|slot| self.cells[slot.index()].stored().is_some());
            }
        }
    }

    pub(super) fn retain(
        &mut self,
        mut keep: impl FnMut(&Entry) -> bool,
        mut removed: impl FnMut(Entry),
    ) {
        self.by_key.retain(|&slot| {
            if self.cells[slot.index()]
                .stored()
                .is_some_and(|stored| keep(&stored.entry))
            {
                true
            } else {
                if let Some(entry) = Self::vacate(&mut self.cells, &mut self.free, slot) {
                    removed(entry);
                }
                false
            }
        });
    }

    pub(super) fn clear(&mut self, mut removed: impl FnMut(Entry)) {
        for cell in core::mem::take(self).cells {
            if let Cell::Occupied(stored) = cell {
                removed(stored.entry);
            }
        }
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

    fn vacate(cells: &mut [Cell], free: &mut Option<Slot>, slot: Slot) -> Option<Entry> {
        let cell = &mut cells[slot.index()];
        cell.stored()?;
        let previous = core::mem::replace(cell, Cell::Vacant(*free));
        *free = Some(slot);
        match previous {
            Cell::Occupied(stored) => Some(stored.entry),
            Cell::Vacant(_) => None,
        }
    }
}
