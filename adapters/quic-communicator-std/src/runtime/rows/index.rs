//! Fallibly reserved connection indexes, independent of packed row storage.
use gnunet_resources::{PackedSlot, try_reserve_bounded};
use gnunet_types::Error;
use std::{
    collections::{
        HashMap,
        hash_map::{Entry, VacantEntry},
    },
    hash::{Hash, Hasher},
};

// A small population fits in a few contiguous cache lines. Promote busy
// populations so lookup and removal scale independently of row count.
const COMPACT_LIMIT: usize = 32;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) struct FlowId(pub(super) [u8; 8]);

impl Hash for FlowId {
    fn hash<H: Hasher>(&self, state: &mut H) {
        // The wire ID always has eight bytes. Keep its compact alignment in
        // the index and hash just the value, with no slice length prefix.
        state.write_u64(u64::from_be_bytes(self.0));
    }
}

pub(super) struct Index<K, V = PackedSlot>(Storage<K, V>);

enum Storage<K, V> {
    Compact(Vec<(K, V)>),
    Hashed(HashMap<K, V>),
}

pub(super) enum Vacancy<'a, K, V> {
    Compact { rows: &'a mut Vec<(K, V)>, key: K },
    Hashed(VacantEntry<'a, K, V>),
}

impl<K, V> Vacancy<'_, K, V> {
    pub(super) fn insert(self, value: V) {
        match self {
            Self::Compact { rows, key } => rows.push((key, value)),
            Self::Hashed(entry) => {
                entry.insert(value);
            }
        }
    }
}

pub(super) enum Binding<'a, K, V> {
    Occupied(&'a mut V),
    Vacant(Vacancy<'a, K, V>),
}

impl<K: Copy + Eq + Hash, V: Copy> Index<K, V> {
    pub(super) fn new() -> Self {
        Self(Storage::Compact(Vec::new()))
    }

    pub(super) fn get(&self, key: K) -> Option<V> {
        match &self.0 {
            Storage::Compact(rows) => rows
                .iter()
                .find_map(|(id, slot)| (*id == key).then_some(*slot)),
            Storage::Hashed(rows) => rows.get(&key).copied(),
        }
    }

    pub(super) fn reserve(&mut self) -> Result<(), Error> {
        match &mut self.0 {
            Storage::Compact(rows) if rows.len() == COMPACT_LIMIT => {
                let mut hashed = HashMap::new();
                hashed
                    .try_reserve(rows.len() + 1)
                    .map_err(|_| Error::Capacity)?;
                hashed.extend(rows.drain(..));
                self.0 = Storage::Hashed(hashed);
                Ok(())
            }
            Storage::Compact(rows) => try_reserve_bounded(rows, COMPACT_LIMIT, 1),
            Storage::Hashed(rows) => rows.try_reserve(1).map_err(|_| Error::Capacity),
        }
    }

    pub(super) fn prepare(&mut self, key: K) -> Result<Vacancy<'_, K, V>, Error> {
        self.reserve()?;
        self.reserved_vacancy(key)
    }

    pub(super) fn reserved_vacancy(&mut self, key: K) -> Result<Vacancy<'_, K, V>, Error> {
        match self.reserved_binding(key)? {
            Binding::Occupied(_) => Err(Error::Conflict),
            Binding::Vacant(vacancy) => Ok(vacancy),
        }
    }

    pub(super) fn reserved_binding(&mut self, key: K) -> Result<Binding<'_, K, V>, Error> {
        match &mut self.0 {
            Storage::Compact(rows) => {
                if let Some(index) = rows.iter().position(|(id, _)| *id == key) {
                    return Ok(Binding::Occupied(&mut rows[index].1));
                }
                if rows.len() == rows.capacity() || rows.len() == COMPACT_LIMIT {
                    return Err(Error::Capacity);
                }
                Ok(Binding::Vacant(Vacancy::Compact { rows, key }))
            }
            Storage::Hashed(rows) => {
                let space = rows.len() < rows.capacity();
                match rows.entry(key) {
                    Entry::Occupied(entry) => Ok(Binding::Occupied(entry.into_mut())),
                    Entry::Vacant(entry) if space => Ok(Binding::Vacant(Vacancy::Hashed(entry))),
                    Entry::Vacant(_) => Err(Error::Capacity),
                }
            }
        }
    }

    pub(super) fn take(&mut self, key: K) -> Option<V> {
        match &mut self.0 {
            Storage::Compact(rows) => rows
                .iter()
                .position(|(id, _)| *id == key)
                .map(|index| rows.swap_remove(index).1),
            Storage::Hashed(rows) => rows.remove(&key),
        }
    }

    pub(super) fn reclaim(&mut self) {
        let Storage::Hashed(rows) = &mut self.0 else {
            return;
        };
        if rows.len() <= COMPACT_LIMIT / 2 {
            let mut compact = Vec::new();
            if try_reserve_bounded(&mut compact, COMPACT_LIMIT, rows.len()).is_ok() {
                compact.extend(rows.drain());
                self.0 = Storage::Compact(compact);
            }
        } else if rows.capacity() / 4 > rows.len() {
            let mut compact = HashMap::with_hasher(rows.hasher().clone());
            if compact.try_reserve(rows.len() * 2).is_ok() {
                compact.extend(rows.drain());
                *rows = compact;
            }
        }
    }

    pub(super) fn clear(&mut self) {
        *self = Self::new();
    }
}

impl<K: Copy + Eq + Hash> Index<K> {
    pub(super) fn slot(&self, key: K) -> Option<PackedSlot> {
        self.get(key)
    }

    pub(super) fn remove(&mut self, key: K, slot: PackedSlot) {
        let removed = self.take(key);
        debug_assert_eq!(removed, Some(slot));
    }

    pub(super) fn rekey(&mut self, old: K, new: K, slot: PackedSlot) -> Result<(), Error> {
        if let Storage::Compact(rows) = &mut self.0 {
            if rows.iter().any(|(id, _)| *id == new) {
                return Err(Error::Conflict);
            }
            let key = rows
                .iter_mut()
                .find(|(id, owner)| *id == old && *owner == slot)
                .ok_or(Error::Stale)?;
            key.0 = new;
            return Ok(());
        }
        if self.slot(old) != Some(slot) {
            return Err(Error::Stale);
        }
        self.prepare(new)?.insert(slot);
        self.remove(old, slot);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rekeyed_slots_keep_only_their_current_id_through_growth_and_reclaim()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut index = Index::new();
        let slot = |offset| PackedSlot::from_offset(offset).ok_or(Error::Overflow);
        for key in 0..=COMPACT_LIMIT {
            index.prepare(key)?.insert(slot(key)?);
        }
        let old = 0;
        let new = COMPACT_LIMIT + 1;
        let owner = slot(old)?;
        if !matches!(index.rekey(old, 1, owner), Err(Error::Conflict))
            || index.slot(old) != Some(owner)
        {
            return Err("conflicting rekey displaced a live binding".into());
        }
        index.rekey(old, new, owner)?;
        for key in 1..=COMPACT_LIMIT {
            index.remove(key, slot(key)?);
        }
        index.reclaim();
        if index.slot(old).is_some() || index.slot(new) != Some(owner) {
            return Err("reclaim lost the renewed binding or restored its old ID".into());
        }
        index.rekey(new, new + 1, owner)?;
        if index.slot(new).is_some() || index.slot(new + 1) != Some(owner) {
            return Err("small index retained more than one live ID for its original slot".into());
        }
        Ok(())
    }
}
