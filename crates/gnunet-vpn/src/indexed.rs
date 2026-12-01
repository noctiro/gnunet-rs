//! Stable caller rows with an ordered index over their immutable keys.
use core::cmp::Ordering;
use gnunet_types::Error;

/// Caller-owned rows and one scratch index word per row.
pub struct IndexedStorage<'store, S> {
    slots: &'store mut [S],
    order: &'store mut [u32],
}

impl<'store, S> IndexedStorage<'store, S> {
    /// Pair a nonempty slot slice with a scratch slice of the same length.
    /// The engine ignores the scratch words' initial values.
    ///
    /// # Errors
    /// Returns `InvalidInput` for empty or mismatched slices, or `Capacity`
    /// if the row count cannot be represented in the index.
    pub fn new(slots: &'store mut [S], order: &'store mut [u32]) -> Result<Self, Error> {
        if slots.is_empty() || slots.len() != order.len() {
            return Err(Error::InvalidInput);
        }
        u32::try_from(slots.len()).map_err(|_| Error::Capacity)?;
        Ok(Self { slots, order })
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Entry<K, V> {
    pub key: K,
    pub state: V,
}

pub(crate) trait Slot {
    type Key: Copy + Ord;
    type State;

    fn entry(&self) -> &Option<Entry<Self::Key, Self::State>>;
    fn entry_mut(&mut self) -> &mut Option<Entry<Self::Key, Self::State>>;
}

pub(crate) struct IndexedRows<'store, S> {
    slots: &'store mut [S],
    // The live prefix is ordered by (key, row). The following words up to
    // `issued` contain recycled row numbers; later rows have never been issued.
    order: &'store mut [u32],
    len: usize,
    issued: usize,
}

impl<'store, S: Slot> IndexedRows<'store, S> {
    pub(crate) fn new(storage: IndexedStorage<'store, S>) -> Result<Self, Error> {
        if storage.slots.iter().any(|slot| slot.entry().is_some()) {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            slots: storage.slots,
            order: storage.order,
            len: 0,
            issued: 0,
        })
    }

    pub(crate) fn capacity(&self) -> usize {
        self.slots.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }

    // This span does not change when a row is removed, so row-order cursors
    // remain meaningful even if their last row has been retired.
    pub(crate) fn span(&self) -> usize {
        self.issued
    }

    pub(crate) fn vacant(&self) -> Option<usize> {
        if self.len < self.issued {
            Some(self.order[self.len] as usize)
        } else {
            (self.issued < self.capacity()).then_some(self.issued)
        }
    }

    pub(crate) fn entry(&self, row: usize) -> Option<&Entry<S::Key, S::State>> {
        self.slots.get(row)?.entry().as_ref()
    }

    pub(crate) fn get(&self, row: usize) -> Option<&S::State> {
        Some(&self.entry(row)?.state)
    }

    pub(crate) fn get_mut(&mut self, row: usize) -> Option<&mut S::State> {
        Some(&mut self.slots.get_mut(row)?.entry_mut().as_mut()?.state)
    }

    pub(crate) fn iter(&self) -> impl Iterator<Item = (usize, &Entry<S::Key, S::State>)> {
        self.slots[..self.issued]
            .iter()
            .enumerate()
            .filter_map(|(row, slot)| Some((row, slot.entry().as_ref()?)))
    }

    pub(crate) fn states_mut(&mut self) -> impl Iterator<Item = &mut S::State> {
        self.slots[..self.issued]
            .iter_mut()
            .filter_map(|slot| Some(&mut slot.entry_mut().as_mut()?.state))
    }

    pub(crate) fn find(&self, key: &S::Key) -> Option<(usize, &S::State)> {
        let at = self.order[..self.len]
            .binary_search_by(|&row| self.key_at(row).cmp(&Some(key)))
            .ok()?;
        let row = self.order[at] as usize;
        Some((row, self.get(row)?))
    }

    fn lower_bound(&self, compare: &impl Fn(&S::Key) -> Ordering) -> usize {
        self.order[..self.len].partition_point(|&row| {
            self.key_at(row)
                .is_some_and(|key| compare(key) == Ordering::Less)
        })
    }

    // The comparison may use a leading part of the key (e.g. a flow's
    // destination). Matching rows then form one contiguous range.
    pub(crate) fn matching(
        &self,
        compare: impl Fn(&S::Key) -> Ordering,
    ) -> impl Iterator<Item = (usize, &Entry<S::Key, S::State>)> {
        let start = self.lower_bound(&compare);
        self.order[start..self.len].iter().map_while(move |&row| {
            let row = row as usize;
            let entry = self.entry(row)?;
            (compare(&entry.key) == Ordering::Equal).then_some((row, entry))
        })
    }

    pub(crate) fn for_matching_mut(
        &mut self,
        compare: impl Fn(&S::Key) -> Ordering,
        mut visit: impl FnMut(&mut S::State),
    ) {
        let start = self.lower_bound(&compare);
        for &row in &self.order[start..self.len] {
            let Some(entry) = self.slots[row as usize].entry_mut().as_mut() else {
                break;
            };
            if compare(&entry.key) != Ordering::Equal {
                break;
            }
            visit(&mut entry.state);
        }
    }

    pub(crate) fn insert(&mut self, key: S::Key, state: S::State) -> Result<usize, Error> {
        let row = self.vacant().ok_or(Error::Capacity)?;
        self.install(row, key, state);
        Ok(row)
    }

    pub(crate) fn replace(
        &mut self,
        row: usize,
        key: S::Key,
        state: S::State,
    ) -> Result<(), Error> {
        if self.vacant() != Some(row) && self.remove(row).is_none() {
            return Err(Error::StaleGeneration);
        }
        self.install(row, key, state);
        Ok(())
    }

    pub(crate) fn remove(&mut self, row: usize) -> Option<Entry<S::Key, S::State>> {
        let key = self.entry(row)?.key;
        let id = row as u32;
        let at = self.order[..self.len]
            .binary_search_by(|&other| self.compare_row(other, &key, id))
            .ok()?;
        self.order.copy_within(at + 1..self.len, at);
        self.len -= 1;
        self.order[self.len] = id;
        self.slots[row].entry_mut().take()
    }

    // Compact live index words in one pass. Slots and the order of surviving
    // keys stay fixed while removed row numbers move to the recycled suffix.
    pub(crate) fn remove_where(&mut self, mut remove: impl FnMut(&S::State) -> bool) -> usize {
        let mut kept = 0;
        for at in 0..self.len {
            let row = self.order[at] as usize;
            let entry = self.slots[row].entry_mut();
            if entry.as_ref().is_some_and(|entry| remove(&entry.state)) {
                *entry = None;
            } else {
                self.order.swap(kept, at);
                kept += 1;
            }
        }
        core::mem::replace(&mut self.len, kept) - kept
    }

    fn install(&mut self, row: usize, key: S::Key, state: S::State) {
        let id = row as u32;
        let at = self.order[..self.len]
            .partition_point(|&other| self.compare_row(other, &key, id) == Ordering::Less);
        self.order.copy_within(at..self.len, at + 1);
        self.order[at] = id;
        self.len += 1;
        self.issued = self.issued.max(self.len);
        *self.slots[row].entry_mut() = Some(Entry { key, state });
    }

    fn key_at(&self, row: u32) -> Option<&S::Key> {
        Some(&self.entry(row as usize)?.key)
    }

    fn compare_row(&self, row: u32, key: &S::Key, id: u32) -> Ordering {
        self.key_at(row).cmp(&Some(key)).then(row.cmp(&id))
    }
}
