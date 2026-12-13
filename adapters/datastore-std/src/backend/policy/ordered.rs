//! Fallibly reserved ordered pages for compact reclamation keys.

use super::{Error, ProtocolError};

const PAGE_KEYS: usize = 128;

pub(super) struct Ordered<K> {
    pages: Vec<Vec<K>>,
}

pub(super) struct Change<K>(Edit<K>);

enum Edit<K> {
    Move {
        page: usize,
        from: usize,
        before: usize,
        key: K,
    },
    Insert {
        target: Insert<K>,
        replaced: Option<K>,
    },
}

enum Insert<K> {
    Slot {
        page: usize,
        offset: usize,
        key: K,
    },
    Page {
        page: usize,
        keys: Vec<K>,
    },
    Split {
        page: usize,
        offset: usize,
        key: K,
        right: Vec<K>,
    },
}

impl<K: Ord + Copy> Ordered<K> {
    pub(super) fn empty() -> Self {
        Self { pages: Vec::new() }
    }

    pub(super) fn from_keys(mut keys: Vec<K>) -> Result<Self, Error> {
        keys.sort_unstable();
        let mut pages = Vec::new();
        reserve_exact(&mut pages, keys.len().div_ceil(PAGE_KEYS))?;
        if !keys.is_empty() && keys.capacity() <= PAGE_KEYS {
            pages.push(keys);
            return Ok(Self { pages });
        }
        for group in keys.chunks(PAGE_KEYS) {
            let mut page = Vec::new();
            reserve_exact(&mut page, keys.len().min(PAGE_KEYS))?;
            page.extend_from_slice(group);
            pages.push(page);
        }
        Ok(Self { pages })
    }

    pub(super) fn iter(&self) -> impl DoubleEndedIterator<Item = K> + '_ {
        self.pages.iter().flatten().copied()
    }

    fn page_for(&self, key: K) -> usize {
        self.pages
            .partition_point(|page| page.last().is_some_and(|last| *last < key))
    }

    fn find(&self, key: K) -> Option<(usize, usize)> {
        if self.pages.first()?.first() == Some(&key) {
            return Some((0, 0));
        }
        let page = self.page_for(key);
        let slot = self.pages.get(page)?.binary_search(&key).ok()?;
        Some((page, slot))
    }

    /// Reserve all space without admitting the key into the committed order.
    /// The result is private to the publication owner of this ordered set.
    pub(super) fn prepare(
        &mut self,
        replaced: Option<K>,
        key: K,
    ) -> Result<Option<Change<K>>, Error> {
        if replaced == Some(key) {
            return Ok(None);
        }
        let previous = if let Some(old) = replaced {
            Some(self.find(old).ok_or_else(|| {
                Error::protocol("reclamation-missing-key", ProtocolError::Conflict)
            })?)
        } else {
            None
        };
        let Some(tail) = self.pages.last() else {
            let target = self.prepare_page(0, key, 1)?;
            return Ok(Some(Change(Edit::Insert { target, replaced })));
        };
        let (index, offset) = if tail.last().is_none_or(|last| *last < key) {
            (self.pages.len() - 1, tail.len())
        } else {
            let index = self.page_for(key);
            let offset = self.pages[index].binary_search(&key).err().ok_or_else(|| {
                Error::protocol("reclamation-duplicate-key", ProtocolError::Conflict)
            })?;
            (index, offset)
        };
        if let Some((previous_page, from)) = previous
            && previous_page == index
        {
            return Ok(Some(Change(Edit::Move {
                page: index,
                from,
                before: offset,
                key,
            })));
        }
        let target = self.reserve_insert(index, offset, key)?;
        Ok(Some(Change(Edit::Insert { target, replaced })))
    }

    fn reserve_insert(&mut self, index: usize, offset: usize, key: K) -> Result<Insert<K>, Error> {
        let page = &mut self.pages[index];
        if page.len() < PAGE_KEYS {
            let needed = page.len() + 1;
            if needed > page.capacity() {
                let extra = needed.next_power_of_two().min(PAGE_KEYS) - page.len();
                reserve_exact(page, extra)?;
            }
            return Ok(Insert::Slot {
                page: index,
                offset,
                key,
            });
        }
        if index == 0 && offset == 0 {
            return self.prepare_page(0, key, PAGE_KEYS);
        }
        if offset == PAGE_KEYS && index + 1 == self.pages.len() {
            return self.prepare_page(index + 1, key, PAGE_KEYS);
        }
        let mut right = Vec::new();
        reserve_exact(&mut right, PAGE_KEYS)?;
        self.reserve_page()?;
        Ok(Insert::Split {
            page: index,
            offset,
            key,
            right,
        })
    }

    fn prepare_page(&mut self, page: usize, key: K, capacity: usize) -> Result<Insert<K>, Error> {
        let mut keys = Vec::new();
        reserve_exact(&mut keys, capacity)?;
        self.reserve_page()?;
        keys.push(key);
        Ok(Insert::Page { page, keys })
    }

    fn reserve_page(&mut self) -> Result<(), Error> {
        self.pages.try_reserve(1).map_err(|_| allocation())
    }

    pub(super) fn publish(&mut self, change: Change<K>) {
        match change.0 {
            Edit::Move {
                page,
                from,
                before,
                key,
            } => {
                let page = &mut self.pages[page];
                if from < before {
                    page[from..before].rotate_left(1);
                    page[before - 1] = key;
                } else {
                    page[before..=from].rotate_right(1);
                    page[before] = key;
                }
            }
            Edit::Insert { target, replaced } => {
                self.insert(target);
                if let Some(old) = replaced {
                    self.remove(old);
                }
            }
        }
    }

    fn insert(&mut self, insert: Insert<K>) {
        match insert {
            Insert::Slot { page, offset, key } => self.pages[page].insert(offset, key),
            Insert::Page { page, keys } => self.pages.insert(page, keys),
            Insert::Split {
                page,
                offset,
                key,
                mut right,
            } => {
                let left = &mut self.pages[page];
                let split = PAGE_KEYS / 2;
                right.extend(left.drain(split..));
                if offset < split {
                    left.insert(offset, key);
                } else {
                    right.insert(offset - split, key);
                }
                self.pages.insert(page + 1, right);
                self.compact(page.saturating_sub(1), page + 1);
            }
        }
    }

    pub(super) fn remove(&mut self, key: K) {
        let Some((index, slot)) = self.find(key) else {
            return;
        };
        let page = &mut self.pages[index];
        page.remove(slot);
        if page.is_empty() && self.pages.len() > 1 {
            self.pages.remove(index);
        }
        self.compact(index.saturating_sub(1), index);
    }

    fn compact(&mut self, mut left: usize, last: usize) {
        while left <= last && left + 1 < self.pages.len() {
            if self.pages[left].len() + self.pages[left + 1].len() > PAGE_KEYS {
                left += 1;
                continue;
            }
            // A page with a neighbour has already reserved PAGE_KEYS slots.
            let right = self.pages.remove(left + 1);
            self.pages[left].extend(right);
        }
    }
}

fn reserve_exact<T>(storage: &mut Vec<T>, count: usize) -> Result<(), Error> {
    storage.try_reserve_exact(count).map_err(|_| allocation())
}

fn allocation() -> Error {
    Error::protocol("reclamation-index-allocation", ProtocolError::Capacity)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_page_moves_from_recovery_through_drain_and_refill() -> Result<(), Error> {
        let keys = vec![6, 2, 4];
        let original = keys.as_ptr();
        let mut set = Ordered::from_keys(keys)?;
        assert_eq!(set.pages[0].as_ptr(), original);
        assert!(set.iter().eq([2, 4, 6]));
        for key in [4, 6, 2] {
            set.remove(key);
        }
        assert_eq!(set.pages.len(), 1);
        assert!(set.prepare(Some(2), 9).is_err());
        drop(set.prepare(None, 9)?);
        assert!(set.iter().next().is_none());
        for key in [8, 1, 5] {
            let change = set.prepare(None, key)?.ok_or_else(allocation)?;
            set.publish(change);
        }
        assert!(set.iter().eq([1, 5, 8]));
        assert_eq!(set.pages[0].as_ptr(), original);
        Ok(())
    }

    #[test]
    fn split_and_merge_keep_order_after_an_aborted_reservation() -> Result<(), Error> {
        let limit = PAGE_KEYS * 6;
        let evens = (2..=limit).step_by(2);
        let mut set = Ordered::from_keys(evens.clone().collect())?;
        drop(set.prepare(None, 3)?);
        assert!(set.iter().eq(evens.clone()));
        let moved = set.prepare(Some(2), 31)?.ok_or_else(allocation)?;
        set.publish(moved);
        assert!(set.iter().take(15).eq((4..=30).step_by(2).chain([31])));
        let restored = set.prepare(Some(31), 2)?.ok_or_else(allocation)?;
        set.publish(restored);
        assert!(set.iter().eq(evens));
        for key in (1..limit).step_by(2).rev() {
            if let Some(insert) = set.prepare(None, key)? {
                set.publish(insert);
            }
        }
        assert!(set.iter().eq(1..=limit));
        let pages_before = set.pages.len();
        for key in (1..=limit).filter(|key| !key.is_multiple_of(8)) {
            set.remove(key);
        }
        assert!(set.iter().eq((8..=limit).step_by(8)));
        assert!(set.pages.len() < pages_before);
        Ok(())
    }
}
