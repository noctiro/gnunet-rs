//! Caller-backed cache slots. Indices stay valid until their row is removed.

use crate::storage::BoundedStorage;
use core::{fmt, marker::PhantomData, num::NonZeroU32};
use gnunet_types::Error;

pub(super) struct Id<T>(NonZeroU32, PhantomData<fn() -> T>);

impl<T> Id<T> {
    fn from_slot(slot: usize) -> Result<Self, Error> {
        u32::try_from(slot)
            .ok()
            .and_then(|slot| NonZeroU32::MIN.checked_add(slot))
            .map(|value| Self(value, PhantomData))
            .ok_or(Error::Capacity)
    }

    fn slot(self) -> usize {
        (self.0.get() - 1) as usize
    }
}

impl<T> Copy for Id<T> {}

impl<T> Clone for Id<T> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> PartialEq for Id<T> {
    fn eq(&self, other: &Self) -> bool {
        self.0 == other.0
    }
}

impl<T> Eq for Id<T> {}

impl<T> fmt::Debug for Id<T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.slot().fmt(formatter)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Entry<T> {
    Free(Option<Id<T>>),
    Live(T),
}

/// Caller-owned cell for one cache entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Slot<T>(Entry<T>);

impl<T> Slot<T> {
    /// An unused cell for fixed backing.
    pub const EMPTY: Self = Self(Entry::Free(None));
}

impl<T> Default for Slot<T> {
    fn default() -> Self {
        Self::EMPTY
    }
}

pub(super) struct Table<'a, T> {
    storage: BoundedStorage<'a, Slot<T>>,
    // The active prefix contains live rows and reusable free-list entries.
    issued: usize,
    live: usize,
    free: Option<Id<T>>,
}

pub(super) struct Prefix<T> {
    issued: usize,
    live: usize,
    free: Option<Id<T>>,
}

impl<T: Copy + PartialEq> PartialEq for Table<'_, T> {
    fn eq(&self, other: &Self) -> bool {
        self.capacity() == other.capacity()
            && self.issued == other.issued
            && self.live == other.live
            && self.free == other.free
            && self.storage.as_slice()[..self.issued] == other.storage.as_slice()[..other.issued]
    }
}

impl<T: Copy + Eq> Eq for Table<'_, T> {}

impl<'a, T: Copy> Table<'a, T> {
    pub(super) fn new(storage: BoundedStorage<'a, Slot<T>>) -> Result<Self, Error> {
        storage.validate_capacity()?;
        if storage.capacity() > u32::MAX as usize {
            return Err(Error::Capacity);
        }
        Ok(Self {
            storage,
            issued: 0,
            live: 0,
            free: None,
        })
    }

    pub(super) fn capacity(&self) -> usize {
        self.storage.capacity()
    }

    pub(super) fn len(&self) -> usize {
        self.live
    }

    pub(super) fn remaining(&self) -> usize {
        self.capacity() - self.live
    }

    pub(super) fn copy_from(&mut self, other: &Self) -> Result<(), Error> {
        self.storage.prepare(other.issued, Slot::EMPTY)?;
        self.storage.as_mut_slice()[..other.issued]
            .copy_from_slice(&other.storage.as_slice()[..other.issued]);
        self.issued = other.issued;
        self.live = other.live;
        self.free = other.free;
        Ok(())
    }

    pub(super) fn reset(&mut self) {
        self.issued = 0;
        self.live = 0;
        self.free = None;
    }

    pub(super) fn prepare(&mut self, additional: usize) -> Result<(), Error> {
        if additional > self.remaining() {
            return Err(Error::Capacity);
        }
        let new = additional.saturating_sub(self.issued - self.live);
        self.storage.prepare(self.issued + new, Slot::EMPTY)
    }

    pub(super) fn prefix(&self) -> Prefix<T> {
        Prefix {
            issued: self.issued,
            live: self.live,
            free: self.free,
        }
    }

    // New rows are linked newest first. Undo those insertions in reverse order
    // to restore reusable slots without visiting or copying the original rows.
    pub(super) fn restore_prefix(
        &mut self,
        prefix: Prefix<T>,
        mut added: Option<Id<T>>,
        next: impl Fn(T) -> Option<Id<T>>,
    ) -> Result<(), Error> {
        let mut free = self.free;
        for _ in prefix.live..self.live {
            let id = added.ok_or(Error::Malformed)?;
            added = next(*self.get(id)?);
            if id.slot() < prefix.issued {
                self.storage.as_mut_slice()[id.slot()].0 = Entry::Free(free.replace(id));
            }
        }
        self.issued = prefix.issued;
        self.live = prefix.live;
        self.free = prefix.free;
        Ok(())
    }

    pub(super) fn insert(&mut self, value: T) -> Result<Id<T>, Error> {
        let id = if let Some(free) = self.free {
            let Entry::Free(next) = self.storage.as_slice()[free.slot()].0 else {
                return Err(Error::Malformed);
            };
            self.free = next;
            free
        } else {
            self.prepare(1)?;
            let id = Id::from_slot(self.issued)?;
            self.issued += 1;
            id
        };
        self.storage.as_mut_slice()[id.slot()].0 = Entry::Live(value);
        self.live += 1;
        Ok(id)
    }

    pub(super) fn get(&self, id: Id<T>) -> Result<&T, Error> {
        if let Some(Slot(Entry::Live(value))) =
            self.storage.as_slice()[..self.issued].get(id.slot())
        {
            Ok(value)
        } else {
            Err(Error::Malformed)
        }
    }

    pub(super) fn get_mut(&mut self, id: Id<T>) -> Result<&mut T, Error> {
        if let Some(Slot(Entry::Live(value))) =
            self.storage.as_mut_slice()[..self.issued].get_mut(id.slot())
        {
            Ok(value)
        } else {
            Err(Error::Malformed)
        }
    }

    pub(super) fn remove(&mut self, id: Id<T>) -> Result<T, Error> {
        let value = *self.get(id)?;
        self.storage.as_mut_slice()[id.slot()].0 = Entry::Free(self.free);
        self.live -= 1;
        if self.live == 0 {
            self.issued = 0;
            self.free = None;
        } else {
            self.free = Some(id);
        }
        Ok(value)
    }
}
