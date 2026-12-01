//! Fallible geometric growth for bounded TRANSPORT metadata.
use alloc::{collections::VecDeque, vec::Vec};
use core::{alloc::Layout, mem};
use gnunet_types::Error;

pub(crate) const INITIAL_RESERVATION: usize = 4;

pub(crate) fn check_limit<T>(limit: usize) -> Result<(), Error> {
    Layout::array::<T>(limit)
        .map(|_| ())
        .map_err(|_| Error::Capacity)
}

fn grow_by(len: usize, capacity: usize, limit: usize, additional: usize) -> Result<usize, Error> {
    let needed = len
        .checked_add(additional)
        .filter(|&needed| needed <= limit)
        .ok_or(Error::Capacity)?;
    Ok(if needed > capacity {
        capacity
            .saturating_mul(2)
            .max(INITIAL_RESERVATION)
            .max(needed)
            .min(limit)
            - len
    } else {
        0
    })
}

pub(crate) fn reserve_vec<T>(rows: &mut Vec<T>, limit: usize) -> Result<(), Error> {
    reserve_vec_many(rows, limit, 1)
}

pub(crate) fn reserve_vec_many<T>(
    rows: &mut Vec<T>,
    limit: usize,
    additional: usize,
) -> Result<(), Error> {
    rows.try_reserve_exact(grow_by(rows.len(), rows.capacity(), limit, additional)?)
        .map_err(|_| Error::Capacity)
}

pub(crate) fn reserve_deque<T>(rows: &mut VecDeque<T>, limit: usize) -> Result<(), Error> {
    reserve_deque_many(rows, limit, 1)
}

pub(crate) fn reserve_deque_many<T>(
    rows: &mut VecDeque<T>,
    limit: usize,
    additional: usize,
) -> Result<(), Error> {
    rows.try_reserve_exact(grow_by(rows.len(), rows.capacity(), limit, additional)?)
        .map_err(|_| Error::Capacity)
}

pub(crate) fn release_empty<T>(rows: &mut Vec<T>) {
    if rows.is_empty() {
        *rows = Vec::new();
    }
}

enum Slot<T> {
    Occupied(T),
    Vacant { next: Option<usize> },
}

/// Fallible storage for rows whose positions must survive unrelated removals.
/// Callers validate their own generations and unlink any indexes before removal.
pub(crate) struct Arena<T> {
    rows: Vec<Slot<T>>,
    vacant: Option<usize>,
    live: usize,
}

impl<T> Arena<T> {
    pub(crate) fn new(limit: usize) -> Result<Self, Error> {
        check_limit::<Slot<T>>(limit)?;
        Ok(Self {
            rows: Vec::new(),
            vacant: None,
            live: 0,
        })
    }

    pub(crate) fn len(&self) -> usize {
        self.live
    }

    pub(crate) fn next_slot(&self) -> usize {
        self.vacant.unwrap_or(self.rows.len())
    }

    pub(crate) fn get(&self, slot: usize) -> Option<&T> {
        match self.rows.get(slot)? {
            Slot::Occupied(value) => Some(value),
            Slot::Vacant { .. } => None,
        }
    }

    pub(crate) fn get_mut(&mut self, slot: usize) -> Option<&mut T> {
        match self.rows.get_mut(slot)? {
            Slot::Occupied(value) => Some(value),
            Slot::Vacant { .. } => None,
        }
    }

    pub(crate) fn iter_mut(&mut self) -> impl Iterator<Item = &mut T> {
        self.rows.iter_mut().filter_map(|row| match row {
            Slot::Occupied(value) => Some(value),
            Slot::Vacant { .. } => None,
        })
    }

    pub(crate) fn reserve(&mut self, limit: usize) -> Result<(), Error> {
        if self.live >= limit {
            return Err(Error::Capacity);
        }
        if self.vacant.is_none() {
            reserve_vec(&mut self.rows, limit)?;
        }
        Ok(())
    }

    /// Consume the current reservation without growing the allocation.
    pub(crate) fn insert(&mut self, value: T) -> usize {
        let slot = self.next_slot();
        if self.vacant.is_some() {
            let row = &mut self.rows[slot];
            debug_assert!(matches!(row, Slot::Vacant { .. }));
            self.vacant = match mem::replace(row, Slot::Occupied(value)) {
                Slot::Vacant { next } => next,
                Slot::Occupied(_) => None,
            };
        } else {
            debug_assert!(self.rows.len() < self.rows.capacity());
            self.rows.push(Slot::Occupied(value));
        }
        self.live += 1;
        slot
    }

    pub(crate) fn remove(&mut self, slot: usize) -> Option<T> {
        let row = self.rows.get_mut(slot)?;
        if !matches!(row, Slot::Occupied(_)) {
            return None;
        }
        let Slot::Occupied(value) = mem::replace(row, Slot::Vacant { next: self.vacant }) else {
            return None;
        };
        self.live -= 1;
        if self.live == 0 {
            self.rows.clear();
            self.vacant = None;
        } else {
            self.vacant = Some(slot);
        }
        Some(value)
    }

    pub(crate) fn release_idle_storage(&mut self, keep: usize) {
        if self.rows.capacity() > keep {
            release_empty(&mut self.rows);
        }
    }
}
