//! Backing for retained task rows and namespace bytes.

use super::{Error, Slot};
#[cfg(feature = "walk-storage")]
use alloc::vec::Vec;
use core::ops::Range;
#[cfg(feature = "walk-storage")]
use gnunet_resources::{try_reserve_bounded, validate_array_capacity};

// The module is private: only the scheduler can extend its storage.
pub trait Storage {
    fn slots(&self) -> &[Slot];
    fn slots_mut(&mut self) -> &mut [Slot];
    fn names(&self) -> &[u8];
    fn slot_limit(&self) -> usize;
    fn name_limit(&self) -> usize;
    fn append(&mut self, slot: Slot, name: &[u8]) -> Result<(), Error>;

    fn name_range(&self, len: usize) -> Result<Range<usize>, Error> {
        let start = self.names().len();
        let end = start.checked_add(len).ok_or(Error::Overflow)?;
        if end > self.name_limit() {
            return Err(Error::Capacity);
        }
        Ok(start..end)
    }
}

pub struct Fixed<'a> {
    slots: &'a mut [Slot],
    names: &'a mut [u8],
    used: usize,
    names_used: usize,
}

impl<'a> Fixed<'a> {
    pub const fn new(slots: &'a mut [Slot], names: &'a mut [u8]) -> Self {
        Self {
            slots,
            names,
            used: 0,
            names_used: 0,
        }
    }

    pub fn replace(
        &mut self,
        slots: &'a mut [Slot],
        names: &'a mut [u8],
    ) -> Result<(&'a mut [Slot], &'a mut [u8]), Error> {
        if slots.len() < self.used || names.len() < self.names_used {
            return Err(Error::Capacity);
        }
        slots[..self.used].copy_from_slice(self.slots());
        names[..self.names_used].copy_from_slice(self.names());
        Ok((
            core::mem::replace(&mut self.slots, slots),
            core::mem::replace(&mut self.names, names),
        ))
    }
}

impl Storage for Fixed<'_> {
    fn slots(&self) -> &[Slot] {
        &self.slots[..self.used]
    }

    fn slots_mut(&mut self) -> &mut [Slot] {
        &mut self.slots[..self.used]
    }

    fn names(&self) -> &[u8] {
        &self.names[..self.names_used]
    }

    fn slot_limit(&self) -> usize {
        self.slots.len()
    }

    fn name_limit(&self) -> usize {
        self.names.len()
    }

    fn append(&mut self, slot: Slot, name: &[u8]) -> Result<(), Error> {
        let range = self.name_range(name.len())?;
        let end = range.end;
        let row = self.slots.get_mut(self.used).ok_or(Error::Capacity)?;
        *row = slot;
        self.names[range].copy_from_slice(name);
        self.used += 1;
        self.names_used = end;
        Ok(())
    }
}

#[cfg(feature = "walk-storage")]
pub struct Growing {
    slots: Vec<Slot>,
    names: Vec<u8>,
    max_slots: usize,
    max_names: usize,
}

#[cfg(feature = "walk-storage")]
impl Growing {
    pub fn new(max_slots: usize, max_names: usize) -> Result<Self, Error> {
        validate_array_capacity::<Slot>(max_slots).map_err(|_| Error::Capacity)?;
        validate_array_capacity::<u8>(max_names).map_err(|_| Error::Capacity)?;
        Ok(Self {
            slots: Vec::new(),
            names: Vec::new(),
            max_slots,
            max_names,
        })
    }
}

#[cfg(feature = "walk-storage")]
impl Storage for Growing {
    fn slots(&self) -> &[Slot] {
        &self.slots
    }

    fn slots_mut(&mut self) -> &mut [Slot] {
        &mut self.slots
    }

    fn names(&self) -> &[u8] {
        &self.names
    }

    fn slot_limit(&self) -> usize {
        self.max_slots
    }

    fn name_limit(&self) -> usize {
        self.max_names
    }

    fn append(&mut self, slot: Slot, name: &[u8]) -> Result<(), Error> {
        // Reject quota excess before reserving either vector. Allocation
        // failure may change spare capacity, but never retained history.
        self.name_range(name.len())?;
        try_reserve_bounded(&mut self.slots, self.max_slots, 1).map_err(|_| Error::Capacity)?;
        try_reserve_bounded(&mut self.names, self.max_names, name.len())
            .map_err(|_| Error::Capacity)?;
        self.slots.push(slot);
        self.names.extend_from_slice(name);
        Ok(())
    }
}
