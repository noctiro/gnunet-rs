//! One allocation with independent interests inside a single service owner.

use alloc::vec::Vec;
use core::{marker::PhantomData, num::NonZeroUsize};
use gnunet_types::Error;

#[must_use = "release each interest to its original storage"]
pub(in crate::service) struct Interest<T> {
    slot: NonZeroUsize,
    storage: PhantomData<fn() -> T>,
}

struct Slot<T> {
    bytes: Option<T>,
    users: usize,
    next_free: Option<NonZeroUsize>,
}

pub(in crate::service) struct Retained<T> {
    slots: Vec<Slot<T>>,
    free: Option<NonZeroUsize>,
}

impl<T> Default for Retained<T> {
    fn default() -> Self {
        Self {
            slots: Vec::new(),
            free: None,
        }
    }
}

impl<T> Retained<T> {
    pub(in crate::service) fn reserve(&mut self) -> Result<(), Error> {
        if self.free.is_none() {
            self.slots.try_reserve(1).map_err(|_| Error::Capacity)?;
        }
        Ok(())
    }

    /// Install in a slot reserved during staging, without another allocation.
    pub(in crate::service) fn install(&mut self, bytes: T) -> Interest<T> {
        let row = Slot {
            bytes: Some(bytes),
            users: 1,
            next_free: None,
        };
        let slot = if let Some(free) = self.free {
            let available = &mut self.slots[free.get() - 1];
            self.free = available.next_free;
            *available = row;
            free
        } else {
            let slot = NonZeroUsize::MIN.saturating_add(self.slots.len());
            self.slots.push(row);
            slot
        };
        Interest {
            slot,
            storage: PhantomData,
        }
    }

    pub(in crate::service) fn retain(&mut self, interest: &Interest<T>) -> Interest<T> {
        self.slots[interest.slot.get() - 1].users += 1;
        Interest {
            slot: interest.slot,
            storage: PhantomData,
        }
    }

    pub(in crate::service) fn release(&mut self, interest: Interest<T>) {
        let row = &mut self.slots[interest.slot.get() - 1];
        row.users -= 1;
        if row.users == 0 {
            row.bytes = None;
            row.next_free = self.free;
            self.free = Some(interest.slot);
        }
    }

    pub(in crate::service) fn get(&self, interest: &Interest<T>) -> Option<&T> {
        self.slots[interest.slot.get() - 1].bytes.as_ref()
    }

    #[cfg(feature = "shared-frame")]
    pub(in crate::service) fn get_mut(&mut self, interest: &Interest<T>) -> Option<&mut T> {
        self.slots[interest.slot.get() - 1].bytes.as_mut()
    }

    #[cfg(test)]
    pub(in crate::service) fn is_empty(&self) -> bool {
        self.slots
            .iter()
            .all(|slot| slot.users == 0 && slot.bytes.is_none())
    }
}
