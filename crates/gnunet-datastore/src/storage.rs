//! Bounded connection and reservation storage for the pure owner.
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::num::NonZeroUsize;
#[cfg(feature = "alloc")]
use gnunet_resources::{try_reserve_bounded, validate_array_capacity};
use gnunet_types::Error;

enum Rows<'a, T> {
    Fixed {
        storage: &'a mut [T],
        len: usize,
    },
    #[cfg(feature = "alloc")]
    Growing {
        rows: Vec<T>,
        limit: usize,
    },
}

impl<'a, T: Copy + Default> Rows<'a, T> {
    fn fixed(storage: &'a mut [T]) -> Self {
        Self::Fixed { storage, len: 0 }
    }

    #[cfg(feature = "alloc")]
    fn growing(limit: usize) -> Result<Self, Error> {
        validate_array_capacity::<T>(limit)?;
        Ok(Self::Growing {
            rows: Vec::new(),
            limit,
        })
    }

    fn as_slice(&self) -> &[T] {
        match self {
            Self::Fixed { storage, len } => &storage[..*len],
            #[cfg(feature = "alloc")]
            Self::Growing { rows, .. } => rows,
        }
    }

    fn as_mut_slice(&mut self) -> &mut [T] {
        match self {
            Self::Fixed { storage, len } => &mut storage[..*len],
            #[cfg(feature = "alloc")]
            Self::Growing { rows, .. } => rows,
        }
    }

    fn is_full(&self) -> bool {
        match self {
            Self::Fixed { storage, len } => *len == storage.len(),
            #[cfg(feature = "alloc")]
            Self::Growing { rows, limit } => rows.len() == *limit,
        }
    }

    fn push(&mut self, value: T) -> Result<usize, Error> {
        match self {
            Self::Fixed { storage, len } => {
                let slot = storage.get_mut(*len).ok_or(Error::Capacity)?;
                *slot = value;
                let index = *len;
                *len += 1;
                Ok(index)
            }
            #[cfg(feature = "alloc")]
            Self::Growing { rows, limit } => {
                try_reserve_bounded(rows, *limit, 1)?;
                let index = rows.len();
                rows.push(value);
                Ok(index)
            }
        }
    }

    fn swap_remove(&mut self, index: usize) {
        match self {
            Self::Fixed { storage, len } => {
                let last = *len - 1;
                storage.swap(index, last);
                storage[last] = T::default();
                *len = last;
            }
            #[cfg(feature = "alloc")]
            Self::Growing { rows, .. } => {
                rows.swap_remove(index);
                if rows.is_empty() {
                    *rows = Vec::new();
                }
            }
        }
    }

    fn retain(&mut self, keep: impl Fn(&T) -> bool) {
        match self {
            Self::Fixed { storage, len } => {
                let mut retained = 0;
                for index in 0..*len {
                    if keep(&storage[index]) {
                        if retained != index {
                            storage[retained] = storage[index];
                        }
                        retained += 1;
                    }
                }
                storage[retained..*len].fill(T::default());
                *len = retained;
            }
            #[cfg(feature = "alloc")]
            Self::Growing { rows, .. } => {
                rows.retain(keep);
                if rows.is_empty() {
                    *rows = Vec::new();
                }
            }
        }
    }

    fn clear(&mut self) {
        match self {
            Self::Fixed { storage, len } => {
                storage[..*len].fill(T::default());
                *len = 0;
            }
            #[cfg(feature = "alloc")]
            Self::Growing { rows, .. } => *rows = Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug)]
enum ClientState {
    Vacant(Option<NonZeroUsize>),
    Attached(u64),
}

/// Caller-owned active-connection slot; stale IDs cannot alias a replacement.
#[derive(Clone, Copy, Debug)]
pub struct ClientSlot(ClientState);

impl ClientSlot {
    /// Unused storage for one original local connection.
    pub const EMPTY: Self = Self(ClientState::Vacant(None));
}

impl Default for ClientSlot {
    fn default() -> Self {
        Self::EMPTY
    }
}

pub(super) struct Clients<'a> {
    rows: Rows<'a, ClientSlot>,
    vacant: Option<NonZeroUsize>,
    active: usize,
}

impl<'a> Clients<'a> {
    pub(super) fn fixed(slots: &'a mut [ClientSlot]) -> Self {
        Self::new(Rows::fixed(slots))
    }

    #[cfg(feature = "alloc")]
    pub(super) fn growing(limit: usize) -> Result<Self, Error> {
        Ok(Self::new(Rows::growing(limit)?))
    }

    fn new(rows: Rows<'a, ClientSlot>) -> Self {
        Self {
            rows,
            vacant: None,
            active: 0,
        }
    }

    pub(super) fn attach(&mut self, serial: u64) -> Result<usize, Error> {
        let attached = ClientSlot(ClientState::Attached(serial));
        let index = if let Some(vacant) = self.vacant {
            let index = vacant.get() - 1;
            let slot = &mut self.rows.as_mut_slice()[index];
            let ClientState::Vacant(next) = slot.0 else {
                return Err(Error::InvalidInput);
            };
            self.vacant = next;
            *slot = attached;
            index
        } else {
            self.rows.push(attached)?
        };
        self.active += 1;
        Ok(index)
    }

    pub(super) fn matches(&self, index: usize, serial: u64) -> bool {
        matches!(
            self.rows.as_slice().get(index),
            Some(ClientSlot(ClientState::Attached(current))) if *current == serial
        )
    }

    pub(super) fn detach(&mut self, index: usize) {
        self.active -= 1;
        if self.active == 0 {
            self.clear();
        } else {
            self.rows.as_mut_slice()[index] = ClientSlot(ClientState::Vacant(self.vacant));
            self.vacant = NonZeroUsize::new(index + 1);
        }
    }

    pub(super) fn clear(&mut self) {
        self.rows.clear();
        self.vacant = None;
        self.active = 0;
    }
}

/// Caller-owned connection-scoped storage reservation.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReservationSlot {
    client: u64,
    rid: u32,
    remaining: u64,
}

impl ReservationSlot {
    /// Unused storage for one connection-scoped reservation.
    pub const EMPTY: Self = Self {
        client: 0,
        rid: 0,
        remaining: 0,
    };
}

#[derive(Debug)]
pub(super) enum ReserveError {
    Capacity,
    Identifiers,
    Accounting(Error),
}

pub(super) struct Reservations<'a> {
    rows: Rows<'a, ReservationSlot>,
    serial: u32,
    reserved: u64,
}

impl<'a> Reservations<'a> {
    pub(super) fn fixed(slots: &'a mut [ReservationSlot]) -> Self {
        Self::new(Rows::fixed(slots))
    }

    #[cfg(feature = "alloc")]
    pub(super) fn growing(limit: usize) -> Result<Self, Error> {
        Ok(Self::new(Rows::growing(limit)?))
    }

    fn new(rows: Rows<'a, ReservationSlot>) -> Self {
        Self {
            rows,
            serial: 0,
            reserved: 0,
        }
    }

    pub(super) fn total(&self) -> u64 {
        self.reserved
    }

    pub(super) fn reserve(&mut self, client: u64, cost: u64) -> Result<i32, ReserveError> {
        if self.rows.is_full() {
            return Err(ReserveError::Capacity);
        }
        let rid = self
            .serial
            .checked_add(1)
            .and_then(|rid| i32::try_from(rid).ok())
            .ok_or(ReserveError::Identifiers)?;
        let reserved = self
            .reserved
            .checked_add(cost)
            .ok_or(ReserveError::Accounting(Error::Overflow))?;
        self.rows
            .push(ReservationSlot {
                client,
                rid: rid as u32,
                remaining: cost,
            })
            .map_err(|_| ReserveError::Capacity)?;
        self.serial = rid as u32;
        self.reserved = reserved;
        Ok(rid)
    }

    fn find(&self, client: u64, rid: u32) -> Option<usize> {
        self.rows
            .as_slice()
            .iter()
            .position(|row| row.rid == rid && row.client == client)
    }

    pub(super) fn release(&mut self, client: u64, rid: u32) -> Result<bool, Error> {
        let Some(index) = self.find(client, rid) else {
            return Ok(false);
        };
        let reserved = self
            .reserved
            .checked_sub(self.rows.as_slice()[index].remaining)
            .ok_or(Error::InvalidInput)?;
        self.rows.swap_remove(index);
        self.reserved = reserved;
        Ok(true)
    }

    pub(super) fn spend(&mut self, client: u64, rid: u32, cost: u64) -> Result<bool, Error> {
        let Some(index) = self.find(client, rid) else {
            return Ok(false);
        };
        let row = &mut self.rows.as_mut_slice()[index];
        let spent = row.remaining.min(cost);
        self.reserved = self
            .reserved
            .checked_sub(spent)
            .ok_or(Error::InvalidInput)?;
        row.remaining -= spent;
        Ok(true)
    }

    pub(super) fn disconnect(&mut self, client: u64) -> Result<u64, Error> {
        let mut original = self
            .rows
            .as_slice()
            .iter()
            .filter(|row| row.client == client);
        let Some(first) = original.next() else {
            return Ok(0);
        };
        let released = original
            .try_fold(first.remaining, |total, row| {
                total.checked_add(row.remaining)
            })
            .ok_or(Error::Overflow)?;
        self.reserved = self
            .reserved
            .checked_sub(released)
            .ok_or(Error::InvalidInput)?;
        self.rows.retain(|row| row.client != client);
        Ok(released)
    }

    pub(super) fn clear(&mut self) {
        self.rows.clear();
        self.reserved = 0;
    }
}
