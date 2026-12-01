//! Backing selected by the inline or heap query profile.

use core::ops::{Deref, DerefMut};
use gnunet_types::Error;

mod sealed {
    use gnunet_types::Error;

    pub trait Sealed {
        fn store(&mut self, query: &[u8], maximum: usize) -> Result<(), Error>;
        fn release_large(&mut self) {}
        fn release_all(&mut self) {}
    }
}

/// Backing for the copied query bytes and the owner's fixed-capacity tables.
pub trait QueryStorage: sealed::Sealed + AsRef<[u8]> + AsMut<[u8]> {
    /// Backing for one bounded request or server table.
    type Table<T, const CAPACITY: usize>: AsRef<[T]> + AsMut<[T]>;
}

impl<const N: usize> sealed::Sealed for [u8; N] {
    fn store(&mut self, query: &[u8], _: usize) -> Result<(), Error> {
        self.get_mut(..query.len())
            .ok_or(Error::Capacity)?
            .copy_from_slice(query);
        Ok(())
    }
}
impl<const N: usize> QueryStorage for [u8; N] {
    type Table<T, const CAPACITY: usize> = [T; CAPACITY];
}

// One classic DNS datagram's worth of reusable storage per slot. This does
// not limit larger queries, whose buffers are retained only while in use.
#[cfg(feature = "alloc")]
const REUSABLE_QUERY_BYTES: usize = 512;

#[cfg(feature = "alloc")]
impl sealed::Sealed for alloc::boxed::Box<[u8]> {
    fn store(&mut self, query: &[u8], maximum: usize) -> Result<(), Error> {
        let size = query.len();
        if size <= self.len() && (self.len() <= REUSABLE_QUERY_BYTES || size == self.len()) {
            self[..size].copy_from_slice(query);
            return Ok(());
        }

        // Complete fallible allocation while the old slot is still intact.
        let mut next = alloc::vec::Vec::new();
        next.try_reserve_exact(size).map_err(|_| Error::Capacity)?;
        if next.capacity() > maximum {
            return Err(Error::Capacity);
        }
        next.extend_from_slice(query);
        // Fill any allocator surplus so boxing cannot need another allocation.
        next.resize(next.capacity(), 0);
        *self = next.into_boxed_slice();
        Ok(())
    }

    fn release_large(&mut self) {
        if self.len() > REUSABLE_QUERY_BYTES {
            self.release_all();
        }
    }

    fn release_all(&mut self) {
        *self = Self::default();
    }
}
#[cfg(feature = "alloc")]
impl QueryStorage for alloc::boxed::Box<[u8]> {
    type Table<T, const CAPACITY: usize> = alloc::vec::Vec<T>;
}

pub(super) struct Table<Q: QueryStorage, T, const CAPACITY: usize>(Q::Table<T, CAPACITY>);

impl<Q: QueryStorage, T, const CAPACITY: usize> Table<Q, T, CAPACITY> {
    pub(super) fn new(entries: Q::Table<T, CAPACITY>) -> Self {
        Self(entries)
    }
}

impl<Q: QueryStorage, T, const CAPACITY: usize> Deref for Table<Q, T, CAPACITY> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        self.0.as_ref()
    }
}

impl<Q: QueryStorage, T, const CAPACITY: usize> DerefMut for Table<Q, T, CAPACITY> {
    fn deref_mut(&mut self) -> &mut [T] {
        self.0.as_mut()
    }
}
