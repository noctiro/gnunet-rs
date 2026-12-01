//! Bounded resolver slot storage profiles.

use core::ops::{Deref, DerefMut};
use gnunet_types::Error;

mod sealed {
    pub trait Sealed {}
}

/// Allocation profile for a resolver handle's request table.
pub trait SlotStorage: sealed::Sealed {
    /// Backing for the fixed number of initialized slots.
    type Entries<T, const CAPACITY: usize>: AsRef<[T]> + AsMut<[T]>;

    /// Storage for the name of an admitted remote forward request.
    type Name<const CAPACITY: usize>: AsRef<[u8]>;

    /// Retain only the supplied name, bounded by the storage profile.
    ///
    /// # Errors
    ///
    /// Returns `Capacity` if the name exceeds the bound or allocation fails.
    fn retain_name<const CAPACITY: usize>(name: &[u8]) -> Result<Self::Name<CAPACITY>, Error>;
}

/// Inline name storage for the allocation-free resolver.
pub struct InlineName<const CAPACITY: usize> {
    bytes: [u8; CAPACITY],
    len: usize,
}

impl<const CAPACITY: usize> AsRef<[u8]> for InlineName<CAPACITY> {
    fn as_ref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

/// Store all request slots inline without allocating.
pub enum InlineSlots {}

impl sealed::Sealed for InlineSlots {}
impl SlotStorage for InlineSlots {
    type Entries<T, const CAPACITY: usize> = [T; CAPACITY];
    type Name<const CAPACITY: usize> = InlineName<CAPACITY>;

    fn retain_name<const CAPACITY: usize>(name: &[u8]) -> Result<Self::Name<CAPACITY>, Error> {
        let mut bytes = [0; CAPACITY];
        bytes
            .get_mut(..name.len())
            .ok_or(Error::Capacity)?
            .copy_from_slice(name);
        Ok(InlineName {
            bytes,
            len: name.len(),
        })
    }
}

/// Store request metadata on the heap and allocate remote names on admission.
#[cfg(feature = "alloc")]
pub enum HeapSlots {}

#[cfg(feature = "alloc")]
impl sealed::Sealed for HeapSlots {}
#[cfg(feature = "alloc")]
impl SlotStorage for HeapSlots {
    type Entries<T, const CAPACITY: usize> = alloc::vec::Vec<T>;
    type Name<const CAPACITY: usize> = alloc::vec::Vec<u8>;

    fn retain_name<const CAPACITY: usize>(name: &[u8]) -> Result<Self::Name<CAPACITY>, Error> {
        if name.len() > CAPACITY {
            return Err(Error::Capacity);
        }
        let mut bytes = alloc::vec::Vec::new();
        bytes
            .try_reserve_exact(name.len())
            .map_err(|_| Error::Capacity)?;
        bytes.extend_from_slice(name);
        Ok(bytes)
    }
}

pub(super) struct Table<S: SlotStorage, T, const CAPACITY: usize>(S::Entries<T, CAPACITY>);

impl<S: SlotStorage, T, const CAPACITY: usize> Table<S, T, CAPACITY> {
    pub(super) fn new(entries: S::Entries<T, CAPACITY>) -> Self {
        Self(entries)
    }
}

impl<S: SlotStorage, T, const CAPACITY: usize> Deref for Table<S, T, CAPACITY> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        self.0.as_ref()
    }
}

impl<S: SlotStorage, T, const CAPACITY: usize> DerefMut for Table<S, T, CAPACITY> {
    fn deref_mut(&mut self) -> &mut [T] {
        self.0.as_mut()
    }
}
