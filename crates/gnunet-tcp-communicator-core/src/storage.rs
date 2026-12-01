//! Exclusive session backing for firmware and hosts.
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::ops::{Deref, DerefMut};
use gnunet_types::Error;
#[cfg(feature = "alloc")]
use zeroize::Zeroize;

pub(crate) type RecordStorage<'a> = Storage<'a, u8, { crate::wire::MAX_RECORD }>;

/// Per-direction cache budget at an idle record boundary.
#[cfg(feature = "alloc")]
const IDLE_RECORD_CACHE_BYTES: usize = 4 * 1024;

pub(crate) enum Storage<'a, T, const OWNED_LIMIT: usize = 0> {
    Borrowed(&'a mut [T]),
    #[cfg(feature = "alloc")]
    Owned(Vec<T>),
}

impl<T, const LIMIT: usize> Default for Storage<'_, T, LIMIT> {
    fn default() -> Self {
        Self::Borrowed(&mut [])
    }
}

impl<T, const LIMIT: usize> Deref for Storage<'_, T, LIMIT> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        match self {
            Self::Borrowed(slice) => slice,
            #[cfg(feature = "alloc")]
            Self::Owned(items) => items,
        }
    }
}

impl<T, const LIMIT: usize> DerefMut for Storage<'_, T, LIMIT> {
    fn deref_mut(&mut self) -> &mut [T] {
        match self {
            Self::Borrowed(slice) => slice,
            #[cfg(feature = "alloc")]
            Self::Owned(items) => items,
        }
    }
}

/// Fixed caller slots or bounded owned slots with stable indexes.
pub(crate) struct Slots<'a, T> {
    rows: Storage<'a, T>,
    limit: usize,
}

impl<'a, T> Slots<'a, T> {
    pub(crate) const fn borrowed(rows: &'a mut [T]) -> Self {
        let limit = rows.len();
        Self {
            rows: Storage::Borrowed(rows),
            limit,
        }
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn owned(limit: usize) -> Result<Self, Error> {
        core::alloc::Layout::array::<T>(limit).map_err(|_| Error::Capacity)?;
        Ok(Self {
            rows: Storage::Owned(Vec::new()),
            limit,
        })
    }

    pub(crate) const fn limit(&self) -> usize {
        self.limit
    }

    // Fill skipped owned rows without publishing their indexes to the caller.
    pub(crate) fn initialize(&mut self, index: usize, limit: usize, row: T) -> Result<(), Error>
    where
        T: Default,
    {
        let limit = limit.min(self.limit);
        if index >= limit {
            return Err(Error::Capacity);
        }
        #[cfg(feature = "alloc")]
        if let Storage::Owned(rows) = &mut self.rows
            && index >= rows.len()
        {
            if index >= rows.capacity() {
                let required = index + 1 - rows.len();
                let extra = rows.len().max(required).min(limit - rows.len());
                rows.try_reserve_exact(extra).map_err(|_| Error::Capacity)?;
            }
            rows.resize_with(index, T::default);
            rows.push(row);
            return Ok(());
        }
        *self.rows.get_mut(index).ok_or(Error::Conflict)? = row;
        Ok(())
    }
}

impl<T> Deref for Slots<'_, T> {
    type Target = [T];

    fn deref(&self) -> &[T] {
        &self.rows
    }
}

impl<T> DerefMut for Slots<'_, T> {
    fn deref_mut(&mut self) -> &mut [T] {
        &mut self.rows
    }
}

impl<const LIMIT: usize> Storage<'_, u8, LIMIT> {
    /// Maximum usable extent, independent of the current initialized slice.
    pub(crate) fn limit(&self) -> usize {
        match self {
            Self::Borrowed(slice) => slice.len(),
            #[cfg(feature = "alloc")]
            Self::Owned(_) => LIMIT,
        }
    }

    #[cfg(feature = "alloc")]
    pub(crate) const fn growable() -> Self {
        Self::Owned(Vec::new())
    }

    /// Release oversized owned backing. The record owner must have erased its
    /// contents before calling this at an empty boundary.
    pub(crate) fn trim_erased(&mut self) {
        #[cfg(feature = "alloc")]
        if let Self::Owned(bytes) = self
            && bytes.capacity() > IDLE_RECORD_CACHE_BYTES
        {
            *bytes = Vec::new();
        }
    }

    /// Make a bounded extent writable, preserving the old bytes on refusal.
    pub(crate) fn ensure_len(&mut self, required: usize) -> Result<(), Error> {
        self.ensure_len_up_to(required, self.limit())
    }

    /// Grow within a caller-selected ceiling and the backing's absolute limit.
    pub(crate) fn ensure_len_up_to(&mut self, required: usize, limit: usize) -> Result<(), Error> {
        if required <= self.len() {
            return Ok(());
        }
        let limit = limit.min(self.limit());
        if required > limit {
            return Err(Error::Capacity);
        }
        match self {
            Self::Borrowed(_) => Err(Error::Capacity),
            #[cfg(feature = "alloc")]
            Self::Owned(items) => {
                // One small allocation covers the common control records.
                let first = crate::wire::INITIAL_KX.next_power_of_two();
                let size = items
                    .len()
                    .saturating_mul(2)
                    .max(first)
                    .max(required)
                    .min(limit);
                // A realloc could release a decrypted prefix without erasing it.
                let mut next = Vec::new();
                next.try_reserve_exact(size).map_err(|_| Error::Capacity)?;
                next.extend_from_slice(items);
                next.resize(size, 0);
                items.as_mut_slice().zeroize();
                *items = next;
                Ok(())
            }
        }
    }
}
