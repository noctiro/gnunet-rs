//! Fixed and growable caller-owned backing with the same capacity contract.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::{fmt, mem::size_of};
use gnunet_types::Error;

/// Borrowed storage with a stable logical capacity.
pub struct BoundedStorage<'a, T>(Backing<'a, T>);

enum Backing<'a, T> {
    Fixed(&'a mut [T]),
    #[cfg(feature = "alloc")]
    Growable {
        values: &'a mut Vec<T>,
        limit: usize,
    },
}

impl<T> fmt::Debug for BoundedStorage<'_, T> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("BoundedStorage")
            .field("capacity", &self.capacity())
            .field("initialized", &self.as_slice().len())
            .finish()
    }
}

impl<'a, T> BoundedStorage<'a, T> {
    /// Use the full fixed slice without an allocator.
    pub fn fixed(values: &'a mut [T]) -> Self {
        Self(Backing::Fixed(values))
    }

    /// Borrow a vector whose logical element limit is independent of its current allocation.
    #[cfg(feature = "alloc")]
    pub fn growable(values: &'a mut Vec<T>, limit: usize) -> Self {
        Self(Backing::Growable { values, limit })
    }

    pub(crate) fn capacity(&self) -> usize {
        match &self.0 {
            Backing::Fixed(values) => values.len(),
            #[cfg(feature = "alloc")]
            Backing::Growable { limit, .. } => *limit,
        }
    }

    pub(crate) fn validate_capacity(&self) -> Result<(), Error> {
        self.capacity()
            .checked_mul(size_of::<T>())
            .filter(|bytes| *bytes <= isize::MAX as usize)
            .map(|_| ())
            .ok_or(Error::Capacity)
    }

    pub(crate) fn as_slice(&self) -> &[T] {
        match &self.0 {
            Backing::Fixed(values) => values,
            #[cfg(feature = "alloc")]
            Backing::Growable { values, .. } => values,
        }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [T] {
        match &mut self.0 {
            Backing::Fixed(values) => values,
            #[cfg(feature = "alloc")]
            Backing::Growable { values, .. } => values,
        }
    }

    pub(crate) fn allocated_capacity(&self) -> usize {
        match &self.0 {
            Backing::Fixed(values) => values.len(),
            #[cfg(feature = "alloc")]
            Backing::Growable { values, .. } => values.capacity(),
        }
    }

    pub(crate) fn origin(&self) -> usize {
        match &self.0 {
            Backing::Fixed(values) => values.as_ptr().addr(),
            #[cfg(feature = "alloc")]
            // Element addresses can change on growth, but the borrowed Vec cannot move.
            Backing::Growable { values, .. } => core::ptr::from_ref(&**values).addr(),
        }
    }
}

impl<'a, T> From<&'a mut [T]> for BoundedStorage<'a, T> {
    fn from(values: &'a mut [T]) -> Self {
        Self::fixed(values)
    }
}

impl<T: Copy> BoundedStorage<'_, T> {
    pub(crate) fn prepare(&mut self, end: usize, fill: T) -> Result<(), Error> {
        if end > self.capacity() {
            return Err(Error::Capacity);
        }
        #[cfg(feature = "alloc")]
        if let Backing::Growable { values, limit } = &mut self.0
            && end > values.len()
        {
            if end > values.capacity() {
                let target = end.max(values.capacity().saturating_mul(2)).min(*limit);
                values
                    .try_reserve_exact(target - values.len())
                    .map_err(|_| Error::Capacity)?;
            }
            values.resize(end, fill);
        }
        #[cfg(not(feature = "alloc"))]
        let _fill = fill;
        Ok(())
    }

    pub(crate) fn reset(&mut self, fill: T) {
        self.as_mut_slice().fill(fill);
        #[cfg(feature = "alloc")]
        if let Backing::Growable { values, .. } = &mut self.0 {
            values.clear();
        }
    }
}
