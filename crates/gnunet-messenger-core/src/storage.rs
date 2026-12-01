//! Shared owned and caller-owned contiguous storage.

use crate::Error;
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::marker::PhantomData;
use gnunet_types::Error as Fault;

/// Exclusive access to a core's retained byte charge.
pub(crate) struct RetainedBudget<'core> {
    used: &'core mut usize,
    limit: usize,
}

impl<'core> RetainedBudget<'core> {
    pub(crate) const fn new(used: &'core mut usize, limit: usize) -> Self {
        Self { used, limit }
    }

    pub(crate) fn remaining(&self) -> usize {
        self.limit.saturating_sub(*self.used)
    }

    /// Check the full charge before the caller publishes a new allocation.
    pub(crate) fn charge(&mut self, bytes: usize) -> Result<(), Error> {
        *self.used = self.checked_total(bytes)?;
        Ok(())
    }

    #[cfg(feature = "alloc")]
    pub(crate) fn stage(self, bytes: usize) -> Result<RetainedCharge<'core>, Error> {
        let total = self.checked_total(bytes)?;
        Ok(RetainedCharge {
            used: self.used,
            total,
        })
    }

    fn checked_total(&self, bytes: usize) -> Result<usize, Error> {
        let next = self.used.checked_add(bytes).ok_or(Fault::Overflow)?;
        if next > self.limit {
            return Err(Fault::Capacity.into());
        }
        Ok(next)
    }
}

/// Exclusive, validated charge. Dropping it leaves the budget untouched.
#[cfg(feature = "alloc")]
pub(crate) struct RetainedCharge<'core> {
    used: &'core mut usize,
    total: usize,
}

#[cfg(feature = "alloc")]
impl RetainedCharge<'_> {
    pub(crate) fn commit(self) {
        *self.used = self.total;
    }
}

pub(crate) enum Backing<T, B> {
    #[cfg(feature = "alloc")]
    Owned(Vec<T>),
    Fixed(B, PhantomData<fn() -> T>),
}

impl<T, B> Backing<T, B> {
    pub const fn fixed(cells: B) -> Self {
        Self::Fixed(cells, PhantomData)
    }

    pub fn fixed_mut(&mut self) -> Option<&mut B> {
        match self {
            #[cfg(feature = "alloc")]
            Self::Owned(_) => None,
            Self::Fixed(cells, _) => Some(cells),
        }
    }

    pub fn into_fixed(self) -> Option<B> {
        match self {
            #[cfg(feature = "alloc")]
            Self::Owned(_) => None,
            Self::Fixed(cells, _) => Some(cells),
        }
    }
}

impl<T, B: AsRef<[T]>> Backing<T, B> {
    pub fn capacity(&self) -> usize {
        match self {
            #[cfg(feature = "alloc")]
            Self::Owned(cells) => cells.capacity(),
            Self::Fixed(cells, _) => cells.as_ref().len(),
        }
    }
}

impl<T, B: AsRef<[T]>> AsRef<[T]> for Backing<T, B> {
    fn as_ref(&self) -> &[T] {
        match self {
            #[cfg(feature = "alloc")]
            Self::Owned(cells) => cells,
            Self::Fixed(cells, _) => cells.as_ref(),
        }
    }
}

impl<T, B: AsMut<[T]>> AsMut<[T]> for Backing<T, B> {
    fn as_mut(&mut self) -> &mut [T] {
        match self {
            #[cfg(feature = "alloc")]
            Self::Owned(cells) => cells,
            Self::Fixed(cells, _) => cells.as_mut(),
        }
    }
}
