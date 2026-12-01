//! Owned and borrowed storage for canonical GNS labels.

use super::Label;
#[cfg(feature = "alloc")]
use super::LabelBuf;
use core::fmt;
use gnunet_types::Error;

mod sealed {
    pub trait Sealed {}
}

/// Immutable storage that can lend its original canonical label.
pub trait LabelStorage: sealed::Sealed {
    /// Borrow the normalized UTF-8 without allocating or normalizing again.
    ///
    /// # Errors
    /// Returns an error if the stored UTF-8 cannot be read.
    fn label(&self) -> Result<Label<'_>, Error>;
}

impl sealed::Sealed for Label<'_> {}
impl LabelStorage for Label<'_> {
    fn label(&self) -> Result<Label<'_>, Error> {
        Ok(*self)
    }
}

#[cfg(feature = "alloc")]
impl sealed::Sealed for LabelBuf {}
#[cfg(feature = "alloc")]
impl LabelStorage for LabelBuf {
    fn label(&self) -> Result<Label<'_>, Error> {
        Ok(self.as_label())
    }
}

/// An NFC label kept in fixed, inline storage without a heap allocation.
pub struct LabelArray<const N: usize> {
    bytes: [u8; N],
    len: usize,
}

impl<const N: usize> LabelArray<N> {
    /// Normalize once using caller-provided scalar scratch space.
    ///
    /// # Errors
    /// Refuses NUL or insufficient scalar and UTF-8 capacity.
    pub fn normalize(input: &str, scalars: &mut [char]) -> Result<Self, Error> {
        let mut bytes = [0; N];
        let len = Label::normalize(input, scalars, &mut bytes)?.as_str().len();
        Ok(Self { bytes, len })
    }
}

impl<const N: usize> fmt::Debug for LabelArray<N> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("LabelArray")
            .field("len", &self.len)
            .finish_non_exhaustive()
    }
}

impl<const N: usize> sealed::Sealed for LabelArray<N> {}
impl<const N: usize> LabelStorage for LabelArray<N> {
    fn label(&self) -> Result<Label<'_>, Error> {
        core::str::from_utf8(&self.bytes[..self.len])
            .map(Label)
            .map_err(|_| Error::InvalidInput)
    }
}
