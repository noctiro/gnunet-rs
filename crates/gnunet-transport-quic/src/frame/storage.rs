//! A receive slot and its storage while a decoder holds the loan.
use gnunet_types::Error;
use gnunet_wire::official::{HEADER_LEN, MAX_MESSAGE_SIZE};
use zeroize::Zeroize;

#[cfg(feature = "alloc")]
use {
    alloc::{boxed::Box, vec::Vec},
    zeroize::Zeroizing,
};

/// Storage available for one connection's raw GNUnet frame decoder.
pub struct Slot<'buf>(Reservation<'buf>);

enum Reservation<'buf> {
    Borrowed(&'buf mut [u8]),
    #[cfg(feature = "alloc")]
    Deferred,
}

impl<'buf> Slot<'buf> {
    /// Lend a caller-provided slab. Its length must cover the decoder's limit.
    pub fn borrowed(buffer: &'buf mut [u8]) -> Self {
        Self(Reservation::Borrowed(buffer))
    }

    /// Reserve one decoder without allocating a slab. The first frame with a
    /// body triggers one allocation bounded by the decoder's limit.
    #[cfg(feature = "alloc")]
    pub const fn lazy() -> Self {
        Self(Reservation::Deferred)
    }

    /// Recover the original slice from a borrowed slot.
    pub fn into_borrowed(self) -> Option<&'buf mut [u8]> {
        match self.0 {
            Reservation::Borrowed(buffer) => Some(buffer),
            #[cfg(feature = "alloc")]
            Reservation::Deferred => None,
        }
    }

    /// Check the frame limit and whether the supplied storage can cover it.
    pub fn validate(&self, limit: usize) -> Result<(), Error> {
        if !(HEADER_LEN..=MAX_MESSAGE_SIZE).contains(&limit) {
            return Err(Error::InvalidInput);
        }
        match self.0 {
            Reservation::Borrowed(ref buffer) if buffer.len() < limit => Err(Error::Capacity),
            _ => Ok(()),
        }
    }
}

pub(super) enum Storage<'buf> {
    Borrowed(&'buf mut [u8]),
    #[cfg(feature = "alloc")]
    Header([u8; HEADER_LEN]),
    #[cfg(feature = "alloc")]
    Owned(Zeroizing<Box<[u8]>>),
}

impl<'buf> Storage<'buf> {
    pub(super) fn new(slot: Slot<'buf>) -> Self {
        match slot.0 {
            Reservation::Borrowed(buffer) => Self::Borrowed(buffer),
            #[cfg(feature = "alloc")]
            Reservation::Deferred => Self::Header([0; HEADER_LEN]),
        }
    }

    pub(super) fn bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(buffer) => buffer,
            #[cfg(feature = "alloc")]
            Self::Header(prefix) => prefix,
            #[cfg(feature = "alloc")]
            Self::Owned(buffer) => buffer,
        }
    }

    pub(super) fn bytes_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Borrowed(buffer) => buffer,
            #[cfg(feature = "alloc")]
            Self::Header(prefix) => prefix,
            #[cfg(feature = "alloc")]
            Self::Owned(buffer) => buffer,
        }
    }

    #[cfg(feature = "alloc")]
    pub(super) fn prepare_frame(&mut self, size: usize, limit: usize) -> Result<(), Error> {
        if let Self::Header(prefix) = self
            && size > HEADER_LEN
        {
            *self = Self::Owned(allocate(limit, prefix)?);
        }
        Ok(())
    }

    pub(super) fn recycle(mut self) -> Slot<'buf> {
        match &mut self {
            Self::Borrowed(buffer) => {
                buffer.zeroize();
                Slot::borrowed(core::mem::take(buffer))
            }
            #[cfg(feature = "alloc")]
            Self::Header(_) | Self::Owned(_) => Slot::lazy(),
        }
    }
}

#[cfg(feature = "alloc")]
#[cold]
fn allocate(limit: usize, prefix: &[u8; HEADER_LEN]) -> Result<Zeroizing<Box<[u8]>>, Error> {
    let mut buffer = Vec::new();
    buffer
        .try_reserve_exact(limit)
        .map_err(|_| Error::Capacity)?;
    if buffer.capacity() != limit {
        return Err(Error::Capacity);
    }
    buffer.resize(limit, 0);
    let mut buffer = Zeroizing::new(buffer.into_boxed_slice());
    buffer[..HEADER_LEN].copy_from_slice(prefix);
    Ok(buffer)
}

impl Drop for Storage<'_> {
    fn drop(&mut self) {
        match self {
            Self::Borrowed(buffer) => buffer.zeroize(),
            #[cfg(feature = "alloc")]
            Self::Header(prefix) => prefix.zeroize(),
            #[cfg(feature = "alloc")]
            Self::Owned(_) => {}
        }
    }
}
