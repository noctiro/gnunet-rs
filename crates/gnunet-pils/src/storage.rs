//! Sealed byte storage for received data and immutable encoded frames.
use core::ops::{Deref, DerefMut};
use gnunet_types::Error;
#[cfg(feature = "shared-frame")]
use gnunet_wire::official::{FrameBuffer, SharedFrame};
use zeroize::Zeroizing;
mod sealed {
    pub trait Sealed {}
}
/// Owned bytes erased on drop. The sealed implementations differ only in
/// storage placement. Both expose exactly their initialized logical length.
pub trait ByteStorage: sealed::Sealed + Deref<Target = [u8]> + DerefMut {
    /// Initialize the requested byte length without I/O. Inline storage reserves
    /// its declared capacity in the owner; any unexposed tail stays zeroed.
    fn zeroed(length: usize) -> Result<Self, Error>
    where
        Self: Sized;
    /// Actual dynamic allocation capacity; inline storage is counted by its
    /// enclosing fixed owner and therefore contributes zero here.
    fn retained_storage_bytes(&self) -> usize;
}
/// Allocation-free fixed-capacity bytes, erased when the owner is dropped.
pub struct InlineBytes<const N: usize> {
    bytes: Zeroizing<[u8; N]>,
    len: usize,
}
impl<const N: usize> sealed::Sealed for InlineBytes<N> {}
impl<const N: usize> ByteStorage for InlineBytes<N> {
    fn zeroed(length: usize) -> Result<Self, Error> {
        if length > N {
            return Err(Error::Capacity);
        }
        Ok(Self {
            bytes: Zeroizing::new([0; N]),
            len: length,
        })
    }
    fn retained_storage_bytes(&self) -> usize {
        0
    }
}
impl<const N: usize> Deref for InlineBytes<N> {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}
impl<const N: usize> DerefMut for InlineBytes<N> {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.bytes[..self.len]
    }
}
/// Native exact-length request/announcement storage. This optional backing does
/// not enable platform I/O or change any protocol rules. No Clone/Debug exists.
#[cfg(feature = "alloc")]
pub struct HeapBytes(Zeroizing<alloc::vec::Vec<u8>>);
#[cfg(feature = "alloc")]
impl sealed::Sealed for HeapBytes {}
#[cfg(feature = "alloc")]
impl ByteStorage for HeapBytes {
    fn zeroed(length: usize) -> Result<Self, Error> {
        let mut bytes = alloc::vec::Vec::new();
        bytes
            .try_reserve_exact(length)
            .map_err(|_| Error::Capacity)?;
        bytes.resize(length, 0);
        Ok(Self(Zeroizing::new(bytes)))
    }
    fn retained_storage_bytes(&self) -> usize {
        self.0.capacity()
    }
}
#[cfg(feature = "alloc")]
impl Deref for HeapBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
#[cfg(feature = "alloc")]
impl DerefMut for HeapBytes {
    fn deref_mut(&mut self) -> &mut [u8] {
        &mut self.0
    }
}

/// Sealed storage for exact immutable frame bytes after encoding.
pub trait EncodedStorage: sealed::Sealed {
    /// Encode into exactly `length` zeroed bytes before publishing the frame.
    ///
    /// # Errors
    /// Propagates allocation/encoding refusal and rejects a different encoded length.
    fn encode(
        length: usize,
        write: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
    ) -> Result<Self, Error>
    where
        Self: Sized;
    /// Original complete frame bytes.
    fn bytes(&self) -> &[u8];
    /// Heap buffer capacity. Inline storage is counted in its owner's layout.
    fn retained_bytes(&self) -> usize;
}

fn encode_exact(
    out: &mut [u8],
    write: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
) -> Result<(), Error> {
    if write(out)? != out.len() {
        return Err(Error::Malformed);
    }
    Ok(())
}

impl<B: ByteStorage> EncodedStorage for B {
    fn encode(
        length: usize,
        write: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
    ) -> Result<Self, Error> {
        let mut bytes = Self::zeroed(length)?;
        encode_exact(&mut bytes, write)?;
        Ok(bytes)
    }

    fn bytes(&self) -> &[u8] {
        self
    }

    fn retained_bytes(&self) -> usize {
        self.retained_storage_bytes()
    }
}

#[cfg(feature = "shared-frame")]
impl sealed::Sealed for SharedFrame {}

#[cfg(feature = "shared-frame")]
impl EncodedStorage for SharedFrame {
    fn encode(
        length: usize,
        write: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
    ) -> Result<Self, Error> {
        let mut frame = FrameBuffer::zeroed(length, 0)?;
        encode_exact(frame.bytes_mut(), write)?;
        Self::try_new(frame.freeze()).map_err(|refused| refused.reason)
    }

    fn bytes(&self) -> &[u8] {
        Self::bytes(self)
    }

    fn retained_bytes(&self) -> usize {
        Self::retained_bytes(self)
    }
}
