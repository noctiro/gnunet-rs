//! A cached SHA-256 identity for bytes held immutable by their original owner.
//!
//! Use it to compare local submissions. The digest supplies no authentication
//! and is independent of the wire format.

use crate::hash256;
use core::{fmt, num::NonZeroUsize};
use gnunet_types::Error;
use zeroize::Zeroize;

/// Content identity derived from the complete immutable byte range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Digest([u8; 32]);

/// One immutable byte range and exclusive access to its local digest cache.
pub struct View<'a> {
    bytes: &'a [u8],
    digest: &'a mut Option<Digest>,
}

impl<'a> View<'a> {
    /// Lend the exact bytes without computing their digest.
    #[must_use]
    pub const fn bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Compute the digest on first use and reuse it for this original.
    pub fn fingerprint(&mut self) -> Digest {
        *self
            .digest
            .get_or_insert_with(|| Digest(hash256(self.bytes)))
    }
}

impl fmt::Debug for View<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("View")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

/// Retain an already immutable byte range and its digest without copying it.
pub struct Original<'a> {
    bytes: &'a [u8],
    digest: Option<Digest>,
}

impl fmt::Debug for Original<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Original")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl<'a> Original<'a> {
    /// Bind the cache to one borrow of the original bytes.
    #[must_use]
    pub const fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            digest: None,
        }
    }

    /// Lend the bytes and reuse the original digest cache across offers.
    #[must_use]
    pub fn view(&mut self) -> View<'_> {
        View {
            bytes: self.bytes,
            digest: &mut self.digest,
        }
    }
}

mod private {
    pub trait Backing {
        fn bytes(&self) -> &[u8];
        fn bytes_mut(&mut self) -> &mut [u8];
    }

    impl Backing for &mut [u8] {
        fn bytes(&self) -> &[u8] {
            self
        }

        fn bytes_mut(&mut self) -> &mut [u8] {
            self
        }
    }

    impl<const N: usize> Backing for [u8; N] {
        fn bytes(&self) -> &[u8] {
            self
        }

        fn bytes_mut(&mut self) -> &mut [u8] {
            self
        }
    }
}

struct Retained {
    len: NonZeroUsize,
    digest: Option<Digest>,
}

/// Exclusive reusable storage for one retained original and its digest.
pub struct Buffer<B: private::Backing> {
    backing: B,
    retained: Option<Retained>,
}

impl<B: private::Backing> Buffer<B> {
    /// Take exclusive backing. No bytes are retained until publication.
    #[must_use]
    pub const fn new(backing: B) -> Self {
        Self {
            backing,
            retained: None,
        }
    }

    /// Whether an immutable original still owns this buffer.
    #[must_use]
    pub const fn is_retained(&self) -> bool {
        self.retained.is_some()
    }

    /// Expose the empty slot for preparing the next original.
    ///
    /// # Errors
    /// Returns `WouldBlock` while published bytes own the buffer.
    pub fn writable(&mut self) -> Result<&mut [u8], Error> {
        if self.is_retained() {
            return Err(Error::WouldBlock);
        }
        Ok(self.backing.bytes_mut())
    }

    /// Publish exactly the initialized prefix and prevent further mutation.
    ///
    /// # Errors
    /// Refuses an occupied slot, an empty prefix, or an extent beyond backing.
    pub fn retain(&mut self, len: usize) -> Result<(), Error> {
        if self.is_retained() {
            return Err(Error::WouldBlock);
        }
        let len = NonZeroUsize::new(len).ok_or(Error::InvalidInput)?;
        if len.get() > self.backing.bytes().len() {
            return Err(Error::Capacity);
        }
        self.retained = Some(Retained { len, digest: None });
        Ok(())
    }

    /// Lend the complete original and its digest cache until this view ends.
    #[must_use]
    pub fn view(&mut self) -> Option<View<'_>> {
        let original = self.retained.as_mut()?;
        Some(View {
            bytes: &self.backing.bytes()[..original.len.get()],
            digest: &mut original.digest,
        })
    }

    /// Erase the original bytes and release the slot for a new publication.
    pub fn clear(&mut self) {
        if let Some(original) = self.retained.take() {
            self.backing.bytes_mut()[..original.len.get()].zeroize();
        }
    }
}

impl<B: private::Backing> fmt::Debug for Buffer<B> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Buffer")
            .field("capacity", &self.backing.bytes().len())
            .field("retained", &self.retained.as_ref().map(|state| state.len))
            .finish_non_exhaustive()
    }
}

impl<B: private::Backing> Drop for Buffer<B> {
    fn drop(&mut self) {
        self.clear();
    }
}
