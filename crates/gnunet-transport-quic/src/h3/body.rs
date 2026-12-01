//! Storage for one bounded HTTP/3 receive body.
use gnunet_types::Error;
use zeroize::Zeroize;

#[cfg(feature = "alloc")]
use {alloc::vec::Vec, zeroize::Zeroizing};

pub(super) enum Body<'buf> {
    Borrowed {
        buffer: &'buf mut [u8],
        len: usize,
    },
    #[cfg(feature = "alloc")]
    Deferred {
        capacity: u16,
        buffer: Zeroizing<Vec<u8>>,
    },
}

impl<'buf> Body<'buf> {
    pub(super) fn borrowed(buffer: &'buf mut [u8]) -> Self {
        Self::Borrowed { buffer, len: 0 }
    }

    #[cfg(feature = "alloc")]
    pub(super) fn deferred(capacity: u16) -> Self {
        Self::Deferred {
            capacity,
            buffer: Zeroizing::new(Vec::new()),
        }
    }

    pub(super) fn capacity(&self) -> usize {
        match self {
            Self::Borrowed { buffer, .. } => buffer.len(),
            #[cfg(feature = "alloc")]
            Self::Deferred { capacity, .. } => usize::from(*capacity),
        }
    }

    pub(super) fn bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed { buffer, len } => &buffer[..*len],
            #[cfg(feature = "alloc")]
            Self::Deferred { buffer, .. } => buffer,
        }
    }

    pub(super) fn append(&mut self, bytes: &[u8], limit: usize) -> Result<(), Error> {
        let end = self
            .bytes()
            .len()
            .checked_add(bytes.len())
            .ok_or(Error::Overflow)?;
        if end > limit || end > self.capacity() {
            return Err(Error::TooLarge);
        }
        if bytes.is_empty() {
            return Ok(());
        }
        match self {
            Self::Borrowed { buffer, len } => {
                buffer[*len..end].copy_from_slice(bytes);
                *len = end;
            }
            #[cfg(feature = "alloc")]
            Self::Deferred { capacity, buffer } => {
                if buffer.capacity() == 0 {
                    // Reserve once before storing plaintext so later appends
                    // never reallocate a buffer containing body bytes.
                    let capacity = usize::from(*capacity);
                    buffer
                        .try_reserve_exact(capacity)
                        .map_err(|_| Error::Capacity)?;
                    if buffer.capacity() != capacity {
                        *buffer = Zeroizing::new(Vec::new());
                        return Err(Error::Capacity);
                    }
                }
                buffer.extend_from_slice(bytes);
            }
        }
        Ok(())
    }

    pub(super) fn clear(&mut self) -> usize {
        match self {
            Self::Borrowed { buffer, len } => {
                buffer[..*len].zeroize();
                core::mem::take(len)
            }
            #[cfg(feature = "alloc")]
            Self::Deferred { buffer, .. } => {
                let len = buffer.len();
                buffer.as_mut_slice().zeroize();
                buffer.clear();
                len
            }
        }
    }

    pub(super) fn recycle(&mut self) {
        match self {
            Self::Borrowed { buffer, len } => {
                buffer.zeroize();
                *len = 0;
            }
            #[cfg(feature = "alloc")]
            Self::Deferred { buffer, .. } => *buffer = Zeroizing::new(Vec::new()),
        }
    }
}

impl Drop for Body<'_> {
    fn drop(&mut self) {
        match self {
            Self::Borrowed { buffer, .. } => buffer.zeroize(),
            #[cfg(feature = "alloc")]
            Self::Deferred { .. } => {}
        }
    }
}
