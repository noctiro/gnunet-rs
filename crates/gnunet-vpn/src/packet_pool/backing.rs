//! Packet capacity is fixed even when its backing grows on demand.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use gnunet_types::Error;

pub(super) enum Backing<'bytes> {
    Borrowed(&'bytes mut [u8]),
    #[cfg(feature = "alloc")]
    Lazy {
        limit: usize,
        reuse: usize,
        bytes: Vec<u8>,
    },
}

impl Backing<'_> {
    #[cfg(feature = "alloc")]
    pub(super) const fn lazy(limit: usize, reuse: usize) -> Self {
        Self::Lazy {
            limit,
            reuse: if reuse < limit { reuse } else { limit },
            bytes: Vec::new(),
        }
    }

    pub(super) const fn limit(&self) -> usize {
        match self {
            Self::Borrowed(bytes) => bytes.len(),
            #[cfg(feature = "alloc")]
            Self::Lazy { limit, .. } => *limit,
        }
    }

    pub(super) fn prepare(&mut self, len: usize) -> Result<&mut [u8], Error> {
        if len > self.limit() {
            return Err(Error::Capacity);
        }
        #[cfg(feature = "alloc")]
        if let Self::Lazy { reuse, bytes, .. } = self
            && len > bytes.len()
        {
            if len > bytes.capacity() {
                let reusable_growth = if len <= *reuse {
                    bytes.capacity().saturating_mul(2).min(*reuse)
                } else {
                    0
                };
                bytes
                    .try_reserve_exact(len.max(reusable_growth) - bytes.len())
                    .map_err(|_| Error::Capacity)?;
            }
            bytes.resize(len, 0);
        }
        Ok(&mut self.bytes_mut()[..len])
    }

    pub(super) fn bytes(&self) -> &[u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            #[cfg(feature = "alloc")]
            Self::Lazy { bytes, .. } => bytes,
        }
    }

    pub(super) fn bytes_mut(&mut self) -> &mut [u8] {
        match self {
            Self::Borrowed(bytes) => bytes,
            #[cfg(feature = "alloc")]
            Self::Lazy { bytes, .. } => bytes,
        }
    }

    pub(super) fn recycle(&mut self) {
        #[cfg(feature = "alloc")]
        if let Self::Lazy { reuse, bytes, .. } = self
            && bytes.capacity() > *reuse
        {
            *bytes = Vec::new();
        }
    }
}
