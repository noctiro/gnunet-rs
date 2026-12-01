//! Bounded bytes for one element or Bloom filter.

#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use gnunet_types::Error;

pub(crate) enum Payload<'a> {
    Borrowed {
        bytes: &'a mut [u8],
        used: usize,
    },
    #[cfg(feature = "alloc")]
    Owned {
        limit: usize,
        bytes: Vec<u8>,
    },
}

impl<'a> Payload<'a> {
    pub(crate) const fn borrowed(bytes: &'a mut [u8]) -> Self {
        Self::Borrowed { bytes, used: 0 }
    }

    #[cfg(feature = "alloc")]
    pub(crate) const fn limited(limit: usize) -> Self {
        Self::Owned {
            limit,
            bytes: Vec::new(),
        }
    }

    pub(crate) fn limit(&self) -> usize {
        match self {
            Self::Borrowed { bytes, .. } => bytes.len(),
            #[cfg(feature = "alloc")]
            Self::Owned { limit, .. } => *limit,
        }
    }

    pub(crate) fn as_slice(&self) -> &[u8] {
        match self {
            Self::Borrowed { bytes, used } => &bytes[..*used],
            #[cfg(feature = "alloc")]
            Self::Owned { bytes, .. } => bytes,
        }
    }

    pub(crate) fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::Borrowed { bytes, used } => &mut bytes[..*used],
            #[cfg(feature = "alloc")]
            Self::Owned { bytes, .. } => bytes,
        }
    }

    pub(crate) fn append(&mut self, data: &[u8], ceiling: usize) -> Result<(), Error> {
        let start = self.as_slice().len();
        let end = start.checked_add(data.len()).ok_or(Error::Overflow)?;
        let limit = ceiling.min(self.limit());
        if end > limit {
            return Err(Error::Capacity);
        }
        match self {
            Self::Borrowed { bytes, used } => {
                bytes[start..end].copy_from_slice(data);
                *used = end;
            }
            #[cfg(feature = "alloc")]
            Self::Owned { bytes, .. } => {
                if end > bytes.capacity() {
                    // Grow for actual received fragments, capped by this object's total.
                    let capacity = end.max(bytes.capacity().saturating_mul(2)).min(limit);
                    bytes
                        .try_reserve_exact(capacity - start)
                        .map_err(|_| Error::Capacity)?;
                }
                bytes.extend_from_slice(data);
            }
        }
        Ok(())
    }

    pub(crate) fn initialize_zeroed(&mut self, length: usize) -> Result<&mut [u8], Error> {
        if !self.as_slice().is_empty() {
            return Err(Error::Conflict);
        }
        if length > self.limit() {
            return Err(Error::Capacity);
        }
        match self {
            Self::Borrowed { bytes, used } => {
                bytes[..length].fill(0);
                *used = length;
            }
            #[cfg(feature = "alloc")]
            Self::Owned { bytes, .. } => {
                bytes
                    .try_reserve_exact(length)
                    .map_err(|_| Error::Capacity)?;
                bytes.resize(length, 0);
            }
        }
        Ok(self.as_mut_slice())
    }

    pub(crate) fn clear(&mut self) {
        match self {
            Self::Borrowed { used, .. } => *used = 0,
            #[cfg(feature = "alloc")]
            Self::Owned { bytes, .. } => *bytes = Vec::new(),
        }
    }
}
