//! Owning storage for the native nonce and mutable Bloom bits.

use super::{BloomGroup, Format, NONCE_LEN, Seed};
use crate::ReturnValue;
use alloc::{boxed::Box, vec::Vec};
use gnunet_types::Error;

/// A mutable Bloom group that retains its native serialized bytes in one allocation.
#[derive(Debug)]
pub struct OwnedBloomGroup {
    format: Format,
    bytes: Box<[u8]>,
}

impl OwnedBloomGroup {
    #[cfg(feature = "plugins")]
    pub(crate) fn restore(
        kind: crate::BlockType,
        rounds: u32,
        size: usize,
        raw: Option<&[u8]>,
        fresh_nonce: u32,
        profile: super::NativeEndian,
    ) -> Result<Self, Error> {
        let seed = Seed::restore(size, raw, fresh_nonce, profile)?;
        Self::from_seed(
            Format {
                kind,
                rounds,
                profile,
            },
            size,
            seed,
        )
    }

    /// Copy an existing caller-owned group, including its native nonce and profile.
    ///
    /// # Errors
    /// Returns a resource error if the complete serialized storage cannot be allocated.
    pub fn from_group(group: &BloomGroup<'_>) -> Result<Self, Error> {
        Self::from_seed(
            group.format,
            group.bytes.len(),
            Seed {
                nonce: group.format.profile.encode(group.nonce),
                bits: Some(group.bytes),
            },
        )
    }

    fn from_seed(format: Format, size: usize, seed: Seed<'_>) -> Result<Self, Error> {
        let len = NONCE_LEN.checked_add(size).ok_or(Error::Overflow)?;
        let mut bytes = reserve(len)?;
        bytes.extend_from_slice(&seed.nonce);
        if let Some(bits) = seed.bits {
            bytes.extend_from_slice(bits);
        } else {
            bytes.resize(len, 0);
        }
        Ok(Self {
            format,
            bytes: bytes.into_boxed_slice(),
        })
    }

    /// Allocate an independent copy for callers that need to stage changes.
    ///
    /// # Errors
    /// Returns [`Error::Capacity`] if the copy cannot be allocated.
    pub fn try_duplicate(&self) -> Result<Self, Error> {
        let mut bytes = reserve(self.bytes.len())?;
        bytes.extend_from_slice(&self.bytes);
        Ok(Self {
            format: self.format,
            bytes: bytes.into_boxed_slice(),
        })
    }

    /// Borrow the nonce and bits directly as they would appear on the wire.
    ///
    /// # Errors
    /// Returns [`Error::NotReady`] if the group has no active filter.
    pub fn as_serialized(&self) -> Result<&[u8], Error> {
        if !self.format.active(self.bytes.len() - NONCE_LEN) {
            return Err(Error::NotReady);
        }
        Ok(&self.bytes)
    }

    fn nonce(&self) -> u32 {
        self.format
            .profile
            .decode(self.bytes.as_chunks::<NONCE_LEN>().0[0])
    }

    /// Lend the current bits to BLOCK callbacks without recreating the group.
    pub fn as_group_mut(&mut self) -> BloomGroup<'_> {
        BloomGroup {
            nonce: self.nonce(),
            format: self.format,
            bytes: &mut self.bytes[NONCE_LEN..],
        }
    }

    /// Merge an immutable group with the same numeric nonce and bit length.
    /// Returns [`ReturnValue::No`] without a change when those differ.
    ///
    /// # Errors
    /// Returns [`Error::InvalidInput`] when merging an inactive filter into an
    /// active one of the same size and nonce.
    pub fn merge_from(&mut self, other: &Self) -> Result<ReturnValue, Error> {
        self.as_group_mut()
            .merge_bits(other.nonce(), other.format, &other.bytes[NONCE_LEN..])
    }
}

fn reserve(len: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(len).map_err(|_| Error::Capacity)?;
    Ok(bytes)
}
