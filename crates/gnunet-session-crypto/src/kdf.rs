//! Compact, erased session PRKs backed by the shared standard HKDF.

use gnunet_hash::HkdfSha256;
use gnunet_types::Error;
use zeroize::{Zeroize, Zeroizing};

/// Owner-held standard HKDF-SHA256 pseudorandom key, erased on drop.
/// It is distinct from the 64-byte legacy GNUnet KDF material.
pub struct Prk(pub(crate) Zeroizing<[u8; 32]>);

impl Prk {
    /// Consume this owner for an explicit protocol secret transfer (such as PILS).
    /// The receiving buffer remains secret and must be erased by its owner.
    #[must_use]
    pub fn into_secret_bytes(self) -> Zeroizing<[u8; 32]> {
        self.0
    }

    /// Import exactly one caller-owned PRK; erase this local input copy.
    #[must_use]
    pub fn from_bytes(mut bytes: [u8; 32]) -> Self {
        let result = Self(Zeroizing::new(bytes));
        bytes.zeroize();
        result
    }

    /// Expand ordered context slices with no hidden lengths/NULs.
    pub fn expand(&self, info: &[&[u8]], output: &mut [u8]) -> Result<(), Error> {
        hkdf_expand(&self.0, info, output)
    }

    #[cfg(any(feature = "cake", feature = "tcp", feature = "udp", feature = "hpke"))]
    pub(crate) fn prepare(&self) -> HkdfSha256 {
        HkdfSha256::new(&self.0)
    }

    #[cfg(any(feature = "exchange", feature = "cake"))]
    pub(crate) fn derive(&self, info: &[&[u8]]) -> Result<Self, Error> {
        let mut next = Zeroizing::new([0; 32]);
        self.expand(info, next.as_mut())?;
        Ok(Self(next))
    }
}

/// Official standard HMAC-SHA256 extract over ordered IKM bytes.
#[must_use]
pub fn hkdf_extract(salt: &[u8], ikm: &[&[u8]]) -> Prk {
    Prk(HkdfSha256::extract(salt, ikm))
}

/// Official standard HKDF-SHA256 expand, maximum 255 blocks.
/// Output is erased on excessive output size or C size_t context-size overflow.
pub fn hkdf_expand(prk: &[u8; 32], info: &[&[u8]], output: &mut [u8]) -> Result<(), Error> {
    HkdfSha256::expand_from_prk(prk, info, output)
}
