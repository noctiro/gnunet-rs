//! Shared exact GNUnet CRC32 byte primitive; no allocation or native ABI.
use crc::{CRC_32_ISO_HDLC, Crc};

static CRC: Crc<u32> = Crc::<u32>::new(&CRC_32_ISO_HDLC);

/// Exact preset/inverted CRC32 used by `GNUNET_CRYPTO_crc32_n`.
/// This is an unauthenticated checksum, not a cryptographic identity or MAC.
#[must_use]
#[inline]
pub fn crc32_n(input: &[u8]) -> u32 {
    CRC.checksum(input)
}

/// Compute [`crc32_n`] over ordered slices without copying them into one buffer.
#[must_use]
pub fn crc32_parts(parts: &[&[u8]]) -> u32 {
    let mut digest = CRC.digest();
    for part in parts {
        digest.update(part);
    }
    digest.finalize()
}
