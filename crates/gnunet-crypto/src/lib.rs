//! Standard hashes/KDF and version-pinned GNUnet peer/GNS cryptography.
//!
//! This crate never obtains entropy from an operating system or allocates heap memory.
//! Peer signatures follow GNUnet v0.29.1 `src/lib/util/crypto_ecc.c`: the private
//! key is a 32-byte Ed25519 seed, and the complete purpose-prefixed region is
//! signed directly, without a private domain or an extra prehash. GNS PKEY and
//! EDKEY key blinding and signatures are selected by `zone-keys`. The `symmetric`
//! feature supplies the payload ciphers used by `gnunet-gnscrypto` to seal
//! and open encrypted record blocks.
#![no_std]
#![forbid(unsafe_code)]

pub use gnunet_eddsa as eddsa;
pub use gnunet_hash::fingerprint;
pub use gnunet_hash::{crc32_n, crc32_parts};
#[cfg(feature = "zone-keys")]
pub mod gns;
#[cfg(feature = "pow")]
pub mod pow;
#[cfg(feature = "symmetric")]
pub mod symmetric;
pub use gnunet_hash::{
    Hash256State, Hash512State, HkdfSha256, HmacSha512, hash256, hash256_parts, hash512,
    hash512_parts, hkdf_gnunet, hkdf256, hmac512_parts,
};

pub use eddsa::{EddsaPrivateKey, EddsaPublicKey, EddsaSignature};
pub use gnunet_types::Entropy;
use zeroize::Zeroize;

#[cfg(all(test, feature = "zone-keys"))]
pub(crate) mod test_support {
    use gnunet_types::Error;
    pub(crate) fn hex<const N: usize>(text: &str) -> Result<[u8; N], Error> {
        if text.len() != N.checked_mul(2).ok_or(Error::Overflow)? {
            return Err(Error::InvalidInput);
        }
        let mut bytes = [0; N];
        for (index, pair) in text.as_bytes().as_chunks::<2>().0.iter().enumerate() {
            let nibble = |value: u8| match value {
                b'0'..=b'9' => Ok(value - b'0'),
                b'a'..=b'f' => Ok(value - b'a' + 10),
                _ => Err(Error::InvalidInput),
            };
            bytes[index] = (nibble(pair[0])? << 4) | nibble(pair[1])?;
        }
        Ok(bytes)
    }
}

/// Erase caller-owned plaintext/scratch with compiler-resistant zeroization.
/// This does not erase copies retained by applications, devices, backups or compiler spills.
pub fn erase(bytes: &mut [u8]) {
    bytes.zeroize();
}

#[cfg(test)]
mod tests {
    #[test]
    fn erase_clears_caller_owned_scratch() {
        let mut scratch = [0xa5; 17];
        super::erase(&mut scratch);
        assert_eq!(scratch, [0; 17]);
    }
}
