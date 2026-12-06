//! DNS exit advertisements stored under the public DNS discovery key.
use gnunet_eddsa::{EddsaPublicKey, EddsaSignature};
use gnunet_types::{BlockType, Error};

/// GNUNET_BLOCK_TYPE_DNS.
pub const BLOCK_TYPE: u32 = BlockType::DNS.0;
/// GNUNET_SIGNATURE_PURPOSE_DNS_RECORD.
pub const PURPOSE: u32 = 11;
const SIGNED_BYTES: usize = 48;
/// Signature followed by purpose header, expiry and advertising peer.
pub const ADVERTISEMENT_BYTES: usize = 64 + SIGNED_BYTES;

/// DHT lookup key for DNS exits.
#[must_use]
pub fn discovery_key() -> [u8; 64] {
    gnunet_hash::hash512(b"dns")
}

/// A structurally valid DNS advertisement whose signature has not been verified.
#[derive(Debug)]
pub struct SignedAdvertisement {
    signature: EddsaSignature,
    region: [u8; SIGNED_BYTES],
}

impl SignedAdvertisement {
    /// Read one complete block, including its declared signed extent.
    pub fn decode(bytes: &[u8]) -> Result<Self, Error> {
        let (signature, region) = bytes.split_first_chunk::<64>().ok_or(Error::Malformed)?;
        let region: [u8; SIGNED_BYTES] = region.try_into().map_err(|_| Error::Malformed)?;
        if region[..4] != (SIGNED_BYTES as u32).to_be_bytes() {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            signature: EddsaSignature::from_bytes(*signature),
            region,
        })
    }

    /// Claimed expiry for cheap lifetime filtering before verification.
    #[must_use]
    pub fn expires(&self) -> u64 {
        u64::from_be_bytes(self.region.as_chunks::<8>().0[1])
    }

    /// Claimed signer, usable for capacity checks before verification.
    #[must_use]
    pub fn peer(&self) -> [u8; 32] {
        let mut peer = [0; 32];
        peer.copy_from_slice(&self.region[16..]);
        peer
    }

    /// Authenticate the exact received region. The caller applies its own time policy.
    pub fn verify(&self) -> Result<Advertisement, Error> {
        if self.region[4..8] != PURPOSE.to_be_bytes() {
            return Err(Error::Authentication);
        }
        let peer = self.peer();
        EddsaPublicKey::from_bytes(peer).verify_message(&self.region, &self.signature)?;
        Ok(Advertisement {
            peer,
            expires: self.expires(),
        })
    }
}

/// Peer and expiration authenticated by the DNS advertisement signature.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Advertisement {
    peer: [u8; 32],
    expires: u64,
}

impl Advertisement {
    /// Bytes submitted to the peer identity signer.
    #[must_use]
    pub fn signed_region(peer: [u8; 32], expires: u64) -> [u8; SIGNED_BYTES] {
        let mut region = [0; SIGNED_BYTES];
        region[..4].copy_from_slice(&(SIGNED_BYTES as u32).to_be_bytes());
        region[4..8].copy_from_slice(&PURPOSE.to_be_bytes());
        region[8..16].copy_from_slice(&expires.to_be_bytes());
        region[16..].copy_from_slice(&peer);
        region
    }

    /// Verify the signer's response before publishing a finite, live advertisement.
    pub fn encode_signed(
        peer: [u8; 32],
        expires: u64,
        signature: &[u8; 64],
        now: u64,
    ) -> Result<[u8; ADVERTISEMENT_BYTES], Error> {
        if expires == u64::MAX || expires <= now {
            return Err(Error::Deadline);
        }
        let region = Self::signed_region(peer, expires);
        EddsaPublicKey::from_bytes(peer)
            .verify_message(&region, &EddsaSignature::from_bytes(*signature))?;
        let mut bytes = [0; ADVERTISEMENT_BYTES];
        bytes[..64].copy_from_slice(signature);
        bytes[64..].copy_from_slice(&region);
        Ok(bytes)
    }

    /// Verified peer identity.
    #[must_use]
    pub const fn peer(self) -> [u8; 32] {
        self.peer
    }

    /// Signed absolute expiration in microseconds.
    #[must_use]
    pub const fn expires(self) -> u64 {
        self.expires
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_eddsa::EddsaPrivateKey;

    #[test]
    fn authenticates_the_original_purpose_and_peer_before_publication() -> Result<(), Error> {
        let key = EddsaPrivateKey::from_seed([0x24; 32]);
        let peer = *key.public_key().as_bytes();
        let region = Advertisement::signed_region(peer, 20);
        let signature = key.sign(PURPOSE, &region)?;
        let block = Advertisement::encode_signed(peer, 20, signature.as_bytes(), 19)?;
        assert_eq!(block[..64], *signature.as_bytes());
        assert_eq!(block[64..], region);
        assert_eq!(
            SignedAdvertisement::decode(&block)?.verify()?,
            Advertisement { peer, expires: 20 }
        );
        assert_eq!(
            Advertisement::encode_signed(peer, 20, signature.as_bytes(), 20),
            Err(Error::Deadline)
        );
        assert_eq!(
            Advertisement::encode_signed(peer, 21, signature.as_bytes(), 19),
            Err(Error::Authentication)
        );
        for index in [0, 71, 79, 111] {
            let mut changed = block;
            changed[index] ^= 1;
            assert_eq!(
                SignedAdvertisement::decode(&changed)?.verify(),
                Err(Error::Authentication)
            );
        }
        Ok(())
    }
}
