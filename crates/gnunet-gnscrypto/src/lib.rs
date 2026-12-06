//! Official GNUnet v0.29.1 GNS encrypted record blocks.
//!
//! Block decoding checks structure only; public-key binding and signatures must
//! be verified before interpreting the encrypted record data. The `payload`
//! feature adds zone-owned sealing and authority-bound opening.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

use gnunet_crypto::{gns, hash512};
use gnunet_gnsrecord::{MAX_BLOCK_SIZE, ZoneKey, ZoneKeyType};
use gnunet_types::Error;
mod authority;
pub use authority::{Authority, PreparedAuthority};
#[cfg(feature = "shared-frame")]
mod frames;
#[cfg(feature = "shared-frame")]
pub use frames::{OwnedSignedFrame, SignedFrame};
mod label;
mod nfc_data;
#[cfg(feature = "alloc")]
pub use label::LabelBuf;
pub use label::{Label, LabelArray, LabelStorage};
mod publication;
pub use publication::{Publication, prepare_publication_at};
#[cfg(feature = "payload")]
mod payload;
#[cfg(feature = "payload")]
pub use payload::{VerifiedBlock, ZoneSecret};
#[cfg(feature = "payload")]
mod records;
#[cfg(all(feature = "payload", feature = "alloc"))]
pub use records::SelectionScratch;
#[cfg(feature = "payload")]
pub use records::{ApplicableRecords, OpenedRecords};

/// Fixed official header: size/type, derived public key, signature and expiry.
pub const BLOCK_HEADER_LEN: usize = 112;
/// Largest supported encrypted block, including the header and authentication tag.
pub const MAX_WIRE_BLOCK_SIZE: usize =
    BLOCK_HEADER_LEN + MAX_BLOCK_SIZE + encryption_overhead(ZoneKeyType::Edkey);
/// Official purpose number for encrypted GNS record blocks.
pub const RECORD_SIGNATURE_PURPOSE: u32 = 15;
/// Reference block resolver's maximum number of records.
pub const MAX_RECORDS: usize = 2048;

const fn encryption_overhead(kind: ZoneKeyType) -> usize {
    match kind {
        ZoneKeyType::Pkey => 0,
        ZoneKeyType::Edkey => 16,
    }
}

/// Derive a DHT query from the original zone and normalized label. The key type
/// selects the zone construction but is not included in the final SHA512 input.
pub fn query(zone: ZoneKey, label: Label<'_>) -> Result<[u8; 64], Error> {
    Ok(PreparedAuthority::derive(zone, label)?.query())
}

/// A complete borrowed GNS record block with its exact official zone type.
#[derive(Clone, Copy, Debug)]
pub struct Block<'a> {
    bytes: &'a [u8],
    kind: ZoneKeyType,
}
impl<'a> Block<'a> {
    /// Check the exact advertised size, supported type and payload width.
    /// This does not verify the signature or bind the block to a requested zone.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        if bytes.len() < BLOCK_HEADER_LEN {
            return Err(Error::Truncated);
        }
        let size = u32::from_be_bytes(bytes[..4].try_into().map_err(|_| Error::Truncated)?);
        if usize::try_from(size).map_err(|_| Error::TooLarge)? != bytes.len() {
            return Err(Error::Malformed);
        }
        let kind = match u32::from_be_bytes(bytes[4..8].try_into().map_err(|_| Error::Truncated)?) {
            65536 => ZoneKeyType::Pkey,
            65556 => ZoneKeyType::Edkey,
            _ => return Err(Error::Unsupported),
        };
        let payload = bytes.len() - BLOCK_HEADER_LEN;
        if payload > u16::MAX as usize {
            return Err(Error::TooLarge);
        }
        if payload < encryption_overhead(kind) {
            return Err(Error::Truncated);
        }
        Ok(Self { bytes, kind })
    }
    /// Exact original bytes, including the total size and zone-type prefix.
    #[must_use]
    pub const fn as_bytes(self) -> &'a [u8] {
        self.bytes
    }
    /// PKEY or EDKEY, retained independently from key bytes.
    #[must_use]
    pub const fn kind(self) -> ZoneKeyType {
        self.kind
    }
    /// Encrypted record bytes, including EDKEY's leading Poly1305 tag.
    #[must_use]
    pub fn ciphertext(self) -> &'a [u8] {
        &self.bytes[BLOCK_HEADER_LEN..]
    }
    /// Official block expiration in absolute UTC microseconds.
    pub fn expiration(self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(
            self.bytes[104..112]
                .try_into()
                .map_err(|_| Error::Truncated)?,
        ))
    }
    /// Untrusted carried signing key. Use [`PreparedAuthority::verify_signature`] for a zone/name.
    pub fn derived_public_key(self) -> Result<[u8; 32], Error> {
        self.bytes[8..40].try_into().map_err(|_| Error::Truncated)
    }
    /// Query implied by the carried key, without proof of authority.
    pub fn query(self) -> Result<[u8; 64], Error> {
        Ok(hash512(&self.derived_public_key()?))
    }
    /// Local equality key for the header and ciphertext, excluding signature
    /// encoding. This neither authenticates the block nor supplies a DHT query.
    #[must_use]
    pub fn content_digest(self) -> [u8; 64] {
        gnunet_crypto::hash512_parts(&[&self.bytes[..40], &self.bytes[104..]])
    }
    /// Verify the official signature against the block's carried derived key.
    /// This is GNUNET_GNSRECORD_block_verify: it proves possession of that key,
    /// not authority for any requested zone/name, and performs no decryption.
    /// A cache client must separately bind block.query() to its original query.
    pub fn verify_signature(self) -> Result<(), Error> {
        let public = self.derived_public_key()?;
        let mut prefix = [0; 16];
        prefix[..4].copy_from_slice(
            &u32::try_from(self.ciphertext().len() + 16)
                .map_err(|_| Error::TooLarge)?
                .to_be_bytes(),
        );
        prefix[4..8].copy_from_slice(&RECORD_SIGNATURE_PURPOSE.to_be_bytes());
        prefix[8..].copy_from_slice(&self.bytes[104..112]);
        let signature = self.bytes[40..104]
            .try_into()
            .map_err(|_| Error::Truncated)?;
        let parts = [&prefix[..], self.ciphertext()];
        match self.kind {
            ZoneKeyType::Pkey => {
                gns::verify_pkey(&public, RECORD_SIGNATURE_PURPOSE, &parts, &signature)?
            }
            ZoneKeyType::Edkey => {
                gns::verify_edkey(&public, RECORD_SIGNATURE_PURPOSE, &parts, &signature)?
            }
        }
        Ok(())
    }
}
