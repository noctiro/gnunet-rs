//! Zone-owned sealing and authority-bound opening of GNS record payloads.

use crate::{
    BLOCK_HEADER_LEN, Block, Label, MAX_RECORDS, OpenedRecords, PreparedAuthority,
    RECORD_SIGNATURE_PURPOSE, encryption_overhead,
};
use gnunet_crypto::{
    gns::{EdkeySecret, PkeySecret},
    hkdf_gnunet, symmetric,
};
use gnunet_gnsrecord::{MAX_BLOCK_SIZE, RecordFlags, RecordSet, ZoneKey, ZoneKeyType};
use gnunet_types::Error;
use zeroize::{Zeroize, Zeroizing};

#[cfg(test)]
mod tests;

/// Owner-held typed zone secret, with both official key constructions.
pub enum ZoneSecret {
    /// Edwards25519 ECDSA zone scalar.
    Pkey(PkeySecret),
    /// Ed25519 zone seed.
    Edkey(EdkeySecret),
}
impl ZoneSecret {
    /// Derive the official typed public zone identifier.
    #[must_use]
    pub fn public_key(&self) -> ZoneKey {
        match self {
            Self::Pkey(key) => ZoneKey::new(ZoneKeyType::Pkey, key.public_key()),
            Self::Edkey(key) => ZoneKey::new(ZoneKeyType::Edkey, key.public_key()),
        }
    }
    /// Seal an already serialized public record set. Relative expiration,
    /// private and maintenance records must be handled by the publishing owner
    /// before this call; they are refused to prevent unintended publication.
    /// The caller controls block expiry and must authorize the publication.
    /// Capacity/policy refusal leaves output unchanged; cryptographic failure
    /// erases the portion reserved for the block.
    pub fn seal<'a>(
        &self,
        label: Label<'_>,
        expiration: u64,
        plaintext: &[u8],
        output: &'a mut [u8],
    ) -> Result<Block<'a>, Error> {
        self.seal_validated(label, expiration, plaintext, output, false)
    }
    /// Seal an authoritative complete record set only for the owner's local
    /// NAMECACHE. PRIVATE flags are retained, unlike public DHT publication.
    /// Relative/maintenance records remain rejected. This shares the official
    /// encryption/signature format and primitives; destination authorization
    /// belongs to the caller, which must never publish this full set to DHT.
    /// Source, expiration and zeroizing plaintext ownership remain explicit.
    pub fn seal_for_namecache<'a>(
        &self,
        label: Label<'_>,
        expiration: u64,
        plaintext: &[u8],
        output: &'a mut [u8],
    ) -> Result<Block<'a>, Error> {
        self.seal_validated(label, expiration, plaintext, output, true)
    }
    fn seal_validated<'a>(
        &self,
        label: Label<'_>,
        expiration: u64,
        plaintext: &[u8],
        output: &'a mut [u8],
        local_cache: bool,
    ) -> Result<Block<'a>, Error> {
        if plaintext.len() > MAX_BLOCK_SIZE {
            return Err(Error::TooLarge);
        }
        let records = RecordSet::parse_padded(plaintext, MAX_RECORDS)?;
        for record in records.iter() {
            let flags = record?.flags;
            let refused = RecordFlags::MAINTENANCE.bits()
                | RecordFlags::RELATIVE_EXPIRATION.bits()
                | if local_cache {
                    0
                } else {
                    RecordFlags::PRIVATE.bits()
                };
            if flags.bits() & refused != 0 {
                return Err(Error::InvalidInput);
            }
        }
        let zone = self.public_key();
        let size = BLOCK_HEADER_LEN + plaintext.len() + encryption_overhead(zone.kind());
        if output.len() < size {
            return Err(Error::Capacity);
        }
        let block = &mut output[..size];
        let result = self.seal_into(label, expiration, plaintext, zone, block);
        if let Err(error) = result {
            block.zeroize();
            return Err(error);
        }
        Block::decode(block)
    }
    fn seal_into(
        &self,
        label: Label<'_>,
        expiration: u64,
        plaintext: &[u8],
        zone: ZoneKey,
        block: &mut [u8],
    ) -> Result<(), Error> {
        let material = Material::derive(zone, label, expiration)?;
        let size = u32::try_from(block.len()).map_err(|_| Error::TooLarge)?;
        block[..4].copy_from_slice(&size.to_be_bytes());
        block[4..8].copy_from_slice(&zone.kind().record_type().value().to_be_bytes());
        block[104..112].copy_from_slice(&expiration.to_be_bytes());
        match self {
            Self::Pkey(key) => {
                let derived = key.derive(label.as_str(), "gns")?;
                block[8..40].copy_from_slice(&derived.public_key());
                block[112..].copy_from_slice(plaintext);
                symmetric::aes256ctr(&material.key, &material.aes_iv(), &mut block[112..])?;
                // The signature's last eight bytes temporarily hold the purpose
                // prefix, making expiry+ciphertext one contiguous signed region.
                write_purpose(block)?;
                let signature = derived.sign(RECORD_SIGNATURE_PURPOSE, &[&block[96..]])?;
                block[40..104].copy_from_slice(&signature);
            }
            Self::Edkey(key) => {
                let derived = key.derive(label.as_str(), "gns")?;
                block[8..40].copy_from_slice(&derived.public_key());
                symmetric::xsalsa20poly1305_seal(
                    &material.key,
                    &material.nonce,
                    plaintext,
                    &mut block[112..],
                )?;
                write_purpose(block)?;
                let signature = derived.sign(RECORD_SIGNATURE_PURPOSE, &[&block[96..]])?;
                block[40..104].copy_from_slice(&signature);
            }
        }
        Ok(())
    }
}
fn write_purpose(block: &mut [u8]) -> Result<(), Error> {
    let signed_size = u32::try_from(block.len() - 96).map_err(|_| Error::TooLarge)?;
    block[96..100].copy_from_slice(&signed_size.to_be_bytes());
    block[100..104].copy_from_slice(&RECORD_SIGNATURE_PURPOSE.to_be_bytes());
    Ok(())
}
pub(super) struct Material {
    key: Zeroizing<[u8; 32]>,
    nonce: [u8; 24],
}
impl Material {
    fn derive(zone: ZoneKey, label: Label<'_>, expiration: u64) -> Result<Self, Error> {
        let mut result = Self {
            key: Zeroizing::new([0; 32]),
            nonce: [0; 24],
        };
        match zone.kind() {
            ZoneKeyType::Pkey => {
                hkdf_gnunet(
                    b"gns-aes-ctx-key",
                    zone.key(),
                    &[label.as_str().as_bytes()],
                    result.key.as_mut(),
                )?;
                hkdf_gnunet(
                    b"gns-aes-ctx-iv",
                    zone.key(),
                    &[label.as_str().as_bytes()],
                    &mut result.nonce[..4],
                )?;
                result.nonce[4..12].copy_from_slice(&expiration.to_be_bytes());
                result.nonce[15] = 1;
            }
            ZoneKeyType::Edkey => {
                hkdf_gnunet(
                    b"gns-xsalsa-ctx-key",
                    zone.key(),
                    &[label.as_str().as_bytes()],
                    result.key.as_mut(),
                )?;
                hkdf_gnunet(
                    b"gns-xsalsa-ctx-iv",
                    zone.key(),
                    &[label.as_str().as_bytes()],
                    &mut result.nonce[..16],
                )?;
                result.nonce[16..].copy_from_slice(&expiration.to_be_bytes());
            }
        }
        Ok(result)
    }
    fn aes_iv(&self) -> [u8; 16] {
        let mut iv = [0; 16];
        iv.copy_from_slice(&self.nonce[..16]);
        iv
    }
}

impl PreparedAuthority<'_> {
    /// Check this exact authority and the signature before allowing record opening.
    ///
    /// # Errors
    /// Refuses an incorrect key type, signer or signature.
    pub fn verify<'block>(&self, block: Block<'block>) -> Result<VerifiedBlock<'block>, Error> {
        Ok(VerifiedBlock {
            storage: VerifiedStorage::Borrowed(block),
            material: self.verify_bound(block)?,
        })
    }

    pub(super) fn verify_bound(&self, block: Block<'_>) -> Result<Material, Error> {
        self.verify_signature(block)?;
        self.material(block.expiration()?)
    }

    pub(super) fn material(&self, expiration: u64) -> Result<Material, Error> {
        Material::derive(self.zone(), self.label(), expiration)
    }
}

impl<'a> Block<'a> {
    /// Verify both the requested zone/name binding and the official purpose
    /// signature. A signature over a block's carried key alone is insufficient.
    pub fn verify_for(self, zone: ZoneKey, label: Label<'_>) -> Result<VerifiedBlock<'a>, Error> {
        self.authority(zone, label)?.verify(self)
    }

    pub(super) fn authority<'label>(
        self,
        zone: ZoneKey,
        label: Label<'label>,
    ) -> Result<PreparedAuthority<'label>, Error> {
        if zone.kind() != self.kind {
            return Err(Error::Authentication);
        }
        PreparedAuthority::derive(zone, label)
    }
}

/// A signature-checked block bound to one original zone and normalized name.
pub struct VerifiedBlock<'a> {
    pub(super) storage: VerifiedStorage<'a>,
    pub(super) material: Material,
}

pub(super) enum VerifiedStorage<'a> {
    Borrowed(Block<'a>),
    #[cfg(feature = "shared-frame")]
    Owned {
        frame: gnunet_wire::official::OwnedFrame,
        kind: ZoneKeyType,
    },
}

impl<'a> VerifiedBlock<'a> {
    /// Borrow the authenticated exact wire bytes.
    #[must_use]
    pub fn block(&self) -> Block<'_> {
        match &self.storage {
            VerifiedStorage::Borrowed(block) => *block,
            #[cfg(feature = "shared-frame")]
            VerifiedStorage::Owned { frame, kind } => Block {
                bytes: frame.bytes(),
                kind: *kind,
            },
        }
    }
    /// Plaintext bytes required by this block, including record padding.
    #[must_use]
    pub fn plaintext_len(&self) -> usize {
        let block = self.block();
        block.ciphertext().len() - encryption_overhead(block.kind())
    }
    /// Decrypt into caller storage and validate all record framing before
    /// exposing a view. No plaintext is released before signature validation.
    /// `now` is trusted absolute UTC microseconds supplied by the owning host.
    /// Refuse expired blocks and erase written plaintext on parse/auth failure.
    pub fn open_at<'b>(&self, now: u64, output: &'b mut [u8]) -> Result<OpenedRecords<'b>, Error> {
        let block = self.block();
        if block.expiration()? < now {
            return Err(Error::Timeout);
        }
        let ciphertext = block.ciphertext();
        let plain_len = ciphertext.len() - encryption_overhead(block.kind());
        if plain_len > MAX_BLOCK_SIZE {
            return Err(Error::TooLarge);
        }
        if output.len() < plain_len {
            return Err(Error::Capacity);
        }
        let plaintext = &mut output[..plain_len];
        match block.kind {
            ZoneKeyType::Pkey => {
                plaintext.copy_from_slice(ciphertext);
                symmetric::aes256ctr(&self.material.key, &self.material.aes_iv(), plaintext)?;
            }
            ZoneKeyType::Edkey => symmetric::xsalsa20poly1305_open(
                &self.material.key,
                &self.material.nonce,
                ciphertext,
                plaintext,
            )?,
        }
        let mut expired = None;
        let records = RecordSet::parse_padded_mut_with(plaintext, MAX_RECORDS, |record| {
            if !record.has_relative_expiration() && record.expiration_time < now {
                expired = expired.max(Some(record.expiration_time));
            }
        })
        .map_err(|rejected| {
            rejected.value.zeroize();
            rejected.reason
        })?;
        Ok(OpenedRecords::new(records, now, expired))
    }
}
