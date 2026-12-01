//! Original zone and label ownership for block lookup and opening.

#[cfg(feature = "alloc")]
use super::LabelBuf;
use super::{Block, Label, LabelStorage, Material, VerifiedBlock, VerifiedStorage};
use gnunet_crypto::{gns, hash512};
use gnunet_gnsrecord::ZoneKey;
use gnunet_types::Error;

/// One zone/label pair with a derived signer reused for its storage attempts.
#[derive(Debug)]
pub struct Authority<L: LabelStorage> {
    zone: ZoneKey,
    label: L,
    signer: Option<[u8; 32]>,
}

impl<L: LabelStorage> Authority<L> {
    /// Keep the original zone and canonical label without doing curve work yet.
    #[must_use]
    pub const fn new(zone: ZoneKey, label: L) -> Self {
        Self {
            zone,
            label,
            signer: None,
        }
    }

    /// Original zone for this binding, including its key type.
    #[must_use]
    pub const fn zone(&self) -> ZoneKey {
        self.zone
    }

    /// Borrow the original canonical label.
    ///
    /// # Errors
    /// Returns an error if the stored label cannot be read as UTF-8.
    pub fn label(&self) -> Result<Label<'_>, Error> {
        self.label.label()
    }

    /// Derive the exact expected signer on first use and retain it.
    ///
    /// # Errors
    /// Rejects an invalid public zone key.
    pub fn prepare(&mut self) -> Result<PreparedAuthority<'_>, Error> {
        let label = self.label.label()?;
        let signer = match self.signer {
            Some(signer) => signer,
            None => {
                let signer = derive_signer(self.zone, label)?;
                self.signer = Some(signer);
                signer
            }
        };
        Ok(PreparedAuthority {
            zone: self.zone,
            label,
            signer,
        })
    }

    /// Reuse the derived signer for the original zone and label.
    ///
    /// # Errors
    /// Returns `NotReady` before the first successful preparation.
    pub fn prepared(&self) -> Result<PreparedAuthority<'_>, Error> {
        Ok(PreparedAuthority {
            zone: self.zone,
            label: self.label()?,
            signer: self.signer.ok_or(Error::NotReady)?,
        })
    }
}

#[cfg(feature = "alloc")]
impl Authority<LabelBuf> {
    /// Copy this authority and its derived signer for an independent lookup.
    ///
    /// # Errors
    /// Returns a capacity error if the original label could not be copied.
    pub fn try_clone(&self) -> Result<Self, Error> {
        Ok(Self {
            zone: self.zone,
            label: self.label.try_clone()?,
            signer: self.signer,
        })
    }
}

/// An exact signing-key expectation bound to the zone and normalized label.
#[derive(Debug)]
pub struct PreparedAuthority<'label> {
    zone: ZoneKey,
    label: Label<'label>,
    signer: [u8; 32],
}

impl<'label> PreparedAuthority<'label> {
    pub(super) fn derive(zone: ZoneKey, label: Label<'label>) -> Result<Self, Error> {
        Ok(Self {
            zone,
            label,
            signer: derive_signer(zone, label)?,
        })
    }

    /// SHA512 of the derived public key, for either NAMECACHE or DHT.
    #[must_use]
    pub fn query(&self) -> [u8; 64] {
        hash512(&self.signer)
    }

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
        self.check_binding(block)?;
        block.verify_signature()?;
        self.material(block.expiration()?)
    }

    pub(super) fn check_binding(&self, block: Block<'_>) -> Result<(), Error> {
        if block.kind() != self.zone.kind() || block.derived_public_key()? != self.signer {
            return Err(Error::Authentication);
        }
        Ok(())
    }

    pub(super) fn material(&self, expiration: u64) -> Result<Material, Error> {
        Material::derive(self.zone, self.label, expiration)
    }
}

fn derive_signer(zone: ZoneKey, label: Label<'_>) -> Result<[u8; 32], Error> {
    gns::derive_public(zone.key(), label.as_str(), "gns")
}
