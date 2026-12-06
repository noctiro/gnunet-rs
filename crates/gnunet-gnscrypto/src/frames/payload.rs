//! Bind a signed frame to a zone for opening, or return it to an opaque cache.
use super::{SignatureProof, SignedFrame};
use crate::{
    Block, Label, PreparedAuthority, VerifiedBlock,
    payload::{Material, VerifiedStorage},
};
use gnunet_gnsrecord::ZoneKey;
use gnunet_types::Error;
use gnunet_wire::official::{OwnedFrame, SharedFrame};

impl<F: AsRef<[u8]>> SignedFrame<F> {
    /// Check zone/name authority and prepare decryption for these signed bytes.
    ///
    /// # Errors
    /// Rejects a mismatched zone or normalized label.
    pub fn bind(&self, zone: ZoneKey, label: Label<'_>) -> Result<VerifiedBlock<'_>, Error> {
        self.block().authority(zone, label)?.bind_signed(self)
    }
}

impl PreparedAuthority<'_> {
    /// Authenticate owned ciphertext using the already derived authority.
    ///
    /// # Errors
    /// Rejects malformed blocks, mismatched authority and invalid signatures.
    pub fn verify_owned(&self, frame: OwnedFrame) -> Result<VerifiedBlock<'static>, Error> {
        authenticate_frame(frame, |block| self.verify_bound(block))
    }

    /// Bind previously signed ciphertext to this exact authority before opening.
    ///
    /// # Errors
    /// Rejects a mismatched key type or signer.
    pub fn bind_signed<'block, F: AsRef<[u8]>>(
        &self,
        frame: &'block SignedFrame<F>,
    ) -> Result<VerifiedBlock<'block>, Error> {
        let block = frame.block();
        self.check_binding(block)?;
        Ok(VerifiedBlock {
            storage: VerifiedStorage::Borrowed(block),
            material: self.material(frame.expiration())?,
        })
    }
}

impl VerifiedBlock<'static> {
    /// Authenticate an owned block for a zone and normalized label in place.
    ///
    /// # Errors
    /// Rejects malformed blocks, mismatched authority and invalid signatures.
    pub fn verify_owned(frame: OwnedFrame, zone: ZoneKey, label: Label<'_>) -> Result<Self, Error> {
        authenticate_frame(frame, |block| {
            block.authority(zone, label)?.verify_bound(block)
        })
    }
}

fn authenticate_frame(
    frame: OwnedFrame,
    verify: impl FnOnce(Block<'_>) -> Result<Material, Error>,
) -> Result<VerifiedBlock<'static>, Error> {
    let block = Block::decode(frame.bytes())?;
    let material = verify(block)?;
    let kind = block.kind();
    Ok(VerifiedBlock {
        storage: VerifiedStorage::Owned { frame, kind },
        material,
    })
}

impl VerifiedBlock<'_> {
    /// Retain the exact signed bytes without retaining zone/name open material.
    ///
    /// Moves suitable owned storage and copies borrowed or oversized storage.
    ///
    /// # Errors
    /// Rejects a block larger than the capacity limit or failed allocation.
    pub fn into_signed_frame(self, capacity: usize) -> Result<SignedFrame, Error> {
        let block = self.block();
        if block.as_bytes().len() > capacity {
            return Err(Error::TooLarge);
        }
        let expiration = block.expiration()?;
        let (mut frame, kind) = match self.storage {
            VerifiedStorage::Borrowed(block) => {
                (OwnedFrame::copy_from(block.as_bytes())?, block.kind())
            }
            VerifiedStorage::Owned { frame, kind } => (frame, kind),
        };
        if frame.retained_bytes() > capacity {
            frame.retain_range(0..frame.len(), capacity)?;
        }
        let frame = SharedFrame::try_new(frame).map_err(|rejected| rejected.reason)?;
        Ok(SignedFrame {
            frame,
            proof: SignatureProof { kind, expiration },
        })
    }
}
