//! Ownership of signature-checked ciphertext shared across service boundaries.

use super::{Block, ZoneKeyType};
#[cfg(feature = "payload")]
mod payload;
use core::fmt;
use gnunet_types::Error;
use gnunet_wire::official::{FrameInput, OwnedFrame, SharedFrame};

/// Immutable ciphertext verified against its carried key.
///
/// The signature proof belongs to these exact bytes. It establishes neither
/// zone/name authority nor validity at a particular time.
#[derive(Clone)]
pub struct SignedFrame<F = SharedFrame> {
    frame: F,
    proof: SignatureProof,
}

/// A signature-checked frame with one owner and no reference-count allocation.
pub type OwnedSignedFrame = SignedFrame<OwnedFrame>;

#[derive(Clone, Copy)]
struct SignatureProof {
    kind: ZoneKeyType,
    expiration: u64,
}

impl SignatureProof {
    fn verify(block: Block<'_>) -> Result<Self, Error> {
        block.verify_signature()?;
        Ok(Self {
            kind: block.kind(),
            expiration: block.expiration()?,
        })
    }
}

impl SignedFrame<SharedFrame> {
    /// Validate structure and the carried-key signature on the same allocation.
    ///
    /// # Errors
    /// Rejects malformed blocks and invalid signatures.
    pub fn verify(frame: SharedFrame) -> Result<Self, Error> {
        let proof = SignatureProof::verify(Block::decode(frame.bytes())?)?;
        Ok(Self { frame, proof })
    }

    /// Borrow the original allocation for an immutable outgoing message.
    #[must_use]
    pub const fn frame(&self) -> &SharedFrame {
        &self.frame
    }

    /// Capacity of the original allocation, including unused headroom.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.frame.retained_bytes()
    }
}

impl OwnedSignedFrame {
    /// Check structure and the carried-key signature without copying the frame.
    ///
    /// # Errors
    /// Rejects malformed blocks and invalid signatures.
    pub fn verify_owned(frame: OwnedFrame) -> Result<Self, Error> {
        let proof = SignatureProof::verify(Block::decode(frame.bytes())?)?;
        Ok(Self { frame, proof })
    }

    /// Check the block and retain its exact bytes within the capacity limit.
    /// `check` applies protocol metadata checks before the signature check.
    /// Suitable receive storage moves unchanged; a borrowed input is copied.
    ///
    /// # Errors
    /// Invalid input, check failure and capacity refusal leave input in place.
    pub fn verify_input(
        input: &mut FrameInput<'_>,
        capacity: usize,
        check: impl FnOnce(Block<'_>) -> Result<(), Error>,
    ) -> Result<Self, Error> {
        if input.bytes().len() > capacity {
            return Err(Error::Capacity);
        }
        let block = Block::decode(input.bytes())?;
        check(block)?;
        let proof = SignatureProof::verify(block)?;
        let frame = input.try_retain(capacity)?;
        Ok(Self { frame, proof })
    }

    /// Transfer the original allocation, relinquishing the signature proof.
    #[must_use]
    pub fn into_frame(self) -> OwnedFrame {
        self.frame
    }
}

impl<F: AsRef<[u8]>> SignedFrame<F> {
    /// Borrow the original checked block without decoding its header again.
    #[must_use]
    pub fn block(&self) -> Block<'_> {
        Block {
            bytes: self.bytes(),
            kind: self.proof.kind,
        }
    }

    /// Original ciphertext, including the signed absolute expiration.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.frame.as_ref()
    }

    /// Signed block expiration in absolute UTC microseconds.
    #[must_use]
    pub const fn expiration(&self) -> u64 {
        self.proof.expiration
    }
}

impl<F: AsRef<[u8]>> fmt::Debug for SignedFrame<F> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SignedFrame")
            .field("bytes", &self.bytes().len())
            .finish_non_exhaustive()
    }
}
