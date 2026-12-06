//! Move immutable ciphertext from the original frame into retained storage.
use super::HashedCiphertext;
use gnunet_types::Error;
use gnunet_wire::official::{FrameInput, OwnedFrame};

/// A frame input whose exact ciphertext suffix was hashed for reply routing.
pub struct HashedFrameInput<'a> {
    input: FrameInput<'a>,
    prefix: usize,
    query: [u8; 64],
}

impl<'a> HashedFrameInput<'a> {
    /// Bind to the suffix after an already decoded message prefix.
    pub fn new(input: FrameInput<'a>, prefix: usize) -> Result<Self, Error> {
        let bytes = input.bytes().get(prefix..).ok_or(Error::Truncated)?;
        let query = gnunet_crypto::hash512(bytes);
        Ok(Self {
            input,
            prefix,
            query,
        })
    }

    /// The unchanged ciphertext and its computed query.
    #[must_use]
    pub fn ciphertext(&self) -> HashedCiphertext<'_> {
        HashedCiphertext {
            bytes: &self.input.bytes()[self.prefix..],
            query: self.query,
        }
    }

    /// Retain the complete frame within the caller's backing storage bound.
    /// Preserving the header lets a receive cursor reuse the allocation later.
    /// Moves existing backing when it fits; otherwise copies the frame.
    ///
    /// # Errors
    /// Returns `Error::Truncated` for an empty suffix or an error if the frame
    /// cannot be retained within the bound.
    pub fn retain(mut self, capacity_limit: usize) -> Result<HashedFrame, Error> {
        if self.prefix == self.input.bytes().len() {
            return Err(Error::Truncated);
        }
        Ok(HashedFrame {
            frame: self.input.try_retain(capacity_limit)?,
            prefix: self.prefix,
            query: self.query,
        })
    }
}

/// Full original receive frame with the query of its exact ciphertext suffix.
/// Keeps the prefix available for diagnostics and receive-buffer reuse.
pub struct HashedFrame {
    frame: OwnedFrame,
    prefix: usize,
    query: [u8; 64],
}

impl HashedFrame {
    /// Hash the original suffix after an already decoded message prefix.
    ///
    /// # Errors
    /// Returns `Truncated` if the prefix exceeds the frame length.
    pub fn new(frame: OwnedFrame, prefix: usize) -> Result<Self, Error> {
        let bytes = frame.bytes().get(prefix..).ok_or(Error::Truncated)?;
        let query = gnunet_crypto::hash512(bytes);
        Ok(Self {
            frame,
            prefix,
            query,
        })
    }

    /// Borrow the bound ciphertext without hashing or copying.
    #[must_use]
    pub fn ciphertext(&self) -> HashedCiphertext<'_> {
        HashedCiphertext {
            bytes: &self.frame.bytes()[self.prefix..],
            query: self.query,
        }
    }

    /// Borrow the complete original reply.
    #[must_use]
    pub fn frame_bytes(&self) -> &[u8] {
        self.frame.bytes()
    }

    /// Release ownership of the unchanged original frame.
    #[must_use]
    pub fn into_frame(self) -> OwnedFrame {
        self.frame
    }
}
