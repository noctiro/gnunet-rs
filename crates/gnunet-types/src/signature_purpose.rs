use crate::Error;

/// Official `GNUNET_CRYPTO_SignaturePurpose` header size in bytes.
pub const SIGNATURE_PURPOSE_LEN: usize = 8;

/// Official signed-region prefix: size BE32 includes this eight-byte prefix, purpose BE32.
/// Its presence is not proof that the signature or the purpose is authorized.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SignaturePurpose {
    size: u32,
    purpose: u32,
}
impl SignaturePurpose {
    /// Construct a purpose prefix for the specified signed body length.
    pub fn new(purpose: u32, signed_body_len: usize) -> Result<Self, Error> {
        let size = SIGNATURE_PURPOSE_LEN
            .checked_add(signed_body_len)
            .ok_or(Error::Overflow)?;
        Ok(Self {
            size: u32::try_from(size).map_err(|_| Error::TooLarge)?,
            purpose,
        })
    }
    /// Decode exactly the eight-byte header; `validate_signed_size` checks its enclosing bytes.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        if input.len() < SIGNATURE_PURPOSE_LEN {
            return Err(Error::Truncated);
        }
        if input.len() != SIGNATURE_PURPOSE_LEN {
            return Err(Error::InvalidInput);
        }
        let size = u32::from_be_bytes(input[..4].try_into().map_err(|_| Error::Truncated)?);
        if size < SIGNATURE_PURPOSE_LEN as u32 {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            size,
            purpose: u32::from_be_bytes(input[4..].try_into().map_err(|_| Error::Truncated)?),
        })
    }
    /// Encode the header. Capacity rejection leaves output unchanged.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        let destination = output
            .get_mut(..SIGNATURE_PURPOSE_LEN)
            .ok_or(Error::Capacity)?;
        destination[..4].copy_from_slice(&self.size.to_be_bytes());
        destination[4..].copy_from_slice(&self.purpose.to_be_bytes());
        Ok(SIGNATURE_PURPOSE_LEN)
    }
    /// Require exactly the signed-region length advertised by this purpose header.
    pub fn validate_signed_size(self, signed_region_len: usize) -> Result<(), Error> {
        if usize::try_from(self.size).map_err(|_| Error::TooLarge)? != signed_region_len {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
    /// Number of signed bytes including this header.
    #[must_use]
    pub const fn size(self) -> u32 {
        self.size
    }
    /// Uninterpreted official purpose assignment.
    #[must_use]
    pub const fn purpose(self) -> u32 {
        self.purpose
    }
}
