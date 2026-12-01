//! One original receive frame and the storage used to open it.

use core::ops::Range;
use gnunet_session_crypto::aead::Payload;
use gnunet_types::Error;

pub(crate) enum ReceiveBuffer<'wire, 'plain> {
    Separate {
        wire: &'wire [u8],
        scratch: &'plain mut [u8],
    },
    InPlace(&'plain mut [u8]),
}

impl<'wire, 'plain> ReceiveBuffer<'wire, 'plain> {
    pub(crate) fn wire(&self) -> &[u8] {
        match self {
            Self::Separate { wire, .. } => wire,
            Self::InPlace(wire) => wire,
        }
    }

    pub(crate) fn reborrow(&mut self) -> ReceiveBuffer<'_, '_> {
        match self {
            Self::Separate { wire, scratch } => ReceiveBuffer::Separate { wire, scratch },
            Self::InPlace(wire) => ReceiveBuffer::InPlace(wire),
        }
    }

    pub(crate) fn ciphertext(self, range: Range<usize>) -> Result<Payload<'wire, 'plain>, Error> {
        match self {
            Self::Separate { wire, scratch } => {
                let wire = wire.get(range).ok_or(Error::Truncated)?;
                let scratch = scratch.get_mut(..wire.len()).ok_or(Error::Capacity)?;
                Payload::separate(wire, scratch)
            }
            Self::InPlace(wire) => Ok(Payload::in_place(
                wire.get_mut(range).ok_or(Error::Truncated)?,
            )),
        }
    }
}
