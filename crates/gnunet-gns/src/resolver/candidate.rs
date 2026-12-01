//! Storage of the original encrypted candidate before validation.

use crate::Error;
use gnunet_gnscrypto::{
    Block, MAX_WIRE_BLOCK_SIZE, OwnedSignedFrame, PreparedAuthority, VerifiedBlock,
};
use gnunet_wire::official::OwnedFrame;

pub(super) enum Candidate<'bytes> {
    Borrowed(&'bytes [u8]),
    Owned(OwnedFrame),
    Signed(&'bytes OwnedSignedFrame),
}

impl<'a> Candidate<'a> {
    pub(super) fn authenticate(
        self,
        authority: &PreparedAuthority<'_>,
    ) -> Result<VerifiedBlock<'a>, Error> {
        let len = match &self {
            Self::Borrowed(bytes) => bytes.len(),
            Self::Owned(frame) => frame.len(),
            Self::Signed(frame) => frame.bytes().len(),
        };
        if len > MAX_WIRE_BLOCK_SIZE {
            return Err(Error::TooLarge);
        }
        match self {
            Self::Borrowed(bytes) => authority.verify(Block::decode(bytes)?),
            Self::Owned(frame) => authority.verify_owned(frame),
            Self::Signed(frame) => authority.bind_signed(frame),
        }
    }
}
