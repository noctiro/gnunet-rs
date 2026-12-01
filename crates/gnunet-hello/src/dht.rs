//! DHT HELLO framing over a canonical raw block.
use crate::DHT_MESSAGE_FIXED_LEN;
use crate::binary::{MESSAGE_PREFIX_LEN, PEER_LEN};
#[cfg(feature = "alloc")]
use crate::{BLOCK_HEADER_LEN, Limits, binary::normalize_block};
#[cfg(feature = "alloc")]
use alloc::borrow::Cow;
use gnunet_types::Error;
use gnunet_wire::official::{FrameParts, HEADER_LEN, MessageHeader, message_type};

/// The header, reserved field and address count before the DHT HELLO body.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct DhtPrefix([u8; MESSAGE_PREFIX_LEN]);

impl DhtPrefix {
    pub(super) fn header(count: usize, addresses: usize) -> Result<MessageHeader, Error> {
        u16::try_from(count).map_err(|_| Error::TooLarge)?;
        let size = DHT_MESSAGE_FIXED_LEN
            .checked_add(addresses)
            .ok_or(Error::Overflow)?;
        MessageHeader::from_total_size(message_type::DHT_P2P_HELLO, size)
    }

    pub(super) fn new(count: usize, addresses: usize) -> Result<Self, Error> {
        let mut prefix = [0; MESSAGE_PREFIX_LEN];
        Self::header(count, addresses)?.encode(&mut prefix)?;
        prefix[HEADER_LEN + 2..].copy_from_slice(&(count as u16).to_be_bytes());
        Ok(Self(prefix))
    }

    /// Prepare DHT framing while normalizing a raw HELLO block.
    /// Canonical input is borrowed; only an unordered block needs owned storage.
    /// This does not check the signature or expiration.
    ///
    /// # Errors
    /// Refuses malformed addresses, caller limits, allocation failure or wire overflow.
    #[cfg(feature = "alloc")]
    pub fn from_block(block: &[u8], limits: Limits) -> Result<(Self, Cow<'_, [u8]>), Error> {
        let (bytes, count) = normalize_block(block, limits)?;
        let prefix = Self::new(count, bytes.len() - BLOCK_HEADER_LEN)?;
        Ok((prefix, bytes))
    }

    /// Borrow the frame by pairing this prefix with its original canonical block.
    /// The block's signature, expiration and addresses follow the prefix verbatim.
    ///
    /// # Errors
    /// Checks the combined frame length. The caller must supply the same immutable
    /// canonical block used to prepare the prefix.
    pub fn frame<'a>(&'a self, block: &'a [u8]) -> Result<FrameParts<'a>, Error> {
        FrameParts::new(&self.0, block.get(PEER_LEN..).ok_or(Error::Truncated)?)
    }

    pub(super) fn encode(self, output: &mut [u8]) {
        output[..MESSAGE_PREFIX_LEN].copy_from_slice(&self.0);
    }
}
