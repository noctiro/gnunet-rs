//! The shared TRANSPORT backchannel envelope in both directions.

use super::{
    Error, Frame, HEADER_LEN, MessageHeader, Request, mt, put_string, size, string, total,
};
use core::fmt;

const PEER_OFFSET: usize = HEADER_LEN + size_of::<[u8; 4]>();
const MESSAGE_OFFSET: usize = PEER_OFFSET + size_of::<[u8; 32]>();

pub(super) fn decode_request(payload: &[u8]) -> Result<Request<'_>, Error> {
    let (reserved, rest) = payload.split_first_chunk().ok_or(Error::Truncated)?;
    if *reserved != [0; 4] {
        return Err(Error::Malformed);
    }
    let (peer, rest) = rest.split_first_chunk().ok_or(Error::Truncated)?;
    let (message, name) = Frame::decode_prefix(rest)?;
    Ok(Request::Backchannel {
        peer: *peer,
        message: &rest[..message.encoded_len()],
        communicator: string(name)?,
    })
}

/// A checked outgoing envelope for a separately encoded inner message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BackchannelRequest<'a> {
    header: MessageHeader,
    peer: [u8; 32],
    message_bytes: usize,
    communicator: &'a [u8],
}

impl<'a> BackchannelRequest<'a> {
    /// Fixed outer prefix and final NUL; excludes the message and communicator name.
    pub const OVERHEAD: usize = MESSAGE_OFFSET + 1;

    /// Bind the outer size to the inner encoder's complete frame length.
    ///
    /// # Errors
    /// Rejects a length smaller than a message header, an oversized envelope,
    /// or a communicator name containing NUL.
    pub fn new(
        peer: [u8; 32],
        message_bytes: usize,
        communicator: &'a [u8],
    ) -> Result<Self, Error> {
        if message_bytes < HEADER_LEN {
            return Err(Error::InvalidInput);
        }
        let n = total(total(MESSAGE_OFFSET, message_bytes)?, size(communicator)?)?;
        Ok(Self {
            header: MessageHeader::from_total_size(mt::TRANSPORT_COMMUNICATOR_BACKCHANNEL, n)?,
            peer,
            message_bytes,
            communicator,
        })
    }

    /// Full length including the common header and terminal NUL.
    #[must_use]
    pub const fn encoded_len(self) -> usize {
        self.header.size()
    }

    /// Encode the envelope and lend the exact region for one inner GNUnet frame.
    /// The caller must fill that region before using the envelope.
    ///
    /// # Errors
    /// Insufficient capacity leaves the entire output unchanged.
    pub fn prepare(self, out: &mut [u8]) -> Result<(usize, &mut [u8]), Error> {
        let n = self.encoded_len();
        let bytes = out.get_mut(..n).ok_or(Error::Capacity)?;
        self.header.encode(bytes)?;
        Ok((
            n,
            write_fields(bytes, self.peer, self.message_bytes, self.communicator),
        ))
    }
}

// Both callers have checked the full length before exposing output bytes.
pub(super) fn write_fields<'a>(
    bytes: &'a mut [u8],
    peer: [u8; 32],
    message_bytes: usize,
    communicator: &[u8],
) -> &'a mut [u8] {
    bytes[HEADER_LEN..PEER_OFFSET].fill(0);
    bytes[PEER_OFFSET..MESSAGE_OFFSET].copy_from_slice(&peer);
    let (message, name) = bytes[MESSAGE_OFFSET..].split_at_mut(message_bytes);
    put_string(name, communicator);
    message
}

/// Borrowed incoming envelope before communicator-specific inner validation.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct BackchannelIncoming<'a> {
    reserved: [u8; 4],
    peer: [u8; 32],
    message: &'a [u8],
}

impl fmt::Debug for BackchannelIncoming<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BackchannelIncoming")
            .field("message_bytes", &self.message.len())
            .finish_non_exhaustive()
    }
}

impl<'a> BackchannelIncoming<'a> {
    /// Encode the fixed delivery prefix for an already validated inner frame.
    ///
    /// # Errors
    /// Rejects a length smaller than a message header or an oversized delivery.
    pub fn encode_prefix(
        peer: [u8; 32],
        message_bytes: usize,
    ) -> Result<[u8; MESSAGE_OFFSET], Error> {
        if message_bytes < HEADER_LEN {
            return Err(Error::InvalidInput);
        }
        let len = total(MESSAGE_OFFSET, message_bytes)?;
        let mut prefix = [0; MESSAGE_OFFSET];
        MessageHeader::from_total_size(mt::TRANSPORT_COMMUNICATOR_BACKCHANNEL_INCOMING, len)?
            .encode(&mut prefix)?;
        prefix[PEER_OFFSET..].copy_from_slice(&peer);
        Ok(prefix)
    }

    /// Decode the fixed envelope. The reserved bytes and inner frame remain
    /// available for validation by the recipient.
    ///
    /// # Errors
    /// Rejects a different message type or an envelope too short to hold an
    /// inner header.
    pub fn from_frame(frame: Frame<'a>) -> Result<Self, Error> {
        if frame.header().message_type() != mt::TRANSPORT_COMMUNICATOR_BACKCHANNEL_INCOMING {
            return Err(Error::Unsupported);
        }
        let (reserved, rest) = frame
            .payload()
            .split_first_chunk()
            .ok_or(Error::Truncated)?;
        let (peer, message) = rest.split_first_chunk().ok_or(Error::Truncated)?;
        if message.len() < HEADER_LEN {
            return Err(Error::Truncated);
        }
        Ok(Self {
            reserved: *reserved,
            peer: *peer,
            message,
        })
    }

    /// Original reserved wire bytes.
    #[must_use]
    pub const fn reserved(self) -> [u8; 4] {
        self.reserved
    }

    /// Original sender claim, without authentication.
    #[must_use]
    pub const fn peer(self) -> [u8; 32] {
        self.peer
    }

    /// Original inner bytes; the recipient validates their type and extent.
    #[must_use]
    pub const fn message(self) -> &'a [u8] {
        self.message
    }
}
