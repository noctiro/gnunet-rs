//! Official TRANSPORT application connection preferences and address hints.

use super::{Frame, MessageHeader, message_type as mt};
use gnunet_types::{Bandwidth, Error};

/// Exact size of a suggestion or cancellation, including its common header.
pub const PREFERENCE_BYTES: usize = 44;
const ADDRESS_OFFSET: usize = 40;
const VALIDATION_OVERHEAD: usize = ADDRESS_OFFSET + 1;

/// An untrusted address hint. TRANSPORT still has to authenticate its peer.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ValidateAddress<'a> {
    /// Original network category supplied by the caller.
    pub network: u32,
    /// Expected peer identity bytes.
    pub peer: [u8; 32],
    /// Opaque communicator address, excluding the original wire terminator.
    pub address: &'a [u8],
}

impl<'a> ValidateAddress<'a> {
    /// Decode an exact address validation request with one final NUL.
    pub fn decode(input: &'a [u8]) -> Result<Self, Error> {
        let frame = Frame::decode(input)?;
        if frame.header().message_type() != mt::TRANSPORT_REQUEST_HELLO_VALIDATION {
            return Err(Error::Malformed);
        }
        let field = input.get(ADDRESS_OFFSET..).ok_or(Error::Truncated)?;
        let Some((&0, address)) = field.split_last() else {
            return Err(Error::Malformed);
        };
        if address.contains(&0) {
            return Err(Error::Malformed);
        }
        Ok(Self {
            network: u32::from_be_bytes(input[4..8].try_into().map_err(|_| Error::Truncated)?),
            peer: input[8..ADDRESS_OFFSET]
                .try_into()
                .map_err(|_| Error::Truncated)?,
            address,
        })
    }

    /// Exact frame size for a given count of address bytes, excluding the terminator.
    pub fn encoded_len(address_bytes: usize) -> Result<usize, Error> {
        address_bytes
            .checked_add(VALIDATION_OVERHEAD)
            .filter(|length| u16::try_from(*length).is_ok())
            .ok_or(Error::TooLarge)
    }

    /// Encode an address hint directly from borrowed address segments.
    /// A rejected size or embedded NUL leaves the output unchanged.
    pub fn encode_parts(
        network: u32,
        peer: [u8; 32],
        address: &[&[u8]],
        output: &mut [u8],
    ) -> Result<usize, Error> {
        ValidationParts::new(address)?.encode(network, peer, output)
    }
}

/// A preflighted address, borrowed until it is encoded in the caller's final
/// frame. No joined string or repeated NUL check is required.
pub struct ValidationParts<'a> {
    address: &'a [&'a [u8]],
    total: usize,
}

impl<'a> ValidationParts<'a> {
    /// Check the exact wire length and reject embedded NUL before allocation.
    pub fn new(address: &'a [&'a [u8]]) -> Result<Self, Error> {
        let count = address.iter().try_fold(0_usize, |count, part| {
            count.checked_add(part.len()).ok_or(Error::TooLarge)
        })?;
        let total = ValidateAddress::encoded_len(count)?;
        if address.iter().any(|part| part.contains(&0)) {
            return Err(Error::InvalidInput);
        }
        Ok(Self { address, total })
    }

    /// Exact total including the header and terminator.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        self.total
    }

    /// Write this validated address once. Insufficient capacity leaves output unchanged.
    pub fn encode(self, network: u32, peer: [u8; 32], output: &mut [u8]) -> Result<usize, Error> {
        let Self { address, total } = self;
        let output = output.get_mut(..total).ok_or(Error::Capacity)?;
        MessageHeader::from_total_size(mt::TRANSPORT_REQUEST_HELLO_VALIDATION, total)?
            .encode(output)?;
        output[4..8].copy_from_slice(&network.to_be_bytes());
        output[8..ADDRESS_OFFSET].copy_from_slice(&peer);
        let mut remaining = &mut output[ADDRESS_OFFSET..total - 1];
        for part in address {
            let (destination, rest) = remaining.split_at_mut(part.len());
            destination.copy_from_slice(part);
            remaining = rest;
        }
        output[total - 1] = 0;
        Ok(total)
    }
}

/// Full-width wire fields shared by the two original messages.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Preference {
    /// Public priority and preference bits, in host order.
    pub priority: u32,
    /// Target peer identity bytes.
    pub peer: [u8; 32],
    /// Requested bytes per second; zero still expresses a connection preference.
    pub bandwidth: u32,
}

impl Preference {
    /// Read the requested rate without interpreting it as an admission decision.
    #[must_use]
    pub const fn requested_bandwidth(&self) -> Bandwidth {
        Bandwidth::from_bytes_per_second(self.bandwidth)
    }

    /// Set a requested rate without changing the peer or preference bits.
    #[must_use]
    pub const fn with_bandwidth(mut self, rate: Bandwidth) -> Self {
        self.bandwidth = rate.bytes_per_second();
        self
    }

    /// Request a background connection without a bandwidth reservation.
    #[must_use]
    pub const fn background(peer: [u8; 32]) -> Self {
        Self {
            priority: 1,
            peer,
            bandwidth: 0,
        }
    }
}

/// One client request. Neither variant has an acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request {
    /// Add an original connection preference on this source.
    Suggest(Preference),
    /// Cancel the original source's preference for the named peer.
    Cancel(Preference),
}

impl Request {
    /// Decode an exact original fixed-size request and preserve all field bits.
    pub fn decode(input: &[u8]) -> Result<Self, Error> {
        let frame = Frame::decode(input)?;
        if input.len() != PREFERENCE_BYTES {
            return Err(Error::Malformed);
        }
        let preference = Preference {
            priority: u32::from_be_bytes(input[4..8].try_into().map_err(|_| Error::Truncated)?),
            peer: input[8..40].try_into().map_err(|_| Error::Truncated)?,
            bandwidth: Bandwidth::from_be_bytes(
                input[40..44].try_into().map_err(|_| Error::Truncated)?,
            )
            .bytes_per_second(),
        };
        match frame.header().message_type() {
            mt::TRANSPORT_SUGGEST => Ok(Self::Suggest(preference)),
            mt::TRANSPORT_SUGGEST_CANCEL => Ok(Self::Cancel(preference)),
            _ => Err(Error::Malformed),
        }
    }

    /// Encode one official message. An undersized output is unchanged.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        let (message_type, preference) = match self {
            Self::Suggest(preference) => (mt::TRANSPORT_SUGGEST, preference),
            Self::Cancel(preference) => (mt::TRANSPORT_SUGGEST_CANCEL, preference),
        };
        let output = output.get_mut(..PREFERENCE_BYTES).ok_or(Error::Capacity)?;
        MessageHeader::from_total_size(message_type, PREFERENCE_BYTES)?.encode(output)?;
        output[4..8].copy_from_slice(&preference.priority.to_be_bytes());
        output[8..40].copy_from_slice(&preference.peer);
        output[40..44].copy_from_slice(&preference.requested_bandwidth().to_be_bytes());
        Ok(PREFERENCE_BYTES)
    }
}
