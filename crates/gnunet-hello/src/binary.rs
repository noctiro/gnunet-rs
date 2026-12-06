//! Binary HELLO envelopes and checked canonical address bytes.
use crate::{
    AddressSet, BLOCK_HEADER_LEN, DHT_MESSAGE_FIXED_LEN, Hello, HelloBuilder, Limits,
    MESSAGE_FIXED_LEN,
};
#[cfg(feature = "alloc")]
use crate::{
    WorkspaceError,
    address::{PackedAddress, checked_records},
    order::Ordered,
};
#[cfg(feature = "alloc")]
use alloc::{borrow::Cow, vec::Vec};
use gnunet_eddsa::{EddsaPublicKey, EddsaSignature};
use gnunet_types::Error;
use gnunet_wire::official::{AbsoluteTime, Frame, HEADER_LEN, message_type};

pub(super) const PEER_LEN: usize = 32;
const SIGNATURE_LEN: usize = 64;
pub(super) const BODY_HEADER_LEN: usize = SIGNATURE_LEN + 8;
pub(super) const MESSAGE_PREFIX_LEN: usize = HEADER_LEN + 4;

/// Public metadata carried before the address bytes of a raw HELLO block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BlockHeader {
    /// Claimed public identity.
    pub peer: EddsaPublicKey,
    /// Signature bytes, without a validity claim.
    pub signature: EddsaSignature,
    /// Claimed absolute expiration.
    pub expiration: AbsoluteTime,
}

impl BlockHeader {
    /// Write the metadata of a raw HELLO block without modifying its address bytes.
    pub fn encode(self, output: &mut [u8; BLOCK_HEADER_LEN]) {
        let (peer, body) = output.split_at_mut(PEER_LEN);
        peer.copy_from_slice(self.peer.as_bytes());
        self.encode_body(body);
    }

    pub(super) fn encode_body(self, output: &mut [u8]) {
        let (signature, expiration) = output.split_at_mut(SIGNATURE_LEN);
        signature.copy_from_slice(self.signature.as_bytes());
        expiration.copy_from_slice(&self.expiration.to_be_bytes());
    }

    fn from_body(peer: EddsaPublicKey, body: &[u8]) -> Result<Self, Error> {
        let (signature, expiration) = body.split_first_chunk().ok_or(Error::Truncated)?;
        Ok(Self {
            peer,
            signature: EddsaSignature::from_bytes(*signature),
            expiration: AbsoluteTime::decode(expiration)?,
        })
    }
}

/// A decoded binary HELLO with canonical addresses and no signature authority.
/// The canonical address bytes borrow the message suffix or own a normalized copy.
#[cfg(feature = "alloc")]
#[derive(Debug)]
pub struct NormalizedMessage<'a> {
    header: BlockHeader,
    addresses: Cow<'a, [u8]>,
    count: usize,
}

#[cfg(feature = "alloc")]
impl<'a> NormalizedMessage<'a> {
    /// Parse an exact HELLO_URI or DHT_P2P_HELLO frame for retention by its caller.
    /// A DHT message requires the claimed peer from its envelope.
    ///
    /// # Errors
    /// Refuses invalid framing, invalid or oversized addresses, or allocation failure.
    pub fn parse(
        input: &'a [u8],
        claimed_peer: Option<EddsaPublicKey>,
        limits: Limits,
    ) -> Result<Self, WorkspaceError> {
        Self::from_binary(Binary::message(input, claimed_peer, limits)?, limits)
    }

    /// Normalize the addresses in an already checked HELLO_URI or DHT_P2P_HELLO frame.
    /// A DHT message requires the claimed peer from its envelope.
    ///
    /// # Errors
    /// Refuses invalid message fields, invalid or oversized addresses, or allocation failure.
    pub fn from_frame(
        frame: Frame<'a>,
        claimed_peer: Option<EddsaPublicKey>,
        limits: Limits,
    ) -> Result<Self, WorkspaceError> {
        if frame.encoded_len() > limits.maximum_input_bytes {
            return Err(Error::Capacity.into());
        }
        Self::from_binary(Binary::message_frame(frame, claimed_peer, limits)?, limits)
    }

    fn from_binary(binary: Binary<'a>, limits: Limits) -> Result<Self, WorkspaceError> {
        let (addresses, count) = if let Some(hello) = binary.canonical(limits)? {
            (Cow::Borrowed(hello.address_bytes()), hello.address_count())
        } else {
            let ordered = binary.ordered(limits)?;
            let bytes = ordered.packed_len();
            let mut addresses = Vec::new();
            addresses
                .try_reserve_exact(bytes)
                .map_err(|_| WorkspaceError::Allocation)?;
            addresses.resize(bytes, 0);
            let count = ordered
                .write(binary.header, &mut addresses)?
                .address_count();
            (Cow::Owned(addresses), count)
        };
        Ok(Self {
            header: binary.header,
            addresses,
            count,
        })
    }

    /// Borrow the decoded metadata and address set for verification or encoding.
    #[must_use]
    pub fn hello(&self) -> Hello<'_> {
        AddressSet::new(&self.addresses, self.count).with_header(self.header)
    }

    /// Return the checked packed addresses. Borrowed bytes are always the exact
    /// suffix of the original message; unordered input yields the owned set.
    #[must_use]
    pub fn into_address_bytes(self) -> Cow<'a, [u8]> {
        self.addresses
    }
}

/// Replace the signature in a complete `HELLO_URI` frame without copying its addresses.
/// Any signature verification must be performed by the caller.
///
/// # Errors
/// Rejects invalid framing, a different message type or incomplete HELLO metadata.
/// Refusal leaves the frame unchanged.
pub fn replace_message_signature(
    message: &mut [u8],
    signature: EddsaSignature,
) -> Result<(), Error> {
    if Frame::decode(message)?.header().message_type() != message_type::HELLO_URI {
        return Err(Error::Unsupported);
    }
    if message.len() < MESSAGE_FIXED_LEN {
        return Err(Error::Truncated);
    }
    let start = MESSAGE_PREFIX_LEN + PEER_LEN;
    message[start..start + SIGNATURE_LEN].copy_from_slice(signature.as_bytes());
    Ok(())
}

/// Return a raw block with canonical address order and unchanged metadata.
/// Canonical input is returned verbatim. Unordered addresses are sorted
/// directly into one new block. This operation does not authenticate either.
///
/// # Errors
/// Rejects invalid or duplicate addresses, caller-limit violations and
/// allocation failure.
#[cfg(feature = "alloc")]
pub fn canonical_block(input: &[u8], limits: Limits) -> Result<Cow<'_, [u8]>, Error> {
    normalize_block(input, limits).map(|(bytes, _)| bytes)
}

#[cfg(feature = "alloc")]
pub(super) fn normalize_block(
    input: &[u8],
    limits: Limits,
) -> Result<(Cow<'_, [u8]>, usize), Error> {
    let binary = Binary::block(input, limits)?;
    if let Some(hello) = binary.canonical(limits)? {
        return Ok((Cow::Borrowed(input), hello.address_count()));
    }
    let normalized = binary.ordered(limits)?;
    let mut block = Vec::new();
    block
        .try_reserve_exact(input.len())
        .map_err(|_| Error::Capacity)?;
    block.resize(input.len(), 0);
    let (header, addresses) = block.split_at_mut(BLOCK_HEADER_LEN);
    header.copy_from_slice(&input[..BLOCK_HEADER_LEN]);
    let count = normalized.write(binary.header, addresses)?.address_count();
    Ok((Cow::Owned(block), count))
}

#[derive(Clone, Copy)]
pub(super) struct Binary<'a> {
    pub(super) header: BlockHeader,
    addresses: &'a [u8],
}

impl<'a> Binary<'a> {
    pub(super) fn block(input: &'a [u8], limits: Limits) -> Result<Self, Error> {
        limits.check_input(input)?;
        if input.len() < BLOCK_HEADER_LEN {
            return Err(Error::Truncated);
        }
        Ok(Self {
            header: BlockHeader::from_body(
                EddsaPublicKey::from_bytes(
                    input[..PEER_LEN].try_into().map_err(|_| Error::Truncated)?,
                ),
                &input[PEER_LEN..BLOCK_HEADER_LEN],
            )?,
            addresses: &input[BLOCK_HEADER_LEN..],
        })
    }

    pub(super) fn message(
        input: &'a [u8],
        claimed_peer: Option<EddsaPublicKey>,
        limits: Limits,
    ) -> Result<Self, Error> {
        limits.check_input(input)?;
        Self::message_frame(Frame::decode(input)?, claimed_peer, limits)
    }

    fn message_frame(
        frame: Frame<'a>,
        claimed_peer: Option<EddsaPublicKey>,
        limits: Limits,
    ) -> Result<Self, Error> {
        const BODY_START: usize = MESSAGE_PREFIX_LEN - HEADER_LEN;
        const DHT_ADDRESSES: usize = DHT_MESSAGE_FIXED_LEN - HEADER_LEN;
        let payload = frame.payload();
        match frame.header().message_type() {
            message_type::HELLO_URI => {
                Self::block(payload.get(BODY_START..).ok_or(Error::Truncated)?, limits)
            }
            message_type::DHT_P2P_HELLO => {
                if payload.len() < DHT_ADDRESSES {
                    return Err(Error::Truncated);
                }
                Ok(Self {
                    header: BlockHeader::from_body(
                        claimed_peer.ok_or(Error::InvalidInput)?,
                        &payload[BODY_START..DHT_ADDRESSES],
                    )?,
                    addresses: &payload[DHT_ADDRESSES..],
                })
            }
            _ => Err(Error::Unsupported),
        }
    }

    pub(super) fn canonical(self, limits: Limits) -> Result<Option<Hello<'a>>, Error> {
        Ok(AddressSet::check_order(self.addresses, limits)?
            .map(|addresses| addresses.with_header(self.header)))
    }

    pub(super) fn copy_into<'out>(
        self,
        storage: &'out mut [u8],
        limits: Limits,
    ) -> Result<Hello<'out>, Error> {
        Ok(self.builder_into(storage, limits)?.finish(self.header))
    }

    pub(super) fn builder_into<'out>(
        self,
        storage: &'out mut [u8],
        limits: Limits,
    ) -> Result<HelloBuilder<'out>, Error> {
        let limits = Limits {
            maximum_address_bytes: limits.maximum_address_bytes.min(storage.len()),
            ..limits
        };
        if let Some(canonical) = self.canonical(limits)? {
            return canonical.to_builder(storage, limits);
        }
        self.normalize_into(storage, limits)
    }

    pub(super) fn normalize_into<'out>(
        self,
        storage: &'out mut [u8],
        limits: Limits,
    ) -> Result<HelloBuilder<'out>, Error> {
        let mut builder = HelloBuilder::new(storage, limits);
        builder.parse_raw(self.addresses)?;
        Ok(builder)
    }

    #[cfg(feature = "alloc")]
    pub(super) fn ordered(
        self,
        limits: Limits,
    ) -> Result<Ordered<PackedAddress<'a>>, WorkspaceError> {
        if self.addresses.len() > limits.maximum_address_bytes {
            return Err(Error::Capacity.into());
        }
        Ordered::collect(checked_records(self.addresses), limits)
    }
}

#[cfg(test)]
#[test]
fn canonical_block_borrows_and_unordered_block_uses_scratch() -> Result<(), Error> {
    const CANONICAL: &[u8] = b"z://last\0a://first\0";
    const UNORDERED: &[u8] = b"a://first\0z://last\0";
    let mut block = [0; BLOCK_HEADER_LEN + CANONICAL.len()];
    let limits = Limits {
        maximum_input_bytes: block.len(),
        maximum_address_bytes: CANONICAL.len(),
        maximum_addresses: 2,
    };
    block[BLOCK_HEADER_LEN..].copy_from_slice(CANONICAL);
    let parsed = Hello::parse_block_borrowing(&block, &mut [], limits)?;
    assert!(core::ptr::eq(
        parsed.address_bytes(),
        &block[BLOCK_HEADER_LEN..]
    ));

    block[BLOCK_HEADER_LEN..].copy_from_slice(UNORDERED);
    let mut scratch = [0; CANONICAL.len()];
    let storage = scratch.as_ptr();
    let parsed = Hello::parse_block_borrowing(&block, &mut scratch, limits)?;
    assert_eq!(parsed.address_bytes(), CANONICAL);
    assert_eq!(parsed.address_bytes().as_ptr(), storage);
    Ok(())
}

#[cfg(all(test, feature = "alloc"))]
#[test]
fn checked_frame_borrows_the_declared_hello_prefix() -> Result<(), WorkspaceError> {
    let message = include_bytes!("../tests/fixtures/bound.message");
    let mut input = message.to_vec();
    input.extend_from_slice(b"trailing");
    let limits = Limits {
        maximum_input_bytes: input.len(),
        maximum_address_bytes: 256,
        maximum_addresses: 16,
    };
    let (frame, tail) = Frame::decode_prefix(&input)?;
    assert_eq!(tail, b"trailing");
    let parsed = NormalizedMessage::from_frame(frame, None, limits)?;
    let expected = &input[MESSAGE_FIXED_LEN..message.len()];
    assert!(matches!(
        parsed.into_address_bytes(),
        Cow::Borrowed(bytes) if core::ptr::eq(bytes, expected)
    ));
    assert!(matches!(
        NormalizedMessage::parse(&input, None, limits),
        Err(WorkspaceError::Input(Error::InvalidInput))
    ));
    assert_eq!(
        Frame::decode_prefix(&input[..message.len() - 1]),
        Err(Error::Truncated)
    );
    assert!(matches!(
        NormalizedMessage::from_frame(
            frame,
            None,
            Limits {
                maximum_input_bytes: frame.encoded_len() - 1,
                ..limits
            },
        ),
        Err(WorkspaceError::Input(Error::Capacity))
    ));
    Ok(())
}
