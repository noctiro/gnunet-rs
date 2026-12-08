//! Official TRANSPORT-to-CORE IPC messages 360..366, GNUnet v0.29.1.
//!
//! This is the current `GNUNET_TRANSPORT_CORE_VERSION` layout: no legacy SEND
//! timeout or quota fields. It is not the CORE CAKE protocol or a TRANSPORT
//! service implementation. Codecs authenticate neither peers nor application data.
use gnunet_types::Error;
use gnunet_wire::official::{Frame, HEADER_LEN, MessageHeader, MessageType, message_type as mt};

mod owner;
pub use owner::{
    ConnectionEpoch, Event, Instance, Peer, ReceiveId, SendId, SendOutcome, TransportClient,
};

/// Bytes in START, CONNECT, DISCONNECT, SEND_OK and RECV_OK.
pub const FIXED_LEN: usize = 40;
/// Bytes before the inner message in SEND.
pub const SEND_PREFIX_LEN: usize = 40;
/// Bytes before the inner message in RECV.
pub const RECEIVE_PREFIX_LEN: usize = 36;
/// Largest inner message accepted by the official current SEND envelope.
pub const MAX_SEND_MESSAGE_LEN: usize = 65_495;
/// Initial per-peer send credit of the current official TRANSPORT client.
pub const SEND_WINDOW: u32 = 4;
/// Initial per-peer receive credit of the current official TRANSPORT service.
pub const RECEIVE_WINDOW: usize = 4;

/// Official MQ preferences interpreted by TRANSPORT when scheduling SEND.
pub mod send_preference {
    /// Delivery can proceed without remote acknowledgements.
    pub const UNRELIABLE: u32 = 1 << 4;
    /// A low-latency send may advance ahead of an earlier queued send.
    pub const LOW_LATENCY: u32 = 1 << 5;
    /// Delivery may proceed out of order.
    pub const OUT_OF_ORDER: u32 = 1 << 8;
}

/// Official peer identity bytes, without key ownership or authentication authority.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct PeerId(pub [u8; 32]);

/// Current START options and claimed local peer identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Start {
    /// Bit 0 requests a self-identity check; bit 1 selects payload delivery.
    pub options: u32,
    /// Claimed local identity, zero-filled when no check was requested.
    pub identity: PeerId,
}
impl Start {
    /// Construct the same option bits as the official public client.
    #[must_use]
    pub const fn new(identity: Option<PeerId>, receive_payload: bool) -> Self {
        let (check, identity) = match identity {
            Some(peer) => (1, peer),
            None => (0, PeerId([0; 32])),
        };
        Self {
            options: check | if receive_payload { 2 } else { 0 },
            identity,
        }
    }
    fn validate(self) -> Result<(), Error> {
        if self.options & !3 != 0 {
            Err(Error::Unsupported)
        } else {
            Ok(())
        }
    }
}

/// One current public-client request, borrowing a complete nested message.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Request<'a> {
    /// Register this physical service connection before sending peer data.
    Start(Start),
    /// Submit one message. Transmission does not imply delivery or persistence.
    Send {
        /// Destination peer.
        peer: PeerId,
        /// Official opaque MQ priority/preference flags, in host byte order.
        priority: u32,
        /// Exactly one complete official inner message.
        message: &'a [u8],
    },
    /// Return receive credit only after application processing.
    ReceiveContinue {
        /// Peer whose receive window increases.
        peer: PeerId,
        /// Positive count of processed messages.
        increase: u32,
    },
}
impl<'a> Request<'a> {
    /// Decode exactly one current-profile request; reject unknown/trailing bytes.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        let frame = Frame::decode(bytes)?;
        let payload = frame.payload();
        match frame.header().message_type() {
            mt::TRANSPORT_START => {
                fixed(bytes)?;
                let start = Start {
                    options: number(payload, 0)?,
                    identity: peer(payload, 4)?,
                };
                start.validate()?;
                Ok(Self::Start(start))
            }
            mt::TRANSPORT_SEND => {
                let message = nested(bytes, SEND_PREFIX_LEN)?;
                Ok(Self::Send {
                    priority: number(payload, 0)?,
                    peer: peer(payload, 4)?,
                    message,
                })
            }
            mt::TRANSPORT_RECV_OK => {
                fixed(bytes)?;
                let increase = number(payload, 0)?;
                if increase == 0 {
                    return Err(Error::Malformed);
                }
                Ok(Self::ReceiveContinue {
                    peer: peer(payload, 4)?,
                    increase,
                })
            }
            _ => Err(Error::Unsupported),
        }
    }
    /// Encode atomically: invalid input or short output leaves every byte intact.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        match self {
            Self::Start(start) => {
                start.validate()?;
                let bytes = prepare(mt::TRANSPORT_START, FIXED_LEN, output)?;
                bytes[4..8].copy_from_slice(&start.options.to_be_bytes());
                bytes[8..40].copy_from_slice(&start.identity.0);
                Ok(FIXED_LEN)
            }
            Self::Send {
                peer,
                priority,
                message,
            } => {
                let size = send_size(message)?;
                let bytes = output.get_mut(..size).ok_or(Error::Capacity)?;
                let (prefix, payload) = bytes.split_at_mut(SEND_PREFIX_LEN);
                write_send_prefix(peer, priority, size, prefix)?;
                payload.copy_from_slice(message);
                Ok(size)
            }
            Self::ReceiveContinue { peer, increase } => {
                if increase == 0 {
                    return Err(Error::InvalidInput);
                }
                let bytes = prepare(mt::TRANSPORT_RECV_OK, FIXED_LEN, output)?;
                bytes[4..8].copy_from_slice(&increase.to_be_bytes());
                bytes[8..40].copy_from_slice(&peer.0);
                Ok(FIXED_LEN)
            }
        }
    }

    /// Finish an exact-size SEND frame whose inner message is already encoded
    /// at [`SEND_PREFIX_LEN`]. Invalid input leaves both regions intact.
    pub fn encode_send_in_place(
        peer: PeerId,
        priority: u32,
        output: &mut [u8],
    ) -> Result<(), Error> {
        let (prefix, message) = output
            .split_at_mut_checked(SEND_PREFIX_LEN)
            .ok_or(Error::Capacity)?;
        let size = send_size(message)?;
        write_send_prefix(peer, priority, size, prefix)
    }
}

/// One service response; SEND_OK is flow-control credit, not a delivery receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Response<'a> {
    /// A peer became available to this connection.
    Connected(PeerId),
    /// A previously announced peer is no longer available.
    Disconnected(PeerId),
    /// One unit of this peer's send window is returned.
    SendCredit(PeerId),
    /// An inner message requiring explicit application processing credit.
    Received {
        /// Sender announced on this connection.
        peer: PeerId,
        /// Exactly one complete borrowed inner message.
        message: &'a [u8],
    },
}
impl<'a> Response<'a> {
    /// Decode one exact current-profile response, validating nested framing.
    /// Reserved fields must be zero in this strict supported profile.
    pub fn decode(bytes: &'a [u8]) -> Result<Self, Error> {
        let frame = Frame::decode(bytes)?;
        match frame.header().message_type() {
            mt::TRANSPORT_CONNECT | mt::TRANSPORT_DISCONNECT | mt::TRANSPORT_SEND_OK => {
                fixed(bytes)?;
                if number(frame.payload(), 0)? != 0 {
                    return Err(Error::Malformed);
                }
                let id = peer(frame.payload(), 4)?;
                Ok(match frame.header().message_type() {
                    mt::TRANSPORT_CONNECT => Self::Connected(id),
                    mt::TRANSPORT_DISCONNECT => Self::Disconnected(id),
                    _ => Self::SendCredit(id),
                })
            }
            mt::TRANSPORT_RECV => Ok(Self::Received {
                peer: peer(frame.payload(), 0)?,
                message: nested(bytes, RECEIVE_PREFIX_LEN)?,
            }),
            _ => Err(Error::Unsupported),
        }
    }
    /// Encode a service-side test/host response with unchanged official bytes.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        let (kind, id) = match self {
            Self::Connected(id) => (mt::TRANSPORT_CONNECT, id),
            Self::Disconnected(id) => (mt::TRANSPORT_DISCONNECT, id),
            Self::SendCredit(id) => (mt::TRANSPORT_SEND_OK, id),
            Self::Received { peer, message } => {
                let prefix = Self::receive_prefix(peer, message)?;
                let size = prefix.len() + message.len();
                let bytes = output.get_mut(..size).ok_or(Error::Capacity)?;
                bytes[..prefix.len()].copy_from_slice(&prefix);
                bytes[prefix.len()..].copy_from_slice(message);
                return Ok(size);
            }
        };
        let bytes = prepare(kind, FIXED_LEN, output)?;
        bytes[8..40].copy_from_slice(&id.0);
        Ok(FIXED_LEN)
    }

    /// Encode the RECV prefix for a complete inner message without copying it.
    /// Append that same message directly after the returned prefix.
    pub fn receive_prefix(peer: PeerId, message: &[u8]) -> Result<[u8; RECEIVE_PREFIX_LEN], Error> {
        Frame::decode(message)?;
        let mut prefix = [0; RECEIVE_PREFIX_LEN];
        MessageHeader::from_total_size(mt::TRANSPORT_RECV, RECEIVE_PREFIX_LEN + message.len())?
            .encode(&mut prefix)?;
        prefix[HEADER_LEN..].copy_from_slice(&peer.0);
        Ok(prefix)
    }
}

fn fixed(bytes: &[u8]) -> Result<(), Error> {
    if bytes.len() == FIXED_LEN {
        Ok(())
    } else {
        Err(Error::Malformed)
    }
}
fn nested(bytes: &[u8], prefix: usize) -> Result<&[u8], Error> {
    let message = bytes.get(prefix..).ok_or(Error::Truncated)?;
    Frame::decode(message)?;
    Ok(message)
}
fn send_size(message: &[u8]) -> Result<usize, Error> {
    Frame::decode(message)?;
    if message.len() > MAX_SEND_MESSAGE_LEN {
        return Err(Error::TooLarge);
    }
    Ok(SEND_PREFIX_LEN + message.len())
}
fn write_send_prefix(
    peer: PeerId,
    priority: u32,
    size: usize,
    prefix: &mut [u8],
) -> Result<(), Error> {
    MessageHeader::from_total_size(mt::TRANSPORT_SEND, size)?.encode(prefix)?;
    prefix[4..8].copy_from_slice(&priority.to_be_bytes());
    prefix[8..SEND_PREFIX_LEN].copy_from_slice(&peer.0);
    Ok(())
}
fn number(bytes: &[u8], offset: usize) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(
        bytes
            .get(offset..offset + 4)
            .ok_or(Error::Truncated)?
            .try_into()
            .map_err(|_| Error::Truncated)?,
    ))
}
fn peer(bytes: &[u8], offset: usize) -> Result<PeerId, Error> {
    Ok(PeerId(
        bytes
            .get(offset..offset + 32)
            .ok_or(Error::Truncated)?
            .try_into()
            .map_err(|_| Error::Truncated)?,
    ))
}
fn prepare(kind: MessageType, size: usize, output: &mut [u8]) -> Result<&mut [u8], Error> {
    let header = MessageHeader::from_total_size(kind, size)?;
    let bytes = output.get_mut(..size).ok_or(Error::Capacity)?;
    bytes.fill(0);
    header.encode(bytes)?;
    Ok(bytes)
}
