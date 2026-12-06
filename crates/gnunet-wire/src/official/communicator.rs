//! Current standard communicator IPC, independent of any TCP/UDP session.
//! Parsing grants no authentication, queue lifetime, callback or source authority.
use super::{Frame, HEADER_LEN, MessageHeader, MessageType, message_type as mt};
use core::time::Duration;
use gnunet_types::Error;

mod backchannel;
pub use backchannel::{BackchannelIncoming, BackchannelRequest};

/// Official default for peer inactivity on communicator connections.
///
/// This is a local timeout, never encoded in communicator IPC. TRANSPORT
/// sends FLOW keepalives earlier so healthy idle connections remain open.
pub const DEFAULT_PEER_IDLE_TIMEOUT: Duration = Duration::from_secs(5 * 60);

/// Prefix before the complete inner message in SEND1209.
pub const SEND_PREFIX: usize = 48;
/// Prefix before the complete inner message in INCOMING1202.
pub const INCOMING_PREFIX: usize = 88;
/// Largest complete inner message fitting actual INCOMING IPC.
pub const MAX_INCOMING: usize = u16::MAX as usize - INCOMING_PREFIX;
/// Largest complete inner message fitting actual SEND IPC.
pub const MAX_SEND: usize = u16::MAX as usize - SEND_PREFIX;
/// Complete frame size for a queue update.
pub const QUEUE_UPDATE_BYTES: usize = 64;
/// Complete frame size for a queue teardown.
pub const QUEUE_DOWN_BYTES: usize = 40;
/// Queue setup size excluding the address bytes, but including its terminating NUL.
pub const QUEUE_SETUP_OVERHEAD: usize = QUEUE_UPDATE_BYTES + 1;
/// Complete frame size for a communicator's local send result.
pub const SEND_RESULT_BYTES: usize = 52;

const ADD_ADDRESS_PREFIX: usize = 20;

/// Network categories reported by GNUnet's IP interface classifier.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(u32)]
pub enum IpNetwork {
    /// No current classification is available.
    #[default]
    Unspecified = 0,
    /// An address on the loopback network.
    Loopback = 1,
    /// An address matching a local interface prefix.
    Lan = 2,
    /// An address outside the local prefixes.
    Wan = 3,
}

impl IpNetwork {
    /// Value for a communicator's network-type field.
    pub const fn value(self) -> u32 {
        self as u32
    }
}

/// Fields before the original message in an INCOMING_MSG from a communicator.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IncomingHeader {
    /// Whether TRANSPORT owes the original flow-control callback.
    pub flow_control: bool,
    /// Opaque original callback id.
    pub flow_id: [u8; 8],
    /// Relative address validity in microseconds.
    pub validity: u64,
    /// Claimed immediate sender.
    pub peer: [u8; 32],
    /// Separate claimed neighbour field.
    pub neighbour: [u8; 32],
}

impl IncomingHeader {
    /// Encode the prefix and return the full wire length for a validated or
    /// separately constructed message. This function does not inspect the body.
    ///
    /// # Errors
    /// Rejects a message length too short for a header or too large for the envelope.
    pub fn encode(self, message_bytes: usize) -> Result<([u8; INCOMING_PREFIX], usize), Error> {
        if message_bytes < HEADER_LEN {
            return Err(Error::InvalidInput);
        }
        let size = INCOMING_PREFIX
            .checked_add(message_bytes)
            .ok_or(Error::Overflow)?;
        let header = MessageHeader::from_total_size(mt::TRANSPORT_INCOMING_MSG, size)?;
        let mut prefix = [0; INCOMING_PREFIX];
        header.encode(&mut prefix)?;
        self.encode_fields(&mut prefix);
        Ok((prefix, size))
    }

    fn encode_fields(self, out: &mut [u8]) {
        out[4..8].copy_from_slice(&u32::from(self.flow_control).to_be_bytes());
        out[8..16].copy_from_slice(&self.flow_id);
        out[16..24].copy_from_slice(&self.validity.to_be_bytes());
        out[24..56].copy_from_slice(&self.peer);
        out[56..INCOMING_PREFIX].copy_from_slice(&self.neighbour);
    }
}

/// Local flow-control acknowledgement for a communicator's original input.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IncomingAck {
    /// Original opaque callback id.
    pub flow_id: [u8; 8],
    /// Original immediate sender on the communicator connection.
    pub peer: [u8; 32],
}

impl IncomingAck {
    const FLOW_ID_OFFSET: usize = HEADER_LEN + size_of::<u32>();
    const PEER_OFFSET: usize = Self::FLOW_ID_OFFSET + size_of::<[u8; 8]>();
    /// Complete official acknowledgement frame size.
    pub const WIRE_LEN: usize = Self::PEER_OFFSET + size_of::<[u8; 32]>();

    /// Encode the acknowledgement into the first [`Self::WIRE_LEN`] bytes.
    ///
    /// # Errors
    /// Returns [`Error::Capacity`] if the output is too short.
    pub fn encode(self, output: &mut [u8]) -> Result<(), Error> {
        let frame = put(output, Self::WIRE_LEN, mt::TRANSPORT_INCOMING_MSG_ACK)?;
        frame[HEADER_LEN..Self::FLOW_ID_OFFSET].fill(0);
        frame[Self::FLOW_ID_OFFSET..Self::PEER_OFFSET].copy_from_slice(&self.flow_id);
        frame[Self::PEER_OFFSET..].copy_from_slice(&self.peer);
        Ok(())
    }

    fn from_payload(payload: &[u8]) -> Result<Self, Error> {
        fixed(payload, Self::WIRE_LEN - HEADER_LEN)?;
        Ok(Self {
            flow_id: arr(payload, Self::FLOW_ID_OFFSET - HEADER_LEN)?,
            peer: arr(payload, Self::PEER_OFFSET - HEADER_LEN)?,
        })
    }
}

fn arr<const N: usize>(b: &[u8], at: usize) -> Result<[u8; N], Error> {
    b.get(at..at.checked_add(N).ok_or(Error::Overflow)?)
        .ok_or(Error::Truncated)?
        .try_into()
        .map_err(|_| Error::Truncated)
}
fn u32at(b: &[u8], at: usize) -> Result<u32, Error> {
    Ok(u32::from_be_bytes(arr(b, at)?))
}
fn u64at(b: &[u8], at: usize) -> Result<u64, Error> {
    Ok(u64::from_be_bytes(arr(b, at)?))
}
fn fixed(b: &[u8], n: usize) -> Result<(), Error> {
    if b.len() == n {
        Ok(())
    } else {
        Err(Error::Malformed)
    }
}
fn string(b: &[u8]) -> Result<&[u8], Error> {
    if b.last() != Some(&0) {
        return Err(Error::Malformed);
    }
    let end = b.iter().position(|v| *v == 0).ok_or(Error::Malformed)?;
    Ok(&b[..end])
}
// GNUNET_MQ_check_zero_termination requires the first NUL at the very end.
// The backchannel checker has a different contract and keeps string() above.
fn terminated(b: &[u8]) -> Result<&[u8], Error> {
    let word = string(b)?;
    if word.len() + 1 != b.len() {
        return Err(Error::Malformed);
    }
    Ok(word)
}
fn size(b: &[u8]) -> Result<usize, Error> {
    if b.contains(&0) {
        return Err(Error::InvalidInput);
    }
    b.len().checked_add(1).ok_or(Error::Overflow)
}
fn total(base: usize, more: usize) -> Result<usize, Error> {
    base.checked_add(more)
        .filter(|n| *n <= u16::MAX as usize)
        .ok_or(Error::Overflow)
}
fn put(out: &mut [u8], n: usize, kind: MessageType) -> Result<&mut [u8], Error> {
    let header = MessageHeader::from_total_size(kind, n)?;
    let b = out.get_mut(..n).ok_or(Error::Capacity)?;
    header.encode(b)?;
    Ok(b)
}

fn put_string(out: &mut [u8], bytes: &[u8]) {
    out[..bytes.len()].copy_from_slice(bytes);
    out[bytes.len()] = 0;
}
/// Official communicator reliability metadata, not a remote-delivery proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u32)]
pub enum Characteristics {
    /// No known guarantee0.
    Unknown = 0,
    /// Official reliable metadata1; UNIX testing producer uses this value.
    Reliable = 1,
    /// Official unreliable metadata2.
    Unreliable = 2,
}
impl Characteristics {
    fn parse(n: u32) -> Result<Self, Error> {
        match n {
            0 => Ok(Self::Unknown),
            1 => Ok(Self::Reliable),
            2 => Ok(Self::Unreliable),
            _ => Err(Error::Malformed),
        }
    }
}
/// Exact standard queue attributes. Peer identity remains a public claimed value.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Queue {
    /// Original communicator-local queue id.
    pub id: u32,
    /// Destination peer value, not independently authenticated by this codec.
    pub peer: [u8; 32],
    /// Official raw network category; loopback is1.
    pub network: u32,
    /// Maximum complete inner message size, including its header.
    pub mtu: u32,
    /// Initial or additional message credit; ACK does not replenish this value.
    pub length: u64,
    /// Relative priority.
    pub priority: u32,
    /// Outbound0 or inbound1.
    pub status: u32,
}
impl Queue {
    fn validate(self) -> Result<(), Error> {
        if self.mtu < HEADER_LEN as u32 || self.status > 1 {
            Err(Error::InvalidInput)
        } else {
            Ok(())
        }
    }
    fn parse(b: &[u8]) -> Result<Self, Error> {
        let q = Self {
            id: u32at(b, 4)?,
            peer: arr(b, 8)?,
            network: u32at(b, 40)?,
            mtu: u32at(b, 44)?,
            length: u64at(b, 48)?,
            priority: u32at(b, 56)?,
            status: u32at(b, 60)?,
        };
        q.validate().map_err(|_| Error::Malformed)?;
        Ok(q)
    }
    fn encode(self, b: &mut [u8]) {
        b[4..8].copy_from_slice(&self.id.to_be_bytes());
        b[8..40].copy_from_slice(&self.peer);
        b[40..44].copy_from_slice(&self.network.to_be_bytes());
        b[44..48].copy_from_slice(&self.mtu.to_be_bytes());
        b[48..56].copy_from_slice(&self.length.to_be_bytes());
        b[56..60].copy_from_slice(&self.priority.to_be_bytes());
        b[60..QUEUE_UPDATE_BYTES].copy_from_slice(&self.status.to_be_bytes());
    }
}
/// Actual communicator-to-TRANSPORT messages. Opaque callback ids stay literal.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Request<'a> {
    /// Register characteristics, burst capability and canonical nonempty byte prefix.
    Register {
        /// Actual metadata.
        characteristics: Characteristics,
        /// Actual optional burst handler.
        can_burst: bool,
        /// non-NUL prefix without final NUL.
        prefix: &'a [u8],
    },
    /// Add one original local address id and its relative validity/network.
    AddAddress {
        /// Original id.
        id: u32,
        /// Relative microseconds, FOREVER retained.
        validity: u64,
        /// Raw network category.
        network: u32,
        /// non-NUL address without NUL.
        address: &'a [u8],
    },
    /// Delete only the original local address id.
    DeleteAddress(u32),
    /// Advertise a real local queue. This does not prove a remote peer exists.
    QueueSetup(Queue, &'a [u8]),
    /// Update original queue attributes/credit, without rebinding its address.
    QueueUpdate(Queue),
    /// Retire the original queue id/peer.
    QueueDown(u32, [u8; 32]),
    /// Hand actual complete network input to TRANSPORT. This layer authenticates
    /// neither peer nor neighbour; each communicator must state its own coverage.
    Incoming {
        /// Request actual service flow-control callback.
        flow_control: bool,
        /// Opaque original callback id.
        flow_id: [u8; 8],
        /// Relative address validity.
        validity: u64,
        /// Claimed immediate sender.
        peer: [u8; 32],
        /// Separate claimed neighbour field.
        neighbour: [u8; 32],
        /// Exactly one complete inner message.
        message: &'a [u8],
    },
    /// Original local transmission result. Status1 is OK, -1 is SYSERR; neither
    /// is a remote processing acknowledgement.
    Sent {
        /// Original opaque message id.
        message_id: [u8; 8],
        /// Original numeric queue id.
        queue: u32,
        /// Original destination claim.
        peer: [u8; 32],
        /// Actual local result code.
        status: i32,
    },
    /// Original create request accepted/refused; never an authenticated connect.
    Created([u8; 4], bool),
    /// Optional standard backchannel request, with one complete inner message.
    Backchannel {
        /// Destination claim.
        peer: [u8; 32],
        /// Complete message.
        message: &'a [u8],
        /// Target communicator prefix without NUL.
        communicator: &'a [u8],
    },
    /// Optional actual burst handler completed; UNIX does not advertise it.
    BurstFinished,
}
impl<'a> Request<'a> {
    /// Check the address announcement's encoded extent before assigning its ID.
    ///
    /// # Errors
    /// Rejects embedded NUL bytes or a complete frame exceeding the wire limit.
    pub fn add_address_len(address: &[u8]) -> Result<usize, Error> {
        total(ADD_ADDRESS_PREFIX, size(address)?)
    }

    /// Validate every variable field before exposing output bytes.
    pub fn encoded_len(self) -> Result<usize, Error> {
        match self {
            Self::Register { prefix, .. } => {
                if prefix.is_empty() {
                    Ok(12)
                } else {
                    total(12, size(prefix)?)
                }
            }
            Self::AddAddress { address, .. } => Self::add_address_len(address),
            Self::DeleteAddress(_) => Ok(8),
            Self::QueueSetup(q, a) => {
                q.validate()?;
                total(QUEUE_UPDATE_BYTES, size(a)?)
            }
            Self::QueueUpdate(q) => {
                q.validate()?;
                Ok(QUEUE_UPDATE_BYTES)
            }
            Self::QueueDown(..) => Ok(QUEUE_DOWN_BYTES),
            Self::Incoming { message, .. } => {
                Frame::decode(message)?;
                total(INCOMING_PREFIX, message.len())
            }
            Self::Sent { .. } => Ok(SEND_RESULT_BYTES),
            Self::Created(..) => Ok(8),
            Self::BurstFinished => Ok(HEADER_LEN),
            Self::Backchannel {
                message,
                communicator,
                peer,
            } => {
                Frame::decode(message)?;
                Ok(BackchannelRequest::new(peer, message.len(), communicator)?.encoded_len())
            }
        }
    }
    /// Encode exact official bytes into caller storage, atomic on validation/capacity failure.
    pub fn encode(self, out: &mut [u8]) -> Result<usize, Error> {
        let n = self.encoded_len()?;
        let kind = match self {
            Self::Register { .. } => mt::TRANSPORT_NEW_COMMUNICATOR,
            Self::AddAddress { .. } => mt::TRANSPORT_ADD_ADDRESS,
            Self::DeleteAddress(_) => mt::TRANSPORT_DEL_ADDRESS,
            Self::QueueSetup(..) => mt::TRANSPORT_QUEUE_SETUP,
            Self::QueueUpdate(_) => mt::TRANSPORT_QUEUE_UPDATE,
            Self::QueueDown(..) => mt::TRANSPORT_QUEUE_TEARDOWN,
            Self::Incoming { .. } => mt::TRANSPORT_INCOMING_MSG,
            Self::Sent { .. } => mt::TRANSPORT_SEND_MSG_ACK,
            Self::Created(_, true) => mt::TRANSPORT_QUEUE_CREATE_OK,
            Self::Created(_, false) => mt::TRANSPORT_QUEUE_CREATE_FAIL,
            Self::Backchannel { .. } => mt::TRANSPORT_COMMUNICATOR_BACKCHANNEL,
            Self::BurstFinished => mt::TRANSPORT_BURST_FINISHED,
        };
        let b = put(out, n, kind)?;
        match self {
            Self::Register {
                characteristics,
                can_burst,
                prefix,
            } => {
                b[4..8].copy_from_slice(&(characteristics as u32).to_be_bytes());
                b[8..12].copy_from_slice(&u32::from(can_burst).to_be_bytes());
                if !prefix.is_empty() {
                    put_string(&mut b[12..], prefix);
                }
            }
            Self::AddAddress {
                id,
                validity,
                network,
                address,
            } => {
                b[4..8].copy_from_slice(&id.to_be_bytes());
                b[8..16].copy_from_slice(&validity.to_be_bytes());
                b[16..ADD_ADDRESS_PREFIX].copy_from_slice(&network.to_be_bytes());
                put_string(&mut b[ADD_ADDRESS_PREFIX..], address);
            }
            Self::DeleteAddress(id) => b[4..8].copy_from_slice(&id.to_be_bytes()),
            Self::QueueSetup(q, a) => {
                q.encode(b);
                put_string(&mut b[QUEUE_UPDATE_BYTES..], a);
            }
            Self::QueueUpdate(q) => q.encode(b),
            Self::QueueDown(id, p) => {
                b[4..8].copy_from_slice(&id.to_be_bytes());
                b[8..QUEUE_DOWN_BYTES].copy_from_slice(&p);
            }
            Self::Incoming {
                flow_control,
                flow_id,
                validity,
                peer,
                neighbour,
                message,
            } => {
                IncomingHeader {
                    flow_control,
                    flow_id,
                    validity,
                    peer,
                    neighbour,
                }
                .encode_fields(b);
                b[INCOMING_PREFIX..].copy_from_slice(message)
            }
            Self::Sent {
                message_id,
                queue,
                peer,
                status,
            } => {
                b[4..8].copy_from_slice(&status.to_be_bytes());
                b[8..16].copy_from_slice(&message_id);
                b[16..20].copy_from_slice(&queue.to_be_bytes());
                b[20..SEND_RESULT_BYTES].copy_from_slice(&peer);
            }
            Self::Created(id, _) => b[4..8].copy_from_slice(&id),
            Self::Backchannel {
                peer,
                message,
                communicator,
            } => {
                backchannel::write_fields(b, peer, message.len(), communicator)
                    .copy_from_slice(message);
            }
            Self::BurstFinished => {}
        }
        Ok(n)
    }
    /// Decode actual standard requests, preserving opaque ids and raw result bits.
    pub fn decode(b: &'a [u8]) -> Result<Self, Error> {
        let frame = Frame::decode(b)?;
        let kind = frame.header().message_type();
        if kind == mt::TRANSPORT_NEW_COMMUNICATOR {
            let burst = u32at(b, 8)?;
            let field = b.get(12..).ok_or(Error::Truncated)?;
            let prefix = if field.is_empty() {
                field
            } else {
                terminated(field)?
            };
            if burst > 1 {
                return Err(Error::Malformed);
            }
            return Ok(Self::Register {
                characteristics: Characteristics::parse(u32at(b, 4)?)?,
                can_burst: burst != 0,
                prefix,
            });
        }
        if kind == mt::TRANSPORT_ADD_ADDRESS {
            return Ok(Self::AddAddress {
                id: u32at(b, 4)?,
                validity: u64at(b, 8)?,
                network: u32at(b, 16)?,
                address: terminated(b.get(ADD_ADDRESS_PREFIX..).ok_or(Error::Truncated)?)?,
            });
        }
        if kind == mt::TRANSPORT_DEL_ADDRESS {
            fixed(b, 8)?;
            return Ok(Self::DeleteAddress(u32at(b, 4)?));
        }
        if kind == mt::TRANSPORT_QUEUE_SETUP {
            return Ok(Self::QueueSetup(
                Queue::parse(b)?,
                terminated(b.get(QUEUE_UPDATE_BYTES..).ok_or(Error::Truncated)?)?,
            ));
        }
        if kind == mt::TRANSPORT_QUEUE_UPDATE {
            fixed(b, QUEUE_UPDATE_BYTES)?;
            return Ok(Self::QueueUpdate(Queue::parse(b)?));
        }
        if kind == mt::TRANSPORT_QUEUE_TEARDOWN {
            fixed(b, QUEUE_DOWN_BYTES)?;
            return Ok(Self::QueueDown(u32at(b, 4)?, arr(b, 8)?));
        }
        if kind == mt::TRANSPORT_INCOMING_MSG {
            let flag = u32at(b, 4)?;
            if flag > 1 {
                return Err(Error::Malformed);
            }
            let message = b.get(INCOMING_PREFIX..).ok_or(Error::Truncated)?;
            Frame::decode(message)?;
            return Ok(Self::Incoming {
                flow_control: flag != 0,
                flow_id: arr(b, 8)?,
                validity: u64at(b, 16)?,
                peer: arr(b, 24)?,
                neighbour: arr(b, 56)?,
                message,
            });
        }
        if kind == mt::TRANSPORT_SEND_MSG_ACK {
            fixed(b, SEND_RESULT_BYTES)?;
            return Ok(Self::Sent {
                status: u32at(b, 4)? as i32,
                message_id: arr(b, 8)?,
                queue: u32at(b, 16)?,
                peer: arr(b, 20)?,
            });
        }
        if kind == mt::TRANSPORT_QUEUE_CREATE_OK || kind == mt::TRANSPORT_QUEUE_CREATE_FAIL {
            fixed(b, 8)?;
            return Ok(Self::Created(
                arr(b, 4)?,
                kind == mt::TRANSPORT_QUEUE_CREATE_OK,
            ));
        }
        if kind == mt::TRANSPORT_BURST_FINISHED {
            fixed(b, HEADER_LEN)?;
            return Ok(Self::BurstFinished);
        }
        if kind == mt::TRANSPORT_COMMUNICATOR_BACKCHANNEL {
            return backchannel::decode_request(frame.payload());
        }
        Err(Error::Unsupported)
    }
}
/// Official command to create a queue towards a peer at a communicator address.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct QueueCreate<'a> {
    header: MessageHeader,
    request_id: [u8; 4],
    peer: [u8; 32],
    address: &'a [u8],
}

impl<'a> QueueCreate<'a> {
    const PEER_OFFSET: usize = HEADER_LEN + size_of::<[u8; 4]>();
    const ADDRESS_OFFSET: usize = Self::PEER_OFFSET + size_of::<[u8; 32]>();

    /// Prepare a queue-create request to the supplied peer and address.
    /// Reject a NUL within the address or a frame larger than the wire size limit.
    pub fn new(request_id: [u8; 4], peer: [u8; 32], address: &'a [u8]) -> Result<Self, Error> {
        let n = total(Self::ADDRESS_OFFSET, size(address)?)?;
        Ok(Self {
            header: MessageHeader::from_total_size(mt::TRANSPORT_QUEUE_CREATE, n)?,
            request_id,
            peer,
            address,
        })
    }

    /// Decode an exact queue-create frame with a single terminating NUL.
    pub fn decode(input: &'a [u8]) -> Result<Self, Error> {
        Self::from_frame(Frame::decode(input)?)
    }

    /// Decode queue-create fields from an already checked, complete frame.
    pub fn from_frame(frame: Frame<'a>) -> Result<Self, Error> {
        let header = frame.header();
        if header.message_type() != mt::TRANSPORT_QUEUE_CREATE {
            return Err(Error::Unsupported);
        }
        let (request_id, rest) = frame
            .payload()
            .split_first_chunk()
            .ok_or(Error::Truncated)?;
        let (peer, address) = rest.split_first_chunk().ok_or(Error::Truncated)?;
        if address.is_empty() {
            return Err(Error::Truncated);
        }
        Ok(Self {
            header,
            request_id: *request_id,
            peer: *peer,
            address: terminated(address)?,
        })
    }

    /// Opaque request bytes echoed by the communicator in its result.
    #[must_use]
    pub const fn request_id(self) -> [u8; 4] {
        self.request_id
    }

    /// Destination peer value; this does not authenticate the connection.
    #[must_use]
    pub const fn peer(self) -> [u8; 32] {
        self.peer
    }

    /// Communicator address, excluding the terminating wire NUL.
    #[must_use]
    pub const fn address(self) -> &'a [u8] {
        self.address
    }

    /// Complete frame size, including the terminating wire NUL.
    #[must_use]
    pub const fn encoded_len(self) -> usize {
        self.header.size()
    }

    /// Encode the frame. Insufficient capacity leaves `output` unchanged.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        let n = self.encoded_len();
        let out = output.get_mut(..n).ok_or(Error::Capacity)?;
        self.header.encode(out)?;
        out[HEADER_LEN..Self::PEER_OFFSET].copy_from_slice(&self.request_id);
        out[Self::PEER_OFFSET..Self::ADDRESS_OFFSET].copy_from_slice(&self.peer);
        out[Self::ADDRESS_OFFSET..n - 1].copy_from_slice(self.address);
        out[n - 1] = 0;
        Ok(n)
    }
}

/// Official START_BURST1253 command. The destination and address are claims,
/// not authenticated reachability or ownership of a communicator socket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct StartBurst<'a> {
    /// Target public peer bytes.
    pub peer: [u8; 32],
    /// Original synchronization RTT in network-order microseconds on wire.
    pub rtt_micros: u64,
    /// Portless target address without the terminating wire NUL.
    pub address: &'a [u8],
}
impl<'a> StartBurst<'a> {
    const ADDRESS_OFFSET: usize = HEADER_LEN + size_of::<[u8; 32]>() + size_of::<u64>();

    /// Minimum command size, including the terminating wire NUL.
    pub const MIN_SIZE: usize = Self::ADDRESS_OFFSET + 1;

    /// Validate the exact command and its single terminal-NUL address field.
    /// Byte parsing grants neither burst capability nor source association.
    pub fn decode(input: &'a [u8]) -> Result<Self, Error> {
        Self::from_frame(Frame::decode(input)?)
    }

    /// Decode the command fields after validating the outer frame.
    pub fn from_frame(frame: Frame<'a>) -> Result<Self, Error> {
        if frame.header().message_type() != mt::TRANSPORT_START_BURST {
            return Err(Error::Unsupported);
        }
        let payload = frame.payload();
        Ok(Self {
            peer: arr(payload, 0)?,
            rtt_micros: u64at(payload, size_of::<[u8; 32]>())?,
            address: terminated(
                payload
                    .get(Self::ADDRESS_OFFSET - HEADER_LEN..)
                    .ok_or(Error::Truncated)?,
            )?,
        })
    }
    /// Complete bounded command length, including its final NUL. No caller
    /// output is changed when the address or complete frame cannot be encoded.
    pub fn encoded_len(self) -> Result<usize, Error> {
        total(Self::ADDRESS_OFFSET, size(self.address)?)
    }
    /// Encode the exact packed public command without a private request ID,
    /// acknowledgement, host-endian scalar or extra address prefix.
    pub fn encode(self, output: &mut [u8]) -> Result<usize, Error> {
        let n = self.encoded_len()?;
        let out = put(output, n, mt::TRANSPORT_START_BURST)?;
        let rtt_offset = HEADER_LEN + size_of::<[u8; 32]>();
        out[HEADER_LEN..rtt_offset].copy_from_slice(&self.peer);
        out[rtt_offset..Self::ADDRESS_OFFSET].copy_from_slice(&self.rtt_micros.to_be_bytes());
        put_string(&mut out[Self::ADDRESS_OFFSET..], self.address);
        Ok(n)
    }
}
/// Actual TRANSPORT callbacks/commands; no source epoch or private id is on wire.
#[derive(Clone, Copy, Eq, PartialEq)]
pub enum Response<'a> {
    /// Opaque create request id, destination and non-NUL address.
    Create([u8; 4], [u8; 32], &'a [u8]),
    /// Original numeric queue id, opaque message id, destination, complete frame.
    Send(u32, [u8; 8], [u8; 32], &'a [u8]),
    /// Actual service incoming-message callback id and sender claim; not remote delivery.
    Received([u8; 8], [u8; 32]),
    /// Optional original backchannel sender claim and one complete message.
    Backchannel([u8; 32], &'a [u8]),
    /// Optional burst target, RTT microseconds and address. Capability must be advertised.
    Burst([u8; 32], u64, &'a [u8]),
    /// Well-framed unregistered type, like the public MQ handler dispatcher.
    Unknown(u16),
}
impl<'a> Response<'a> {
    /// Validate exact complete input and preserve all callback correlation bytes.
    pub fn decode(b: &'a [u8]) -> Result<Self, Error> {
        Self::from_frame(Frame::decode(b)?)
    }

    /// Decode a service response from an already checked outer frame.
    pub fn from_frame(frame: Frame<'a>) -> Result<Self, Error> {
        let k = frame.header().message_type();
        if k == mt::TRANSPORT_QUEUE_CREATE {
            let request = QueueCreate::from_frame(frame)?;
            return Ok(Self::Create(
                request.request_id(),
                request.peer(),
                request.address(),
            ));
        }
        let payload = frame.payload();
        if k == mt::TRANSPORT_SEND_MSG {
            let message = payload
                .get(SEND_PREFIX - HEADER_LEN..)
                .ok_or(Error::Truncated)?;
            Frame::decode(message)?;
            return Ok(Self::Send(
                u32at(payload, 0)?,
                arr(payload, 4)?,
                arr(payload, 12)?,
                message,
            ));
        }
        if k == mt::TRANSPORT_INCOMING_MSG_ACK {
            let IncomingAck { flow_id, peer } = IncomingAck::from_payload(payload)?;
            return Ok(Self::Received(flow_id, peer));
        }
        if k == mt::TRANSPORT_COMMUNICATOR_BACKCHANNEL_INCOMING {
            let backchannel = BackchannelIncoming::from_frame(frame)?;
            Frame::decode(backchannel.message())?;
            return Ok(Self::Backchannel(backchannel.peer(), backchannel.message()));
        }
        if k == mt::TRANSPORT_START_BURST {
            let command = StartBurst::from_frame(frame)?;
            return Ok(Self::Burst(
                command.peer,
                command.rtt_micros,
                command.address,
            ));
        }
        Ok(Self::Unknown(k.value()))
    }
}

impl core::fmt::Debug for Request<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (kind, payload) = match self {
            Self::Register { prefix, .. } => ("Register", prefix.len()),
            Self::AddAddress { address, .. } => ("AddAddress", address.len()),
            Self::DeleteAddress(_) => ("DeleteAddress", 0),
            Self::QueueSetup(_, address) => ("QueueSetup", address.len()),
            Self::QueueUpdate(_) => ("QueueUpdate", 0),
            Self::QueueDown(..) => ("QueueDown", 0),
            Self::Incoming { message, .. } => ("Incoming", message.len()),
            Self::Sent { .. } => ("Sent", 0),
            Self::Created(..) => ("Created", 0),
            Self::Backchannel { message, .. } => ("Backchannel", message.len()),
            Self::BurstFinished => ("BurstFinished", 0),
        };
        f.debug_struct("CommunicatorRequest")
            .field("kind", &kind)
            .field("payload_bytes", &payload)
            .finish()
    }
}
impl core::fmt::Debug for Response<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        let (kind, payload) = match self {
            Self::Create(_, _, a) => ("Create", a.len()),
            Self::Send(_, _, _, m) => ("Send", m.len()),
            Self::Received(..) => ("Received", 0),
            Self::Backchannel(_, m) => ("Backchannel", m.len()),
            Self::Burst(_, _, a) => ("Burst", a.len()),
            Self::Unknown(_) => ("Unknown", 0),
        };
        f.debug_struct("CommunicatorResponse")
            .field("kind", &kind)
            .field("payload_bytes", &payload)
            .finish()
    }
}
