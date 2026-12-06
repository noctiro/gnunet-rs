//! Exact public UDP communicator TRANSPORT IPC fields, without callback authority.
//! Numeric ids stay original wire bytes. Parsing/encoding alone admits no send,
//! native completion, replay commit, cryptographic ACK or current identity.
use gnunet_types::Error;
use gnunet_udp_communicator_core::{PeerId, wire::Ack};
use gnunet_wire::official::{
    Frame,
    communicator::{
        BackchannelIncoming, BackchannelRequest, Characteristics, INCOMING_PREFIX, IncomingHeader,
        Queue as WireQueue, Request, Response, StartBurst,
    },
    message_type as mt,
};
use std::{fmt, io::Write as _, net::SocketAddr};

mod receive;
mod send_result;
pub(crate) use receive::ReceiveFrames;
pub(crate) use send_result::{SendResult, SendResults};

/// Fixed UDP communicator prefix; no private negotiation or URI envelope.
pub const PREFIX: &[u8] = b"udp";
const ADDRESS_PREFIX: &str = "udp-";
pub(crate) use gnunet_wire::official::communicator::{
    QUEUE_DOWN_BYTES, QUEUE_SETUP_OVERHEAD, QUEUE_UPDATE_BYTES, SEND_RESULT_BYTES,
};
pub(crate) const ACK_NOTIFY_BYTES: usize =
    BackchannelRequest::OVERHEAD + Ack::WIRE_BYTES + PREFIX.len();
// The official UDP communicator advertises one hour for the source address.
const INCOMING_ADDRESS_VALIDITY_MICROS: u64 = 60 * 60 * 1_000_000;
/// Actual service-to-communicator input. Every field remains unauthenticated
/// local request data until matched to the original live MQ/queue owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event<'a> {
    /// Original queue creation request and exact numeric address string.
    Create {
        /// Original opaque four-byte request id.
        request: [u8; 4],
        /// Requested remote public peer.
        peer: PeerId,
        /// Complete NUL-free numeric address string.
        address: &'a [u8],
    },
    /// Original local send attempt; its MID is never native/delivery authority.
    Send {
        /// Original local queue id.
        qid: u32,
        /// Original opaque eight-byte send id.
        mid: [u8; 8],
        /// Actual request's destination identity.
        peer: PeerId,
        /// Exactly one complete ordinary GNUnet frame.
        message: &'a [u8],
    },
    /// Official callback message; UDP emits incoming without flow control.
    IncomingCompleted {
        /// Original opaque incoming flow token.
        flow: [u8; 8],
        /// Original incoming remote identity.
        peer: PeerId,
    },
    /// Complete official1220 envelope containing exact ACK72. The actual IPC
    /// owner must match the peer and original master CMAC before accepting credit.
    Backchannel {
        /// Authenticated transport-level peer named by this original MQ.
        peer: PeerId,
        /// Exact official ACK, before any original-owner key matching.
        ack: Ack,
    },
    /// Registered burst instruction. An implementation must advertise support
    /// explicitly before using this command as a native/NAT work request.
    Burst {
        /// Actual burst target identity.
        peer: PeerId,
        /// Requested RTT estimate in microseconds.
        rtt_us: u64,
        /// Complete NUL-free numeric address string.
        address: &'a [u8],
    },
    /// Well-framed unregistered MQ message, with no implicit success.
    Unknown(u16),
}
impl<'a> Event<'a> {
    /// Validate complete registered extents before borrowing any payload.
    pub fn decode(input: &'a [u8]) -> Result<Self, Error> {
        let frame = Frame::decode(input)?;
        match frame.header().message_type() {
            mt::TRANSPORT_COMMUNICATOR_BACKCHANNEL_INCOMING => {
                // UDP checks its exact ACK shape and reserved field itself.
                let command = BackchannelIncoming::from_frame(frame)?;
                if command.reserved() != [0; 4] {
                    return Err(Error::Malformed);
                }
                return Ok(Self::Backchannel {
                    peer: command.peer(),
                    ack: Ack::decode_backchannel(command.message())?,
                });
            }
            mt::TRANSPORT_START_BURST if input.len() < StartBurst::MIN_SIZE => {
                return Err(Error::Truncated);
            }
            _ => {}
        }
        match Response::from_frame(frame)? {
            Response::Create(request, peer, address) => {
                core::str::from_utf8(address).map_err(|_| Error::Malformed)?;
                Ok(Self::Create {
                    request,
                    peer,
                    address,
                })
            }
            Response::Send(qid, mid, peer, message) => Ok(Self::Send {
                qid,
                mid,
                peer,
                message,
            }),
            Response::Received(flow, peer) => Ok(Self::IncomingCompleted { flow, peer }),
            Response::Burst(peer, rtt_us, address) => {
                core::str::from_utf8(address).map_err(|_| Error::Malformed)?;
                Ok(Self::Burst {
                    peer,
                    rtt_us,
                    address,
                })
            }
            Response::Unknown(kind) => Ok(Self::Unknown(kind)),
            Response::Backchannel(..) => Err(Error::Malformed),
        }
    }
}
/// Register actual Unreliable2 delivery and the explicit burst capability.
pub fn register(can_burst: bool, out: &mut [u8]) -> Result<usize, Error> {
    Request::Register {
        characteristics: Characteristics::Unreliable,
        can_burst,
        prefix: PREFIX,
    }
    .encode(out)
}
/// Actual completion of an admitted original burst scan. This four-byte local
/// callback has no request ID and conveys neither authentication nor delivery.
pub fn burst_finished(out: &mut [u8]) -> Result<usize, Error> {
    Request::BurstFinished.encode(out)
}
/// Public queue attributes. Length is initial SETUP credit or additive UPDATE
/// credit; native send completion never replenishes it.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Queue {
    /// Original local qid, never reused within its physical MQ.
    pub id: u32,
    /// Remote destination key.
    pub peer: PeerId,
    /// Source network classifier's public enum value.
    pub network: u32,
    /// Actual per-message application MTU, excluding UDP crypto overhead.
    pub mtu: u32,
    /// Initial/additive packet credit; u64MAX is explicitly unlimited.
    pub length: u64,
    /// Relative queue scheduling priority.
    pub priority: u32,
}
impl Queue {
    fn outbound(self) -> WireQueue {
        WireQueue {
            id: self.id,
            peer: self.peer,
            network: self.network,
            mtu: self.mtu,
            length: self.length,
            priority: self.priority,
            status: 0,
        }
    }
    /// Advertise the exact original outbound queue/address and initial grant.
    pub fn setup(self, address: &[u8], out: &mut [u8]) -> Result<usize, Error> {
        core::str::from_utf8(address).map_err(|_| Error::InvalidInput)?;
        encode_address(Request::QueueSetup(self.outbound(), address), out)
    }
    /// Add only a matched peer/CMAC ACK's actual positive delta. This encoder
    /// grants no authority to erase or refund previously consumed sequences.
    pub fn update(self, out: &mut [u8]) -> Result<usize, Error> {
        Request::QueueUpdate(self.outbound()).encode(out)
    }
    /// Teardown the original qid and peer on its original physical MQ.
    pub fn down(self, out: &mut [u8]) -> Result<usize, Error> {
        Request::QueueDown(self.id, self.peer).encode(out)
    }
}
/// Reply to the actual CREATE request. Success means numeric/native admission,
/// never authentication, established delivery or a remote queue acknowledgement.
pub fn created(request: [u8; 4], accepted: bool, out: &mut [u8]) -> Result<usize, Error> {
    Request::Created(request, accepted).encode(out)
}
/// Retire only the original local send attempt after its actual outcome. A
/// successful local atomic UDP syscall is not reliable remote delivery.
pub fn sent(
    qid: u32,
    mid: [u8; 8],
    peer: PeerId,
    success: bool,
    out: &mut [u8],
) -> Result<usize, Error> {
    Request::Sent {
        message_id: mid,
        queue: qid,
        peer,
        status: if success { 1 } else { -1 },
    }
    .encode(out)
}

/// Pass exactly one authenticated network frame without incoming flow-control
/// acknowledgement, matching UDP's actual no-backpressure service contract.
pub fn incoming(peer: PeerId, message: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    Frame::decode(message)?;
    let (prefix, size) = incoming_header(peer, message.len())?;
    let (header, body) = out
        .get_mut(..size)
        .ok_or(Error::Capacity)?
        .split_at_mut(prefix.len());
    header.copy_from_slice(&prefix);
    body.copy_from_slice(message);
    Ok(size)
}

fn incoming_header(
    peer: PeerId,
    message_bytes: usize,
) -> Result<([u8; INCOMING_PREFIX], usize), Error> {
    IncomingHeader {
        flow_control: false,
        flow_id: [0; 8],
        validity: INCOMING_ADDRESS_VALIDITY_MICROS,
        peer,
        neighbour: [0; 32],
    }
    .encode(message_bytes)
}
/// Notify the actual transport1212 backchannel, with its reserved4 and peer32,
/// exact ACK72 then terminated UDP prefix. There is no direct clear UDP ACK.
pub fn notify(peer: PeerId, ack: Ack, out: &mut [u8]) -> Result<usize, Error> {
    let (size, message) = BackchannelRequest::new(peer, Ack::WIRE_BYTES, PREFIX)?.prepare(out)?;
    ack.encode(message)?;
    Ok(size)
}
/// Publish a caller-owned actual NAT/interface address; no address validation or
/// NAT discovery is inferred by this encoder.
pub fn address_add(
    id: u32,
    address: &[u8],
    network: u32,
    validity: u64,
    out: &mut [u8],
) -> Result<usize, Error> {
    core::str::from_utf8(address).map_err(|_| Error::InvalidInput)?;
    encode_address(
        Request::AddAddress {
            id,
            validity,
            network,
            address,
        },
        out,
    )
}
/// Withdraw only the original published local address identifier.
pub fn address_remove(id: u32, out: &mut [u8]) -> Result<usize, Error> {
    Request::DeleteAddress(id).encode(out)
}

fn encode_address(request: Request<'_>, out: &mut [u8]) -> Result<usize, Error> {
    // A slice length plus either fixed address prefix cannot overflow usize.
    request.encode(out).map_err(|error| match error {
        Error::Overflow => Error::TooLarge,
        other => other,
    })
}
/// Format an official numeric UDP label. Native IPv6 scopes stay on the socket address.
#[must_use]
pub fn address(endpoint: SocketAddr) -> String {
    NumericAddress(endpoint).to_string()
}

struct NumericAddress(SocketAddr);

impl fmt::Display for NumericAddress {
    fn fmt(&self, output: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            output,
            "{ADDRESS_PREFIX}{}",
            crate::address::unscoped(self.0)
        )
    }
}

// Brackets, eight IPv6 groups and separators, port with ':', and the prefix.
const ADDRESS_TEXT_BYTES: usize = 2 + 39 + 6 + ADDRESS_PREFIX.len();

/// Stack-backed encoding for numeric addresses used by TRANSPORT IPC.
pub(crate) struct AddressText {
    bytes: [u8; ADDRESS_TEXT_BYTES],
    len: usize,
}

impl AddressText {
    pub(crate) fn new(endpoint: SocketAddr) -> Result<Self, Error> {
        let mut bytes = [0; ADDRESS_TEXT_BYTES];
        let mut tail = &mut bytes[..];
        write!(tail, "{}", NumericAddress(endpoint)).map_err(|_| Error::Capacity)?;
        let len = ADDRESS_TEXT_BYTES - tail.len();
        Ok(Self { bytes, len })
    }

    pub(crate) fn bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    pub(crate) fn queue_setup_size(&self) -> usize {
        QUEUE_SETUP_OVERHEAD + self.len
    }

    pub(crate) fn add_size(&self) -> Result<usize, Error> {
        Request::add_address_len(self.bytes())
    }
}
/// Parse a complete official numeric IPv4/IPv6 endpoint. No DNS resolution,
/// private fallback, NAT reachability or peer identity is inferred.
pub fn parse_address(bytes: &[u8]) -> Result<SocketAddr, Error> {
    let text = core::str::from_utf8(bytes).map_err(|_| Error::InvalidInput)?;
    let label = text
        .strip_prefix(ADDRESS_PREFIX)
        .ok_or(Error::Unsupported)?;
    if label.contains('%') {
        return Err(Error::InvalidInput);
    }
    label.parse().map_err(|_| Error::InvalidInput)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddrV6};

    #[test]
    fn queue_address_retains_longest_ipv6_label_without_native_scope() -> Result<(), Error> {
        let endpoint = SocketAddrV6::new(Ipv6Addr::from([u16::MAX; 8]), u16::MAX, 0, u32::MAX);
        let encoded = AddressText::new(endpoint.into())?;
        if encoded.bytes() != b"udp-[ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff]:65535" {
            return Err(Error::Malformed);
        }
        Ok(())
    }
}
