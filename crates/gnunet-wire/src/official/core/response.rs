//! Prepared CORE responses with borrowed traffic bodies.

use super::{
    ClassOrder, Direction, MONITOR_LEN, PEER_CLASS_LEN, PEER_LEN, PeerClass, PeerId, Response,
    TRAFFIC_PREFIX, Traffic,
};
use crate::official::{Frame, HEADER_LEN, MessageHeader, MessageType, message_type as mt};
use gnunet_types::Error;

/// Checked response bytes split into a fixed prefix and a borrowed payload.
pub struct EncodedResponse<'a> {
    prefix: [u8; MONITOR_LEN],
    used: usize,
    payload: &'a [u8],
}

impl<'a> EncodedResponse<'a> {
    fn new(kind: MessageType, used: usize, payload: &'a [u8]) -> Result<Self, Error> {
        let size = used.checked_add(payload.len()).ok_or(Error::Overflow)?;
        let header = MessageHeader::from_total_size(kind, size)?;
        let mut prefix = [0; MONITOR_LEN];
        header.encode(prefix.get_mut(..used).ok_or(Error::Capacity)?)?;
        Ok(Self {
            prefix,
            used,
            payload,
        })
    }

    /// Prepare a full notification from an already validated inner frame.
    pub fn full_traffic(
        direction: Direction,
        peer: PeerId,
        message: Frame<'a>,
    ) -> Result<Self, Error> {
        Self::traffic(direction, peer, message.header(), message.payload())
    }

    /// Prepare the outer prefix for one already validated complete message.
    pub fn full_traffic_prefix(
        direction: Direction,
        peer: PeerId,
        header: MessageHeader,
    ) -> Result<[u8; TRAFFIC_PREFIX], Error> {
        Self::traffic_prefix(direction, peer, header.size())
    }

    /// Prepare a header preview, preserving the advertised full size.
    pub fn header_traffic(
        direction: Direction,
        peer: PeerId,
        header: MessageHeader,
    ) -> Result<Self, Error> {
        Self::traffic(direction, peer, header, &[])
    }

    fn traffic(
        direction: Direction,
        peer: PeerId,
        inner: MessageHeader,
        payload: &'a [u8],
    ) -> Result<Self, Error> {
        let used = TRAFFIC_PREFIX + HEADER_LEN;
        let mut prefix = [0; MONITOR_LEN];
        let outer = Self::traffic_prefix(direction, peer, HEADER_LEN + payload.len())?;
        prefix[..TRAFFIC_PREFIX].copy_from_slice(&outer);
        inner.encode(&mut prefix[TRAFFIC_PREFIX..used])?;
        Ok(Self {
            prefix,
            used,
            payload,
        })
    }

    fn traffic_prefix(
        direction: Direction,
        peer: PeerId,
        inner_bytes: usize,
    ) -> Result<[u8; TRAFFIC_PREFIX], Error> {
        let kind = match direction {
            Direction::Inbound => mt::CORE_NOTIFY_INBOUND,
            Direction::Outbound => mt::CORE_NOTIFY_OUTBOUND,
        };
        let mut prefix = [0; TRAFFIC_PREFIX];
        MessageHeader::from_total_size(kind, TRAFFIC_PREFIX + inner_bytes)?.encode(&mut prefix)?;
        prefix[HEADER_LEN..].copy_from_slice(&peer.0);
        Ok(prefix)
    }

    fn peer_class(
        kind: MessageType,
        peer: PeerId,
        class: PeerClass,
        order: ClassOrder,
    ) -> Result<Self, Error> {
        let mut response = Self::new(kind, PEER_CLASS_LEN, &[])?;
        response.prefix[8..40].copy_from_slice(&peer.0);
        response.prefix[40..44].copy_from_slice(&order.encode(class));
        Ok(response)
    }

    /// Complete wire size, including the outer message header.
    #[must_use]
    pub const fn encoded_len(&self) -> usize {
        self.used + self.payload.len()
    }

    /// Wire bytes in order. The suffix is empty for fixed responses and previews.
    #[must_use]
    pub fn parts(&self) -> (&[u8], &[u8]) {
        (&self.prefix[..self.used], self.payload)
    }

    /// Copy both parts into an output buffer. A short buffer is left unchanged.
    pub fn encode(&self, output: &mut [u8]) -> Result<usize, Error> {
        let size = self.encoded_len();
        let bytes = output.get_mut(..size).ok_or(Error::Capacity)?;
        let (prefix, payload) = self.parts();
        let (head, tail) = bytes.split_at_mut(prefix.len());
        head.copy_from_slice(prefix);
        tail.copy_from_slice(payload);
        Ok(size)
    }
}

impl<'a> Response<'a> {
    /// Prepare exact current service bytes without copying a full traffic payload.
    pub fn prepare(self, order: ClassOrder) -> Result<EncodedResponse<'a>, Error> {
        match self {
            Self::InitReply { identity, class } => {
                EncodedResponse::peer_class(mt::CORE_INIT_REPLY, identity, class, order)
            }
            Self::Connected { peer, class } => {
                EncodedResponse::peer_class(mt::CORE_NOTIFY_CONNECT, peer, class, order)
            }
            Self::Disconnected(peer) => {
                let mut response = EncodedResponse::new(mt::CORE_NOTIFY_DISCONNECT, PEER_LEN, &[])?;
                response.prefix[8..40].copy_from_slice(&peer.0);
                Ok(response)
            }
            Self::Traffic {
                direction,
                peer,
                traffic,
            } => match traffic {
                Traffic::Full(message) => {
                    EncodedResponse::full_traffic(direction, peer, Frame::decode(message)?)
                }
                Traffic::Header(header) => EncodedResponse::header_traffic(direction, peer, header),
            },
            Self::SendReady {
                peer,
                request_id,
                size,
            } => {
                if size != 0 && usize::from(size) < HEADER_LEN {
                    return Err(Error::InvalidInput);
                }
                let mut response = EncodedResponse::new(mt::CORE_SEND_READY, PEER_LEN, &[])?;
                response.prefix[4..6].copy_from_slice(&size.to_be_bytes());
                response.prefix[6..8].copy_from_slice(&request_id.to_be_bytes());
                response.prefix[8..40].copy_from_slice(&peer.0);
                Ok(response)
            }
            Self::Monitor {
                state,
                peer,
                timeout,
            } => {
                let mut response = EncodedResponse::new(mt::CORE_MONITOR_NOTIFY, MONITOR_LEN, &[])?;
                response.prefix[4..8].copy_from_slice(&state.0.to_be_bytes());
                response.prefix[8..40].copy_from_slice(&peer.0);
                response.prefix[40..48].copy_from_slice(&timeout.to_be_bytes());
                Ok(response)
            }
        }
    }

    /// Encode exact current service bytes with the given class ABI profile.
    pub fn encode(self, output: &mut [u8], order: ClassOrder) -> Result<usize, Error> {
        self.prepare(order)?.encode(output)
    }
}
