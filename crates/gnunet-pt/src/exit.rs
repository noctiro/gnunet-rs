//! Official DNS advertisement and DNS-over-CADET application frames.
#[cfg(feature = "discovery")]
pub use gnunet_block::dns::{
    ADVERTISEMENT_BYTES, Advertisement, BLOCK_TYPE, PURPOSE, SignedAdvertisement, discovery_key,
};
use gnunet_types::Error;
use gnunet_wire::official::{Frame, MessageType, message_type as mt, vpn::PeerMessage};

#[cfg(test)]
mod tests;

pub use gnunet_wire::official::vpn::DNS_PORT_LABEL as PORT;
/// Official CADET service port for DNS tunnels.
#[cfg(feature = "discovery")]
#[must_use]
pub fn port_hash() -> [u8; 64] {
    gnunet_hash::hash512(PORT)
}

/// Encode one real DNS query as the official VPN_DNS_TO_INTERNET application
/// message. Size/type header is GNUnet BE16; the DNS body is unchanged.
pub fn encode_query(dns: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    PeerMessage::Dns {
        reply: false,
        packet: dns,
    }
    .encode(out)
}

/// Borrow the DNS datagram from one complete VPN_DNS_TO_INTERNET frame.
/// Query validation is the resolver owner's responsibility.
pub fn decode_query(input: &[u8]) -> Result<&[u8], Error> {
    decode_dns(input, mt::VPN_DNS_TO_INTERNET)
}

/// Encode an original DNS reply as VPN_DNS_FROM_INTERNET. The producer must
/// correlate the reply and restore the client's transaction ID beforehand.
pub fn encode_response(dns: &[u8], out: &mut [u8]) -> Result<usize, Error> {
    PeerMessage::Dns {
        reply: true,
        packet: dns,
    }
    .encode(out)
}

/// Borrow an exact DNS reply from one application frame. Full DNS validation and
/// original-channel/ID/question correlation remain the room-independent PT core.
pub fn decode_response(input: &[u8]) -> Result<&[u8], Error> {
    decode_dns(input, mt::VPN_DNS_FROM_INTERNET)
}

fn decode_dns(input: &[u8], kind: MessageType) -> Result<&[u8], Error> {
    let frame = Frame::decode(input)?;
    if frame.header().message_type() != kind {
        return Err(Error::Unsupported);
    }
    let dns = frame.payload();
    if dns.len() < gnunet_dns::HEADER_LEN {
        return Err(Error::Truncated);
    }
    Ok(dns)
}
