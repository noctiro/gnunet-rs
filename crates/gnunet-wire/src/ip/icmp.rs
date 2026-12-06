//! ICMP echo identifiers and bounded quotes of original IP packets.
use super::{
    Address, Family, ICMP, ICMPV6, TCP, UDP, array, ipv6_transport, packet::ip_header, short,
};
use gnunet_types::Error;

/// Extract the identifier of an ICMP echo request or reply. The sequence
/// number and other wire fields are independent of the identifier.
#[must_use]
pub fn echo_id(family: Family, header: &[u8; 8]) -> Option<u16> {
    match (family, header[0]) {
        (Family::V4, 0 | 8) | (Family::V6, 128 | 129) => {
            Some(u16::from_be_bytes([header[4], header[5]]))
        }
        _ => None,
    }
}

/// Build the IP header and first eight transport bytes for an ICMP quote.
/// When ports are present, they describe the original TCP or UDP segment.
pub fn quote(
    source: Address,
    destination: Address,
    protocol: u8,
    ports: Option<(u16, u16)>,
    out: &mut [u8],
) -> Result<usize, Error> {
    if source.family() != destination.family() {
        return Err(Error::InvalidInput);
    }
    if !matches!(protocol, TCP | UDP | ICMP | ICMPV6) {
        return Err(Error::Unsupported);
    }
    if ports.is_some() && !matches!(protocol, TCP | UDP) {
        return Err(Error::InvalidInput);
    }
    if (protocol == ICMP && source.family() != Family::V4)
        || (protocol == ICMPV6 && source.family() != Family::V6)
    {
        return Err(Error::InvalidInput);
    }
    let h = match source.family() {
        Family::V4 => 20,
        Family::V6 => 40,
    };
    if out.len() < h + 8 {
        return Err(Error::Capacity);
    }
    let h = ip_header(source, destination, protocol, 8, out)?;
    out[h..h + 8].fill(0);
    if let Some((a, b)) = ports {
        out[h..h + 2].copy_from_slice(&a.to_be_bytes());
        out[h + 2..h + 4].copy_from_slice(&b.to_be_bytes())
    }
    if protocol == UDP {
        out[h + 4..h + 6].copy_from_slice(&8u16.to_be_bytes())
    }
    Ok(h + 8)
}
/// Bounded tuple from a quoted IP header plus at least eight transport bytes.
/// Its IP total length may describe the longer original datagram, so it must not
/// use Packet::parse's whole-packet/complete-TCP requirement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Quoted {
    /// Original quoted source.
    pub source: Address,
    /// Original quoted destination.
    pub destination: Address,
    /// Original transport protocol.
    pub protocol: u8,
    /// Original source port, zero for ICMP.
    pub source_port: u16,
    /// Original destination port, zero for ICMP.
    pub destination_port: u16,
}
impl Quoted {
    /// Extract a quoted tuple without requiring a full original packet/checksum.
    pub fn parse(b: &[u8]) -> Result<Self, Error> {
        Self::parse_with_echo_id(b).map(|(tuple, _)| tuple)
    }

    /// Extract the tuple and the identifier in an actual quoted ICMP echo
    /// header. For TCP, UDP, and quoted non-echo ICMP, the identifier is absent.
    pub fn parse_with_echo_id(b: &[u8]) -> Result<(Self, Option<u16>), Error> {
        let (source, destination, protocol, h) = match b.first().ok_or(Error::Truncated)? >> 4 {
            4 => {
                if b.len() < 20 {
                    return Err(Error::Truncated);
                }
                let h = usize::from(b[0] & 15) * 4;
                if h < 20 || short(b, 6)? & 0x3fff != 0 {
                    return Err(Error::Unsupported);
                }
                (
                    Address::V4(array(b, 12)?),
                    Address::V4(array(b, 16)?),
                    b[9],
                    h,
                )
            }
            6 => {
                if b.len() < 40 {
                    return Err(Error::Truncated);
                }
                (
                    Address::V6(array(b, 8)?),
                    Address::V6(array(b, 24)?),
                    b[6],
                    40,
                )
            }
            _ => return Err(Error::Malformed),
        };
        let (protocol, h) = match source.family() {
            Family::V4 => (protocol, h),
            Family::V6 => ipv6_transport(b, protocol, h)?,
        };
        let declared = match source.family() {
            Family::V4 => usize::from(short(b, 2)?),
            Family::V6 => 40 + usize::from(short(b, 4)?),
        };
        if declared < h + 8 {
            return Err(Error::Malformed);
        }
        let prefix = array::<8>(b, h)?;
        let (a, z, echo) = match protocol {
            TCP | UDP => (short(&prefix, 0)?, short(&prefix, 2)?, None),
            ICMP if source.family() == Family::V4 => (0, 0, echo_id(Family::V4, &prefix)),
            ICMPV6 if source.family() == Family::V6 => (0, 0, echo_id(Family::V6, &prefix)),
            _ => return Err(Error::Unsupported),
        };
        Ok((
            Self {
                source,
                destination,
                protocol,
                source_port: a,
                destination_port: z,
            },
            echo,
        ))
    }
}

/// Original quoted source, destination, IP protocol and optional transport ports.
pub type QuotedTuple = (Address, Address, u8, Option<(u16, u16)>);

/// Tuple from an actual bounded ICMP quote; IPv4/IPv6 original total length may
/// exceed retained quoted bytes. No checksum/authentication proof is fabricated.
pub fn quoted_tuple(bytes: &[u8]) -> Result<QuotedTuple, Error> {
    let q = Quoted::parse(bytes)?;
    let ports = matches!(q.protocol, TCP | UDP).then_some((q.source_port, q.destination_port));
    Ok((q.source, q.destination, q.protocol, ports))
}
