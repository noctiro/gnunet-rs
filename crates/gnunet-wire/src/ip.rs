//! Raw IPv4 and IPv6 codecs for native packet sources and forwarding engines.
//!
//! Parsing borrows packet storage and checks structure separately from checksums.
//! The format has no platform AF numbers or interface zones; the native source
//! retains any scope needed for replies.
mod icmp;
mod packet;

pub use icmp::{Quoted, QuotedTuple, echo_id, quote, quoted_tuple};
pub use packet::{Packet, build, build_parts, checksum, rewrite};

use gnunet_types::Error;

/// Internet address family independent of a host's AF_* integer assignments.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// Complete IP address without a synthetic wire tag.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Ord, PartialOrd)]
pub enum Address {
    /// Four network-order address bytes.
    V4([u8; 4]),
    /// Sixteen network-order address bytes.
    V6([u8; 16]),
}
impl Address {
    /// Address family.
    #[must_use]
    pub const fn family(self) -> Family {
        match self {
            Self::V4(_) => Family::V4,
            Self::V6(_) => Family::V6,
        }
    }
    /// Exact address byte count.
    #[must_use]
    pub const fn len(self) -> usize {
        match self {
            Self::V4(_) => 4,
            Self::V6(_) => 16,
        }
    }
    /// Addresses are never empty.
    #[must_use]
    pub const fn is_empty(self) -> bool {
        false
    }
    /// Borrow original network-order address bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        match self {
            Self::V4(v) => v,
            Self::V6(v) => v,
        }
    }
}

/// ICMPv4 protocol number.
pub const ICMP: u8 = 1;
/// TCP protocol number.
pub const TCP: u8 = 6;
/// UDP protocol number.
pub const UDP: u8 = 17;
/// Size of a complete UDP header without its datagram body.
pub const UDP_HEADER_LEN: usize = 8;
/// ICMPv6 next-header number.
pub const ICMPV6: u8 = 58;

fn short(b: &[u8], at: usize) -> Result<u16, Error> {
    Ok(u16::from_be_bytes(array(b, at)?))
}
fn array<const N: usize>(b: &[u8], at: usize) -> Result<[u8; N], Error> {
    b.get(at..at.checked_add(N).ok_or(Error::Overflow)?)
        .ok_or(Error::Truncated)?
        .try_into()
        .map_err(|_| Error::Truncated)
}

// Full packets and quoted prefixes use the same extension-header traversal.
fn ipv6_transport(b: &[u8], mut protocol: u8, mut offset: usize) -> Result<(u8, usize), Error> {
    let mut extensions = 0;
    while matches!(protocol, 0 | 43 | 60) {
        if extensions >= 8 {
            return Err(Error::TooLarge);
        }
        let h = b.get(offset..).ok_or(Error::Truncated)?;
        if h.len() < 8 {
            return Err(Error::Truncated);
        }
        if protocol == 43 && h[3] != 0 {
            return Err(Error::Unsupported);
        }
        let size = (usize::from(h[1]) + 1) * 8;
        if size > h.len() {
            return Err(Error::Truncated);
        }
        protocol = h[0];
        offset += size;
        extensions += 1;
    }
    Ok((protocol, offset))
}

#[cfg(test)]
mod tests;
