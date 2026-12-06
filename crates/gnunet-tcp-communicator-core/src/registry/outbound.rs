//! The checked destination and its original communicator address spelling.
use super::{Address, State};
use core::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use gnunet_types::Error;

/// The native operation selected by an official TCP communicator address.
#[derive(Clone, Copy, Debug)]
pub enum OutboundAddress<'a> {
    /// A unicast IPv4 or IPv6 destination with a nonzero port.
    Direct(DirectAddress<'a>),
    /// A unicast IPv4 port-zero hint requiring NAT reversal.
    Reverse(ReversalAddress<'a>),
}

impl<'a> OutboundAddress<'a> {
    /// Parse once and retain the original spelling used by the registry.
    /// Refuse wildcard, multicast and limited broadcast targets before
    /// choosing direct connect or IPv4 port-zero reversal.
    pub fn parse(raw: &'a [u8]) -> Result<Self, Error> {
        let address = Address::parse(raw)?;
        let socket = address.socket();
        // Recognize mapped aliases when checking the IP. The socket retains its
        // original family so the native connect and DISABLE_V6 keep their semantics.
        let ip = socket.ip().to_canonical();
        if ip.is_unspecified()
            || ip.is_multicast()
            || matches!(ip, IpAddr::V4(ip) if ip.is_broadcast())
        {
            return Err(Error::InvalidInput);
        }
        match socket {
            // The official TCP CREATE uses IPv4 port zero to request NAT reversal.
            // An IPv6 port of zero does not select any operation in that protocol.
            SocketAddr::V4(remote) if remote.port() == 0 => Ok(Self::Reverse(ReversalAddress {
                raw,
                remote: *remote.ip(),
            })),
            SocketAddr::V6(remote) if remote.port() == 0 => Err(Error::InvalidInput),
            SocketAddr::V4(_) | SocketAddr::V6(_) => {
                Ok(Self::Direct(DirectAddress { raw, address }))
            }
        }
    }

    pub(super) fn parts(self) -> (&'a [u8], Address, State) {
        match self {
            Self::Direct(direct) => (direct.raw, direct.address, State::Connect),
            Self::Reverse(reverse) => (
                reverse.raw,
                Address(SocketAddrV4::new(reverse.remote, 0).into()),
                State::ReversalPlanned,
            ),
        }
    }
}

/// A checked outbound TCP destination paired with its original wire spelling.
#[derive(Clone, Copy, Debug)]
pub struct DirectAddress<'a> {
    raw: &'a [u8],
    address: Address,
}

impl<'a> DirectAddress<'a> {
    /// Parse a direct destination; port-zero reversal is a separate operation.
    pub fn parse(raw: &'a [u8]) -> Result<Self, Error> {
        match OutboundAddress::parse(raw)? {
            OutboundAddress::Direct(address) => Ok(address),
            OutboundAddress::Reverse(_) => Err(Error::InvalidInput),
        }
    }

    /// Numeric wire endpoint. The host must select a local zone for a
    /// link-local IPv6 destination before connecting.
    pub const fn socket(self) -> SocketAddr {
        self.address.socket()
    }

    /// Exact original communicator address bytes.
    pub const fn as_bytes(self) -> &'a [u8] {
        self.raw
    }
}

/// An official IPv4 NAT reversal target and its original wire spelling.
#[derive(Clone, Copy, Debug)]
pub struct ReversalAddress<'a> {
    raw: &'a [u8],
    remote: Ipv4Addr,
}

impl<'a> ReversalAddress<'a> {
    /// Parse an IPv4 port-zero hint; ordinary direct addresses are rejected.
    pub fn parse(raw: &'a [u8]) -> Result<Self, Error> {
        match OutboundAddress::parse(raw)? {
            OutboundAddress::Reverse(address) => Ok(address),
            OutboundAddress::Direct(_) => Err(Error::InvalidInput),
        }
    }

    /// The original IPv4 destination for NAT reversal.
    pub const fn remote(self) -> Ipv4Addr {
        self.remote
    }
}
