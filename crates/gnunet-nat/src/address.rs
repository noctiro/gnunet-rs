//! Portable Internet socket addresses and NAT advertisement policy.
mod policy;

use core::net::{Ipv4Addr, SocketAddr, SocketAddrV6};
use gnunet_types::Error;
use gnunet_wire::official::nat::{Address, AddressClass};
pub use policy::{AddressPolicy, Advertised};
/// Allocation-free Internet socket address; no native padding or platform ABI.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum SocketAddress {
    /// IPv4 endpoint.
    V4 {
        /// Network address.
        ip: [u8; 4],
        /// Host-order port.
        port: u16,
    },
    /// IPv6 endpoint preserving scope/flow.
    V6 {
        /// Network address.
        ip: [u8; 16],
        /// Host-order port.
        port: u16,
        /// Native scope index.
        scope: u32,
        /// Original flow value.
        flow: u32,
    },
}
impl From<SocketAddr> for SocketAddress {
    fn from(address: SocketAddr) -> Self {
        match address {
            SocketAddr::V4(a) => Self::V4 {
                ip: a.ip().octets(),
                port: a.port(),
            },
            SocketAddr::V6(a) => Self::V6 {
                ip: a.ip().octets(),
                port: a.port(),
                scope: a.scope_id(),
                flow: a.flowinfo(),
            },
        }
    }
}

impl From<SocketAddress> for SocketAddr {
    fn from(address: SocketAddress) -> Self {
        match address {
            SocketAddress::V4 { ip, port } => (ip, port).into(),
            SocketAddress::V6 {
                ip,
                port,
                scope,
                flow,
            } => SocketAddrV6::new(ip.into(), port, flow, scope).into(),
        }
    }
}

impl SocketAddress {
    /// Convert a validated native view, rejecting Unix for Internet operations.
    pub fn from_wire(a: Address<'_>) -> Result<Self, Error> {
        match a {
            Address::V4 { ip, port } => Ok(Self::V4 { ip, port }),
            Address::V6 {
                ip,
                port,
                scope,
                flow,
            } => Ok(Self::V6 {
                ip,
                port,
                scope,
                flow,
            }),
            Address::Unix(_) => Err(Error::Unsupported),
        }
    }
    /// Portable wire fields, canonicalized by an explicit native ABI encoder.
    pub const fn wire(self) -> Address<'static> {
        match self {
            Self::V4 { ip, port } => Address::V4 { ip, port },
            Self::V6 {
                ip,
                port,
                scope,
                flow,
            } => Address::V6 {
                ip,
                port,
                scope,
                flow,
            },
        }
    }
    /// Host-order port.
    pub const fn port(self) -> u16 {
        match self {
            Self::V4 { port, .. } | Self::V6 { port, .. } => port,
        }
    }
    /// Replace only the port.
    pub const fn with_port(self, port: u16) -> Self {
        match self {
            Self::V4 { ip, .. } => Self::V4 { ip, port },
            Self::V6 {
                ip, scope, flow, ..
            } => Self::V6 {
                ip,
                port,
                scope,
                flow,
            },
        }
    }
    /// Whether the address is an unspecified bind address.
    pub fn is_unspecified(self) -> bool {
        match self {
            Self::V4 { ip, .. } => ip == [0; 4],
            Self::V6 { ip, .. } => ip == [0; 16],
        }
    }
    /// Loopback scope (all IPv4 127/8 and IPv6 ::1).
    pub fn is_loopback(self) -> bool {
        match self {
            Self::V4 { ip, .. } => ip[0] == 127,
            Self::V6 { ip, .. } => ip == [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        }
    }
    /// Link-local IPv6 scope.
    pub const fn is_v6_link_local(self) -> bool {
        matches!(self,Self::V6{ip,..}if ip[0]==0xfe&&ip[1]&0xc0==0x80)
    }
    /// Documented private/NAT ranges. Correct RFC1918 masks replace the C
    /// implementation's accidental192.168/12 and172.16/16 constants.
    pub const fn is_private(self) -> bool {
        match self {
            Self::V4 { ip, .. } => {
                ip[0] == 10
                    || (ip[0] == 100 && ip[1] & 0xc0 == 64)
                    || (ip[0] == 192 && ip[1] == 168)
                    || (ip[0] == 169 && ip[1] == 254)
                    || (ip[0] == 172 && ip[1] & 0xf0 == 16)
            }
            Self::V6 { ip, .. } => {
                ip[0] & 0xfe == 0xfc
                    || (ip[0] == 0xfe && (ip[1] & 0xc0 == 0x80 || ip[1] & 0xc0 == 0xc0))
            }
        }
    }
    /// Same IP family and network address; ports/flow/scope do not alter this
    /// predicate. GNUNET_NAT_test_address instead checks a complete native address.
    pub fn same_ip(self, other: Self) -> bool {
        match (self, other) {
            (Self::V4 { ip: a, .. }, Self::V4 { ip: b, .. }) => a == b,
            (Self::V6 { ip: a, .. }, Self::V6 { ip: b, .. }) => a == b,
            _ => false,
        }
    }

    /// Whether both endpoints use the same native Internet address family.
    pub const fn same_family(self, other: Self) -> bool {
        matches!(
            (self, other),
            (Self::V4 { .. }, Self::V4 { .. }) | (Self::V6 { .. }, Self::V6 { .. })
        )
    }

    /// Match a concrete socket endpoint against one original native binding.
    pub(crate) fn binds(self, endpoint: Self) -> bool {
        endpoint.port() != 0
            && !endpoint.is_unspecified()
            && self.port() == endpoint.port()
            && self.same_family(endpoint)
            && (self.is_unspecified() || self.same_ip(endpoint))
            && !matches!((self, endpoint), (Self::V6 { scope: a, .. }, Self::V6 { scope: b, .. })
                if a != 0 && a != b)
    }
    /// Interface address class, with the caller's actual link class modifier.
    pub fn classify(self, link: AddressClass) -> AddressClass {
        let class = if self.is_loopback() {
            AddressClass::LOOPBACK
        } else if self.is_private() {
            link
        } else {
            AddressClass::GLOBAL
        };
        if matches!(self,Self::V6{ip,..}if ip[11]==0xff&&ip[12]==0xfe) {
            AddressClass(class.0 | AddressClass::PRIVATE.0)
        } else {
            class
        }
    }
}
/// Parse a literal dotted IPv4 address without DNS, allocation or libc.
pub fn parse_ipv4(input: &[u8]) -> Result<[u8; 4], Error> {
    if input.len() > "255.255.255.255".len() {
        return Err(Error::Malformed);
    }
    let ip: Ipv4Addr = core::str::from_utf8(input)
        .map_err(|_| Error::Malformed)?
        .parse()
        .map_err(|_| Error::Malformed)?;
    Ok(ip.octets())
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::net::Ipv6Addr;

    #[test]
    fn internet_socket_conversion_preserves_scope_and_flow() {
        let ip = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 12);
        let socket = SocketAddr::V6(SocketAddrV6::new(ip, 123, 0x1234, 7));
        let address = SocketAddress::from(socket);
        assert_eq!(
            address,
            SocketAddress::V6 {
                ip: ip.octets(),
                port: 123,
                scope: 7,
                flow: 0x1234,
            }
        );
        assert_eq!(SocketAddr::from(address), socket);
    }
}
