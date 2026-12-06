//! Checked native listener addresses, independent of communicator wire formats.
use std::{
    io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
};

/// The native family of one Internet socket.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpFamily {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

impl IpFamily {
    /// Whether the address can use a socket restricted to this native family.
    /// IPv4-mapped IPv6 addresses are excluded from both families.
    #[must_use]
    pub fn matches_native(self, address: SocketAddr) -> bool {
        match (self, address) {
            (Self::V4, SocketAddr::V4(_)) => true,
            (Self::V6, SocketAddr::V6(address)) => address.ip().to_ipv4_mapped().is_none(),
            _ => false,
        }
    }
}

impl From<SocketAddr> for IpFamily {
    fn from(address: SocketAddr) -> Self {
        match address {
            SocketAddr::V4(_) => Self::V4,
            SocketAddr::V6(_) => Self::V6,
        }
    }
}

/// Native address families requested for wildcard listeners.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IpFamilies {
    /// IPv4 only.
    V4,
    /// IPv6 only.
    V6,
    /// Separate listeners for IPv4 and IPv6.
    Both,
}

/// One or both native listener addresses, with at most one per family.
///
/// Scope and flow information are retained on IPv6 addresses. The socket
/// owner decides whether to require every listener and what to publish.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct IpBindings(Selected);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Selected {
    V4(SocketAddrV4),
    V6(SocketAddrV6),
    Both(SocketAddrV4, SocketAddrV6),
}

impl IpBindings {
    /// Construct a nonempty listener selection. Port zero lets the OS choose.
    ///
    /// # Errors
    /// Returns `InvalidInput` for an empty selection or an IPv4-mapped IPv6
    /// address. Select its native IPv4 address instead.
    pub fn new(ipv4: Option<SocketAddrV4>, ipv6: Option<SocketAddrV6>) -> io::Result<Self> {
        if ipv6.is_some_and(|address| address.ip().to_ipv4_mapped().is_some()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "use a native IPv4 listener instead of an IPv4-mapped IPv6 address",
            ));
        }
        let selected = match (ipv4, ipv6) {
            (Some(v4), Some(v6)) => Selected::Both(v4, v6),
            (Some(v4), None) => Selected::V4(v4),
            (None, Some(v6)) => Selected::V6(v6),
            (None, None) => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "select at least one IP listener",
                ));
            }
        };
        Ok(Self(selected))
    }

    /// Select unspecified addresses for the chosen families and port.
    #[must_use]
    pub const fn wildcard(port: u16, families: IpFamilies) -> Self {
        let v4 = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port);
        let v6 = SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0);
        Self(match families {
            IpFamilies::V4 => Selected::V4(v4),
            IpFamilies::V6 => Selected::V6(v6),
            IpFamilies::Both => Selected::Both(v4, v6),
        })
    }

    /// Return the selected IPv4 listener.
    #[must_use]
    pub const fn ipv4(self) -> Option<SocketAddrV4> {
        match self.0 {
            Selected::V4(address) | Selected::Both(address, _) => Some(address),
            Selected::V6(_) => None,
        }
    }

    /// Return the selected IPv6 listener.
    #[must_use]
    pub const fn ipv6(self) -> Option<SocketAddrV6> {
        match self.0 {
            Selected::V6(address) | Selected::Both(_, address) => Some(address),
            Selected::V4(_) => None,
        }
    }

    /// Iterate over selected listeners without allocating.
    pub fn addresses(self) -> impl Iterator<Item = SocketAddr> {
        self.ipv4()
            .map(SocketAddr::V4)
            .into_iter()
            .chain(self.ipv6().map(SocketAddr::V6))
    }
}

impl TryFrom<SocketAddr> for IpBindings {
    type Error = io::Error;

    fn try_from(address: SocketAddr) -> io::Result<Self> {
        match address {
            SocketAddr::V4(v4) => Ok(Self(Selected::V4(v4))),
            SocketAddr::V6(v6) => Self::new(None, Some(v6)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn native_selection_retains_ipv6_scope_and_rejects_mapped_addresses() -> io::Result<()> {
        let v4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let v6 = SocketAddrV6::new("fe80::1".parse().map_err(io::Error::other)?, 0, 7, 4);
        let bindings = IpBindings::new(Some(v4), Some(v6))?;
        assert!(bindings.addresses().eq([v4.into(), v6.into()]));
        assert_eq!(IpBindings::try_from(SocketAddr::V6(v6))?.ipv6(), Some(v6));
        let mapped = SocketAddrV6::new(Ipv4Addr::LOCALHOST.to_ipv6_mapped(), 0, 0, 0);
        assert_eq!(
            IpBindings::new(Some(v4), Some(mapped))
                .err()
                .map(|error| error.kind()),
            Some(io::ErrorKind::InvalidInput)
        );
        assert!(IpBindings::new(None, None).is_err());
        Ok(())
    }
}
