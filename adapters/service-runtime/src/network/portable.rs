use gnunet_types::Error;
use std::net::SocketAddr;

/// A concrete numeric unicast endpoint that can be advertised to another host.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PortableEndpoint(SocketAddr);

impl PortableEndpoint {
    /// Validate the address and reject a missing IP or port.
    pub fn new(address: SocketAddr) -> Result<Self, Error> {
        if address.port() == 0 || address.ip().is_unspecified() {
            return Err(Error::InvalidInput);
        }
        validate_portable_unicast(address)?;
        Ok(Self(address))
    }

    /// Return the checked socket address.
    #[must_use]
    pub const fn address(self) -> SocketAddr {
        self.0
    }
}

/// Check that a numeric unicast socket address needs no host-local metadata.
///
/// An unspecified IP and port zero are allowed here. The socket owner decides
/// whether they mean a wildcard bind, an unusable remote, or a protocol hint.
/// Only IPv4 and ordinary IPv6 spellings can identify a portable endpoint.
///
/// # Errors
/// Returns `InvalidInput` for multicast and IPv4 broadcast, and `Unsupported`
/// for IPv6 link-local or IPv4-mapped addresses and for scope or flow metadata.
pub fn validate_portable_unicast(address: SocketAddr) -> Result<(), Error> {
    if address.ip().is_multicast()
        || matches!(address, SocketAddr::V4(v4) if v4.ip().is_broadcast())
    {
        return Err(Error::InvalidInput);
    }
    if let SocketAddr::V6(v6) = address
        && (v6.scope_id() != 0
            || v6.flowinfo() != 0
            || v6.ip().to_ipv4_mapped().is_some()
            || v6.ip().is_unicast_link_local())
    {
        return Err(Error::Unsupported);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{Ipv6Addr, SocketAddrV6};

    #[test]
    fn publication_requires_a_concrete_portable_endpoint() -> Result<(), std::net::AddrParseError> {
        for address in ["192.0.2.1:42", "[2001:db8::1]:42"] {
            let address = address.parse()?;
            assert_eq!(
                PortableEndpoint::new(address).map(PortableEndpoint::address),
                Ok(address)
            );
        }
        for address in [
            "0.0.0.0:42",
            "[::]:42",
            "192.0.2.1:0",
            "[2001:db8::1]:0",
            "[fe80::1%7]:42",
        ] {
            assert!(PortableEndpoint::new(address.parse()?).is_err());
        }
        Ok(())
    }

    #[test]
    fn shape_allows_wildcards_but_refuses_nonportable_routes()
    -> Result<(), std::net::AddrParseError> {
        for address in ["192.0.2.1:42", "[2001:db8::1]:42", "0.0.0.0:0", "[::]:0"] {
            assert_eq!(validate_portable_unicast(address.parse()?), Ok(()));
        }
        for address in ["239.0.0.1:42", "255.255.255.255:42", "[ff02::1]:42"] {
            assert_eq!(
                validate_portable_unicast(address.parse()?),
                Err(Error::InvalidInput)
            );
        }
        for address in [
            "[fe80::1]:42",
            "[::ffff:192.0.2.1]:42",
            "[2001:db8::1%7]:42",
        ] {
            assert_eq!(
                validate_portable_unicast(address.parse()?),
                Err(Error::Unsupported)
            );
        }
        let global: Ipv6Addr = "2001:db8::1".parse()?;
        assert_eq!(
            validate_portable_unicast(SocketAddrV6::new(global, 42, 1, 0).into()),
            Err(Error::Unsupported)
        );
        Ok(())
    }
}
