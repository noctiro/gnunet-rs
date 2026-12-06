//! Separate a TRANSPORT queue label from a checked native UDP destination.
use gnunet_service_runtime::network::PortableEndpoint;
use gnunet_types::Error;
use std::{
    net::{Ipv6Addr, SocketAddr, SocketAddrV6},
    num::{NonZeroU16, NonZeroU32},
};

/// A checked numeric CREATE label carries an IP and port. A link-local label
/// still needs a route supplied by the local socket owner.
pub(crate) enum QueueDestination {
    Portable(PortableEndpoint),
    LinkLocal(LinkLocal),
}

impl QueueDestination {
    pub(crate) fn parse(bytes: &[u8]) -> Result<Self, Error> {
        let address = crate::transport::parse_address(bytes)?;
        if let SocketAddr::V6(v6) = address
            && v6.ip().is_unicast_link_local()
        {
            return Ok(Self::LinkLocal(LinkLocal {
                ip: *v6.ip(),
                port: NonZeroU16::new(v6.port()).ok_or(Error::InvalidInput)?,
            }));
        }
        PortableEndpoint::new(address).map(Self::Portable)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct LinkLocal {
    ip: Ipv6Addr,
    port: NonZeroU16,
}

impl LinkLocal {
    pub(crate) fn matches(self, target: SocketAddr) -> bool {
        matches!(target, SocketAddr::V6(v6) if *v6.ip() == self.ip && v6.port() == self.port.get())
    }

    pub(crate) fn through(self, zone: NonZeroU32) -> PeerTarget {
        PeerTarget(SocketAddr::V6(SocketAddrV6::new(
            self.ip,
            self.port.get(),
            0,
            zone.get(),
        )))
    }
}

pub(crate) fn bound_zone(local: SocketAddr) -> Option<NonZeroU32> {
    match local {
        SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() && v6.flowinfo() == 0 => {
            NonZeroU32::new(v6.scope_id())
        }
        _ => None,
    }
}

pub(crate) const fn unscoped(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V6(v6) => SocketAddr::V6(SocketAddrV6::new(*v6.ip(), v6.port(), 0, 0)),
        SocketAddr::V4(_) => address,
    }
}

/// A native unicast route. Unlike public advertisements, it may require a
/// local IPv6 interface scope and retains it for the native syscall.
#[derive(Clone, Copy)]
pub(crate) struct PeerTarget(SocketAddr);

impl PeerTarget {
    pub(crate) fn new(address: SocketAddr) -> Result<Self, Error> {
        if bound_zone(address).is_some() {
            return if address.port() == 0 {
                Err(Error::InvalidInput)
            } else {
                Ok(Self(address))
            };
        }
        PortableEndpoint::new(address).map(Self::from)
    }

    pub(crate) const fn address(self) -> SocketAddr {
        self.0
    }

    /// A scoped bind fixes the link for scoped peers. An ordinary IPv6
    /// socket can still use a route whose zone came from native input.
    pub(crate) fn matches_bound(self, local: SocketAddr) -> bool {
        match (self.0, local) {
            (SocketAddr::V4(_), SocketAddr::V4(_)) => true,
            (SocketAddr::V6(target), SocketAddr::V6(local)) => {
                target.scope_id() == 0
                    || local.scope_id() == 0
                    || target.scope_id() == local.scope_id()
            }
            _ => false,
        }
    }
}

impl From<PortableEndpoint> for PeerTarget {
    fn from(endpoint: PortableEndpoint) -> Self {
        Self(endpoint.address())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::{AddressText, parse_address};

    #[test]
    fn link_local_label_uses_native_scope_only_after_admission() -> Result<(), Error> {
        let label = b"udp-[fe80::1]:2086";
        let QueueDestination::LinkLocal(link) = QueueDestination::parse(label)? else {
            return Err(Error::Malformed);
        };
        let zone = NonZeroU32::new(7).ok_or(Error::InvalidInput)?;
        let source = link.through(zone);
        assert_eq!(bound_zone(source.address()), Some(zone));
        assert_eq!(AddressText::new(source.address())?.bytes(), label);
        assert!(PeerTarget::new(parse_address(label)?).is_err());
        assert!(PortableEndpoint::new(source.address()).is_err());
        Ok(())
    }

    #[test]
    fn wire_labels_cannot_choose_a_zone_and_native_routes_cannot_carry_flow() -> Result<(), Error> {
        for text in [
            b"udp-[fe80::1%7]:42".as_slice(),
            b"udp-[fe80::1%0]:42",
            b"udp-[fe80::1]:0",
            b"udp-[2001:db8::1%7]:42",
            b"udp-[::ffff:192.0.2.1]:42",
        ] {
            assert!(QueueDestination::parse(text).is_err());
        }
        for ip in ["fe80::1", "2001:db8::1"] {
            let ip = ip.parse().map_err(|_| Error::Malformed)?;
            assert!(PeerTarget::new(SocketAddrV6::new(ip, 42, 1, 7).into()).is_err());
        }
        Ok(())
    }

    #[test]
    fn only_conflicting_bind_scopes_refuse_a_native_ipv6_route()
    -> Result<(), Box<dyn std::error::Error>> {
        let target = PeerTarget::new("[fe80::a%2]:42".parse()?)?;
        for local in ["[::]:42", "[2001:db8::1]:42", "[fe80::b%2]:42"] {
            assert!(target.matches_bound(local.parse()?));
        }
        for local in ["[fe80::b%3]:42", "127.0.0.1:42"] {
            assert!(!target.matches_bound(local.parse()?));
        }
        let portable = PeerTarget::new("[2001:db8::1]:42".parse()?)?;
        assert!(portable.matches_bound("[fe80::a%2]:42".parse()?));
        Ok(())
    }
}
