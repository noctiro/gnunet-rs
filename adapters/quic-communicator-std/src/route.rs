//! Native route authority of one original UDP listener.
use gnunet_service_runtime::network::{
    IpFamily, LinkLocalEndpoint, PortableEndpoint, link_local_zone, listener_socket::BoundEndpoint,
    numeric_label,
};
use gnunet_types::Error;
use std::{
    net::{IpAddr, SocketAddr},
    num::NonZeroU32,
};

/// Route policy of a bound socket, including its actual port and local zone.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Listener(SocketAddr);

impl Listener {
    pub(crate) const fn new(bound: BoundEndpoint) -> Self {
        Self(bound.address())
    }

    #[cfg(test)]
    pub(crate) const fn test_route(address: SocketAddr) -> Self {
        Self(address)
    }

    pub(crate) const fn address(self) -> SocketAddr {
        self.0
    }

    pub(crate) const fn zone(self) -> Option<NonZeroU32> {
        link_local_zone(self.0)
    }

    pub(crate) fn peer(self, address: SocketAddr) -> Result<PeerRoute, Error> {
        if !IpFamily::from(self.0).matches_native(address) {
            return Err(Error::Unsupported);
        }
        let address = if let Some(zone) = self.zone() {
            let SocketAddr::V6(address) = address else {
                return Err(Error::Unsupported);
            };
            // Only an explicitly scoped bind supplies a missing zone.
            LinkLocalEndpoint::resolve(address, zone)?.into()
        } else {
            PortableEndpoint::new(address)?.address()
        };
        Ok(PeerRoute(address))
    }
}

/// A peer's native address, including this listener's link-local zone.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct PeerRoute(SocketAddr);

impl PeerRoute {
    pub(crate) const fn address(self) -> SocketAddr {
        self.0
    }

    pub(crate) const fn label(self) -> SocketAddr {
        numeric_label(self.0)
    }
}

pub(crate) const fn is_link_local(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
}

#[cfg(test)]
mod tests {
    use super::*;
    use gnunet_transport_quic::{Profile, address::Address};

    #[test]
    fn only_a_matching_listener_supplies_the_native_zone() -> Result<(), Box<dyn std::error::Error>>
    {
        let local = Listener::test_route("[fe80::1%7]:2086".parse()?);
        let wildcard = Listener::test_route("[::]:2086".parse()?);
        for profile in [Profile::Raw, Profile::Http3] {
            let destination = "[fe80::2]:2086".parse()?;
            let route = local.peer(destination)?;
            assert_eq!(route.address(), "[fe80::2%7]:2086".parse()?);
            assert_eq!(local.peer(route.address()), Ok(route));
            assert_eq!(route.label(), destination);
            assert_eq!(
                Address::new(profile, route.label())?
                    .canonical()?
                    .as_bytes(),
                format!("{}-{destination}", profile.prefix()).as_bytes(),
            );
            assert!(local.peer("[fe80::2%8]:2086".parse()?).is_err());
            assert!(local.peer("[2001:db8::2]:2086".parse()?).is_err());
            assert!(wildcard.peer(route.address()).is_err());
        }
        Ok(())
    }
}
