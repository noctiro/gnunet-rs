//! Native destinations and the socket that admitted them.

use super::DatagramSocket;
#[cfg(feature = "transport")]
use super::SocketId;
#[cfg(feature = "transport")]
use gnunet_service_runtime::network::{IpFamily, PortableEndpoint};
use gnunet_service_runtime::network::{LinkLocalEndpoint, link_local_zone};
use gnunet_types::Error;
use std::net::SocketAddr;

/// A unicast destination admitted by one original, live socket.
#[cfg(feature = "transport")]
#[derive(Clone, Copy)]
pub(crate) struct PeerTarget {
    owner: SocketId,
    address: SocketAddr,
}

#[cfg(feature = "transport")]
impl PeerTarget {
    pub(crate) const fn address(self) -> SocketAddr {
        self.address
    }
}

impl DatagramSocket {
    /// Admit a local configuration or a native observation. The scope on a
    /// native address is eligible; a wire label must go through route selection.
    #[cfg(feature = "transport")]
    pub(crate) fn peer_target(&self, address: SocketAddr) -> Result<PeerTarget, Error> {
        let address = match address {
            SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() => {
                self.resolve_link_local(address)?
            }
            _ => PortableEndpoint::new(address)?.address(),
        };
        self.admit_unicast(address)
    }

    /// Admit an already checked portable label on a socket of its own family.
    #[cfg(feature = "transport")]
    pub(crate) fn portable_target(&self, endpoint: PortableEndpoint) -> Result<PeerTarget, Error> {
        self.admit_unicast(endpoint.address())
    }

    #[cfg(feature = "transport")]
    fn admit_unicast(&self, address: SocketAddr) -> Result<PeerTarget, Error> {
        if self.is_closed() {
            return Err(Error::Closed);
        }
        if self.family() != IpFamily::from(address) {
            return Err(Error::InvalidInput);
        }
        Ok(PeerTarget {
            owner: self.owner,
            address,
        })
    }

    /// Interpret a wire link-local label only when this socket is explicitly scoped.
    #[cfg(feature = "transport")]
    pub(crate) fn bound_link_target(&self, label: LinkLocalEndpoint) -> Option<PeerTarget> {
        let zone = link_local_zone(self.local).filter(|_| !self.is_closed())?;
        Some(PeerTarget {
            owner: self.owner,
            address: label.through(zone).into(),
        })
    }

    #[cfg(feature = "transport")]
    pub(crate) fn owns_target(&self, target: PeerTarget) -> bool {
        !self.is_closed() && self.owner == target.owner
    }

    /// An explicit link-local bind can complete a missing peer scope. Other
    /// binds require a zone supplied with the native address.
    pub(super) fn resolve_link_local(&self, target: SocketAddr) -> Result<SocketAddr, Error> {
        let SocketAddr::V6(v6) = target else {
            return Ok(target);
        };
        if !v6.ip().is_unicast_link_local() {
            return Ok(target);
        }
        let zone = link_local_zone(self.local)
            .or_else(|| link_local_zone(target))
            .ok_or(Error::InvalidInput)?;
        LinkLocalEndpoint::resolve(v6, zone).map(SocketAddr::V6)
    }
}
