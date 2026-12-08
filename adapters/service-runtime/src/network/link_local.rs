//! Numeric peer labels and host-local IPv6 scope are separate.

use gnunet_types::Error;
use std::{
    net::{Ipv6Addr, SocketAddr, SocketAddrV6},
    num::{NonZeroU16, NonZeroU32},
};

/// A link-local IPv6 destination without any native routing metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct LinkLocalEndpoint {
    ip: Ipv6Addr,
    port: NonZeroU16,
}

impl LinkLocalEndpoint {
    /// Check an unscoped link-local peer label with a concrete port.
    pub fn new(address: SocketAddrV6) -> Result<Self, Error> {
        if !address.ip().is_unicast_link_local() {
            return Err(Error::Unsupported);
        }
        if address.flowinfo() != 0 || address.scope_id() != 0 {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            ip: *address.ip(),
            port: NonZeroU16::new(address.port()).ok_or(Error::InvalidInput)?,
        })
    }

    /// Whether this label names the IP and port of an observed native peer.
    #[must_use]
    pub fn matches(self, address: SocketAddr) -> bool {
        matches!(address, SocketAddr::V6(v6) if *v6.ip() == self.ip && v6.port() == self.port.get())
    }

    /// Construct a native destination using the interface chosen by the caller.
    #[must_use]
    pub const fn through(self, zone: NonZeroU32) -> SocketAddrV6 {
        SocketAddrV6::new(self.ip, self.port.get(), 0, zone.get())
    }

    /// Resolve a label or an already scoped observation against a known zone.
    /// A conflicting scope must never be silently replaced.
    pub fn resolve(mut address: SocketAddrV6, zone: NonZeroU32) -> Result<SocketAddrV6, Error> {
        if address.scope_id() != 0 && address.scope_id() != zone.get() {
            return Err(Error::InvalidInput);
        }
        address.set_scope_id(0);
        Ok(Self::new(address)?.through(zone))
    }
}

/// The zone of a native link-local socket, if present and usable.
#[must_use]
pub const fn link_local_zone(address: SocketAddr) -> Option<NonZeroU32> {
    match address {
        SocketAddr::V6(address)
            if address.ip().is_unicast_link_local() && address.flowinfo() == 0 =>
        {
            NonZeroU32::new(address.scope_id())
        }
        _ => None,
    }
}

/// The numeric IP and port of a native address, omitting host-local metadata.
#[must_use]
pub const fn numeric_label(address: SocketAddr) -> SocketAddr {
    SocketAddr::new(address.ip(), address.port())
}
