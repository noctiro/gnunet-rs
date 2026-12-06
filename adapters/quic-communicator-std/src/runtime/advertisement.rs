//! Concrete portable endpoints reported to TRANSPORT, never native peer routes.
use gnunet_service_runtime::network::PortableEndpoint;
use std::net::SocketAddr;

/// An immutable bound address eligible for direct publication without NAT.
/// Only its claim on the current TRANSPORT connection can change.
pub(super) struct LocalAdvertisement {
    pub(super) endpoint: PortableEndpoint,
    pub(super) state: Publication,
}

impl LocalAdvertisement {
    pub(super) fn new(socket: SocketAddr) -> Option<Self> {
        Some(Self {
            endpoint: PortableEndpoint::new(socket).ok()?,
            state: Publication::Pending,
        })
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum Publication {
    Pending,
    Queued(u32),
    Written,
}

impl Publication {
    pub(super) fn written(&mut self, id: u32) {
        if *self == Self::Queued(id) {
            *self = Self::Written;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_concrete_portable_unicast_becomes_a_publication() -> Result<(), std::net::AddrParseError>
    {
        for socket in ["127.0.0.1:2086", "[::1]:2086", "[2001:db8::1]:2086"] {
            let socket: SocketAddr = socket.parse()?;
            assert_eq!(
                LocalAdvertisement::new(socket).map(|claim| claim.endpoint.address()),
                Some(socket)
            );
        }
        for socket in [
            "192.0.2.1:0",
            "0.0.0.0:2086",
            "[::]:2086",
            "239.0.0.1:2086",
            "[::ffff:192.0.2.1]:2086",
            "[fe80::1]:2086",
            "[fe80::1%7]:2086",
        ] {
            assert!(
                LocalAdvertisement::new(socket.parse()?).is_none(),
                "{socket}"
            );
        }
        Ok(())
    }
}
