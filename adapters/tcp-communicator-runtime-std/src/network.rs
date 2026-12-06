use crate::PeerEndpoint;
use gnunet_native::interfaces::{InterfaceAddress, select_link_local_zone};
use gnunet_service_runtime::network::{IpFamilies, IpFamily, ip_network};
use gnunet_tcp_communicator_core::registry::DirectAddress;
use gnunet_types::Error;
use std::{net::SocketAddr, num::NonZeroU32};
use tokio::time::Instant;

/// Check the deployment's native route families before using an endpoint. A
/// mapped address needs both the original IPv6 socket and an IPv4 route.
pub(crate) fn permits_address(families: IpFamilies, address: SocketAddr) -> bool {
    match families {
        IpFamilies::Both => true,
        IpFamilies::V4 => IpFamily::V4.matches_native(address),
        IpFamilies::V6 => IpFamily::V6.matches_native(address),
    }
}

/// Local authority to interpret an unscoped link-local wire address.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum LinkLocalScope {
    #[default]
    Unavailable,
    Bound(NonZeroU32),
    Ambiguous,
}

impl LinkLocalScope {
    pub(crate) fn from_listeners(addresses: &[SocketAddr]) -> Self {
        let mut selected = Self::Unavailable;
        for address in addresses {
            let SocketAddr::V6(address) = address else {
                continue;
            };
            if !address.ip().is_unicast_link_local() || address.flowinfo() != 0 {
                continue;
            }
            let Some(scope) = NonZeroU32::new(address.scope_id()) else {
                continue;
            };
            selected = match selected {
                Self::Unavailable => Self::Bound(scope),
                Self::Bound(prior) if prior == scope => selected,
                Self::Bound(_) | Self::Ambiguous => return Self::Ambiguous,
            };
        }
        selected
    }

    fn dial_address(
        self,
        destination: DirectAddress<'_>,
        rows: Option<&[InterfaceAddress]>,
    ) -> Result<SocketAddr, Error> {
        match destination.socket() {
            SocketAddr::V6(mut address) if address.ip().is_unicast_link_local() => {
                let scope = match self {
                    Self::Bound(scope) => scope,
                    Self::Unavailable => select_link_local_zone(rows.ok_or(Error::Unavailable)?)?,
                    Self::Ambiguous => return Err(Error::Conflict),
                };
                address.set_scope_id(scope.get());
                Ok(address.into())
            }
            address => Ok(address),
        }
    }
}

/// The interface view used when admitting a peer queue.
#[derive(Clone, Copy, Debug)]
pub struct NetworkView<'a>(Option<(&'a [InterfaceAddress], Instant)>);

impl<'a> NetworkView<'a> {
    /// No fresh interface data is available. The loopback category still applies.
    #[must_use]
    pub const fn unavailable() -> Self {
        Self(None)
    }

    /// Lend a complete interface snapshot with its original expiry.
    #[must_use]
    pub const fn from_snapshot(rows: &'a [InterfaceAddress], fresh_until: Instant) -> Self {
        Self(Some((rows, fresh_until)))
    }

    /// Classify a native peer endpoint without changing its address or zone.
    #[must_use]
    pub fn observe(self, address: SocketAddr) -> PeerEndpoint {
        self.observe_at(address, Instant::now())
    }

    pub(crate) fn dial_address(
        self,
        scope: LinkLocalScope,
        address: DirectAddress<'_>,
    ) -> Result<SocketAddr, Error> {
        self.dial_address_at(scope, address, Instant::now())
    }

    fn dial_address_at(
        self,
        scope: LinkLocalScope,
        address: DirectAddress<'_>,
        now: Instant,
    ) -> Result<SocketAddr, Error> {
        scope.dial_address(address, self.current_rows(now))
    }

    fn observe_at(self, address: SocketAddr, now: Instant) -> PeerEndpoint {
        PeerEndpoint {
            address,
            network: ip_network(self.current_rows(now), address).value(),
        }
    }

    fn current_rows(self, now: Instant) -> Option<&'a [InterfaceAddress]> {
        self.0
            .and_then(|(rows, until)| (now < until).then_some(rows))
    }
}

pub(crate) struct Snapshot {
    rows: Vec<InterfaceAddress>,
    fresh_until: Instant,
}

impl Snapshot {
    pub(crate) fn new(rows: Vec<InterfaceAddress>, fresh_until: Instant) -> Self {
        Self { rows, fresh_until }
    }

    pub(crate) fn view(&self) -> NetworkView<'_> {
        NetworkView::from_snapshot(&self.rows, self.fresh_until)
    }
}

#[cfg(test)]
mod tests {
    use super::{DirectAddress, Error, LinkLocalScope, Snapshot};
    use std::{net::AddrParseError, time::Duration};
    use tokio::time::Instant;

    #[test]
    fn link_local_dial_needs_exactly_one_bound_zone() -> Result<(), Box<dyn std::error::Error>> {
        let wildcard = "[::]:2086".parse()?;
        let a = "[fe80::1%7]:2086".parse()?;
        let alias = "[fe80::a%7]:2086".parse()?;
        let b = "[fe80::1%8]:2086".parse()?;
        let destination = DirectAddress::parse(b"tcp-[fe80::2]:2086")?;

        assert_eq!(
            LinkLocalScope::from_listeners(&[wildcard]).dial_address(destination, None),
            Err(Error::Unavailable)
        );
        assert_eq!(
            LinkLocalScope::from_listeners(&[wildcard, a, alias])
                .dial_address(destination, None)?,
            "[fe80::2%7]:2086".parse()?
        );
        assert_eq!(destination.as_bytes(), b"tcp-[fe80::2]:2086");
        let ambiguous = LinkLocalScope::from_listeners(&[a, b]);
        assert_eq!(
            ambiguous.dial_address(destination, None),
            Err(Error::Conflict)
        );
        for wire in [b"tcp-192.0.2.2:2086".as_slice(), b"tcp-[2001:db8::2]:2086"] {
            let destination = DirectAddress::parse(wire)?;
            assert_eq!(
                ambiguous.dial_address(destination, None)?,
                destination.socket()
            );
        }
        Ok(())
    }

    #[test]
    fn a_borrowed_snapshot_expires_for_both_ip_families() -> Result<(), AddrParseError> {
        let started = Instant::now();
        let expiry = started + Duration::from_secs(1);
        // A current empty observation can establish WAN; an expired one
        // cannot classify either family. Prefix matching is owned by native-std.
        let snapshot = Snapshot::new(Vec::new(), expiry);
        let view = snapshot.view();
        for remote in ["192.0.2.2:2086", "[2001:db8::2]:2086"] {
            let remote = remote.parse()?;
            let current = view.observe_at(remote, started);
            assert_eq!(current.address, remote);
            assert_eq!(current.network, 3);
            assert_eq!(view.observe_at(remote, expiry).network, 0);
        }
        Ok(())
    }
}
