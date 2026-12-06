use super::{Address, Config, Error, Fault};
use gnunet_service_runtime::network::listener_socket::BindAddress as NativeBindAddress;
use std::{
    io,
    net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6},
    num::NonZeroU32,
    str::FromStr,
};

/// A numeric local bind address, with a local zone for link-local IPv6.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BindAddress(NativeBindAddress);

impl BindAddress {
    /// Select a numeric address and its scope as interpreted by this host.
    ///
    /// # Errors
    /// A link-local IPv6 bind requires a zone; other addresses must omit it.
    /// IPv4-mapped IPv6, broadcast and multicast addresses cannot be bound.
    pub fn new(ip: IpAddr, zone: Option<NonZeroU32>) -> Result<Self, Error> {
        let address = match (ip, zone) {
            (IpAddr::V6(ip), zone) => {
                SocketAddrV6::new(ip, 0, 0, zone.map_or(0, NonZeroU32::get)).into()
            }
            (IpAddr::V4(ip), None) => SocketAddr::new(ip.into(), 0),
            (IpAddr::V4(_), Some(_)) => return Err(Fault::InvalidInput.into()),
        };
        Ok(Self(
            NativeBindAddress::new(address).map_err(|_| Fault::InvalidInput)?,
        ))
    }

    pub(super) fn with_port(self, port: u16) -> NativeBindAddress {
        self.0.with_port(port)
    }
}

impl FromStr for BindAddress {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Error> {
        let (host, zone) = match value.split_once('%') {
            Some((host, zone)) => (host, Some(zone.parse().map_err(|_| Fault::InvalidInput)?)),
            None => (value, None),
        };
        Self::new(host.parse().map_err(|_| Fault::InvalidInput)?, zone)
    }
}

/// A native peer destination checked in its canonical socket family.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(super) struct PeerEndpoint(SocketAddr);

impl PeerEndpoint {
    pub(super) fn received(native: SocketAddr) -> Result<Self, Fault> {
        let endpoint = peer_address(native)?;
        if matches!(endpoint, SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() && v6.scope_id() == 0)
        {
            return Err(Fault::InvalidInput);
        }
        Ok(Self(endpoint))
    }

    pub(super) const fn socket_addr(self) -> SocketAddr {
        self.0
    }

    pub(super) fn link_scope(self) -> Option<NonZeroU32> {
        link_scope(self.0)
    }

    pub(super) fn check_link(self, current: Option<&Snapshot>) -> Result<(), Fault> {
        let Some(scope) = self.link_scope() else {
            return Ok(());
        };
        if current
            .ok_or(Fault::NotReady)?
            .link_scopes
            .binary_search(&scope)
            .is_err()
        {
            return Err(Fault::Unsupported);
        }
        Ok(())
    }
}

fn peer_address(native: SocketAddr) -> Result<SocketAddr, Fault> {
    let endpoint = match native {
        SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => SocketAddrV4::new(v4, v6.port()).into(),
            None => SocketAddrV6::new(
                *v6.ip(),
                v6.port(),
                0,
                link_scope(native).map_or(0, NonZeroU32::get),
            )
            .into(),
        },
        v4 => v4,
    };
    if endpoint.port() == 0 || endpoint.ip().is_unspecified() || endpoint.ip().is_multicast() {
        return Err(Fault::InvalidInput);
    }
    Ok(endpoint)
}

/// A peer-advertised address, which cannot carry a local routing zone.
#[derive(Clone, Copy)]
pub(super) struct PeerHint(SocketAddr);

impl PeerHint {
    pub(super) fn route(self, local_scope: Option<NonZeroU32>) -> Result<PeerEndpoint, Fault> {
        let mut endpoint = self.0;
        if let SocketAddr::V6(ref mut v6) = endpoint
            && v6.ip().is_unicast_link_local()
        {
            v6.set_scope_id(local_scope.ok_or(Fault::Unsupported)?.get());
        }
        Ok(PeerEndpoint(endpoint))
    }

    pub(super) fn matches(self, peer: PeerEndpoint) -> bool {
        self.0.ip() == peer.0.ip() && self.0.port() == peer.0.port()
    }
}

pub(super) fn hint(bytes: &[u8], default: u16) -> Result<PeerHint, Error> {
    if bytes.len() > 128 {
        return Err(Fault::TooLarge.into());
    }
    let url = std::str::from_utf8(bytes).map_err(|_| Fault::InvalidInput)?;
    let address = url.strip_prefix("ip+udp://").ok_or(Fault::Unsupported)?;
    let address = address.strip_suffix('/').unwrap_or(address);
    let result = if let Some(v6) = address.strip_prefix('[') {
        let (host, suffix) = v6.split_once(']').ok_or(Fault::InvalidInput)?;
        let ip = host.parse::<Ipv6Addr>().map_err(|_| Fault::InvalidInput)?;
        let port = if suffix.is_empty() {
            default
        } else {
            suffix
                .strip_prefix(':')
                .ok_or(Fault::InvalidInput)?
                .parse::<u16>()
                .map_err(|_| Fault::InvalidInput)?
        };
        SocketAddrV6::new(ip, port, 0, 0).into()
    } else {
        let (host, port) = match address.split_once(':') {
            Some((host, port)) => (host, port.parse::<u16>().map_err(|_| Fault::InvalidInput)?),
            None => (address, default),
        };
        SocketAddr::V4(SocketAddrV4::new(
            host.parse().map_err(|_| Fault::InvalidInput)?,
            port,
        ))
    };
    Ok(PeerHint(peer_address(result)?))
}

fn link_scope(endpoint: SocketAddr) -> Option<NonZeroU32> {
    match endpoint {
        SocketAddr::V6(v6) if v6.ip().is_unicast_link_local() => NonZeroU32::new(v6.scope_id()),
        _ => None,
    }
}

pub(super) fn wire_urls(addresses: &[Address]) -> impl Iterator<Item = &[u8]> + Clone {
    // Native tuples sort the scope after the IP and port. Several rows can
    // therefore describe the same wire address on different local links.
    addresses
        .chunk_by(|a, b| {
            a.endpoint.ip() == b.endpoint.ip() && a.endpoint.port() == b.endpoint.port()
        })
        .filter_map(|group| group.first().map(Address::url))
}

pub(super) fn same_links(previous: &[Address], next: &[Address]) -> bool {
    fn links(addresses: &[Address]) -> impl Iterator<Item = (SocketAddr, &[u8])> {
        addresses
            .iter()
            .filter_map(|row| Some((row.endpoint, row.link_interface.as_deref()?)))
    }
    links(previous).eq(links(next))
}

fn advertised(endpoint: SocketAddr, link_interface: Option<Vec<u8>>) -> Address {
    let wire_address = match endpoint {
        SocketAddr::V4(v4) => SocketAddr::V4(v4),
        SocketAddr::V6(v6) => SocketAddrV6::new(*v6.ip(), v6.port(), 0, 0).into(),
    };
    Address {
        endpoint,
        link_interface,
        url: format!("ip+udp://{wire_address}"),
    }
}

#[derive(Default, PartialEq, Eq)]
pub(super) struct Snapshot {
    addresses: Vec<Address>,
    link_scopes: Vec<NonZeroU32>,
}

impl Snapshot {
    fn new(addresses: Vec<Address>) -> io::Result<Self> {
        let scopes = addresses.iter().filter_map(|row| {
            row.link_interface.as_ref()?;
            link_scope(row.endpoint)
        });
        let mut link_scopes = Vec::new();
        link_scopes
            .try_reserve_exact(scopes.clone().count())
            .map_err(|_| io::Error::other("IP scope allocation refused"))?;
        link_scopes.extend(scopes);
        link_scopes.sort_unstable();
        link_scopes.dedup();
        Ok(Self {
            addresses,
            link_scopes,
        })
    }

    pub(super) fn addresses(&self) -> &[Address] {
        &self.addresses
    }

    pub(super) fn advertised_scope(&self, local: SocketAddr) -> Option<NonZeroU32> {
        let scope = link_scope(local)?;
        self.addresses
            .iter()
            .any(|row| row.endpoint == local)
            .then_some(scope)
    }
}

pub(super) fn snapshot(config: Config, bound: &[SocketAddr]) -> io::Result<Snapshot> {
    let rows = gnunet_native::interfaces::snapshot(config.interfaces)?;
    let mut endpoints = Vec::new();
    endpoints
        .try_reserve_exact(rows.len())
        .map_err(|_| io::Error::other("IP address allocation refused"))?;
    for row in rows {
        if !row.is_usable() {
            continue;
        }
        let Some(endpoint) = interface_endpoint(row.address, row.index, bound) else {
            continue;
        };
        let link_interface = link_scope(endpoint).is_some().then_some(row.name);
        endpoints.push((endpoint, link_interface));
    }
    endpoints.sort_unstable();
    endpoints.dedup();
    let mut addresses = Vec::new();
    addresses
        .try_reserve_exact(endpoints.len())
        .map_err(|_| io::Error::other("IP address allocation refused"))?;
    addresses.extend(
        endpoints
            .into_iter()
            .map(|(address, interface)| advertised(address, interface)),
    );
    Snapshot::new(addresses)
}

fn interface_endpoint(
    mut endpoint: SocketAddr,
    index: u32,
    bound: &[SocketAddr],
) -> Option<SocketAddr> {
    let ip = endpoint.ip();
    if ip.is_unspecified() || ip.is_multicast() {
        return None;
    }
    let local = bound.iter().find(|local| {
        local.is_ipv4() == ip.is_ipv4() && (local.ip().is_unspecified() || local.ip() == ip)
    })?;
    endpoint.set_port(local.port());
    if let (SocketAddr::V6(local), SocketAddr::V6(v6)) = (local, &mut endpoint) {
        v6.set_flowinfo(0);
        if v6.ip().is_unicast_link_local() {
            let addr_scope = v6.scope_id();
            if addr_scope != 0 && index != 0 && addr_scope != index {
                return None;
            }
            let scope = addr_scope.max(index);
            // Explicit binds keep their original zone even if the kernel
            // omitted it from getsockname. Only a wildcard covers other links.
            if scope == 0 || (!local.ip().is_unspecified() && local.scope_id() != scope) {
                return None;
            }
            v6.set_scope_id(scope);
        } else {
            v6.set_scope_id(0);
        }
    }
    Some(endpoint)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn explicit_bind_addresses_require_native_unicast_and_a_matching_zone() {
        for bind in [
            "224.0.0.1",
            "255.255.255.255",
            "::ffff:127.0.0.1",
            "ff02::1%7",
            "fe80::10",
            "fe80::10%0",
            "2001:db8::10%7",
            "127.0.0.1%7",
        ] {
            assert!(matches!(
                bind.parse::<BindAddress>(),
                Err(Error::Protocol(Fault::InvalidInput))
            ));
        }
        for bind in ["0.0.0.0", "::", "127.0.0.1", "::1", "fe80::10%7"] {
            assert!(bind.parse::<BindAddress>().is_ok());
        }
    }

    #[test]
    fn an_explicit_bind_only_advertises_its_own_link() -> Result<(), std::net::AddrParseError> {
        let local = "[fe80::10%7]:6666".parse()?;
        let wildcard = "[::]:6666".parse()?;
        let same_ip = "[fe80::10]:0".parse()?;
        let other_link = "[fe80::10%8]:0".parse()?;
        assert_eq!(interface_endpoint(same_ip, 7, &[local]), Some(local));
        assert_eq!(interface_endpoint(same_ip, 8, &[local]), None);
        assert_eq!(interface_endpoint(other_link, 7, &[local]), None);
        assert_eq!(interface_endpoint(other_link, 8, &[local]), None);
        assert_eq!(
            interface_endpoint(other_link, 8, &[wildcard]),
            Some("[fe80::10%8]:6666".parse()?)
        );
        Ok(())
    }

    #[test]
    fn unusable_mapped_peers_are_rejected_in_their_ipv4_family() -> Result<(), Error> {
        for address in [
            Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(224, 0, 0, 1),
            Ipv4Addr::new(239, 255, 255, 250),
        ] {
            for native in [
                SocketAddr::V4(SocketAddrV4::new(address, 6666)),
                SocketAddr::V6(SocketAddrV6::new(address.to_ipv6_mapped(), 6666, 0, 0)),
            ] {
                assert_eq!(PeerEndpoint::received(native), Err(Fault::InvalidInput));
                let url = format!("ip+udp://{native}");
                assert!(matches!(
                    hint(url.as_bytes(), 1),
                    Err(Error::Protocol(Fault::InvalidInput))
                ));
            }
        }

        let plain = hint(b"ip+udp://192.0.2.1:6666", 1)?.route(None)?;
        let mapped = hint(b"ip+udp://[::ffff:192.0.2.1]:6666", 1)?.route(None)?;
        assert_eq!(plain, mapped);
        assert_eq!(
            mapped.socket_addr(),
            SocketAddr::from(([192, 0, 2, 1], 6666))
        );
        Ok(())
    }

    #[test]
    fn link_local_hints_require_a_configured_scope_and_current_address() -> Result<(), Error> {
        let local = "[fe80::10%7]:6666".parse().map_err(io::Error::other)?;
        let other_link = "[fe80::10%8]:6666".parse().map_err(io::Error::other)?;

        let row = advertised(local, Some(b"interface-7".to_vec()));
        let other = advertised(other_link, Some(b"interface-8".to_vec()));
        assert_eq!(row.endpoint, local);
        assert_eq!(row.url(), b"ip+udp://[fe80::10]:6666");
        let remote = hint(b"ip+udp://[fe80::1]:6666", 1)?;
        assert!(hint(b"ip+udp://[fe80::1%8]:6666", 1).is_err());
        assert!(hint(b"ip+udp://[fe80::1%258]:6666", 1).is_err());
        let current = Snapshot::new(vec![row.clone()])?;
        let other_current = Snapshot::new(vec![other.clone()])?;
        let scope = current.advertised_scope(local);
        assert_eq!(scope, NonZeroU32::new(7));
        assert_eq!(other_current.advertised_scope(local), None);
        let received = "[fe80::1%7]:6666".parse().map_err(io::Error::other)?;
        let peer = PeerEndpoint::received(received)?;
        assert_eq!(remote.route(scope)?, peer);
        assert_eq!(
            PeerEndpoint::received("[fe80::1]:6666".parse().map_err(|_| Fault::InvalidInput)?),
            Err(Fault::InvalidInput)
        );
        assert_eq!(peer.check_link(None), Err(Fault::NotReady));
        assert_eq!(
            peer.check_link(Some(&other_current)),
            Err(Fault::Unsupported)
        );
        assert_eq!(peer.check_link(Some(&current)), Ok(()));
        assert_eq!(
            hint(b"ip+udp://192.0.2.1:6666", 1)?
                .route(None)?
                .check_link(None),
            Ok(())
        );
        assert_eq!(remote.route(None), Err(Fault::Unsupported));
        assert!(!same_links(
            std::slice::from_ref(&row),
            std::slice::from_ref(&other)
        ));
        assert!(!same_links(
            std::slice::from_ref(&row),
            &[advertised(local, Some(b"another-interface".to_vec()))],
        ));
        assert_eq!(
            wire_urls(&[row, other]).collect::<Vec<_>>(),
            [b"ip+udp://[fe80::10]:6666"]
        );
        Ok(())
    }
}
