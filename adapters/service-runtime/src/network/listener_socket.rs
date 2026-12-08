//! Bind TCP listeners and datagram sockets to one native IP family each.

use super::{
    BindAttemptError, IpFamily, SocketOpenError, SocketPolicy, link_local_zone,
    validate_portable_unicast,
};
use socket2::Socket;
use std::{
    fmt, io,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6, TcpListener, UdpSocket},
};

const TCP_ACCEPT_BACKLOG: i32 = 5;

/// A native Internet bind request. Only a link-local IPv6 bind takes a zone.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BindAddress(SocketAddr);

impl BindAddress {
    /// Validate the address before opening or protecting the socket.
    /// An unspecified IP and port zero are allowed for binding.
    pub fn new(address: SocketAddr) -> io::Result<Self> {
        if let SocketAddr::V6(v6) = address
            && v6.ip().is_unicast_link_local()
        {
            if link_local_zone(address).is_none() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "link-local bind requires a local interface index and no flow label",
                ));
            }
        } else {
            validate_portable_unicast(address)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        }
        Ok(Self(address))
    }

    /// Bind to all local addresses of one native family.
    #[must_use]
    pub const fn wildcard(port: u16, family: IpFamily) -> Self {
        Self(match family {
            IpFamily::V4 => SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, port)),
            IpFamily::V6 => SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, port, 0, 0)),
        })
    }

    /// The original checked address, including its native IPv6 scope.
    #[must_use]
    pub const fn address(self) -> SocketAddr {
        self.0
    }

    /// Select a port without changing the checked IP address or interface zone.
    #[must_use]
    pub fn with_port(self, port: u16) -> Self {
        let mut address = self.0;
        address.set_port(port);
        Self(address)
    }

    fn complete(self, observed: SocketAddr) -> io::Result<BoundEndpoint> {
        let requested = self.0;
        if observed.ip() != requested.ip()
            || observed.port() == 0
            || requested.port() != 0 && observed.port() != requested.port()
            || matches!((requested, observed), (SocketAddr::V6(requested), SocketAddr::V6(observed))
                if observed.flowinfo() != 0
                    || observed.scope_id() != 0 && observed.scope_id() != requested.scope_id())
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "socket local address disagrees with its bind request",
            ));
        }
        // A successful explicit bind owns the requested zone even on kernels
        // that omit it from getsockname. Retain only the observed port.
        let mut address = requested;
        address.set_port(observed.port());
        Ok(BoundEndpoint(address))
    }
}

/// The checked local endpoint of the original socket returned by a bind.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct BoundEndpoint(SocketAddr);

impl BoundEndpoint {
    /// The actual bound port and original native interface scope.
    #[must_use]
    pub const fn address(self) -> SocketAddr {
        self.0
    }
}

/// Preserve open failures and distinguish a genuinely occupied bind address
/// from failures preparing or operating on the socket.
#[derive(Debug)]
pub enum BindError {
    /// Socket creation or required application protection failed.
    Open(SocketOpenError),
    /// The native bind operation reported that the requested address was in use.
    AddressInUse(io::Error),
    /// Another native operation on the original socket failed.
    Native(io::Error),
}

impl fmt::Display for BindError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Open(error) => error.fmt(formatter),
            Self::AddressInUse(error) | Self::Native(error) => error.fmt(formatter),
        }
    }
}

impl std::error::Error for BindError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Open(error) => Some(error),
            Self::AddressInUse(error) | Self::Native(error) => Some(error),
        }
    }
}

impl From<BindError> for io::Error {
    fn from(error: BindError) -> Self {
        match error {
            BindError::Open(error) => error.into(),
            BindError::AddressInUse(error) | BindError::Native(error) => error,
        }
    }
}

impl From<BindError> for BindAttemptError<io::Error> {
    fn from(error: BindError) -> Self {
        match error {
            BindError::Open(SocketOpenError::FamilyUnavailable(error)) => {
                Self::FamilyUnavailable(error)
            }
            other => Self::Failed(other.into()),
        }
    }
}

/// Open and protect the original socket, then bind and listen in its native
/// family. The caller owns reactor registration and may defer it until startup.
///
/// # Errors
/// Returns the original open, protection, option, bind, listen, or local-address failure.
pub fn tcp(
    address: BindAddress,
    policy: &SocketPolicy,
) -> Result<(TcpListener, BoundEndpoint), BindError> {
    let socket = policy.open_tcp(address.0).map_err(BindError::Open)?;
    #[cfg(unix)]
    socket.set_reuse_address(true).map_err(BindError::Native)?;
    socket.set_nonblocking(true).map_err(BindError::Native)?;
    bind(&socket, address)?;
    socket
        .listen(TCP_ACCEPT_BACKLOG)
        .map_err(BindError::Native)?;
    let socket: TcpListener = socket.into();
    let bound = address
        .complete(socket.local_addr().map_err(BindError::Native)?)
        .map_err(BindError::Native)?;
    Ok((socket, bound))
}

/// Open and protect the original datagram socket and bind in its native family.
/// The caller owns nonblocking mode, bound-address inspection and reactor registration.
///
/// # Errors
/// Returns the original open, protection, option, or bind failure.
pub fn bind_datagram(address: BindAddress, policy: &SocketPolicy) -> Result<UdpSocket, BindError> {
    let socket = policy.open_udp(address.0).map_err(BindError::Open)?;
    bind(&socket, address)?;
    Ok(socket.into())
}

/// Open and bind a nonblocking datagram socket and report its bound endpoint.
/// The caller owns protocol options, receive buffers and reactor registration.
///
/// # Errors
/// Returns the original open, protection, option, bind, or local-address failure.
pub fn udp(
    address: BindAddress,
    policy: &SocketPolicy,
) -> Result<(UdpSocket, BoundEndpoint), BindError> {
    let socket = bind_datagram(address, policy)?;
    socket.set_nonblocking(true).map_err(BindError::Native)?;
    let bound = address
        .complete(socket.local_addr().map_err(BindError::Native)?)
        .map_err(BindError::Native)?;
    Ok((socket, bound))
}

fn bind(socket: &Socket, address: BindAddress) -> Result<(), BindError> {
    #[cfg(windows)]
    {
        use std::os::windows::io::AsSocket;
        gnunet_native::network::set_exclusive_address_use(socket.as_socket())
            .map_err(BindError::Native)?;
    }
    // Each requested family owns an independent listener, even for wildcards.
    // Do this before bind; the host's default may allow IPv4-mapped traffic.
    if address.0.is_ipv6() {
        socket.set_only_v6(true).map_err(BindError::Native)?;
    }
    socket.bind(&address.0.into()).map_err(|error| {
        if error.kind() == io::ErrorKind::AddrInUse {
            BindError::AddressInUse(error)
        } else {
            BindError::Native(error)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::num::NonZeroU32;

    #[test]
    fn original_scoped_bind_preserves_its_port_and_zone() -> Result<(), Box<dyn std::error::Error>>
    {
        let requested = BindAddress::new("[fe80::1%7]:0".parse()?)?;
        let bound = requested.complete("[fe80::1]:2086".parse()?)?;
        assert_eq!(bound.address(), "[fe80::1%7]:2086".parse()?);
        assert_eq!(link_local_zone(bound.address()), NonZeroU32::new(7));
        assert_eq!(bound, requested.complete(bound.address())?);
        for other in [
            "[fe80::1%8]:2086",
            "[fe80::2]:2086",
            "[fe80::1]:0",
            "127.0.0.1:2086",
        ] {
            assert_eq!(
                requested
                    .complete(other.parse()?)
                    .err()
                    .map(|error| error.kind()),
                Some(io::ErrorKind::InvalidData)
            );
        }
        assert!(BindAddress::new("[fe80::1]:0".parse()?).is_err());
        Ok(())
    }

    #[test]
    fn unscoped_bind_accepts_only_its_native_endpoint() -> Result<(), Box<dyn std::error::Error>> {
        for (bind, observed) in [("0.0.0.0:0", "0.0.0.0:2086"), ("[::]:0", "[::]:2086")] {
            let observed = observed.parse()?;
            let bound = BindAddress::new(bind.parse()?)?.complete(observed)?;
            assert_eq!(bound.address(), observed);
            assert!(link_local_zone(bound.address()).is_none());
        }
        let fixed = BindAddress::new("[::1]:2086".parse()?)?;
        assert!(fixed.complete("[::1]:2087".parse()?).is_err());
        assert!(fixed.complete("[::1%7]:2086".parse()?).is_err());
        assert!(BindAddress::new("[2001:db8::1%7]:2086".parse()?).is_err());
        Ok(())
    }
}
