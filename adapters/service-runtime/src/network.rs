//! Socket preparation, datagram I/O and native address encoding.
use gnunet_native::{
    addresses::internet_address_families,
    interfaces::{self, InterfaceAddress, Scope},
    network::{SocketAddressHeader, socket_address_header, unix_address_layout},
};
use gnunet_types::Error;
use gnunet_wire::official::{
    communicator::IpNetwork,
    nat::{Endian, Profile},
};
use std::net::SocketAddr;

mod bind_plan;
pub use bind_plan::{BindAttemptError, IpBindPlan};
mod bindings;
pub use bindings::{IpBindings, IpFamilies, IpFamily};
mod interface_refresh;
pub use interface_refresh::{InterfaceRefresh, InterfaceRefreshResult};
mod link_local;
pub mod listener_socket;
pub use link_local::{LinkLocalEndpoint, link_local_zone, numeric_label};
mod portable;
pub use portable::{PortableEndpoint, validate_portable_unicast};
mod datagram;
pub use datagram::{
    DatagramLease, DatagramPayload, DatagramRead, DatagramReceiveError, DatagramScratch,
    ReceivedDatagram,
};
mod socket_policy;
pub use socket_policy::{SocketOpenError, SocketPolicy};
mod unix_path;
pub use unix_path::shorten_unixpath;

/// Map an observed native IP scope into a TRANSPORT network category.
pub fn ip_network(rows: Option<&[InterfaceAddress]>, remote: SocketAddr) -> IpNetwork {
    match interfaces::classify(rows, remote) {
        Some(Scope::Loopback) => IpNetwork::Loopback,
        Some(Scope::Local) => IpNetwork::Lan,
        Some(Scope::External) => IpNetwork::Wan,
        None => IpNetwork::Unspecified,
    }
}

/// Select the socket ABI used by GNUnet IPC and address signatures on this host.
pub const fn native_sockaddr_profile() -> Result<Profile, Error> {
    let Some(header) = socket_address_header() else {
        return Err(Error::Unsupported);
    };
    let (ipv4, ipv6) = internet_address_families();
    let unix_bytes = unix_address_layout().sockaddr_bytes;
    let endian = if cfg!(target_endian = "little") {
        Endian::Little
    } else {
        Endian::Big
    };
    match (header, ipv4, ipv6, unix_bytes) {
        (SocketAddressHeader::NativeFamily, 2, 10, 110) => Ok(Profile::linux(endian)),
        (SocketAddressHeader::NativeFamily, 2, 23, 110) => Ok(Profile::windows(endian)),
        (SocketAddressHeader::LengthAndFamily, 2, 30, 106) => Ok(Profile::darwin(endian)),
        (SocketAddressHeader::LengthAndFamily, 2, 28, 106) => Ok(Profile::freebsd(endian)),
        _ => Err(Error::Unsupported),
    }
}

#[cfg(all(
    test,
    any(
        windows,
        target_os = "linux",
        target_os = "android",
        target_vendor = "apple",
        target_os = "freebsd"
    )
))]
mod tests {
    use super::{Endian, Profile, native_sockaddr_profile};

    #[test]
    fn nat_profile_matches_target_socket_abi() {
        let order = if cfg!(target_endian = "little") {
            Endian::Little
        } else {
            Endian::Big
        };
        #[cfg(windows)]
        let expected = Profile::windows(order);
        #[cfg(any(target_os = "linux", target_os = "android"))]
        let expected = Profile::linux(order);
        #[cfg(target_vendor = "apple")]
        let expected = Profile::darwin(order);
        #[cfg(target_os = "freebsd")]
        let expected = Profile::freebsd(order);
        assert_eq!(native_sockaddr_profile(), Ok(expected));
    }
}
