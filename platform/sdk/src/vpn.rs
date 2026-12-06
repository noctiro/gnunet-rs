//! C types and internal modules for an application-owned VPN provider.

use gnunet_vpn::{Address, Prefix};
use gnunet_vpn_host::coordinator::provider::RequestId;

mod control;
#[expect(
    unsafe_code,
    reason = "C exports borrow raw memory and transfer opaque owners"
)]
mod ffi;
#[cfg(unix)]
#[expect(
    unsafe_code,
    reason = "The socket callback owner invokes the caller's C functions"
)]
mod protection;

pub use control::GnVpn;
#[cfg(unix)]
pub use protection::GnSocketProtection;

const WAIT: i32 = 3;
const WOULD_BLOCK: i32 = 4;
const EXPIRED: i32 = 5;
const RETIRED: i32 = 6;

/// Application VPN transport and queue bounds.
#[repr(C)]
pub struct GnVpnOptions {
    packet_source: u32,
    maximum_packet: u16,
    ingress_packets: u16,
}

/// The original VPN source and operation revision.
#[repr(C)]
#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub struct GnVpnToken {
    epoch: u64,
    revision: u64,
}

impl From<RequestId> for GnVpnToken {
    fn from(id: RequestId) -> Self {
        Self {
            epoch: id.epoch().get(),
            revision: id.revision().get(),
        }
    }
}

/// Canonical network and interface address for an optional IP family.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnVpnPrefix {
    family: u8,
    bits: u8,
    network: [u8; 16],
    interface_address: [u8; 16],
}

impl From<Prefix> for GnVpnPrefix {
    fn from(prefix: Prefix) -> Self {
        let mut exported = Self {
            bits: prefix.bits,
            ..Self::default()
        };
        match (prefix.network, prefix.interface) {
            (Address::V4(network), Address::V4(interface)) => {
                exported.family = 4;
                exported.network[..4].copy_from_slice(&network);
                exported.interface_address[..4].copy_from_slice(&interface);
            }
            (Address::V6(network), Address::V6(interface)) => {
                exported.family = 6;
                exported.network = network;
                exported.interface_address = interface;
            }
            _ => {}
        }
        exported
    }
}

/// An actual original application-provider command.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct GnVpnCommand {
    kind: u32,
    mtu: u32,
    token: GnVpnToken,
    ipv4: GnVpnPrefix,
    ipv6: GnVpnPrefix,
    packet_len: u32,
    remaining_ms: u32,
}

#[cfg(all(test, unix))]
#[expect(unsafe_code, reason = "The SDK fixture exercises the exported C calls")]
mod tests;
