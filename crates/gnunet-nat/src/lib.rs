//! GNUnet NAT: bounded pure protocol primitives and address-registration state.
//! No sockets, scheduler, subprocess, privilege or implicit success lives here.
#![no_std]
#![forbid(unsafe_code)]
#[cfg(feature = "alloc")]
extern crate alloc;
pub use gnunet_types::Error;
/// Portable Internet address fields, classification and binding policy.
pub mod address;
/// Public util burst datagrams and finite RTT synchronization; unauthenticated.
pub mod burst;
/// Exact official traversal ICMP packet formats; these are not authenticated.
pub mod icmp;
/// Actual bounded registration/provider/address state and notification queue.
#[cfg(feature = "alloc")]
pub mod state;
/// Standard STUN framing, padded attributes and transaction-bound observations.
pub mod stun;

/// TCP or UDP for a port binding, NAT registration or reachability test.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PortProtocol {
    /// IPPROTO_TCP6.
    Tcp,
    /// IPPROTO_UDP17.
    Udp,
}
impl PortProtocol {
    /// Actual IP protocol number.
    pub const fn number(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
        }
    }
    /// Protocol name used in IGD port mapping requests.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        }
    }
}
