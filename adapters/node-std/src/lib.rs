//! Caller-driven composition of an in-process GNUnet peer.
#![forbid(unsafe_code)]
#![cfg(any(unix, windows))]

mod communicators;
mod lifecycle;
mod names;
mod network;
mod runtime;
mod settings;

pub use communicators::{CommunicatorSelection, IpListenerSelection, TcpSelection, UnixSelection};
#[cfg(feature = "nat-reversal")]
pub use gnunet_nat_host::settings::HelperPrograms as NatHelperPrograms;
pub use gnunet_nat_host::settings::Reversal as NatReversal;
pub use gnunet_quic_communicator_host::Bindings as QuicBindings;
pub use gnunet_resolver_host::MachineInputs;
#[cfg(feature = "system-dns")]
pub use gnunet_resolver_host::SystemDns;
pub use gnunet_resolver_host::startup::Upstreams;
#[cfg(all(
    feature = "system-dns",
    any(
        all(target_os = "linux", not(target_env = "ohos")),
        target_os = "freebsd"
    )
))]
pub use gnunet_resolver_host::{SYSTEM_DNS_WORKER_ARGUMENT, serve_system_dns_worker};
pub use gnunet_service_runtime::network::{IpBindings, IpFamilies, SocketPolicy};
pub use gnunet_vpn_host::coordinator::provider::Provider as VpnProvider;
pub use lifecycle::{Failure, FailureCause, Service, ServiceFailure};
pub use network::{NetworkChangeNotifier, NetworkChanges, network_changes};
pub use settings::{Node, Paths, ResolverInputs, Settings, Timing};

/// Verified local readiness from the original service owners.
#[derive(Debug)]
pub struct Ready {
    /// The peer identity agreed by PILS, TRANSPORT, CORE and the communicators.
    pub peer: [u8; 32],
    /// The TCP communicator's actual endpoints, empty without a TCP listener.
    pub tcp_addresses: Vec<std::net::SocketAddr>,
    /// The UDP communicator's actual endpoints, empty when UDP is disabled.
    pub udp_addresses: Vec<std::net::SocketAddr>,
    /// The raw QUIC communicator's actual endpoints, empty when disabled.
    pub quic_addresses: Vec<std::net::SocketAddr>,
    /// The HTTP/3 communicator's actual endpoints, empty when disabled.
    pub http3_addresses: Vec<std::net::SocketAddr>,
    /// The UNIX testing communicator's payload MTU when configured.
    pub unix_mtu: Option<std::num::NonZeroU16>,
    /// The configured application VPN accepted its original route plan and CADET is live.
    pub vpn_ready: bool,
}

/// Clean retirement of the node and its original service owners.
#[derive(Debug)]
pub enum Exit {
    /// The host stopped before node readiness.
    BeforeReady,
    /// The node completed readiness and later retired.
    AfterReady(Ready),
}
