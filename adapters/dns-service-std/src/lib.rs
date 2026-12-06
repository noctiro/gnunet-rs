//! Caller-driven production DNS interception SERVICE, actual privileged Rust
//! helper and DNSSTUB ports. No client protocol, resolver or task is hidden.
#![deny(unsafe_code)]
use gnunet_dns_config::UPSTREAM_SOCKETS;
pub use gnunet_dns_interception as core;
/// Standard or provider-native DNSSTUB I/O over the shared bounded owner.
pub mod upstream;
pub use upstream::{Upstream, UpstreamRetirement};
#[cfg(any(
    all(
        feature = "configured",
        not(any(target_os = "ios", target_os = "visionos"))
    ),
    apple_dns_proxy
))]
pub mod configured;
#[cfg(apple_dns_proxy)]
pub mod flow_relay;
#[cfg(dns_packet_sources)]
mod gateway;
pub mod packet;
#[cfg(apple_dns_proxy)]
pub use packet_source::{FlowLimits, FlowRetirement, RejectedFlow};
#[cfg(dns_packet_sources)]
mod packet_source;
#[cfg(windows)]
pub use packet_source::{CaptureRetirement, WfpLimits, WfpRetirement};
#[cfg(dns_packet_sources)]
pub use packet_source::{PacketExposure, PacketSource, Retirement};
#[cfg(target_os = "linux")]
pub use packet_source::{
    TransparentFamilies, TransparentInterfaces, TransparentPort, TransparentRetirement,
};
#[cfg(all(
    target_os = "linux",
    any(feature = "helper-backend", feature = "unix-helper-process")
))]
mod helper_group;
#[cfg(all(
    feature = "helper-backend",
    any(target_os = "linux", target_os = "macos", target_os = "freebsd")
))]
pub mod platform;
mod server;
#[cfg(dns_helper_source)]
mod transport;
#[cfg(dns_packet_sources)]
pub use gateway::{Gateway, GatewayLimits, GatewayProgress, GatewayReport, RejectedGateway};
pub use server::{Error, Event, Limits, Progress, Report, Server};
#[cfg(dns_helper_source)]
pub use transport::{Helper, HelperEvent, HelperExit, HelperOptions};
