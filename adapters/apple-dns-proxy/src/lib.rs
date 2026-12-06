//! Original Apple DNS provider flows, connections and bounded SDK operations.
//!
//! The base library supplies checked settings without linking Apple frameworks.
//! The provider and control roles retain their native resources through callback
//! retirement, even when a caller drops its wait.
#![cfg(any(
    target_os = "macos",
    all(target_os = "ios", not(target_abi = "macabi")),
    target_os = "visionos"
))]

mod limits;
mod site_local;

pub use limits::{MAX_TCP_CHUNK_BYTES, ReadLimits};
pub use site_local::SiteLocalInterface;

/// Containing-application identity and the native AppKit event loop.
#[cfg(all(target_os = "macos", feature = "control"))]
pub mod application;
#[cfg(any(feature = "provider", all(target_os = "macos", feature = "control")))]
mod callback;
#[cfg(any(feature = "provider", all(target_os = "macos", feature = "control")))]
mod completion;
#[cfg(feature = "provider")]
mod connection;
#[cfg(any(feature = "provider", all(target_os = "macos", feature = "control")))]
#[expect(
    unsafe_code,
    reason = "Retain the SDK NSError while the Objective-C callback owns its original reference; link the framework providing both DNS roles"
)]
mod error;
/// Explicit original system-extension activation and deactivation requests.
#[cfg(all(target_os = "macos", feature = "control"))]
pub mod extension;
#[cfg(feature = "provider")]
mod flow;
#[cfg(feature = "provider")]
mod input;
#[cfg(any(feature = "provider", all(target_os = "macos", feature = "control")))]
mod lifetime;
/// Serialized DNS proxy preference operations and their original completions.
#[cfg(all(target_os = "macos", feature = "control"))]
pub mod management;
#[cfg(feature = "provider")]
mod multicast;
#[cfg(any(
    all(target_os = "macos", any(feature = "control", feature = "provider")),
    all(test, feature = "provider")
))]
mod native_class;
/// Native provider class, bounded controller and original lifecycle obligations.
#[cfg(feature = "provider")]
pub mod provider;
#[cfg(feature = "provider")]
#[expect(
    unsafe_code,
    reason = "Narrow typed Objective-C and Network SDK boundary; retained native owners and exact selectors are checked before use"
)]
mod sdk;
#[cfg(feature = "provider")]
mod tcp;

#[cfg(feature = "provider")]
pub use connection::{Connection, ConnectionRetirement, Received as ConnectionReceived};
#[cfg(any(feature = "provider", all(target_os = "macos", feature = "control")))]
pub use error::NativeError;
#[cfg(feature = "provider")]
pub use flow::{Retirement, UdpFlow, WriteRejected};
#[cfg(feature = "provider")]
pub use input::{Datagram, FlowId, Read, ReadBatch, ReadDatagram, ReplyEndpoint};
#[cfg(feature = "provider")]
pub use multicast::{MulticastEvent, MulticastRequest, MulticastRetirement};
#[cfg(feature = "provider")]
pub use tcp::{
    SiteLocalTcpAuthority, SiteLocalTcpRoute, TcpFlow, TcpInterfaceObservedAt, TcpRead,
    TcpRetirement,
};
