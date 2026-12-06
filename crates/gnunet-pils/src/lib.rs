//! Official peer identity lifecycle, separated from persistence, IPC and scheduling.
//! Profile selection is explicit: failed verification never tries another profile.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

#[cfg(feature = "active-identity")]
mod active_identity;
/// Typed allocation-free client ownership over the official PILS IPC.
pub mod client;
#[cfg(feature = "derivation")]
mod derivation;
mod profile;
#[cfg(feature = "service")]
mod service;
mod storage;

#[cfg(feature = "active-identity")]
pub use active_identity::ActiveIdentity;
#[cfg(feature = "derivation")]
pub use derivation::MasterKey;
/// Explicit public HELLO parsing and canonical-address resource limits.
pub use gnunet_hello::Limits as HelloLimits;
pub use profile::Profile;
#[cfg(all(feature = "service", feature = "alloc"))]
pub use service::HeapService;
#[cfg(all(feature = "service", feature = "shared-frame"))]
pub use service::SharedService;
#[cfg(feature = "service")]
pub use service::{Action, FixedService, Service};
pub use storage::EncodedStorage;

/// Reference HELLO validity: two days in microseconds.
pub const HELLO_LIFETIME: u64 = gnunet_hello::ADDRESS_EXPIRATION.as_micros();
