//! Native caller-driven PEERSTORE IPC, optional bootstrap import and standalone storage.
#![forbid(unsafe_code)]

/// Default interval between expiration sweeps, in microseconds.
pub const DEFAULT_MAINTENANCE_MICROS: u64 = 300_000_000;

#[cfg(feature = "service")]
pub mod backend;
#[cfg(feature = "bootstrap")]
pub mod bootstrap;
mod connections;
pub mod embedded;
#[cfg(feature = "service")]
pub mod server;
#[cfg(feature = "service")]
pub mod worker;
