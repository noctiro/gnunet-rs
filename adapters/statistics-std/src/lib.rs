//! Official GNUnet local/TCP STATISTICS IPC on native hosts.
//!
//! One-shot clients retain original deadlines and retire canceled admitted I/O.
//! Persistent clients retain their own scheduling, reconnection and epoch state.
#![forbid(unsafe_code)]
#![cfg(any(unix, windows))]
mod client;
mod error;
mod framing;
pub mod handle;
pub mod producer;
#[cfg(feature = "server")]
pub mod server;
mod watch;
pub use client::StatisticsClient;
pub use error::IpcError;
pub use watch::StatisticsWatchClient;
