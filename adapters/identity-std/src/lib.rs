//! Bounded actual GNUnet v0.29.1 IDENTITY SERVICE with independent marked store.
#![cfg(any(unix, windows))]
#![forbid(unsafe_code)]
/// Actual private Rust store, durable snapshot publication and retained uncertainty.
pub mod backend;
/// Recovery of a canonical inventory and its original writer lease.
pub mod database;
mod error;
/// Actual accepted MQ, bounded snapshot cursors and original persistence receipts.
pub mod server;
mod snapshot;

pub use error::Error;
/// Explicit single-worker ownership; no service constructor spawns a thread.
pub mod worker;
