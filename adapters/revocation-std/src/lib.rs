//! Actual REVOCATION service composition. Durable accepted facts, fresh actual
//! proof checks, native IPC replies and CORE/SETU local writes remain distinct.
#![forbid(unsafe_code)]
pub mod configuration;
#[cfg(any(unix, windows))]
pub mod embedded;
mod inventory;
pub mod server;
#[cfg(test)]
mod test_support;
pub mod verification;
pub use inventory::{Inventory, StoredFact};
