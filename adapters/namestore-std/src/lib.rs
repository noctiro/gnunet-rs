//! Actual caller-driven official NAMESTORE SERVICE using one explicit fenced
//! storage worker. The caller supplies the runtime and listeners.
#![cfg(any(unix, windows))]
#![forbid(unsafe_code)]
/// Open and maintain the same authoritative store used by the service.
pub use gnunet_namestore_storage::database;
pub use gnunet_snapshot_host::backend;
mod error;
pub use error::Error;
pub mod server;
pub mod worker;
pub use gnunet_namestore::critical_type;
