//! Actual bounded official NAMECACHE service over shared original MQ owners.
//! Service instances can use volatile memory, a flat file, SQLite or PostgreSQL.
#![forbid(unsafe_code)]
mod dispatch;
#[cfg(any(unix, windows))]
pub mod embedded;
#[cfg(test)]
mod model;
/// Caller-driven accepted connections, bounded TX, expiry and source cleanup.
pub mod server;
#[cfg(test)]
mod test_support;
