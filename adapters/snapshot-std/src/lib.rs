//! Caller-owned fenced snapshots and rooted object selections.
//! Business state, secret interpretation, IPC and service runtimes stay outside.
#![cfg(any(unix, windows))]
#![forbid(unsafe_code)]
/// Marker-qualified storage and durable receipts.
pub mod backend;
/// Shared in-memory storage and streamed edits for fixed-width public catalogs.
pub mod fixed_rows;
/// Explicit bounded single-worker admission, drain and actual thread join.
#[cfg(feature = "worker")]
pub mod worker;
pub use backend::Namespace;
