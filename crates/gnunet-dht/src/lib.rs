//! Official DHT/R5N protocol mechanisms and bounded service state.
//!
//! The default profile provides allocation-free routing and path verification.
//! `alloc` enables local and network service owners with caller-supplied block
//! validation; `builtin-blocks` supplies the GNUnet BLOCK registry adapter.
#![no_std]
#![forbid(unsafe_code)]
#[cfg(feature = "alloc")]
extern crate alloc;
/// Optional bounded local service and real volatile cache.
#[cfg(feature = "alloc")]
pub mod service;
/// Original peer-source routing, reverse routes and local service integration.
#[cfg(feature = "alloc")]
pub use service::network;

/// Exact purpose-6 path signing regions and verification.
pub mod path;
/// Allocation-free peer Bloom, XOR distance and R5N forwarding plans.
pub mod routing;
