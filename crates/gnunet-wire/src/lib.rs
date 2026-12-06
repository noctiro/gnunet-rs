//! Official GNUnet wire formats and shared raw IP codecs.
//!
//! Enable `namestore` for NAMESTORE IPC or `messenger-records` for MESSENGER
//! record payloads. Both use the shared GNS record codec without requiring
//! allocation. MESSENGER IPC and message framing are available by default.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod ip;
pub mod official;
pub use official::*;
