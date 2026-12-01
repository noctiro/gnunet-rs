//! Bounded online DNS-to-NAMESTORE business state and public record conversion.
//! Native callbacks, keys, source lifetimes and owned record payloads remain in
//! the caller. A queued action is never a DNS response or mutation receipt.
#![no_std]
#![forbid(unsafe_code)]
#[cfg(feature = "alloc")]
extern crate alloc;
pub use gnunet_types::Error;
mod types;
pub use types::*;
#[cfg(feature = "alloc")]
mod core;
#[cfg(feature = "alloc")]
pub use core::{CacheState, Core, ZoneFacts};
pub mod conversion;
