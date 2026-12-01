//! Official GNUnet wire formats, registry and microsecond time encodings.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod official;
pub use official::*;
