//! Official GNUnet CORE peer protocol with explicit time, entropy and storage.
//! Codec or cryptographic success does not certify a complete CORE service/node.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

/// Single-peer CORE driving over an already validated direct transport.
pub mod direct_peer;
mod receive_buffer;
pub mod record;
pub mod session;
pub mod wire;
