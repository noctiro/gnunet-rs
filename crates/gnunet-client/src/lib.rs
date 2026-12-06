//! Official GNUnet service protocols with allocation-free defaults.
//!
//! These clients use GNUnet v0.29.1 IPC messages. They do not speak
//! private wire formats, start a C daemon, or implement the peer services themselves.
//! Enable `gns` to use the allocation-free GNS lookup client and its record codec.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(feature = "alloc")]
extern crate alloc;

pub mod core;
#[cfg(feature = "gns")]
pub mod gns;
pub mod nse;
pub mod resolver;
pub mod resolver_handle;
pub mod statistics;
pub mod statistics_handle;
pub mod transport;

mod statistics_owner;

/// Official DATASTORE service wire/client operations.
pub mod datastore;
