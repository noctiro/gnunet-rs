//! Official CADET channel ownership and local flow control.
//!
//! The host owns the original physical MQ, immutable outgoing frames and
//! partial native cursors. This crate schedules no I/O, clock or background task.
//! A complete IPC write is never remote application delivery. A service ACK is
//! only one additional local send credit. No Rust token is serialized on wire.
//! `service` owns local IPC and plaintext channel state. `peer-engine` adds
//! peer connections and authenticated tunnels.
#![no_std]
#![forbid(unsafe_code)]

#[cfg(all(feature = "service", feature = "alloc"))]
extern crate alloc;

#[cfg(feature = "service")]
mod payload;

pub mod client;
#[cfg(feature = "peer-engine")]
pub mod connection;
#[cfg(feature = "service")]
pub mod peer;
#[cfg(feature = "service")]
pub mod service;
/// Caller-storage CADET Axolotl mechanism and explicit KX/rekey controller.
#[cfg(feature = "peer-engine")]
pub mod tunnel;

/// Actual bounded official non-DHT event observations.
#[cfg(feature = "service")]
pub mod statistics;
