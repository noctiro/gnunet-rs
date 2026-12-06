//! Native DATASTORE client, storage and generic service capabilities.
#![forbid(unsafe_code)]

/// Synchronous native storage over a checkpoint and write-ahead log.
#[cfg(feature = "backend")]
pub mod backend;
#[cfg(feature = "client")]
mod client;
/// Native IPC service over an explicitly supplied storage backend.
#[cfg(feature = "server")]
pub mod server;

#[cfg(feature = "client")]
pub use client::{
    Client, Completion, DataHeader, EndpointSource, Error, Instance, Interruption, Limits, Loss,
    Operation, Outcome, PreparedPut, ProtocolClient, ProtocolLimits, PutBuffer, Request,
    Reservation, ReservationSlot, Response, Slot, Step, Taken,
};
