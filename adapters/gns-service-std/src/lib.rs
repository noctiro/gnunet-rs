//! Owned GNS service business state around the actual pure resolver.
//!
//! Explicit business/dependency owners and the official GNS IPC frontend.
//! The startup host drives and closes the original broker on the caller's clock.
//! Full DNS security is supplied by the separately installed validating factory;
//! IPC readiness alone is no proof of runtime or mixed-node interoperability.
#![forbid(unsafe_code)]
pub mod auxiliary;
pub mod dependencies;
mod expiry_checkpoint;
/// Actual DNS PRE_RESOLUTION callbacks sharing the business Manager.
pub mod interceptor;
pub mod manager;
pub mod ports;
pub mod refresh;
pub mod server;
pub mod startup;
#[cfg(test)]
mod test_support;
pub use expiry_checkpoint::ExpiryCheckpointError;
pub use gnunet_gns::{DnsPolicy, EffectId, Failure, Instance, Limits, Lookup, QueryId, Record};
pub use manager::{Cause, Event, Manager};
pub use ports::{
    Bounds, Close, NativeFailure, Operation, Provider, RefreshEffect, RefreshProvider, Shared,
    Value,
};
