//! Native IPC host for the TRANSPORT engine.
//! Callers supply address storage and discovery through explicit ports.
#![forbid(unsafe_code)]
mod framed;
mod server;
#[cfg(test)]
mod test_support;
mod turn;
pub use server::dv_bridge;
pub use server::{
    AddressStore, AddressWrite, DvRetirementWork, NativeGuardEvent, NativeLimits, NativeRetirement,
    RetirementCause, Server, Step,
};
pub use turn::{NativeTurn, NativeWork, TurnProgress};

#[cfg(test)]
mod framing_regression;

/// Caller-driven application address discovery and bounded source ports.
pub mod discovery;

/// Native clock coordinates shared by TRANSPORT hosts.
pub mod clock;
/// Bounded timer and retry cadence shared by TRANSPORT hosts.
pub mod maintenance;
