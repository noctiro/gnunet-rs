//! Name-based GNS queries composed from the original native IPC clients.
//!
//! The isolated GNS client remains in `gnunet-gns-client-host`; this layer owns
//! name routing, configuration and IDENTITY-to-GNS query composition.

/// Lookup using a public-key, configured, or IDENTITY suffix.
pub mod lookup;
