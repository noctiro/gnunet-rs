//! Configured DHT over the same native protocol owner in both host modes.
mod control;
mod embedded;
mod foreground;
#[cfg(feature = "program")]
pub mod process;
mod settings;

pub use embedded::{EmbeddedSettings, LocalEndpoints, serve_embedded};
pub use settings::Settings;

type Cause = Box<dyn std::error::Error>;

/// Local identity selected by verified PILS and the available native underlay.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ready {
    /// The actual DHT peer identity at first readiness.
    pub peer: [u8; 32],
}
