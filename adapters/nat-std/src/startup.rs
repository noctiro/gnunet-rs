//! Shared NAT listener policy and lifecycle.
mod drive;
mod settings;

pub(crate) use drive::{Drive, Turn, turn};

#[cfg(all(feature = "service", feature = "program"))]
pub(crate) use settings::ProviderSettings;
#[cfg(feature = "program")]
pub use settings::Settings;
#[cfg(feature = "program")]
pub(crate) use settings::Work;

#[cfg(feature = "service")]
mod embedded;
#[cfg(feature = "service")]
pub use embedded::{EmbeddedFailure, EmbeddedSettings, serve_embedded};
