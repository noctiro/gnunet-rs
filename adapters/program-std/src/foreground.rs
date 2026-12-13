//! Caller-owned foreground scheduling and stop control.

#[cfg(feature = "resolver-broker")]
mod scheduled;
#[cfg(feature = "resolver-broker")]
pub use scheduled::{Completion, Shutdown, run, run_retained};

#[cfg(feature = "parent-stop")]
mod stop;
#[cfg(feature = "parent-stop")]
pub use stop::Stop;
