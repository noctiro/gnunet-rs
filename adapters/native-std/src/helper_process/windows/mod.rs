//! Original Windows helper output stream and console termination registration.
mod output;
mod signals;
pub use output::{Output, State};
pub use signals::Signals;
