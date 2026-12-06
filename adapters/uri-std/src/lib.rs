//! One shared configured URI selection and original-child dispatcher; no shell.
#![forbid(unsafe_code)]
mod child;
mod control;
mod dispatcher;
mod settings;
pub use child::StopMethod;
pub use dispatcher::{Bounds, Cause, CloseReport, DispatchFailure, Dispatcher, Report, Stop};
pub use settings::Settings;

#[cfg(test)]
mod selection_tests;
