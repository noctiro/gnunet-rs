//! Native detached re-exec and supervised original-process console transition.
mod console;
#[cfg(feature = "supervisor")]
mod launch;
#[cfg(feature = "supervisor")]
mod retire;
pub use console::{ConsoleDetachFailure, DetachedStderr, detach_managed};
#[cfg(feature = "supervisor")]
pub use launch::{LaunchCause, LaunchFailure, Parent, Reexec, launch};
#[cfg(feature = "supervisor")]
pub use retire::{RetirementFailure, retire_child};
