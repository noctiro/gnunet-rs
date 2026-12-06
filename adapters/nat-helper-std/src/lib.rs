//! Native GNUnet reversal helper execution and caller-owned child supervision.
#![forbid(unsafe_code)]

#[cfg(feature = "execution")]
mod execution;
#[cfg(feature = "execution")]
pub use execution::{Cause, Failure, client, diagnostic, server};
/// Original helper child processes, deadlines and result framing.
#[cfg(feature = "supervisor")]
pub mod supervisor;
