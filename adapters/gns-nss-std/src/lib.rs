//! Unix host-address lookup over GNS and IDENTITY IPC.
//! GNU libc on Linux also exports the gns, gns4 and gns6 NSS hooks.
#![cfg(unix)]
#[cfg(all(target_os = "linux", target_env = "gnu"))]
#[expect(
    unsafe_code,
    reason = "GNU NSS requires raw C pointers and unmangled OS symbols; the checked boundary is isolated in this module"
)]
pub mod abi;
mod bootstrap;
mod lookup;
mod types;
mod worker;
pub use types::{Completion, Error, Family, Limits, Outcome, Report};
pub use worker::lookup;
