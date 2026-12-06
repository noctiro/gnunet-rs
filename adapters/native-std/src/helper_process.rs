//! Credentials, parent lifetime, output and stop signals for standalone native helpers.
#[cfg(any(target_os = "macos", target_os = "freebsd"))]
mod bsd;
#[cfg(unix)]
mod io;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(windows)]
mod windows;

#[cfg(any(target_os = "macos", target_os = "freebsd"))]
pub use bsd::{Dropped, drop_to_real_ids, watch_parent};
#[cfg(unix)]
pub use io::{Output, Signals};
#[cfg(any(target_os = "linux", target_os = "android"))]
pub use linux::{Dropped, drop_to_real_ids, watch_parent};
#[cfg(windows)]
pub use windows::{Output, Signals, State};
