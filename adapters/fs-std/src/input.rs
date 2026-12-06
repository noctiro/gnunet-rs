//! Native selected-input opening, separate from content encoding and reading.
#[cfg(unix)]
mod unix;
#[cfg(windows)]
mod windows;
#[cfg(unix)]
pub(crate) use unix::open;
#[cfg(windows)]
pub(crate) use windows::open;

#[cfg(any(feature = "network", feature = "server"))]
mod source;
#[cfg(any(feature = "network", all(unix, feature = "server")))]
pub(crate) use source::owned_path;
#[cfg(feature = "network")]
pub(crate) use source::{absolute_normalized, named_info, open_exact};
#[cfg(any(feature = "network", feature = "server"))]
pub(crate) use source::{file_info, protocol_filename};
