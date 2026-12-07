//! Native calendar strings used in GNUnet metadata and command output.
#[cfg(unix)]
mod posix;
#[cfg(windows)]
mod windows;
#[cfg(unix)]
pub use posix::Calendar;
#[cfg(windows)]
pub use windows::Calendar;

use gnunet_types::AbsoluteTime;
use std::io;

#[cfg(unix)]
pub(crate) fn checked_seconds<Native: TryFrom<i64>>(seconds: i64) -> io::Result<Native> {
    Native::try_from(seconds).map_err(|_| io::Error::from_raw_os_error(libc::EOVERFLOW))
}

impl Calendar {
    /// Local calendar fields for a Unix timestamp in seconds.
    pub fn local(seconds: i64) -> io::Result<Self> {
        Self::from_epoch(seconds, false)
    }

    /// UTC calendar fields for a Unix timestamp in seconds.
    pub fn utc(seconds: i64) -> io::Result<Self> {
        Self::from_epoch(seconds, true)
    }
}

/// Format GNUnet absolute time in the native local calendar, to the second.
pub fn absolute_time(time: AbsoluteTime) -> io::Result<Vec<u8>> {
    if time == AbsoluteTime::NEVER {
        return Ok(b"end of time".to_vec());
    }
    let seconds = i64::try_from(time.as_micros() / 1_000_000).map_err(io::Error::other)?;
    Calendar::local(seconds)?.format(b"%a %b %d %H:%M:%S %Y", 255)
}
