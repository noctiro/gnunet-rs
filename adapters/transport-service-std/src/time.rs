//! Original operation bounds for standalone TRANSPORT effects.
pub use gnunet_transport_ipc_host::clock::Clock;
use gnunet_types::Error;
use std::time::Duration;
use tokio::time::Instant;

/// One fixed original operation's independent targets.
#[derive(Clone, Copy, Debug)]
pub struct Bounds {
    /// Actual canonical Unix target.
    pub expires: u64,
    /// Actual monotonic target, never reminted.
    pub hard: Instant,
}
impl Bounds {
    /// Mint once at actual admission, never while retrying.
    pub fn after(now: u64, d: Duration) -> Result<Self, Error> {
        let us = u64::try_from(d.as_micros()).map_err(|_| Error::Overflow)?;
        if us == 0 {
            return Err(Error::Deadline);
        }
        Ok(Self {
            expires: now
                .checked_add(us)
                .filter(|n| *n != u64::MAX)
                .ok_or(Error::Overflow)?,
            hard: Instant::now().checked_add(d).ok_or(Error::Overflow)?,
        })
    }
    /// Test actual original targets without changing either.
    pub fn live(self, now: u64) -> bool {
        now < self.expires && Instant::now() < self.hard
    }
}
