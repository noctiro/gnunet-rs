//! Allocation-free GNUnet bandwidth accounting over caller-provided monotonic time.

use gnunet_types::{Bandwidth, Bytes, Duration, Error, MonoInstant, RelativeTime};

/// C's carry floor is one *past* the largest encodable message size.
const MIN_CARRY: u64 = 65_536;

#[derive(Debug)]
enum Excess {
    Stopped,
    Idle,
    Due(MonoInstant),
}

/// Per-flow quota and accumulated credit or debt. No task, clock, queue or
/// callback is allocated. A successful quota update is synchronous: the owner
/// can immediately recompute waits. Optional excess notices are one-shot.
///
/// Supply nondecreasing instants from the same clock throughout. A failed
/// operation leaves the balance, observation time and notification unchanged.
///
/// ```
/// use gnunet_resources::BandwidthTracker;
/// use gnunet_types::{Bandwidth, Bytes, Error, MonoInstant};
///
/// let rate = Bandwidth::from_bytes_per_second(1_000);
/// let mut tracker = BandwidthTracker::new(rate, 1, MonoInstant(0));
/// assert!(tracker.consume(MonoInstant(0), 250)?);
/// assert_eq!(tracker.delay_for(MonoInstant(0), Bytes(0))?.as_micros(), 250_000);
/// assert_eq!(tracker.available(MonoInstant(500_000))?, 250);
/// # Ok::<(), Error>(())
/// ```
#[derive(Debug)]
pub struct BandwidthTracker {
    rate: Bandwidth,
    carry_seconds: u32,
    // Positive means debt. Refunds do not settle elapsed time, so the last
    // observation and the last accounting instant can differ.
    debt: i64,
    settled: MonoInstant,
    observed: MonoInstant,
    excess: Excess,
}

impl BandwidthTracker {
    /// Begin with an empty balance and no excess notifications.
    #[must_use]
    pub const fn new(rate: Bandwidth, carry_seconds: u32, now: MonoInstant) -> Self {
        Self {
            rate,
            carry_seconds,
            debt: 0,
            settled: now,
            observed: now,
            excess: Excess::Stopped,
        }
    }

    /// Current byte rate. A zero rate suspends finite delay estimates.
    #[must_use]
    pub const fn rate(&self) -> Bandwidth {
        self.rate
    }

    /// Charge positive bytes or refund negative bytes. A positive charge is
    /// recorded even if the returned value is true (over quota). A refund or a
    /// zero charge never reports an excess consumption. As in GNUnet, apply
    /// the charge *before* limiting savings to the maximum carry.
    pub fn consume(&mut self, now: MonoInstant, bytes: i64) -> Result<bool, Error> {
        let charged = self.debt.checked_add(bytes).ok_or(Error::Overflow)?;
        let projected = self.project(now, charged)?;
        if bytes > 0 {
            self.settle(now, projected);
        } else {
            self.debt = charged;
            self.observed = now;
        }
        self.rearm(now, projected);
        Ok(bytes > 0 && projected > 0)
    }

    /// Settle earned credit and return spendable bytes, negative while in debt.
    pub fn available(&mut self, now: MonoInstant) -> Result<i64, Error> {
        let debt = self.project(now, self.debt)?;
        self.settle(now, debt);
        Ok(-debt)
    }

    /// Wait before consuming a further amount, including outstanding debt.
    /// Zero quota reports infinity even for a zero-byte request.
    pub fn delay_for(&mut self, now: MonoInstant, size: Bytes) -> Result<RelativeTime, Error> {
        if self.rate == Bandwidth::ZERO {
            now.duration_since(self.observed)?;
            self.observed = now;
            return Ok(RelativeTime::FOREVER);
        }
        let debt = self.project(now, self.debt)?;
        let needed = (i128::from(size.0) + i128::from(debt)).max(0);
        let bytes = u64::try_from(needed).map_err(|_| Error::Overflow)?;
        let delay = self.rate.delay_for(Bytes(bytes))?;
        self.settle(now, debt);
        Ok(delay)
    }

    /// Settle the old rate first, then cap credit under the new quota. The owner
    /// must reconsider outstanding waits after every successful update.
    pub fn update_quota(&mut self, now: MonoInstant, rate: Bandwidth) -> Result<(), Error> {
        let debt = self.project(now, self.debt)?;
        self.rate = rate;
        let debt = debt.max(-self.max_carry());
        self.settle(now, debt);
        self.rearm(now, debt);
        Ok(())
    }

    /// Enable GNUnet's advance notice of unused credit reaching its carry cap.
    /// Use [`Self::excess_deadline`] to schedule the next poll.
    pub fn watch_excess(&mut self, now: MonoInstant) -> Result<(), Error> {
        let debt = self.project(now, self.debt)?;
        self.observed = now;
        self.excess = Excess::Idle;
        self.rearm(now, debt);
        Ok(())
    }

    /// Stop and invalidate any outstanding or already-due excess notice.
    pub fn stop_excess(&mut self) {
        self.excess = Excess::Stopped;
    }

    /// The current one-shot deadline. GNUnet rounds this *notification* down
    /// to whole seconds, unlike its microsecond byte delays. No deadline is
    /// armed for zero throughput or beyond the representable clock range.
    #[must_use]
    pub const fn excess_deadline(&self) -> Option<MonoInstant> {
        match self.excess {
            Excess::Due(at) => Some(at),
            Excess::Idle | Excess::Stopped => None,
        }
    }

    /// Observe the current notice once. A wake for a superseded deadline
    /// cannot claim a later notice early. A charge, refund or quota update
    /// rearms the watcher; reading the balance does not.
    pub fn take_excess(&mut self, now: MonoInstant) -> Result<bool, Error> {
        now.duration_since(self.observed)?;
        self.observed = now;
        if matches!(self.excess, Excess::Due(at) if at <= now) {
            self.excess = Excess::Idle;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn max_carry(&self) -> i64 {
        let bytes = u64::from(self.rate.bytes_per_second()) * u64::from(self.carry_seconds);
        i64::try_from(bytes.max(MIN_CARRY)).unwrap_or(i64::MAX)
    }

    fn project(&self, now: MonoInstant, charged: i64) -> Result<i64, Error> {
        now.duration_since(self.observed)?;
        let elapsed = now.duration_since(self.settled)?;
        let credit = match self.rate.available_for(elapsed) {
            Ok(bytes) => bytes.0,
            // More than u64::MAX earned bytes cancel even the largest debt
            // and fill the largest signed carry.
            Err(Error::Overflow) => return Ok(-self.max_carry()),
            Err(error) => return Err(error),
        };
        let debt = i128::from(charged) - i128::from(credit);
        i64::try_from(debt.max(-i128::from(self.max_carry()))).map_err(|_| Error::Overflow)
    }

    fn settle(&mut self, now: MonoInstant, debt: i64) {
        self.debt = debt;
        self.observed = now;
        self.settled = now;
    }

    fn rearm(&mut self, now: MonoInstant, debt: i64) {
        if matches!(self.excess, Excess::Stopped) {
            return;
        }
        let remaining = self.max_carry().saturating_add(debt);
        let deadline = remaining
            .checked_div(i64::from(self.rate.bytes_per_second()))
            .and_then(|seconds| u64::try_from(seconds).ok())
            .and_then(|seconds| seconds.checked_mul(Duration::SECOND.0))
            .and_then(|micros| now.after(Duration(micros)).ok());
        self.excess = deadline.map_or(Excess::Idle, Excess::Due);
    }
}
