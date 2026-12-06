//! Convert an original native monotonic epoch to TRANSPORT scheduling time.
use gnunet_service_runtime::clock::{AbsoluteTime, RuntimeClock};
use gnunet_transport::Times;
use gnunet_types::{Error, MonoInstant};
use std::{sync::Arc, time::Duration};
use tokio::time::Instant;

/// One explicit native monotonic epoch plus the actual canonical absolute
/// clock port. Logical/absolute corrections never become scheduling elapsed
/// time or reset a previously captured original native deadline.
#[derive(Clone)]
pub struct Clock {
    clock: Arc<dyn RuntimeClock>,
    anchor: Instant,
    last_monotonic: u64,
}
impl Clock {
    /// Bind one immutable native anchor. No service/native owner is created.
    /// The initial absolute sample must be a finite actual port observation;
    /// later revisions/corrections are accepted through fresh real samples.
    pub fn new(clock: Arc<dyn RuntimeClock>) -> Result<Self, Error> {
        let anchor = Instant::now();
        Times::new(MonoInstant(0), clock.sample()?.now).validate()?;
        Ok(Self {
            clock,
            anchor,
            last_monotonic: 0,
        })
    }
    /// Exact source for the caller's shared CLIENT clock/Resolver context.
    pub fn source(&self) -> Arc<dyn RuntimeClock> {
        self.clock.clone()
    }
    /// Map an already captured original local monotonic target to this exact
    /// native anchor. This does not use or project wall/absolute time.
    pub fn native_bound(&self, target: MonoInstant) -> Result<Instant, Error> {
        self.anchor
            .checked_add(Duration::from_micros(target.0))
            .ok_or(Error::Overflow)
    }
    /// Sample nondecreasing native elapsed microseconds and independent actual
    /// GNUnet logical absolute time. No wall/native offset projection or revision
    /// rejection exists; a real port error is returned without invented UTC.
    pub fn sample(&mut self) -> Result<Times, Error> {
        self.times_at(self.clock.sample()?.now)
    }

    /// Pair native elapsed time with the caller's current canonical sample.
    ///
    /// Use the sample already obtained from this clock's source when its
    /// revision was also needed to drive logical deadlines.
    pub fn times_at(&mut self, absolute: AbsoluteTime) -> Result<Times, Error> {
        let elapsed = Instant::now()
            .checked_duration_since(self.anchor)
            .ok_or(Error::TimeUncertain)?;
        let mono = u64::try_from(elapsed.as_micros()).map_err(|_| Error::Overflow)?;
        if mono < self.last_monotonic {
            return Err(Error::TimeUncertain);
        }
        let times = Times::new(MonoInstant(mono), absolute);
        times.validate()?;
        self.last_monotonic = mono;
        Ok(times)
    }
}
