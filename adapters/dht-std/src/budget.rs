//! Once-captured native targets; sampling/clock revision never renews them.
use crate::Error;
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_types::Error as Fault;
use std::{future::Future, pin::Pin, task::Context, time::Duration};
use tokio::time::{Instant, Sleep};

pub(crate) struct Bound {
    pub until: u64,
    pub hard: Instant,
    alarm: Pin<Box<Sleep>>,
}
#[derive(Clone, Copy)]
pub(crate) struct Anchor {
    pub now: u64,
    pub native: Instant,
    pub hard: Instant,
}

/// Immutable targets for work whose native wake is registered by its owner.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) struct Targets {
    pub until: u64,
    pub hard: Instant,
}

impl Targets {
    pub fn after(clock: &dyn RuntimeClock, life: Duration) -> Result<Self, Error> {
        let started = Instant::now();
        let hard = started.checked_add(life).ok_or(Fault::Overflow)?;
        if life.is_zero() || life.as_micros() >= u128::from(u64::MAX) {
            return Err(Fault::InvalidInput.into());
        }
        let now = clock.sample()?.now.as_micros();
        if Instant::now() >= hard {
            return Err(Fault::Deadline.into());
        }
        let until = now
            .checked_add(u64::try_from(life.as_micros()).map_err(|_| Fault::Overflow)?)
            .filter(|n| *n != u64::MAX)
            .ok_or(Fault::Overflow)?;
        Ok(Self { until, hard })
    }

    pub fn for_put(until: u64, anchor: Anchor) -> Result<Self, Error> {
        let remaining = until.checked_sub(anchor.now).ok_or(Fault::Deadline)?;
        let hard = anchor
            .native
            .checked_add(Duration::from_micros(remaining))
            .ok_or(Fault::Overflow)?;
        Ok(Self { until, hard })
    }

    pub fn for_job(until: u64, anchor: Anchor) -> Result<Self, Error> {
        let mut targets = Self::for_put(until, anchor)?;
        targets.hard = targets.hard.min(anchor.hard);
        Ok(targets)
    }

    pub fn elapsed(self, clock: &dyn RuntimeClock) -> Result<bool, Error> {
        Ok(Instant::now() >= self.hard || clock.sample()?.now.as_micros() >= self.until)
    }

    pub fn check(self, clock: &dyn RuntimeClock) -> Result<Anchor, Error> {
        if Instant::now() >= self.hard {
            return Err(Fault::Deadline.into());
        }
        let native = Instant::now();
        let now = clock.sample()?.now.as_micros();
        if Instant::now() >= self.hard || now >= self.until {
            return Err(Fault::Deadline.into());
        }
        Ok(Anchor {
            now,
            native,
            hard: self.hard,
        })
    }

    pub fn with_alarm(self) -> Bound {
        Bound::targets(self.until, self.hard)
    }
}

impl Bound {
    pub fn new(clock: &dyn RuntimeClock, life: Duration) -> Result<Self, Error> {
        Ok(Targets::after(clock, life)?.with_alarm())
    }
    pub fn targets(until: u64, hard: Instant) -> Self {
        Self {
            until,
            hard,
            alarm: Box::pin(tokio::time::sleep_until(hard)),
        }
    }
    pub fn for_job(until: u64, anchor: Anchor) -> Result<Self, Error> {
        Ok(Targets::for_job(until, anchor)?.with_alarm())
    }
    pub fn poll_native(&mut self, cx: &mut Context<'_>) -> bool {
        Instant::now() >= self.hard || self.alarm.as_mut().poll(cx).is_ready()
    }
    pub fn check(&self, clock: &dyn RuntimeClock) -> Result<Anchor, Error> {
        Targets {
            until: self.until,
            hard: self.hard,
        }
        .check(clock)
    }
}
/// One native wake for any owner that tracks its own deadlines.
#[derive(Default)]
pub(crate) struct Alarm(Option<Pin<Box<Sleep>>>);

impl Alarm {
    #[cfg(test)]
    pub(crate) fn armed_deadline(&self) -> Option<Instant> {
        self.0.as_ref().map(|alarm| alarm.deadline())
    }

    pub(crate) fn poll(&mut self, cx: &mut Context<'_>, at: Option<Instant>) -> Option<Instant> {
        let Some(at) = at else {
            self.0 = None;
            return None;
        };
        let now = Instant::now();
        if now >= at {
            return Some(now);
        }
        let alarm = self
            .0
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
        if alarm.deadline() != at {
            alarm.as_mut().reset(at);
        }
        if alarm.as_mut().poll(cx).is_pending() {
            return None;
        }
        let now = Instant::now();
        if now < at {
            cx.waker().wake_by_ref();
            return None;
        }
        Some(now)
    }
}

pub(crate) fn duration(value: Duration) -> Result<u64, Error> {
    let micros = u64::try_from(value.as_micros()).map_err(|_| Fault::Overflow)?;
    if micros == 0 || micros == u64::MAX || Instant::now().checked_add(value).is_none() {
        return Err(Fault::InvalidInput.into());
    }
    Ok(micros)
}
