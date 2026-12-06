//! Monotonic admission backoff for publication dependency failures.

use super::{Duration, Fault, Instant, Limits};

#[derive(Default)]
pub(super) enum Backoff {
    #[default]
    Idle,
    Queued {
        at: Instant,
        delay: Duration,
    },
    Cooling {
        until: Instant,
        delay: Duration,
    },
}

impl Backoff {
    fn ceiling(limits: Limits) -> Duration {
        limits.control_timeout.max(limits.retry)
    }

    pub(super) fn request(&mut self, now: Instant, limits: Limits) -> Result<(), Fault> {
        let delay = match *self {
            Self::Queued { .. } => return Ok(()),
            Self::Cooling { until, delay } if now < until => {
                delay.saturating_mul(2).min(Self::ceiling(limits))
            }
            _ => limits.retry,
        };
        *self = Self::Queued {
            at: now.checked_add(delay).ok_or(Fault::Overflow)?,
            delay,
        };
        Ok(())
    }

    pub(super) fn wake_at(&self, now: Instant) -> Option<Instant> {
        match *self {
            Self::Queued { at, .. } if at > now => Some(at),
            _ => None,
        }
    }

    pub(super) fn ready(&self, now: Instant) -> bool {
        self.wake_at(now).is_none()
    }

    pub(super) fn inventory_started(&mut self, now: Instant, limits: Limits) -> Result<(), Fault> {
        if let Self::Queued { delay, .. } = *self {
            *self = Self::Cooling {
                until: now
                    .checked_add(Self::ceiling(limits))
                    .ok_or(Fault::Overflow)?,
                delay,
            };
        }
        Ok(())
    }
}
