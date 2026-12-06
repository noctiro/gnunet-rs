use crate::{Step, TurnProgress};
use gnunet_types::Error;
use std::{future::Future, pin::Pin, task::Context, time::Duration};
use tokio::time::{Instant, Sleep, sleep_until};

/// Work selected for one timer turn. While output is pending, the caller
/// must resume the same turn on the same server.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Work {
    /// Regular liveness, validation, and flow maintenance.
    Tick,
    /// Explicit retry of retained engine work.
    Retry,
}

/// Native cadence for a caller-driven TRANSPORT server.
pub struct Maintenance {
    interval: Duration,
    next: Instant,
    alarm: Option<Pin<Box<Sleep>>>,
    running: Option<Work>,
    deferred: bool,
    prefer_retry: bool,
}

impl Maintenance {
    /// Start the first turn immediately. Subsequent turns use a finite interval.
    pub fn new(interval: Duration) -> Result<Self, Error> {
        let next = Instant::now();
        if interval.is_zero() || next.checked_add(interval).is_none() {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            interval,
            next,
            alarm: None,
            running: None,
            deferred: false,
            prefer_retry: false,
        })
    }

    /// Clear only cadence state when the server's original work is retired.
    /// The next active turn starts immediately.
    pub fn reset(&mut self) {
        self.next = Instant::now();
        self.alarm = None;
        self.running = None;
        self.deferred = false;
        self.prefer_retry = false;
    }

    /// Observe deferred work reported by a regular socket/protocol step.
    pub fn observe_io(&mut self, step: &Step) {
        self.deferred |= matches!(step, Step::WorkDeferred(_));
    }

    /// Resume a running turn, or register the next native wake if needed.
    /// A suspended turn relies on its original output/store wakers.
    pub fn poll_due(&mut self, cx: &mut Context<'_>) -> Option<Work> {
        if let Some(work) = self.running {
            return Some(work);
        }
        if Instant::now() < self.next {
            let alarm = self
                .alarm
                .get_or_insert_with(|| Box::pin(sleep_until(self.next)));
            if alarm.as_mut().poll(cx).is_pending() {
                return None;
            }
        }
        let work = if self.deferred && self.prefer_retry {
            // Consume only the hint that triggered this retry. Socket work can
            // report a newer deferral while this turn waits for output space.
            self.deferred = false;
            Work::Retry
        } else {
            Work::Tick
        };
        self.running = Some(work);
        Some(work)
    }

    /// Settle only a server receipt. Cleanup can make progress while the
    /// selected tick or retry still holds its original output barrier.
    pub fn observe_turn(&mut self, outcome: &TurnProgress) -> Result<(), Error> {
        let TurnProgress::Settled(step) = outcome else {
            return Ok(());
        };
        let next = Instant::now()
            .checked_add(self.interval)
            .ok_or(Error::Overflow)?;
        match self.running.take().ok_or(Error::NotReady)? {
            Work::Tick => {
                self.observe_io(step);
                self.prefer_retry = true;
            }
            Work::Retry => {
                self.observe_io(step);
                self.prefer_retry = false;
            }
        }
        self.next = next;
        if let Some(alarm) = &mut self.alarm {
            alarm.as_mut().reset(next);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::Waker;

    #[tokio::test]
    async fn cleanup_does_not_advance_the_maintenance_cadence() -> Result<(), Error> {
        let mut cadence = Maintenance::new(Duration::from_secs(60))?;
        let mut cx = Context::from_waker(Waker::noop());

        assert_eq!(cadence.poll_due(&mut cx), Some(Work::Tick));
        cadence.observe_turn(&TurnProgress::Cleanup)?;
        assert_eq!(cadence.poll_due(&mut cx), Some(Work::Tick));
        cadence.observe_turn(&TurnProgress::Settled(Step::Progress))?;
        assert_eq!(cadence.poll_due(&mut cx), None);
        Ok(())
    }

    #[test]
    fn a_suspended_retry_preserves_new_socket_deferrals() -> Result<(), Error> {
        fn deferral(operation: u64) -> Step {
            Step::WorkDeferred(gnunet_transport::WorkDeferral {
                operation,
                peer: gnunet_transport::PeerId([1; 32]),
                reason: Error::Capacity,
            })
        }

        let mut cadence = Maintenance::new(Duration::from_secs(60))?;
        let mut cx = Context::from_waker(Waker::noop());
        let settled = TurnProgress::Settled(Step::Progress);
        assert_eq!(cadence.poll_due(&mut cx), Some(Work::Tick));
        cadence.observe_turn(&TurnProgress::Settled(deferral(1)))?;
        cadence.next = Instant::now();
        assert_eq!(cadence.poll_due(&mut cx), Some(Work::Retry));

        cadence.observe_io(&deferral(2));
        cadence.observe_turn(&TurnProgress::Cleanup)?;
        assert_eq!(cadence.poll_due(&mut cx), Some(Work::Retry));
        cadence.observe_turn(&settled)?;
        cadence.next = Instant::now();
        assert_eq!(cadence.poll_due(&mut cx), Some(Work::Tick));
        cadence.observe_turn(&settled)?;
        cadence.next = Instant::now();
        assert_eq!(cadence.poll_due(&mut cx), Some(Work::Retry));
        Ok(())
    }
}
