//! Native deadlines and stop checks shared by caller-driven service loops.
use super::Failure;
use crate::reporting::Reporter;
use gnunet_service_startup::{StopError, StopSubscription};
use std::{
    future::poll_fn,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};

/// A startup or shutdown deadline that is never extended by ready work.
pub struct Grace(Pin<Box<Sleep>>);

impl Grace {
    /// Start a single alarm on the current Tokio timer, rejecting overflow.
    pub fn new(service: &'static str, duration: Duration) -> Result<Self, Failure> {
        let deadline = Instant::now()
            .checked_add(duration)
            .ok_or_else(|| format!("{service} original shutdown target overflow"))?;
        Ok(Self(Box::pin(tokio::time::sleep_until(deadline))))
    }

    /// Pass the same absolute target to each participating driver.
    pub fn deadline(&self) -> Instant {
        self.0.deadline()
    }

    /// Recheck the hard boundary between ready operations without waiting.
    pub fn expired(&self) -> bool {
        Instant::now() >= self.deadline()
    }

    /// Arm the caller's waker and check the hard boundary before any I/O.
    pub fn guard(&mut self, cx: &mut Context<'_>) -> bool {
        self.0.as_mut().poll(cx).is_ready() || self.expired()
    }
}

/// Register the current task and check once. Logger failure takes precedence
/// without consuming a pending signal. Propagate subscription errors unchanged.
pub fn check_stop(
    cx: &mut Context<'_>,
    signals: &mut (impl StopSubscription + ?Sized),
    reports: &Reporter,
) -> Result<bool, StopError> {
    reports.register(cx);
    if reports.failed() {
        return Ok(true);
    }
    match signals.poll_stop(cx) {
        Poll::Ready(result) => result.map(|()| true),
        Poll::Pending => Ok(false),
    }
}

/// Run [`check_stop`] once at a startup boundary, without waiting for a signal.
pub async fn stop_requested(
    signals: &mut (impl StopSubscription + ?Sized),
    reports: &Reporter,
) -> Result<bool, StopError> {
    poll_fn(|cx| Poll::Ready(check_stop(cx, signals, reports))).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        logging::{Environment, Logger, Stamp},
        policy::Level,
        shared_clock::SharedClock,
    };
    use std::{io, task::Waker};

    struct Signals(usize);

    impl StopSubscription for Signals {
        fn poll_stop(&mut self, _: &mut Context<'_>) -> Poll<Result<(), StopError>> {
            self.0 += 1;
            if self.0 == 1 {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }
    }

    #[test]
    fn startup_checks_once_and_logger_failure_fences_signal_consumption() -> Result<(), Failure> {
        let mut logger = Logger::new(b"guard", std::process::id(), false)?;
        logger.setup(
            b"guard",
            Some(b"ERROR"),
            None,
            &Environment::default(),
            &Stamp::controlled_utc(1_700_000_000, 0)?,
        )?;
        let reports = Reporter::new(logger, SharedClock::native(1)?);
        let mut signals = Signals(0);
        let mut task = Context::from_waker(Waker::noop());
        assert!(matches!(
            std::pin::pin!(stop_requested(&mut signals, &reports)).poll(&mut task),
            Poll::Ready(Ok(false))
        ));
        assert!(check_stop(&mut task, &mut signals, &reports)?);
        reports.message_with_catalog(Level::ERROR, "guard.failure", |_| {
            Err(io::Error::other("failed"))
        });
        assert!(reports.failed());
        assert!(check_stop(&mut task, &mut signals, &reports)?);
        assert_eq!(signals.0, 2);
        Ok(())
    }

    #[test]
    fn repeated_polls_keep_the_same_target_and_zero_expires_immediately() -> Result<(), Failure> {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?;
        let _entered = runtime.enter();
        let mut task = Context::from_waker(Waker::noop());
        let mut grace = Grace::new("TEST", Duration::from_secs(60))?;
        let deadline = grace.deadline();
        assert!(!grace.guard(&mut task));
        assert!(!grace.guard(&mut task));
        assert_eq!(grace.deadline(), deadline);
        assert!(Grace::new("TEST", Duration::ZERO)?.guard(&mut task));
        Ok(())
    }
}
