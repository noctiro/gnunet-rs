use std::time::Duration;
use tokio::time::Instant;

/// The current ready interval, frozen on the original native failure before
/// asynchronous retirement can change its duration.
#[derive(Default)]
pub(super) enum RecoveryWindow {
    #[default]
    Waiting,
    ReadySince(Instant),
    FailedAfter(Duration),
}

impl RecoveryWindow {
    pub(super) fn ready(&mut self, now: impl FnOnce() -> Instant) {
        if matches!(self, Self::Waiting) {
            *self = Self::ReadySince(now());
        }
    }

    pub(super) fn pause(&mut self) {
        if matches!(self, Self::ReadySince(_)) {
            *self = Self::Waiting;
        }
    }

    pub(super) fn fail(&mut self, now: impl FnOnce() -> Instant) {
        let elapsed = match self {
            Self::Waiting => Duration::ZERO,
            Self::ReadySince(since) => now().saturating_duration_since(*since),
            Self::FailedAfter(_) => return,
        };
        *self = Self::FailedAfter(elapsed);
    }

    pub(super) fn stable(&self, minimum: Duration) -> bool {
        matches!(self, Self::FailedAfter(elapsed) if *elapsed >= minimum)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MINIMUM: Duration = Duration::from_secs(10);

    #[test]
    fn slow_pils_bootstrap_and_retirement_do_not_count_as_ready_time() {
        let mut window = RecoveryWindow::default();
        let admitted = Instant::now() + Duration::from_secs(20);
        window.ready(|| admitted);
        window.fail(|| admitted + Duration::from_millis(10));

        window.pause();
        window.ready(|| admitted + MINIMUM);
        window.fail(|| admitted + MINIMUM * 2);
        assert!(!window.stable(MINIMUM));
    }

    #[test]
    fn uninterrupted_readiness_for_the_whole_window_resets_retry_history() {
        let mut window = RecoveryWindow::default();
        let admitted = Instant::now();
        window.ready(|| admitted);
        window.ready(|| admitted + MINIMUM / 2);
        window.fail(|| admitted + MINIMUM);

        assert!(window.stable(MINIMUM));
    }

    #[test]
    fn readiness_interruption_requires_a_fresh_window() {
        let mut window = RecoveryWindow::default();
        let admitted = Instant::now();
        window.ready(|| admitted);
        window.pause();
        window.ready(|| admitted + MINIMUM);
        window.fail(|| admitted + MINIMUM + MINIMUM / 2);

        assert!(!window.stable(MINIMUM));
    }
}
