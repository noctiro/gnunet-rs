//! Sample callback-driven cancellation while keeping one original operation alive.
use std::{future::Future, task::Poll, time::Duration};

pub(crate) const OBSERVATION_INTERVAL: Duration = Duration::from_millis(50);

/// When both sides are ready, preserve the owning operation's ordering.
pub(crate) enum Priority {
    #[cfg(feature = "network")]
    Operation,
    Cancellation,
}

pub(crate) enum Observation<T> {
    Completed(T),
    Cancelled,
}

/// An unobserved operation installs no timer; a continuing sample never
/// reconstructs the pending operation or changes its deadline.
pub(crate) async fn observe<T>(
    operation: impl Future<Output = T>,
    priority: Option<Priority>,
    mut cancelled: impl FnMut() -> bool,
) -> Observation<T> {
    let Some(priority) = priority else {
        return Observation::Completed(operation.await);
    };
    let mut operation = std::pin::pin!(operation);
    let mut cancellation = std::pin::pin!(async {
        loop {
            tokio::time::sleep(OBSERVATION_INTERVAL).await;
            if cancelled() {
                return Observation::Cancelled;
            }
        }
    });
    std::future::poll_fn(|cx| match priority {
        #[cfg(feature = "network")]
        Priority::Operation => match operation.as_mut().poll(cx) {
            Poll::Ready(value) => Poll::Ready(Observation::Completed(value)),
            Poll::Pending => cancellation.as_mut().poll(cx),
        },
        Priority::Cancellation => match cancellation.as_mut().poll(cx) {
            Poll::Ready(stop) => Poll::Ready(stop),
            Poll::Pending => operation.as_mut().poll(cx).map(Observation::Completed),
        },
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::time::{Instant, sleep_until};

    #[tokio::test(start_paused = true)]
    async fn continuing_samples_preserve_the_original_operation() {
        let started = Instant::now();
        let mut samples = 0;
        let result = observe(
            sleep_until(started + OBSERVATION_INTERVAL * 3),
            Some(Priority::Cancellation),
            || {
                samples += 1;
                false
            },
        )
        .await;
        assert!(matches!(result, Observation::Completed(())));
        assert_eq!(samples, 3);
        assert_eq!(started.elapsed(), OBSERVATION_INTERVAL * 3);
    }

    #[cfg(feature = "network")]
    #[tokio::test(start_paused = true)]
    async fn simultaneous_readiness_uses_the_callers_ordering() {
        let started = Instant::now();
        let ready = sleep_until(started + OBSERVATION_INTERVAL);
        assert!(matches!(
            observe(ready, Some(Priority::Cancellation), || true).await,
            Observation::Cancelled
        ));
        let started = Instant::now();
        let ready = sleep_until(started + OBSERVATION_INTERVAL);
        let mut samples = 0;
        let result = observe(ready, Some(Priority::Operation), || {
            samples += 1;
            true
        })
        .await;
        assert!(matches!(result, Observation::Completed(())));
        assert_eq!(samples, 0);
    }
}
