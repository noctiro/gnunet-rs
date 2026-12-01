//! Reopen the original platform notification source without owning a task.

use super::{Source, retryable_subscription, unavailable};
use std::{
    fmt,
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep, sleep};

const INITIAL_RETRY: Duration = Duration::from_secs(1);
const MAX_RETRY: Duration = Duration::from_secs(60);

/// A network notification or a change in subscription availability.
#[derive(Debug)]
pub enum RouteEvent {
    /// The host should rescan its network interfaces.
    Changed,
    /// The subscription failed and will retry; changes may have been missed.
    Retrying(io::Error),
    /// A new subscription is ready; rescan to cover the gap.
    Restored,
    /// The platform lacks or denies the subscription; use timed scans.
    Unavailable(io::Error),
}

/// Caller-owned native notification subscription with bounded recovery.
/// Events carry no authoritative address, route or DNS data.
pub struct RouteMonitor(Monitor<Source>);

impl RouteMonitor {
    /// Subscribe in the caller's network context on an I/O-enabled Tokio runtime.
    /// A temporary resource shortage schedules recovery without delaying startup.
    ///
    /// # Errors
    /// Returns unexpected native subscription or reactor registration failures.
    pub fn start() -> io::Result<(Self, Option<RouteEvent>)> {
        let (monitor, event) = Monitor::start(Source::subscribe)?;
        Ok((Self(monitor), event))
    }

    /// Poll one hint or availability change, then poll again to arm the next wait.
    ///
    /// # Errors
    /// Returns unexpected setup failures or a failure retiring the old subscription.
    /// A failed retirement fences further polls and retains the old owner for close.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<RouteEvent>> {
        self.0.poll(cx, Source::subscribe)
    }

    /// Cancel recovery and retire the exact active subscription, if any.
    ///
    /// # Errors
    /// Returns a native cancellation failure and retains that owner for retry.
    pub fn close(&mut self) -> io::Result<()> {
        self.0.close()
    }
}

pub(super) trait Subscription {
    fn poll_changed(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>>;
    fn close(&mut self) -> io::Result<()>;
}

enum Phase {
    Receiving { since: Instant, retry: Duration },
    Retiring,
}

enum State<S> {
    Live {
        subscription: S,
        phase: Phase,
    },
    Waiting {
        alarm: Pin<Box<Sleep>>,
        delay: Duration,
    },
    Inactive,
}

impl<S> State<S> {
    fn live(subscription: S, retry: Duration) -> Self {
        Self::Live {
            subscription,
            phase: Phase::Receiving {
                since: Instant::now(),
                retry,
            },
        }
    }

    fn waiting(delay: Duration) -> Self {
        Self::Waiting {
            alarm: Box::pin(sleep(delay)),
            delay,
        }
    }
}

struct Monitor<S>(State<S>);

#[derive(Debug)]
struct RetirementError {
    receive: io::Error,
    cleanup: io::Error,
}

impl fmt::Display for RetirementError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "route notification failed: {}; cancellation failed: {}",
            self.receive, self.cleanup
        )
    }
}

impl std::error::Error for RetirementError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cleanup)
    }
}

impl<S: Subscription> Monitor<S> {
    fn start(subscribe: impl FnOnce() -> io::Result<S>) -> io::Result<(Self, Option<RouteEvent>)> {
        let (state, event) = match subscribe() {
            Ok(source) => (State::live(source, INITIAL_RETRY), None),
            Err(error) if unavailable(&error) => {
                (State::Inactive, Some(RouteEvent::Unavailable(error)))
            }
            Err(error) if retryable_subscription(&error) => (
                State::waiting(INITIAL_RETRY),
                Some(RouteEvent::Retrying(error)),
            ),
            Err(error) => return Err(error),
        };
        Ok((Self(state), event))
    }

    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        subscribe: impl FnOnce() -> io::Result<S>,
    ) -> Poll<io::Result<RouteEvent>> {
        let event = match &mut self.0 {
            State::Live {
                subscription,
                phase,
            } => {
                let Phase::Receiving { since, retry } = *phase else {
                    return Poll::Pending;
                };
                let Poll::Ready(result) = subscription.poll_changed(cx) else {
                    return Poll::Pending;
                };
                let Err(error) = result else {
                    return Poll::Ready(Ok(RouteEvent::Changed));
                };
                *phase = Phase::Retiring;
                if let Err(cleanup) = subscription.close() {
                    return Poll::Ready(Err(io::Error::new(
                        cleanup.kind(),
                        RetirementError {
                            receive: error,
                            cleanup,
                        },
                    )));
                }
                if unavailable(&error) {
                    self.0 = State::Inactive;
                    RouteEvent::Unavailable(error)
                } else {
                    let retry = if since.elapsed() >= MAX_RETRY {
                        INITIAL_RETRY
                    } else {
                        retry
                    };
                    self.0 = State::waiting(retry);
                    RouteEvent::Retrying(error)
                }
            }
            State::Waiting { alarm, delay } => {
                if alarm.as_mut().poll(cx).is_pending() {
                    return Poll::Pending;
                }
                let next = (*delay * 2).min(MAX_RETRY);
                match subscribe() {
                    Ok(source) => {
                        self.0 = State::live(source, next);
                        RouteEvent::Restored
                    }
                    Err(error) if unavailable(&error) => {
                        self.0 = State::Inactive;
                        RouteEvent::Unavailable(error)
                    }
                    Err(error) if retryable_subscription(&error) => {
                        *delay = next;
                        alarm.as_mut().reset(Instant::now() + next);
                        let _alarm = alarm.as_mut().poll(cx);
                        return Poll::Pending;
                    }
                    Err(error) => {
                        self.0 = State::Inactive;
                        return Poll::Ready(Err(error));
                    }
                }
            }
            State::Inactive => return Poll::Pending,
        };
        Poll::Ready(Ok(event))
    }

    fn close(&mut self) -> io::Result<()> {
        if let State::Live {
            subscription,
            phase,
        } = &mut self.0
        {
            *phase = Phase::Retiring;
            subscription.close()?;
        }
        self.0 = State::Inactive;
        Ok(())
    }
}

#[cfg(test)]
#[path = "recovery_tests.rs"]
mod tests;
