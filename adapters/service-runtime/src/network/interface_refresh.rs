use gnunet_native::interfaces::{self, InterfaceAddress};
use std::{
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    thread,
    time::Duration,
};
use tokio::{sync::oneshot, time::Instant};

type Capture = oneshot::Receiver<io::Result<Vec<InterfaceAddress>>>;

enum State {
    Scheduled(Instant),
    Capturing {
        result: Capture,
        started_at: Instant,
        // None means a newer route hint superseded this capture. Keep the
        // receiver until it completes so we cannot start overlapping scans.
        next: Option<Instant>,
    },
    Closed,
}

/// Result from the original native interface capture.
pub enum InterfaceRefreshResult {
    /// A complete capture which no observed hint has superseded.
    Captured {
        /// Conservative timestamp taken before native enumeration starts.
        started_at: Instant,
        /// Bounded owned rows. The consumer decides how long to use them.
        rows: Vec<InterfaceAddress>,
    },
    /// A newer hint arrived during the capture. A follow-up is now due.
    Superseded,
}

/// Schedule one read-only native interface capture outside the reactor.
/// The consumer owns freshness policy and publication of the resulting rows.
pub struct InterfaceRefresh {
    state: State,
    limits: interfaces::Limits,
    interval: Duration,
}

impl InterfaceRefresh {
    /// Schedule the first capture and validate the positive refresh interval.
    pub fn new(limits: interfaces::Limits, first: Instant, interval: Duration) -> io::Result<Self> {
        if interval.is_zero() || first.checked_add(interval).is_none() {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            state: State::Scheduled(first),
            limits,
            interval,
        })
    }

    /// Timer target when scheduled. An in-flight capture wakes its poller.
    #[must_use]
    pub fn next(&self) -> Option<Instant> {
        match self.state {
            State::Scheduled(next) => Some(next),
            State::Capturing { .. } | State::Closed => None,
        }
    }

    /// Schedule an immediate capture, coalescing hints received during a scan.
    pub fn request_refresh(&mut self) {
        match &mut self.state {
            State::Scheduled(next) => *next = (*next).min(Instant::now()),
            State::Capturing { next, .. } => *next = None,
            State::Closed => (),
        }
    }

    /// Launch when due and register this poller for the original completion.
    /// The owner arms `next()` when scheduled and polls again after completion.
    /// A current native error is returned unchanged and retries at the scheduled
    /// interval. A capture superseded by a hint retries immediately.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<InterfaceRefreshResult>> {
        self.poll_with(cx, Instant::now(), capture)
    }

    fn poll_with(
        &mut self,
        cx: &mut Context<'_>,
        now: Instant,
        launch: impl FnOnce(interfaces::Limits) -> io::Result<Capture>,
    ) -> Poll<io::Result<InterfaceRefreshResult>> {
        if self.next().is_some_and(|next| next <= now) {
            let Some(next) = now.checked_add(self.interval) else {
                self.close();
                return Poll::Ready(Err(io::ErrorKind::InvalidInput.into()));
            };
            // A failed thread launch backs off like a failed native capture.
            self.state = State::Scheduled(next);
            self.state = State::Capturing {
                result: launch(self.limits)?,
                started_at: now,
                next: Some(next),
            };
        }

        let State::Capturing {
            result,
            started_at,
            next,
        } = &mut self.state
        else {
            return Poll::Pending;
        };
        let Poll::Ready(outcome) = Pin::new(result).poll(cx) else {
            return Poll::Pending;
        };
        let started_at = *started_at;
        let Some(next) = *next else {
            self.state = State::Scheduled(now);
            return Poll::Ready(Ok(InterfaceRefreshResult::Superseded));
        };
        self.state = State::Scheduled(next);
        let rows = outcome.map_err(io::Error::other)??;
        Poll::Ready(Ok(InterfaceRefreshResult::Captured { started_at, rows }))
    }

    /// Cancel pending delivery and forbid future captures. A running native
    /// read may finish, but it owns no consumer state and cannot publish rows.
    pub fn close(&mut self) {
        self.state = State::Closed;
    }
}

fn capture(limits: interfaces::Limits) -> io::Result<Capture> {
    let (result, receiver) = oneshot::channel();
    // Do not put native enumeration on Tokio's blocking pool: shutting down
    // that runtime would wait for a read whose result it can no longer use.
    let _thread = thread::Builder::new()
        .name("gnunet-interface-refresh".into())
        .spawn(move || {
            if !result.is_closed() {
                drop(result.send(interfaces::snapshot(limits)));
            }
        })?;
    Ok(receiver)
}

#[cfg(test)]
mod tests;
