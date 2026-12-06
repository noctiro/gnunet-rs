//! Bounded local interface metadata for the official network categories.
use gnunet_native::interfaces::{self, InterfaceAddress};
use gnunet_service_runtime::network::{InterfaceRefresh, InterfaceRefreshResult, ip_network};
use std::{io, net::SocketAddr, task::Context, task::Poll, time::Duration};
use tokio::time::Instant;

struct Snapshot {
    rows: Vec<InterfaceAddress>,
    valid_until: Instant,
}

pub(crate) struct Scanner {
    snapshot: Option<Snapshot>,
    refresh: InterfaceRefresh,
    freshness: Duration,
}

impl Scanner {
    pub(crate) fn new(limits: interfaces::Limits, interval: Duration) -> io::Result<Self> {
        Ok(Self {
            snapshot: None,
            refresh: InterfaceRefresh::new(limits, Instant::now(), interval)?,
            freshness: interval,
        })
    }

    pub(crate) fn next(&self) -> Option<Instant> {
        self.refresh.next()
    }

    pub(crate) fn request_refresh(&mut self) {
        self.snapshot = None;
        self.refresh.request_refresh();
    }

    pub(crate) fn poll_refresh(&mut self, cx: &mut Context<'_>) -> io::Result<bool> {
        match self.refresh.poll(cx) {
            Poll::Pending => Ok(false),
            Poll::Ready(Err(error)) => {
                self.snapshot = None;
                Err(error)
            }
            Poll::Ready(Ok(result)) => {
                if let InterfaceRefreshResult::Captured { started_at, rows } = result {
                    self.install(started_at, rows, Instant::now());
                }
                // A superseded result still freed the one capture slot. The
                // runtime can enter another turn to launch the due follow-up.
                Ok(true)
            }
        }
    }

    fn install(&mut self, started_at: Instant, rows: Vec<InterfaceAddress>, now: Instant) {
        self.snapshot = started_at
            .checked_add(self.freshness)
            .filter(|until| now < *until)
            .map(|valid_until| Snapshot { rows, valid_until });
    }

    fn current_rows(&self, now: Instant) -> Option<&[InterfaceAddress]> {
        self.snapshot
            .as_ref()
            .filter(|snapshot| now < snapshot.valid_until)
            .map(|snapshot| snapshot.rows.as_slice())
    }

    pub(crate) fn classify(&self, remote: SocketAddr) -> u32 {
        ip_network(self.current_rows(Instant::now()), remote).value()
    }

    pub(crate) fn close(&mut self) {
        self.refresh.close();
        self.snapshot = None;
    }
}

#[cfg(test)]
mod tests;
