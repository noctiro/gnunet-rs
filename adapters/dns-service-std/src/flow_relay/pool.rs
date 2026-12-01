//! Bounded relay directory with one readiness entry per live flow.
use super::{RejectedRelay, RelayLimits, RelayProgress, RelayReport, TcpRelay, TcpUpstream};
use gnunet_native::dns_proxy::{FlowId, TcpFlow};
use gnunet_resources::{PackedSlot, PackedSlots};
use gnunet_service_runtime::readiness::ReadySlots;
use std::{
    future::{Future, poll_fn},
    io,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use tokio::time::{Instant, Sleep};

/// One bounded original relay outcome.
#[derive(Debug)]
pub enum RelayPoolProgress {
    /// One original operation progressed.
    Activity,
    /// One original flow and its upstream retired; the complete report is retained.
    Finished {
        /// Non-reused native flow identity.
        flow: FlowId,
        /// Actual local operation and independent retirement observations.
        report: RelayReport,
    },
    /// Only caller wait budget ended.
    WaitDeadline,
    /// Closed pool has no original relays or callback debts left.
    Stopped,
}
struct Relay {
    io: TcpRelay,
    wake: Waker,
}

/// Bounded original flow directory; each relay owns its buffers and I/O.
pub struct RelayPool {
    relays: PackedSlots<Relay>,
    ready: ReadySlots,
    limits: RelayLimits,
    closing: bool,
    wait: Option<Pin<Box<Sleep>>>,
}
impl RelayPool {
    /// Set the directory limit. Rows are allocated when flows arrive.
    /// # Errors
    /// Refuses a zero or unrepresentable capacity or invalid operation bounds.
    pub fn new(capacity: usize, limits: RelayLimits) -> io::Result<Self> {
        limits.validate(Instant::now())?;
        if capacity == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        capacity
            .checked_mul(limits.buffer_bytes)
            .and_then(|n| n.checked_mul(2))
            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
        Ok(Self {
            relays: PackedSlots::new(capacity)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
            ready: ReadySlots::new(capacity)
                .map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?,
            limits,
            closing: false,
            wait: None,
        })
    }
    /// Adopt both original owners once; no fallback upstream is constructed.
    /// # Errors
    /// Returns both owners on an admission refusal, including allocation failure.
    /// # Panics
    /// Admitting a flow requires an entered Tokio runtime with time enabled.
    #[expect(
        clippy::result_large_err,
        reason = "Refusal returns both original native and upstream owners for explicit retirement"
    )]
    pub fn admit(&mut self, flow: TcpFlow, upstream: TcpUpstream) -> Result<FlowId, RejectedRelay> {
        let reservation = if self.closing {
            Err(io::ErrorKind::NotConnected.into())
        } else if self.relays.is_full() {
            Err(io::ErrorKind::WouldBlock.into())
        } else {
            self.relays
                .reserve_entry()
                .map_err(io::Error::other)
                .and_then(|entry| {
                    let offset = entry.slot().offset();
                    self.ready.reserve(offset).map_err(io::Error::other)?;
                    let wake = self.ready.install(offset).map_err(io::Error::other)?;
                    Ok((entry, wake))
                })
        };
        let (entry, wake) = match reservation {
            Ok(reserved) => reserved,
            Err(error) => {
                return Err(RejectedRelay {
                    error,
                    flow,
                    upstream,
                });
            }
        };
        let id = flow.id();
        let relay = match TcpRelay::new(flow, upstream, self.limits) {
            Ok(relay) => relay,
            Err(rejected) => {
                self.ready.remove(entry.slot().offset());
                return Err(rejected);
            }
        };
        entry.insert(Relay { io: relay, wake });
        Ok(id)
    }
    /// Whether one more original flow can be admitted without evicting another.
    pub fn has_capacity(&self) -> bool {
        !self.closing && !self.relays.is_full()
    }
    /// Request close on each original relay without releasing callback loans.
    pub fn close(&mut self) {
        if self.closing {
            return;
        }
        self.closing = true;
        for relay in self.relays.values_mut() {
            relay.io.close();
        }
        self.ready.schedule_all();
    }

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<RelayPoolProgress> {
        if self.relays.is_empty() {
            return Poll::Pending;
        }
        self.ready.begin(cx.waker());
        while let Some(slot) = self.ready.pop().and_then(PackedSlot::from_offset) {
            let Some(relay) = self.relays.get_mut(slot) else {
                continue;
            };
            match relay.io.poll(&mut Context::from_waker(&relay.wake), None) {
                Poll::Ready(RelayProgress::Stopped) => {
                    self.ready.remove(slot.offset());
                    let Some(relay) = self.relays.remove(slot) else {
                        continue;
                    };
                    self.relays.reclaim_sparse_capacity();
                    return Poll::Ready(RelayPoolProgress::Finished {
                        flow: relay.io.id(),
                        report: relay.io.into_report(),
                    });
                }
                Poll::Ready(RelayProgress::Activity) => {
                    self.ready.schedule(slot.offset());
                    return Poll::Ready(RelayPoolProgress::Activity);
                }
                _ => {}
            }
        }
        if self.ready.is_pending() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }

    /// Drive ready owners fairly; canceling the waiter changes no original operation.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        until: Option<Instant>,
    ) -> Poll<RelayPoolProgress> {
        if until.is_none() {
            self.wait = None;
        }
        if let ready @ Poll::Ready(_) = self.poll_ready(cx) {
            return ready;
        }
        if self.closing && self.relays.is_empty() {
            self.wait = None;
            return Poll::Ready(RelayPoolProgress::Stopped);
        }
        let Some(until) = until else {
            return Poll::Pending;
        };
        if Instant::now() >= until {
            self.wait = None;
            return Poll::Ready(RelayPoolProgress::WaitDeadline);
        }
        let timer = self
            .wait
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(until)));
        if timer.deadline() != until {
            timer.as_mut().reset(until);
        }
        match timer.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => {
                self.wait = None;
                Poll::Ready(RelayPoolProgress::WaitDeadline)
            }
        }
    }
    /// Wait without spawning a worker or discarding an original partial cursor.
    pub async fn drive(&mut self, until: Option<Instant>) -> RelayPoolProgress {
        poll_fn(|cx| self.poll(cx, until)).await
    }
}
impl Drop for RelayPool {
    fn drop(&mut self) {
        self.close();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{pin::pin, time::Duration};

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Assert that a canceled wait does not change capacity or retirement"
    )]
    fn a_new_wait_replaces_the_old_budget_without_closing_the_pool() -> io::Result<()> {
        let mut pool = RelayPool::new(32, RelayLimits::default())?;
        let mut cx = Context::from_waker(Waker::noop());
        assert!(pool.poll(&mut cx, None).is_pending());
        tokio::runtime::Builder::new_current_thread()
            .enable_time()
            .build()?
            .block_on(async {
                {
                    let mut original =
                        pin!(pool.drive(Some(Instant::now() + Duration::from_secs(30),)));
                    assert!(original.as_mut().poll(&mut cx).is_pending());
                }
                let next = pool.drive(Some(Instant::now() + Duration::from_millis(2)));
                let result = tokio::time::timeout(Duration::from_secs(1), next)
                    .await
                    .map_err(io::Error::other)?;
                assert!(matches!(result, RelayPoolProgress::WaitDeadline));
                assert!(pool.has_capacity());
                pool.close();
                assert!(matches!(
                    pool.poll(&mut cx, None),
                    Poll::Ready(RelayPoolProgress::Stopped)
                ));
                Ok(())
            })
    }
}
