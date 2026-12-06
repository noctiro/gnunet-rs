//! Asynchronous PEERSTORE cache for addresses authenticated by TRANSPORT.
use crate::{
    Failure,
    time::{self, Bounds},
};
use gnunet_client_host::EndpointSource;
use gnunet_peerstore_client_host as ps;
use gnunet_resources::try_reserve_bounded_deque;
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_transport::PeerId;
use gnunet_transport_ipc_host::{AddressStore, AddressWrite};
use gnunet_types::Error as Fault;
use gnunet_wire::official::{
    AbsoluteTime,
    peerstore::{TRANSPORT_URL_KEY, TRANSPORT_URL_SUBSYSTEM},
};
use std::{
    collections::VecDeque,
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::time::{Instant, Sleep};
/// Finite original storage operation/source/input budgets.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// PEERSTORE IPC limits. The output frame count and source byte budget
    /// also cap the cache backlog, including the active write and its backing.
    pub client: ps::Limits,
    /// Original operation response/admission budget.
    pub operation: Duration,
    /// First actual native source attachment budget.
    pub initial: Duration,
    /// First partial input bound.
    pub input: Duration,
    /// Source lease even while idle.
    pub source: Duration,
    /// Registered retry for known pre-admission capacity only.
    pub retry: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            client: ps::Limits {
                operations: 1,
                ..Default::default()
            },
            operation: Duration::from_secs(60),
            initial: Duration::from_secs(30),
            input: Duration::from_secs(10),
            source: Duration::from_secs(86400),
            retry: Duration::from_millis(100),
        }
    }
}
struct Queued {
    write: AddressWrite,
    bounds: Bounds,
}

struct Pending<'id> {
    original: Queued,
    operation: ps::Operation<'id>,
    epoch: ps::Epoch<'id>,
}

#[derive(Debug)]
struct Errors {
    original: Failure,
    cleanup: Option<Failure>,
}
impl std::fmt::Display for Errors {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.original.fmt(f)?;
        if let Some(e) = &self.cleanup {
            write!(f, "; cleanup: {e}")?;
        }
        Ok(())
    }
}
impl std::error::Error for Errors {}
/// Original foreign-address cache write retired with its PEERSTORE source.
/// The address allocation and actual raw operation/epoch are never rebound.
pub struct RetiredCacheWrite<'id> {
    /// Original authenticated peer binding.
    pub peer: PeerId,
    /// Original immutable PEERSTORE URL value including its terminal NUL.
    pub address: Vec<u8>,
    /// Exact original absolute record expiry; no retirement/retry renewal.
    pub expiration: AbsoluteTime,
    /// Original canonical and independent native job targets.
    pub bounds: Bounds,
    /// Actual original native operation.
    pub operation: ps::Operation<'id>,
    /// Actual original attached source epoch.
    pub epoch: ps::Epoch<'id>,
    /// Actual processing/local/unknown assurance of this old effect only.
    pub outcome: RetiredWriteOutcome,
    /// Original native/worker-port failure, independent of any known raw code.
    pub failure: Option<crate::SharedFailure>,
}
/// Actual local/native assurance of the original retirement.
pub enum RetiredWriteOutcome {
    /// Original matching actual STORE_RESULT1 only, never fsync or new authority.
    StoredByService,
    /// Actual original signed STORE_RESULT failure, not an inferred rollback.
    Refused(i32),
    /// Actual SDK local termination with original byte-exposure facts.
    Ended {
        /// Actual local completion reason from the original SDK row.
        reason: ps::Reason,
        /// Actual Unsent/Unknown bytes, never an inferred rollback.
        submission: ps::Submission,
    },
    /// Physical retirement without an authoritative observed original result.
    Unknown,
}
/// Drives a bounded cache backlog with one native STORE at a time. The
/// authenticated link is already usable when a row enters this cache.
pub struct AddressCache<'id> {
    client: ps::Client<'id>,
    clock: Arc<dyn RuntimeClock>,
    limits: Limits,
    queue: VecDeque<Queued>,
    queued_bytes: usize,
    pending: Option<Pending<'id>>,
    waker: Option<Waker>,
    retry: Option<Pin<Box<Sleep>>>,
    error: Option<Failure>,
    failed: bool,
    store_failures: u64,
    dropped: u64,
    epoch: Option<ps::Epoch<'id>>,
    source: Option<Instant>,
    initial: Option<Instant>,
    input: Option<Instant>,
    alarm: Option<Pin<Box<Sleep>>>,
}
impl<'id> AddressCache<'id> {
    /// Reserve actual public CLIENT resources under the same process source.
    pub fn new(
        instance: &'id mut ps::Instance,
        source: EndpointSource,
        time: time::Clock,
        limits: Limits,
    ) -> Result<Self, Failure> {
        let clock = source.clock();
        if !Arc::ptr_eq(&clock, &time.source()) {
            return Err("TRANSPORT PEERSTORE clock differs".into());
        }
        for d in [
            limits.operation,
            limits.initial,
            limits.input,
            limits.source,
            limits.retry,
        ] {
            if d.is_zero() || Instant::now().checked_add(d).is_none() {
                return Err("invalid TRANSPORT PEERSTORE time budget".into());
            }
        }
        let initial = Instant::now()
            .checked_add(limits.initial)
            .ok_or(Fault::Overflow)?;
        let client = ps::Client::new(instance, source, limits.client)?;
        Ok(Self {
            client,
            clock,
            limits,
            queue: VecDeque::new(),
            queued_bytes: 0,
            pending: None,
            waker: None,
            retry: None,
            error: None,
            failed: false,
            store_failures: 0,
            dropped: 0,
            epoch: None,
            source: None,
            initial: Some(initial),
            input: None,
            alarm: None,
        })
    }
    fn fail(&mut self, error: Failure) -> Fault {
        if !self.failed {
            self.failed = true;
            let cleanup = self.client.close().err().map(|e| Box::new(e) as Failure);
            self.error = Some(Box::new(Errors {
                original: error,
                cleanup,
            }));
            self.discard_queue();
            self.waker = None;
            self.alarm = None;
        }
        Fault::Storage
    }

    fn discard_queue(&mut self) {
        self.dropped = self.dropped.saturating_add(self.queue.len() as u64);
        self.queue = VecDeque::new();
        self.queued_bytes = 0;
        self.retry = None;
    }

    fn remove_queued(&mut self) -> Option<Queued> {
        let row = self.queue.pop_front()?;
        self.queued_bytes -= row.write.backing_bytes();
        self.retry = None;
        Some(row)
    }

    fn detached(&mut self) {
        self.epoch = None;
        self.source = None;
        self.input = None;
        // The original attach limit may fence the first attempt once. After
        // that, the client's backoff owns retry timing; repeatedly resetting
        // an attach timer would interrupt every long backoff.
        self.initial = None;
    }

    /// Failed admitted STORE operations, matching the PEERSTORE callbacks
    /// counted by official TRANSPORT. Local backlog refusals are separate.
    pub fn store_failures(&self) -> u64 {
        self.store_failures
    }

    /// Cache jobs declined locally or ended without a matching service result.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }

    /// Original terminal native/cache failure, separate from a STORE refusal.
    pub fn take_error(&mut self) -> Option<Failure> {
        self.error.take()
    }

    /// Check native source, attach, partial-input and original STORE deadlines
    /// before an enclosing logical clock poll. Retire the exact socket on expiry.
    pub fn native_guard(&mut self, cx: &mut Context<'_>) -> Result<(), Fault> {
        if self.failed {
            return Err(Fault::Storage);
        }
        let now = Instant::now();
        let operation = self
            .epoch
            .and(self.pending.as_ref().map(|p| p.original.bounds.hard));
        if self
            .source
            .into_iter()
            .chain(self.initial)
            .chain(self.input)
            .chain(operation)
            .any(|at| now >= at)
        {
            // This SDK physically closes first and schedules a retry. The
            // old STORE remains here until its original local result drains.
            self.client
                .reconnect()
                .map_err(|error| self.fail(Box::new(error)))?;
            self.detached();
            cx.waker().wake_by_ref();
        }
        let target = self
            .source
            .into_iter()
            .chain(self.initial)
            .chain(self.input)
            .chain(
                self.epoch
                    .and(self.pending.as_ref().map(|p| p.original.bounds.hard)),
            )
            .chain(self.queue.front().map(|row| row.bounds.hard))
            .min();
        if let Some(at) = target {
            let alarm = self
                .alarm
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
            if alarm.deadline() != at {
                alarm.as_mut().reset(at);
            }
            if alarm.as_mut().poll(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        } else {
            self.alarm = None;
        }
        Ok(())
    }

    fn progress(&mut self, progress: ps::Progress<'id>) -> Result<(), Fault> {
        match progress {
            ps::Progress::Connected(epoch) => {
                if self.pending.is_some() {
                    return Err(self.fail(Box::new(Fault::Stale)));
                }
                self.epoch = Some(epoch);
                self.initial = None;
                self.source = Some(
                    Instant::now()
                        .checked_add(self.limits.source)
                        .ok_or_else(|| self.fail(Box::new(Fault::Overflow)))?,
                );
            }
            ps::Progress::Activity {
                epoch, read_bytes, ..
            } => {
                if self.epoch != Some(epoch) {
                    return Err(self.fail(Box::new(Fault::Stale)));
                }
                if read_bytes > 0 && self.input.is_none() {
                    self.input = Some(
                        Instant::now()
                            .checked_add(self.limits.input)
                            .ok_or_else(|| self.fail(Box::new(Fault::Overflow)))?,
                    );
                }
            }
            ps::Progress::Written {
                epoch, operation, ..
            } => {
                if !self
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.epoch == epoch && p.operation == operation)
                {
                    return Err(self.fail(Box::new(Fault::Stale)));
                }
            }
            ps::Progress::Completed {
                epoch,
                operation,
                kind,
                outcome,
            } => {
                if !matches!(outcome, ps::Outcome::Local { .. }) {
                    self.input = None;
                }
                if !self
                    .pending
                    .as_ref()
                    .is_some_and(|row| matches_store(row, epoch, operation, kind, outcome))
                {
                    return Err(self.fail(Box::new(Fault::Stale)));
                }
                self.pending = None;
                match outcome {
                    ps::Outcome::StoreResult(1) => {}
                    ps::Outcome::StoreResult(_) => {
                        self.store_failures = self.store_failures.saturating_add(1)
                    }
                    ps::Outcome::Local { reason, .. } => {
                        self.dropped = self.dropped.saturating_add(1);
                        if matches!(reason, ps::Reason::Lost | ps::Reason::Deadline) {
                            self.store_failures = self.store_failures.saturating_add(1);
                        }
                    }
                    ps::Outcome::IterationEnd(_) => {
                        return Err(self.fail(Box::new(Fault::Malformed)));
                    }
                }
            }
            ps::Progress::Lost { epoch, cause, .. } => {
                if matches!(
                    cause,
                    ps::LossCause::Eof
                        | ps::LossCause::Io(_)
                        | ps::LossCause::Deadline
                        | ps::LossCause::Requested
                ) {
                    self.detached();
                } else {
                    return Err(self
                        .fail(format!("TRANSPORT PEERSTORE source {epoch:?}: {cause:?}").into()));
                }
            }
            ps::Progress::ConnectRetry { .. } | ps::Progress::WaitDeadline => {}
            ps::Progress::Unavailable(error) => return Err(self.fail(Box::new(error))),
            ps::Progress::Ignored(_) => self.input = None,
            ps::Progress::Capacity(_) => return Err(self.fail(Box::new(Fault::Capacity))),
            ps::Progress::Closed => return Err(self.fail(Box::new(Fault::Closed))),
            ps::Progress::Record(_) | ps::Progress::Sync { .. } => {
                return Err(self.fail(Box::new(Fault::Malformed)));
            }
        }
        Ok(())
    }

    fn admit(&mut self, cx: &mut Context<'_>) -> Result<bool, Fault> {
        if self
            .queue
            .front()
            .is_some_and(|row| Instant::now() >= row.bounds.hard)
        {
            self.remove_queued();
            self.dropped = self.dropped.saturating_add(1);
            return Ok(true);
        }
        let (Some(epoch), None, Some(row)) = (self.epoch, &self.pending, self.queue.front()) else {
            return Ok(false);
        };
        if self
            .retry
            .as_mut()
            .is_some_and(|timer| timer.as_mut().poll(cx).is_pending())
        {
            return Ok(false);
        }
        let record = ps::Record {
            peer: row.write.peer().0,
            expiry: row.write.expiration().as_micros(),
            subsystem: Some(TRANSPORT_URL_SUBSYSTEM),
            key: Some(TRANSPORT_URL_KEY),
            value: row.write.value(),
        };
        match self.client.store(record, 0, row.bounds.expires) {
            Ok(operation) => {
                let original = self
                    .remove_queued()
                    .ok_or_else(|| self.fail(Box::new(Fault::Stale)))?;
                self.pending = Some(Pending {
                    original,
                    operation,
                    epoch,
                });
                Ok(true)
            }
            Err(ps::Error::Protocol(Fault::WouldBlock | Fault::Capacity | Fault::NotReady)) => {
                let at = Instant::now()
                    .checked_add(self.limits.retry)
                    .ok_or_else(|| self.fail(Box::new(Fault::Overflow)))?;
                let timer = self
                    .retry
                    .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
                timer.as_mut().reset(at);
                if timer.as_mut().poll(cx).is_ready() {
                    cx.waker().wake_by_ref();
                }
                Ok(false)
            }
            Err(ps::Error::Protocol(
                Fault::Deadline | Fault::InvalidInput | Fault::TooLarge | Fault::Malformed,
            )) => {
                self.remove_queued();
                self.dropped = self.dropped.saturating_add(1);
                Ok(true)
            }
            Err(error) => Err(self.fail(Box::new(error))),
        }
    }

    /// Drive at most one cache admission and one native step per owner turn.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Fault>> {
        self.native_guard(cx)?;
        if self
            .waker
            .as_ref()
            .is_none_or(|waker| !waker.will_wake(cx.waker()))
        {
            self.waker = Some(cx.waker().clone());
        }
        let admitted = self.admit(cx)?;
        let result = {
            let mut driving = std::pin::pin!(self.client.drive(None));
            driving.as_mut().poll(cx)
        };
        match result {
            Poll::Pending if admitted => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.fail(Box::new(error)))),
            Poll::Ready(Ok(progress)) => {
                self.progress(progress)?;
                Poll::Ready(Ok(()))
            }
        }
    }

    /// Whether the cache can continue or reconnect without replacing its owner.
    pub fn reusable(&self) -> bool {
        !self.failed
    }

    /// Close before transferring the one admitted STORE's original outcome.
    /// Queued cache jobs have no native result and are counted as dropped.
    pub fn retire_now(&mut self) -> (Option<RetiredCacheWrite<'id>>, Vec<Failure>) {
        let mut errors = Vec::new();
        if let Err(error) = self.client.close() {
            errors.push(Box::new(error) as Failure);
        }
        let mut observed = None;
        while let Some(event) = self.client.next_event() {
            if let ps::Progress::Completed {
                operation,
                kind,
                epoch,
                outcome,
            } = event
            {
                if self
                    .pending
                    .as_ref()
                    .is_some_and(|row| matches_store(row, epoch, operation, kind, outcome))
                {
                    observed = Some(outcome);
                } else {
                    errors.push(Box::new(Fault::Stale));
                }
            }
        }
        let failure = self.take_error().map(crate::SharedFailure::new);
        let retired = self.pending.take().map(|row| {
            let outcome = match observed {
                Some(ps::Outcome::StoreResult(1)) => RetiredWriteOutcome::StoredByService,
                Some(ps::Outcome::StoreResult(code)) => {
                    self.store_failures = self.store_failures.saturating_add(1);
                    RetiredWriteOutcome::Refused(code)
                }
                Some(ps::Outcome::Local { reason, submission }) => {
                    self.dropped = self.dropped.saturating_add(1);
                    if self.failed || matches!(reason, ps::Reason::Lost | ps::Reason::Deadline) {
                        self.store_failures = self.store_failures.saturating_add(1);
                    }
                    RetiredWriteOutcome::Ended { reason, submission }
                }
                Some(ps::Outcome::IterationEnd(_)) | None => {
                    self.dropped = self.dropped.saturating_add(1);
                    if self.failed {
                        self.store_failures = self.store_failures.saturating_add(1);
                    }
                    RetiredWriteOutcome::Unknown
                }
            };
            let write = row.original.write;
            RetiredCacheWrite {
                peer: write.peer(),
                expiration: write.expiration(),
                address: write.into_value(),
                bounds: row.original.bounds,
                operation: row.operation,
                epoch: row.epoch,
                outcome,
                failure: failure.clone(),
            }
        });
        if retired.is_none()
            && let Some(error) = failure
        {
            errors.push(error.boxed());
        }
        self.discard_queue();
        self.waker = None;
        self.failed = true;
        self.alarm = None;
        self.initial = None;
        self.input = None;
        (retired, errors)
    }
}

impl AddressStore for AddressCache<'_> {
    fn cache_address(&mut self, write: AddressWrite) {
        let in_flight = self
            .pending
            .as_ref()
            .map_or(0, |p| p.original.write.backing_bytes());
        let bytes = self.queued_bytes.checked_add(write.backing_bytes());
        let row_limit = self
            .limits
            .client
            .output
            .frames
            .saturating_sub(usize::from(self.pending.is_some()));
        let Some(bytes) = bytes.filter(|bytes| {
            bytes
                .checked_add(in_flight)
                .is_some_and(|total| total <= self.limits.client.source_bytes)
        }) else {
            self.dropped = self.dropped.saturating_add(1);
            return;
        };
        if self.failed || self.queue.len() >= row_limit {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        let result = self.clock.sample().and_then(|sample| {
            Bounds::after(sample.now.as_micros(), self.limits.operation)
                .map(|bounds| (sample, bounds))
        });
        let (sample, mut bounds) = match result {
            Ok(result) => result,
            Err(error) => {
                self.dropped = self.dropped.saturating_add(1);
                let waker = self.waker.take();
                self.fail(Box::new(error));
                if let Some(waker) = waker {
                    waker.wake();
                }
                return;
            }
        };
        bounds.expires = bounds.expires.min(write.expiration().as_micros());
        if bounds.expires <= sample.now.as_micros()
            || try_reserve_bounded_deque(&mut self.queue, row_limit, 1).is_err()
        {
            self.dropped = self.dropped.saturating_add(1);
            return;
        }
        let was_empty = self.queue.is_empty();
        self.queued_bytes = bytes;
        self.queue.push_back(Queued { write, bounds });
        if was_empty && let Some(waker) = &self.waker {
            waker.wake_by_ref();
        }
    }
}

fn matches_store<'id>(
    row: &Pending<'id>,
    epoch: Option<ps::Epoch<'id>>,
    operation: ps::Operation<'id>,
    kind: ps::Kind,
    outcome: ps::Outcome,
) -> bool {
    kind == ps::Kind::Store
        && operation == row.operation
        && match outcome {
            ps::Outcome::StoreResult(_) => epoch == Some(row.epoch),
            ps::Outcome::Local { .. } => true,
            ps::Outcome::IterationEnd(_) => false,
        }
}

#[cfg(all(test, unix))]
mod tests;
