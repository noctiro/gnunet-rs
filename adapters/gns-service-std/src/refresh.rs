//! Independent, bounded refresh owners. No foreground query/effect capability is
//! retained and no background failure is delivered as a caller lookup result.
use crate::expiry_checkpoint::{Checkpoint, Eligibility, WakeCutoff};
use crate::{Bounds, Operation, RefreshEffect, Value};
use gnunet_gns::{CacheRefresh, RefreshCandidate, Resolver};
use gnunet_resources::PackedSlot;
use gnunet_types::{AbsoluteTime, Duration, Error};
use gnunet_wire::official::OwnedFrame;
use std::{
    future::Future,
    num::NonZeroU64,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::time::{Instant, Sleep};

mod jobs;
use jobs::{Jobs, Lane};

/// Explicit background resource policy, independent of foreground admission.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Original active/queued/retiring refresh jobs; zero really disables refresh.
    pub jobs: usize,
    /// Aggregate retained capacity of selected encrypted candidates. Label
    /// metadata additionally has at most jobs original bounded names plus one hint.
    pub bytes: usize,
    /// One new original GET-through-cache bound, never renewed across phases.
    pub timeout: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            jobs: 8,
            bytes: 512 * 1024,
            timeout: Duration(30_000_000),
        }
    }
}
/// Diagnostic coordinate local to one manager; no receipt/cancellation API
/// accepts it and it contains no authority from a completed foreground query.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Id(u64);
/// Actual operation family of the independently owned refresh.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Stage {
    /// Original readonly DHT GET.
    Remote,
    /// One original NAMECACHE insertion.
    Cache,
}
/// Exactly one owned observation, consumed by the process diagnostics.
#[derive(Debug)]
pub enum Event<E, R> {
    /// Optional intent became a distinct bounded owner, without native admission.
    Queued {
        /// Independent refresh coordinate, carrying no foreground authority.
        id: Id,
    },
    /// New original native operation was admitted; no write/ACK is inferred.
    Started {
        /// Independent original refresh coordinate.
        id: Id,
        /// Actual original native operation family.
        stage: Stage,
        /// The original budget elapsed during admission; retirement follows.
        expired: bool,
    },
    /// A candidate was not a verified improvement; its same GET remains bounded.
    Ignored {
        /// Independent original refresh coordinate.
        id: Id,
        /// Validation/refusal cause, or None for no fresher valid improvement.
        reason: Option<Error>,
    },
    /// One independently verified improvement was selected, not stored.
    Selected {
        /// Independent original refresh coordinate.
        id: Id,
        /// Authenticated absolute expiration of the selected original block.
        expiration: u64,
    },
    /// An actual callback arrived beyond the original refresh bound. Its facts
    /// remain owned without authorizing a cache insertion or caller answer.
    LateObservation {
        /// Independent original refresh coordinate.
        id: Id,
        /// Actual original native operation family.
        stage: Stage,
        /// Actual original callback, separate from any foreground result.
        value: Result<Value, E>,
    },
    /// Actual NAMECACHE status. Only 1 means its local cache operation succeeded.
    Stored {
        /// Independent original refresh coordinate.
        id: Id,
        /// Unchanged original service status, never remote DHT acceptance.
        status: i32,
    },
    /// Actual original operation failed; this never fails a caller query.
    Failed {
        /// Independent original refresh coordinate.
        id: Id,
        /// Actual original native operation family.
        stage: Stage,
        /// Original provider error without replacing its native cause.
        error: E,
        /// The original budget elapsed while observing this failure.
        expired: bool,
    },
    /// Actual native-only guard failure, preserving the original error.
    GuardFailed {
        /// Independent original refresh coordinate.
        id: Id,
        /// Actual original native operation family.
        stage: Stage,
        /// Original guard cause; retirement remains separately owned.
        error: E,
    },
    /// Local validation, policy or resource refusal, independent of query results.
    Refused {
        /// Existing refresh coordinate, absent if admission itself was refused.
        id: Option<Id>,
        /// Original checked policy, validation or capacity cause.
        reason: Error,
    },
    /// Original whole-refresh bound elapsed; retirement is still owned.
    Expired {
        /// Independent original refresh coordinate.
        id: Id,
    },
    /// Real original close made progress.
    Retiring {
        /// Independent original refresh coordinate.
        id: Id,
        /// Actual original native operation family.
        stage: Stage,
    },
    /// Real original retirement failure, without a fabricated Closed report.
    RetireFailed {
        /// Independent original refresh coordinate.
        id: Id,
        /// Actual original native operation family.
        stage: Stage,
        /// Independent close cause; the original operation is still retained.
        error: E,
    },
    /// Original operation really retired, preserving its native report.
    Retired {
        /// Independent original refresh coordinate.
        id: Id,
        /// Actual original native operation family.
        stage: Stage,
        /// Actual original physical/protocol retirement facts.
        report: R,
    },
    /// No operation/selected candidate remains owned by this refresh.
    Finished {
        /// Independent original refresh coordinate.
        id: Id,
    },
}
/// Bounded aggregate observations, never a remote-replication/performance claim.
#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    /// Independently admitted original refresh intents.
    pub admitted: u64,
    /// Hints coalesced into an existing original key owner.
    pub duplicates: u64,
    /// Intent admission capacity/counter refusals; optional pure hint drops
    /// and later candidate/resource observations are separate from this count.
    pub refused: u64,
    /// Actual candidate validations/age comparisons.
    pub candidates: u64,
    /// Actual strictly-fresher authenticated selections.
    pub selected: u64,
    /// Actual status 1 value callbacks, not remote publications. Outcomes seen
    /// only during retirement remain in their original typed native reports.
    pub stored: u64,
}
type Observation<O> = Event<<O as Operation>::Error, <O as Operation>::Report>;

pub(crate) struct Pool<O: Operation> {
    jobs: Jobs<O>,
    limits: Limits,
    serial: u64,
    turn: usize,
    closing: bool,
    stats: Stats,
    alarm: Option<Pin<Box<Sleep>>>,
}

impl<O: Operation> Pool<O> {
    pub(crate) fn new(limits: Limits) -> Result<Self, Error> {
        if limits.jobs > 64
            || limits.jobs > 0
                && (limits.timeout.0 == 0
                    || limits.timeout.0 == u64::MAX
                    || limits.bytes == 0
                    || Instant::now()
                        .checked_add(std::time::Duration::from_micros(limits.timeout.0))
                        .is_none())
        {
            return Err(Error::InvalidInput);
        }
        Ok(Self {
            jobs: Jobs::new(limits.jobs)?,
            limits,
            serial: 0,
            turn: 0,
            closing: false,
            stats: Stats::default(),
            alarm: None,
        })
    }

    pub(crate) const fn enabled(&self) -> bool {
        self.limits.jobs > 0 && !self.closing
    }

    pub(crate) const fn stats(&self) -> Stats {
        self.stats
    }

    pub(crate) fn operations(&self) -> usize {
        self.jobs.operations()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.jobs.is_empty()
    }

    pub(crate) fn next_until(&self) -> Option<AbsoluteTime> {
        self.jobs.canonical().map(|(at, _)| at)
    }

    pub(crate) fn next_hard(&self) -> Option<Instant> {
        self.jobs.native().map(|(at, _)| at)
    }

    /// Capture the native bound before the manager can acquire its next canonical sample.
    pub(crate) fn admit(&mut self, intent: CacheRefresh) -> Option<Observation<O>> {
        if !self.enabled() {
            return None;
        }
        if self.jobs.contains(&intent) {
            self.stats.duplicates = self.stats.duplicates.saturating_add(1);
            return None;
        }
        let result = (|| {
            if self.jobs.is_full() {
                return Err(Error::Capacity);
            }
            let serial = self.serial.checked_add(1).ok_or(Error::Overflow)?;
            let hard = Instant::now()
                .checked_add(std::time::Duration::from_micros(self.limits.timeout.0))
                .ok_or(Error::Overflow)?;
            self.jobs.admit(Id(serial), intent, hard)?;
            Ok(serial)
        })();
        match result {
            Ok(serial) => {
                self.serial = serial;
                self.stats.admitted = self.stats.admitted.saturating_add(1);
                Some(Event::Queued { id: Id(serial) })
            }
            Err(reason) => {
                self.stats.refused = self.stats.refused.saturating_add(1);
                Some(Event::Refused { id: None, reason })
            }
        }
    }

    pub(crate) fn begin_close(&mut self) {
        self.closing = true;
        self.jobs.stop_all();
    }

    pub(crate) fn guard(&mut self, cx: &mut Context<'_>) -> Option<Observation<O>> {
        if let Some((at, slot)) = self.jobs.native() {
            if Instant::now() >= at {
                return Some(self.expire(slot));
            }
            let alarm = self
                .alarm
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
            if alarm.deadline() != at {
                alarm.as_mut().reset(at);
            }
            if alarm.as_mut().poll(cx).is_ready() {
                if Instant::now() >= at {
                    return Some(self.expire(slot));
                }
                cx.waker().wake_by_ref();
            }
        } else {
            self.alarm = None;
        }
        self.jobs
            .guards(cx)
            .map(|(id, stage, error)| Event::GuardFailed { id, stage, error })
    }

    fn expire(&mut self, slot: PackedSlot) -> Observation<O> {
        Event::Expired {
            id: self.jobs.stop(slot),
        }
    }

    pub(crate) fn poll_close(&mut self) -> Option<Observation<O>> {
        self.jobs.poll_close()
    }

    pub(crate) fn poll(
        &mut self,
        now: AbsoluteTime,
        mut start: impl FnMut(RefreshEffect<'_>, Bounds) -> Result<O, O::Error>,
        resolver: &mut gnunet_gns::Resolver<'_>,
        checkpoint: Option<&Checkpoint>,
    ) -> Option<Observation<O>> {
        if let Some((until, slot)) = self.jobs.canonical()
            && now >= until
        {
            return Some(self.expire(slot));
        }
        const LANES: [Lane; 3] = [Lane::Retire, Lane::Start, Lane::Value];
        for _ in LANES {
            let lane = LANES[self.turn];
            self.turn = (self.turn + 1) % LANES.len();
            let event = match lane {
                Lane::Retire => self.poll_close(),
                Lane::Start => self.jobs.poll_start(
                    now,
                    self.limits.timeout,
                    |block, required| {
                        Self::checkpoint_wait(resolver, checkpoint, now, block, required)
                    },
                    &mut start,
                ),
                Lane::Value => self.receive(now, resolver),
            };
            if event.is_some() {
                return event;
            }
        }
        None
    }

    pub(crate) fn checkpoint_progress(&mut self, ready: WakeCutoff) {
        self.jobs.schedule_checkpoint_waiters(ready);
    }

    fn checkpoint_wait(
        resolver: &Resolver<'_>,
        checkpoint: Option<&Checkpoint>,
        now: AbsoluteTime,
        block: &RefreshCandidate,
        required: Option<NonZeroU64>,
    ) -> Result<Option<NonZeroU64>, Error> {
        if block.expiration() == now.as_micros() {
            return Err(Error::Timeout);
        }
        let revision = resolver.refresh_cache_put_dependency(block, now.as_micros())?;
        let Some(revision) = NonZeroU64::new(revision.max(required.map_or(0, NonZeroU64::get)))
        else {
            return Ok(None);
        };
        match Eligibility::of(checkpoint, revision.get()) {
            Eligibility::Committed => Ok(None),
            Eligibility::Failed => Err(Error::Storage),
            Eligibility::Pending => Ok(Some(revision)),
        }
    }

    fn receive(
        &mut self,
        now: AbsoluteTime,
        resolver: &mut gnunet_gns::Resolver<'_>,
    ) -> Option<Observation<O>> {
        while let Some((slot, id, task)) = self.jobs.next_value() {
            let bounds = task.bounds;
            if bounds.expired(now) {
                return Some(self.expire(slot));
            }
            let stage = task.stage;
            let Poll::Ready(value) = task
                .operation
                .poll(&mut Context::from_waker(&task.wake), now)
            else {
                continue;
            };
            if bounds.expired(now) {
                if stage == Stage::Cache && matches!(&value, Ok(Value::Stored(1))) {
                    self.stats.stored = self.stats.stored.saturating_add(1);
                }
                self.jobs.stop(slot);
                return Some(Event::LateObservation { id, stage, value });
            }
            let value = match value {
                Ok(value) => value,
                Err(error) => {
                    self.jobs.stop(slot);
                    return Some(Event::Failed {
                        id,
                        stage,
                        error,
                        expired: false,
                    });
                }
            };
            return Some(match (stage, value) {
                (Stage::Remote, Value::Block(block)) => {
                    self.candidate(slot, id, bounds, now, block, resolver)
                }
                (Stage::Cache, Value::Stored(status)) => {
                    if status == 1 {
                        self.stats.stored = self.stats.stored.saturating_add(1);
                    }
                    self.jobs.stop(slot);
                    Event::Stored { id, status }
                }
                (Stage::Remote, Value::End) => self.jobs.refuse(slot, Error::NotFound),
                _ => self.jobs.refuse(slot, Error::Malformed),
            });
        }
        None
    }

    fn candidate(
        &mut self,
        slot: PackedSlot,
        id: Id,
        bounds: Bounds,
        now: AbsoluteTime,
        block: OwnedFrame,
        resolver: &mut gnunet_gns::Resolver<'_>,
    ) -> Observation<O> {
        self.stats.candidates = self.stats.candidates.saturating_add(1);
        let intent = self.jobs.intent_mut(slot);
        let result = resolver.refresh_candidate(intent, block, now.as_micros());
        let exhausted = intent.remaining() == 0;
        if bounds.expired(now) {
            return self.expire(slot);
        }
        match result {
            Ok(Some(block)) => {
                if block.retained_bytes() > self.limits.bytes - self.jobs.bytes() {
                    return self.jobs.refuse(slot, Error::Capacity);
                }
                let expiration = block.expiration();
                self.jobs.select(slot, block);
                self.stats.selected = self.stats.selected.saturating_add(1);
                Event::Selected { id, expiration }
            }
            other => {
                if exhausted {
                    self.jobs.stop(slot);
                } else {
                    // A consumed candidate can reveal the next one without a new source wake.
                    self.jobs.progress(slot);
                }
                Event::Ignored {
                    id,
                    reason: other.err(),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
