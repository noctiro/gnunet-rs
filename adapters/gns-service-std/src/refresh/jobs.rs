//! Stable refresh owners, deadline indexes, readiness and operation transitions.

use super::{Event, Id, Observation, Stage};
use crate::expiry_checkpoint::WakeCutoff;
use crate::{Bounds, Close, Operation, RefreshEffect};
use gnunet_gns::{CacheRefresh, RefreshCandidate};
use gnunet_resources::{PackedSlot, PackedSlotHeap, PackedSlots, SlotFifo, SlotLinks};
use gnunet_service_runtime::readiness::ReadySlots;
use gnunet_types::{AbsoluteTime, Duration, Error};
use std::{
    mem,
    num::NonZeroU64,
    task::{Context, Poll, Waker},
};
use tokio::time::Instant;

const WARM_ROWS: usize = 1;

enum Start {
    Remote(Instant),
    Cache {
        block: RefreshCandidate,
        bounds: Bounds,
        checkpoint: Option<NonZeroU64>,
    },
}

impl Start {
    fn bounds(&self, intent: &CacheRefresh, timeout: Duration) -> Result<Bounds, Error> {
        let hard = match *self {
            Self::Remote(hard) => hard,
            Self::Cache { bounds, .. } => return Ok(bounds),
        };
        let until = intent
            .created_at()
            .checked_add(timeout.0)
            .filter(|at| *at != u64::MAX)
            .map(AbsoluteTime::from_micros)
            .ok_or(Error::Overflow)?;
        Bounds::new(until, hard)
    }
}

pub(super) struct Task<O> {
    pub(super) operation: O,
    pub(super) stage: Stage,
    pub(super) bounds: Bounds,
    pub(super) wake: Waker,
}

impl<O: Operation> Task<O> {
    fn retire(mut self, mut pending: Option<RefreshCandidate>) -> Retiring<O> {
        let error = self.operation.begin_close();
        if error.is_some() {
            pending = None;
        }
        Retiring {
            task: self,
            pending,
            error,
        }
    }
}

struct Retiring<O: Operation> {
    task: Task<O>,
    pending: Option<RefreshCandidate>,
    error: Option<O::Error>,
}

enum Phase<O: Operation> {
    Start(Start),
    Running(Task<O>),
    Retiring(Retiring<O>),
    Done,
}

impl<O: Operation> Phase<O> {
    const fn lane(&self) -> Lane {
        match self {
            Self::Start(_) => Lane::Start,
            Self::Running(_) => Lane::Value,
            Self::Retiring(_) | Self::Done => Lane::Retire,
        }
    }
}

struct Job<O: Operation> {
    id: Id,
    intent: CacheRefresh,
    phase: Phase<O>,
    links: SlotLinks<Lane>,
}

#[cfg(test)]
#[test]
fn refresh_rows_do_not_reserve_space_for_foreground_operations() {
    use crate::{auxiliary, dependencies};

    // Use the auxiliary capacity parameters of gnunet-service-gns.
    type Foreground = dependencies::BoundOperation<'static, auxiliary::Native<'static, 128, 256>>;
    type Refresh = dependencies::SharedOperation<'static>;
    let foreground = mem::size_of::<Job<Foreground>>();
    let refresh = mem::size_of::<Job<Refresh>>();
    assert!(
        refresh < foreground,
        "refresh: {refresh}, foreground: {foreground}"
    );
}

impl<O: Operation> Job<O> {
    fn bounds(&self) -> Option<Bounds> {
        match &self.phase {
            Phase::Start(Start::Cache { bounds, .. }) => Some(*bounds),
            Phase::Running(task) => Some(task.bounds),
            Phase::Retiring(retiring) if retiring.pending.is_some() => Some(retiring.task.bounds),
            _ => None,
        }
    }

    fn native_deadline(&self) -> Option<Instant> {
        match self.phase {
            Phase::Start(Start::Remote(hard)) => Some(hard),
            _ => self.bounds().map(Bounds::hard),
        }
    }

    fn canonical_deadline(&self) -> Option<AbsoluteTime> {
        self.bounds().map(Bounds::until)
    }

    fn has_task(&self) -> bool {
        matches!(self.phase, Phase::Running(_) | Phase::Retiring(_))
    }

    fn bytes(&self) -> usize {
        match &self.phase {
            Phase::Start(Start::Cache { block, .. }) => block.retained_bytes(),
            Phase::Retiring(retiring) => retiring
                .pending
                .as_ref()
                .map_or(0, RefreshCandidate::retained_bytes),
            _ => 0,
        }
    }

    fn retire(&mut self, pending: Option<RefreshCandidate>) {
        self.phase = match mem::replace(&mut self.phase, Phase::Done) {
            Phase::Running(task) => Phase::Retiring(task.retire(pending)),
            Phase::Retiring(mut retiring) => {
                retiring.pending = None;
                Phase::Retiring(retiring)
            }
            _ => Phase::Done,
        };
    }

    fn links(&mut self) -> &mut SlotLinks<Lane> {
        &mut self.links
    }
}

#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub(super) enum Lane {
    #[default]
    Start,
    Value,
    Retire,
}

struct Queues {
    start: SlotFifo<Lane>,
    value: SlotFifo<Lane>,
    retire: SlotFifo<Lane>,
}

impl Queues {
    fn new() -> Self {
        Self {
            start: SlotFifo::new(Lane::Start),
            value: SlotFifo::new(Lane::Value),
            retire: SlotFifo::new(Lane::Retire),
        }
    }

    fn lane(&mut self, lane: Lane) -> &mut SlotFifo<Lane> {
        match lane {
            Lane::Start => &mut self.start,
            Lane::Value => &mut self.value,
            Lane::Retire => &mut self.retire,
        }
    }
}

enum Retirement<O: Operation> {
    Pending,
    Done,
    Closing(Observation<O>),
    Closed(Observation<O>),
}

pub(super) struct Jobs<O: Operation> {
    rows: PackedSlots<Job<O>>,
    native: PackedSlotHeap,
    canonical: PackedSlotHeap,
    signals: ReadySlots,
    queues: Queues,
    bytes: usize,
    operations: usize,
}

impl<O: Operation> Jobs<O> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            native: PackedSlotHeap::default(),
            canonical: PackedSlotHeap::default(),
            signals: ReadySlots::new(limit)?,
            queues: Queues::new(),
            bytes: 0,
            operations: 0,
        })
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn contains(&self, intent: &CacheRefresh) -> bool {
        self.rows
            .iter()
            .any(|(_, row)| row.intent.key() == intent.key())
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn bytes(&self) -> usize {
        self.bytes
    }

    pub(super) fn operations(&self) -> usize {
        self.operations
    }

    #[expect(
        clippy::expect_used,
        reason = "deadlines and queues address only live refresh rows"
    )]
    fn get(&self, slot: PackedSlot) -> &Job<O> {
        self.rows.get(slot).expect("live refresh owner")
    }

    #[expect(
        clippy::expect_used,
        reason = "queue and readiness entries are removed before the row"
    )]
    fn get_mut(rows: &mut PackedSlots<Job<O>>, slot: PackedSlot) -> &mut Job<O> {
        rows.get_mut(slot).expect("live refresh owner")
    }

    pub(super) fn admit(
        &mut self,
        id: Id,
        intent: CacheRefresh,
        hard: Instant,
    ) -> Result<(), Error> {
        let limit = self.rows.limit();
        let entry = self.rows.reserve_entry_with_floor(WARM_ROWS)?;
        self.native.reserve(entry.slot(), limit)?;
        self.canonical.reserve(entry.slot(), limit)?;
        let slot = entry.insert(Job {
            id,
            intent,
            phase: Phase::Start(Start::Remote(hard)),
            links: SlotLinks::default(),
        });
        self.native.update(&self.rows, slot, Job::native_deadline);
        self.queue(slot);
        Ok(())
    }

    pub(super) fn next_value(&mut self) -> Option<(PackedSlot, Id, &mut Task<O>)> {
        let slot = self.dequeue(Lane::Value)?;
        let row = Self::get_mut(&mut self.rows, slot);
        #[expect(
            clippy::unreachable,
            reason = "only a running operation can enter the value queue"
        )]
        let Phase::Running(task) = &mut row.phase else {
            unreachable!("the value queue only holds running refreshes");
        };
        Some((slot, row.id, task))
    }

    pub(super) fn intent_mut(&mut self, slot: PackedSlot) -> &mut CacheRefresh {
        &mut Self::get_mut(&mut self.rows, slot).intent
    }

    fn edit<R>(&mut self, slot: PackedSlot, edit: impl FnOnce(&mut Job<O>, &ReadySlots) -> R) -> R {
        let row = Self::get_mut(&mut self.rows, slot);
        let hard = row.native_deadline();
        let until = row.canonical_deadline();
        let bytes = row.bytes();
        let active = usize::from(row.has_task());
        let result = edit(row, &self.signals);
        let new_bytes = row.bytes();
        let new_active = usize::from(row.has_task());
        let changed_hard = row.native_deadline() != hard;
        let changed_until = row.canonical_deadline() != until;
        self.bytes = (self.bytes - bytes) + new_bytes;
        self.operations = (self.operations - active) + new_active;
        if changed_hard {
            self.native.update(&self.rows, slot, Job::native_deadline);
        }
        if changed_until {
            self.canonical
                .update(&self.rows, slot, Job::canonical_deadline);
        }
        result
    }

    pub(super) fn native(&self) -> Option<(Instant, PackedSlot)> {
        self.native.first(&self.rows, Job::native_deadline)
    }

    pub(super) fn canonical(&self) -> Option<(AbsoluteTime, PackedSlot)> {
        self.canonical.first(&self.rows, Job::canonical_deadline)
    }

    pub(super) fn guards(&mut self, cx: &mut Context<'_>) -> Option<(Id, Stage, O::Error)> {
        if self.operations == 0 {
            return None;
        }
        if !self.signals.begin(cx.waker()) {
            return None;
        }
        while let Some(slot) = self.signals.pop().and_then(PackedSlot::from_offset) {
            let row = Self::get_mut(&mut self.rows, slot);
            let task = match &mut row.phase {
                Phase::Running(task) => task,
                Phase::Retiring(retiring) => &mut retiring.task,
                #[expect(
                    clippy::unreachable,
                    reason = "refresh wakers are installed for operations and invalidated before stage reuse"
                )]
                _ => unreachable!("only original operations have wakers"),
            };
            if let Some(error) = task
                .operation
                .poll_native_guard(&mut Context::from_waker(&task.wake))
            {
                let (id, stage) = (row.id, task.stage);
                self.stop(slot);
                return Some((id, stage, error));
            }
            self.queue(slot);
        }
        None
    }

    pub(super) fn stop(&mut self, slot: PackedSlot) -> Id {
        self.retire(slot, None)
    }

    fn retire(&mut self, slot: PackedSlot, pending: Option<RefreshCandidate>) -> Id {
        // A phase change can move the same links to another lane.
        self.unlink(slot);
        let id = self.edit(slot, |row, _| {
            row.retire(pending);
            row.id
        });
        self.progress(slot);
        id
    }

    pub(super) fn stop_all(&mut self) {
        let mut position = 0;
        // Stopping relinks the current row; poll_close removes it later.
        while let Some((slot, _)) = self.rows.at(position) {
            self.stop(slot);
            position += 1;
        }
    }

    pub(super) fn schedule_checkpoint_waiters(&mut self, ready: WakeCutoff) {
        let mut position = 0;
        while let Some((slot, row)) = self.rows.at(position) {
            if let Phase::Start(Start::Cache {
                checkpoint: Some(revision),
                ..
            }) = row.phase
                && ready.includes(revision.get())
            {
                self.queue(slot);
            }
            position += 1;
        }
    }

    /// Resume a row after it has been unlinked from its previous queue.
    pub(super) fn progress(&mut self, slot: PackedSlot) {
        let row = self.get(slot);
        match row.phase {
            Phase::Start(Start::Cache {
                checkpoint: Some(_),
                ..
            }) => (),
            Phase::Start(_) | Phase::Done => self.queue(slot),
            Phase::Running(_) | Phase::Retiring(_) => self.signals.schedule(slot.offset()),
        }
    }

    fn queue(&mut self, slot: PackedSlot) {
        let lane = self.get(slot).phase.lane();
        self.queues
            .lane(lane)
            .schedule(&mut self.rows, slot, Job::links);
    }

    fn unlink(&mut self, slot: PackedSlot) {
        if let Some(lane) = self.get(slot).links.owner() {
            self.queues
                .lane(lane)
                .remove(&mut self.rows, slot, Job::links);
        }
    }

    pub(super) fn poll_close(&mut self) -> Option<Observation<O>> {
        while let Some(slot) = self.dequeue(Lane::Retire) {
            let progress: Retirement<O> = self.edit(slot, |row, _| {
                let id = row.id;
                let retiring = match &mut row.phase {
                    Phase::Retiring(retiring) => retiring,
                    Phase::Done => return Retirement::Done,
                    #[expect(
                        clippy::unreachable,
                        reason = "the retirement queue only accepts stopped or retiring refreshes"
                    )]
                    _ => unreachable!("retirement owns only stopped or retiring slots"),
                };
                let stage = retiring.task.stage;
                if let Some(error) = retiring.error.take() {
                    return Retirement::Closing(Event::RetireFailed { id, stage, error });
                }
                let task = &mut retiring.task;
                match task
                    .operation
                    .poll_close(&mut Context::from_waker(&task.wake))
                {
                    Poll::Pending => Retirement::Pending,
                    Poll::Ready(Close::Activity) => {
                        Retirement::Closing(Event::Retiring { id, stage })
                    }
                    Poll::Ready(Close::Failed(error)) => {
                        retiring.pending = None;
                        Retirement::Closing(Event::RetireFailed { id, stage, error })
                    }
                    Poll::Ready(Close::Closed(report)) => {
                        row.phase = retiring.pending.take().map_or(Phase::Done, |block| {
                            Phase::Start(Start::Cache {
                                block,
                                bounds: task.bounds,
                                checkpoint: None,
                            })
                        });
                        Retirement::Closed(Event::Retired { id, stage, report })
                    }
                }
            });
            match progress {
                Retirement::Pending => {}
                Retirement::Done => {
                    return Some(Event::Finished {
                        id: self.finish(slot),
                    });
                }
                Retirement::Closing(event) => {
                    self.progress(slot);
                    return Some(event);
                }
                Retirement::Closed(event) => {
                    self.signals.remove(slot.offset());
                    self.progress(slot);
                    return Some(event);
                }
            }
        }
        None
    }

    /// `checkpoint_wait` returns a revision only when the cache write must park.
    pub(super) fn poll_start(
        &mut self,
        now: AbsoluteTime,
        timeout: Duration,
        mut checkpoint_wait: impl FnMut(
            &RefreshCandidate,
            Option<NonZeroU64>,
        ) -> Result<Option<NonZeroU64>, Error>,
        mut start: impl FnMut(RefreshEffect<'_>, Bounds) -> Result<O, O::Error>,
    ) -> Option<Observation<O>> {
        while let Some(slot) = self.dequeue(Lane::Start) {
            let offset = slot.offset();
            let event = self.edit(slot, |row, signals| {
                let id = row.id;
                let refuse = |reason| Event::Refused {
                    id: Some(id),
                    reason,
                };
                #[expect(
                    clippy::unreachable,
                    reason = "the start queue only holds pending GET and cache stages"
                )]
                let Phase::Start(mut pending) = mem::replace(&mut row.phase, Phase::Done) else {
                    unreachable!("only pending refreshes enter the start queue");
                };
                let bounds = match pending.bounds(&row.intent, timeout) {
                    Ok(bounds) => bounds,
                    Err(reason) => return Some(refuse(reason)),
                };
                if bounds.expired(now) {
                    return Some(Event::Expired { id });
                }
                if let Start::Cache {
                    block, checkpoint, ..
                } = &mut pending
                {
                    match checkpoint_wait(block, *checkpoint) {
                        Ok(None) => (),
                        Ok(Some(revision)) => {
                            // Parking changes only the required revision.
                            *checkpoint = Some(revision);
                            row.phase = Phase::Start(pending);
                            return None;
                        }
                        Err(reason) => return Some(refuse(reason)),
                    }
                }
                // Schedule the first poll only after the new phase owns its waker.
                let wake = match signals.register_parked(offset) {
                    Ok(wake) => wake,
                    Err(reason) => return Some(refuse(reason)),
                };
                let event = if bounds.expired(now) {
                    Event::Expired { id }
                } else {
                    let (stage, result) = match pending {
                        Start::Remote(_) => (
                            Stage::Remote,
                            start(RefreshEffect::Get(row.intent.key()), bounds),
                        ),
                        Start::Cache { block, .. } => (
                            Stage::Cache,
                            start(RefreshEffect::Store(&block.into_frame()), bounds),
                        ),
                    };
                    let expired = bounds.expired(now);
                    match result {
                        Ok(operation) => {
                            let task = Task {
                                operation,
                                stage,
                                bounds,
                                wake,
                            };
                            row.phase = if expired {
                                Phase::Retiring(task.retire(None))
                            } else {
                                Phase::Running(task)
                            };
                            Event::Started { id, stage, expired }
                        }
                        Err(error) => Event::Failed {
                            id,
                            stage,
                            error,
                            expired,
                        },
                    }
                };
                if !row.has_task() {
                    signals.remove(offset);
                }
                Some(event)
            });
            if event.is_some() {
                self.progress(slot);
                return event;
            }
        }
        None
    }

    pub(super) fn refuse(&mut self, slot: PackedSlot, reason: Error) -> Observation<O> {
        Event::Refused {
            id: Some(self.stop(slot)),
            reason,
        }
    }

    pub(super) fn select(&mut self, slot: PackedSlot, block: RefreshCandidate) {
        self.retire(slot, Some(block));
    }

    fn dequeue(&mut self, lane: Lane) -> Option<PackedSlot> {
        self.queues.lane(lane).pop(&mut self.rows, Job::links)
    }

    #[expect(
        clippy::expect_used,
        reason = "only a live, done row is returned by the retirement lane"
    )]
    fn finish(&mut self, slot: PackedSlot) -> Id {
        let row = self
            .rows
            .remove_retaining_capacity(slot, WARM_ROWS)
            .expect("live finished refresh");
        debug_assert!(matches!(row.phase, Phase::Done));
        self.native.remove(&self.rows, slot, Job::native_deadline);
        self.canonical
            .remove(&self.rows, slot, Job::canonical_deadline);
        self.rows.reclaim_sparse_capacity_above(WARM_ROWS);
        row.id
    }
}
