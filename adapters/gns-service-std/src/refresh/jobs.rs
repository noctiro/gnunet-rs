//! Stable refresh owners, deadlines and readiness. No provider admission happens here.

use super::{Id, Stage};
use crate::{
    Bounds, Operation,
    slot_fifo::{Fifo, Links},
};
use gnunet_gns::{CacheRefresh, SignedFrame};
use gnunet_resources::{PackedSlot, PackedSlotHeap, PackedSlots};
use gnunet_service_runtime::readiness::ReadySlots;
use gnunet_types::{AbsoluteTime, Duration, Error};
use std::{
    mem,
    task::{Context, Waker},
};
use tokio::time::Instant;

const WARM_ROWS: usize = 1;

pub(super) enum Start {
    Remote,
    Cache(SignedFrame),
}

pub(super) struct Task<O> {
    pub(super) operation: O,
    pub(super) stage: Stage,
    pub(super) wake: Waker,
}

pub(super) struct Retiring<O: Operation> {
    pub(super) task: Task<O>,
    pub(super) pending: Option<SignedFrame>,
    pub(super) error: Option<O::Error>,
}

pub(super) enum Phase<O: Operation> {
    Start(Start),
    Running(Task<O>),
    Retiring(Retiring<O>),
    Done,
}

#[derive(Clone, Copy)]
enum Timing {
    Native(Instant),
    Armed(Bounds),
}

impl Timing {
    fn hard(self) -> Instant {
        match self {
            Self::Native(hard) => hard,
            Self::Armed(bounds) => bounds.hard(),
        }
    }

    fn bounds(self) -> Option<Bounds> {
        match self {
            Self::Native(_) => None,
            Self::Armed(bounds) => Some(bounds),
        }
    }
}

pub(super) struct Job<O: Operation> {
    pub(super) id: Id,
    pub(super) intent: CacheRefresh,
    pub(super) phase: Phase<O>,
    timing: Timing,
    queued: Option<Lane>,
    links: Links,
}

impl<O: Operation> Job<O> {
    pub(super) fn arm(&mut self, timeout: Duration) -> Result<Bounds, Error> {
        if let Timing::Armed(bounds) = self.timing {
            return Ok(bounds);
        }
        let until = self
            .intent
            .created_at()
            .checked_add(timeout.0)
            .filter(|at| *at != u64::MAX)
            .map(AbsoluteTime::from_micros)
            .ok_or(Error::Overflow)?;
        let bounds = Bounds::new(until, self.timing.hard())?;
        self.timing = Timing::Armed(bounds);
        Ok(bounds)
    }

    fn is_live(&self) -> bool {
        match &self.phase {
            Phase::Start(_) | Phase::Running(_) => true,
            Phase::Retiring(retiring) => retiring.pending.is_some(),
            Phase::Done => false,
        }
    }

    fn native_deadline(&self) -> Option<Instant> {
        self.is_live().then(|| self.timing.hard())
    }

    fn canonical_deadline(&self) -> Option<AbsoluteTime> {
        if self.is_live() {
            self.timing.bounds().map(Bounds::until)
        } else {
            None
        }
    }

    fn has_task(&self) -> bool {
        matches!(self.phase, Phase::Running(_) | Phase::Retiring(_))
    }

    fn bytes(&self) -> usize {
        match &self.phase {
            Phase::Start(Start::Cache(block)) => block.retained_bytes(),
            Phase::Retiring(retiring) => retiring
                .pending
                .as_ref()
                .map_or(0, SignedFrame::retained_bytes),
            _ => 0,
        }
    }

    pub(super) fn retire(&mut self, pending: Option<SignedFrame>) {
        self.phase = match mem::replace(&mut self.phase, Phase::Done) {
            Phase::Running(mut task) => {
                let error = task.operation.begin_close();
                let pending = if error.is_none() { pending } else { None };
                Phase::Retiring(Retiring {
                    task,
                    pending,
                    error,
                })
            }
            Phase::Retiring(mut retiring) => {
                retiring.pending = None;
                Phase::Retiring(retiring)
            }
            _ => Phase::Done,
        };
    }

    #[expect(
        clippy::expect_used,
        reason = "queue links only refer to live refresh rows"
    )]
    fn links(rows: &mut PackedSlots<Self>, slot: PackedSlot) -> &mut Links {
        &mut rows.get_mut(slot).expect("live refresh row").links
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Lane {
    Start,
    Value,
    Retire,
}

#[derive(Default)]
struct Queues {
    start: Fifo,
    value: Fifo,
    retire: Fifo,
}

impl Queues {
    fn lane(&mut self, lane: Lane) -> &mut Fifo {
        match lane {
            Lane::Start => &mut self.start,
            Lane::Value => &mut self.value,
            Lane::Retire => &mut self.retire,
        }
    }
}

pub(super) struct Jobs<O: Operation> {
    rows: PackedSlots<Job<O>>,
    native: PackedSlotHeap,
    canonical: PackedSlotHeap,
    signals: Option<ReadySlots>,
    queues: Queues,
    bytes: usize,
    operations: usize,
}

#[expect(
    clippy::expect_used,
    reason = "refresh transitions own the original live slot"
)]
impl<O: Operation> Jobs<O> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            native: PackedSlotHeap::default(),
            canonical: PackedSlotHeap::default(),
            signals: None,
            queues: Queues::default(),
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
            phase: Phase::Start(Start::Remote),
            timing: Timing::Native(hard),
            queued: None,
            links: Links::default(),
        });
        self.native.attach(slot);
        self.canonical.attach(slot);
        self.native.update(&self.rows, slot, Job::native_deadline);
        self.queue(slot, Lane::Start);
        Ok(())
    }

    #[expect(
        clippy::unreachable,
        reason = "only a running operation can enter the value queue"
    )]
    pub(super) fn running(&mut self, slot: PackedSlot) -> (Id, Bounds, &mut Task<O>) {
        let row = self.rows.get_mut(slot).expect("live refresh owner");
        let bounds = row
            .timing
            .bounds()
            .expect("original bounds for running refresh");
        let Phase::Running(task) = &mut row.phase else {
            unreachable!("the value queue only holds running refreshes");
        };
        (row.id, bounds, task)
    }

    pub(super) fn edit<R>(&mut self, slot: PackedSlot, edit: impl FnOnce(&mut Job<O>) -> R) -> R {
        let row = self.rows.get_mut(slot).expect("live refresh owner");
        let hard = row.native_deadline();
        let until = row.canonical_deadline();
        let bytes = row.bytes();
        let active = usize::from(row.has_task());
        let result = edit(row);
        self.bytes = (self.bytes - bytes) + row.bytes();
        self.operations = (self.operations - active) + usize::from(row.has_task());
        let changed_hard = row.native_deadline() != hard;
        let changed_until = row.canonical_deadline() != until;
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

    pub(super) fn install(&mut self, slot: PackedSlot) -> Result<Waker, Error> {
        if self.signals.is_none() {
            self.signals = Some(ReadySlots::new(self.rows.limit())?);
        }
        let signals = self.signals.as_ref().expect("initialized refresh inbox");
        signals.reserve(slot.offset())?;
        signals.install(slot.offset())
    }

    pub(super) fn forget_wake(&self, slot: PackedSlot) {
        if let Some(signals) = &self.signals {
            signals.remove(slot.offset());
        }
    }

    pub(super) fn guards(&mut self, cx: &mut Context<'_>) -> Option<(Id, Stage, O::Error)> {
        if self.operations == 0 {
            return None;
        }
        let signals = self.signals.as_ref()?;
        if !signals.begin(cx.waker()) {
            return None;
        }
        while let Some(slot) = self
            .signals
            .as_ref()
            .and_then(ReadySlots::pop)
            .and_then(PackedSlot::from_offset)
        {
            let row = self
                .rows
                .get_mut(slot)
                .expect("signal belongs to a live refresh");
            let (task, lane) = match &mut row.phase {
                Phase::Running(task) => (task, Lane::Value),
                Phase::Retiring(retiring) => (&mut retiring.task, Lane::Retire),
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
            self.queue(slot, lane);
        }
        None
    }

    pub(super) fn stop(&mut self, slot: PackedSlot) -> Id {
        let id = self.edit(slot, |row| {
            row.retire(None);
            row.id
        });
        self.progress(slot);
        id
    }

    pub(super) fn stop_all(&mut self) {
        for position in 0..self.rows.len() {
            let (slot, _) = self.rows.at(position).expect("packed refresh owner");
            self.stop(slot);
        }
    }

    pub(super) fn progress(&mut self, slot: PackedSlot) {
        self.unlink(slot);
        let row = self.rows.get(slot).expect("live refresh owner");
        match row.phase {
            Phase::Start(_) => self.queue(slot, Lane::Start),
            Phase::Done => self.queue(slot, Lane::Retire),
            Phase::Running(_) | Phase::Retiring(_) => {
                self.signals
                    .as_ref()
                    .expect("operation has a waker")
                    .schedule(slot.offset());
            }
        }
    }

    fn queue(&mut self, slot: PackedSlot, lane: Lane) {
        let row = self.rows.get_mut(slot).expect("live refresh owner");
        let previous = row.queued.replace(lane);
        if previous == Some(lane) {
            return;
        }
        if let Some(previous) = previous {
            self.queues
                .lane(previous)
                .remove(&mut self.rows, slot, Job::links);
        }
        self.queues
            .lane(lane)
            .schedule(&mut self.rows, slot, Job::links);
    }

    fn unlink(&mut self, slot: PackedSlot) {
        let row = self.rows.get_mut(slot).expect("live refresh owner");
        if let Some(lane) = row.queued.take() {
            self.queues
                .lane(lane)
                .remove(&mut self.rows, slot, Job::links);
        }
    }

    pub(super) fn next(&mut self, lane: Lane) -> Option<PackedSlot> {
        let slot = self.queues.lane(lane).pop(&mut self.rows, Job::links)?;
        self.rows.get_mut(slot).expect("live queued refresh").queued = None;
        Some(slot)
    }

    pub(super) fn finish(&mut self, slot: PackedSlot) -> Id {
        let row = self
            .rows
            .remove_retaining_capacity(slot, WARM_ROWS)
            .expect("live finished refresh");
        debug_assert!(matches!(row.phase, Phase::Done) && row.queued.is_none());
        self.native.remove(&self.rows, slot, Job::native_deadline);
        self.canonical
            .remove(&self.rows, slot, Job::canonical_deadline);
        self.rows.reclaim_sparse_capacity_above(WARM_ROWS);
        if self.rows.is_empty() {
            self.signals = None;
        }
        row.id
    }
}
