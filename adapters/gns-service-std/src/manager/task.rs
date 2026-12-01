//! Only started or retiring dependencies occupy native task storage.

use crate::slot_fifo::{Fifo, Links};
use crate::{Close, Operation, Value};
use gnunet_gns::{EffectId, EffectKind, QueryId};
use gnunet_resources::{PackedEntry, PackedSlot, PackedSlots};
use gnunet_service_runtime::readiness::ReadySlots;
use gnunet_types::{AbsoluteTime, Error};
use std::task::{Context, Poll, Waker};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct TaskSlot(PackedSlot);

#[derive(Clone, Copy)]
pub(super) enum Kind {
    Revocation,
    Cache,
    Remote,
    CachePut,
    Nameserver,
    Dns,
    System,
    Service,
}

impl Kind {
    pub(super) fn of(effect: &EffectKind) -> Self {
        match effect {
            EffectKind::Revocation { .. } => Self::Revocation,
            EffectKind::Cache { .. } => Self::Cache,
            EffectKind::Remote { .. } => Self::Remote,
            EffectKind::CachePut { .. } => Self::CachePut,
            EffectKind::Nameserver { .. } => Self::Nameserver,
            EffectKind::Dns(_) => Self::Dns,
            EffectKind::System { .. } => Self::System,
            EffectKind::Service { .. } => Self::Service,
        }
    }

    pub(super) fn accepts(self, value: &Value) -> bool {
        matches!(
            (self, value),
            (Self::Revocation, Value::Revocation(_))
                | (Self::Cache, Value::Cache(_))
                | (Self::Remote, Value::Block(_) | Value::End)
                | (Self::CachePut, Value::Stored(_))
                | (Self::Service, Value::Service(_))
                | (Self::Nameserver, Value::Addresses { .. })
                | (Self::Dns | Self::System, Value::Records { .. })
        )
    }
}

enum State<E> {
    Running(Kind),
    Closing(Option<E>),
}

pub(super) struct Task<'a, O: Operation> {
    pub(super) query: QueryId<'a>,
    pub(super) effect: EffectId<'a>,
    operation: O,
    state: State<O::Error>,
    wake: Waker,
    links: Links,
}

impl<'a, O: Operation> Task<'a, O> {
    fn new(
        query: QueryId<'a>,
        effect: EffectId<'a>,
        kind: Kind,
        operation: O,
        wake: Waker,
    ) -> Self {
        Self {
            query,
            effect,
            operation,
            state: State::Running(kind),
            wake,
            links: Links::default(),
        }
    }

    pub(super) fn kind(&self) -> Option<Kind> {
        match self.state {
            State::Running(kind) => Some(kind),
            State::Closing(_) => None,
        }
    }

    fn begin_close(&mut self) {
        if matches!(self.state, State::Running(_)) {
            self.state = State::Closing(self.operation.begin_close());
        }
    }

    fn poll_guard(&mut self) -> Option<O::Error> {
        self.operation
            .poll_native_guard(&mut Context::from_waker(&self.wake))
    }

    pub(super) fn poll_value(&mut self, now: AbsoluteTime) -> Poll<Result<Value, O::Error>> {
        self.operation
            .poll(&mut Context::from_waker(&self.wake), now)
    }

    pub(super) fn poll_close(&mut self) -> Poll<Close<O::Report, O::Error>> {
        let State::Closing(error) = &mut self.state else {
            debug_assert!(false, "a running task entered the retirement queue");
            return Poll::Pending;
        };
        if let Some(error) = error.take() {
            return Poll::Ready(Close::Failed(error));
        }
        self.operation
            .poll_close(&mut Context::from_waker(&self.wake))
    }

    #[expect(
        clippy::expect_used,
        reason = "queue links only refer to live task rows"
    )]
    fn links(rows: &mut PackedSlots<Self>, slot: PackedSlot) -> &mut Links {
        &mut rows.get_mut(slot).expect("live task queue member").links
    }
}

pub(super) enum StartError<E> {
    Expired,
    Local(Error),
    Provider(E),
}

pub(super) struct GuardFault<'a, E> {
    pub(super) slot: TaskSlot,
    pub(super) query: QueryId<'a>,
    pub(super) effect: EffectId<'a>,
    pub(super) was_running: bool,
    pub(super) error: E,
}

pub(super) struct Reservation<'r, 'a, O: Operation> {
    row: PackedEntry<'r, Task<'a, O>>,
    signals: &'r ReadySlots,
}

impl<'a, O: Operation> Reservation<'_, 'a, O> {
    pub(super) fn start(
        self,
        query: QueryId<'a>,
        effect: EffectId<'a>,
        kind: Kind,
        admit: impl FnOnce() -> Result<O, StartError<O::Error>>,
    ) -> Result<TaskSlot, StartError<O::Error>> {
        let offset = self.row.slot().offset();
        let wake = self.signals.install(offset).map_err(StartError::Local)?;
        match admit() {
            Ok(operation) => Ok(TaskSlot(
                self.row
                    .insert(Task::new(query, effect, kind, operation, wake)),
            )),
            Err(error) => {
                self.signals.remove(offset);
                Err(error)
            }
        }
    }
}

/// Child wakes first pass through the native guard, then wait in the phase
/// that can act on them. A value can stay ready while the clock is unavailable.
pub(super) struct Tasks<'a, O: Operation> {
    rows: PackedSlots<Task<'a, O>>,
    signals: ReadySlots,
    values: Fifo,
    retirement: Fifo,
}

impl<'a, O: Operation> Tasks<'a, O> {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: PackedSlots::new(limit)?,
            signals: ReadySlots::new(limit)?,
            values: Fifo::default(),
            retirement: Fifo::default(),
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn reserve(&mut self) -> Result<Reservation<'_, 'a, O>, Error> {
        let row = self.rows.reserve_entry()?;
        self.signals.reserve(row.slot().offset())?;
        Ok(Reservation {
            row,
            signals: &self.signals,
        })
    }

    pub(super) fn poll_guards(
        &mut self,
        owner: &Waker,
    ) -> Result<Option<GuardFault<'a, O::Error>>, Error> {
        if self.is_empty() || !self.signals.begin(owner) {
            return Ok(None);
        }
        while let Some(offset) = self.signals.pop() {
            let slot = PackedSlot::from_offset(offset).ok_or(Error::NotReady)?;
            let task = self.rows.get_mut(slot).ok_or(Error::NotReady)?;
            let was_running = task.kind().is_some();
            if let Some(error) = task.poll_guard() {
                let fault = GuardFault {
                    slot: TaskSlot(slot),
                    query: task.query,
                    effect: task.effect,
                    was_running,
                    error,
                };
                if was_running {
                    self.begin_close(fault.slot, fault.query)?;
                } else {
                    self.schedule_guard(fault.slot);
                }
                return Ok(Some(fault));
            }
            let phase = if was_running {
                &mut self.values
            } else {
                &mut self.retirement
            };
            phase.schedule(&mut self.rows, slot, Task::links);
        }
        Ok(None)
    }

    pub(super) fn begin_close(&mut self, slot: TaskSlot, query: QueryId<'_>) -> Result<(), Error> {
        let task = self.rows.get(slot.0).ok_or(Error::NotReady)?;
        if task.query != query {
            return Err(Error::Stale);
        }
        if task.kind().is_some() {
            self.values.remove(&mut self.rows, slot.0, Task::links);
            self.rows
                .get_mut(slot.0)
                .ok_or(Error::NotReady)?
                .begin_close();
            self.schedule_guard(slot);
        }
        Ok(())
    }

    pub(super) fn next_value(&mut self) -> Option<(TaskSlot, &mut Task<'a, O>)> {
        let slot = self.values.pop(&mut self.rows, Task::links)?;
        Some((TaskSlot(slot), self.rows.get_mut(slot)?))
    }

    pub(super) fn next_retirement(&mut self) -> Option<(TaskSlot, &mut Task<'a, O>)> {
        let slot = self.retirement.pop(&mut self.rows, Task::links)?;
        Some((TaskSlot(slot), self.rows.get_mut(slot)?))
    }

    pub(super) fn schedule_guard(&self, slot: TaskSlot) {
        self.signals.schedule(slot.0.offset());
    }

    pub(super) fn remove_retired(&mut self, slot: TaskSlot) -> Result<(), Error> {
        self.signals.remove(slot.0.offset());
        let _retired = self
            .rows
            .remove_retaining_initial_capacity(slot.0)
            .ok_or(Error::NotReady)?;
        Ok(())
    }

    pub(super) fn reclaim(&mut self) {
        self.rows.reclaim_sparse_capacity();
    }
}
