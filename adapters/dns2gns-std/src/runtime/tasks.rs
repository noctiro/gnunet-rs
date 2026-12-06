//! Original request custody, with one native wake for the earliest live bound.

use super::task::{Step, Task};
use crate::StopReason;
use gnunet_resources::{PackedSlot, QueuedEntry, QueuedSlots};
use gnunet_types::Error;
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::time::{Instant, Sleep};

pub(super) struct Tasks {
    // Admission order is deadline order: each request has the same lifetime.
    // A stopped request can stay live to settle its original effects.
    rows: QueuedSlots<Task>,
    alarm: Option<Pin<Box<Sleep>>>,
}

impl Tasks {
    pub(super) fn new(limit: usize) -> Result<Self, Error> {
        Ok(Self {
            rows: QueuedSlots::new(limit)?,
            alarm: None,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }

    pub(super) fn is_full(&self) -> bool {
        self.rows.is_full()
    }

    pub(super) fn reserve_entry(&mut self) -> Result<QueuedEntry<'_, Task>, Error> {
        self.rows.reserve_entry()
    }

    pub(super) fn next_from(&self, offset: usize) -> Option<PackedSlot> {
        self.rows
            .first_slot_from(offset)
            .or_else(|| self.rows.first_slot_from(0))
    }

    pub(super) fn poll(
        &mut self,
        slot: PackedSlot,
        drive: impl FnOnce(&mut Task) -> Poll<Step>,
    ) -> Option<Poll<Step>> {
        let task = self.rows.get_mut(slot)?;
        let outcome = drive(task);
        if matches!(outcome, Poll::Ready(Step::Finished(_))) {
            drop(self.rows.remove_retaining_initial_capacity(slot));
            self.rows.reclaim_sparse_capacity();
        } else if task.stopped() {
            self.rows.disarm(slot);
        }
        if self.rows.scheduled_len() == 0 {
            self.alarm = None;
        }
        Some(outcome)
    }

    pub(super) fn stop(&mut self) {
        self.alarm = None;
        while let Some(task) = self.rows.pop_scheduled() {
            task.stop(StopReason::Shutdown);
        }
    }

    pub(super) fn has_retiring(&self) -> bool {
        self.rows.scheduled_len() != self.rows.len()
    }

    pub(super) fn earliest(&self) -> Option<Instant> {
        self.rows.scheduled_front().map(|(_, task)| task.hard())
    }

    /// Return whether any original hard bound is due. The task driver owns
    /// the stop order and the retirement of each original future.
    pub(super) fn poll_alarm(&mut self, cx: &mut Context<'_>) -> bool {
        let Some(at) = self.earliest() else {
            return false;
        };
        if Instant::now() >= at {
            return true;
        }
        let timer = self
            .alarm
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(at)));
        if timer.deadline() != at {
            timer.as_mut().reset(at);
        }
        if timer.as_mut().poll(cx).is_pending() {
            return false;
        }
        if Instant::now() < at {
            cx.waker().wake_by_ref();
            return false;
        }
        true
    }
}
