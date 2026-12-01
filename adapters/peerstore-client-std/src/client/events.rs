//! Original completions and a deferred physical loss after retirement.

use crate::{Epoch, Kind, LossCause, Operation, Outcome, Progress};
use gnunet_resources::try_reserve_bounded_deque;
use gnunet_types::Error;
use std::collections::VecDeque;

// Keep the initial queue for sequential work and release larger bursts on idle.
const REUSABLE_COMPLETIONS: usize = 4;

pub(super) struct Completion<'a> {
    pub(super) epoch: Option<Epoch<'a>>,
    pub(super) operation: Operation<'a>,
    pub(super) kind: Kind,
    pub(super) outcome: Outcome,
}

impl<'a> From<Completion<'a>> for Progress<'a> {
    fn from(value: Completion<'a>) -> Self {
        Self::Completed {
            epoch: value.epoch,
            operation: value.operation,
            kind: value.kind,
            outcome: value.outcome,
        }
    }
}

pub(super) struct Loss<'a> {
    pub(super) epoch: Option<Epoch<'a>>,
    pub(super) cause: LossCause,
    pub(super) monitor_retained: bool,
}

impl<'a> From<Loss<'a>> for Progress<'a> {
    fn from(value: Loss<'a>) -> Self {
        Self::Lost {
            epoch: value.epoch,
            cause: value.cause,
            monitor_retained: value.monitor_retained,
        }
    }
}

#[derive(Default)]
pub(super) struct Events<'a> {
    completed: VecDeque<Completion<'a>>,
    // Synchronous clock faults and monitor cancellation retire all rows before
    // deferring the loss. Admission stays blocked until both kinds drain.
    loss: Option<Loss<'a>>,
}

impl<'a> Events<'a> {
    pub(super) fn is_empty(&self) -> bool {
        self.completed.is_empty() && self.loss.is_none()
    }

    pub(super) fn reserve_admission(&mut self, after: usize, limit: usize) -> Result<(), Error> {
        if !self.is_empty() {
            return Err(Error::WouldBlock);
        }
        try_reserve_bounded_deque(&mut self.completed, limit, after)
    }

    pub(super) fn complete(&mut self, completion: Completion<'a>) {
        debug_assert!(self.completed.len() < self.completed.capacity());
        self.completed.push_back(completion);
    }

    pub(super) fn defer_loss(&mut self, loss: Loss<'a>) {
        debug_assert!(self.loss.is_none());
        self.loss = Some(loss);
    }

    pub(super) fn pop(&mut self) -> Option<Progress<'a>> {
        self.completed
            .pop_front()
            .map(Into::into)
            .or_else(|| self.loss.take().map(Into::into))
    }

    pub(super) fn reclaim_idle(&mut self) {
        if self.completed.is_empty() && self.completed.capacity() > REUSABLE_COMPLETIONS {
            self.completed = VecDeque::new();
        }
    }
}
