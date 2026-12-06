//! Admission, ordered writes, and retained outcomes for original one-shots.

use super::{
    Action, Cancel, Completion, Outcome,
    storage::{SourceBudget, reclaim_queue},
};
use crate::{Epoch, OperationId, identity::Brand};
use alloc::collections::VecDeque;
use gnunet_resources::{try_reserve_bounded_deque, validate_array_capacity};
use gnunet_types::Error;
use gnunet_wire::official::OwnedFrame;

#[derive(Clone, Copy)]
pub(super) enum CommandKind {
    Put,
    #[cfg(feature = "hello-offer")]
    Offer,
}

enum State {
    Pending(CommandKind, OwnedFrame),
    Issued { canceled: bool },
    Terminal(Outcome),
}

struct Command {
    serial: u64,
    epoch: u64,
    charge: usize,
    state: State,
}

pub(super) struct Commands<'a> {
    brand: Brand<'a>,
    limit: usize,
    rows: VecDeque<Command>,
    // Writes settle in issue order. The two boundaries delimit terminal,
    // issued, and pending rows without a second index or a readiness scan.
    next_write: usize,
    next_issue: usize,
}

impl<'a> Commands<'a> {
    pub(super) fn new(brand: Brand<'a>, limit: usize) -> Result<Self, Error> {
        validate_array_capacity::<Command>(limit)?;
        Ok(Self {
            brand,
            limit,
            rows: VecDeque::new(),
            next_write: 0,
            next_issue: 0,
        })
    }

    pub(super) fn len(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_full(&self) -> bool {
        self.len() == self.limit
    }

    pub(super) fn reserve(&mut self) -> Result<(), Error> {
        try_reserve_bounded_deque(&mut self.rows, self.limit, 1)
    }

    pub(super) fn push_reserved(
        &mut self,
        id: OperationId<'a>,
        epoch: Epoch<'a>,
        kind: CommandKind,
        frame: OwnedFrame,
        sources: &mut SourceBudget,
    ) {
        debug_assert!(self.len() < self.rows.capacity() && !self.is_full());
        let charge = frame.retained_bytes();
        sources.charge_reserved(charge);
        self.rows.push_back(Command {
            serial: id.serial,
            epoch: epoch.serial,
            charge,
            state: State::Pending(kind, frame),
        });
    }

    pub(super) fn next_size(&self) -> Option<usize> {
        match &self.rows.get(self.next_issue)?.state {
            State::Pending(_, frame) => Some(frame.len()),
            _ => None,
        }
    }

    pub(super) fn issue(&mut self, epoch: Epoch<'a>) -> Result<(Action<'a>, OwnedFrame), Error> {
        let row = self.rows.get_mut(self.next_issue).ok_or(Error::Stale)?;
        if row.epoch != epoch.serial {
            return Err(Error::Stale);
        }
        let pending = core::mem::replace(&mut row.state, State::Issued { canceled: false });
        let State::Pending(kind, frame) = pending else {
            row.state = pending;
            return Err(Error::Stale);
        };
        self.next_issue += 1;
        let id = OperationId {
            brand: self.brand,
            serial: row.serial,
        };
        let action = match kind {
            CommandKind::Put => Action::Put(id),
            #[cfg(feature = "hello-offer")]
            CommandKind::Offer => Action::Offer(id),
        };
        Ok((action, frame))
    }

    pub(super) fn written(&mut self, id: OperationId<'a>, epoch: Epoch<'a>) -> Result<(), Error> {
        let row = self.rows.get_mut(self.next_write).ok_or(Error::Stale)?;
        let State::Issued { canceled } = row.state else {
            return Err(Error::Stale);
        };
        if row.serial != id.serial || row.epoch != epoch.serial {
            return Err(Error::Stale);
        }
        row.state = State::Terminal(if canceled {
            Outcome::CanceledWritten
        } else {
            Outcome::Written
        });
        self.next_write += 1;
        Ok(())
    }

    pub(super) fn cancel(
        &mut self,
        id: OperationId<'a>,
        sources: &mut SourceBudget,
    ) -> Result<Cancel, Error> {
        if id.brand != self.brand {
            return Err(Error::InvalidInput);
        }
        let at = self
            .rows
            .binary_search_by_key(&id.serial, |row| row.serial)
            .map_err(|_| Error::Stale)?;
        match &mut self.rows[at].state {
            State::Pending(..) => {
                let removed = self.rows.remove(at).ok_or(Error::Stale)?;
                sources.release(removed.charge);
                reclaim_queue(&mut self.rows);
                Ok(Cancel::BeforeIssue)
            }
            State::Issued { canceled } => {
                *canceled = true;
                Ok(Cancel::Draining)
            }
            State::Terminal(_) => Err(Error::Stale),
        }
    }

    pub(super) fn completion(&mut self, sources: &mut SourceBudget) -> Option<Completion<'a>> {
        let State::Terminal(outcome) = self.rows.front()?.state else {
            return None;
        };
        let row = self.rows.pop_front()?;
        self.next_write -= 1;
        self.next_issue -= 1;
        sources.release(row.charge);
        reclaim_queue(&mut self.rows);
        Some(Completion {
            operation: OperationId {
                brand: self.brand,
                serial: row.serial,
            },
            epoch: Some(Epoch {
                brand: self.brand,
                serial: row.epoch,
            }),
            outcome,
        })
    }

    pub(super) fn finish_lost(&mut self) {
        for row in self.rows.iter_mut().skip(self.next_write) {
            row.state = State::Terminal(match row.state {
                State::Issued { canceled: true } => Outcome::CanceledLost,
                _ => Outcome::Lost,
            });
        }
        self.next_write = self.len();
        self.next_issue = self.next_write;
    }

    pub(super) fn release_if_empty(&mut self) {
        if self.rows.is_empty() {
            self.rows = VecDeque::new();
        }
    }
}
