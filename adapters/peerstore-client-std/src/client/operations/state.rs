//! State that belongs to one original operation and its physical START.

use crate::{Command, Epoch, Kind, Operation, Reason, Submission, client::start::Start};
use gnunet_types::Error;

#[derive(Clone, Copy)]
pub(in crate::client) enum Work {
    Start,
    Stop,
}

enum StartWrite<'id> {
    Buffered,
    Queued(Epoch<'id>),
    Partial(Epoch<'id>),
    Written(Epoch<'id>),
}

enum Status {
    Live(Option<u64>),
    Retiring { reason: Reason, until: u64 },
    Completed(u64),
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum WriteKind {
    Start,
    Next,
    Stop,
}

impl From<Command> for WriteKind {
    fn from(command: Command) -> Self {
        match command {
            Command::Start => Self::Start,
            Command::Next { .. } => Self::Next,
            Command::Stop => Self::Stop,
        }
    }
}

pub(in crate::client) struct State<'id> {
    pub(in crate::client) operation: Operation<'id>,
    pub(in crate::client) start: Start,
    pub(in crate::client) credit: u64,
    pub(in crate::client) synced: bool,
    physical: StartWrite<'id>,
    status: Status,
    pending: Option<WriteKind>,
}

impl<'id> State<'id> {
    pub(in crate::client) fn new(
        operation: Operation<'id>,
        start: Start,
        expires: Option<u64>,
    ) -> Self {
        Self {
            operation,
            start,
            credit: 0,
            synced: false,
            physical: StartWrite::Buffered,
            status: Status::Live(expires),
            pending: None,
        }
    }

    pub(in crate::client) fn kind(&self) -> Kind {
        self.start.kind()
    }

    pub(in crate::client) fn epoch(&self) -> Option<Epoch<'id>> {
        match self.physical {
            StartWrite::Buffered => None,
            StartWrite::Queued(epoch) | StartWrite::Partial(epoch) | StartWrite::Written(epoch) => {
                Some(epoch)
            }
        }
    }

    pub(in crate::client) fn started(&self) -> bool {
        matches!(self.physical, StartWrite::Written(_))
    }

    pub(in crate::client) fn submission(&self) -> Submission {
        match self.physical {
            StartWrite::Buffered | StartWrite::Queued(_) => Submission::Unsent,
            StartWrite::Partial(_) | StartWrite::Written(_) => Submission::Unknown,
        }
    }

    pub(in crate::client) fn has_write(&self) -> bool {
        self.pending.is_some()
    }

    pub(in crate::client) fn queue_write(&mut self, command: Command, epoch: Epoch<'id>) {
        debug_assert!(self.pending.is_none());
        self.pending = Some(command.into());
        if command == Command::Start {
            self.physical = StartWrite::Queued(epoch);
        }
    }

    pub(in crate::client) fn expose_start(&mut self, epoch: Epoch<'id>) {
        debug_assert!(self.pending == Some(WriteKind::Start));
        self.physical = StartWrite::Partial(epoch);
    }

    pub(in crate::client) fn finish_write(
        &mut self,
        command: Command,
        epoch: Epoch<'id>,
    ) -> Result<(), Error> {
        if self.pending != Some(command.into()) || self.epoch() != Some(epoch) {
            return Err(Error::Stale);
        }
        self.pending = None;
        match command {
            Command::Start => {
                self.physical = StartWrite::Written(epoch);
                if self.kind() != Kind::Store && self.live() {
                    self.credit = 1;
                }
            }
            Command::Next { limit } if self.live() => {
                self.credit = self.credit.checked_add(limit).ok_or(Error::Overflow)?;
            }
            _ => {}
        }
        Ok(())
    }

    pub(in crate::client) fn discard_unwritten(&mut self, removed: usize) -> Result<(), Error> {
        match removed {
            0 => Ok(()),
            1 if self.pending.take().is_some() => Ok(()),
            _ => Err(Error::Stale),
        }
    }

    pub(in crate::client) fn live(&self) -> bool {
        matches!(self.status, Status::Live(_))
    }

    pub(in crate::client) fn completed(&self) -> bool {
        matches!(self.status, Status::Completed(_))
    }

    pub(in crate::client) fn reason(&self) -> Option<Reason> {
        match self.status {
            Status::Retiring { reason, .. } => Some(reason),
            _ => None,
        }
    }

    pub(in crate::client) fn deadline(&self) -> Option<u64> {
        match self.status {
            Status::Live(expires) => expires,
            Status::Retiring { until, .. } | Status::Completed(until) => Some(until),
        }
    }

    fn drain_until(&self, now: u64, grace: u64) -> u64 {
        match self.status {
            // Retirement must remain finite even when a clock jumps near NEVER.
            Status::Live(expires) => expires
                .map_or(now, |at| at.min(now))
                .saturating_add(grace)
                .min(u64::MAX - 1),
            Status::Retiring { until, .. } | Status::Completed(until) => until,
        }
    }

    pub(in crate::client) fn retire(&mut self, reason: Reason, now: u64, grace: u64) {
        self.status = Status::Retiring {
            reason,
            until: self.drain_until(now, grace),
        };
    }

    pub(in crate::client) fn complete(&mut self, now: u64, grace: u64) {
        self.status = Status::Completed(self.drain_until(now, grace));
    }

    pub(in crate::client) fn restore_monitor(&mut self) {
        self.physical = StartWrite::Buffered;
        self.pending = None;
        self.credit = 0;
        self.synced = false;
    }

    pub(super) fn work(&self) -> Option<Work> {
        match (&self.status, &self.physical, self.pending) {
            (Status::Live(_), StartWrite::Buffered, None) => Some(Work::Start),
            (Status::Retiring { .. }, StartWrite::Written(_), None)
                if self.kind() == Kind::Iteration =>
            {
                Some(Work::Stop)
            }
            _ => None,
        }
    }
}
