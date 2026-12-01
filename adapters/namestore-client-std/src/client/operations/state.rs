//! One original request and its physical submission state.
use crate::{ControlKind, Kind, LocalReason, Outcome, SecretKey, Submission};
use gnunet_service_runtime::framing::OwnedFrame;
use gnunet_types::Error as Fault;
use std::num::NonZeroU64;
use tokio::time::Instant;

#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::client) struct OperationDeadline {
    pub(in crate::client) expires: u64,
    pub(in crate::client) hard: Instant,
}

pub(super) enum Send {
    Pending(OwnedFrame),
    Sending(Cursor),
    Awaiting(NonZeroU64),
}

#[derive(Clone, Copy)]
pub(super) struct Cursor {
    pub(super) epoch: NonZeroU64,
    pub(super) sent: usize,
}

impl Cursor {
    fn submission(self, len: usize) -> Submission {
        if self.sent == len {
            Submission::Written { bytes: len }
        } else if self.sent == 0 {
            Submission::Unsent
        } else {
            Submission::Partial {
                bytes: self.sent,
                total: len,
            }
        }
    }
}

pub(super) enum Phase {
    Active {
        send: Send,
        zone: Option<SecretKey>,
        deadline: Option<OperationDeadline>,
    },
    Draining {
        cursor: Cursor,
        reason: LocalReason,
        until: Instant,
    },
    Complete {
        epoch: Option<NonZeroU64>,
        outcome: Outcome,
    },
}

pub(in crate::client) struct State {
    pub(super) serial: NonZeroU64,
    pub(in crate::client) rid: u32,
    pub(in crate::client) kind: Kind,
    pub(super) len: u16,
    pub(super) phase: Phase,
}

impl State {
    pub(in crate::client) fn request_id(&self) -> Option<u32> {
        (self.kind != Kind::Monitor).then_some(self.rid)
    }

    pub(in crate::client) fn deadline(&self) -> Option<OperationDeadline> {
        match &self.phase {
            Phase::Active { deadline, .. } => *deadline,
            Phase::Draining { .. } | Phase::Complete { .. } => None,
        }
    }

    pub(in crate::client) fn awaiting_reply(&self) -> bool {
        matches!(
            self.phase,
            Phase::Active {
                send: Send::Awaiting(_),
                ..
            }
        )
    }

    pub(in crate::client) fn can_control(&self, kind: ControlKind) -> bool {
        // STOP can be queued behind an original frame still being written.
        matches!(self.phase, Phase::Active { .. })
            && (kind == ControlKind::Stop || self.awaiting_reply())
    }

    pub(super) fn expected_zone(&self, epoch: NonZeroU64) -> Result<Option<&SecretKey>, Fault> {
        match &self.phase {
            Phase::Active {
                send: Send::Awaiting(original),
                zone,
                ..
            } if *original == epoch => Ok(zone.as_ref()),
            _ => Err(Fault::Malformed),
        }
    }

    pub(in crate::client) fn submission(&self) -> Submission {
        let len = usize::from(self.len);
        match &self.phase {
            Phase::Active {
                send: Send::Pending(_),
                ..
            } => Submission::Unsent,
            Phase::Active {
                send: Send::Sending(cursor),
                ..
            }
            | Phase::Draining { cursor, .. } => cursor.submission(len),
            Phase::Active {
                send: Send::Awaiting(_),
                ..
            }
            | Phase::Complete {
                outcome: Outcome::Reply(_),
                ..
            } => Submission::Written { bytes: len },
            Phase::Complete {
                outcome: Outcome::Local { submission, .. },
                ..
            } => *submission,
        }
    }

    fn epoch(&self) -> Option<NonZeroU64> {
        match &self.phase {
            Phase::Active {
                send: Send::Pending(_),
                ..
            } => None,
            Phase::Active {
                send: Send::Awaiting(epoch),
                ..
            } => Some(*epoch),
            Phase::Active {
                send: Send::Sending(cursor),
                ..
            }
            | Phase::Draining { cursor, .. } => Some(cursor.epoch),
            Phase::Complete { epoch, .. } => *epoch,
        }
    }

    pub(super) fn send_order(&self) -> Option<NonZeroU64> {
        matches!(
            self.phase,
            Phase::Active {
                send: Send::Pending(_),
                ..
            }
        )
        .then_some(self.serial)
    }

    pub(super) fn completion_order(&self) -> Option<NonZeroU64> {
        matches!(self.phase, Phase::Complete { .. }).then_some(self.serial)
    }

    pub(super) fn logical(&self) -> Option<u64> {
        self.deadline().map(|d| d.expires)
    }

    pub(super) fn native(&self) -> Option<Instant> {
        self.deadline().map(|d| d.hard)
    }

    pub(super) fn finish(&mut self, outcome: Outcome) {
        self.phase = Phase::Complete {
            epoch: self.epoch(),
            outcome,
        };
    }

    pub(super) fn finish_local(&mut self, fallback: LocalReason) {
        let reason = match self.phase {
            Phase::Draining { reason, .. } => reason,
            _ => fallback,
        };
        self.finish(Outcome::Local {
            reason,
            submission: self.submission(),
        });
    }
}
