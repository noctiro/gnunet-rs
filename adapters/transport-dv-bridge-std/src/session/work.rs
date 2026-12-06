//! Round-robin scheduling of the active work lanes for one DV source.

use std::num::NonZeroUsize;

/// A bounded work lane in an active source.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum WorkClass {
    /// Synchronize actual neighbour and usable path revisions.
    #[default]
    SyncTopology,
    /// Admit one original carrier frame to the actor.
    Receive,
    /// Schedule maintenance, learning and original packet stamps.
    Schedule,
    /// Drive the original virtual transmit intent.
    Transmit,
    /// Poll the actor for cryptographic and durable work.
    PollActor,
    /// Admit or settle one original actor output.
    Output,
    /// Deliver or settle one original actor input.
    Input,
}

impl WorkClass {
    const fn next(self) -> Self {
        match self {
            Self::SyncTopology => Self::Receive,
            Self::Receive => Self::Schedule,
            Self::Schedule => Self::Transmit,
            Self::Transmit => Self::PollActor,
            Self::PollActor => Self::Output,
            Self::Output => Self::Input,
            Self::Input => Self::SyncTopology,
        }
    }
}

/// Retain a clipped pass across polls. A complete idle pass owes no new wake.
pub struct Pass {
    next: WorkClass,
    stop_at: Option<WorkClass>,
    quantum: NonZeroUsize,
    remaining: usize,
}

impl Pass {
    /// Set the maximum number of lanes visited on one parent poll.
    pub const fn new(quantum: NonZeroUsize) -> Self {
        Self {
            next: WorkClass::SyncTopology,
            stop_at: None,
            quantum,
            remaining: 0,
        }
    }

    /// Resume an incomplete pass, or begin a fresh one on an external wake.
    pub fn begin(&mut self) {
        self.remaining = self.quantum.get();
        if !self.pending() {
            self.advanced();
        }
    }

    /// Real progress or one-time work readiness needs another full rotation.
    pub fn advanced(&mut self) {
        self.stop_at = Some(self.next);
    }

    /// Visit the next lane within the current poll's budget.
    pub fn take(&mut self) -> Option<WorkClass> {
        let stop_at = self.stop_at?;
        self.remaining = self.remaining.checked_sub(1)?;
        let class = self.next;
        self.next = class.next();
        if self.next == stop_at {
            self.stop_at = None;
        }
        Some(class)
    }

    /// Preserve a child scan that still owes runnable work after this poll.
    pub fn retain_children(&mut self, pending: bool) {
        if pending {
            self.advanced();
        }
    }

    /// Whether an unfinished pass needs a continuation wake.
    pub const fn pending(&self) -> bool {
        self.stop_at.is_some()
    }
}

#[cfg(test)]
mod tests;
