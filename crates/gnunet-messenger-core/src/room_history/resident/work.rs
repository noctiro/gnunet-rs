//! Runnable and deferred vertices share the resident work buffer.

use super::{HistoryQueue, RoomHistory, SlotCells};
use crate::{Error, Hash, MessagePhase, Slot, slot_queue, state::Node};
use gnunet_types::Error as Fault;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum WorkState {
    #[default]
    Idle,
    Ready,
    Waiting,
}

impl WorkState {
    pub(super) fn prepare_ready<'a, 'id>(
        self,
        queue: &'a mut HistoryQueue<'id>,
        at: Slot,
    ) -> Result<Option<slot_queue::Vacant<'a, SlotCells<'id>>>, Error> {
        match self {
            Self::Idle => queue.vacant().map(Some),
            Self::Ready => Ok(None),
            Self::Waiting => queue.resume(at).map(Some),
        }
    }
}

impl RoomHistory<'_> {
    pub(crate) const fn has_ready(&self) -> bool {
        self.ready.has_ready()
    }

    pub(crate) const fn has_untried_ready(&self) -> bool {
        self.ready.has_untried_ready()
    }

    pub(crate) fn postponed(&self) -> impl Iterator<Item = Result<&Node, Error>> {
        self.ready.postponed().map(|at| self.table.get(at))
    }

    pub(crate) fn restart_ready_pass(&mut self) {
        self.ready.restart_ready_pass();
        self.paused_ready_budget = None;
    }

    pub(crate) fn resume_ready_pass(&mut self, budget: usize) {
        if self
            .paused_ready_budget
            .take()
            .is_some_and(|before| budget > before)
        {
            self.ready.restart_ready_pass();
        }
    }

    pub(crate) fn pause_ready_pass(&mut self, budget: usize) {
        self.paused_ready_budget = Some(budget);
    }

    pub(crate) fn ready_at(&self, offset: usize) -> Option<Slot> {
        self.ready.get(offset)
    }

    pub(crate) fn enqueue(&mut self, at: Slot) -> Result<(), Error> {
        let node = self.table.get_mut(at)?;
        if !can_queue(node) {
            return Ok(());
        }
        if let Some(ready) = node.work.prepare_ready(&mut self.ready, at)? {
            ready.insert(at);
            node.work = WorkState::Ready;
        }
        Ok(())
    }

    pub(crate) fn postpone_ready(&mut self, at: Slot) -> Result<(), Error> {
        let node = self.table.get_mut(at)?;
        if can_queue(node) {
            if node.work != WorkState::Idle {
                return Err(Fault::Conflict.into());
            }
            self.ready.postpone(at)?;
            node.work = WorkState::Ready;
        }
        Ok(())
    }

    pub(crate) fn dequeue(&mut self) -> Result<Option<Slot>, Error> {
        let Some(at) = self.ready.pop_front() else {
            return Ok(None);
        };
        self.table.get_mut(at)?.work = WorkState::Idle;
        Ok(Some(at))
    }

    /// Reconcile deferred work after a semantic turn, recovery or erasure.
    /// Only ready slots keep their place regardless of the new phase.
    pub(crate) fn refresh_waiting(&mut self, at: Slot) -> Result<(), Error> {
        let node = self.table.get_mut(at)?;
        match (node.work, waits_for_input(node)) {
            (WorkState::Idle, true) => {
                self.ready.park(at)?;
                node.work = WorkState::Waiting;
            }
            (WorkState::Waiting, false) => {
                self.ready.discard_parked(at)?;
                node.work = WorkState::Idle;
            }
            _ => {}
        }
        Ok(())
    }

    pub(crate) fn wake_dependants(&mut self, hash: &Hash) -> Result<(), Error> {
        self.wake(|node| {
            node.parents.contains(hash) || node.references.contains(hash) || &node.epoch == hash
        })
    }

    pub(crate) fn wake_senders(&mut self) -> Result<(), Error> {
        self.wake(|node| node.phase == MessagePhase::AwaitingSender)
    }

    fn wake(&mut self, matches: impl Fn(&Node) -> bool) -> Result<(), Error> {
        let table = &self.table;
        let activated = self.ready.wake(
            |at| table.get(at).map(&matches),
            |at| table.get(at).ok().map(|n| &n.hash),
        )?;
        for offset in activated {
            let at = self.ready.get(offset).ok_or(Fault::Conflict)?;
            self.table.get_mut(at)?.work = WorkState::Ready;
        }
        Ok(())
    }
}

fn can_queue(node: &Node) -> bool {
    !(node.original_is_archived()
        || matches!(node.phase, MessagePhase::Rejected | MessagePhase::Deleted) && node.complete)
}

fn waits_for_input(node: &Node) -> bool {
    if node.original_is_archived() {
        return false;
    }
    if node.origin.is_archived()
        || node.frame.is_none()
        || matches!(node.phase, MessagePhase::Rejected | MessagePhase::Deleted)
    {
        // These vertices have no remaining body handler, but their accepted
        // graph facts can become complete when a signed parent arrives.
        return node.auth.is_some() && !node.complete;
    }
    // Ciphertext and controls can be graph-complete and still await a key or
    // body reference. Their most recent semantic attempt owns the references.
    node.phase != MessagePhase::Applied
}
