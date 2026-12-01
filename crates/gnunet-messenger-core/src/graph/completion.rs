//! Session completion walks accepted history without mutating message records.

use crate::{
    Core, Error, Hash, HistoryCell, SessionPhase, Slot,
    archive::CommittedRoomHistory,
    room_history::{
        HistoryEntry, HistoryId, HistoryLayout, HistoryRead, HistorySnapshot, LayeredHistory,
    },
    slot_queue::SlotQueue,
    state::RoomRow,
    storage::{Backing, RetainedBudget},
};
#[cfg(feature = "alloc")]
use alloc::vec::Vec;
use core::num::NonZeroU64;
use gnunet_types::Error as Fault;

use super::history_workspace::{Marks, RetainedMarks};

#[derive(Clone, Copy)]
struct Flight {
    session: Slot,
    bounds: Bounds,
    revision: Option<NonZeroU64>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Bounds {
    opening: Hash,
    closing: Hash,
}

pub(crate) struct Completion<'id> {
    marks: RetainedMarks<'id>,
    pending: SlotQueue<Backing<Slot, &'id mut [Slot]>>,
    active: Option<Flight>,
    cursor: Marks,
}

impl<'id> Completion<'id> {
    #[cfg(feature = "alloc")]
    pub(crate) fn owned(sessions: usize) -> Result<Self, Error> {
        let mut pending = Vec::new();
        pending
            .try_reserve_exact(sessions)
            .map_err(|_| Fault::Capacity)?;
        pending.resize(pending.capacity(), Slot::empty());
        Ok(Self::new(RetainedMarks::owned(), Backing::Owned(pending)))
    }

    pub(crate) fn fixed(marks: &'id mut [HistoryCell], pending: &'id mut [Slot]) -> Self {
        Self::new(RetainedMarks::fixed(marks), Backing::fixed(pending))
    }

    fn new(marks: RetainedMarks<'id>, pending: Backing<Slot, &'id mut [Slot]>) -> Self {
        Self {
            marks,
            pending: SlotQueue::in_storage(pending),
            active: None,
            cursor: Marks::EMPTY,
        }
    }

    pub(crate) fn into_fixed(self) -> Option<(&'id mut [HistoryCell], &'id mut [Slot])> {
        Some((
            self.marks.into_fixed()?,
            self.pending.into_storage().into_fixed()?,
        ))
    }

    pub(crate) fn capacities(&self) -> [usize; 2] {
        [self.marks.capacity(), self.pending.capacity()]
    }

    fn start(
        &mut self,
        flight: Flight,
        root: HistoryId,
        layout: HistoryLayout,
    ) -> Result<(), Error> {
        self.cursor.restart(|| self.marks.clear());
        self.push(layout, root)?;
        self.active = Some(flight);
        Ok(())
    }

    fn push(&mut self, layout: HistoryLayout, vertex: HistoryId) -> Result<(), Error> {
        let cell = self
            .marks
            .get_mut(layout, vertex.index())
            .ok_or(Fault::Conflict)?;
        self.cursor.schedule(cell, vertex.index())
    }

    fn stop(&mut self) {
        self.active = None;
        self.cursor.clear();
    }

    fn defer(&mut self, session: Slot) -> Result<(), Error> {
        self.stop();
        self.pending.park(session)
    }

    fn step(
        &mut self,
        mut history: impl HistoryRead,
        budget: &mut RetainedBudget<'_>,
        bounds: impl FnOnce(Slot) -> Result<Option<Bounds>, Error>,
    ) -> Result<Option<Slot>, Error> {
        let revision = history.coordinate_revision();
        let start = match self.active {
            Some(flight) => {
                let Some(bounds) = bounds(flight.session)? else {
                    self.stop();
                    return Ok(None);
                };
                if flight.revision == revision && flight.bounds == bounds {
                    None
                } else {
                    // A rejoin can supersede the closing scope. A new graph
                    // cut can also move the same hashes to other coordinates.
                    let Some(root) = accepted(&mut history, &bounds.closing)? else {
                        self.defer(flight.session)?;
                        return Ok(None);
                    };
                    Some((
                        Flight {
                            revision,
                            bounds,
                            ..flight
                        },
                        root,
                    ))
                }
            }
            None => {
                let Some(session) = self.pending.get(0) else {
                    return Ok(None);
                };
                let Some(bounds) = bounds(session)? else {
                    self.pending.pop_front();
                    return Ok(None);
                };
                let Some(root) = accepted(&mut history, &bounds.closing)? else {
                    self.pending.pop_front();
                    self.pending.park(session)?;
                    return Ok(None);
                };
                Some((
                    Flight {
                        session,
                        bounds,
                        revision,
                    },
                    root,
                ))
            }
        };
        let layout = history.layout();
        // Preserve the pending session or active cursor if the backing cannot
        // grow. No new traversal state becomes visible before the charge.
        self.marks.reserve(layout, budget)?;
        if let Some((flight, root)) = start {
            let pending = self.active.is_none();
            self.start(flight, root, layout)?;
            if pending {
                self.pending.pop_front();
            }
        }
        let flight = self.active.ok_or(Fault::Conflict)?;
        let index = self.cursor.front().ok_or(Fault::Conflict)?;
        let (_, HistoryEntry::Accepted(facts)) = history.read(index)? else {
            return Err(Fault::Conflict.into());
        };
        if facts.hash == flight.bounds.opening {
            self.stop();
            return Ok(Some(flight.session));
        }
        let mut parents = [None; 2];
        for (parent, next) in facts.parents.iter().zip(&mut parents) {
            if *parent != [0; 64] {
                *next = accepted(&mut history, parent)?;
            }
        }
        self.cursor
            .pop(self.marks.get(layout, index).ok_or(Fault::Conflict)?);
        for parent in parents.into_iter().flatten() {
            self.push(layout, parent)?;
        }
        if self.cursor.front().is_none() {
            self.defer(flight.session)?;
        }
        Ok(None)
    }
}

fn accepted(history: &mut impl HistoryRead, hash: &Hash) -> Result<Option<HistoryId>, Error> {
    Ok(match history.get(hash)? {
        Some((id, HistoryEntry::Accepted(_))) => Some(id),
        _ => None,
    })
}

impl<'id, const ROOMS: usize> Core<'id, ROOMS> {
    pub(crate) fn completion_step(
        &mut self,
        room: Slot,
        history: Option<&CommittedRoomHistory<'_, '_>>,
    ) -> Result<Option<Slot>, Error> {
        let budget = &mut RetainedBudget::new(&mut self.used, self.limits.total_bytes);
        self.rooms
            .get_mut(room)?
            .complete_session_step(history, budget)
    }
}

impl RoomRow<'_> {
    pub(crate) fn cancel_session_completion(&mut self, session: Slot) {
        let work = &mut self.queues.completion;
        if work.active.is_some_and(|flight| flight.session == session) {
            work.stop();
        }
        work.pending.retain(|queued| queued != session);
    }

    /// Whether an admitted session still needs a bounded history turn.
    pub(crate) fn has_completion_work(&self) -> bool {
        let work = &self.queues.completion;
        work.active.is_some() || work.pending.has_ready()
    }

    pub(crate) fn schedule_completion(&mut self, session: Slot) -> Result<(), Error> {
        let work = &mut self.queues.completion;
        if self.sessions.get(session)?.needs_completion()
            && !work.active.is_some_and(|flight| flight.session == session)
            && !work.pending.contains_ready(session)
        {
            work.pending.vacant_or_parked(session)?.insert(session);
        }
        Ok(())
    }

    /// A parked walk can retry when a publication supplies new graph facts.
    pub(crate) fn wake_completions(&mut self) -> Result<(), Error> {
        let sessions = &self.sessions;
        self.queues.completion.pending.wake(
            |slot| {
                sessions
                    .get(slot)
                    .map(crate::state::SessionRow::needs_completion)
            },
            |slot| slot.index,
        )?;
        Ok(())
    }

    /// Find the opening bound among the closing message's authenticated ancestors.
    pub(crate) fn complete_session_step(
        &mut self,
        history: Option<&CommittedRoomHistory<'_, '_>>,
        budget: &mut RetainedBudget<'_>,
    ) -> Result<Option<Slot>, Error> {
        if !self.has_completion_work() {
            return Ok(None);
        }
        let history = LayeredHistory::new(
            HistorySnapshot::new(&self.history),
            history.map(CommittedRoomHistory::detached_history),
        )?;
        let sessions = &self.sessions;
        let completed = self.queues.completion.step(history, budget, |slot| {
            let row = sessions.get(slot)?;
            Ok(row.needs_completion().then_some(Bounds {
                opening: row.first_bound,
                closing: row.transition.map_or(row.last_bound, |edge| edge.anchor),
            }))
        })?;
        if let Some(slot) = completed {
            let session = self.sessions.get_mut(slot)?;
            session.phase = SessionPhase::Completed;
            session.historical_phase = SessionPhase::Completed;
            session.completed_at = Some(self.sequence);
        }
        Ok(completed)
    }
}

#[cfg(all(test, feature = "alloc"))]
mod tests {
    use super::*;
    use crate::{
        Instance, MessagePhase,
        model::{insert_session_fixture, node, session, structural_core},
        room_history::AcceptedFacts,
        wire::envelope::Kind,
    };

    #[test]
    #[expect(clippy::panic_in_result_fn, reason = "assert completed session bounds")]
    fn completion_resumes_through_a_tombstone_and_excludes_pending_parents() -> Result<(), Error> {
        let mut instance = Instance::new();
        let mut core = structural_core(&mut instance)?;
        core.limits.work_per_turn = 1;
        let room = core.room([11; 64], None)?;
        let mut member = session(1, 1)?;
        member.phase = SessionPhase::Closing;
        member.last_bound = [4; 64];
        let member = insert_session_fixture(&mut core, room.slot, member)?;

        let row = core.rooms.get_mut(room.slot)?;
        row.insert_node(node(core.instance, 1, 0, 1, 1, 1)?)?;
        let durable = row.insert_node(node(core.instance, 2, 1, 1, 1, 2)?)?;
        let mut pending = node(core.instance, 3, 1, 1, 1, 0)?;
        pending.auth = None;
        row.insert_node(pending)?;
        let mut closing = node(core.instance, 4, 2, 1, 1, 3)?;
        closing.parents[1] = [3; 64];
        row.insert_node(closing)?;

        row.schedule_completion(member)?;
        while core.pop_event().is_some() {}
        assert_eq!(core.advance(room, 0)?, 1);
        assert!(core.pop_event().is_none());
        core.rooms
            .get_mut(room.slot)?
            .erase_message(&mut core.frames, durable, None)?;
        assert_eq!(core.advance(room, 0)?, 1);
        assert!(core.pop_event().is_none());
        assert_eq!(core.advance(room, 0)?, 1);
        assert_eq!(core.advance(room, 0)?, 0);
        let row = core.rooms.get(room.slot)?;
        assert!(!row.has_completion_work());
        assert_eq!(row.sessions.get(member)?.phase, SessionPhase::Completed);
        Ok(())
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "assert a parked walk resumes through a late parent"
    )]
    fn graph_publication_resumes_a_parked_closing_session() -> Result<(), Error> {
        let mut instance = Instance::new();
        let mut core = structural_core(&mut instance)?;
        let room = core.room([11; 64], None)?;
        let mut member = session(1, 1)?;
        member.phase = SessionPhase::Closing;
        member.last_bound = [3; 64];
        let member = insert_session_fixture(&mut core, room.slot, member)?;

        let row = core.rooms.get_mut(room.slot)?;
        row.insert_node(node(core.instance, 1, 0, 1, 1, 1)?)?;
        row.insert_node(node(core.instance, 3, 2, 1, 1, 2)?)?;
        row.schedule_completion(member)?;
        assert!(core.completion_step(room.slot, None)?.is_none());
        let row = core.rooms.get_mut(room.slot)?;
        assert!(!row.has_completion_work());
        assert_eq!(row.sessions.get(member)?.phase, SessionPhase::Closing);
        row.insert_node(node(core.instance, 2, 1, 1, 1, 3)?)?;
        row.queue_dependants(&[2; 64])?;
        assert!(row.has_completion_work());
        assert!(core.completion_step(room.slot, None)?.is_none());
        assert!(core.completion_step(room.slot, None)?.is_none());
        assert!(core.completion_step(room.slot, None)? == Some(member));
        assert!(!core.rooms.get(room.slot)?.has_completion_work());
        Ok(())
    }

    struct Directory {
        revision: NonZeroU64,
        rows: [(u8, u8); 4],
    }

    impl HistoryRead for Directory {
        fn limit(&self) -> usize {
            self.rows.len()
        }

        fn coordinate_revision(&self) -> Option<NonZeroU64> {
            Some(self.revision)
        }

        fn locate(&mut self, hash: &Hash) -> Result<Option<HistoryId>, Error> {
            Ok(self
                .rows
                .iter()
                .position(|(key, _)| *hash == [*key; 64])
                .map(|index| HistoryId::new(index, self.revision)))
        }

        fn read(&mut self, index: usize) -> Result<(HistoryId, HistoryEntry), Error> {
            let &(key, parent) = self.rows.get(index).ok_or(Fault::NotFound)?;
            Ok((
                HistoryId::new(index, self.revision),
                HistoryEntry::Accepted(AcceptedFacts {
                    hash: [key; 64],
                    parents: [[parent; 64], [0; 64]],
                    phase: MessagePhase::Deleted,
                    kind: Kind::TEXT,
                    sequence: u64::from(key),
                    complete: true,
                    semantic_applied: true,
                    epoch_indexed: true,
                    has_original: false,
                }),
            ))
        }
    }

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "assert exact progress across a moved graph"
    )]
    fn relocation_restarts_from_the_closing_hash() -> Result<(), Error> {
        let mut work = Completion::owned(1)?;
        let mut charged = 0;
        let mut budget = RetainedBudget::new(&mut charged, usize::MAX);
        let member = Slot {
            index: 0,
            generation: 1,
        };
        work.pending.vacant()?.insert(member);
        let original = Directory {
            revision: NonZeroU64::MIN,
            rows: [(1, 0), (2, 1), (3, 2), (4, 0)],
        };
        let bounds = |_| {
            Ok(Some(Bounds {
                opening: [1; 64],
                closing: [3; 64],
            }))
        };
        assert!(work.step(original, &mut budget, bounds)?.is_none());
        // Index 1, which was the next causal parent, now holds an unrelated
        // root. The signed closing hash has also moved to a different index.
        let revision = NonZeroU64::new(2).ok_or(Fault::Conflict)?;
        let directory = || Directory {
            revision,
            rows: [(2, 1), (4, 0), (1, 0), (3, 2)],
        };
        assert!(work.step(directory(), &mut budget, bounds)?.is_none());
        assert!(work.step(directory(), &mut budget, bounds)?.is_none());
        assert!(work.step(directory(), &mut budget, bounds)? == Some(member));
        Ok(())
    }
}
