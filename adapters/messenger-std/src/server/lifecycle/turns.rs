//! Bounded turns for retained rooms, independent of current native leases.
use super::*;
use crate::history::RoomTurn;

struct Blocked {
    generation: u64,
    reason: core::Error,
    reported: bool,
}

#[derive(Default)]
struct ScheduledRoom<'c> {
    room: Option<Room<'c>>,
    blocked: Option<Blocked>,
}

pub(in crate::server) struct RoomSchedule<'c> {
    rooms: Vec<ScheduledRoom<'c>>,
    cursor: usize,
}

impl<'c> RoomSchedule<'c> {
    pub(in crate::server) fn new(limit: usize) -> Result<Self, Fault> {
        let mut rooms = Vec::new();
        rooms
            .try_reserve_exact(limit)
            .map_err(|_| Fault::Capacity)?;
        rooms.resize_with(limit, ScheduledRoom::default);
        Ok(Self { rooms, cursor: 0 })
    }

    pub(in crate::server) fn fit(&mut self, limit: usize) -> Result<(), Fault> {
        if self.rooms.len() != limit {
            *self = Self::new(limit)?;
        }
        Ok(())
    }

    fn refresh(&mut self, core: &Core<'c>) -> Result<(), Fault> {
        for slot in &mut self.rooms {
            slot.room = None;
        }
        for room in core.retained_rooms() {
            let observed = room.observation();
            let slot = self
                .rooms
                .get_mut(observed.index())
                .ok_or(Fault::Conflict)?;
            if slot
                .blocked
                .as_ref()
                .is_some_and(|blocked| blocked.generation != observed.generation())
            {
                slot.blocked = None;
            }
            slot.room = Some(room);
        }
        Ok(())
    }

    pub(super) fn report_blocked(&mut self, observe: &mut impl FnMut(Event)) {
        for slot in &mut self.rooms {
            if let Some(room) = slot.room
                && let Some(blocked) = &mut slot.blocked
                && !blocked.reported
            {
                blocked.reported = true;
                observe(Event::RoomBlocked {
                    room: room.observation(),
                    reason: blocked.reason,
                });
            }
        }
    }
}

impl<'c, 'slots, 'p, E: Entropy, const O: usize> Server<'c, 'slots, 'p, E, O> {
    pub(super) fn core_step(&mut self) -> Result<bool, Error> {
        if !self.can_advance_rooms() {
            return Ok(false);
        }
        let drained = self.drain_events();
        self.room_schedule.refresh(&self.core)?;
        let count = self.room_schedule.rooms.len();
        for offset in 0..count {
            let index = (self.room_schedule.cursor + offset) % count;
            let Some(room) = self.room_schedule.rooms[index].room else {
                self.room_schedule.rooms[index].blocked = None;
                continue;
            };
            let pending = match self.room_history(room)? {
                Some(view) => self.core.has_work_with_committed_history(room, &view)?,
                None => self.core.has_work(room)?,
            };
            let turn = if pending
                || self
                    .core
                    .next_semantic_deadline(room)?
                    .is_some_and(|at| at <= self.last_now)
            {
                persistence::advance_room(&mut self.core, &mut self.history, room, self.last_now)?
            } else {
                RoomTurn::Idle
            };
            let state = &mut self.room_schedule.rooms[index].blocked;
            match turn {
                RoomTurn::Idle => *state = None,
                RoomTurn::Blocked(reason)
                    if state.as_ref().is_none_or(|old| old.reason != reason) =>
                {
                    *state = Some(Blocked {
                        generation: room.observation().generation(),
                        reason,
                        reported: false,
                    });
                }
                RoomTurn::Blocked(_) | RoomTurn::Progress => {}
            }
            if self.drain_events() || matches!(turn, RoomTurn::Progress) {
                self.room_schedule.cursor = (index + 1) % count;
                return Ok(true);
            }
        }
        Ok(drained)
    }
}
