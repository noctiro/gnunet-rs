//! Bounded erasure and subscription expiry in one room turn.

use crate::{
    Core, Error, Event, MessagePhase, Mode, Slot, room_history::PendingDiscourses, state::RoomRow,
};

impl<const ROOMS: usize> Core<'_, ROOMS> {
    pub(super) fn run_timers(
        &mut self,
        room: Slot,
        now: u64,
        work: &mut usize,
    ) -> Result<(), Error> {
        let mut remaining = self.limits.work_per_turn;
        while remaining > 0 {
            let Some(at) = self.rooms.get(room)?.history.due_deletion(now)? else {
                break;
            };
            self.reserve_events(2)?;
            let (hash, by) = {
                let node = self.rooms.get(room)?.history.get(at)?;
                (node.hash, node.deleted_by)
            };
            #[cfg(feature = "alloc")]
            self.revoke_confirmation(room, &hash)?;
            let released = self
                .rooms
                .get_mut(room)?
                .erase_message(&mut self.frames, at, by)?;
            self.release(released)?;
            self.event(Event::MessageChanged(
                self.event_room(room),
                hash,
                MessagePhase::Deleted,
            ))?;
            remaining -= 1;
            *work += 1;
        }
        while remaining > 0 {
            let expired =
                self.rooms
                    .get(room)?
                    .subscriptions
                    .iter()
                    .find_map(|(at, subscription)| {
                        (subscription.end < now && !subscription.keep_alive).then_some(at)
                    });
            let Some(at) = expired else {
                break;
            };
            self.reserve_events(1)?;
            let row = self.rooms.get_mut(room)?;
            let subscription = row.subscriptions.remove(at)?;
            row.history.invalidate_discourse();
            self.event(Event::SubscriptionChanged(
                self.event_room(room),
                self.contact_id(subscription.contact),
                subscription.discourse,
            ))?;
            remaining -= 1;
            *work += 1;
        }
        if remaining != 0 && self.mode == Mode::Service {
            self.prune_discourse(room, remaining, work)?;
        }
        Ok(())
    }

    fn prune_discourse(&mut self, room: Slot, limit: usize, work: &mut usize) -> Result<(), Error> {
        let row = self.rooms.get_mut(room)?;
        let subscriptions = &row.subscriptions;
        match row.history.check_discourse(|discourse| {
            RoomRow::retention_cutoff(subscriptions.iter().map(|(_, s)| s), discourse)
        })? {
            PendingDiscourses::None => {}
            PendingDiscourses::One(at) => {
                self.erase_discourse(room, at)?;
                *work += 1;
            }
            PendingDiscourses::Several => {
                // Visit the compact hash index in order. Only marked slots
                // touch a message row; settled payload owners stay cold.
                let end = *work + limit;
                for offset in 0..row.history.sorted_slots().len() {
                    if *work == end {
                        break;
                    }
                    let history = &self.rooms.get(room)?.history;
                    let at = history.sorted_slots()[offset];
                    if history.discourse_due(at) {
                        self.erase_discourse(room, at)?;
                        *work += 1;
                    }
                }
            }
        }
        Ok(())
    }

    fn erase_discourse(&mut self, room: Slot, at: Slot) -> Result<(), Error> {
        self.reserve_events(1)?;
        let row = self.rooms.get_mut(room)?;
        let hash = row.history.get(at)?.hash;
        let released = row.erase_message(&mut self.frames, at, None)?;
        self.release(released)?;
        self.event(Event::MessageChanged(
            self.event_room(room),
            hash,
            MessagePhase::Deleted,
        ))
    }
}
