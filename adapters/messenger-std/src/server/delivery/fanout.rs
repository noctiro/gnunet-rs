//! Plan one message's delivery relations before publishing them to the task table.

use super::{Delivery, Destination, Fault, Task, Tasks};
use tokio::time::Instant;

#[derive(Default)]
pub(in crate::server) struct Fanout<'c> {
    destinations: Vec<Destination<'c>>,
}

impl<'c> Fanout<'c> {
    pub(in crate::server) fn clear(&mut self) {
        self.destinations.clear();
    }

    pub(in crate::server) fn is_empty(&self) -> bool {
        self.destinations.is_empty()
    }

    /// Stage one destination from the room's unique app leases and channels.
    pub(in crate::server) fn push(&mut self, destination: Destination<'c>) -> Result<(), Fault> {
        self.destinations
            .try_reserve(1)
            .map_err(|_| Fault::Capacity)?;
        self.destinations.push(destination);
        Ok(())
    }

    /// Reserve the entire fanout after checking each destination's own work.
    /// A refused batch consumes no sequence or queue entry.
    pub(in crate::server) fn publish(
        &mut self,
        delivery: Delivery<'c>,
        tasks: &mut Tasks<'c>,
        sequence: &mut u64,
        until: Instant,
    ) -> Result<bool, Fault> {
        if !self
            .destinations
            .iter()
            .all(|destination| tasks.accepts(*destination))
        {
            return Err(Fault::Stale);
        }
        self.destinations.retain(|destination| {
            !tasks.lane(destination.lane()).any(|(_, task)| {
                *destination == task.destination && task.delivery.covers(&delivery)
            })
        });
        let count = self.destinations.len();
        let sequence_count = u64::try_from(count).map_err(|_| Fault::Overflow)?;
        let start = *sequence;
        let end = start.checked_add(sequence_count).ok_or(Fault::Overflow)?;
        if !tasks.reserve(count)? {
            return Ok(false);
        }
        for (destination, previous) in self.destinations.drain(..).zip(start..end) {
            tasks.push_reserved(Task {
                sequence: previous + 1,
                delivery,
                destination,
                queued: false,
                until,
            })?;
        }
        *sequence = end;
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        core::{self, Core, Instance, Limits, Mode, SourceRole, wire},
        test_support::retained_peer,
    };

    #[test]
    #[expect(
        clippy::panic_in_result_fn,
        reason = "Fallible setup verifies committed delivery relations and refusal atomicity"
    )]
    fn a_full_batch_does_not_spend_sequences_and_reuses_existing_deliveries()
    -> Result<(), core::Error> {
        let mut instance = Instance::new();
        let mut core = Core::new(
            &mut instance,
            Mode::Service,
            Limits::default(),
            wire::profile::Profile::LITTLE_255,
        )?;
        let room = core.room([7; 64], None)?;
        let mut client = |row| {
            Ok::<_, core::Error>(Destination::App {
                row,
                source: core.attach_source(
                    room,
                    SourceRole::Client,
                    wire::padding::Decode::Absent,
                    None,
                )?,
            })
        };
        let (a, b, c) = (client(0)?, client(1)?, client(2)?);
        let message = Delivery::Notification {
            original: retained_peer(&mut core, room)?,
            recent: true,
        };
        let mut batch = Fanout::default();
        let mut tasks = Tasks::new(2, 3, 0)?;
        let mut sequence = 0;
        let until = Instant::now();
        batch.push(a)?;
        assert!(batch.publish(message, &mut tasks, &mut sequence, until)?);
        let (id, _) = tasks.lane(a.lane()).next().ok_or(Fault::NotFound)?;
        tasks.mark_queued(id)?;
        for destination in [a, b, c] {
            batch.push(destination)?;
        }
        assert!(!batch.publish(message, &mut tasks, &mut sequence, until)?);
        assert_eq!(sequence, 1);
        assert!(tasks.lane(b.lane()).next().is_none());

        batch.clear();
        batch.push(a)?;
        batch.push(b)?;
        assert!(batch.publish(message, &mut tasks, &mut sequence, until)?);
        assert_eq!(sequence, 2);
        assert!(
            tasks
                .lane(a.lane())
                .next()
                .is_some_and(|(_, task)| task.queued && task.destination == a)
        );
        assert!(
            tasks
                .lane(b.lane())
                .next()
                .is_some_and(|(_, task)| task.sequence == 2 && task.destination == b)
        );
        assert!(batch.is_empty());
        Ok(())
    }
}
