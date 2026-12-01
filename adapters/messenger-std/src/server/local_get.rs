//! Local GET replies selected by Core and admitted one original at a time.

use super::{
    ArchivedOriginal, Delivery, Destination, Error, OutputOriginal, Server, WrittenAction,
};
use crate::core::{
    self, Core, Hash, ServiceLocalHistory, ServiceLocalHistoryMatch, Source, wire::Response,
};
use gnunet_crypto::Entropy;
use gnunet_types::Error as Fault;
use std::collections::VecDeque;
use tokio::time::Instant;

#[cfg(test)]
mod tests;

#[derive(Default)]
struct Answers<'c> {
    first: Option<OutputOriginal<'c>>,
    rest: VecDeque<OutputOriginal<'c>>,
}

impl<'c> Answers<'c> {
    fn push(&mut self, original: OutputOriginal<'c>) -> Result<(), core::Error> {
        if self.first.is_none() {
            self.first = Some(original);
        } else {
            self.rest.try_reserve(1).map_err(|_| Fault::Capacity)?;
            self.rest.push_back(original);
        }
        Ok(())
    }
}

pub(super) struct Reply<'c> {
    source: Source<'c>,
    next: OutputOriginal<'c>,
    rest: VecDeque<OutputOriginal<'c>>,
    pub until: Instant,
}

impl<'c> Reply<'c> {
    pub(super) fn pins(&self, id: core::RetainedId<'c>) -> bool {
        std::iter::once(&self.next)
            .chain(&self.rest)
            .any(|original| original.resident() == Some(id))
    }
}

pub(super) fn while_live<T>(result: Result<Option<T>, core::Error>) -> Result<Option<T>, Error> {
    match result {
        Ok(value) => Ok(value),
        Err(core::Error::Protocol(Fault::StaleGeneration | Fault::NotFound | Fault::NotReady)) => {
            Ok(None)
        }
        Err(error) => Err(error.into()),
    }
}

pub(super) fn can_read<'c>(
    core: &Core<'c>,
    source: Source<'c>,
    hash: &Hash,
) -> Result<bool, Error> {
    Ok(while_live(core.service_may_read(source, hash).map(Some))?.unwrap_or(false))
}

impl<'c, 'slots, 'p, E: Entropy, const O: usize> Server<'c, 'slots, 'p, E, O> {
    pub(super) fn get(&mut self, row: usize, lease: usize, hash: Hash) -> Result<(), Error> {
        let app = self.apps[row].as_ref().ok_or(Fault::Stale)?;
        if app.history_reply.is_some() {
            return Err(Fault::WouldBlock.into());
        }
        let lease = app.rooms.get(lease).ok_or(Fault::Stale)?;
        if lease.phase.is_closing() {
            return Ok(());
        }
        let (room, source) = (lease.room, lease.source);
        let key = self.core.room_key(room)?;
        let history = self.history.as_ref().and_then(|history| history.room(key));
        let mut answers = Answers::default();
        match self.core.visit_service_local_history(
            source,
            &hash,
            history,
            &mut self.history_workspace,
            |selected| match selected {
                ServiceLocalHistoryMatch::Resident(original) => {
                    answers.push(OutputOriginal::Resident(original))
                }
                ServiceLocalHistoryMatch::Committed(hash) => {
                    let original = history
                        .and_then(|history| history.detached_original_location(&hash))
                        .ok_or(Fault::Conflict)?;
                    answers.push(OutputOriginal::Archived(ArchivedOriginal::new(
                        room, original,
                    )))
                }
            },
        )? {
            ServiceLocalHistory::NoSession => return Ok(()),
            ServiceLocalHistory::Missing => {
                let key = *self.core.room_key(room)?;
                return self.notice(
                    row,
                    Response::Missing {
                        key: &key,
                        hash: &hash,
                    },
                    WrittenAction::None,
                );
            }
            ServiceLocalHistory::Resolved => {}
        }
        if let Some(next) = answers.first {
            let until = self.until()?;
            self.apps[row].as_mut().ok_or(Fault::Stale)?.history_reply = Some(Reply {
                source,
                next,
                rest: answers.rest,
                until,
            });
        }
        Ok(())
    }

    pub(super) fn cancel_get(&mut self, row: usize, source: Source<'c>) {
        if let Some(app) = &mut self.apps[row]
            && app
                .history_reply
                .as_ref()
                .is_some_and(|reply| reply.source == source)
        {
            app.history_reply = None;
        }
        self.tasks
            .discard_where(|task| task.pending_requester() == Some(source));
    }

    pub(super) fn advance_get(&mut self, row: usize) -> Result<bool, Error> {
        let app = self.apps[row].as_ref().ok_or(Fault::Stale)?;
        let Some(reply) = app.history_reply.as_ref() else {
            return Ok(false);
        };
        let (original, source, until) = (reply.next, reply.source, reply.until);
        if !app
            .rooms
            .iter()
            .any(|lease| lease.source == source && !lease.phase.is_closing())
        {
            self.cancel_get(row, source);
            return Ok(true);
        }
        if Instant::now() >= until {
            return Ok(false);
        }
        let room = original.room();
        let retained = match original {
            OutputOriginal::Resident(id) => {
                while_live(self.core.retained_position(id).map(Some))?.is_some()
            }
            OutputOriginal::Archived(id) => {
                let key = self.core.room_key(room)?;
                self.history
                    .as_ref()
                    .and_then(|history| history.room(key))
                    .and_then(|history| id.location(history))
                    .is_some()
            }
        };
        if retained {
            self.fanout.clear();
            if self.limits.local_request {
                for (row, client) in self.apps.iter().enumerate() {
                    let Some(client) = client else { continue };
                    if let Some(lease) = client
                        .rooms
                        .iter()
                        .find(|lease| lease.room == room && !lease.phase.is_closing())
                    {
                        self.fanout.push(Destination::App {
                            row,
                            source: lease.source,
                        })?;
                    }
                }
            } else {
                self.fanout.push(Destination::App { row, source })?;
            }
            if !self.fanout.publish(
                Delivery::Get {
                    original,
                    requester: source,
                },
                &mut self.tasks,
                &mut self.next_sequence,
                until,
            )? {
                return Ok(false);
            }
        }
        let pending = &mut self.apps[row].as_mut().ok_or(Fault::Stale)?.history_reply;
        let reply = pending.as_mut().ok_or(Fault::Stale)?;
        if let Some(next) = reply.rest.pop_front() {
            reply.next = next;
        } else {
            *pending = None;
        }
        Ok(true)
    }
}
