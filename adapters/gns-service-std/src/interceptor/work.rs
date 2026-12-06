//! Run only callbacks whose next action is available.

use super::{
    Action, Decision, Error, Event, Interceptor,
    callbacks::{Delivery, Lane, State},
    dns,
};
use crate::{Manager, RefreshProvider};
use gnunet_gns::{Lookup, Policy, RecordType};
use gnunet_types::{AbsoluteTime, Error as Fault};

impl Decision {
    fn wire(&self) -> (dns::ipc::Decision<'_>, Action) {
        match self {
            Self::Forward => (dns::ipc::Decision::Forward, Action::Forward),
            Self::Drop => (dns::ipc::Decision::Drop, Action::Drop),
            Self::Answer(reply) => (
                dns::ipc::Decision::Answer(&reply.bytes),
                Action::Answer {
                    rcode: reply.rcode,
                    truncated: reply.truncated,
                    omitted: reply.omitted,
                },
            ),
        }
    }
}

impl<'d, 'q> Interceptor<'d, 'q> {
    fn cleanups<P: RefreshProvider>(
        &mut self,
        manager: &mut Manager<'q, P>,
    ) -> Result<Option<Event<'d>>, Error> {
        while let Some(slot) = self.callbacks.next(Lane::Cleanup) {
            let token = self.callbacks.get(slot).token;
            if let Some(error) = self.callbacks.cancel_error(slot) {
                return Ok(Some(Event::Failed {
                    request: Some(token),
                    error: Error::Protocol(error),
                }));
            }
            if let Some(token) = self
                .callbacks
                .retirement(slot, |query| Ok(manager.take_result(query)?.is_some()))?
            {
                return Ok(Some(Event::Retired(token)));
            }
        }
        Ok(None)
    }

    fn starts<P: RefreshProvider>(
        &mut self,
        manager: &mut Manager<'q, P>,
        now: AbsoluteTime,
    ) -> Result<Option<Event<'d>>, Error> {
        if !self.callbacks.has_starts() || !manager.accepts_query() {
            return Ok(None);
        }
        while let Some(slot) = self.callbacks.next(Lane::Start) {
            let row = self.callbacks.get(slot);
            let bounds = row.bounds;
            let token = row.token;
            if bounds.expired(now) {
                self.callbacks
                    .end(slot, Delivery::Expired, |query| manager.cancel(query));
                continue;
            }
            let result = self.callbacks.start(slot, |route, question, bounds| {
                let record_type = if question.kind() == 255 {
                    RecordType::ANY
                } else {
                    RecordType::new(u32::from(question.kind()))
                };
                manager.lookup(
                    Lookup {
                        zone: route.zone,
                        name: &route.name,
                        record_type,
                        policy: Policy::CacheThenRemote,
                        recursion_limit: 256,
                    },
                    bounds,
                    now,
                )
            });
            return match result {
                Ok(()) => Ok(Some(Event::Lookup(token))),
                Err(Fault::WouldBlock) => {
                    self.callbacks.reschedule(slot);
                    Ok(None)
                }
                Err(error) => {
                    self.callbacks.reply(slot, Decision::Drop);
                    Ok(Some(Event::Failed {
                        request: Some(token),
                        error: Error::Protocol(error),
                    }))
                }
            };
        }
        Ok(None)
    }

    fn replies<P: RefreshProvider>(
        &mut self,
        manager: &mut Manager<'q, P>,
        now: AbsoluteTime,
    ) -> Result<Option<Event<'d>>, Error> {
        while let Some(slot) = self.callbacks.next(Lane::Reply) {
            let row = self.callbacks.get(slot);
            let token = row.token;
            if row.bounds.expired(now) {
                self.callbacks
                    .end(slot, Delivery::Expired, |query| manager.cancel(query));
                continue;
            }
            if let State::Resolving { query, question } = &row.state {
                let result = manager.take_result(query.id())?.ok_or(Fault::NotReady)?;
                match question.reply(&result, now.as_micros(), self.limits.packet()) {
                    Ok(answer) => self.callbacks.reply(slot, Decision::Answer(answer)),
                    Err(error) => {
                        self.callbacks.reply(slot, Decision::Drop);
                        return Ok(Some(Event::Failed {
                            request: Some(token),
                            error: Error::Response(error),
                        }));
                    }
                }
            }
            let decision = match &self.callbacks.get(slot).state {
                State::Reply(decision) => decision,
                State::Ending {
                    delivery: Delivery::Drop,
                    ..
                } => &Decision::Drop,
                _ => return Err(Fault::Conflict.into()),
            };
            let (wire, action) = decision.wire();
            match self.client.reply(token, wire) {
                Ok(()) => {
                    self.callbacks
                        .end(slot, Delivery::Queued, |query| manager.cancel(query));
                    return Ok(Some(Event::Admitted {
                        request: token,
                        action,
                    }));
                }
                Err(dns::Error::Protocol(Fault::Capacity | Fault::WouldBlock)) => {
                    self.callbacks.block_output(slot);
                }
                Err(dns::Error::Protocol(Fault::Deadline)) => {
                    // The client rechecks both clocks at admission and owns
                    // the original expiry/drop even if this sample was older.
                    self.callbacks
                        .end(slot, Delivery::Expired, |query| manager.cancel(query));
                }
                Err(error) => return Err(Error::Source(error)),
            }
        }
        Ok(None)
    }

    pub(super) fn work<P: RefreshProvider>(
        &mut self,
        manager: &mut Manager<'q, P>,
        now: Option<AbsoluteTime>,
    ) -> Result<Option<Event<'d>>, Error> {
        if let Some(event) = self.cleanups(manager)? {
            return Ok(Some(event));
        }
        let Some(now) = now else {
            return Ok(None);
        };
        self.start_first = !self.start_first;
        if self.start_first
            && let Some(event) = self.starts(manager, now)?
        {
            return Ok(Some(event));
        }
        if let Some(event) = self.replies(manager, now)? {
            return Ok(Some(event));
        }
        // A ready query can expire before projection. Retire that result even
        // if it will not get another readiness notification.
        if let Some(event) = self.cleanups(manager)? {
            return Ok(Some(event));
        }
        // Reply projection can release the query slot even if output is blocked.
        self.starts(manager, now)
    }
}
