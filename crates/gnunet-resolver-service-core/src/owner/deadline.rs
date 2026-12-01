//! Deadline retirement touches only the expired lookup and its resources.

use super::{
    LookupId, LookupSource, PairId, Resolver, Scratch, State, StoredEffect, StoredPayload,
    SystemPhase, UdpLookup, UdpPhase,
};
use gnunet_types::{Error, MonoInstant};

impl State<'_> {
    fn expire_due(&mut self, scope: PairId, now: MonoInstant) -> Result<usize, Error> {
        self.open()?;
        let Some(retirement) = self.lookups.reserve_due(now) else {
            return Ok(0);
        };
        let lookup = LookupId {
            scope,
            id: retirement.id(),
        };
        let source = retirement.active().source;
        let cancel = source
            .cancellation(lookup)
            .map(|id| self.cleanups.reserve([id], self.current.as_ref()))
            .transpose()?;
        let queued = matches!(
            source,
            LookupSource::Udp(UdpLookup {
                phase: UdpPhase::Queued,
                ..
            }) | LookupSource::System {
                phase: SystemPhase::Queued,
                ..
            }
        );
        let reply = self.effects.reserve_tail(queued.then_some(lookup))?;
        let held = self
            .current
            .as_ref()
            .map(|current| current.effect)
            .filter(|effect| effect.query_lookup() == Some(lookup));
        let packets = self.questions.reserve_releases([
            reply
                .removed()
                .as_ref()
                .and_then(StoredEffect::question_pin),
            held.as_ref().and_then(StoredEffect::question_pin),
        ])?;
        let names = self.cache.pool.reserve_releases(source.pins())?;

        names.publish();
        if let Some(packets) = packets {
            packets.publish();
        }
        let active = retirement.publish();
        if held.is_some() {
            self.current = None;
        }
        if let Some(cancel) = cancel {
            cancel.publish();
        }
        reply.publish(StoredEffect::Output {
            client: active.client,
            wire: active.wire,
            payload: StoredPayload::End,
        });
        Ok(1)
    }
}

impl<'a> Resolver<'a> {
    /// Execute the earliest due callback, returning one if a lookup retired.
    /// Equal deadlines are processed in lookup creation order. END is appended
    /// after surviving ordinary effects, and backend cancellation keeps priority.
    ///
    /// # Errors
    /// Returns `InvalidInput` for foreign scratch, `Closed` after shutdown,
    /// or an error if the required releases and effects cannot be reserved.
    /// On error the original lookup and queues remain unchanged.
    pub fn tick(&mut self, s: &mut Scratch<'a>, now: MonoInstant) -> Result<usize, Error> {
        self.check_scratch(s)?;
        self.state.expire_due(self.scope, now)
    }
}
