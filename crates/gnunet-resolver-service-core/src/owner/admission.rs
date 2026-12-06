//! Reserve a lookup, its first DNS question, and its effect before publication.

use super::{
    DNS_TIMEOUT, Evaluation, LookupId, LookupIntent, LookupName, LookupSource, Questions, ReplyTo,
    State, StoredEffect, StoredPayload, UdpLookup, UdpPhase,
    lookups::{Lookups, ReservedLookup},
    questions::ReservedQuestion,
    queue::{Effects, ReservedEffect},
};
use crate::{
    cache::{Cache, Recency},
    lookup::Expansion,
};
use gnunet_dns::{Idna, Type};
use gnunet_types::{Error, MonoInstant};

pub(super) fn first_question_kind(desired: u16) -> u16 {
    if desired == Type::ALL.0 {
        Type::A.0
    } else {
        desired
    }
}

struct ReservedDatagram<'a, 'storage> {
    lookup: ReservedLookup<'a, 'storage>,
    question: ReservedQuestion<'a>,
    intent: LookupIntent,
    dns_id: [u8; 2],
}

struct ReservedStart<'a, 'storage> {
    reply: ReplyTo,
    effect: ReservedEffect<'a>,
    datagram: Option<ReservedDatagram<'a, 'storage>>,
}

impl ReservedStart<'_, '_> {
    fn publish(self, name: impl FnOnce() -> LookupName) -> Option<LookupId> {
        let (effect, lookup) = if let Some(datagram) = self.datagram {
            let source = LookupSource::Udp(UdpLookup {
                name: name(),
                intent: datagram.intent,
                second: false,
                dns_id: datagram.dns_id,
                phase: UdpPhase::Queued,
            });
            let lookup = datagram
                .lookup
                .publish(self.reply.client, self.reply.wire, source);
            let question = datagram.question.publish();
            (StoredEffect::Query { lookup, question }, Some(lookup))
        } else {
            (self.reply.effect(StoredPayload::End), None)
        };
        self.effect.publish(effect);
        lookup
    }
}

struct Admission<'a, 'storage> {
    questions: &'a mut Questions<'storage>,
    lookups: &'a mut Lookups<'storage>,
    effects: &'a mut Effects<'storage>,
}

impl<'a, 'storage> Admission<'a, 'storage> {
    fn reserve<I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
        self,
        reply: ReplyTo,
        name: &[u8],
        intent: LookupIntent,
        p: &mut Evaluation<'_, I, R>,
    ) -> Result<ReservedStart<'a, 'storage>, Error> {
        let dns_id = State::draw(p.random)?;
        let kind = first_question_kind(intent.desired);
        let datagram = match self
            .questions
            .reserve(name, kind, dns_id, p.idna, &mut p.text)
        {
            Ok(question) => {
                let deadline =
                    MonoInstant(p.mono.0.checked_add(DNS_TIMEOUT).ok_or(Error::Overflow)?);
                let lookup = self.lookups.reserve(deadline)?;
                Some(ReservedDatagram {
                    lookup,
                    question,
                    intent,
                    dns_id,
                })
            }
            Err(error) if State::content(error) => None,
            Err(error) => return Err(error),
        };
        let effect = self.effects.reserve()?;
        Ok(ReservedStart {
            reply,
            effect,
            datagram,
        })
    }
}

impl<'storage> State<'storage> {
    fn admission(&mut self) -> (&mut Cache<'storage>, Admission<'_, 'storage>) {
        let admission = Admission {
            questions: &mut self.questions,
            lookups: &mut self.lookups,
            effects: &mut self.effects,
        };
        (&mut self.cache, admission)
    }

    pub(super) fn start<I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
        &mut self,
        reply: ReplyTo,
        name: LookupName,
        intent: LookupIntent,
        p: &mut Evaluation<'_, I, R>,
    ) -> Result<Option<LookupId>, Error> {
        let (cache, admission) = self.admission();
        let start = admission.reserve(reply, cache.pool.get(name.current())?, intent, p)?;
        let lookup = start.publish(|| name);
        if lookup.is_none() {
            name.release(&mut cache.pool)?;
        }
        Ok(lookup)
    }

    pub(super) fn start_uncached<I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
        &mut self,
        reply: ReplyTo,
        name: Expansion<&[u8]>,
        intent: LookupIntent,
        recency: [Recency; 2],
        p: &mut Evaluation<'_, I, R>,
    ) -> Result<Option<LookupId>, Error> {
        let (cache, admission) = self.admission();
        // The query encoder can reuse text scratch while reading the reserved name.
        let name = cache.reserve_query_name(name.bytes(p.text.work), recency)?;
        let start = admission.reserve(reply, name.bytes(), intent, p)?;
        let name = name.commit_recency()?;
        Ok(start.publish(|| LookupName::Original(name.publish())))
    }
}
