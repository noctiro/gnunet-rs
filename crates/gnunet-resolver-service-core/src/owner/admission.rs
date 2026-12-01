//! Reserve a lookup, its first DNS question, and its effect before publication.

use super::{
    ClientId, DNS_TIMEOUT, Evaluation, LookupId, LookupName, LookupSource, Questions, State,
    StoredEffect, StoredPayload, UdpLookup, UdpPhase,
    lookups::{Lookups, ReservedLookup},
    questions::ReservedQuestion,
    queue::{Effects, ReservedEffect},
};
use crate::cache::Cache;
use gnunet_client::resolver::WireId;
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
    desired: u16,
    dns_id: [u8; 2],
}

struct ReservedStart<'a, 'storage> {
    client: ClientId,
    wire: WireId,
    effect: ReservedEffect<'a>,
    datagram: Option<ReservedDatagram<'a, 'storage>>,
}

impl ReservedStart<'_, '_> {
    fn publish(self, name: impl FnOnce() -> LookupName) -> Option<LookupId> {
        let (effect, lookup) = if let Some(datagram) = self.datagram {
            let source = LookupSource::Udp(UdpLookup {
                name: name(),
                desired: datagram.desired,
                second: false,
                dns_id: datagram.dns_id,
                phase: UdpPhase::Queued,
            });
            let lookup = datagram.lookup.publish(self.client, self.wire, source);
            let question = datagram.question.publish();
            (StoredEffect::Query { lookup, question }, Some(lookup))
        } else {
            (
                StoredEffect::Output {
                    client: self.client,
                    wire: self.wire,
                    payload: StoredPayload::End,
                },
                None,
            )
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
        client: ClientId,
        wire: WireId,
        name: &[u8],
        desired: u16,
        p: &mut Evaluation<'_, I, R>,
    ) -> Result<ReservedStart<'a, 'storage>, Error> {
        let dns_id = State::draw(p.random)?;
        let kind = first_question_kind(desired);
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
                    desired,
                    dns_id,
                })
            }
            Err(error) if State::content(error) => None,
            Err(error) => return Err(error),
        };
        let effect = self.effects.reserve()?;
        Ok(ReservedStart {
            client,
            wire,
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
        client: ClientId,
        wire: WireId,
        name: LookupName,
        desired: u16,
        p: &mut Evaluation<'_, I, R>,
    ) -> Result<Option<LookupId>, Error> {
        let (cache, admission) = self.admission();
        let start = admission.reserve(client, wire, cache.pool.get(name.current())?, desired, p)?;
        let lookup = start.publish(|| name);
        if lookup.is_none() {
            name.release(&mut cache.pool)?;
        }
        Ok(lookup)
    }

    pub(super) fn start_uncached<I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
        &mut self,
        client: ClientId,
        wire: WireId,
        name_len: usize,
        desired: u16,
        p: &mut Evaluation<'_, I, R>,
    ) -> Result<Option<LookupId>, Error> {
        let (cache, admission) = self.admission();
        // The query encoder can reuse text scratch while reading the reserved name.
        let name = cache.reserve_text(&p.text.work[..name_len])?;
        let start = admission.reserve(client, wire, name.bytes(), desired, p)?;
        Ok(start.publish(|| LookupName::Original(name.publish())))
    }
}
