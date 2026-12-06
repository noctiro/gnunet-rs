//! Commit a matched DNS exchange to the cache and its original lookup.

use super::{
    Disposition, DnsOwner, Evaluation, LookupId, LookupSource, Questions, ReplyTo, Resolver,
    Scratch, State, StoredEffect, UdpLookup, UdpPhase, cache_reply::Replies,
    questions::ReservedQuestion,
};
use crate::cache::{Cache, PacketAdmission, PacketFinish};
use gnunet_dns::{Idna, Packet, Type};
use gnunet_types::Error;

struct Datagram {
    lookup: LookupId,
    reply: ReplyTo,
    udp: UdpLookup,
    owner: DnsOwner,
    needs_aaaa: bool,
}

enum Publication {
    Committed(Disposition),
    ReclaimBeforeInsert,
    LookupStagedCache,
}

struct NextQuestion<'a> {
    question: ReservedQuestion<'a>,
    source: LookupSource,
}

impl Datagram {
    fn admission(&self) -> PacketAdmission {
        match self.owner {
            DnsOwner::Stub(_) => PacketAdmission::Stub,
            DnsOwner::Native(_) => PacketAdmission::Native,
        }
    }

    fn next_question<'a, I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
        &self,
        questions: &'a mut Questions<'_>,
        name: &[u8],
        p: &mut Evaluation<'_, I, R>,
    ) -> Result<Option<NextQuestion<'a>>, Error> {
        if !self.needs_aaaa {
            return Ok(None);
        }
        let dns_id = State::draw(p.random)?;
        match questions.reserve(name, Type::AAAA.0, dns_id, p.idna, &mut p.text) {
            Ok(question) => Ok(Some(NextQuestion {
                question,
                source: LookupSource::Udp(UdpLookup {
                    second: true,
                    dns_id,
                    phase: UdpPhase::Queued,
                    ..self.udp
                }),
            })),
            // The response can still answer from cache if packing AAAA fails
            // due to the name. Resource and capability errors are retryable.
            Err(e) if State::content(e) => Ok(None),
            Err(e) => Err(e),
        }
    }
}

impl<'storage> State<'storage> {
    fn try_publish_packet<I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
        &mut self,
        staging: &mut Cache<'storage>,
        datagram: &Datagram,
        packet: Packet<'_, '_>,
        p: &mut Evaluation<'_, I, R>,
    ) -> Result<Publication, Error> {
        let lookup = datagram.lookup;
        let names = datagram.udp.name;
        let Some(delta) = self.cache.prepare_packet(
            packet,
            datagram.admission(),
            names.current(),
            p.idna,
            p.text.work,
        )?
        else {
            return Ok(Publication::ReclaimBeforeInsert);
        };
        let cancellation = datagram.owner.cancellation(lookup);
        if let Some(next) = datagram.next_question(&mut self.questions, delta.name()?, p)? {
            let cancel = self
                .cleanups
                .reserve([cancellation], self.current.as_ref())?;
            let start = self.effects.reserve()?;
            let source = self.lookups.source_mut(lookup.id)?;
            delta.publish_insert()?;
            *source = next.source;
            cancel.publish();
            start.publish(StoredEffect::Query {
                lookup,
                question: next.question.publish(),
            });
            return Ok(Publication::Committed(Disposition::AwaitingAaaa));
        }

        let reply = match delta.finish(datagram.udp.intent.desired, p.utc)? {
            PacketFinish::Reply(reply) => reply,
            PacketFinish::Lookup(delta) => {
                delta.stage(staging)?;
                return Ok(Publication::LookupStagedCache);
            }
        };
        let cancel = self
            .cleanups
            .reserve([cancellation], self.current.as_ref())?;
        let retirement = self.lookups.reserve_retirement(lookup.id)?;
        // This phase was admitted. Its start can only be held, never pending.
        let held = self
            .current
            .as_ref()
            .filter(|current| current.effect.query_lookup() == Some(lookup))
            .and_then(|current| current.effect.question_pin());
        let packet = self.questions.reserve_releases([held, None])?;
        let mut replies = Replies::new(&mut self.effects, datagram.reply);
        reply.rows(|row, pool| replies.row(row, pool))?;
        replies.end()?;
        reply.complete(replies.pins(), names.pins())?;

        retirement.publish();
        if let Some(packet) = packet {
            packet.publish();
            self.current = None;
        }
        cancel.publish();
        replies.publish();
        Ok(Publication::Committed(Disposition::Completed))
    }
}

impl<'a> Resolver<'a> {
    pub(super) fn network_result<I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
        &mut self,
        scratch: &mut Scratch<'a>,
        lookup: LookupId,
        owner: DnsOwner,
        packet: Packet<'_, '_>,
        p: &mut Evaluation<'_, I, R>,
    ) -> Result<Disposition, Error> {
        self.check_scratch(scratch)?;
        let (active, udp) = self.state.authority(self.scope, lookup, owner)?;
        if packet.id != udp.dns_id {
            return Ok(Disposition::Ignored);
        }
        // C completes an empty reply from cache before considering AAAA.
        let has_records = !(packet.answers.is_empty()
            && packet.authority.is_empty()
            && packet.additional.is_empty());
        let datagram = Datagram {
            lookup,
            reply: ReplyTo {
                client: active.client,
                wire: active.wire,
            },
            udp,
            owner,
            needs_aaaa: has_records && udp.intent.desired == Type::ALL.0 && !udp.second,
        };
        match self
            .state
            .try_publish_packet(&mut scratch.state.cache, &datagram, packet, p)?
        {
            Publication::Committed(disposition) => Ok(disposition),
            Publication::LookupStagedCache => {
                let state = &mut scratch.state;
                state.copy_exchange_state_from(&self.state)?;
                state.retire(self.scope, lookup)?;
                state.complete_cache(self.scope, datagram.reply, udp, p)?;
                core::mem::swap(&mut self.state, state);
                Ok(Disposition::Completed)
            }
            Publication::ReclaimBeforeInsert => self.stage_matching(scratch, |state, scope, _| {
                let name = udp.name.current();
                state.cache.insert_packet(
                    name,
                    packet,
                    datagram.admission(),
                    p.idna,
                    p.text.work,
                )?;
                if let Some(next) =
                    datagram.next_question(&mut state.questions, state.cache.pool.get(name)?, p)?
                {
                    let cancel = state
                        .cleanups
                        .reserve([owner.cancellation(lookup)], state.current.as_ref())?;
                    let start = state.effects.reserve()?;
                    let source = state.lookups.source_mut(lookup.id)?;
                    *source = next.source;
                    cancel.publish();
                    start.publish(StoredEffect::Query {
                        lookup,
                        question: next.question.publish(),
                    });
                    return Ok(Disposition::AwaitingAaaa);
                }
                state.retire(scope, lookup)?;
                state.complete_cache(scope, datagram.reply, udp, p)?;
                Ok(Disposition::Completed)
            }),
        }
    }
}
