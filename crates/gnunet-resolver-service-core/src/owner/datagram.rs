//! Commit a matched DNS exchange to the cache and its original lookup.

use super::{
    ClientId, Disposition, DnsOwner, Evaluation, LookupId, LookupSource, Resolver, Scratch, State,
    StoredEffect, UdpLookup, UdpPhase, cache_reply::Replies,
};
use crate::cache::{PacketAdmission, PacketLookup};
use gnunet_client::resolver::WireId;
use gnunet_dns::{Idna, Packet, Type};
use gnunet_types::Error;

struct Datagram {
    lookup: LookupId,
    client: ClientId,
    wire: WireId,
    udp: UdpLookup,
    owner: DnsOwner,
}

impl Datagram {
    fn admission(&self) -> PacketAdmission {
        match self.owner {
            DnsOwner::Stub(_) => PacketAdmission::Stub,
            DnsOwner::Native(_) => PacketAdmission::Native,
        }
    }

    fn owes_aaaa(&self) -> bool {
        // An empty A response still owes the original AAAA phase.
        self.udp.desired == Type::ALL.0 && !self.udp.second
    }

    fn aaaa(&self, dns_id: [u8; 2]) -> LookupSource {
        LookupSource::Udp(UdpLookup {
            second: true,
            dns_id,
            phase: UdpPhase::Queued,
            ..self.udp
        })
    }
}

impl State<'_> {
    fn try_publish_packet<I: Idna, R: FnMut(u32) -> Result<u32, Error>>(
        &mut self,
        datagram: &Datagram,
        packet: Packet<'_, '_>,
        p: &mut Evaluation<'_, I, R>,
    ) -> Result<Option<Disposition>, Error> {
        let lookup = datagram.lookup;
        let names = datagram.udp.name;
        let query = PacketLookup {
            name: names.current(),
            desired: datagram.udp.desired,
            now: p.utc,
        };
        let Some(delta) =
            self.cache
                .prepare_packet(packet, datagram.admission(), query, p.idna, p.text.work)?
        else {
            return Ok(None);
        };
        let cancellation = datagram.owner.cancellation(lookup);
        if datagram.owes_aaaa() {
            let dns_id = Self::draw(p.random)?;
            match self
                .questions
                .reserve(delta.name()?, Type::AAAA.0, dns_id, p.idna, &mut p.text)
            {
                Ok(question) => {
                    let cancel = self
                        .cleanups
                        .reserve([cancellation], self.current.as_ref())?;
                    let start = self.effects.reserve()?;
                    let source = self.lookups.source_mut(lookup.id)?;
                    delta.continue_query()?;
                    let question = question.publish();
                    *source = datagram.aaaa(dns_id);
                    cancel.publish();
                    start.publish(StoredEffect::Query { lookup, question });
                    return Ok(Some(Disposition::AwaitingAaaa));
                }
                Err(e) if Self::content(e) => {}
                Err(e) => return Err(e),
            }
        }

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
        let mut replies = Replies::new(&mut self.effects, datagram.client, datagram.wire);
        delta.rows(|row, pool| replies.row(row, pool))?;
        replies.end()?;
        delta.complete(replies.pins(), names.pins())?;

        retirement.publish();
        if let Some(packet) = packet {
            packet.publish();
            self.current = None;
        }
        cancel.publish();
        replies.publish();
        Ok(Some(Disposition::Completed))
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
        let datagram = Datagram {
            lookup,
            client: active.client,
            wire: active.wire,
            udp,
            owner,
        };
        if let Some(disposition) = self.state.try_publish_packet(&datagram, packet, p)? {
            return Ok(disposition);
        }
        self.stage_matching(scratch, |state, scope, limits| {
            let name = udp.name.current();
            state
                .cache
                .insert_packet(name, packet, datagram.admission(), p.idna, p.text.work)?;
            if datagram.owes_aaaa() {
                let dns_id = State::draw(p.random)?;
                match state.questions.reserve(
                    state.cache.pool.get(name)?,
                    Type::AAAA.0,
                    dns_id,
                    p.idna,
                    &mut p.text,
                ) {
                    Ok(question) => {
                        let cancel = state
                            .cleanups
                            .reserve([owner.cancellation(lookup)], state.current.as_ref())?;
                        let start = state.effects.reserve()?;
                        let source = state.lookups.source_mut(lookup.id)?;
                        let question = question.publish();
                        *source = datagram.aaaa(dns_id);
                        cancel.publish();
                        start.publish(StoredEffect::Query { lookup, question });
                        return Ok(Disposition::AwaitingAaaa);
                    }
                    Err(e) if State::content(e) => {}
                    Err(e) => return Err(e),
                }
            }
            let active = state.retire(scope, lookup)?;
            state.complete_cache(scope, active, udp, p, limits)?;
            Ok(Disposition::Completed)
        })
    }
}
