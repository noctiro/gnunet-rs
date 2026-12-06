//! Local TRANSPORT replacement; native endpoint/stream ownership is independent.
use super::advertisement::Publication;
use super::*;

impl<'id, 'pils, 'pool, 'slots, 'buf> Runtime<'id, 'pils, 'pool, 'slots, 'buf> {
    pub(super) fn discard_transport_publications(&mut self) {
        self.attached = false;
        self.register_queued = false;
        self.register_written = false;
        self.ready = false;
        self.rows.discard_publications();
        self.restored = false;
        for claim in &mut self.local_publications {
            claim.state = Publication::Pending;
        }
        for address in &mut self.advertisements {
            address.wire = 0;
            address.written = false;
        }
    }

    pub(super) fn transport_lost(
        &mut self,
        facts: TransportLoss,
        cause: Fault,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Fault> {
        if facts.next_generation != self.ipc.generation() {
            return Err(Protocol::Conflict.into());
        }
        self.discard_transport_publications();
        // Ipc already detached the physical source and retired every original
        // input/output tag. Native reliable-stream prefixes cannot be canceled
        // and then submitted again; keep that exact send until it really drains.
        let mut position = 0;
        while let Some(mut edit) = self.rows.edit(position) {
            position += 1;
            let row = &mut *edit.row;
            let link = row.link().and_then(|slot| self.links.get_mut(slot));
            capture_send(row, link.as_deref())?;
            if let Some(send) = &mut row.send
                && !send.orphaned
            {
                self.sends_retired += 1;
                observe(Event::SendRetired {
                    epoch: self.epoch,
                    queue: send.queue,
                    message_id: send.mid,
                    accepted: send.accepted,
                    total: send.total,
                    result_written: send.result_written,
                    result_bytes: send.result_bytes,
                    unknown: send.unknown,
                });
                send.orphaned = true;
            }
            // No native operation exists for an admitted-but-queued body.
            // Its failed MQ generation cannot authorize a later submission.
            if row.send.as_ref().is_some_and(Sending::queued) {
                row.send = None;
            }
            let incoming = edit.take_incoming();
            let row = &mut *edit.row;
            if let Some(incoming) = incoming {
                // This is local retirement of failed callback authority, not a
                // successful Received and not a message replay on the new MQ.
                link.ok_or(Protocol::Stale)?.release_frame(incoming.frame)?;
                self.incoming_lost += 1;
                row.input = None;
                row.request_application();
                observe(Event::IncomingRetired {
                    generation: facts.generation,
                    flow_id: incoming.id(),
                    written: incoming.written,
                });
            }
            if row.advertised {
                observe(Event::QueueRetired {
                    epoch: self.epoch,
                    queue: row.id(),
                });
            }
            row.advertised = false;
            row.queue_written = false;
            row.admission = AdmissionCredit::Available;
            if row.is_closing() {
                // Its old DOWN/SENT debt is retired with that physical MQ.
                // The original native driver must still actually finish.
                row.send = None;
                row.down = true;
                row.down_written = true;
            } else {
                row.down = false;
                row.down_written = true;
                edit.renew_queue()?;
            }
        }
        self.rows.reclaim();
        observe(Event::TransportLost { facts, cause });
        Ok(())
    }
    pub(super) fn addresses_restored(&self) -> Result<bool, Fault> {
        if let Some(observer) = &self.nat {
            let Some(nat) = observer.active() else {
                // A disconnected NAT has no current claims. Only withdrawals on
                // this TRANSPORT generation can delay its restoration.
                return Ok(self.advertisements.is_empty());
            };
            Ok(nat.notification()?.is_none()
                && self
                    .advertisements
                    .iter()
                    .all(|a| a.endpoint.is_none() || a.wire != 0 && a.written)
                // Every change is applied to this bounded cache before its
                // original NAT notification is released. With no pending
                // notification, matching counts plus the per-claim whole-write
                // facts cover the current population without a quadratic scan.
                && nat.addresses().count() == self.advertisements.len())
        } else {
            Ok(self
                .local_publications
                .iter()
                .all(|claim| claim.state == Publication::Written))
        }
    }
    pub(super) fn advertise_current(&mut self, utc: u64) -> Result<bool, Fault> {
        if !self.attached || !self.register_queued {
            return Ok(false);
        }
        // Process the original NAT notification before rebuilding its cache.
        // A pending removal must never be reannounced as a current claim.
        if let Some(observer) = &self.nat {
            let Some(nat) = observer.active() else {
                return Ok(false);
            };
            if nat.notification()?.is_some() {
                return Ok(false);
            }
            for offset in 0..self.advertisements.len() {
                let i = (self.advert_cursor + offset) % self.advertisements.len();
                let advert = &self.advertisements[i];
                let Some(endpoint) = advert.endpoint.filter(|_| advert.wire == 0) else {
                    continue;
                };
                let Some(wire) = self.queue_advertisement(endpoint, utc)? else {
                    return Ok(false);
                };
                self.advertisements[i].wire = wire;
                self.advertisements[i].written = false;
                self.advert_cursor = (i + 1) % self.advertisements.len();
                return Ok(true);
            }
            return Ok(false);
        }
        let local = self
            .local_publications
            .iter()
            .enumerate()
            .find_map(|(index, claim)| {
                (claim.state == Publication::Pending).then_some((index, claim.endpoint))
            });
        let Some((index, endpoint)) = local else {
            return Ok(false);
        };
        let Some(wire) = self.queue_advertisement(endpoint, utc)? else {
            return Ok(false);
        };
        self.local_publications
            .get_mut(index)
            .ok_or(Protocol::Stale)?
            .state = Publication::Queued(wire);
        Ok(true)
    }

    fn queue_advertisement(
        &mut self,
        endpoint: PortableEndpoint,
        utc: u64,
    ) -> Result<Option<u32>, Fault> {
        let socket = endpoint.address();
        let canonical = Address::new(self.links.profile(), socket)?.canonical()?;
        let address = canonical.as_bytes();
        if !self.ipc.room_for(Request::add_address_len(address)?) {
            return Ok(None);
        }
        let wire = self.next_address.checked_add(1).ok_or(Protocol::Overflow)?;
        self.ipc.enqueue(
            Request::AddAddress {
                id: wire,
                validity: self
                    .until
                    .saturating_sub(utc)
                    .min(micros(self.hard.saturating_duration_since(Instant::now()))?),
                network: self.scanner.classify(socket),
                address,
            },
            ipc::Role::Advert(wire),
            self.hard,
        )?;
        self.next_address = wire;
        Ok(Some(wire))
    }
}
