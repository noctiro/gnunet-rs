//! Original immutable output, actual source loss, and independent retirement debt.
use super::*;

impl<'id, 'store, 'bytes> Engine<'id, 'store, 'bytes> {
    /// Prepare the oldest original buffered peer packet for this actual source.
    /// One prepared/native attempt per flow preserves TCP start/data ordering.
    pub fn prepare_peer(&mut self, peer: Peer<'id>) -> Result<Option<Prepared<'_, 'id>>, Error> {
        let r = self.peer_ref(peer)?;
        let f = self.store.flows.get(r.row).ok_or(Error::StaleGeneration)?;
        if f.peer_ended || f.phase != Phase::Ready {
            return Err(Error::Closed);
        }
        if f.pending.is_some() {
            return Ok(None);
        }
        let source = f.peer.bound().ok_or(Error::NotReady)?;
        let Some(row) = f.packets.first_peer() else {
            return Ok(None);
        };
        let packet = self
            .store
            .packets
            .state(row)
            .ok_or(Error::StaleGeneration)?;
        let PacketKind::Peer(frame) = packet.kind else {
            return Err(Error::Conflict);
        };
        let serial = packet.serial;
        let attempt = self.serial()?;
        match frame {
            PeerFrame::Unbound { wire_family } => {
                if let Some(family) = wire_family {
                    // Finish the AF word once before issuing the first immutable effect.
                    let word = self
                        .store
                        .packets
                        .bytes_mut(row)
                        .and_then(|bytes| bytes.get_mut(4..8))
                        .ok_or(Error::Conflict)?;
                    word.copy_from_slice(&source.transmit_af.value(family).to_be_bytes());
                }
            }
            PeerFrame::Bound { serial } if serial != peer.serial => {
                return Err(Error::StaleGeneration);
            }
            PeerFrame::Bound { .. } => {}
        }
        let reference = Reference { row, serial };
        self.store
            .edit_packet(reference, |packet| {
                packet.kind = PacketKind::Peer(PeerFrame::Bound {
                    serial: peer.serial,
                });
                packet.status = Outcome::Prepared;
                packet.attempt = Some(attempt);
            })?
            .pending = Some(reference);
        let effect = Effect {
            origin: Origin::Packet(reference),
            destination: Destination::Peer(peer),
            serial: attempt,
        };
        let bytes = self
            .store
            .packets
            .bytes(row)
            .ok_or(Error::StaleGeneration)?;
        Ok(Some(Prepared { effect, bytes }))
    }
    /// Prepare one original raw TUN packet. Semantic peer receive_done remains
    /// unavailable until this complete packet actually writes on the original TUN.
    pub fn prepare_tun(&mut self, tun: Tun<'id>) -> Result<Option<PreparedTun<'_, 'id>>, Error> {
        self.tun_ref(tun, true)?;
        if self.current_tun()? != tun {
            return Err(Error::StaleGeneration);
        }
        let Some((row, state)) = self.store.packets.first_tun() else {
            return Ok(None);
        };
        if !matches!(state.kind, PacketKind::Tun { tun: serial, .. } if serial == tun.serial) {
            return Err(Error::StaleGeneration);
        }
        let serial = state.serial;
        let owner = state.flow();
        let f = self
            .store
            .flows
            .get(owner.row)
            .ok_or(Error::StaleGeneration)?;
        if f.serial != owner.serial || f.phase != Phase::Ready {
            return Err(Error::Closed);
        }
        let flow = self.flow(owner);
        let attempt = self.serial()?;
        let reference = Reference { row, serial };
        self.store.edit_packet(reference, |packet| {
            packet.status = Outcome::Prepared;
            packet.attempt = Some(attempt);
        })?;
        let effect = Effect {
            origin: Origin::Packet(reference),
            destination: Destination::Tun(tun),
            serial: attempt,
        };
        let bytes = self
            .store
            .packets
            .bytes(row)
            .ok_or(Error::StaleGeneration)?;
        Ok(Some(PreparedTun {
            flow,
            effect,
            bytes,
        }))
    }
    fn effect_state(&self, effect: &Effect<'id>) -> Result<Outcome, Error> {
        match effect.origin {
            Origin::Request(r) => {
                let s = self.store.requests.request(r)?;
                if s.attempt != Some(effect.serial)
                    || effect.destination != Destination::Client(Client(self.handle(s.client)))
                {
                    return Err(Error::StaleGeneration);
                }
                Ok(s.status)
            }
            Origin::Packet(r) => {
                let p = self
                    .store
                    .packets
                    .state(r.row)
                    .filter(|state| state.serial == r.serial)
                    .ok_or(Error::StaleGeneration)?;
                if p.attempt != Some(effect.serial) {
                    return Err(Error::StaleGeneration);
                }
                match (p.kind, effect.destination) {
                    (PacketKind::Peer(PeerFrame::Bound { serial }), Destination::Peer(peer)) => {
                        if peer.flow != self.flow(p.flow()) || serial != peer.serial {
                            return Err(Error::StaleGeneration);
                        }
                    }
                    (PacketKind::Tun { tun, .. }, Destination::Tun(source)) => {
                        if source.serial != tun || !ptr::eq(source.domain, self.domain) {
                            return Err(Error::StaleGeneration);
                        }
                    }
                    _ => return Err(Error::StaleGeneration),
                }
                Ok(p.status)
            }
        }
    }
    // The caller validates the attempt and transition before editing either table.
    fn set_effect_state(&mut self, origin: Origin, status: Outcome) -> Result<(), Error> {
        match origin {
            Origin::Request(r) => self.store.set_request_status(r, status)?,
            Origin::Packet(r) => {
                let flow = self.store.edit_packet(r, |packet| {
                    packet.status = status;
                    if matches!(status, Outcome::Buffered | Outcome::Canceled) {
                        packet.attempt = None;
                    }
                })?;
                if (status.terminal() || status == Outcome::Buffered) && flow.pending == Some(r) {
                    flow.pending = None;
                }
            }
        }
        Ok(())
    }
    fn destination_live(&self, d: Destination<'id>) -> Result<(), Error> {
        match d {
            Destination::Client(c) => {
                self.client_ref(c)?;
            }
            Destination::Tun(t) => {
                self.tun_ref(t, true)?;
            }
            Destination::Peer(p) => {
                self.peer_ref(p)?;
            }
        }
        Ok(())
    }
    /// Preflight actual new queue admission. Local cancellation revokes only new
    /// admissions; already queued immutable original writes may still settle.
    pub fn can_queue(&self, effect: Effect<'id>) -> Result<(), Error> {
        if self.effect_state(&effect)? != Outcome::Prepared {
            return Err(Error::Conflict);
        }
        self.destination_live(effect.destination)?;
        match effect.origin {
            Origin::Request(r) => {
                if self.store.requests.request(r)?.canceled {
                    return Err(Error::Closed);
                }
            }
            Origin::Packet(r) => {
                let p = self
                    .store
                    .packets
                    .state(r.row)
                    .ok_or(Error::StaleGeneration)?;
                let owner = p.flow();
                let f = self
                    .store
                    .flows
                    .get(owner.row)
                    .ok_or(Error::StaleGeneration)?;
                if f.serial != owner.serial || f.phase != Phase::Ready {
                    return Err(Error::Closed);
                }
                if f.peer_ended && matches!(effect.destination, Destination::Peer(_)) {
                    return Err(Error::Closed);
                }
                if matches!(effect.destination, Destination::Tun(_)) {
                    self.current_tun()?;
                }
            }
        }
        Ok(())
    }
    /// Original final immutable frame actually admitted by its real native port.
    pub fn queued(&mut self, effect: Effect<'id>) -> Result<(), Error> {
        self.can_queue(effect)?;
        self.set_effect_state(effect.origin, Outcome::Queued)
    }
    /// Real positive write on the original physical destination, never enqueue.
    pub fn exposed(&mut self, effect: Effect<'id>) -> Result<(), Error> {
        let s = self.effect_state(&effect)?;
        if !matches!(s, Outcome::Queued | Outcome::Exposed) {
            return Err(Error::StaleGeneration);
        }
        self.destination_live(effect.destination)?;
        self.set_effect_state(effect.origin, Outcome::Exposed)
    }
    /// Whole original packet/frame actually wrote. TUN short writes must become
    /// real loss/unknown outcome; a partial packet is never a success or replay.
    pub fn written(&mut self, effect: Effect<'id>) -> Result<(), Error> {
        if self.effect_state(&effect)? != Outcome::Exposed {
            return Err(Error::StaleGeneration);
        }
        self.destination_live(effect.destination)?;
        self.set_effect_state(effect.origin, Outcome::Written)
    }
    /// Actual port refused before any native queue admission. Reuse retains the
    /// exact immutable original bytes and mints a new attempt id, never a replay
    /// of exposed application data. A canceled waiting future is insufficient.
    pub fn reject_prepared(&mut self, effect: Effect<'id>) -> Result<(), Error> {
        if self.effect_state(&effect)? != Outcome::Prepared {
            return Err(Error::WouldBlock);
        }
        let canceled = match effect.origin {
            Origin::Request(r) => self.store.requests.request(r)?.canceled,
            Origin::Packet(r) => {
                let p = self
                    .store
                    .packets
                    .state(r.row)
                    .ok_or(Error::StaleGeneration)?;
                let owner = p.flow();
                self.store.flows.get(owner.row).is_none_or(|f| {
                    f.serial != owner.serial
                        || f.phase == Phase::Closing
                        || (f.peer_ended && matches!(p.kind, PacketKind::Peer(_)))
                })
            }
        };
        self.set_effect_state(
            effect.origin,
            if canceled {
                Outcome::Canceled
            } else {
                Outcome::Buffered
            },
        )
    }
    /// Original queued frame actually settled conclusively with zero exposure.
    /// This never calls written; packet-flow failure closes the source before any
    /// following TCP DATA could bypass a missing original start/packet.
    pub fn unsent(&mut self, effect: Effect<'id>, reason: Error) -> Result<(), Error> {
        let s = self.effect_state(&effect)?;
        if !matches!(s, Outcome::Queued | Outcome::Prepared) {
            return Err(Error::WouldBlock);
        }
        self.set_effect_state(effect.origin, Outcome::Unsent)?;
        if let Origin::Packet(r) = effect.origin {
            let p = self
                .store
                .packets
                .state(r.row)
                .ok_or(Error::StaleGeneration)?;
            self.close_flow(self.flow(p.flow()), reason)?;
        }
        Ok(())
    }
    /// Actual semantic processing permission after the complete original raw TUN
    /// packet wrote. This grants no proof that the native CADET ACK itself wrote.
    pub fn receive_done(&mut self, delivery: Delivery<'id>) -> Result<(), Error> {
        let f = self.peer_ref(delivery.peer)?;
        let b = self.buffer_ref(delivery.buffer)?;
        let flow = self.store.flows.get(f.row).ok_or(Error::StaleGeneration)?;
        let p = self
            .store
            .packets
            .state(b.row)
            .ok_or(Error::StaleGeneration)?;
        if flow.receive != Some((delivery.serial, b))
            || p.flow() != f
            || p.status != Outcome::Written
        {
            return Err(Error::NotReady);
        }
        match p.kind {
            PacketKind::Tun {
                delivery: serial,
                credited: false,
                ..
            } if serial == delivery.serial => {}
            _ => return Err(Error::StaleGeneration),
        }
        self.store
            .edit_packet(b, |packet| {
                if let PacketKind::Tun { credited, .. } = &mut packet.kind {
                    *credited = true;
                }
            })?
            .receive = None;
        Ok(())
    }
    /// The exact original CADET channel has ended. Stop new peer-facing work,
    /// retaining its source only for already received input and original native
    /// receipts. The caller must not admit more input and must eventually call
    /// `peer_lost` after that input drains or its original deadline/cancel wins.
    /// This does not acknowledge reception, close the TUN or grant a new source.
    pub fn peer_ended(&mut self, flow: Flow<'id>) -> Result<(), Error> {
        let r = self.flow_ref(flow)?;
        self.store
            .flows
            .get_mut(r.row)
            .ok_or(Error::StaleGeneration)?
            .peer_ended = true;
        self.store.cancel_peer_packets(r)
    }
    /// Revoke only new work; actual original discovery/open/source/packet debt is
    /// retained. No callback cancellation is mistaken for physical quiescence.
    pub fn close_flow(&mut self, flow: Flow<'id>, reason: Error) -> Result<(), Error> {
        let r = self.flow_ref(flow)?;
        let f = self
            .store
            .flows
            .get_mut(r.row)
            .ok_or(Error::StaleGeneration)?;
        let first_close = f.phase != Phase::Closing;
        f.phase = Phase::Closing;
        if f.failure.is_none() {
            f.failure = Some(reason)
        }
        if let Some(w) = f.discovery.as_mut() {
            w.revoked = true
        }
        if let Some(w) = f.open.as_mut() {
            w.revoked = true
        }
        let receive = f.receive;
        if first_close {
            self.closures.push(&mut self.store.flows, r.row)?;
        }
        self.store.cancel_peer_packets(r)?;
        if let Some((_, packet)) = receive {
            self.store.edit_packet(packet, |p| {
                if p.status == Outcome::Buffered {
                    p.status = Outcome::Canceled;
                }
            })?;
        }
        Ok(())
    }
    /// Actual source requiring native channel close, not a synthetic stop receipt.
    pub fn close_required(&self) -> Option<Peer<'id>> {
        self.store.flows.iter().find_map(|(row, entry)| {
            let f = &entry.state;
            if f.phase != Phase::Closing {
                return None;
            }
            Some(self.peer(
                Reference {
                    row,
                    serial: f.serial,
                },
                f.peer.bound()?,
            ))
        })
    }
    /// Original actual CADET source physically stopped. Already queued TUN writes
    /// stay on their original TUN and may still drain; they are independent debt.
    pub fn peer_lost(&mut self, peer: Peer<'id>, reason: Error) -> Result<PeerLoss<'id>, Error> {
        let r = self.peer_ref(peer)?;
        let f = self.store.flows.get(r.row).ok_or(Error::StaleGeneration)?;
        let (receive, pending) = (f.receive, f.pending);
        self.close_flow(self.flow(r), reason)?;
        let mut loss = Loss {
            outputs: 0,
            exposed: 0,
            reason,
        };
        if let Some(packet) = pending {
            self.store
                .edit_packet(packet, |p| Self::record_packet_loss(p, &mut loss))?;
        }
        if let Some((_, packet)) = receive {
            self.store.edit_packet(packet, |p| {
                if let PacketKind::Tun { credited, .. } = &mut p.kind {
                    *credited = true;
                }
            })?;
        }
        let f = self
            .store
            .flows
            .get_mut(r.row)
            .ok_or(Error::StaleGeneration)?;
        f.peer = FlowPeer::Unselected;
        f.pending = None;
        f.receive = None;
        Ok(PeerLoss {
            peer,
            loss,
            delivery: receive.map(|(serial, b)| Delivery {
                peer,
                serial,
                buffer: Buffer(self.handle(b)),
            }),
        })
    }

    fn record_packet_loss(packet: &mut PacketState, loss: &mut Loss) {
        if !packet.status.terminal() {
            let exposed = packet.status.exposed();
            loss.outputs += 1;
            loss.exposed += usize::from(exposed);
            packet.status = Outcome::Lost {
                queued: packet.status.queued(),
                exposed,
                reason: loss.reason,
            };
        }
    }
    /// Original raw TUN actually stopped before these logical effects retire.
    /// Already queued peer frames still drain on the original CADET source; OS
    /// route jobs remain separately owed until their actual provider retirement.
    pub fn tun_lost(&mut self, tun: Tun<'id>, reason: Error) -> Result<TunLoss<'id>, Error> {
        let old = self.tun_ref(tun, true)?;
        let t = self.tun.as_mut().ok_or(Error::StaleGeneration)?;
        t.dead = true;
        t.ready = false;
        t.failure = Some(reason);
        if matches!(
            t.routes,
            RouteState::BorrowedVerified | RouteState::BorrowedUnverified
        ) {
            t.routes = RouteState::BorrowedUnverified;
        } else if !t.routes.is_borrowed() && t.routing.is_some_and(|w| w.queued) {
            t.routes = RouteState::Unknown;
        }
        if t.routing_action != RouteAction::Remove
            && let Some(w) = t.routing.as_mut()
        {
            w.revoked = true;
        }
        let mut loss = Loss {
            outputs: 0,
            exposed: 0,
            reason,
        };
        let mut next = self.store.packets.first();
        while let Some(row) = next {
            next = self.store.packets.after(row);
            let state = self
                .store
                .packets
                .state(row)
                .ok_or(Error::StaleGeneration)?;
            if matches!(state.kind, PacketKind::Tun { tun: serial, .. } if serial == tun.serial)
                && !state.status.terminal()
            {
                let reference = Reference {
                    row,
                    serial: state.serial,
                };
                self.store
                    .edit_packet(reference, |p| Self::record_packet_loss(p, &mut loss))?;
            }
        }
        for row in 0..self.store.flows.span() {
            if let Some(f) = self.store.flows.get(row) {
                self.close_flow(
                    self.flow(Reference {
                        row,
                        serial: f.serial,
                    }),
                    reason,
                )?;
            }
        }
        Ok(TunLoss {
            tun,
            routing: old.routing.map(|w| Routing {
                tun,
                serial: w.serial,
            }),
            loss,
            routes: self.tun.ok_or(Error::StaleGeneration)?.routes,
        })
    }
    /// Release only actual settled output, preserving uncredited live input.
    pub fn release_buffer(&mut self, buffer: Buffer<'id>) -> Result<(), Error> {
        let r = self.buffer_ref(buffer)?;
        let p = self
            .store
            .packets
            .state(r.row)
            .ok_or(Error::StaleGeneration)?;
        if !p.releasable() {
            return Err(Error::WouldBlock);
        }
        let owner = p.flow();
        let flow = self
            .store
            .flows
            .get_mut(owner.row)
            .filter(|flow| flow.serial == owner.serial)
            .ok_or(Error::StaleGeneration)?;
        self.store.packets.release(r.row, &mut flow.packets);
        Ok(())
    }
    /// Retire original flow only after all real source/job/packet debt is gone.
    pub fn retire_flow(&mut self, flow: Flow<'id>) -> Result<(), Error> {
        let r = self.flow_ref(flow)?;
        let f = self.store.flows.get(r.row).ok_or(Error::StaleGeneration)?;
        if f.phase != Phase::Closing
            || f.peer.bound().is_some()
            || f.discovery.is_some()
            || f.open.is_some()
            || f.receive.is_some()
            || !f.packets.is_empty()
        {
            return Err(Error::WouldBlock);
        }
        self.closures.remove(&mut self.store.flows, r.row)?;
        self.store
            .flows
            .remove(r.row)
            .ok_or(Error::StaleGeneration)?;
        Ok(())
    }
    /// Check original source, routing, flow and packet retirement debt without
    /// consuming the tombstone or granting replacement readiness.
    ///
    /// # Errors
    /// Returns WouldBlock while original work or route effects remain, and
    /// StaleGeneration for a source that does not own this tombstone.
    pub fn can_retire_tun(&self, tun: Tun<'id>) -> Result<(), Error> {
        let t = self.tun_ref(tun, false)?;
        if !t.dead
            || !matches!(t.routes, RouteState::Absent | RouteState::BorrowedReleased)
            || t.routing.is_some()
            || !self.store.flows.is_empty()
            || !self.store.packets.is_empty()
        {
            return Err(Error::WouldBlock);
        }
        Ok(())
    }
    /// Retire the old TUN tombstone only after its original OS route job and all
    /// independent channels/packets quiesced; permits bounded safe device reuse.
    pub fn retire_tun(&mut self, tun: Tun<'id>) -> Result<(), Error> {
        self.can_retire_tun(tun)?;
        self.tun = None;
        Ok(())
    }
}
