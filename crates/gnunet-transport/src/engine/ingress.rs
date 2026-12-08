//! Bounded receive debts and atomic delivery to the original CORE connections.
use super::*;
use gnunet_client::transport::RECEIVE_PREFIX_LEN;
use gnunet_wire::official::MAX_MESSAGE_SIZE;

pub(super) const MAX_FRAGMENT_ACKS: usize = 64;

pub(super) struct PendingAck {
    pub(super) id: [u8; 16],
    pub(super) received: u64,
}

#[derive(Default)]
pub(super) struct FragmentAcks(VecDeque<PendingAck>);

impl FragmentAcks {
    // Reliability ACKs are best effort. A full ring drops its oldest entry;
    // a storage refusal leaves existing entries and payload delivery intact.
    pub(super) fn record(&mut self, id: [u8; 16], received: u64) {
        if self.len() == MAX_FRAGMENT_ACKS {
            self.0.pop_front();
        } else if slots::reserve_deque(&mut self.0, MAX_FRAGMENT_ACKS).is_err() {
            return;
        }
        self.0.push_back(PendingAck { id, received });
    }

    pub(super) fn expire(&mut self, now: u64) {
        while self.0.front().is_some_and(|ack| {
            ack.received
                .saturating_add(crate::fragment::EXPIRY)
                .min(u64::MAX - 1)
                <= now
        }) {
            self.0.pop_front();
        }
    }

    pub(super) fn len(&self) -> usize {
        self.0.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = &PendingAck> {
        self.0.iter()
    }

    pub(super) fn release(&mut self, count: usize) {
        for _ in 0..count {
            self.0.pop_front();
        }
    }
}

// The engine validates the physical client's brand before accessing these
// receipts. Its nonrepeating local serial identifies that client inside the
// engine, including across disconnects and subsequent accepts.
pub(super) enum CapacityUsers {
    Empty,
    One(u64),
    Several(Vec<u64>),
}

impl CapacityUsers {
    pub(super) fn contains(&self, client: &ClientId) -> bool {
        match self {
            Self::Empty => false,
            Self::One(serial) => *serial == client.serial,
            Self::Several(serials) => serials.contains(&client.serial),
        }
    }

    pub(super) fn remove(&mut self, client: &ClientId) -> bool {
        match self {
            Self::One(serial) if *serial == client.serial => {
                *self = Self::Empty;
                true
            }
            Self::Several(serials) => {
                let Some(index) = serials.iter().position(|&serial| serial == client.serial) else {
                    return false;
                };
                serials.swap_remove(index);
                if let [remaining] = serials.as_slice() {
                    *self = Self::One(*remaining);
                }
                true
            }
            _ => false,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }
}

// Wire RECV_OK grants aggregate capacity. The receipt owns the original
// communicator callback independently of the exact local capacity users.
pub(super) struct InboundAllocation {
    pub(super) size: usize,
    pub(super) charge: usize,
    pub(super) capacity_users: CapacityUsers,
    pub(super) ack: Option<(ClientId, [u8; 8])>,
}

pub(super) struct IncomingPacket {
    pub(super) peer: PeerId,
    pub(super) validity: u64,
    pub(super) token: Option<[u8; 8]>,
}

enum IncomingBody<'a> {
    Input(FrameInput<'a>),
    Owned(ReceiveBody),
}

impl IncomingBody<'_> {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Input(input) => input.bytes(),
            Self::Owned(body) => body.bytes(),
        }
    }

    fn retain(self, room: usize) -> Result<ReceiveBody, Error> {
        match self {
            Self::Input(input) => ReceiveBody::retain(input, room),
            Self::Owned(body) => body.fit(room),
        }
    }
}

impl Engine {
    pub(super) fn receive_incoming(
        &mut self,
        owner: &ClientId,
        packet: IncomingPacket,
        mut input: FrameInput<'_>,
        native: Option<&dv_bridge::NativeOrigin<'_>>,
        times: Times,
        signer: &mut impl Signer,
    ) -> Result<(), Error> {
        let peer = packet.peer;
        input.skip_prefix(communicator::INCOMING_PREFIX_LEN)?;
        let timing = PacketTiming {
            validity: packet.validity,
            native_expiry: native.map(|original| original.expiry),
        };
        let mut expires = Expiry::monotonic(
            times
                .monotonic()
                .0
                .checked_add(crate::fragment::EXPIRY)
                .ok_or(Error::Overflow)?,
        );
        if let Some(original) = timing.native_expiry {
            expires = expires.tighten(original);
        }

        let step = self.network(owner, &packet, &mut input, timing, times, signer);
        let (step, body) = match step {
            Ok(NetworkStep::Decapsulated { inner, expiry }) => {
                expires = expires.tighten(expiry);
                // The original envelope is consumed. Dispatch and, if blocked,
                // retain only its inner frame, with the same allocation when owned.
                match inner {
                    InnerMessage::Suffix => (
                        self.network(owner, &packet, &mut input, timing, times, signer),
                        IncomingBody::Input(input),
                    ),
                    InnerMessage::Owned(mut body) => (
                        self.network(owner, &packet, &mut body.input()?, timing, times, signer),
                        IncomingBody::Owned(body),
                    ),
                }
            }
            other => (other, IncomingBody::Input(input)),
        };

        match step {
            Ok(NetworkStep::Handled) => {
                if let Some(token) = packet.token {
                    self.ack(owner.clone(), peer, token)?;
                }
            }
            Ok(NetworkStep::OwnsCredit) => {}
            Ok(NetworkStep::Diverted) => {
                let source = match native {
                    Some(original) => original.source,
                    None => self.dv_current_source().ok_or(Error::Stale)?,
                };
                self.dv_check_source(source)?;
                let room = self.receive_room();
                if body.bytes().len() > room {
                    return self.refuse_incoming(owner, peer, packet.token);
                }
                let input = dv_bridge::InboxInput {
                    source: dv_bridge::HeldSource {
                        source: source.clone(),
                        until: expires.mono,
                        absolute_until: expires.absolute,
                    },
                    body: body.retain(room)?,
                    flow: packet.token,
                };
                if let Err(refused) = self.dv_stage_inbox(owner, peer, input) {
                    let input = refused.value;
                    if dv_bridge::retry_inbox(refused.reason)
                        && self.reserve_held(peer, input.body.charge()).is_ok()
                    {
                        self.commit_held(input.into_held(owner.clone(), peer));
                    } else {
                        self.refuse_incoming(owner, peer, input.flow)?;
                    }
                }
            }
            Err(reason @ (Error::WouldBlock | Error::NotReady)) => {
                let hold_token = if reason == Error::NotReady {
                    None
                } else {
                    packet.token
                };
                if let Ok(room) = self.reserve_held(peer, body.bytes().len()) {
                    self.commit_held(Held {
                        dv: None,
                        owner: owner.clone(),
                        peer,
                        message: body.retain(room)?,
                        token: hold_token,
                    });
                    if hold_token.is_none()
                        && let Some(token) = packet.token
                    {
                        self.ack(owner.clone(), peer, token)?;
                    }
                } else {
                    self.refuse_incoming(owner, peer, packet.token)?;
                }
            }
            Ok(NetworkStep::LocalFailure(error)) | Err(error @ Error::Capacity) => {
                return Err(error);
            }
            Ok(NetworkStep::Decapsulated { .. }) => {
                self.drop_incoming(owner, &packet, body.bytes(), Error::Malformed)?;
            }
            Err(reason) => self.drop_incoming(owner, &packet, body.bytes(), reason)?,
        }
        Ok(())
    }

    fn refuse_incoming(
        &mut self,
        owner: &ClientId,
        peer: PeerId,
        token: Option<[u8; 8]>,
    ) -> Result<(), Error> {
        self.dropped = self.dropped.saturating_add(1);
        if let Some(token) = token {
            self.ack(owner.clone(), peer, token)?;
        }
        Ok(())
    }

    fn drop_incoming(
        &mut self,
        owner: &ClientId,
        packet: &IncomingPacket,
        message: &[u8],
        reason: Error,
    ) -> Result<(), Error> {
        self.dropped = self.dropped.saturating_add(1);
        self.last_remote_drop = Some(RemoteDrop {
            peer: packet.peer,
            message_type: Frame::decode(message)
                .map(|frame| frame.header().message_type().value())
                .unwrap_or(0),
            reason,
        });
        if let Some(token) = packet.token {
            self.ack(owner.clone(), packet.peer, token)?;
        }
        Ok(())
    }

    pub(super) fn deliver(
        &mut self,
        p: usize,
        peer: PeerId,
        input: &mut FrameInput<'_>,
        ack: Option<(&ClientId, [u8; 8])>,
    ) -> Result<(), Error> {
        let length = input.bytes().len();
        if length > MAX_MESSAGE_SIZE - RECEIVE_PREFIX_LEN {
            return Err(Error::TooLarge);
        }
        // Completed reliability envelopes still need an actual reverse route.
        if !self.peers[p].is_connected()
            || self.peer_paths(p, self.last_monotonic) != PathState::Reachable
        {
            return Err(Error::NotReady);
        }
        let new_used = self.peers[p]
            .inbound_used
            .checked_add(length as u64)
            .ok_or(Error::Overflow)?;
        self.window_after_release(p, new_used)?;
        let mut clients = self
            .clients
            .iter()
            .filter(|c| c.role == Role::Core && c.payload);
        let receivers = clients.clone().count();
        let window = self.peers[p].core_window;
        if receivers != 0 && window <= 0 {
            return Err(Error::WouldBlock);
        }
        let next_window = window
            .checked_sub(i64::try_from(receivers).map_err(|_| Error::Overflow)?)
            .ok_or(Error::Overflow)?;
        let (immediate_ack, deferred_ack) = if receivers != 0 && next_window <= 0 {
            (None, ack)
        } else {
            (ack, None)
        };
        let outputs = receivers
            .checked_add(usize::from(immediate_ack.is_some()))
            .ok_or(Error::Overflow)?;
        // CORE delivery and its immediate communicator credit share the same
        // preallocated output queue. Admit both before moving the input backing.
        if !self.output.room(outputs) {
            return Err(Error::WouldBlock);
        }
        let callback = immediate_ack
            .map(|(owner, token)| Self::incoming_ack(owner.clone(), peer, token))
            .transpose()?;
        if receivers == 0 {
            let released = self.peers[p]
                .inbound_released
                .checked_add(length as u64)
                .ok_or(Error::Overflow)?;
            self.window_after_release(p, released)?;
            self.peers[p].inbound_used = new_used;
            self.peers[p].inbound_released = released;
            self.peers[p].flow_dirty = true;
            self.output.extend(callback);
            return Ok(());
        }
        // Later smaller grants do not revoke already-in-flight data.
        let room = self.receive_room();
        if self.peers[p].received.len() == self.limits.messages || length > room {
            return Err(Error::TooLarge);
        }
        slots::reserve_deque(&mut self.peers[p].received, self.limits.messages)?;
        let last = clients.next_back().ok_or(Error::Stale)?;
        let mut serials = Vec::new();
        if receivers > 1 {
            serials
                .try_reserve_exact(receivers)
                .map_err(|_| Error::Capacity)?;
        }
        let prefix = CoreResponse::receive_prefix(peer, input.bytes())?;
        // Only the fixed CORE prefix is covered by the message count. If the
        // backing would consume more byte budget, fall back to a narrower copy.
        let capacity_limit = room.saturating_add(prefix.len());
        let frame = FrameStorage::try_prepend(input, &prefix, capacity_limit, receivers > 1)?;
        let charge = frame.retained_bytes() - prefix.len();
        let mut publish = |client: &ClientId, bytes| {
            self.output.push_back(Output::Frame {
                client: client.clone(),
                bytes,
            });
        };
        // All fallible preparation is complete before publishing or charging.
        let capacity_users = if let FrameStorage::Shared(shared) = &frame {
            for client in clients {
                serials.push(client.id.serial);
                publish(&client.id, shared.clone().into());
            }
            serials.push(last.id.serial);
            CapacityUsers::Several(serials)
        } else {
            CapacityUsers::One(last.id.serial)
        };
        publish(&last.id, frame);
        self.output.extend(callback);
        self.peers[p].inbound_used = new_used;
        self.peers[p].core_window = next_window;
        self.peers[p].received.push_back(InboundAllocation {
            size: length,
            charge,
            capacity_users,
            ack: deferred_ack.map(|(owner, token)| (owner.clone(), token)),
        });
        self.buffered_other += charge;
        Ok(())
    }

    pub(super) fn grant_receive_window(
        &mut self,
        p: usize,
        client: &ClientId,
        increase: u32,
    ) -> Result<(), Error> {
        self.peers[p].core_window = self.peers[p]
            .core_window
            .checked_add(i64::from(increase))
            .ok_or(Error::Overflow)?;
        let mut remaining = usize::try_from(increase).map_err(|_| Error::Overflow)?;
        let mut index = 0;
        while remaining != 0 && index < self.peers[p].received.len() {
            let users = &mut self.peers[p].received[index].capacity_users;
            if users.remove(client) {
                remaining -= 1;
            }
            index += 1;
        }
        self.peers[p].flow_dirty = true;
        self.release_receive_receipts(p)
    }

    pub(super) fn release_receive_receipts(&mut self, p: usize) -> Result<(), Error> {
        self.peers[p].receive_release_pending = true;
        let mut index = 0;
        while let Some(receipt) = self.peers[p].received.get(index) {
            let released = if receipt.capacity_users.is_empty() {
                Some(
                    self.peers[p]
                        .inbound_released
                        .checked_add(receipt.size as u64)
                        .ok_or(Error::Overflow)?,
                )
            } else {
                None
            };
            if let Some((owner, token)) = &receipt.ack
                && (released.is_some() || self.peers[p].core_window > 0)
            {
                if self.client(owner).is_ok() {
                    if !self.output.room(1) {
                        // Preserve the original receipt until output can admit
                        // its credit. The CORE grant itself is already consumed.
                        return Ok(());
                    }
                    self.ack(owner.clone(), self.peers[p].id(), *token)?;
                }
                self.peers[p].received[index].ack = None;
            }
            if let Some(released) = released {
                let peer = &mut self.peers[p];
                let receipt = peer.received.remove(index).ok_or(Error::Stale)?;
                peer.inbound_released = released;
                peer.flow_dirty = true;
                self.buffered_other -= receipt.charge;
            } else {
                index += 1;
            }
        }
        self.peers[p].receive_release_pending = false;
        Ok(())
    }
}
