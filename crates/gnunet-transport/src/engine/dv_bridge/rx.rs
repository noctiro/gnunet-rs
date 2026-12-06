//! Retained complete DV envelopes awaiting the Actor.
use super::*;
/// One complete original communicator DV input with its captured source and
/// first-byte bounds. Neither the bytes nor this envelope assert authenticity.
pub struct NativeInput<'a> {
    /// Exact accepting local DV source captured for the original physical input.
    pub source: &'a Source,
    /// Original communicator MQ owner; never a replacement connection.
    pub owner: &'a ClientId,
    /// Complete official communicator Incoming frame that can carry DV input.
    pub frame: FrameInput<'a>,
    /// Original native first-byte bound projected into the Engine mono epoch.
    pub until: MonoInstant,
    /// Original canonical first-byte target, never recreated after staging.
    pub absolute_until: AbsoluteTime,
}
impl<'a> NativeInput<'a> {
    pub(in crate::engine) fn origin(&self) -> NativeOrigin<'a> {
        NativeOrigin {
            source: self.source,
            expiry: Expiry {
                mono: self.until.0,
                absolute: Some(self.absolute_until),
            },
        }
    }
}
pub(in crate::engine) struct NativeOrigin<'a> {
    pub(in crate::engine) source: &'a Source,
    pub(in crate::engine) expiry: Expiry,
}
/// Claim on one staged inbox packet. It cannot deliver or settle actor work.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct InboxId {
    source: Source,
    serial: u64,
}
impl InboxId {
    /// Original local DV source that owns the staged packet.
    pub fn source(&self) -> &Source {
        &self.source
    }
}
/// Complete original DV input awaiting Actor capacity.
pub struct InboxPacket<'a> {
    /// Current original local admission identity; not a wire RID/proof.
    pub id: InboxId,
    /// Actual original direct queue, including its route generation.
    pub queue: &'a DirectQueue,
    /// Immutable complete official1218/1219 frame, not authenticated plaintext.
    pub bytes: &'a [u8],
    /// Original reassembly/receive scheduling bound, never renewed on retry.
    pub until: MonoInstant,
    /// Captured canonical target if the original receive supplied one.
    pub absolute_until: Option<AbsoluteTime>,
}
/// Refused Actor admission of an original envelope, now under a fresh claim ID.
#[derive(Debug)]
pub struct InboxRefusal<E> {
    /// Actual Actor refusal, including any caller-owned admission metadata.
    pub original: E,
    /// Same waiting envelope after queue rotation; the old claim is stale.
    pub current: InboxId,
}
pub(in crate::engine) struct HeldSource {
    pub(in crate::engine) source: Source,
    pub(in crate::engine) until: u64,
    pub(in crate::engine) absolute_until: Option<AbsoluteTime>,
}

// The caller retains the communicator and peer on refusal. Move only the
// original frame and its delivery obligations through inbox admission.
pub(in crate::engine) struct InboxInput {
    pub(in crate::engine) source: HeldSource,
    pub(in crate::engine) body: ReceiveBody,
    pub(in crate::engine) flow: Option<[u8; 8]>,
}

impl InboxInput {
    pub(in crate::engine) fn into_held(self, owner: ClientId, peer: PeerId) -> Held {
        Held {
            dv: Some(self.source),
            owner,
            peer,
            message: self.body,
            token: self.flow,
        }
    }
}

pub(in crate::engine) const fn retry_inbox(reason: Error) -> bool {
    matches!(
        reason,
        Error::WouldBlock | Error::NotReady | Error::Capacity
    )
}

struct Inbox {
    id: InboxId,
    queue: DirectQueue,
    flow: Option<[u8; 8]>,
    body: ReceiveBody,
    until: u64,
    absolute_until: Option<AbsoluteTime>,
}
pub(super) struct RxBook {
    inbox: VecDeque<Inbox>,
}
impl RxBook {
    pub(super) fn new(limits: Limits) -> Result<Self, Error> {
        slots::check_limit::<Inbox>(limits.messages)?;
        Ok(Self {
            inbox: VecDeque::new(),
        })
    }

    pub(super) fn release_idle_storage(&mut self) {
        if self.inbox.is_empty() {
            self.inbox = VecDeque::new();
        }
    }

    pub(super) fn len(&self) -> usize {
        self.inbox.len()
    }

    pub(super) fn source_debts(&self, source: &Source) -> usize {
        self.inbox
            .iter()
            .filter(|row| row.id.source == *source)
            .count()
    }

    pub(super) fn flow_in_use(&self, owner: &ClientId, peer: PeerId, flow: [u8; 8]) -> bool {
        self.inbox.iter().any(|row| {
            row.queue.owner() == owner && row.queue.peer() == peer && row.flow == Some(flow)
        })
    }
}
impl Engine {
    /// Offer a validated native communicator envelope directly to the Actor.
    /// Only callback success registers the original ingress for delivery or
    /// settlement. Refusal leaves no active ingress and queues no flow ACK.
    ///
    /// # Errors
    /// Returns routing, scope, time or capacity errors before the callback.
    /// The callback may transfer the offered frame only on acceptance.
    pub fn dv_try_native_incoming<T, E>(
        &mut self,
        source: &Source,
        owner: &ClientId,
        mut frame: FrameInput<'_>,
        times: Times,
        accept: impl FnOnce(DirectQueue, Ingress, FrameInput<'_>) -> Result<T, E>,
    ) -> Result<Result<T, E>, Error> {
        let (queue, flow) = self.dv_native_packet(source, owner, frame.bytes(), times)?;
        frame.skip_prefix(communicator::INCOMING_PREFIX_LEN)?;
        slots::reserve_vec(&mut self.dv_bridge.ingresses, self.limits.messages)?;
        let serial = self.dv_bridge.next()?;
        self.time_at(times)?;
        let carrier = queue.peer();
        let origin = Ingress {
            source: source.clone(),
            serial,
        };
        let result = accept(queue, origin, frame);
        if result.is_ok() {
            self.dv_bridge.ingresses.push(IngressRow {
                source: source.clone(),
                serial,
                owner: owner.clone(),
                carrier,
                flow,
                state: IngressState::Active(Dispatch::Packet),
            });
        }
        Ok(result)
    }

    /// Settle permanent refusal of the original native communicator envelope.
    /// A flow ACK output refusal leaves the native caller's frame unconsumed.
    pub fn dv_drop_native_incoming(
        &mut self,
        source: &Source,
        owner: &ClientId,
        frame: &[u8],
        times: Times,
    ) -> Result<IngressEnd, Error> {
        let (queue, flow) = self.dv_native_packet(source, owner, frame, times)?;
        self.time_at(times)?;
        self.dv_settle_flow(owner.clone(), queue.peer(), flow)
    }

    fn dv_native_packet(
        &self,
        source: &Source,
        owner: &ClientId,
        frame: &[u8],
        times: Times,
    ) -> Result<(DirectQueue, Option<[u8; 8]>), Error> {
        self.dv_check_source(source)?;
        self.validate_times(times)?;
        let c = self.client(owner)?;
        if self.clients[c].role != Role::Communicator {
            return Err(Error::PermissionDenied);
        }
        let communicator::Request::Incoming {
            flow_control,
            flow_id,
            peer,
            message,
            ..
        } = communicator::Request::decode(frame)?
        else {
            return Err(Error::Unsupported);
        };
        if !matches!(
            Frame::decode(message)?.header().message_type().value(),
            dv::LEARN_TYPE | dv::BOX_TYPE
        ) {
            return Err(Error::Unsupported);
        }
        if self.dv_bridge.ingress_slots_used() >= self.limits.messages {
            return Err(Error::Capacity);
        }
        if flow_control && self.dv_flow_in_use(owner, peer, flow_id) {
            return Err(Error::Conflict);
        }
        let route = self
            .routes
            .for_peer(peer)
            .find(|r| r.owner == *owner && r.valid_until() > times.monotonic().0)
            .ok_or(Error::NotReady)?;
        Ok((
            DirectQueue::from_route(route),
            flow_control.then_some(flow_id),
        ))
    }

    pub(in crate::engine) fn dv_settle_flow(
        &mut self,
        owner: ClientId,
        carrier: PeerId,
        flow: Option<[u8; 8]>,
    ) -> Result<IngressEnd, Error> {
        if self.client(&owner).is_err() {
            return Ok(IngressEnd::OriginalSourceGone);
        }
        if let Some(flow) = flow {
            self.ack(owner, carrier, flow)?;
            return Ok(IngressEnd::AckQueued);
        }
        Ok(IngressEnd::NoAck)
    }

    pub(in crate::engine) fn dv_stage_inbox(
        &mut self,
        owner: &ClientId,
        peer: PeerId,
        input: InboxInput,
    ) -> Result<(), Rejected<InboxInput>> {
        let checked = (|| {
            self.dv_check_source(&input.source.source)?;
            if self.last_monotonic >= input.source.until {
                return Err(Error::Deadline);
            }
            if self.dv_bridge.ingress_slots_used() >= self.limits.messages {
                return Err(Error::WouldBlock);
            }
            if input.body.charge() > self.receive_room() {
                return Err(Error::WouldBlock);
            }
            let route = self
                .routes
                .for_peer(peer)
                .find(|r| r.owner == *owner && r.valid_until() > self.last_monotonic)
                .ok_or(Error::NotReady)?;
            let queue = DirectQueue::from_route(route);
            slots::reserve_deque(&mut self.dv_bridge.rx.inbox, self.limits.messages)?;
            let serial = self.dv_bridge.next()?;
            Ok((queue, serial))
        })();
        let (queue, serial) = match checked {
            Ok(v) => v,
            Err(reason) => {
                return Err(Rejected {
                    reason,
                    value: input,
                });
            }
        };
        let InboxInput { source, body, flow } = input;
        self.buffered_other += body.charge();
        self.dv_bridge.rx.inbox.push_back(Inbox {
            id: InboxId {
                source: source.source,
                serial,
            },
            queue,
            flow,
            body,
            until: source.until,
            absolute_until: source.absolute_until,
        });
        Ok(())
    }
    /// Actual retained original envelope, no payload copy or crypto assertion.
    pub fn dv_inbox(&self) -> Option<InboxPacket<'_>> {
        self.dv_bridge.rx.inbox.front().map(|r| InboxPacket {
            id: r.id.clone(),
            queue: &r.queue,
            bytes: r.body.bytes(),
            until: MonoInstant(r.until),
            absolute_until: r.absolute_until,
        })
    }
    /// Attempt synchronous admission of the original envelope. The callback may
    /// transfer its allocation only on acceptance. Refusal preserves the bytes,
    /// source, time bounds and flow debt while replacing the old claim ID.
    ///
    /// # Errors
    ///
    /// Returns a source, claim or resource error before starting admission. A
    /// callback that transfers the body and then refuses violates the contract.
    pub fn dv_try_inbox<T, E>(
        &mut self,
        id: &InboxId,
        accept: impl FnOnce(&DirectQueue, Ingress, FrameInput<'_>) -> Result<T, E>,
    ) -> Result<Result<T, InboxRefusal<E>>, Error> {
        self.dv_check_source(id.source())?;
        let index = self
            .dv_bridge
            .rx
            .inbox
            .iter()
            .position(|r| r.id == *id)
            .ok_or(Error::Stale)?;
        slots::reserve_vec(&mut self.dv_bridge.ingresses, self.limits.messages)?;
        let replacement = self
            .dv_bridge
            .serial
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        let inbox = &mut self.dv_bridge.rx.inbox[index];
        let length = inbox.body.wire_len();
        let charge = inbox.body.charge();
        let origin = Ingress {
            source: id.source.clone(),
            serial: id.serial,
        };
        let result = accept(&inbox.queue, origin, inbox.body.input()?);
        match result {
            Ok(admitted) => {
                self.dv_bridge.ingresses.push(IngressRow {
                    source: id.source.clone(),
                    serial: id.serial,
                    owner: inbox.queue.owner().clone(),
                    carrier: inbox.queue.peer(),
                    flow: inbox.flow,
                    state: IngressState::Active(Dispatch::Packet),
                });
                self.buffered_other -= charge;
                drop(self.dv_bridge.rx.inbox.remove(index));
                Ok(Ok(admitted))
            }
            Err(_) if inbox.body.wire_len() != length => {
                // Never retry a consumed input under a fresh claim.
                self.buffered_other -= charge;
                drop(self.dv_bridge.rx.inbox.remove(index));
                Err(Error::Conflict)
            }
            Err(original) => {
                let mut inbox = self.dv_bridge.rx.inbox.remove(index).ok_or(Error::Stale)?;
                self.dv_bridge.serial = replacement;
                inbox.id.serial = replacement;
                let current = inbox.id.clone();
                self.dv_bridge.rx.inbox.push_back(inbox);
                Ok(Err(InboxRefusal { original, current }))
            }
        }
    }
    /// Original unadmitted source owner, including complete envelopes waiting
    /// for a bounded inbox slot. Physical cleanup does not need any clock.
    pub fn dv_unadmitted_owner(&self, source: &Source) -> Option<ClientId> {
        self.dv_bridge
            .rx
            .inbox
            .iter()
            .find(|r| r.id.source == *source)
            .map(|r| r.queue.owner().clone())
            .or_else(|| {
                self.held
                    .iter()
                    .find(|h| h.dv.as_ref().is_some_and(|d| d.source == *source))
                    .map(|h| h.owner.clone())
            })
    }
    /// Discard only never-admitted envelopes of a retiring source. Native caller
    /// physically closes their original MQ first; no acknowledgement is forged.
    pub fn dv_discard_inbox_source(&mut self, source: &Source) -> Result<bool, Error> {
        if self.dv_bridge.source.as_ref() != Some(source) || !self.dv_bridge.retiring {
            return Err(Error::NotReady);
        }
        let Some(i) = self
            .dv_bridge
            .rx
            .inbox
            .iter()
            .position(|r| r.id.source == *source)
        else {
            return Ok(false);
        };
        if self
            .client(self.dv_bridge.rx.inbox[i].queue.owner())
            .is_ok()
        {
            return Err(Error::NotReady);
        }
        self.dv_drop_inbox_at(i)?;
        Ok(true)
    }
    /// First original unadmitted deadline of this source, in the Engine epoch.
    pub fn dv_inbox_deadline(&self, source: &Source) -> Option<MonoInstant> {
        self.dv_bridge
            .rx
            .inbox
            .iter()
            .filter(|r| &r.id.source == source)
            .map(|r| r.until)
            .chain(
                self.held
                    .iter()
                    .filter_map(|h| h.dv.as_ref())
                    .filter(|d| &d.source == source)
                    .map(|d| d.until),
            )
            .min()
            .map(MonoInstant)
    }
}
impl Engine {
    /// Drop one complete never-admitted original envelope after permanent remote
    /// refusal or local expiry; reserve actual FC output before freeing its body.
    pub fn dv_drop_inbox(&mut self, id: &InboxId) -> Result<IngressEnd, Error> {
        let i = self
            .dv_bridge
            .rx
            .inbox
            .iter()
            .position(|r| r.id == *id)
            .ok_or(Error::Stale)?;
        self.dv_drop_inbox_at(i)
    }

    fn dv_drop_inbox_at(&mut self, i: usize) -> Result<IngressEnd, Error> {
        let row = self.dv_bridge.rx.inbox.get(i).ok_or(Error::Stale)?;
        let result = self.dv_settle_flow(row.queue.owner().clone(), row.queue.peer(), row.flow)?;
        let r = self.dv_bridge.rx.inbox.remove(i).ok_or(Error::Stale)?;
        self.buffered_other -= r.body.charge();
        Ok(result)
    }
    /// Retiring-source complete envelopes that never reached an inbox slot.
    /// Native source must actually be gone; no new clock or ACK is required.
    pub fn dv_drop_retired_held(&mut self, source: &Source) -> Result<bool, Error> {
        if self.dv_bridge.source.as_ref() != Some(source) || !self.dv_bridge.retiring {
            return Err(Error::NotReady);
        }
        let n = self.held.len();
        let mut changed = false;
        for _ in 0..n {
            let Some(h) = self.held.pop_front() else {
                break;
            };
            if h.dv.as_ref().is_some_and(|d| d.source == *source) && self.client(&h.owner).is_err()
            {
                self.buffered_other -= h.message.charge();
                changed = true;
            } else {
                self.held.push_back(h);
            }
        }
        Ok(changed)
    }
}
impl Engine {
    /// Original native epoch reached these stored mono targets. No fresh UTC or
    /// grant is synthesized. Retire one original unadmitted packet/FC record.
    pub fn dv_expire_inbox_native(
        &mut self,
        source: &Source,
        through: MonoInstant,
    ) -> Result<Option<IngressEnd>, Error> {
        self.dv_check_source(source)?;
        if let Some(index) = self
            .dv_bridge
            .rx
            .inbox
            .iter()
            .position(|r| r.id.source == *source && r.until <= through.0)
        {
            let end = self.dv_drop_inbox_at(index)?;
            self.dropped = self.dropped.saturating_add(1);
            return Ok(Some(end));
        }
        let Some(i) = self.held.iter().position(|h| {
            h.dv.as_ref()
                .is_some_and(|d| d.source == *source && d.until <= through.0)
        }) else {
            return Ok(None);
        };
        let h = &self.held[i];
        let end = self.dv_settle_flow(h.owner.clone(), h.peer, h.token)?;
        let h = self.held.remove(i).ok_or(Error::Stale)?;
        self.buffered_other -= h.message.charge();
        self.dropped = self.dropped.saturating_add(1);
        Ok(Some(end))
    }
}
