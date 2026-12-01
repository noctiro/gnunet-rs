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
/// Complete original DV input awaiting Actor capacity.
pub struct InboxPacket<'a> {
    /// Current original local admission identity; not a wire RID/proof.
    pub id: IngressId,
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
    pub current: IngressId,
}
pub(in crate::engine) struct HeldSource {
    pub(in crate::engine) source: Source,
    pub(in crate::engine) until: u64,
    pub(in crate::engine) absolute_until: Option<AbsoluteTime>,
}
struct Inbox {
    id: IngressId,
    queue: DirectQueue,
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
}
impl Engine {
    #[expect(
        clippy::result_large_err,
        reason = "Refusal returns the same owned frame/source/deadlines/FC without allocating a second owner"
    )]
    pub(in crate::engine) fn dv_stage_inbox(&mut self, held: Held) -> Result<(), Rejected<Held>> {
        let checked = (|| {
            let d = held.dv.as_ref().ok_or(Error::Malformed)?;
            self.dv_check_source(&d.source)?;
            if self.last_monotonic >= d.until {
                return Err(Error::Deadline);
            }
            if self.dv_bridge.ingresses.len() == self.limits.messages
                || self.dv_bridge.rx.inbox.len() == self.limits.messages
            {
                return Err(Error::WouldBlock);
            }
            if self
                .buffered_bytes()
                .checked_add(held.message.len())
                .is_none_or(|n| n > self.limits.bytes)
            {
                return Err(Error::WouldBlock);
            }
            let route = self
                .routes
                .for_peer(held.peer)
                .find(|r| r.owner == held.owner && r.valid_until() > self.last_monotonic)
                .ok_or(Error::NotReady)?;
            let queue = DirectQueue::from_route(route);
            slots::reserve_vec(&mut self.dv_bridge.ingresses, self.limits.messages)?;
            slots::reserve_deque(&mut self.dv_bridge.rx.inbox, self.limits.messages)?;
            let serial = self.dv_bridge.next()?;
            Ok((queue, serial))
        })();
        let (queue, serial) = match checked {
            Ok(v) => v,
            Err(reason) => {
                return Err(Rejected {
                    reason,
                    value: held,
                });
            }
        };
        let Held {
            owner,
            peer,
            message,
            token,
            dv,
        } = held;
        let HeldSource {
            source,
            until,
            absolute_until,
        } = match dv {
            Some(d) => d,
            None => {
                return Err(Rejected {
                    reason: Error::Malformed,
                    value: Held {
                        owner,
                        peer,
                        message,
                        token,
                        dv: None,
                    },
                });
            }
        };
        let id = IngressId {
            source: source.clone(),
            serial,
        };
        self.dv_bridge.ingresses.push(IngressRow {
            source,
            serial,
            owner,
            carrier: peer,
            flow: token,
            state: IngressState::Prepared,
        });
        self.buffered_other += message.len();
        self.dv_bridge.rx.inbox.push_back(Inbox {
            id,
            queue,
            body: message,
            until,
            absolute_until,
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
        id: &IngressId,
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
        let row = self.dv_ingress_id(id)?;
        if !self.dv_bridge.ingresses[row].is_prepared() {
            return Err(Error::Conflict);
        }
        let replacement = self
            .dv_bridge
            .serial
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        let inbox = &mut self.dv_bridge.rx.inbox[index];
        let length = inbox.body.len();
        let origin = Ingress {
            source: id.source.clone(),
            serial: id.serial,
        };
        let result = accept(&inbox.queue, origin, inbox.body.input()?);
        match result {
            Ok(admitted) => {
                self.dv_bridge.ingresses[row].state = IngressState::Active(Dispatch::Packet);
                self.buffered_other -= length;
                drop(self.dv_bridge.rx.inbox.remove(index));
                Ok(Ok(admitted))
            }
            Err(_) if inbox.body.len() != length => {
                // Never retry a consumed input under a fresh claim.
                self.buffered_other -= length;
                drop(self.dv_bridge.rx.inbox.remove(index));
                self.dv_bridge.ingresses.swap_remove(row);
                Err(Error::Conflict)
            }
            Err(original) => {
                let mut inbox = self.dv_bridge.rx.inbox.remove(index).ok_or(Error::Stale)?;
                self.dv_bridge.serial = replacement;
                self.dv_bridge.ingresses[row].serial = replacement;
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
            .and_then(|r| {
                self.dv_bridge
                    .ingresses
                    .iter()
                    .find(|i| i.source == r.id.source && i.serial == r.id.serial)
                    .map(|i| i.owner.clone())
            })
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
        let id = self.dv_bridge.rx.inbox[i].id.clone();
        let row = self.dv_ingress_id(&id)?;
        if !self.dv_bridge.ingresses[row].is_prepared()
            || self.client(&self.dv_bridge.ingresses[row].owner).is_ok()
        {
            return Err(Error::NotReady);
        }
        self.dv_finish_incoming(Ingress {
            source: id.source,
            serial: id.serial,
        })
        .map_err(|r| r.reason)?;
        let r = self.dv_bridge.rx.inbox.remove(i).ok_or(Error::Stale)?;
        self.buffered_other -= r.body.len();
        Ok(true)
    }
    /// First original unadmitted source deadline, in the same Engine epoch.
    pub fn dv_inbox_deadline(&self) -> Option<MonoInstant> {
        self.dv_bridge
            .rx
            .inbox
            .iter()
            .map(|r| r.until)
            .chain(
                self.held
                    .iter()
                    .filter_map(|h| h.dv.as_ref().map(|d| d.until)),
            )
            .min()
            .map(MonoInstant)
    }
}
impl Engine {
    /// Drop one complete never-admitted original envelope after permanent remote
    /// refusal or local expiry; reserve actual FC output before freeing its body.
    pub fn dv_drop_inbox(&mut self, id: &IngressId) -> Result<IngressEnd, Error> {
        let i = self
            .dv_bridge
            .rx
            .inbox
            .iter()
            .position(|r| r.id == *id)
            .ok_or(Error::Stale)?;
        let row = self.dv_ingress_id(id)?;
        if !self.dv_bridge.ingresses[row].is_prepared() {
            return Err(Error::Conflict);
        }
        let result = self
            .dv_finish_incoming(Ingress {
                source: id.source.clone(),
                serial: id.serial,
            })
            .map_err(|r| r.reason)?;
        let r = self.dv_bridge.rx.inbox.remove(i).ok_or(Error::Stale)?;
        self.buffered_other -= r.body.len();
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
                self.buffered_other -= h.message.len();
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
    ) -> Result<bool, Error> {
        if let Some(id) = self
            .dv_bridge
            .rx
            .inbox
            .iter()
            .find(|r| r.id.source == *source && r.until <= through.0)
            .map(|r| r.id.clone())
        {
            self.dv_drop_inbox(&id)?;
            self.dropped = self.dropped.saturating_add(1);
            return Ok(true);
        }
        let Some(i) = self.held.iter().position(|h| {
            h.dv.as_ref()
                .is_some_and(|d| d.source == *source && d.until <= through.0)
        }) else {
            return Ok(false);
        };
        let h = &self.held[i];
        if let Some(token) = h.token
            && self.client(&h.owner).is_ok()
        {
            self.ack(h.owner.clone(), h.peer, token)?;
        }
        let h = self.held.remove(i).ok_or(Error::Stale)?;
        self.buffered_other -= h.message.len();
        self.dropped = self.dropped.saturating_add(1);
        Ok(true)
    }
}
