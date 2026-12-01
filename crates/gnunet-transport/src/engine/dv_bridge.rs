//! Explicit DV ports into the existing TRANSPORT engine. No method here performs
//! authentication, native IO or durable work. The host port must consume the
//! actual actor's private grant; raw bytes alone never mint that grant.
use super::*;

#[cfg(test)]
mod control_tests;
use crate::dv;
use core::num::NonZeroU64;
use gnunet_types::{Duration, Rejected};
use gnunet_wire::official::message_type::TRANSPORT_RELIABILITY_BOX;
mod direct_queues;
mod paths;
mod rx;
mod sends;
mod tx;
pub use direct_queues::{DirectQueue, DirectQueueObservation, DirectQueues};
pub(super) use paths::InstalledPath;
pub use paths::PathId;
use rx::RxBook;
pub(super) use rx::{HeldSource, NativeOrigin};
pub use rx::{InboxPacket, InboxRefusal, NativeInput};
use sends::{Position as SendPosition, Receipt, SendFrame, Sends};
use tx::TxBook;
pub(super) use tx::VirtualPlan;
pub use tx::{
    FlowDiagnostic, JobDiagnostic, QueueDiagnostic, StagedSend, TransferCancellation,
    TransferDiagnostic, TransferId, TransferOutcome, TransferState, VirtualAttempt, VirtualId,
    VirtualPacket,
};

#[cfg(test)]
pub(in crate::engine) fn test_box_mtu(inner: usize) -> Result<dv::BoxMtu, Error> {
    dv::BoxMtu::new(inner + dv::box_overhead(1)?, 1)
}
#[cfg(test)]
fn test_virtual_path(engine: &Engine, peer: PeerId, now: u64) -> Option<(PathId, dv::BoxMtu)> {
    engine.virtual_path(engine.peers.position(peer)?, now)
}

/// One caller-adopted actual local DV source. Not a remote peer or queue.
#[derive(Clone, Debug)]
pub struct Source {
    instance: Arc<()>,
    serial: NonZeroU64,
}
impl Source {
    /// Internal key for state already scoped to the Engine that minted it.
    pub(super) const fn epoch(&self) -> NonZeroU64 {
        self.serial
    }
}
impl PartialEq for Source {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.instance, &other.instance) && self.serial == other.serial
    }
}
impl Eq for Source {}
/// Original physical ingress debt. Non-Clone; only its owning actor can return
/// it. A decoded sender must never replace carrier in the physical1203 callback.
#[derive(Debug)]
pub struct Ingress {
    source: Source,
    serial: u64,
}
/// Borrowed-owner lookup identity. Cloning it neither consumes nor releases the
/// original physical FC debt; only the non-Clone Ingress can finish that debt.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct IngressId {
    source: Source,
    serial: u64,
}
impl Ingress {
    /// Exact original local source lease, not a new authentication receipt.
    pub fn source(&self) -> &Source {
        &self.source
    }
    /// Read-only identity for same-grant delivery while Actor keeps original J.
    pub fn id(&self) -> IngressId {
        IngressId {
            source: self.source.clone(),
            serial: self.serial,
        }
    }
}
impl IngressId {
    /// Same original local source, with no physical ACK completion authority.
    pub fn source(&self) -> &Source {
        &self.source
    }
}
/// Reserved local flow debt and its exact physical queue.
pub struct Incoming {
    /// Original actual direct queue, not an invented DV queue.
    pub queue: DirectQueue,
    /// Move this value into the actual actor's original J.
    pub origin: Ingress,
}
/// Local admission result, never a remote application acknowledgement.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Delivery {
    /// Existing Flow/control/fragment handler admitted this original inner frame.
    Accepted,
    /// The same original grant was already admitted; it must not be delivered twice.
    AlreadyAccepted,
}
/// Actual disposition of the original communicator FC debt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum IngressEnd {
    /// Actual1203 frame was queued to the original current communicator MQ.
    AckQueued,
    /// Original input requested no FC acknowledgement.
    NoAck,
    /// Original MQ is gone; no acknowledgement was retagged to a replacement.
    OriginalSourceGone,
}
/// Exact one-shot local1209 identity, never an on-wire extension.
#[derive(Clone, Debug)]
pub struct SendId {
    instance: Arc<()>,
    mid: [u8; 8],
}
impl PartialEq for SendId {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.instance, &other.instance) && self.mid == other.mid
    }
}
impl Eq for SendId {}
/// Preflighted immutable1209 body. No queue grant or byte exposure yet.
#[must_use = "admit to the same physical MQ, or discard without committing"]
pub struct PreparedSend {
    queue: DirectQueue,
    bytes: OwnedFrame,
    debit: u64,
    expires: u64,
}
impl PreparedSend {
    /// Complete actual1209 IPC frame length.
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
    /// IPC frames always contain the header and48-byte SEND prefix.
    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }
    /// Exact physical owner fixed at preparation.
    pub fn owner(&self) -> &ClientId {
        &self.queue.owner
    }
}
/// Real communicator result, separate from any local IPC write.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketOutcome {
    /// Original1210 status1 reported the original complete packet written.
    Written,
    /// Original1210 reported a failure. Packet exposure is not recoverable from it.
    Failed(u32),
    /// Original physical MQ was closed, without a terminal packet callback.
    SourceLost,
}
/// Accumulated actual physical facts. Never a target/CORE processing receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SendState {
    /// Actual positive bytes of this original1209 IPC frame reached its MQ.
    pub ipc_exposed: bool,
    /// Complete original1209 frame reached the original communicator MQ.
    pub ipc_written: bool,
    /// Actual original communicator callback or physical MQ loss.
    pub packet: Option<PacketOutcome>,
}
struct IngressRow {
    source: Source,
    serial: u64,
    owner: ClientId,
    carrier: PeerId,
    flow: Option<[u8; 8]>,
    state: IngressState,
}

impl IngressRow {
    fn is_prepared(&self) -> bool {
        matches!(self.state, IngressState::Prepared)
    }
}

enum IngressState {
    Prepared,
    Active(Dispatch),
    Delivered,
    Failed(Error),
}

#[derive(Default)]
enum Dispatch {
    #[default]
    Packet,
    // The ACK was recorded. Retry the suffix of the same Actor grant.
    Reliable,
    // A completed body may combine several grants and needs its own owner.
    Assembly(ReceiveBody),
}
pub(super) struct Book {
    tx: TxBook,
    rx: RxBook,
    source: Option<Source>,
    retiring: bool,
    serial: u64,
    ingresses: Vec<IngressRow>,
    sends: Sends,
}
impl Book {
    pub(super) fn new(limits: Limits, queue_limit: usize) -> Result<Self, Error> {
        slots::check_limit::<IngressRow>(limits.messages)?;
        Ok(Self {
            tx: TxBook::new(limits, queue_limit)?,
            rx: RxBook::new(limits)?,
            source: None,
            retiring: false,
            serial: 0,
            ingresses: Vec::new(),
            sends: Sends::new(limits.messages)?,
        })
    }

    fn release_idle_storage(&mut self) {
        slots::release_empty(&mut self.ingresses);
        self.sends.release_idle_storage(0);
        self.tx.release_idle_storage();
        self.rx.release_idle_storage();
    }

    fn retire_send(&mut self, position: SendPosition) -> Option<Receipt> {
        let row = self.sends.remove(position)?;
        if let Some(chunk) = row.chunk() {
            self.tx.finish_chunk_if(chunk, row.state, |_| true);
        }
        self.release_send_storage();
        Some(row)
    }

    fn release_send_storage(&mut self) {
        let keep = if self.source.is_some() {
            slots::INITIAL_RESERVATION
        } else {
            0
        };
        self.sends.release_idle_storage(keep);
    }

    fn next(&mut self) -> Result<u64, Error> {
        let next = self.serial.checked_add(1).ok_or(Error::Overflow)?;
        self.serial = next;
        Ok(next)
    }
    pub(super) fn source_lost(&mut self, owner: &ClientId) {
        self.sends.source_lost(&mut self.tx, owner);
        self.release_send_storage();
    }
    pub(super) fn sent(
        &mut self,
        owner: &ClientId,
        peer: PeerId,
        queue: u32,
        mid: [u8; 8],
        status: u32,
    ) {
        if self.sends.is_empty() {
            return;
        }
        let outcome = if status == 1 {
            PacketOutcome::Written
        } else {
            PacketOutcome::Failed(status)
        };
        if self
            .sends
            .record_outcome(&mut self.tx, mid, outcome, |original| {
                original.matches_communicator(owner, peer, queue)
            })
        {
            self.release_send_storage();
        }
    }
}
impl Engine {
    /// Adopt a new actual actor/local-identity epoch. This explicit trust port
    /// opens no source and proves no remote identity by itself.
    pub fn dv_attach_source(&mut self, actual_local: PeerId) -> Result<Source, Error> {
        if actual_local != self.identity {
            return Err(Error::Authentication);
        }
        if self.dv_bridge.source.is_some() {
            return Err(Error::Conflict);
        }
        let source = Source {
            instance: self.instance.clone(),
            serial: NonZeroU64::new(self.dv_bridge.next()?).ok_or(Error::Overflow)?,
        };
        self.dv_bridge.retiring = false;
        self.dv_bridge.source = Some(source.clone());
        Ok(source)
    }
    /// Stop new DV work and withdraw virtual visibility, but retain the original
    /// owner gate until its actual native/FC/worker obligations are settled.
    pub fn dv_begin_retire_source(&mut self, source: &Source) -> Result<(), Error> {
        if self.dv_bridge.source.as_ref() != Some(source)
            || !Arc::ptr_eq(&source.instance, &self.instance)
        {
            return Err(Error::Stale);
        }
        self.dv_bridge.retiring = true;
        self.monitor.retire_source(source);
        self.assemblies.discard_source(source.epoch());
        self.dv_clear_paths();
        self.dv_bridge.retire_tx_source();
        for p in 0..self.peers.len() {
            self.refresh_peer(p, self.peer_paths(p, self.last_monotonic))?;
        }
        Ok(())
    }
    /// Original retained local debts, without synthesizing a worker/native fact.
    pub fn dv_source_debts(&self, source: &Source) -> usize {
        self.dv_bridge
            .ingresses
            .iter()
            .filter(|r| &r.source == source)
            .count()
            + self.dv_bridge.tx_debts(source)
            + self
                .held
                .iter()
                .filter(|h| h.dv.as_ref().is_some_and(|d| &d.source == source))
                .count()
    }
    /// Retire the SAME source after its actual actor/PILS/source owner stopped.
    /// Original physical ingress and SEND debts remain until their own outcome.
    pub fn dv_retire_source(&mut self, source: &Source) -> Result<(), Error> {
        if self.dv_bridge.source.as_ref() != Some(source)
            || !Arc::ptr_eq(&source.instance, &self.instance)
        {
            return Err(Error::Stale);
        }
        if self.dv_source_debts(source) != 0 {
            return Err(Error::NotReady);
        }
        self.assemblies.discard_source(source.epoch());
        self.monitor.retire_source(source);
        self.dv_bridge.source = None;
        self.dv_bridge.retiring = false;
        self.dv_clear_paths();
        self.dv_bridge.release_idle_storage();
        for p in 0..self.peers.len() {
            self.refresh_peer(p, self.peer_paths(p, self.last_monotonic))?;
        }
        Ok(())
    }
    pub(in crate::engine) fn dv_check_source(&self, source: &Source) -> Result<(), Error> {
        if !self.dv_bridge.retiring
            && self.dv_bridge.source.as_ref() == Some(source)
            && Arc::ptr_eq(&source.instance, &self.instance)
        {
            Ok(())
        } else {
            Err(Error::Stale)
        }
    }
    pub(in crate::engine) fn dv_flow_in_use(
        &self,
        owner: &ClientId,
        peer: PeerId,
        flow: [u8; 8],
    ) -> bool {
        self.dv_bridge
            .ingresses
            .iter()
            .any(|r| r.owner == *owner && r.carrier == peer && r.flow == Some(flow))
            || self
                .held
                .iter()
                .any(|h| h.owner == *owner && h.peer == peer && h.token == Some(flow))
    }
    /// Active source means the native owner must offer1218/1219 to its real DV
    /// actor before ordinary receive_at, preserving the complete original RX.
    pub fn dv_source_active(&self) -> bool {
        self.dv_bridge.source.is_some()
    }
    /// Business admission state, separate from the original retirement gate.
    pub fn dv_accepting(&self) -> bool {
        self.dv_bridge.source.is_some() && !self.dv_bridge.retiring
    }

    /// Actual business admission state, distinct from a retained cleanup gate.
    pub fn dv_source_accepting(&self) -> bool {
        self.dv_accepting()
    }
    /// Original source for native first-byte attribution, without minting one.
    pub fn dv_current_source(&self) -> Option<&Source> {
        self.dv_bridge.source.as_ref()
    }

    /// Reserve only bounded original FC metadata. The native input is NOT yet
    /// consumed. On actual actor refusal call [`Self::dv_abort_prepared`].
    pub fn dv_prepare_incoming(
        &mut self,
        source: &Source,
        owner: &ClientId,
        input: &[u8],
        times: Times,
    ) -> Result<Incoming, Error> {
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
        } = communicator::Request::decode(input)?
        else {
            return Err(Error::Unsupported);
        };
        if !matches!(
            Frame::decode(message)?.header().message_type().value(),
            dv::LEARN_TYPE | dv::BOX_TYPE
        ) {
            return Err(Error::Unsupported);
        }
        if self.dv_bridge.ingresses.len() == self.limits.messages {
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
        let queue = DirectQueue::from_route(route);
        slots::reserve_vec(&mut self.dv_bridge.ingresses, self.limits.messages)?;
        let serial = self.dv_bridge.next()?;
        self.time_at(times)?;
        self.dv_bridge.ingresses.push(IngressRow {
            source: source.clone(),
            serial,
            owner: owner.clone(),
            carrier: peer,
            flow: flow_control.then_some(flow_id),
            state: IngressState::Prepared,
        });
        Ok(Incoming {
            queue,
            origin: Ingress {
                source: source.clone(),
                serial,
            },
        })
    }
    fn dv_ingress_index(&self, origin: &Ingress) -> Result<usize, Error> {
        self.dv_ingress_id(&origin.id())
    }
    fn dv_ingress_id(&self, origin: &IngressId) -> Result<usize, Error> {
        if !Arc::ptr_eq(&origin.source.instance, &self.instance) {
            return Err(Error::Stale);
        }
        self.dv_bridge
            .ingresses
            .iter()
            .position(|r| r.source == origin.source && r.serial == origin.serial)
            .ok_or(Error::Stale)
    }
    /// Actual native actor admission occurred for this original prepared input.
    /// This trusted port grants no authentication or processing success.
    pub fn dv_input_admitted(&mut self, id: &IngressId) -> Result<(), Error> {
        let i = self.dv_ingress_id(id)?;
        if !self.dv_bridge.ingresses[i].is_prepared() {
            return Err(Error::Conflict);
        }
        self.dv_bridge.ingresses[i].state = IngressState::Active(Dispatch::Packet);
        Ok(())
    }
    /// Zero-admission callback returned its original opaque metadata separately.
    /// Read-only identity can retire only a never-admitted reservation, not FC.
    pub fn dv_abort_prepared(&mut self, id: &IngressId) -> Result<(), Error> {
        let i = self.dv_ingress_id(id)?;
        if !self.dv_bridge.ingresses[i].is_prepared() {
            return Err(Error::Conflict);
        }
        self.dv_bridge.ingresses.swap_remove(i);
        Ok(())
    }
    /// Consume the real actor's original J after termination. Allocation refusal
    /// preserves it; an old source is never acknowledged on a new ClientId.
    pub fn dv_finish_incoming(&mut self, origin: Ingress) -> Result<IngressEnd, Rejected<Ingress>> {
        let result = (|| {
            let i = self.dv_ingress_index(&origin)?;
            let r = &self.dv_bridge.ingresses[i];
            if self.client(&r.owner).is_err() {
                return Ok((i, IngressEnd::OriginalSourceGone));
            }
            let end = if let Some(flow) = r.flow {
                self.ack(r.owner.clone(), r.carrier, flow)?;
                IngressEnd::AckQueued
            } else {
                IngressEnd::NoAck
            };
            Ok((i, end))
        })();
        match result {
            Ok((i, end)) => {
                let row = self.dv_bridge.ingresses.swap_remove(i);
                if let IngressState::Active(Dispatch::Assembly(body)) = row.state {
                    self.buffered_other -= body.len();
                }
                Ok(end)
            }
            Err(reason) => Err(Rejected {
                reason,
                value: origin,
            }),
        }
    }
    /// Trusted-host port: offer the actual private BOX grant with its original
    /// physical ingress. The host must check the grant's binding and bounds.
    /// Refusal preserves the backing allocation. Retry with the same grant;
    /// a reliable suffix can already have its ACK recorded.
    pub fn dv_deliver(
        &mut self,
        origin: &IngressId,
        peer: PeerId,
        mut input: FrameInput<'_>,
        times: Times,
        signer: &mut impl Signer,
    ) -> Result<Delivery, Error> {
        self.dv_check_source(&origin.source)?;
        let i = self.dv_ingress_id(origin)?;
        match self.dv_bridge.ingresses[i].state {
            IngressState::Prepared => return Err(Error::NotReady),
            IngressState::Delivered => return Ok(Delivery::AlreadyAccepted),
            IngressState::Failed(reason) => return Err(reason),
            IngressState::Active(_) => {}
        }

        self.validate_times(times)?;
        if signer.identity() != self.identity {
            return Err(Error::Authentication);
        }
        let kind = Frame::decode(input.bytes())?.header().message_type();
        if matches!(kind.value(), dv::LEARN_TYPE | dv::BOX_TYPE | 1303) {
            return Err(Error::Unsupported);
        }
        // A genuine authenticated BOX can carry FLOW, acknowledgements or a
        // response to our original direct challenge before a reverse DV route
        // exists. Dispatch control without promoting the sender to connected;
        // final payload delivery separately requires a current usable route.
        self.time_at(times)?;
        let IngressState::Active(dispatch) = &mut self.dv_bridge.ingresses[i].state else {
            return Err(Error::Conflict);
        };
        let mut dispatch = core::mem::take(dispatch);
        if let Dispatch::Assembly(body) = &dispatch {
            self.buffered_other -= body.len();
        }
        let result = self.dv_dispatch(
            peer,
            &mut input,
            kind == TRANSPORT_RELIABILITY_BOX,
            &mut dispatch,
            times,
            signer,
        );
        self.dv_bridge.ingresses[i].state = match result {
            Ok(()) => IngressState::Delivered,
            Err(Error::WouldBlock | Error::NotReady | Error::Capacity) => {
                if let Dispatch::Assembly(body) = &dispatch {
                    self.buffered_other += body.len();
                }
                IngressState::Active(dispatch)
            }
            Err(reason) => IngressState::Failed(reason),
        };
        result.map(|()| Delivery::Accepted)
    }
    fn dv_dispatch(
        &mut self,
        peer: PeerId,
        input: &mut FrameInput<'_>,
        reliable: bool,
        dispatch: &mut Dispatch,
        times: Times,
        signer: &mut impl Signer,
    ) -> Result<(), Error> {
        // The actor already budgets the original grant. Check Engine room
        // without reserving a second body if CORE cannot admit it yet.
        if reliable
            && !matches!(dispatch, Dispatch::Assembly(_))
            && p2p::Reliable::decode(input.bytes())?.message.len()
                > self.limits.bytes.saturating_sub(self.buffered_bytes())
        {
            return Err(Error::Capacity);
        }
        match dispatch {
            Dispatch::Packet => match self.network_box(peer, input, times, signer)? {
                NetworkStep::Decapsulated { inner, .. } => {
                    *dispatch = match inner {
                        InnerMessage::Suffix => Dispatch::Reliable,
                        InnerMessage::Owned(body) => Dispatch::Assembly(body),
                    };
                }
                step => return Self::dv_delivery_result(step),
            },
            Dispatch::Reliable => {
                if !reliable {
                    return Err(Error::Conflict);
                }
                input.skip_prefix(p2p::RELIABLE_HEADER_LEN)?;
            }
            Dispatch::Assembly(_) => {}
        }
        let step = match dispatch {
            Dispatch::Reliable => self.network_box(peer, input, times, signer)?,
            Dispatch::Assembly(body) => {
                // Assembly charge was just released. Reserve room to retain the
                // complete body again if its inner dispatch is deferred.
                if body.len() > self.limits.bytes.saturating_sub(self.buffered_bytes()) {
                    return Err(Error::TooLarge);
                }
                self.network_box(peer, &mut body.input()?, times, signer)?
            }
            Dispatch::Packet => return Err(Error::Conflict),
        };
        Self::dv_delivery_result(step)
    }
    fn dv_delivery_result(step: NetworkStep) -> Result<(), Error> {
        match step {
            NetworkStep::Processed(_) => Ok(()),
            NetworkStep::LocalFailure(reason) => Err(reason),
            NetworkStep::Decapsulated { .. } | NetworkStep::Diverted => Err(Error::Malformed),
        }
    }
    /// Prepare one whole already-created DV packet for its ACTUAL selected
    /// direct queue. Larger packets explicitly require the shared fragmentation
    /// path; this method never invents a queue or silently truncates/reseals.
    pub fn dv_prepare_send(
        &self,
        queue: &DirectQueue,
        input: &[u8],
        without_fc: bool,
        remaining: Duration,
        times: Times,
    ) -> Result<PreparedSend, Error> {
        self.validate_times(times)?;
        let q = self.dv_queue_index(queue, times.monotonic().0)?;
        let frame = Frame::decode(input)?;
        if !matches!(
            frame.header().message_type().value(),
            dv::LEARN_TYPE | dv::BOX_TYPE
        ) {
            return Err(Error::Unsupported);
        }
        if input.len()
            > (self.routes[q].description.mtu as usize).min(communicator::MAX_INCOMING_MESSAGE_LEN)
        {
            return Err(Error::TooLarge);
        }
        if !self.routes[q].unlimited && self.routes[q].available == 0 {
            return Err(Error::WouldBlock);
        }
        if self.dv_bridge.sends.len() == self.limits.messages
            || self.callbacks.len() >= self.limits.messages + self.limits.control_messages
        {
            return Err(Error::Capacity);
        }
        let p = self.peers.position(queue.peer).ok_or(Error::Stale)?;
        let debit = if without_fc {
            0
        } else {
            u64::try_from(input.len()).map_err(|_| Error::Overflow)?
        };
        let used = self.peers[p]
            .outbound_used
            .checked_add(debit)
            .ok_or(Error::Overflow)?;
        if used > self.peers[p].outbound_window && !without_fc {
            return Err(Error::WouldBlock);
        }
        let expires = times
            .monotonic()
            .0
            .checked_add(remaining.0)
            .filter(|t| *t != u64::MAX && remaining.0 > 0)
            .ok_or(Error::Deadline)?;
        let mid = self
            .message_serial
            .checked_add(1)
            .ok_or(Error::Overflow)?
            .to_be_bytes();
        let bytes = SendPrefix::new(queue.queue, mid, queue.peer, input.len())?.frame(input)?;
        Ok(PreparedSend {
            queue: queue.clone(),
            bytes,
            debit,
            expires,
        })
    }
    /// Commit immediately before the already-reserved actual native enqueue.
    /// On zero-admission enqueue failure dv_unsent rolls back this exact debit.
    pub fn dv_commit_send(
        &mut self,
        prepared: PreparedSend,
        times: Times,
    ) -> Result<(SendId, ClientId, OwnedFrame), Rejected<PreparedSend>> {
        let checked = (|| {
            self.validate_times(times)?;
            let q = self.dv_queue_index(&prepared.queue, times.monotonic().0)?;
            let mid = SendPrefix::message_id(&prepared.bytes)?;
            if mid
                != self
                    .message_serial
                    .checked_add(1)
                    .ok_or(Error::Overflow)?
                    .to_be_bytes()
                || times.monotonic().0 >= prepared.expires
            {
                return Err(Error::Stale);
            }
            if self.dv_bridge.sends.len() == self.limits.messages
                || self.callbacks.len() >= self.limits.messages + self.limits.control_messages
            {
                return Err(Error::Capacity);
            }
            if !self.routes[q].unlimited && self.routes[q].available == 0 {
                return Err(Error::WouldBlock);
            }
            let p = self
                .peers
                .position(prepared.queue.peer)
                .ok_or(Error::Stale)?;
            let used = self.peers[p]
                .outbound_used
                .checked_add(prepared.debit)
                .ok_or(Error::Overflow)?;
            if prepared.debit != 0 && used > self.peers[p].outbound_window {
                return Err(Error::WouldBlock);
            }
            self.routes[q]
                .inflight
                .checked_add(1)
                .ok_or(Error::Overflow)?;
            self.dv_bridge.sends.reserve(self.limits.messages)?;
            Ok((q, p, used, mid))
        })();
        let (q, p, used, mid) = match checked {
            Ok(v) => v,
            Err(reason) => {
                return Err(Rejected {
                    reason,
                    value: prepared,
                });
            }
        };
        let id = SendId {
            instance: self.instance.clone(),
            mid,
        };
        let slot = match self
            .callbacks
            .reserve(self.limits.messages + self.limits.control_messages)
        {
            Ok(slot) => slot,
            Err(reason) => {
                return Err(Rejected {
                    reason,
                    value: prepared,
                });
            }
        };
        self.routes[q].inflight += 1;
        if !self.routes[q].unlimited {
            self.routes[q].available -= 1;
        }
        self.peers[p].outbound_used = used;
        self.message_serial = u64::from_be_bytes(mid);
        slot.commit(Attempt {
            key: AttemptKey {
                owner: prepared.queue.owner.clone(),
                peer_slot: p,
                queue: prepared.queue.queue,
                route: prepared.queue.route,
                message_id: mid,
            },
            retired: false,
            remote_record: None,
            bytes: prepared.bytes.len() - communicator::SEND_PREFIX_LEN,
            expires: prepared.expires,
        });
        self.dv_bridge.sends.push(
            mid,
            Receipt::standalone(
                prepared.queue.clone(),
                prepared.debit,
                !self.routes[q].unlimited,
            ),
        );
        self.commit_time(times);
        Ok((id, prepared.queue.owner, prepared.bytes))
    }
    fn dv_send_position(&self, id: &SendId) -> Result<SendPosition, Error> {
        if !Arc::ptr_eq(&id.instance, &self.instance) {
            return Err(Error::Stale);
        }
        self.dv_bridge.sends.position(id.mid).ok_or(Error::Stale)
    }

    fn dv_send_receipt(&self, id: &SendId) -> Result<&Receipt, Error> {
        self.dv_bridge
            .sends
            .at(self.dv_send_position(id)?)
            .ok_or(Error::Stale)
    }
    /// Original native1209 byte callback, not a packet send acknowledgement.
    pub fn dv_ipc_progress(
        &mut self,
        id: &SendId,
        bytes: usize,
        complete: bool,
    ) -> Result<(), Error> {
        let position = self.dv_send_position(id)?;
        if bytes == 0 {
            return Err(Error::InvalidInput);
        }
        let row = self.dv_bridge.sends.at_mut(position).ok_or(Error::Stale)?;
        row.state.ipc_exposed = true;
        row.state.ipc_written |= complete;
        if let Some(chunk) = row.chunk() {
            self.dv_bridge.tx.note_chunk_exposed(chunk.job);
        }
        Ok(())
    }
    /// Read retained actual facts without retiring its original callback row.
    pub fn dv_send_state(&self, id: &SendId) -> Result<SendState, Error> {
        Ok(self.dv_send_receipt(id)?.state)
    }
    /// Original physical owner, also available after its actual source is lost.
    pub fn dv_send_owner(&self, id: &SendId) -> Result<&ClientId, Error> {
        self.dv_send_receipt(id)?
            .queue(&self.dv_bridge.tx)
            .map(DirectQueue::owner)
            .ok_or(Error::Stale)
    }
    /// Actual native queue admission failed with zero exposure. No packet was
    /// admitted; restore only this original unspent queue/Flow debit.
    pub fn dv_unsent(&mut self, id: SendId) -> Result<(), Error> {
        let position = self.dv_send_position(&id)?;
        let row = self.dv_bridge.sends.at(position).ok_or(Error::Stale)?;
        if row.state.ipc_exposed || row.state.packet.is_some() {
            return Err(Error::Conflict);
        }
        let queue = row.queue(&self.dv_bridge.tx).ok_or(Error::Stale)?;
        if let Some(q) = self.routes.by_serial_mut(queue.route) {
            q.inflight = q.inflight.checked_sub(1).ok_or(Error::Overflow)?;
            if row.queue_debit && !q.unlimited {
                q.available = q.available.checked_add(1).ok_or(Error::Overflow)?;
            }
        }
        if let Some(p) = self.peers.find_mut(queue.peer) {
            p.outbound_used = p
                .outbound_used
                .checked_sub(row.debit())
                .ok_or(Error::Overflow)?;
        }
        self.callbacks.remove_active(id.mid);
        drop(self.dv_bridge.retire_send(position));
        Ok(())
    }
    /// Retire only an actual original terminal packet/source fact. The bounded
    /// existing Engine completed-attempt table remains its callback tombstone.
    pub fn dv_take_send(&mut self, id: SendId) -> Result<SendState, Rejected<SendId>> {
        let result = self.dv_send_position(&id).and_then(|position| {
            let row = self.dv_bridge.sends.at(position).ok_or(Error::Stale)?;
            if row.state.packet.is_none() {
                return Err(Error::NotReady);
            }
            self.dv_bridge
                .retire_send(position)
                .map(|row| row.state)
                .ok_or(Error::Stale)
        });
        match result {
            Ok(state) => Ok(state),
            Err(reason) => Err(Rejected { reason, value: id }),
        }
    }
}
