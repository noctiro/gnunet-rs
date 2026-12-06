//! Typed owner for official CORE application/monitor IPC, without service logic.
//! Pure layouts live in `gnunet_wire::official::core` and are re-exported here.
use core::num::NonZeroU64;
use gnunet_types::{Error, Rejected};
pub use gnunet_wire::official::core::{
    ClassOrder, Direction, FULL_INBOUND, FULL_OUTBOUND, HEADER_INBOUND, HEADER_OUTBOUND, KxState,
    MAX_SEND_BYTES, MessageTypes, PeerClass, PeerId, Request, Response, Traffic,
};
use gnunet_wire::official::core::{SEND_PREFIX, SEND_REQUEST_LEN, SendFrame, SendMessages};

mod peers;
mod send_slots;
pub use peers::{Peer, PeerSlot};
use peers::{PeerAllocation, Peers};
pub use send_slots::SendSlot;
use send_slots::SendSlots;

/// Stable, non-zero-sized brand storage for one application or monitor client.
#[derive(Debug)]
pub struct Instance {
    _marker: u8,
}
impl Instance {
    /// Fresh client identity; keep outside the client while any token exists.
    #[must_use]
    pub const fn new() -> Self {
        Self { _marker: 0 }
    }
}
impl Default for Instance {
    fn default() -> Self {
        Self::new()
    }
}
/// Original physical CORE service connection, never a serialized request field.
#[derive(Clone, Copy, Debug)]
pub struct ConnectionEpoch<'a> {
    owner: &'a Instance,
    value: u64,
}
impl PartialEq for ConnectionEpoch<'_> {
    fn eq(&self, other: &Self) -> bool {
        ::core::ptr::eq(self.owner, other.owner) && self.value == other.value
    }
}
impl Eq for ConnectionEpoch<'_> {}
impl ConnectionEpoch<'_> {
    /// Diagnostic local generation; a value alone is not authority.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.value
    }
}
/// Original local send operation, distinct from its finite wire correlation value.
#[derive(Clone, Copy, Debug)]
pub struct SendId<'a> {
    owner: &'a Instance,
    slot: SendSlot,
    sequence: NonZeroU64,
}
impl PartialEq for SendId<'_> {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.owner, other.owner)
            && self.slot == other.slot
            && self.sequence == other.sequence
    }
}
impl Eq for SendId<'_> {}
impl SendId<'_> {
    /// Stable metadata slot. A lookup must still compare the complete send ID.
    #[must_use]
    pub const fn slot(self) -> SendSlot {
        self.slot
    }

    /// Local admission order within this client, independent of wire request IDs
    /// and physical reconnects. It grants no authority without the full ID.
    #[must_use]
    pub const fn sequence(self) -> NonZeroU64 {
        self.sequence
    }
}
/// Retained payload source for an original operation. It may be a host Vec/Box,
/// a borrowed no_std slice or another AsRef source. Request admission locks only
/// metadata/length; the body is prepared once after READY and may be generated then.
/// No Clone or mutable access to the source is provided by this owner.
#[must_use = "retain the operation until completion or explicit cancellation"]
pub struct SendOperation<'a, T> {
    id: SendId<'a>,
    source: T,
}
impl<'a, T> SendOperation<'a, T> {
    /// Stable route to the original operation, without exposing a wire permit.
    #[must_use]
    pub const fn id(&self) -> SendId<'a> {
        self.id
    }
    /// Borrow the retained source without taking ownership from its operation.
    #[must_use]
    pub const fn source(&self) -> &T {
        &self.source
    }
}
/// One encoded immutable payload frame. Keep this lease through partial writes.
/// Encoding cannot be repeated for the same operation after this is admitted.
#[must_use = "retain the original immutable frame across partial or canceled IO waits"]
pub struct PreparedFrame<'owner, 'frame> {
    send: SendId<'owner>,
    bytes: &'frame [u8],
}
impl<'owner> PreparedFrame<'owner, '_> {
    /// Original local operation for actual write progress.
    #[must_use]
    pub const fn send(&self) -> SendId<'owner> {
        self.send
    }
    /// Frozen original bytes. Their backing output cannot be mutated during this lease.
    #[must_use]
    pub const fn bytes(&self) -> &[u8] {
        self.bytes
    }
}
/// A local operation result; there is no remote application-delivery ACK in this IPC.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SendOutcome {
    /// All original CORE_SEND bytes were actually written to the service socket.
    Written,
    /// The matching READY explicitly rejected the request with size zero.
    Rejected,
    /// The host canceled before transmitting any CORE_SEND byte.
    CancelledBeforePayload,
    /// A started original frame drained after local cancellation; delivery is uncertain.
    CancelledAfterWrite,
    /// The original peer generation disappeared.
    PeerDisconnected,
    /// The original service socket was retired, possibly after partial IO.
    ConnectionLost,
}
/// Return original owned source and its actual local result together.
pub struct SendCompletion<T> {
    /// Original caller-owned payload source, not a new copy or regenerated view.
    pub source: T,
    /// Local result, distinct from network/application delivery.
    pub outcome: SendOutcome,
}
/// One application event. Borrowed traffic survives only its input frame's lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event<'owner, 'frame> {
    /// Genuine INIT_REPLY; the service's local identity is a loopback peer.
    Ready {
        /// Current local peer generation.
        local: Peer<'owner>,
        /// Last observed identity on a previous connection, if any.
        previous_identity: Option<PeerId>,
    },
    /// A remote peer is available.
    Connected(Peer<'owner>),
    /// A remote peer disappeared.
    Disconnected {
        /// Original peer generation.
        peer: Peer<'owner>,
        /// Original send if its outcome is terminal and it can be finished now.
        /// A partially written frame still has to drain or lose its socket.
        terminal: Option<SendId<'owner>>,
    },
    /// Matching send permission; the original operation owns its payload source.
    SendReady {
        /// Original local operation.
        send: SendId<'owner>,
        /// Nonzero permitted bytes, at least the original requested size.
        capacity: u16,
    },
    /// Matching zero-size READY; consume the retained operation with `finish`.
    Rejected(SendId<'owner>),
    /// READY for a canceled/superseded or already handled original request.
    IgnoredReady {
        /// Current peer identity.
        peer: PeerId,
        /// Original echoed finite wire correlation number.
        request_id: u16,
    },
    /// An actual full message or explicitly incomplete observational preview.
    Traffic {
        /// Sender for inbound, receiver for outbound.
        peer: PeerId,
        /// Current app peer when announced; observational options can expose others.
        connection: Option<Peer<'owner>>,
        /// Direction selected by the actual response identifier.
        direction: Direction,
        /// Full message or header-only preview; no synthetic payload is supplied.
        traffic: Traffic<'frame>,
    },
    /// C's redundant self connect/disconnect notification is ignored.
    IgnoredSelfNotification,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Phase {
    Offline,
    Initializing,
    Ready,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum SendPhase {
    AwaitReady,
    Ready,
    Rejected,
    Payload,
}
#[derive(Clone, Copy)]
struct SendRecord {
    peer: PeerAllocation,
    serial: u64,
    size: u16,
    priority: u32,
    deadline: u64,
    phase: SendPhase,
    written: usize,
    cancelled: bool,
    peer_lost: bool,
    connection_lost: bool,
}
impl SendRecord {
    fn outcome(&self) -> Option<SendOutcome> {
        if self.connection_lost {
            return Some(SendOutcome::ConnectionLost);
        }
        if self.phase == SendPhase::Rejected {
            return Some(SendOutcome::Rejected);
        }
        if self.phase != SendPhase::Payload || (self.peer_lost && self.written == 0) {
            return self.peer_lost.then_some(SendOutcome::PeerDisconnected);
        }
        if self.written != SEND_PREFIX + usize::from(self.size) {
            return None;
        }
        Some(if self.cancelled {
            SendOutcome::CancelledAfterWrite
        } else if self.peer_lost {
            SendOutcome::PeerDisconnected
        } else {
            SendOutcome::Written
        })
    }
}
/// One bounded application client. P includes the local loopback peer, live peers
/// and unresolved per-PID request frontiers across same-MQ peer generations.
/// S bounds retained sends, including completed operations until
/// [`CoreClient::finish`] or [`CoreClient::cancel_unwritten`] returns their source.
/// A lost MQ does not release the send's slot. Unsettled wire IDs may require
/// explicit physical retirement. Actual sockets, immutable frames and retries
/// are host-owned.
pub struct CoreClient<'a, const P: usize, const S: usize> {
    instance: &'a Instance,
    options: u32,
    types: &'a [u16],
    order: ClassOrder,
    epoch: u64,
    phase: Phase,
    last_identity: Option<PeerId>,
    peers: Peers<P>,
    sends: SendSlots<S>,
}
impl<'a, const P: usize, const S: usize> CoreClient<'a, P, S> {
    /// Select bounded metadata, current class ABI and subscriptions. No IO occurs.
    pub fn new(
        instance: &'a mut Instance,
        order: ClassOrder,
        options: u32,
        types: &'a [u16],
    ) -> Result<Self, Error> {
        Self::with_send_limit(instance, order, options, types, S)
    }
    /// Restrict allocated send coordinates to the given prefix of the fixed
    /// table. A host can reserve matching source metadata for just this limit.
    pub fn with_send_limit(
        instance: &'a mut Instance,
        order: ClassOrder,
        options: u32,
        types: &'a [u16],
        send_limit: usize,
    ) -> Result<Self, Error> {
        if send_limit == 0 || send_limit > S || u32::try_from(send_limit).is_err() {
            return Err(Error::Capacity);
        }
        if options & !gnunet_wire::official::core::OPTIONS != 0 {
            return Err(Error::Unsupported);
        }
        if types.len() > (usize::from(u16::MAX) - 8) / 2 {
            return Err(Error::TooLarge);
        }
        Ok(Self {
            instance,
            options,
            types,
            order,
            epoch: 0,
            phase: Phase::Offline,
            last_identity: None,
            peers: Peers::new()?,
            sends: SendSlots::new(send_limit),
        })
    }
    /// Admit INIT on a real connected MQ. The host must retain its exact frame
    /// before waiting. Only an actual INIT_REPLY authorizes application operations.
    pub fn begin(&mut self, output: &mut [u8]) -> Result<(ConnectionEpoch<'a>, usize), Error> {
        if self.phase != Phase::Offline {
            return Err(Error::Conflict);
        }
        let epoch = self.epoch.checked_add(1).ok_or(Error::Capacity)?;
        let len = Request::Init {
            options: self.options,
            types: MessageTypes::new(self.types),
        }
        .encode(output)?;
        self.epoch = epoch;
        self.phase = Phase::Initializing;
        Ok((self.epoch_token(), len))
    }
    fn epoch_token(&self) -> ConnectionEpoch<'a> {
        ConnectionEpoch {
            owner: self.instance,
            value: self.epoch,
        }
    }
    fn epoch_valid(&self, epoch: ConnectionEpoch<'_>) -> Result<(), Error> {
        if !::core::ptr::eq(self.instance, epoch.owner) || epoch.value != self.epoch {
            Err(Error::Stale)
        } else if self.phase == Phase::Offline {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }
    fn peer_allocation(&self, peer: Peer<'_>) -> Result<PeerAllocation, Error> {
        if self.phase != Phase::Ready || !peer.on(self.epoch_token()) {
            return Err(Error::Stale);
        }
        Ok(peer.allocation)
    }

    fn live_identity(&self, allocation: PeerAllocation) -> Result<PeerId, Error> {
        if self.phase != Phase::Ready || allocation.epoch != self.epoch {
            return Err(Error::Stale);
        }
        self.peers
            .live(allocation)
            .map(|(identity, _)| identity)
            .ok_or(Error::Stale)
    }
    /// Find a currently available peer, including local self-loopback.
    #[must_use]
    pub fn peer(&self, identity: PeerId) -> Option<Peer<'a>> {
        self.peers.peer(self.epoch_token(), identity)
    }
    /// Process one complete actual response. Unknown/malformed input retires the
    /// connection; capacity refusal requires the host to retain/retry its input.
    pub fn receive<'frame>(
        &mut self,
        epoch: ConnectionEpoch<'_>,
        input: &'frame [u8],
    ) -> Result<Event<'a, 'frame>, Error> {
        self.epoch_valid(epoch)?;
        let result =
            Response::decode(input, self.order).and_then(|response| self.response(response));
        if matches!(
            result,
            Err(Error::Malformed | Error::Truncated | Error::InvalidInput | Error::Unsupported)
        ) {
            self.retire();
        }
        result
    }
    fn response<'frame>(&mut self, response: Response<'frame>) -> Result<Event<'a, 'frame>, Error> {
        if let Response::InitReply { identity, class } = response {
            if self.phase != Phase::Initializing {
                return Err(Error::Malformed);
            }
            let local = self.peers.connect(self.epoch_token(), identity, class)?;
            let previous_identity = self.last_identity;
            self.last_identity = Some(identity);
            self.phase = Phase::Ready;
            return Ok(Event::Ready {
                local,
                previous_identity,
            });
        }
        if self.phase != Phase::Ready {
            return Err(Error::Malformed);
        }
        match response {
            Response::Connected { peer, class } => {
                if Some(peer) == self.last_identity {
                    return Ok(Event::IgnoredSelfNotification);
                }
                let peer = self.peers.connect(self.epoch_token(), peer, class)?;
                Ok(Event::Connected(peer))
            }
            Response::Disconnected(identity) => {
                if Some(identity) == self.last_identity {
                    return Ok(Event::IgnoredSelfNotification);
                }
                let epoch = self.epoch_token();
                let entry = self.peers.entry(identity).ok_or(Error::Malformed)?;
                let peer = entry.peer(epoch).ok_or(Error::Malformed)?;
                let terminal = if let Some((slot, allocation)) = entry.active(self.epoch) {
                    let (sequence, record) = self.sends.current_mut(slot).ok_or(Error::Stale)?;
                    if record.peer != allocation {
                        return Err(Error::Stale);
                    }
                    if record.outcome().is_none() {
                        record.peer_lost = true;
                    }
                    record.outcome().map(|_| SendId {
                        owner: self.instance,
                        slot,
                        sequence,
                    })
                } else {
                    None
                };
                entry.disconnect();
                Ok(Event::Disconnected { peer, terminal })
            }
            Response::SendReady {
                peer,
                request_id,
                size,
            } => self.ready(peer, request_id, size),
            Response::Traffic {
                direction,
                peer,
                traffic,
            } => {
                let observation = match direction {
                    Direction::Inbound => self.options & (FULL_INBOUND | HEADER_INBOUND),
                    Direction::Outbound => self.options & (FULL_OUTBOUND | HEADER_OUTBOUND),
                };
                if observation == 0 && direction == Direction::Outbound {
                    return Err(Error::Malformed);
                }
                let connection = self.peer(peer);
                if observation == 0 && connection.is_none() {
                    return Err(Error::Malformed);
                }
                if matches!(traffic, Traffic::Header(_)) && observation == 0 {
                    return Err(Error::Malformed);
                }
                Ok(Event::Traffic {
                    peer,
                    connection,
                    direction,
                    traffic,
                })
            }
            _ => Err(Error::Unsupported),
        }
    }
    fn ready(
        &mut self,
        identity: PeerId,
        request_id: u16,
        size: u16,
    ) -> Result<Event<'a, 'static>, Error> {
        let entry = self.peers.entry(identity).ok_or(Error::Malformed)?;
        let ignore = Event::IgnoredReady {
            peer: identity,
            request_id,
        };
        let Some(serial) = entry.reply(request_id) else {
            return Ok(ignore);
        };
        if let Some((slot, allocation)) = entry.active(self.epoch) {
            let (sequence, record) = self.sends.current_mut(slot).ok_or(Error::Stale)?;
            if record.peer != allocation {
                return Err(Error::Stale);
            }
            if record.serial == serial && record.phase == SendPhase::AwaitReady {
                if size != 0 && size < record.size {
                    return Err(Error::Malformed);
                }
                record.phase = if size == 0 {
                    SendPhase::Rejected
                } else {
                    SendPhase::Ready
                };
                entry.advance(serial);
                let send = SendId {
                    owner: self.instance,
                    slot,
                    sequence,
                };
                return Ok(if size == 0 {
                    Event::Rejected(send)
                } else {
                    Event::SendReady {
                        send,
                        capacity: size,
                    }
                });
            }
        }
        // A real ordered READY also retires older canceled requests' possible replies.
        entry.advance(serial);
        Ok(ignore)
    }
    fn validate_send(
        local: Option<PeerId>,
        peer: PeerId,
        bytes: &[u8],
    ) -> Result<SendMessages<'_>, Error> {
        let messages = SendMessages::decode(bytes)?;
        if Some(peer) != local {
            messages.check_remote()?;
        }
        Ok(messages)
    }
    /// Observe whether this exact current peer can admit request metadata now.
    /// This read-only capacity observation is not a reservation, wire SendReady,
    /// physical write or remote acknowledgement. Actual request_send still
    /// validates the immutable source and may refuse without consuming it.
    pub fn request_available(&self, peer: Peer<'_>) -> Result<bool, Error> {
        Ok(self.peer_request_available(peer)? && self.send_slot_available())
    }
    /// Check generation, active request and request frontier separately from
    /// the send slots shared by all peers.
    pub fn peer_request_available(&self, peer: Peer<'_>) -> Result<bool, Error> {
        let allocation = self.peer_allocation(peer)?;
        let (_, live) = self.peers.live(allocation).ok_or(Error::Stale)?;
        match live.next_request() {
            Ok(_) => Ok(true),
            Err(Error::WouldBlock | Error::Capacity) => Ok(false),
            Err(error) => Err(error),
        }
    }
    /// Observe whether a shared send slot is vacant and can issue a new ID.
    #[must_use]
    pub const fn send_slot_available(&self) -> bool {
        self.sends.available()
    }
    /// Admit a request and retain its source. Only metadata/length is fixed now;
    /// body bytes are frozen exactly once by `prepare_payload` after matching READY.
    /// Preflight the host MQ before calling; the admitted request must drain even
    /// if this operation is canceled, because there is no wire cancellation.
    pub fn request_send<T: AsRef<[u8]>>(
        &mut self,
        peer: Peer<'a>,
        priority: u32,
        deadline: u64,
        source: T,
        output: &mut [u8],
    ) -> Result<(SendOperation<'a, T>, usize), Rejected<T>> {
        self.request_send_with_reservation(peer, priority, deadline, source, output, |_| Ok(()))
    }

    /// Admit a request after the host reserves backing for its selected send slot.
    /// The slot passed to `reserve` is a table coordinate, not an operation ID.
    /// Reserve storage only; the host installs the source after admission succeeds.
    ///
    /// # Errors
    /// A refusal returns the original source without advancing the peer's wire
    /// request frontier, consuming the slot, or encoding output.
    pub fn request_send_with_reservation<T: AsRef<[u8]>>(
        &mut self,
        peer: Peer<'a>,
        priority: u32,
        deadline: u64,
        source: T,
        output: &mut [u8],
        reserve: impl FnOnce(SendSlot) -> Result<(), Error>,
    ) -> Result<(SendOperation<'a, T>, usize), Rejected<T>> {
        if output.len() < SEND_REQUEST_LEN {
            return Err(Rejected {
                value: source,
                reason: Error::Capacity,
            });
        }
        let prepared = (|| {
            let peer_allocation = self.peer_allocation(peer)?;
            let local = self.last_identity;
            let live = self.peers.live_mut(peer_allocation).ok_or(Error::Stale)?;
            let serial = live.next_request()?;
            let (allocation, len) = self.sends.admit(|slot| {
                let messages = Self::validate_send(local, peer.identity(), source.as_ref())?;
                let size = u16::try_from(messages.bytes().len()).map_err(|_| Error::TooLarge)?;
                reserve(slot)?;
                let len = Request::SendRequest {
                    peer: peer.identity(),
                    priority,
                    deadline,
                    size,
                    request_id: serial as u16,
                }
                .encode(output)?;
                Ok((
                    SendRecord {
                        peer: peer_allocation,
                        serial,
                        size,
                        priority,
                        deadline,
                        phase: SendPhase::AwaitReady,
                        written: 0,
                        cancelled: false,
                        peer_lost: false,
                        connection_lost: false,
                    },
                    len,
                ))
            })?;
            live.admit(serial, allocation.slot);
            Ok((allocation, len))
        })();
        let (allocation, len) = match prepared {
            Ok(value) => value,
            Err(reason) => {
                return Err(Rejected {
                    value: source,
                    reason,
                });
            }
        };
        let id = SendId {
            owner: self.instance,
            slot: allocation.slot,
            sequence: allocation.sequence,
        };
        Ok((SendOperation { id, source }, len))
    }
    fn send_index(&self, id: SendId<'_>) -> Result<SendSlot, Error> {
        if !core::ptr::eq(self.instance, id.owner) {
            return Err(Error::Stale);
        }
        self.sends
            .contains(id.slot, id.sequence)
            .then_some(id.slot)
            .ok_or(Error::Stale)
    }
    /// Freeze the source's current complete body once. A source whose AsRef view
    /// changes length is rejected; same-length deferred generation is supported.
    /// The returned immutable frame, not T, is the authority for later IO.
    pub fn prepare_payload<'frame, T: AsRef<[u8]>>(
        &mut self,
        operation: &SendOperation<'a, T>,
        output: &'frame mut [u8],
    ) -> Result<PreparedFrame<'a, 'frame>, Error> {
        self.admit_payload_with_capacity(operation, output.len(), |send, frame| {
            let len = frame.encode(output)?;
            Ok(PreparedFrame {
                send,
                bytes: &output[..len],
            })
        })
    }

    /// Admit the validated CORE_SEND through a host's immutable output queue.
    /// The callback may copy the frame or retain the exact original body with
    /// its prefix. Return an error only if no output was admitted. Such a refusal
    /// leaves READY available for retry; success commits it for actual writes.
    pub fn admit_payload<T: AsRef<[u8]>, R>(
        &mut self,
        operation: &SendOperation<'a, T>,
        admit: impl FnOnce(SendId<'a>, SendFrame<'_>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        self.admit_payload_with_capacity(operation, SEND_PREFIX + MAX_SEND_BYTES, admit)
    }

    fn admit_payload_with_capacity<T: AsRef<[u8]>, R>(
        &mut self,
        operation: &SendOperation<'a, T>,
        capacity: usize,
        admit: impl FnOnce(SendId<'a>, SendFrame<'_>) -> Result<R, Error>,
    ) -> Result<R, Error> {
        let index = self.send_index(operation.id)?;
        let record = self.sends.record(index).ok_or(Error::Stale)?;
        if record.outcome().is_some() {
            return Err(Error::Closed);
        }
        if record.phase != SendPhase::Ready {
            return Err(Error::NotReady);
        }
        let peer = self.live_identity(record.peer)?;
        if capacity < SEND_PREFIX + usize::from(record.size) {
            return Err(Error::Capacity);
        }
        let messages = operation.source.as_ref();
        if messages.len() != usize::from(record.size) {
            return Err(Error::InvalidInput);
        }
        let messages = Self::validate_send(self.last_identity, peer, messages)?;
        let frame = SendFrame::from_messages(record.priority, record.deadline, peer, messages)?;
        let record = self.sends.record_mut(index).ok_or(Error::Stale)?;
        let admitted = admit(operation.id, frame)?;
        record.phase = SendPhase::Payload;
        Ok(admitted)
    }
    /// Report actual nonzero bytes written from the retained original payload frame.
    pub fn payload_bytes_written(
        &mut self,
        id: SendId<'_>,
        count: usize,
    ) -> Result<Option<SendOutcome>, Error> {
        let index = self.send_index(id)?;
        let record = self.sends.record_mut(index).ok_or(Error::Stale)?;
        if record.outcome().is_some() {
            return Err(Error::Closed);
        }
        if record.phase != SendPhase::Payload {
            return Err(Error::NotReady);
        }
        let remaining = SEND_PREFIX + usize::from(record.size) - record.written;
        if count == 0 || count > remaining {
            return Err(Error::InvalidInput);
        }
        record.written += count;
        Ok(record.outcome())
    }
    /// Mark cancellation after a partial payload write. Keep the original frame
    /// and operation until drained, or retire the entire physical service MQ.
    pub fn cancel_started(&mut self, id: SendId<'_>) -> Result<(), Error> {
        let index = self.send_index(id)?;
        let record = self.sends.record_mut(index).ok_or(Error::Stale)?;
        if record.phase != SendPhase::Payload || record.written == 0 || record.outcome().is_some() {
            return Err(Error::Conflict);
        }
        record.cancelled = true;
        Ok(())
    }
    fn remove_send(&mut self, index: SendSlot) {
        if let Some(record) = self.sends.take(index) {
            self.peers.remove_send(record.peer, index);
        }
    }
    /// Cancel before any payload byte. The host must first remove any wholly
    /// unwritten prepared payload frame; an already admitted request still drains.
    pub fn cancel_unwritten<T>(
        &mut self,
        operation: SendOperation<'a, T>,
    ) -> Result<SendCompletion<T>, Rejected<SendOperation<'a, T>>> {
        let result = (|| {
            let index = self.send_index(operation.id)?;
            let record = self.sends.record(index).ok_or(Error::Stale)?;
            if record.outcome().is_some() || record.written != 0 {
                return Err(Error::Conflict);
            }
            Ok(index)
        })();
        match result {
            Err(reason) => Err(Rejected {
                value: operation,
                reason,
            }),
            Ok(index) => {
                self.remove_send(index);
                Ok(SendCompletion {
                    source: operation.source,
                    outcome: SendOutcome::CancelledBeforePayload,
                })
            }
        }
    }
    /// Observe a retained operation's local outcome without returning its source.
    /// A completed operation still owns its slot until [`CoreClient::finish`].
    ///
    /// # Errors
    ///
    /// An ID from another client or a released operation is stale.
    pub fn send_outcome(&self, id: SendId<'_>) -> Result<Option<SendOutcome>, Error> {
        let index = self.send_index(id)?;
        Ok(self.sends.record(index).ok_or(Error::Stale)?.outcome())
    }
    /// Consume a terminal original operation and recover its source once.
    pub fn finish<T>(
        &mut self,
        operation: SendOperation<'a, T>,
    ) -> Result<SendCompletion<T>, Rejected<SendOperation<'a, T>>> {
        let result = (|| {
            let index = self.send_index(operation.id)?;
            let outcome = self
                .sends
                .record(index)
                .ok_or(Error::Stale)?
                .outcome()
                .ok_or(Error::WouldBlock)?;
            Ok((index, outcome))
        })();
        match result {
            Err(reason) => Err(Rejected {
                value: operation,
                reason,
            }),
            Ok((index, outcome)) => {
                self.remove_send(index);
                Ok(SendCompletion {
                    source: operation.source,
                    outcome,
                })
            }
        }
    }
    /// Retire the failed original socket. Pending results remain recoverable;
    /// peer disconnect notices can be drained before their slots are reused.
    pub fn connection_lost(&mut self, epoch: ConnectionEpoch<'_>) -> Result<(), Error> {
        self.epoch_valid(epoch)?;
        self.retire();
        Ok(())
    }
    fn retire(&mut self) {
        self.phase = Phase::Offline;
        self.peers.retire(self.epoch);
        for record in self.sends.retained_mut() {
            if record.outcome().is_none() {
                record.connection_lost = true;
            }
        }
    }
    /// Drain each actual service-loss peer notification once, including local self.
    pub fn next_lost_peer(&mut self) -> Option<Peer<'a>> {
        self.peers.next_lost(self.instance)
    }
}

/// One continuous monitor event. Snapshot completion does not terminate monitoring.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MonitorEvent {
    /// Actual peer/KX state and its original absolute timeout.
    Update {
        /// Peer identity from the service.
        peer: PeerId,
        /// Informational state, including future numeric values.
        state: KxState,
        /// Absolute timeout, including FOREVER.
        timeout: u64,
    },
    /// Actual state11/zeropeer/FOREVER marker ended the initial snapshot.
    SnapshotFinished,
    /// Actual service connection loss, represented locally rather than a wire END.
    ServiceLost,
}
/// Standalone current CORE monitor owner. Cancellation closes its physical MQ;
/// there is no invented UNWATCH or per-peer monitor request identifier.
pub struct Monitor<'a> {
    instance: &'a Instance,
    epoch: u64,
    online: bool,
    snapshot: bool,
}
impl<'a> Monitor<'a> {
    /// Attach unique identity storage; creates no native connection.
    #[must_use]
    pub const fn new(instance: &'a mut Instance) -> Self {
        Self {
            instance,
            epoch: 0,
            online: false,
            snapshot: false,
        }
    }
    /// Admit a real monitor request on a connected socket; INIT is not needed.
    pub fn begin(&mut self, output: &mut [u8]) -> Result<(ConnectionEpoch<'a>, usize), Error> {
        if self.online {
            return Err(Error::Conflict);
        }
        let epoch = self.epoch.checked_add(1).ok_or(Error::Capacity)?;
        let len = Request::Monitor.encode(output)?;
        self.epoch = epoch;
        self.online = true;
        self.snapshot = true;
        Ok((
            ConnectionEpoch {
                owner: self.instance,
                value: epoch,
            },
            len,
        ))
    }
    fn check(&self, epoch: ConnectionEpoch<'_>) -> Result<(), Error> {
        if !::core::ptr::eq(self.instance, epoch.owner) || self.epoch != epoch.value {
            Err(Error::Stale)
        } else if !self.online {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }
    /// Consume actual monitor bytes. Class byte order is irrelevant to type79.
    pub fn receive(
        &mut self,
        epoch: ConnectionEpoch<'_>,
        bytes: &[u8],
    ) -> Result<MonitorEvent, Error> {
        self.check(epoch)?;
        let result = (|| {
            let Response::Monitor {
                state,
                peer,
                timeout,
            } = Response::decode(bytes, ClassOrder::Little)?
            else {
                return Err(Error::Unsupported);
            };
            if state == KxState::SNAPSHOT_FINISHED {
                if !self.snapshot || peer.0 != [0; 32] || timeout != u64::MAX {
                    return Err(Error::Malformed);
                }
                self.snapshot = false;
                return Ok(MonitorEvent::SnapshotFinished);
            }
            Ok(MonitorEvent::Update {
                state,
                peer,
                timeout,
            })
        })();
        if result.is_err() {
            self.online = false;
        }
        result
    }
    /// Cancel/loss of this actual connection. Host closes only that original MQ;
    /// an optional later `begin` creates a new epoch and a fresh initial snapshot.
    pub fn connection_lost(&mut self, epoch: ConnectionEpoch<'_>) -> Result<MonitorEvent, Error> {
        self.check(epoch)?;
        self.online = false;
        Ok(MonitorEvent::ServiceLost)
    }
}
