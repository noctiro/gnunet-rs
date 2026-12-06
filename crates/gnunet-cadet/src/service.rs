//! Actual application-facing CADET service state, separate from the CLIENT SDK.
//!
//! Accepted MQ generations, logical channels, shared retained payloads and real
//! output effects have different opaque tokens. No peer connection, port proof,
//! peer DATA_ACK or physical write is synthesized by this service owner.
mod channels;
mod membership;
mod payloads;
mod window;

pub use channels::ChannelSlot;
use channels::{Channels, Signal, Signals};
use membership::Membership;
pub use payloads::MessageSlot;
use payloads::{Pool, SourceSlot};
use window::{Index, MAX_WINDOW, Queued, Ticket, Tx, Window, Work};

use crate::peer;
use core::{fmt, mem, num::NonZeroU64, ptr};
use gnunet_types::{Error, MonoInstant};
use gnunet_wire::official::MessageType;
use gnunet_wire::official::cadet::{
    CLIENT_CHANNEL_BOUNDARY, DATA_PREFIX, MAX_APPLICATION_MESSAGE_SIZE, Request, Response,
};
#[cfg(feature = "alloc")]
use gnunet_wire::official::{FrameBuffer, OwnedFrame, cadet::encode_data_response_in_place};

const LOOP_PAYLOAD_LIMIT: usize = u16::MAX as usize - DATA_PREFIX;

/// Distinct exclusively borrowed service identity, without allocation.
#[derive(Default)]
pub struct Instance {
    marker: u8,
}
impl Instance {
    /// Empty owner identity.
    #[must_use]
    pub const fn new() -> Self {
        Self { marker: 0 }
    }
}
#[derive(Clone, Copy)]
struct Brand<'a>(&'a Instance);
impl PartialEq for Brand<'_> {
    fn eq(&self, other: &Self) -> bool {
        ptr::eq(self.0, other.0)
    }
}
impl Eq for Brand<'_> {}
impl fmt::Debug for Brand<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let _marker = self.0.marker;
        f.write_str("CadetApplicationService")
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ClientRef {
    slot: usize,
    serial: u64,
}
/// One actual accepted original application MQ generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Client<'a> {
    brand: Brand<'a>,
    reference: ClientRef,
}
impl Client<'_> {
    /// Diagnostic original MQ generation, never a protocol field.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.reference.serial
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct ChannelRef {
    slot: u32,
    serial: u64,
    client: ClientRef,
    wire: u32,
}

impl ChannelRef {
    fn index(self) -> usize {
        self.slot as usize
    }
}

/// One original local application channel on one exact accepted MQ.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Channel<'a> {
    brand: Brand<'a>,
    reference: ChannelRef,
}
impl<'a> Channel<'a> {
    /// Non-reused allocation number within this service, for local indexing.
    /// A hit still needs to match the original channel token.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.reference.serial
    }
    /// Actual local channel integer, not generation authority.
    #[must_use]
    pub const fn wire_id(self) -> u32 {
        self.reference.wire
    }
    /// Original accepted application MQ.
    #[must_use]
    pub const fn client(self) -> Client<'a> {
        Client {
            brand: self.brand,
            reference: self.reference.client,
        }
    }
}
/// Logical port registration owned by one actual accepted application MQ.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Port<'a> {
    brand: Brand<'a>,
    slot: usize,
    serial: u64,
}
/// One original retained application payload, not a wire request identifier.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Message<'a> {
    channel: Channel<'a>,
    ticket: Ticket,
}
/// Actual local output kind; all use the ordinary official IPC structures.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputKind {
    /// Announce a real incoming application channel.
    Incoming,
    /// Notify actual channel retirement.
    Destroy,
    /// Grant exactly one local source capacity credit.
    Credit,
    /// One original complete application-message string.
    Data,
}
/// Original immutable frame token, including its exact target MQ generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Output<'a> {
    brand: Brand<'a>,
    client: ClientRef,
    serial: u64,
    channel: ChannelRef,
    kind: OutputKind,
}
impl<'a> Output<'a> {
    /// Original exact native MQ target.
    #[must_use]
    pub const fn client(self) -> Client<'a> {
        Client {
            brand: self.brand,
            reference: self.client,
        }
    }
    /// Original channel generation represented by these frozen bytes.
    #[must_use]
    pub const fn channel(self) -> Channel<'a> {
        Channel {
            brand: self.brand,
            reference: self.channel,
        }
    }
    /// Original actual wire-message class, not remote-delivery evidence.
    #[must_use]
    pub const fn kind(self) -> OutputKind {
        self.kind
    }
}
/// Encoded original output borrowed from preallocated final native frame storage.
/// Freeze these exact bytes before any later service call can reuse that storage.
pub struct Prepared<'id, 'bytes> {
    output: Output<'id>,
    bytes: &'bytes [u8],
}
impl<'id, 'bytes> Prepared<'id, 'bytes> {
    /// Original physical output token.
    #[must_use]
    pub const fn output(&self) -> Output<'id> {
        self.output
    }
    /// Exact ordinary service-to-application IPC frame.
    #[must_use]
    pub const fn bytes(&self) -> &'bytes [u8] {
        self.bytes
    }
}
/// Actual original accepted-MQ loss facts; no output is replayed to another MQ.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Loss<'id> {
    /// Original detached application source.
    pub client: Client<'id>,
    /// Original channel endpoints retired.
    pub channels: usize,
    /// Original pending immutable output, if any.
    pub pending: Option<Output<'id>>,
    /// Whether that original output was exposed.
    pub exposed: bool,
}
/// Explicit bounded service policy. It adds no private channel protocol flags.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// At most four locally granted pending application sends.
    pub window: u8,
    /// Largest complete loopback message string, at most 65523 bytes.
    pub loop_payload_bytes: usize,
    /// Largest whole remote channel payload, at most 64348 bytes.
    pub remote_payload_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            window: MAX_WINDOW,
            loop_payload_bytes: LOOP_PAYLOAD_LIMIT,
            remote_payload_bytes: MAX_APPLICATION_MESSAGE_SIZE,
        }
    }
}
#[derive(Clone, Copy)]
struct ClientRecord<'id> {
    serial: u64,
    next_incoming: Option<u32>,
    pending: Option<Pending<'id>>,
    channels: Membership,
    cursor: usize,
    retiring: bool,
}
/// Caller-owned accepted-MQ metadata; no native transport is created here.
#[derive(Clone, Copy)]
pub struct ClientSlot<'id> {
    record: Option<ClientRecord<'id>>,
}
impl ClientSlot<'_> {
    /// Empty fixed metadata.
    #[must_use]
    pub const fn new() -> Self {
        Self { record: None }
    }
}
impl Default for ClientSlot<'_> {
    fn default() -> Self {
        Self::new()
    }
}
#[derive(Clone, Copy)]
struct PortRecord {
    serial: u64,
    client: ClientRef,
    hash: [u8; 64],
    // Current local identity projection. The logical registration and its
    // serial survive an identity cut; only this derived challenge changes.
    challenge: [u8; 64],
}
/// Caller-owned logical registration. Different clients may share a port;
/// duplicate registration within one MQ is refused as in the official service.
#[derive(Clone, Copy, Default)]
pub struct PortSlot {
    record: Option<PortRecord>,
}
impl PortSlot {
    /// Empty logical port metadata.
    #[must_use]
    pub const fn new() -> Self {
        Self { record: None }
    }
}
/// Internal application-channel establishment/retirement state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Waiting for a real local listener or actual peer OPEN proof.
    Opening,
    /// Real local pair or actual claimed ready peer channel.
    Ready,
    /// Actual retirement; old output/peer-close intents still drain.
    Closing,
}
#[derive(Clone, Copy)]
enum Side {
    LocalWaiting,
    Loop(ChannelRef),
    Remote(Remote),
}

#[derive(Clone, Copy)]
enum Remote {
    AwaitingOpen,
    Opening,
    Bound(NonZeroU64),
    Closing(NonZeroU64),
    Retired,
}

impl Remote {
    fn owes_peer(self) -> bool {
        matches!(self, Self::Opening | Self::Bound(_) | Self::Closing(_))
    }
}

impl Side {
    fn binding(self) -> Option<NonZeroU64> {
        match self {
            Self::Remote(Remote::Bound(serial) | Remote::Closing(serial)) => Some(serial),
            _ => None,
        }
    }
}

enum Admission {
    LocalOutbound,
    PeerOutbound,
    LocalIncoming(ChannelRef),
    PeerIncoming {
        binding: NonZeroU64,
        payload_limit: usize,
    },
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Announcement {
    Queued,
    // Nothing to schedule. If a frame was prepared, the MQ owns its write.
    Hidden,
    Visible,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum AppReceive {
    Ready,
    PeerQueued(Work),
    Writing { output: u64, peer: Option<Work> },
    Waiting { peer: Option<Work> },
    PeerDone(Work),
}
#[derive(Clone, Copy)]
struct ChannelRecord {
    serial: u64,
    client: ClientRef,
    wire: u32,
    peer: [u8; 32],
    port: [u8; 64],
    phase: Phase,
    side: Side,
    announcement: Announcement,
    destroy_due: bool,
    draining: bool,
    send: Window,
    receive: AppReceive,
    payload_limit: usize,
    drop_type: Option<MessageType>,
}

impl ChannelRecord {
    fn can_send_to_app(&self) -> bool {
        self.phase == Phase::Ready && self.announcement == Announcement::Visible && !self.draining
    }

    fn is_original(&self, reference: ChannelRef) -> bool {
        self.serial == reference.serial
            && self.client == reference.client
            && self.wire == reference.wire
    }

    fn signals(&self) -> Signals {
        let mut signals = Signals::one(Signal::Identity);
        match (self.phase, self.side) {
            (_, Side::Loop(_))
            | (
                Phase::Closing,
                Side::LocalWaiting | Side::Remote(Remote::Retired | Remote::AwaitingOpen),
            ) => return Signals::default(),
            (Phase::Opening, Side::LocalWaiting) => signals.add(Signal::LocalOpen),
            (Phase::Opening, Side::Remote(Remote::AwaitingOpen)) => signals.add(Signal::PeerOpen),
            (Phase::Closing, Side::Remote(Remote::Opening)) => signals.add(Signal::CancelOpen),
            (Phase::Closing, Side::Remote(Remote::Bound(_))) => signals.add(Signal::PeerClose),
            (Phase::Ready, Side::Remote(Remote::Bound(_))) => {
                if self.send.has_queued() {
                    signals.add(Signal::PeerSend);
                }
                if matches!(self.receive, AppReceive::PeerDone(_)) {
                    signals.add(Signal::ReceiveDone);
                }
            }
            _ => {}
        }
        signals
    }
}
#[derive(Clone, Copy)]
enum Data {
    Loop {
        source: ChannelRef,
        index: Index,
        queued: Queued,
    },
    Peer(Work),
}

impl Data {
    fn work(self) -> Work {
        match self {
            Self::Loop { queued, .. } => queued.work,
            Self::Peer(work) => work,
        }
    }
}

#[derive(Clone, Copy)]
struct LoopWrite {
    source: ChannelRef,
    ticket: Ticket,
}

#[derive(Clone, Copy)]
enum Action {
    Incoming,
    Destroy,
    Credit(Index),
    Data(Option<LoopWrite>),
}
#[derive(Clone, Copy)]
struct Pending<'id> {
    output: Output<'id>,
    action: Action,
    exposed: bool,
}
#[derive(Clone, Copy)]
enum Choice {
    Incoming(ChannelRef),
    Destroy(ChannelRef),
    Credit {
        channel: ChannelRef,
        index: Index,
        slot: SourceSlot,
    },
    Data {
        channel: ChannelRef,
        data: Data,
    },
}
/// Actual application-side protocol input result; no peer/physical fact is implied.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event<'a> {
    /// Actual registration on this original accepted source.
    PortOpened(Port<'a>),
    /// Actual original registration withdrawn; existing channels survive.
    PortClosed,
    /// Original outgoing request exists, possibly still waiting for a real peer/listener.
    ChannelCreated(Channel<'a>),
    /// Original payload retained under an actually granted source credit.
    DataQueued(Message<'a>),
    /// Empty valid inner-string batch consumed/recycled local capacity only.
    Empty(Channel<'a>),
    /// Actual application receive_done freed its original local handoff.
    ReceiveDone(Channel<'a>),
    /// Actual source requested channel retirement.
    ChannelClosed,
    /// Explicit Destroy retained original TX; its native owner supplies a fixed
    /// finite drain bound and must expire/abort it on actual source failure.
    ChannelDraining(Channel<'a>),
    /// Whole payload permanently exceeds this actual channel's transport policy.
    Rejected {
        /// Original application channel being retired.
        channel: Channel<'a>,
        /// Actual permanent policy refusal, never resource Pending.
        reason: Error,
    },
    /// This original channel now carries its explicit one-shot diagnostic selector.
    DropConfigured(Channel<'a>),
    /// Valid late unknown channel/duplicate receive_done changed no state.
    Ignored,
}
/// Current original application endpoint observations; credit is local permission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ChannelInfo {
    /// Actual local wire number.
    pub wire_id: u32,
    /// Expected peer identity, not a fabricated tunnel receipt.
    pub peer: [u8; 32],
    /// Original application port hash.
    pub port: [u8; 64],
    /// Actual local phase.
    pub phase: Phase,
    /// Source credit actually written to this MQ and unconsumed.
    pub allowance: u8,
    /// Local application still owes receive_done.
    pub receive_pending: bool,
    /// Actual complete-payload policy for this endpoint.
    pub payload_limit: usize,
    /// Explicit local Destroy waits only for previously admitted outgoing TX.
    /// New DATA/credits/incoming delivery stop; this is not peer acceptance.
    pub draining: bool,
}
/// Original actual remote-open request, bound to this service channel generation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Open<'a> {
    channel: Channel<'a>,
}
impl<'a> Open<'a> {
    /// Original application endpoint.
    #[must_use]
    pub const fn channel(self) -> Channel<'a> {
        self.channel
    }
}
/// Actual one-to-one peer application claim, held by the external port rather
/// than stored as a foreign lifetime inside this service's recyclable tables.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Binding<'id, 'peer> {
    channel: Channel<'id>,
    serial: NonZeroU64,
    application: peer::Application<'peer>,
}
impl<'id, 'peer> Binding<'id, 'peer> {
    /// Original application channel.
    #[must_use]
    pub const fn channel(self) -> Channel<'id> {
        self.channel
    }
    /// Original actual peer-channel claim, not a raw CTN match.
    #[must_use]
    pub const fn application(self) -> peer::Application<'peer> {
        self.application
    }
}
/// Original retained outgoing remote payload effect; caller must copy/admit its
/// exact bytes on the real peer owner before committing association here.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Send<'id> {
    channel: Channel<'id>,
    ticket: Ticket,
}
impl<'id> Send<'id> {
    /// Original application endpoint whose explicit peer port must admit this payload.
    #[must_use]
    pub const fn channel(self) -> Channel<'id> {
        self.channel
    }
}
/// Original queued payload preview and the effect used to admit it.
pub struct Sending<'id, 'bytes> {
    /// Original exact service effect.
    pub effect: Send<'id>,
    /// Actual complete inner-message string.
    pub payload: &'bytes [u8],
    /// Original raw local MQ priority/preferences.
    pub priority: u32,
}
/// Original peer send association, held externally until actual peer completion.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Admitted<'id, 'peer> {
    binding: Binding<'id, 'peer>,
    ticket: Ticket,
    send: peer::Send<'peer>,
}
impl<'id, 'peer> Admitted<'id, 'peer> {
    /// Original application endpoint for the retained actual peer send association.
    #[must_use]
    pub const fn channel(self) -> Channel<'id> {
        self.binding.channel
    }
    /// Actual original peer send, not a caller-supplied outcome label.
    #[must_use]
    pub const fn send(self) -> peer::Send<'peer> {
        self.send
    }
}
/// Actual original peer-to-local handoff retained by the external port.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeerDelivery<'id, 'peer> {
    binding: Binding<'id, 'peer>,
    work: Work,
    delivery: peer::Delivery<'peer>,
}
impl<'id> PeerDelivery<'id, '_> {
    /// Original application endpoint that must actually acknowledge this delivery.
    #[must_use]
    pub const fn channel(self) -> Channel<'id> {
        self.binding.channel
    }
}
/// Original explicit application receive_done effect for its real peer handoff.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ReceiveDone<'id> {
    channel: Channel<'id>,
    binding: NonZeroU64,
    work: Work,
}
impl<'id> ReceiveDone<'id> {
    /// Original application endpoint whose actual peer delivery must be released.
    #[must_use]
    pub const fn channel(self) -> Channel<'id> {
        self.channel
    }
}
/// Original real peer channel must retire; its port retains this binding lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Close<'id> {
    channel: Channel<'id>,
    binding: NonZeroU64,
}
impl<'id> Close<'id> {
    /// Original application endpoint whose actual peer port must retire.
    #[must_use]
    pub const fn channel(self) -> Channel<'id> {
        self.channel
    }
}

/// One pure server-side application service with a global shared payload pool.
/// Native transports, immutable output copies and actual peer/tunnel owners are
/// explicit callers; no SDK, allocator, hidden callback task or resolver is used.
pub struct Service<'id, 'slots, 'bytes> {
    brand: Brand<'id>,
    local: [u8; 32],
    clients: &'slots mut [ClientSlot<'id>],
    ports: &'slots mut [PortSlot],
    channels: Channels<'slots>,
    messages: Pool<'slots, 'bytes>,
    limits: Limits,
    next_client: u64,
    next_channel: u64,
    next_port: u64,
    next_work: u64,
    next_output: u64,
    next_binding: u64,
    channels_with_full_source: usize,
    statistics: crate::statistics::OwnedStore,
}
impl<'id, 'slots, 'bytes> Service<'id, 'slots, 'bytes> {
    /// Borrow all finite slot tables. One max-sized source slot per possible local
    /// endpoint guarantees baseline credit without idle-credit starvation; extra
    /// source capacity is shared up to window 4. Per-MQ ingress reserves prevent
    /// one blocked application socket from monopolizing every remote receiver.
    pub fn new(
        instance: &'id mut Instance,
        local: [u8; 32],
        clients: &'slots mut [ClientSlot<'id>],
        ports: &'slots mut [PortSlot],
        channels: &'slots mut [ChannelSlot],
        messages: &'slots mut [MessageSlot<'bytes>],
        limits: Limits,
    ) -> Result<Self, Error> {
        if clients.is_empty()
            || channels.is_empty()
            || !(1..=MAX_WINDOW).contains(&limits.window)
            || !(4..=LOOP_PAYLOAD_LIMIT).contains(&limits.loop_payload_bytes)
            || !(4..=MAX_APPLICATION_MESSAGE_SIZE).contains(&limits.remote_payload_bytes)
            || messages.len() < clients.len()
        {
            return Err(Error::InvalidInput);
        }
        if clients.iter().any(|slot| slot.record.is_some())
            || ports.iter().any(|slot| slot.record.is_some())
        {
            return Err(Error::Conflict);
        }
        let channels = Channels::new(channels)?;
        let messages = Pool::new(
            messages,
            clients.len(),
            channels.len(),
            limits.remote_payload_bytes,
            limits.loop_payload_bytes.max(limits.remote_payload_bytes),
        )?;
        Ok(Self {
            brand: Brand(instance),
            local,
            clients,
            ports,
            channels,
            messages,
            limits,
            next_client: 0,
            next_channel: 0,
            next_port: 0,
            next_work: 0,
            next_output: 0,
            next_binding: 0,
            channels_with_full_source: 0,
            statistics: crate::statistics::OwnedStore::new(),
        })
    }
    fn client(&self, reference: ClientRef) -> Client<'id> {
        Client {
            brand: self.brand,
            reference,
        }
    }
    fn channel(&self, reference: ChannelRef) -> Channel<'id> {
        Channel {
            brand: self.brand,
            reference,
        }
    }
    fn channel_ref(slot: usize, record: &ChannelRecord) -> ChannelRef {
        ChannelRef {
            // Channels validates the bounds before any row is issued.
            slot: slot as u32,
            serial: record.serial,
            client: record.client,
            wire: record.wire,
        }
    }
    fn client_record(&self, client: Client<'id>) -> Result<&ClientRecord<'id>, Error> {
        if client.brand != self.brand {
            return Err(Error::StaleGeneration);
        }
        self.clients
            .get(client.reference.slot)
            .and_then(|slot| slot.record.as_ref())
            .filter(|record| record.serial == client.reference.serial)
            .ok_or(Error::StaleGeneration)
    }
    fn channel_record(&self, channel: Channel<'id>) -> Result<&ChannelRecord, Error> {
        if channel.brand != self.brand {
            return Err(Error::StaleGeneration);
        }
        self.channel_ref_record(channel.reference)
    }
    fn channel_ref_record(&self, reference: ChannelRef) -> Result<&ChannelRecord, Error> {
        self.channels
            .record(reference.index())
            .filter(|record| record.is_original(reference))
            .ok_or(Error::StaleGeneration)
    }

    fn new_work(&self) -> Result<Work, Error> {
        self.next_work
            .checked_add(1)
            .and_then(Work::new)
            .ok_or(Error::Overflow)
    }

    fn new_binding(&self) -> Result<NonZeroU64, Error> {
        self.next_binding
            .checked_add(1)
            .and_then(NonZeroU64::new)
            .ok_or(Error::Overflow)
    }

    fn client_channels(
        &self,
        client: ClientRef,
    ) -> impl Iterator<Item = (usize, &ChannelRecord)> + Clone {
        let membership = self
            .client_record(self.client(client))
            .map_or_else(|_| Membership::default(), |record| record.channels);
        self.channels.members(membership)
    }

    fn insert_channel(&mut self, slot: usize, record: ChannelRecord) -> Result<ChannelRef, Error> {
        let client = self.clients[record.client.slot]
            .record
            .as_mut()
            .filter(|client| client.serial == record.client.serial)
            .ok_or(Error::StaleGeneration)?;
        let reference = Self::channel_ref(slot, &record);
        self.channels.insert(&mut client.channels, slot, record)?;
        Ok(reference)
    }

    fn find_channel(&self, client: ClientRef, wire: u32) -> Option<ChannelRef> {
        let (slot, record) = self.client_channels(client).find(|(_, record)| {
            record.wire == wire && record.phase != Phase::Closing && !record.draining
        })?;
        Some(Self::channel_ref(slot, record))
    }
    fn listener(&self, hash: [u8; 64]) -> Option<PortRecord> {
        self.ports
            .iter()
            .filter_map(|slot| slot.record)
            .filter(|port| {
                port.hash == hash && self.client_record(self.client(port.client)).is_ok()
            })
            .min_by_key(|port| port.serial)
    }
    /// Commit an actual newly accepted native application MQ; no private INIT.
    pub fn attach(&mut self) -> Result<Client<'id>, Error> {
        let slot = self
            .clients
            .iter()
            .position(|slot| slot.record.is_none())
            .ok_or(Error::Capacity)?;
        let serial = self.next_client.checked_add(1).ok_or(Error::Overflow)?;
        let reference = ClientRef { slot, serial };
        self.clients[slot].record = Some(ClientRecord {
            serial,
            next_incoming: Some(0),
            pending: None,
            channels: Membership::default(),
            cursor: 0,
            retiring: false,
        });
        self.next_client = serial;
        Ok(self.client(reference))
    }
    /// Original-domain statistics, including currently attached application or management MQs.
    #[must_use]
    pub fn statistics(&self) -> crate::statistics::Snapshot {
        let mut snapshot = self.statistics.snapshot();
        snapshot.set(
            crate::statistics::Metric::Clients,
            self.clients.iter().filter(|s| s.record.is_some()).count(),
        );
        snapshot
    }
    /// Current local peer identity supplied by the identity owner.
    #[must_use]
    pub const fn local_peer(&self) -> [u8; 32] {
        self.local
    }
    /// Retire identity-bound endpoints while retaining application sources,
    /// logical ports and already established own-peer pairs. Real dispatched
    /// opens and peer bindings keep their original cancellation/close debts;
    /// this method cannot manufacture their completion.
    pub fn retire_identity_channels(&mut self) -> Result<(), Error> {
        for slot in 0..self.channels.len() {
            if let Some(record) = self.channels.record(slot)
                && !matches!(record.side, Side::Loop(_))
            {
                self.close_channel(Self::channel_ref(slot, record), true)?;
            }
        }
        Ok(())
    }
    /// Apply a newly verified host identity after all old peer effects have
    /// actually retired. The complete preflight precedes mutation. Registered
    /// ports retain their handles and MQ owners; existing loop pairs and frozen
    /// output retain their original peer observations. This grants no identity
    /// authentication, peer connectivity or write-completion receipt.
    pub fn rebind_local_peer(&mut self, local: [u8; 32]) -> Result<(), Error> {
        if local == self.local {
            return Ok(());
        }
        if !self.identity_channels_retired() {
            return Err(Error::WouldBlock);
        }
        for port in self
            .ports
            .iter_mut()
            .filter_map(|slot| slot.record.as_mut())
        {
            port.challenge = peer::hash_port(&port.hash, &local);
        }
        self.local = local;
        Ok(())
    }
    /// Observe the exact application-side identity-cut barrier without taking
    /// an open/close effect. Native providers must independently retire their
    /// actual operations; this predicate alone cannot certify their quiescence.
    #[must_use]
    pub fn identity_channels_retired(&self) -> bool {
        !self.channels.has(Signal::Identity)
    }
    /// Copy current original channel observations without granting credit.
    pub fn channel_info(&self, channel: Channel<'id>) -> Result<ChannelInfo, Error> {
        let record = self.channel_record(channel)?;
        Ok(ChannelInfo {
            wire_id: record.wire,
            peer: record.peer,
            port: record.port,
            phase: record.phase,
            allowance: record.send.allowance(),
            receive_pending: matches!(
                record.receive,
                AppReceive::Writing { .. } | AppReceive::Waiting { .. }
            ),
            payload_limit: record.payload_limit,
            draining: record.draining,
        })
    }
    /// Resolve only a currently registered application listener's official
    /// SHA512(port || local-peer) challenge. Unknown hashes grant no owner/ACK.
    #[must_use]
    pub fn resolve_port_challenge(&self, challenge: &[u8; 64]) -> Option<[u8; 64]> {
        self.ports
            .iter()
            .filter_map(|slot| slot.record)
            .find(|port| port.challenge == *challenge)
            .map(|port| port.hash)
    }
    /// Actual currently owned logical port bytes; stale owner handles refuse.
    pub fn port_hash(&self, port: Port<'id>) -> Result<[u8; 64], Error> {
        if port.brand != self.brand {
            return Err(Error::StaleGeneration);
        }
        self.ports
            .get(port.slot)
            .and_then(|slot| slot.record)
            .filter(|record| record.serial == port.serial)
            .map(|record| record.hash)
            .ok_or(Error::StaleGeneration)
    }
    /// Borrow the original queued payload; stale window generations refuse.
    /// Preparing native DATA or admitting a real peer send transfers that retention.
    pub fn message_bytes(&self, message: Message<'id>) -> Result<&[u8], Error> {
        let record = self.channel_record(message.channel)?;
        let queued = record
            .send
            .queued(message.ticket)
            .ok_or(Error::StaleGeneration)?;
        Ok(self.messages.source(queued.slot))
    }
    fn new_channel(
        &self,
        serial: u64,
        client: ClientRef,
        wire: u32,
        peer: [u8; 32],
        port: [u8; 64],
        admission: Admission,
    ) -> ChannelRecord {
        let (phase, side, announcement, payload_limit) = match admission {
            Admission::LocalOutbound => (
                Phase::Opening,
                Side::LocalWaiting,
                Announcement::Visible,
                self.limits.loop_payload_bytes,
            ),
            Admission::PeerOutbound => (
                Phase::Opening,
                Side::Remote(Remote::AwaitingOpen),
                Announcement::Visible,
                self.limits.remote_payload_bytes,
            ),
            Admission::LocalIncoming(source) => (
                Phase::Ready,
                Side::Loop(source),
                Announcement::Queued,
                self.limits.loop_payload_bytes,
            ),
            Admission::PeerIncoming {
                binding,
                payload_limit,
            } => (
                Phase::Ready,
                Side::Remote(Remote::Bound(binding)),
                Announcement::Queued,
                payload_limit,
            ),
        };
        ChannelRecord {
            serial,
            client,
            wire,
            peer,
            port,
            phase,
            side,
            announcement,
            destroy_due: false,
            draining: false,
            send: Window::default(),
            receive: AppReceive::Ready,
            payload_limit,
            drop_type: None,
        }
    }
    /// Consume one decoded original CLIENT request. Capacity refuses before
    /// application acceptance; permanent oversized data retires only its channel.
    pub fn receive(
        &mut self,
        client: Client<'id>,
        request: Request<'_>,
    ) -> Result<Event<'id>, Error> {
        if self.client_record(client)?.retiring {
            return Err(Error::Closed);
        }
        request.encoded_len()?;
        match request {
            Request::PortOpen { port: hash } => {
                if self.ports.iter().any(|slot| {
                    slot.record
                        .is_some_and(|port| port.client == client.reference && port.hash == hash)
                }) {
                    return Err(Error::Conflict);
                }
                let slot = self
                    .ports
                    .iter()
                    .position(|slot| slot.record.is_none())
                    .ok_or(Error::Capacity)?;
                let serial = self.next_port.checked_add(1).ok_or(Error::Overflow)?;
                self.ports[slot].record = Some(PortRecord {
                    serial,
                    client: client.reference,
                    hash,
                    challenge: peer::hash_port(&hash, &self.local),
                });
                self.next_port = serial;
                Ok(Event::PortOpened(Port {
                    brand: self.brand,
                    slot,
                    serial,
                }))
            }
            Request::PortClose { port: hash } => {
                let slot = self
                    .ports
                    .iter()
                    .position(|slot| {
                        slot.record.is_some_and(|port| {
                            port.client == client.reference && port.hash == hash
                        })
                    })
                    .ok_or(Error::NotFound)?;
                self.ports[slot].record = None;
                Ok(Event::PortClosed)
            }
            Request::ChannelCreate {
                channel: wire,
                peer,
                port,
                ..
            } => {
                if wire < CLIENT_CHANNEL_BOUNDARY {
                    return Err(Error::Malformed);
                }
                // The C API immediately releases and reuses its current raw
                // number on local Destroy. A retained peer close/drain is a
                // different original owner, not a live application binding.
                if self.find_channel(client.reference, wire).is_some() {
                    return Err(Error::Conflict);
                }
                // Old raw controls must actually settle before that number
                // can name a new endpoint. This is transient native pressure,
                // not a duplicate live binding that should fence the MQ.
                if self
                    .client_record(client)?
                    .pending
                    .is_some_and(|pending| pending.output.channel.wire == wire)
                    || self
                        .client_channels(client.reference)
                        .any(|(_, record)| record.wire == wire && record.destroy_due)
                {
                    return Err(Error::WouldBlock);
                }
                let slot = self.channels.vacant().ok_or(Error::Capacity)?;
                let serial = self.next_channel.checked_add(1).ok_or(Error::Overflow)?;
                let admission = if peer == self.local {
                    Admission::LocalOutbound
                } else {
                    Admission::PeerOutbound
                };
                let record =
                    self.new_channel(serial, client.reference, wire, peer, port, admission);
                let channel = self.insert_channel(slot, record)?;
                self.next_channel = serial;
                self.statistics.add(crate::statistics::Metric::Channels, 1);
                Ok(Event::ChannelCreated(self.channel(channel)))
            }
            Request::ChannelDestroy { channel: wire } => {
                self.destroy(client.reference, wire, |_| Ok(()))
            }
            Request::Data {
                channel: wire,
                priority,
                messages,
            } => {
                let Some(channel) = self.find_channel(client.reference, wire) else {
                    return Ok(Event::Ignored);
                };
                let result = self.data(channel, priority, messages);
                if !matches!(result, Err(Error::Capacity | Error::WouldBlock)) {
                    self.statistics
                        .bytes(crate::statistics::Metric::Payload, messages.len());
                }
                result
            }
            Request::Ack { channel: wire } => {
                let Some(channel) = self.find_channel(client.reference, wire) else {
                    return Ok(Event::Ignored);
                };
                let done = self.channels.edit(channel, |record| {
                    let AppReceive::Waiting { peer } = record.receive else {
                        return false;
                    };
                    record.receive = peer.map_or(AppReceive::Ready, AppReceive::PeerDone);
                    true
                })?;
                Ok(if done {
                    Event::ReceiveDone(self.channel(channel))
                } else {
                    Event::Ignored
                })
            }
            Request::DropMessage {
                channel: wire,
                message_type_bytes,
            } => {
                let Some(reference) = self.find_channel(client.reference, wire) else {
                    return Ok(Event::Ignored);
                };
                // C compares these original bytes with the peer header on the
                // wire. Interpret them in that header's byte order, not the
                // client's native order.
                let message_type = u16::from_be_bytes(message_type_bytes);
                self.channels.edit(reference, |record| {
                    record.drop_type =
                        (message_type != 0).then_some(MessageType::new(message_type));
                })?;
                Ok(Event::DropConfigured(self.channel(reference)))
            }
            _ => Err(Error::Unsupported),
        }
    }

    /// Consume a Destroy after reserving the resources for any resulting drain.
    ///
    /// The admission callback runs only when a channel first needs to retain
    /// accepted outgoing work. Immediate closes and late requests need no row.
    ///
    /// # Errors
    ///
    /// Refuses stale or retiring clients. A callback error leaves the channel
    /// and its credits unchanged so the physical owner can retry the request.
    pub fn receive_destroy(
        &mut self,
        client: Client<'id>,
        wire: u32,
        admit_drain: impl FnOnce(Channel<'id>) -> Result<(), Error>,
    ) -> Result<Event<'id>, Error> {
        if self.client_record(client)?.retiring {
            return Err(Error::Closed);
        }
        self.destroy(client.reference, wire, admit_drain)
    }

    fn destroy(
        &mut self,
        client: ClientRef,
        wire: u32,
        admit_drain: impl FnOnce(Channel<'id>) -> Result<(), Error>,
    ) -> Result<Event<'id>, Error> {
        let channel = self.find_channel(client, wire).or_else(|| {
            // An explicit local close can race an unissued remote notification.
            // Cancel the intent without dropping already prepared output.
            self.client_channels(client)
                .find(|(_, record)| {
                    record.wire == wire && record.phase == Phase::Closing && record.destroy_due
                })
                .map(|(slot, record)| Self::channel_ref(slot, record))
        });
        let Some(channel) = channel else {
            return Ok(Event::Ignored);
        };
        let record = *self.channel_ref_record(channel)?;
        if record.phase == Phase::Closing {
            self.channels
                .edit(channel, |record| record.destroy_due = false)?;
            self.cleanup(channel);
            return Ok(Event::ChannelClosed);
        }
        if record.phase == Phase::Ready && record.send.accepted() {
            let original = self.channel(channel);
            admit_drain(original)?;
            self.channels
                .edit(channel, |record| record.draining = true)?;
            for index in record.send.unused_credits() {
                self.replace_tx(channel, index, Tx::Vacant)?;
            }
            return Ok(Event::ChannelDraining(original));
        }
        self.close_channel(channel, false)?;
        Ok(Event::ChannelClosed)
    }

    /// Consume only a matching prepared peer packet's one-shot selector. Raw
    /// local wire IDs cannot select another channel generation/client/domain.
    /// Loopback never passes this tunnel boundary and is therefore not dropped.
    pub fn consume_peer_drop(
        &mut self,
        channel: Channel<'id>,
        message_type: MessageType,
    ) -> Result<bool, Error> {
        self.channel_record(channel)?;
        self.channels.edit(channel.reference, |record| {
            if record.drop_type == Some(message_type) {
                record.drop_type = None;
                true
            } else {
                false
            }
        })
    }
    /// Bind one actual local loopback pair to a currently registered real port.
    /// No peer/tunnel is constructed for own-peer traffic. Repeated calls progress
    /// bounded waiting channels; closing a port never destroys an existing pair.
    pub fn progress(&mut self) -> Result<Option<Channel<'id>>, Error> {
        let Some((source, peer, port)) = self.channels.find(Signal::LocalOpen, |slot, source| {
            let port = self.listener(source.port)?;
            Some((Self::channel_ref(slot, source), source.peer, port))
        }) else {
            return Ok(None);
        };
        let target_slot = self.channels.vacant().ok_or(Error::Capacity)?;
        let target_client = self.client(port.client);
        let wire = self
            .client_record(target_client)?
            .next_incoming
            .ok_or(Error::Capacity)?;
        if wire >= CLIENT_CHANNEL_BOUNDARY {
            return Err(Error::Capacity);
        }
        let serial = self.next_channel.checked_add(1).ok_or(Error::Overflow)?;
        let target = self.new_channel(
            serial,
            port.client,
            wire,
            peer,
            port.hash,
            Admission::LocalIncoming(source),
        );
        let target_ref = self.insert_channel(target_slot, target)?;
        self.channels.edit(source, |record| {
            record.phase = Phase::Ready;
            record.side = Side::Loop(target_ref);
        })?;
        self.next_channel = serial;
        self.clients[port.client.slot]
            .record
            .as_mut()
            .ok_or(Error::StaleGeneration)?
            .next_incoming = wire
            .checked_add(1)
            .filter(|next| *next < CLIENT_CHANNEL_BOUNDARY);
        Ok(Some(self.channel(target_ref)))
    }
    fn reserve_credit(
        &mut self,
        channel: ChannelRef,
        index: Index,
        slot: SourceSlot,
    ) -> Result<(), Error> {
        self.channels.edit(channel, |record| {
            if !matches!(record.send.at(index), Tx::Vacant) {
                return Err(Error::Conflict);
            }
            let first_full_source = self.messages.is_full_size(slot)
                && !self.messages.has_full_size(record.send.sources());
            self.messages.reserve(slot, record.payload_limit)?;
            self.channels_with_full_source += usize::from(first_full_source);
            record.send.replace(index, Tx::Preparing(slot));
            Ok(())
        })?
    }

    fn replace_tx(&mut self, channel: ChannelRef, index: Index, next: Tx) -> Result<(), Error> {
        let released = self.channels.edit(channel, |record| {
            let before = record.send.replace(index, next).source();
            before
                .filter(|slot| Some(*slot) != next.source())
                .map(|slot| {
                    let last_full_source = self.messages.is_full_size(slot)
                        && !self.messages.has_full_size(record.send.sources());
                    (slot, last_full_source)
                })
        })?;
        if let Some((slot, last_full_source)) = released {
            self.messages.release(slot);
            self.channels_with_full_source -= usize::from(last_full_source);
        }
        Ok(())
    }

    fn data(
        &mut self,
        channel: ChannelRef,
        priority: u32,
        payload: &[u8],
    ) -> Result<Event<'id>, Error> {
        let record = self.channel_ref_record(channel)?;
        if record.draining {
            return Ok(Event::Ignored);
        }
        if record.phase != Phase::Ready {
            return Err(Error::PermissionDenied);
        }
        let Some((index, slot)) = record.send.granted() else {
            return Err(Error::PermissionDenied);
        };
        if payload.len() > record.payload_limit {
            self.close_channel(channel, true)?;
            return Ok(Event::Rejected {
                channel: self.channel(channel),
                reason: Error::TooLarge,
            });
        }
        if payload.is_empty() {
            self.replace_tx(channel, index, Tx::Vacant)?;
            return Ok(Event::Empty(self.channel(channel)));
        }
        if !matches!(record.side, Side::Loop(_) | Side::Remote(Remote::Bound(_))) {
            return Err(Error::NotReady);
        }
        let work = self.new_work()?;
        self.messages.source_mut(slot).copy_from(payload)?;
        self.replace_tx(
            channel,
            index,
            Tx::Queued(Queued {
                slot,
                work,
                priority,
            }),
        )?;
        self.next_work = work.get();
        Ok(Event::DataQueued(Message {
            channel: self.channel(channel),
            ticket: Ticket { index, work },
        }))
    }

    fn reserve_slot(&self, channel: &ChannelRecord) -> Option<SourceSlot> {
        // Only a full-size loan covers an endpoint's baseline. A small
        // credit may expire or the row may be reused by a larger endpoint.
        let covered_after_full = self.channels_with_full_source
            + usize::from(!self.messages.has_full_size(channel.send.sources()));
        let keep_full = self.channels.len() - covered_after_full;
        self.messages.select(channel.payload_limit, keep_full)
    }

    fn choice(&self, client: ClientRef) -> Option<Choice> {
        let current = self.clients.get(client.slot)?.record.as_ref()?;
        if current.serial != client.serial || current.pending.is_some() || current.retiring {
            return None;
        }
        let rows = self.channels.members(current.channels);
        for (slot, record) in rows.clone() {
            let reference = Self::channel_ref(slot, record);
            if record.announcement == Announcement::Queued {
                return Some(Choice::Incoming(reference));
            }
            if record.destroy_due {
                return Some(Choice::Destroy(reference));
            }
        }
        let after = rows.clone().skip_while(|(slot, _)| *slot < current.cursor);
        let before = rows.clone().take_while(|(slot, _)| *slot < current.cursor);
        for (slot, record) in after.chain(before) {
            if !record.can_send_to_app() {
                continue;
            }
            if let Some(index) = record.send.vacant(self.limits.window)
                && let Some(reservation) = self.reserve_slot(record)
            {
                return Some(Choice::Credit {
                    channel: Self::channel_ref(slot, record),
                    index,
                    slot: reservation,
                });
            }
        }
        rows.filter_map(|(slot, record)| {
            if !record.can_send_to_app() {
                return None;
            }
            let data = match (record.side, record.receive) {
                (Side::Loop(source), AppReceive::Ready) => {
                    let sender = self.channel_ref_record(source).ok()?;
                    let (ticket, queued) = sender.send.head()?;
                    Data::Loop {
                        source,
                        index: ticket.index,
                        queued,
                    }
                }
                (Side::Remote(Remote::Bound(_)), AppReceive::PeerQueued(work)) => Data::Peer(work),
                _ => return None,
            };
            Some((
                data.work(),
                Choice::Data {
                    channel: Self::channel_ref(slot, record),
                    data,
                },
            ))
        })
        .min_by_key(|(order, _)| *order)
        .map(|(_, choice)| choice)
    }
    fn response(&self, choice: Choice) -> Result<Response<'_>, Error> {
        Ok(match choice {
            Choice::Incoming(channel) => {
                let record = self.channel_ref_record(channel)?;
                Response::ChannelCreate {
                    channel: channel.wire,
                    peer: record.peer,
                    port: record.port,
                    options: 0,
                }
            }
            Choice::Destroy(channel) => Response::ChannelDestroy {
                channel: channel.wire,
            },
            Choice::Credit { channel, .. } => Response::Ack {
                channel: channel.wire,
            },
            Choice::Data { channel, data } => {
                let (priority, messages) = match data {
                    Data::Loop { queued, .. } => {
                        (queued.priority, self.messages.source(queued.slot))
                    }
                    Data::Peer(_) => (0, self.messages.ingress(channel.client.slot)),
                };
                Response::Data {
                    channel: channel.wire,
                    priority,
                    messages,
                }
            }
        })
    }
    /// Required final immutable native output length, before fallible allocation.
    pub fn next_output_len(&self, client: Client<'id>) -> Result<Option<usize>, Error> {
        self.client_record(client)?;
        self.choice(client.reference)
            .map(|choice| self.response(choice)?.encoded_len())
            .transpose()
    }
    /// Encode into already preflighted final native frame storage. A credit
    /// also reserves its source payload backing before it can become pending.
    /// One original output per MQ remains pending until actual full write or
    /// physical detach. Waiting-future cancellation does not roll it back.
    pub fn prepare_output<'output>(
        &mut self,
        client: Client<'id>,
        output: &'output mut [u8],
    ) -> Result<Option<Prepared<'id, 'output>>, Error> {
        let Some((choice, serial)) = self.output_choice(client)? else {
            return Ok(None);
        };
        let length = self.response(choice)?.encode(output)?;
        let token = self.commit_output(client, choice, serial)?;
        Ok(Some(Prepared {
            output: token,
            bytes: &output[..length],
        }))
    }

    /// Preflight native queue capacity and prepare one original immutable output.
    /// Peer DATA reuses its owned ingress buffer when available. Fixed storage
    /// and other responses are encoded directly into a new final allocation.
    /// As with [`Self::prepare_output`], the owner must retain the frame and its
    /// token until the actual write or physical detach.
    #[cfg(feature = "alloc")]
    pub fn prepare_output_frame(
        &mut self,
        client: Client<'id>,
        reserve: impl FnOnce(usize) -> Result<(), Error>,
    ) -> Result<Option<(Output<'id>, OwnedFrame)>, Error> {
        let Some((choice, serial)) = self.output_choice(client)? else {
            return Ok(None);
        };
        let (length, peer) = match choice {
            Choice::Data {
                channel,
                data: Data::Peer(_),
            } => {
                // receive_peer already validated the whole message sequence.
                let payload = self.messages.ingress(channel.client.slot);
                let length = DATA_PREFIX
                    .checked_add(payload.len())
                    .ok_or(Error::Overflow)?;
                (length, Some(channel))
            }
            _ => (self.response(choice)?.encoded_len()?, None),
        };
        reserve(length)?;
        let existing = match peer {
            Some(channel) => self
                .messages
                .take_ingress_frame(channel.client.slot, |bytes| {
                    encode_data_response_in_place(channel.wire, 0, bytes)
                })?,
            None => None,
        };
        let frame = match existing {
            Some(frame) => frame,
            None => {
                let mut frame = FrameBuffer::zeroed(length, 0)?;
                self.response(choice)?.encode(frame.bytes_mut())?;
                frame.freeze()
            }
        };
        let token = self.commit_output(client, choice, serial)?;
        Ok(Some((token, frame)))
    }

    fn output_choice(&self, client: Client<'id>) -> Result<Option<(Choice, u64)>, Error> {
        let current = *self.client_record(client)?;
        if current.pending.is_some() {
            return Err(Error::WouldBlock);
        }
        let Some(choice) = self.choice(client.reference) else {
            return Ok(None);
        };
        let serial = self.next_output.checked_add(1).ok_or(Error::Overflow)?;
        Ok(Some((choice, serial)))
    }

    fn commit_output(
        &mut self,
        client: Client<'id>,
        choice: Choice,
        serial: u64,
    ) -> Result<Output<'id>, Error> {
        let (channel, kind, action) = match choice {
            Choice::Incoming(channel) => {
                self.channels.edit(channel, |record| {
                    record.announcement = Announcement::Hidden;
                })?;
                (channel, OutputKind::Incoming, Action::Incoming)
            }
            Choice::Destroy(channel) => {
                self.channels
                    .edit(channel, |record| record.destroy_due = false)?;
                (channel, OutputKind::Destroy, Action::Destroy)
            }
            Choice::Credit {
                channel,
                index,
                slot,
            } => {
                self.reserve_credit(channel, index, slot)?;
                (channel, OutputKind::Credit, Action::Credit(index))
            }
            Choice::Data { channel, data } => {
                let (source, peer) = match data {
                    Data::Loop {
                        source,
                        index,
                        queued,
                    } => {
                        let ticket = Ticket {
                            index,
                            work: queued.work,
                        };
                        self.replace_tx(source, index, Tx::LoopWriting(queued.work))?;
                        (Some(LoopWrite { source, ticket }), None)
                    }
                    Data::Peer(work) => {
                        self.messages.release_ingress(channel.client.slot);
                        (None, Some(work))
                    }
                };
                self.channels.edit(channel, |record| {
                    record.receive = AppReceive::Writing {
                        output: serial,
                        peer,
                    };
                })?;
                (channel, OutputKind::Data, Action::Data(source))
            }
        };
        let token = Output {
            brand: self.brand,
            client: client.reference,
            serial,
            channel,
            kind,
        };
        self.clients[client.reference.slot]
            .record
            .as_mut()
            .ok_or(Error::StaleGeneration)?
            .pending = Some(Pending {
            output: token,
            action,
            exposed: false,
        });
        self.clients[client.reference.slot]
            .record
            .as_mut()
            .ok_or(Error::StaleGeneration)?
            .cursor = (channel.index() + 1) % self.channels.len();
        self.next_output = serial;
        self.cleanup(channel);
        Ok(token)
    }
    /// Record only positive actual native output on its original accepted MQ.
    pub fn exposed(&mut self, output: Output<'id>) -> Result<(), Error> {
        self.client_record(output.client())?;
        let pending = self.clients[output.client.slot]
            .record
            .as_mut()
            .and_then(|record| record.pending.as_mut())
            .filter(|pending| pending.output == output)
            .ok_or(Error::StaleGeneration)?;
        pending.exposed = true;
        Ok(())
    }
    /// Commit only an actual complete original native frame write. ACK credit
    /// becomes usable here; DATA write frees sender capacity without asserting
    /// application processing. receive_done remains separately required.
    pub fn written(&mut self, output: Output<'id>) -> Result<(), Error> {
        let pending = self
            .client_record(output.client())?
            .pending
            .filter(|pending| pending.output == output)
            .ok_or(Error::StaleGeneration)?;
        if !pending.exposed {
            return Err(Error::NotReady);
        }
        let channel = output.channel;
        let mut drained_source = None;
        // Frozen output can settle after retirement. Apply its effects only to
        // the original generation that still owns them.
        match pending.action {
            Action::Incoming => {
                let _original = self.channels.edit(channel, |record| {
                    if record.phase == Phase::Ready {
                        record.announcement = Announcement::Visible;
                    }
                });
            }
            Action::Destroy => {}
            Action::Credit(index) => {
                if let Ok(record) = self.channel_ref_record(channel)
                    && let Tx::Preparing(slot) = record.send.at(index)
                {
                    let next = if record.phase == Phase::Ready && !record.draining {
                        Tx::Granted(slot)
                    } else {
                        Tx::Vacant
                    };
                    self.replace_tx(channel, index, next)?;
                }
            }
            Action::Data(source) => {
                let _original = self.channels.edit(channel, |record| {
                    if let AppReceive::Writing {
                        output: original,
                        peer,
                    } = record.receive
                        && original == output.serial
                        && record.phase == Phase::Ready
                    {
                        record.receive = AppReceive::Waiting { peer };
                    }
                });
                if let Some(LoopWrite { source, ticket }) = source
                    && self.channel_ref_record(source).is_ok_and(|record| {
                        record.phase == Phase::Ready
                            && matches!(record.send.at(ticket.index), Tx::LoopWriting(work) if work == ticket.work)
                    })
                {
                    self.replace_tx(source, ticket.index, Tx::Vacant)?;
                    drained_source = Some(source);
                }
            }
        }
        self.clients[output.client.slot]
            .record
            .as_mut()
            .ok_or(Error::StaleGeneration)?
            .pending = None;
        if let Some(source) = drained_source {
            self.finish_draining(source)?;
        }
        self.cleanup(output.channel);
        Ok(())
    }
    /// Maximum number of channel rows that the physical owner can correlate.
    #[must_use]
    pub fn channel_capacity(&self) -> usize {
        self.channels.len()
    }
    /// Retire an actual expired original explicit Destroy drain. This grants no
    /// peer ACK or successful send result; queued/admitted work is cancelled.
    pub fn expire_destroy(&mut self, channel: Channel<'id>) -> Result<(), Error> {
        if !self.channel_record(channel)?.draining {
            return Err(Error::StaleGeneration);
        }
        self.close_channel(channel.reference, false)
    }
    fn finish_draining(&mut self, channel: ChannelRef) -> Result<(), Error> {
        if self
            .channel_ref_record(channel)
            .is_ok_and(|record| record.draining && !record.send.accepted())
        {
            self.close_channel(channel, false)?;
        }
        Ok(())
    }
    fn known(&self, channel: ChannelRef) -> bool {
        self.channel_ref_record(channel)
            .is_ok_and(|record| record.announcement == Announcement::Visible)
            || self
                .clients
                .get(channel.client.slot)
                .and_then(|slot| slot.record)
                .filter(|record| record.serial == channel.client.serial)
                .and_then(|record| record.pending)
                .is_some_and(|pending| {
                    matches!(pending.action, Action::Incoming) && pending.output.channel == channel
                })
    }
    fn close_channel(&mut self, channel: ChannelRef, notify: bool) -> Result<(), Error> {
        let record = *self.channel_ref_record(channel)?;
        if record.phase == Phase::Closing {
            return Ok(());
        }
        let other = match record.side {
            Side::Loop(other) => Some(other),
            _ => None,
        };
        self.close_one(channel, notify)?;
        if let Some(other) = other
            && self.channel_ref_record(other).is_ok()
        {
            self.close_one(other, true)?;
        }
        self.cleanup(channel);
        if let Some(other) = other {
            self.cleanup(other);
        }
        Ok(())
    }
    fn close_one(&mut self, channel: ChannelRef, notify: bool) -> Result<(), Error> {
        let notify = notify
            && self.known(channel)
            && self
                .clients
                .get(channel.client.slot)
                .and_then(|slot| slot.record)
                .is_some_and(|client| client.serial == channel.client.serial);
        self.channels.edit(channel, |record| {
            // The local application already detached this raw name when it
            // requested a drain. A late peer failure must not send an old raw
            // Destroy to a replacement endpoint using the same number.
            record.destroy_due = notify && !record.draining;
            record.phase = Phase::Closing;
            record.draining = false;
            if matches!(record.side, Side::Remote(Remote::AwaitingOpen)) {
                record.side = Side::Remote(Remote::Retired);
            }
            if record.announcement == Announcement::Queued {
                record.announcement = Announcement::Hidden;
            }
            let send = mem::take(&mut record.send);
            self.channels_with_full_source -=
                usize::from(self.messages.has_full_size(send.sources()));
            for slot in send.sources() {
                self.messages.release(slot);
            }
            if matches!(record.receive, AppReceive::PeerQueued(_)) {
                self.messages.release_ingress(channel.client.slot);
            }
            record.receive = AppReceive::Ready;
        })
    }
    fn cleanup(&mut self, channel: ChannelRef) {
        let Ok(record) = self.channel_ref_record(channel) else {
            return;
        };
        let remote = matches!(record.side, Side::Remote(remote) if remote.owes_peer());
        let pending_output = self
            .clients
            .get(channel.client.slot)
            .and_then(|slot| slot.record)
            .filter(|client| client.serial == channel.client.serial)
            .and_then(|client| client.pending)
            .is_some_and(|pending| pending.output.channel == channel);
        // Keep the typed peer/output owner until its original debts retire.
        // Raw-number reuse is checked separately: a detached local name does
        // not keep a live binding merely because peer teardown is pending.
        if record.phase == Phase::Closing && !record.destroy_due && !remote && !pending_output {
            // A detached MQ's old links may outlive its client slot. Unlink
            // only from the original MQ, never from a replacement.
            let membership = self.clients[channel.client.slot]
                .record
                .as_mut()
                .filter(|client| client.serial == channel.client.serial)
                .map(|client| &mut client.channels);
            self.channels.remove(membership, channel.index());
        }
    }
    fn revoke_ports(&mut self, client: ClientRef) {
        for port in self.ports.iter_mut() {
            if port.record.is_some_and(|port| port.client == client) {
                port.record = None;
            }
        }
    }
    /// Stop ingress on this original MQ before preserving accepted explicit
    /// Destroy drains. Ports revoke immediately and all other channel work is
    /// canceled/closed. Existing outgoing drain effects retain their original
    /// owners; no new response, request or remote open is admitted for this MQ.
    /// The native owner must enforce the original drain bounds and later detach.
    pub fn retire_ingress(&mut self, client: Client<'id>) -> Result<(), Error> {
        self.client_record(client)?;
        self.clients[client.reference.slot]
            .record
            .as_mut()
            .ok_or(Error::StaleGeneration)?
            .retiring = true;
        self.revoke_ports(client.reference);
        for slot in 0..self.channels.len() {
            if let Some(record) = self.channels.record(slot)
                && record.client == client.reference
                && !record.draining
            {
                let channel = Self::channel_ref(slot, record);
                if record.phase == Phase::Closing {
                    self.close_one(channel, false)?;
                } else {
                    self.close_channel(channel, false)?;
                }
                self.cleanup(channel);
            }
        }
        Ok(())
    }
    /// Retire only after this exact native MQ and its original immutable cursor
    /// stopped. Ports revoke, loop partners get real destroy intents, and remote
    /// close/cancel effects remain explicit. No old output reaches a new epoch.
    pub fn detach(&mut self, client: Client<'id>) -> Result<Loss<'id>, Error> {
        let original = *self.client_record(client)?;
        let channels = self.channels.members(original.channels).count();
        self.clients[client.reference.slot].record = None;
        self.revoke_ports(client.reference);
        for slot in 0..self.channels.len() {
            if let Some(record) = self.channels.record(slot)
                && record.client == client.reference
            {
                let channel = Self::channel_ref(slot, record);
                if record.phase == Phase::Closing {
                    // Old destroy output has stopped with this exact MQ too.
                    self.close_one(channel, false)?;
                } else {
                    self.close_channel(channel, false)?;
                }
                self.cleanup(channel);
            }
        }
        Ok(Loss {
            client,
            channels,
            pending: original.pending.map(|pending| pending.output),
            exposed: original.pending.is_some_and(|pending| pending.exposed),
        })
    }
    /// Dispatch one actual remote-open intent. It grants no local credit; only a
    /// correctly bound actual peer owner's OPEN proof can finish it.
    pub fn next_open(&mut self) -> Option<Open<'id>> {
        let (slot, record) = self.channels.first(Signal::PeerOpen)?;
        let channel = Self::channel_ref(slot, record);
        self.channels
            .edit(channel, |record| {
                record.side = Side::Remote(Remote::Opening)
            })
            .ok()?;
        Some(Open {
            channel: self.channel(channel),
        })
    }
    fn peer_check<'peer>(
        &self,
        binding: Binding<'id, 'peer>,
        owner: &peer::ChannelOwner<'peer, '_, '_>,
    ) -> Result<&ChannelRecord, Error> {
        let record = self.channel_record(binding.channel)?;
        if record.side.binding() != Some(binding.serial)
            || !owner.application_matches(binding.application)
        {
            return Err(Error::StaleGeneration);
        }
        let address = owner.address();
        if address.local_peer != self.local
            || address.remote_peer != record.peer
            || address.port != record.port
        {
            return Err(Error::Authentication);
        }
        Ok(record)
    }
    /// Bind an actual completed outgoing peer channel, including exact local,
    /// expected remote and port. No supplied bool/outcome can forge OPEN success.
    pub fn peer_opened<'peer>(
        &mut self,
        open: Open<'id>,
        owner: &mut peer::ChannelOwner<'peer, '_, '_>,
    ) -> Result<Binding<'id, 'peer>, Error> {
        let record = self.channel_record(open.channel)?;
        if record.phase != Phase::Opening || !matches!(record.side, Side::Remote(Remote::Opening)) {
            return Err(Error::StaleGeneration);
        }
        let address = owner.address();
        if owner.phase() != peer::Phase::Ready {
            return Err(Error::NotReady);
        }
        if owner.is_listener()
            || address.local_peer != self.local
            || address.remote_peer != record.peer
            || address.port != record.port
        {
            return Err(Error::Authentication);
        }
        let limit = self.limits.remote_payload_bytes.min(owner.send_capacity());
        if limit < 4 || owner.receive_capacity() < 4 {
            return Err(Error::TooLarge);
        }
        let serial = self.new_binding()?;
        let application = owner.claim_application()?;
        self.channels.edit(open.channel.reference, |record| {
            record.phase = Phase::Ready;
            record.side = Side::Remote(Remote::Bound(serial));
            record.payload_limit = limit;
        })?;
        self.next_binding = serial.get();
        Ok(Binding {
            channel: open.channel,
            serial,
            application,
        })
    }
    /// Attach an actual incoming ready peer endpoint to a real registered local
    /// application port, then retain its ordinary incoming low-half announcement.
    pub fn accept_peer<'peer>(
        &mut self,
        owner: &mut peer::ChannelOwner<'peer, '_, '_>,
    ) -> Result<Binding<'id, 'peer>, Error> {
        let address = owner.address();
        if owner.phase() != peer::Phase::Ready || !owner.is_listener() {
            return Err(Error::NotReady);
        }
        if address.local_peer != self.local {
            return Err(Error::Authentication);
        }
        let port = self.listener(address.port).ok_or(Error::NotFound)?;
        let slot = self.channels.vacant().ok_or(Error::Capacity)?;
        let wire = self
            .client_record(self.client(port.client))?
            .next_incoming
            .ok_or(Error::Capacity)?;
        let serial = self.next_channel.checked_add(1).ok_or(Error::Overflow)?;
        let binding = self.new_binding()?;
        let limit = self.limits.remote_payload_bytes.min(owner.send_capacity());
        if limit < 4 || owner.receive_capacity() < 4 {
            return Err(Error::TooLarge);
        }
        let application = owner.claim_application()?;
        let record = self.new_channel(
            serial,
            port.client,
            wire,
            address.remote_peer,
            address.port,
            Admission::PeerIncoming {
                binding,
                payload_limit: limit,
            },
        );
        let channel = self.insert_channel(slot, record)?;
        self.clients[port.client.slot]
            .record
            .as_mut()
            .ok_or(Error::StaleGeneration)?
            .next_incoming = wire
            .checked_add(1)
            .filter(|next| *next < CLIENT_CHANNEL_BOUNDARY);
        self.next_channel = serial;
        self.next_binding = binding.get();
        self.statistics.add(crate::statistics::Metric::Channels, 1);
        Ok(Binding {
            channel: self.channel(channel),
            serial: binding,
            application,
        })
    }
    /// One original dispatched open whose application source closed before
    /// binding. The external port cancels/stops that actual job, then calls
    /// open_failed; repeated observation is the same original cancellation intent.
    #[must_use]
    pub fn canceling_open(&self) -> Option<Open<'id>> {
        let (slot, record) = self.channels.first(Signal::CancelOpen)?;
        Some(Open {
            channel: self.channel(Self::channel_ref(slot, record)),
        })
    }
    /// Actual failed/canceled external open has stopped its original peer work.
    /// This produces a real local destroy intent, never synthetic initial credits.
    pub fn open_failed(&mut self, open: Open<'id>) -> Result<(), Error> {
        let record = self.channel_record(open.channel)?;
        if !matches!(record.side, Side::Remote(Remote::Opening)) {
            return Err(Error::StaleGeneration);
        }
        let closing = record.phase == Phase::Closing;
        self.channels.edit(open.channel.reference, |record| {
            record.side = Side::Remote(Remote::Retired)
        })?;
        if !closing {
            self.close_channel(open.channel.reference, true)?;
        }
        self.cleanup(open.channel.reference);
        Ok(())
    }
    /// One original retained remote payload, without changing peer ownership.
    #[must_use]
    pub fn next_send(&self) -> Option<Sending<'id, '_>> {
        self.next_send_where(|_| true)
    }
    /// Select among each ready channel's oldest unadmitted payload. Eligibility
    /// cannot bypass an earlier queued payload on the SAME channel. A blocked
    /// channel need not hold unrelated channels; accepted candidates retain the
    /// original global order. Each send window supplies its oldest queued work.
    #[must_use]
    pub fn next_send_where(
        &self,
        mut eligible: impl FnMut(&Sending<'id, '_>) -> bool,
    ) -> Option<Sending<'id, '_>> {
        let mut selected = None::<Sending<'id, '_>>;
        self.channels.visit(Signal::PeerSend, |slot, record| {
            let Some((ticket, queued)) = record.send.head() else {
                return;
            };
            let sending = Sending {
                effect: Send {
                    channel: self.channel(Self::channel_ref(slot, record)),
                    ticket,
                },
                payload: self.messages.source(queued.slot),
                priority: queued.priority,
            };
            if eligible(&sending)
                && selected
                    .as_ref()
                    .is_none_or(|current| ticket.work < current.effect.ticket.work)
            {
                selected = Some(sending);
            }
        });
        selected
    }
    /// Transfer the original queued head to its bound peer channel. Owned
    /// backing moves without a copy; a refusal leaves the original service
    /// payload queued with its send credit still consumed.
    pub fn admit_send<'peer>(
        &mut self,
        effect: Send<'id>,
        binding: Binding<'id, 'peer>,
        owner: &mut peer::ChannelOwner<'peer, '_, '_>,
        now: MonoInstant,
    ) -> Result<Admitted<'id, 'peer>, Error> {
        let channel = self.peer_check(binding, owner)?;
        if effect.channel != binding.channel || channel.phase != Phase::Ready {
            return Err(Error::StaleGeneration);
        }
        let (_, queued) = channel
            .send
            .head()
            .filter(|(ticket, _)| *ticket == effect.ticket)
            .ok_or(Error::StaleGeneration)?;
        let send = owner.queue_retained(self.messages.source_mut(queued.slot), now)?;
        self.replace_tx(
            effect.channel.reference,
            effect.ticket.index,
            Tx::PeerAdmitted {
                work: effect.ticket.work,
                send: send.value(),
            },
        )?;
        Ok(Admitted {
            binding,
            ticket: effect.ticket,
            send,
        })
    }
    /// Observe the actual current original peer owner's terminal state. A public
    /// caller-constructed Completion/outcome label is never accepted as evidence.
    pub fn send_completed<'peer>(
        &mut self,
        admitted: Admitted<'id, 'peer>,
        owner: &peer::ChannelOwner<'peer, '_, '_>,
    ) -> Result<peer::Outcome, Error> {
        let record = self.peer_check(admitted.binding, owner)?;
        if record.phase != Phase::Ready
            || !matches!(record.send.at(admitted.ticket.index), Tx::PeerAdmitted { work, send }
                if work == admitted.ticket.work && send == admitted.send.value())
        {
            return Err(Error::StaleGeneration);
        }
        let outcome = owner.completion_for(admitted.send)?.outcome;
        if outcome == peer::Outcome::PeerAccepted {
            let channel = admitted.binding.channel.reference;
            self.replace_tx(channel, admitted.ticket.index, Tx::Vacant)?;
            self.finish_draining(channel)?;
        } else {
            self.close_channel(admitted.binding.channel.reference, true)?;
        }
        Ok(outcome)
    }
    /// Transfer one original in-order packet to its application's ingress slot.
    /// Its peer handoff stays live until the external owner returns the delivery.
    pub fn receive_peer<'peer>(
        &mut self,
        binding: Binding<'id, 'peer>,
        owner: &mut peer::ChannelOwner<'peer, '_, '_>,
    ) -> Result<PeerDelivery<'id, 'peer>, Error> {
        let channel = self.peer_check(binding, owner)?;
        if owner.phase() == peer::Phase::Closed {
            self.close_channel(binding.channel.reference, true)?;
            return Err(Error::Closed);
        }
        if channel.phase != Phase::Ready || channel.draining || channel.receive != AppReceive::Ready
        {
            return Err(Error::WouldBlock);
        }
        let incoming = owner.peek_delivery().ok_or(Error::WouldBlock)?;
        let payload = incoming.payload;
        if payload.len() > self.limits.remote_payload_bytes {
            self.close_channel(binding.channel.reference, true)?;
            return Err(Error::TooLarge);
        }
        if (Response::Data {
            channel: channel.wire,
            priority: 0,
            messages: payload,
        })
        .encoded_len()
        .is_err()
        {
            self.close_channel(binding.channel.reference, true)?;
            return Err(Error::Malformed);
        }
        let slot = channel.client.slot;
        let work = self.new_work()?;
        let received = incoming.received;
        let delivery = self.channels.edit(binding.channel.reference, |record| {
            let delivery = self
                .messages
                .store_ingress(slot, |payload| owner.deliver_to(received, payload))?;
            record.receive = AppReceive::PeerQueued(work);
            Ok::<_, Error>(delivery)
        })??;
        self.next_work = work.get();
        Ok(PeerDelivery {
            binding,
            work,
            delivery,
        })
    }
    /// One real application's receive_done awaiting its original peer handoff.
    #[must_use]
    pub fn next_receive_done(&self) -> Option<ReceiveDone<'id>> {
        let (slot, record) = self.channels.first(Signal::ReceiveDone)?;
        let AppReceive::PeerDone(work) = record.receive else {
            return None;
        };
        Some(ReceiveDone {
            channel: self.channel(Self::channel_ref(slot, record)),
            binding: record.side.binding()?,
            work,
        })
    }
    /// Release only the actual original peer delivery after actual local app ACK.
    pub fn peer_receive_done<'peer>(
        &mut self,
        effect: ReceiveDone<'id>,
        delivery: PeerDelivery<'id, 'peer>,
        owner: &mut peer::ChannelOwner<'peer, '_, '_>,
    ) -> Result<(), Error> {
        let record = self.peer_check(delivery.binding, owner)?;
        if effect.channel != delivery.binding.channel
            || effect.binding != delivery.binding.serial
            || effect.work != delivery.work
            || record.receive != AppReceive::PeerDone(effect.work)
        {
            return Err(Error::StaleGeneration);
        }
        owner.receive_done(delivery.delivery)?;
        self.channels.edit(effect.channel.reference, |record| {
            record.receive = AppReceive::Ready
        })?;
        Ok(())
    }
    /// Dispatch one actual remote-close intent. The original Binding remains
    /// outside service tables until its peer owner and physical attempts retire.
    pub fn next_close(&mut self) -> Option<Close<'id>> {
        let (slot, record) = self.channels.first(Signal::PeerClose)?;
        let Side::Remote(Remote::Bound(binding)) = record.side else {
            return None;
        };
        let channel = Self::channel_ref(slot, record);
        self.channels
            .edit(channel, |record| {
                record.side = Side::Remote(Remote::Closing(binding))
            })
            .ok()?;
        Some(Close {
            channel: self.channel(channel),
            binding,
        })
    }
    /// Commit only actual original peer retirement, with no pending physical
    /// attempt and the same exclusive application claim/expected peer identity.
    pub fn peer_closed<'peer>(
        &mut self,
        effect: Close<'id>,
        binding: Binding<'id, 'peer>,
        owner: &peer::ChannelOwner<'peer, '_, '_>,
    ) -> Result<(), Error> {
        let record = self.peer_check(binding, owner)?;
        if effect.channel != binding.channel
            || effect.binding != binding.serial
            || record.phase != Phase::Closing
            || !matches!(record.side, Side::Remote(Remote::Closing(_)))
        {
            return Err(Error::StaleGeneration);
        }
        if owner.phase() != peer::Phase::Closed || owner.pending().is_some() {
            return Err(Error::NotReady);
        }
        self.channels.edit(effect.channel.reference, |record| {
            record.side = Side::Remote(Remote::Retired);
        })?;
        self.cleanup(effect.channel.reference);
        Ok(())
    }
    /// Actual remote channel disappeared; preserve real local destroy output and
    /// then drive next_close/peer_closed using its original claimed peer owner.
    pub fn peer_lost<'peer>(
        &mut self,
        binding: Binding<'id, 'peer>,
        owner: &peer::ChannelOwner<'peer, '_, '_>,
    ) -> Result<(), Error> {
        self.peer_check(binding, owner)?;
        if owner.phase() != peer::Phase::Closed {
            return Err(Error::NotReady);
        }
        self.close_channel(binding.channel.reference, true)
    }
}

#[cfg(test)]
#[path = "service_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "service/identity_tests.rs"]
mod identity_tests;
