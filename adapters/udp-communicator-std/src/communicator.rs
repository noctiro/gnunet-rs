//! One original TRANSPORT MQ, default and promoted UDP sockets, and bounded peers.
#[cfg(feature = "pils-client")]
use crate::driver::Time;
use crate::{
    discovery::{self, Discovered},
    driver::Capacity,
    plaintext,
    replay::{Journal, JournalError},
    socket::{DatagramSocket, Profile, Receipt, SocketError},
    transport::{self, Event},
};
use gnunet_crypto::Entropy;
use gnunet_service_runtime::{
    connection::Connection,
    framing::{Accounting, Budget, Class, Framed, Limits, OwnedFrame, ReadStep},
};
use gnunet_types::Error;
use gnunet_udp_communicator_core::{
    Identity, PeerId,
    receive::Receiver,
    send::{Mode, Policy as TxPolicy},
    wire::Ack,
};
#[cfg(test)]
use gnunet_udp_communicator_core::{handshake, send::Sender};
use std::{
    collections::VecDeque,
    io,
    net::SocketAddr,
    num::NonZeroU64,
    sync::Arc,
    task::{Context, Poll},
    time::Instant,
};

/// Original native/domain failure. No branch creates a successful send callback.
#[derive(Debug)]
pub enum Failure {
    /// Protocol, current-key, clock or explicit bounded resource refusal.
    Core(Error),
    /// Actual original UDP syscall/source failure.
    Native(SocketError),
    /// Actual original TRANSPORT MQ failure.
    Transport(io::Error),
    /// Actual clean EOF of the original TRANSPORT MQ; no UDP socket was rebound.
    TransportEof,
    /// Original MQ failure plus independent retirement-metadata failure.
    TransportRetirement {
        /// Actual IO cause; None means clean EOF.
        original: Option<io::Error>,
        /// Actual bounded bookkeeping failure; recovery cannot proceed.
        cleanup: Error,
    },
    /// Original identity-bound durable journal failure.
    History(JournalError),
    /// Actual public burst construction/clock/native failure.
    BurstStart(gnunet_nat_burst_host::Error),
    /// Owned original burst command and actual terminal cause.
    Burst(burst::Failure),
}
impl From<Error> for Failure {
    fn from(value: Error) -> Self {
        Self::Core(value)
    }
}
impl From<SocketError> for Failure {
    fn from(value: SocketError) -> Self {
        Self::Native(value)
    }
}
impl From<JournalError> for Failure {
    fn from(value: JournalError) -> Self {
        Self::History(value)
    }
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "UDP communicator: {self:?}")
    }
}
impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Core(e) => Some(e),
            Self::Native(e) => Some(e),
            Self::Transport(e) => Some(e),
            Self::TransportEof => None,
            Self::TransportRetirement { original, cleanup } => original
                .as_ref()
                .map(|error| error as &(dyn std::error::Error + 'static))
                .or(Some(cleanup)),
            Self::History(e) => Some(e),
            Self::BurstStart(e) => Some(e),
            Self::Burst(e) => Some(e),
        }
    }
}
/// Local resource and rotation policy, not a new wire negotiation.
#[derive(Clone, Copy, Debug)]
pub struct Configuration {
    /// Current verified local public peer; must match every supplied key/journal.
    pub local: PeerId,
    /// Maximum simultaneous authenticated incoming peer owners.
    pub peers: usize,
    /// Maximum simultaneous outgoing (peer,address) owners.
    pub endpoints: usize,
    /// Original retained MQ effect and syscall capacities.
    pub capacity: Capacity,
    /// Rotation/liveness/cache template. Each endpoint uses its actual socket's
    /// standard datagram size, overriding only this template's datagram_bytes.
    pub transmit: TxPolicy,
}
/// Original input requiring address classification, without added wire metadata.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AddressUse {
    /// Original TRANSPORT CREATE; refusal queues its negative CREATED reply.
    Create {
        /// Original opaque request identifier.
        request: [u8; 4],
    },
    /// Authenticated initial exchange, before durable replay admission.
    Initial,
    /// Authenticated BOX, before consuming its original KID.
    Boxed,
    /// Source-bound signed discovery hint, without queue admission.
    Discovery,
    /// Unauthenticated passive public burst probe.
    Probe,
}
/// One actual progress step. Bytes written locally never prove remote delivery.
#[derive(Debug)]
pub enum Activity {
    /// This address was refused by the caller-owned classifier. Other endpoints,
    /// the shared socket and MQ remain active; no fallback category is invented.
    ClassificationFailed {
        /// Original peer value; the operation states its authentication scope.
        peer: PeerId,
        /// Exact requested address or kernel-reported datagram source.
        target: SocketAddr,
        /// Original input whose admission was refused.
        operation: AddressUse,
        /// Original provider cause, retained without conversion to a wire error.
        error: io::Error,
    },
    /// The queued native send failed and its intended endpoint is retiring;
    /// the original shared socket remains owned. This attributes no remote fault.
    SendError {
        /// Index of the original owned socket.
        socket: usize,
        /// Intended public destination, not authentication of the error source.
        peer: PeerId,
        /// Exact original native destination.
        target: SocketAddr,
        /// Original native cause; the failed packet is never retried.
        error: io::Error,
    },
    /// Isolated receive failure; the original shared socket remains active.
    ReceiveError {
        /// Index of the original owned socket.
        socket: usize,
        /// Original native cause; no peer or packet is inferred.
        error: io::Error,
    },
    /// Original socket or MQ made positive native progress.
    Io,
    /// One retained original effect entered MQ framing, not remote admission.
    Admitted,
    /// Whole original registration frame actually wrote locally.
    Registered,
    /// Original TRANSPORT command, local send failure or retained ACK work advanced.
    Command,
    /// One original atomic UDP datagram wholly transferred.
    NativeSent {
        /// Actual destination public peer.
        peer: PeerId,
        /// Actual original numeric target.
        target: SocketAddr,
        /// Prepared cryptographic packet mode.
        mode: Mode,
        /// Actual whole datagram extent.
        bytes: usize,
    },
    /// One authenticated original datagram reached the bounded effect owner.
    Incoming {
        /// Actual authenticated sender.
        peer: PeerId,
        /// Original kernel-reported source, not authentication of IP ownership.
        source: SocketAddr,
        /// BOX rather than initial KX.
        boxed: bool,
        /// Original ciphertext extent.
        bytes: usize,
    },
    /// One unusable input was explicitly consumed, with no payload/ACK admitted.
    Discarded(Error),
    /// One original endpoint and its queues retired.
    Retired,
    /// One interface/group/timer observation advanced, without session credit.
    Discovery,
    /// One actual96-byte LAN datagram wholly transferred on the original socket.
    DiscoverySent {
        /// Original numeric broadcast/multicast target.
        target: SocketAddr,
    },
    /// One original optional discovery operation retired without disturbing
    /// encrypted endpoints or their shared socket. No send/leave is implied.
    DiscoveryFailed {
        /// Original bound socket slot.
        socket: usize,
        /// Exact original interface operation and intended destination.
        operation: discovery::Operation,
        /// Original local refusal, expiry or native error.
        error: SocketError,
    },
    /// One source-bound signature hint is available through take_discovered.
    /// This is not TRANSPORT address validation or an authenticated queue.
    Discovered,
    /// Actual public burst progress, never authentication or delivery.
    Burst,
    /// One bounded current-source endpoint reannouncement step advanced.
    Restoring,
    /// Registration and all surviving queue reannouncements wholly wrote on the
    /// replacement MQ. This is a local write fact, not peer delivery or validation.
    Restored,
    /// Original physical owners fully drained or explicitly retired locally.
    Closed,
}
pub mod burst;
mod discovery_io;
pub use discovery_io::InterfaceUpdate;
mod endpoints;
mod identity;
mod incoming;
mod liveness;
mod peers;
mod recovery;
mod sockets;
mod transmit;
use endpoints::{
    Endpoint, EndpointAdmission, EndpointContext, EndpointPlan, EndpointPlanError, Endpoints, Path,
};
use gnunet_resources::{PackedSlot as Slot, PackedSlots as Slots};
pub use identity::Retirement as IdentityRetirement;
use peers::{Peer, Peers};
pub use recovery::{Callback, EffectMeta, Retired, TransportLoss};
use sockets::Sockets;

/// Original local-address frame identity. This is not a peer/NAT-validation
/// capability and cannot be reconstructed from its diagnostic sequence.
pub struct Publication {
    source: Arc<recovery::PublicationSource>,
    sequence: u64,
}
impl std::fmt::Debug for Publication {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Publication")
            .field("sequence", &self.sequence)
            .finish_non_exhaustive()
    }
}
/// Physical local write fact for an original address announcement/withdrawal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PublicationState {
    /// Original frame remains in this owner, possibly partially exposed.
    Pending,
    /// The entire original frame actually wrote on its original MQ.
    Written,
    /// MQ retired without a whole-write receipt; not proof of zero exposure.
    Retired,
}
#[derive(Clone, Copy)]
struct WriteOrigin {
    kind: Origin,
    sequence: u64,
}
#[derive(Clone, Copy)]
enum Origin {
    Register,
    Effect,
}
struct Effect {
    frame: OwnedFrame,
    origin: Origin,
    sequence: u64,
}
struct Completion {
    endpoint: Slot,
    generation: u64,
    operation: u64,
    mode: Mode,
    callback: transport::SendResult,
}
struct AckWork {
    peer: PeerId,
    ack: Ack,
    cursor: usize,
    watermark: u64,
    release_input: bool,
}
/// Retained original native owner. Waiting cancellation does not recreate sockets,
/// nonce owners, MQ frames, authenticated peers or replay namespaces.
pub struct Communicator<'id> {
    configuration: Configuration,
    identity_phase: identity::Phase,
    sockets: Sockets,
    burst: Option<burst::Port<'id>>,
    io: Framed<WriteOrigin>,
    publication_owner: Arc<()>,
    publication_source: Arc<recovery::PublicationSource>,
    transport_attached: bool,
    restoring: bool,
    restore_cursor: usize,
    restore_fence: u64,
    pending_mq: Option<EffectMeta>,
    loss: recovery::Ledger,
    loss_observed: bool,
    next_effect: u64,
    written_effect: u64,
    peers: Peers,
    endpoints: Endpoints,
    effects: VecDeque<Effect>,
    effect_bytes: usize,
    completions: Slots<Completion>,
    ack: Option<AckWork>,
    scratch: plaintext::Scratch,
    last_clock: u64,
    turn: usize,
    tx_cursor: usize,
    maintenance_cursor: usize,
    registered: bool,
    discovery: Option<discovery::State>,
    closing: bool,
    closed: bool,
}
fn buffer(size: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    bytes.try_reserve_exact(size).map_err(|_| Error::Capacity)?;
    bytes.resize(size, 0);
    Ok(bytes)
}
fn frozen(
    size: usize,
    encode: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
) -> Result<OwnedFrame, Error> {
    freeze(buffer(size)?, encode)
}
fn freeze(
    mut bytes: Vec<u8>,
    encode: impl FnOnce(&mut [u8]) -> Result<usize, Error>,
) -> Result<OwnedFrame, Error> {
    let n = encode(&mut bytes)?;
    if n > bytes.len() {
        return Err(Error::Malformed);
    }
    bytes.truncate(n);
    Ok(OwnedFrame::new(bytes))
}
impl<'id> Communicator<'id> {
    /// Adopt one already connected MQ and one or two original sockets (at most
    /// one per family). This allocates bounded metadata but submits no IO. On
    /// refusal the adopted unsubmitted descriptor owners physically drop.
    pub fn new(
        connection: Connection,
        mut sockets: Vec<DatagramSocket>,
        configuration: Configuration,
        now: u64,
    ) -> Result<Self, Failure> {
        let capacity = configuration.capacity;
        let lifetime = NonZeroU64::new(configuration.transmit.acknowledgement_timeout_us)
            .ok_or(Error::InvalidInput)?;
        if sockets.is_empty()
            || sockets.len() > 2
            || sockets.iter().any(DatagramSocket::is_closed)
            || configuration.peers == 0
            || configuration.endpoints == 0
            || capacity.frames < 4
            || capacity.bytes < 65535
            || capacity.io_slice == 0
            || configuration.transmit.secrets < 2
            || configuration.transmit.maximum_secret_bytes == 0
            || configuration.transmit.rekey_after_bytes
                >= configuration.transmit.maximum_secret_bytes
        {
            return Err(Error::InvalidInput.into());
        }
        if let [first, second] = sockets.as_mut_slice() {
            if first.profile() == second.profile() {
                return Err(Error::InvalidInput.into());
            }
            second.share_receive_with(first)?;
        }
        let peers = Peers::new(configuration.peers, lifetime)?;
        let endpoints = Endpoints::new(configuration.endpoints, lifetime)?;
        let mut effects = VecDeque::new();
        effects
            .try_reserve_exact(capacity.frames)
            .map_err(|_| Error::Capacity)?;
        let completions = Slots::new(capacity.frames)?;
        let scratch = plaintext::Scratch::new(sockets.iter().map(DatagramSocket::profile));
        let io = Framed::new(
            connection,
            Limits {
                frame_bytes: 65535,
                ordinary: Budget {
                    frames: 1,
                    bytes: 65535,
                },
                reserved: Budget::default(),
                accounting: Accounting::Retained,
                io_slice_bytes: capacity.io_slice,
            },
        )?;
        // Retained FIFO effects and native SEND results share the same frame
        // budget. MQ framing can own one additional write and one held input;
        // discovery can own one operation per default socket.
        let loss = recovery::Ledger::new(
            capacity
                .frames
                .checked_add(2)
                .and_then(|n| n.checked_add(sockets.len()))
                .ok_or(Error::Overflow)?,
        )?;
        let publication_owner = Arc::new(());
        let publication_source = Arc::new(recovery::PublicationSource::new(
            1,
            publication_owner.clone(),
        ));
        let mut owner = Self {
            configuration,
            identity_phase: identity::Phase::Active,
            burst: None,
            sockets: Sockets::new(sockets),
            io,
            publication_owner,
            publication_source,
            transport_attached: true,
            restoring: false,
            restore_cursor: 0,
            restore_fence: 0,
            pending_mq: None,
            loss,
            loss_observed: false,
            next_effect: 0,
            written_effect: 0,
            peers,
            endpoints,
            effects,
            effect_bytes: 0,
            completions,
            ack: None,
            scratch,
            last_clock: now,
            turn: 0,
            tx_cursor: 0,
            maintenance_cursor: 0,
            registered: false,
            discovery: None,
            closing: false,
            closed: false,
        };
        owner.push(
            frozen(16, |out| transport::register(false, out))?,
            Origin::Register,
        )?;
        Ok(owner)
    }
    /// Admit the exact official local address frame. `validity` is the original
    /// TRANSPORT wire validity in microseconds, not a freshly sampled lifetime.
    /// The ticket distinguishes local enqueue from an actual whole MQ write.
    pub fn advertise(
        &mut self,
        id: u32,
        address: &[u8],
        network: u32,
        validity: u64,
    ) -> Result<Publication, Error> {
        if self.closed || self.closing {
            return Err(Error::Closed);
        }
        if !self.transport_ready() {
            return Err(Error::WouldBlock);
        }
        transport::parse_address(address)?;
        let size = 21usize.checked_add(address.len()).ok_or(Error::Overflow)?;
        if !self.room(1, size) {
            return Err(Error::WouldBlock);
        }
        let frame = frozen(size, |out| {
            transport::address_add(id, address, network, validity, out)
        })?;
        self.push(frame, Origin::Effect)?;
        Ok(Publication {
            source: self.publication_source.clone(),
            sequence: self.next_effect,
        })
    }
    /// Admit withdrawal of only the caller's original address identifier.
    pub fn withdraw(&mut self, id: u32) -> Result<Publication, Error> {
        if self.closed || self.closing {
            return Err(Error::Closed);
        }
        if !self.transport_ready() {
            return Err(Error::WouldBlock);
        }
        if !self.room(1, 8) {
            return Err(Error::WouldBlock);
        }
        self.push(
            frozen(8, |out| transport::address_remove(id, out))?,
            Origin::Effect,
        )?;
        Ok(Publication {
            source: self.publication_source.clone(),
            sequence: self.next_effect,
        })
    }
    /// Observe only this original manager's source-bound ticket. Retirement is
    /// not republication authority; Written is not validation or a remote ACK.
    pub fn publication(&self, ticket: &Publication) -> Result<PublicationState, Error> {
        if !Arc::ptr_eq(&self.publication_owner, &ticket.source.owner) {
            return Err(Error::Stale);
        }
        ticket.source.state(ticket.sequence)
    }
    /// Actual whole local registration write; not a TRANSPORT or peer ACK.
    #[must_use]
    pub const fn is_registered(&self) -> bool {
        self.registered
    }
    /// Original actual local socket addresses, including assigned ports.
    pub fn local_addresses(&self) -> impl Iterator<Item = SocketAddr> + '_ {
        self.sockets
            .defaults()
            .iter()
            .map(DatagramSocket::local_address)
    }
    /// Actual number of retained incoming authenticated peer owners.
    #[must_use]
    pub fn peers(&self) -> usize {
        self.peers.len()
    }
    /// Actual number of retained outgoing peer/address owners.
    #[must_use]
    pub fn endpoints(&self) -> usize {
        self.endpoints.len()
    }
    /// Drive one original bounded work item. Classifier supplies the real current
    /// network classification for each newly admitted numeric endpoint.
    pub fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        identity: &Identity,
        journal: &mut Journal,
        now: u64,
        entropy: &mut impl Entropy,
        classify: &mut impl FnMut(SocketAddr) -> io::Result<u32>,
    ) -> Poll<Result<Activity, Failure>> {
        self.poll_inner(cx, identity, journal, now, entropy, classify)
    }
    /// Bind every step to the original actual current native PILS observation.
    #[cfg(feature = "pils-client")]
    #[expect(
        clippy::too_many_arguments,
        reason = "Explicit original PILS, journal, entropy and network-classification ports retain independent ownership"
    )]
    pub fn poll_bound<'a, const O: usize>(
        &mut self,
        cx: &mut Context<'_>,
        binding: &crate::identity::IdentityEpoch<'a>,
        source: &gnunet_pils_host::client::Client<'a, O>,
        journal: &mut Journal,
        time: Time,
        entropy: &mut impl Entropy,
        classify: &mut impl FnMut(SocketAddr) -> io::Result<u32>,
    ) -> Poll<Result<Activity, Failure>> {
        if self.closing {
            return self.poll_close(cx);
        }
        if self.identity_phase != identity::Phase::Active {
            return Poll::Pending;
        }
        if let Some(error) = self.poll_native_guard(cx) {
            return Poll::Ready(Err(error));
        }
        let identity = match binding.current_native(source, time.utc) {
            Ok(identity) => identity,
            Err(error) => {
                self.close();
                return Poll::Ready(Err(error.into()));
            }
        };
        self.poll_inner(cx, identity, journal, time.now, entropy, classify)
    }
    /// Begin same-owner queue/native teardown. It never regenerates a datagram or
    /// replenishes ACK credit; caller continues poll_step/poll_bound to Closed.
    pub fn finish(&mut self) -> Result<(), Error> {
        if self.closed {
            return Ok(());
        }
        if self.closing {
            return Ok(());
        }
        if !self.transport_attached {
            self.close();
            return Ok(());
        }
        while let Some(slot) = self.completions.first_slot_from(0) {
            let completion = self.cancel_completion(slot)?;
            self.push(completion.callback.finish(false)?, Origin::Effect)?;
        }
        self.completions.clear();
        self.cancel_burst();
        self.closing = true;
        self.endpoints.begin_shutdown();
        self.peers.begin_shutdown();
        if let Some(discovery) = self.discovery.as_mut() {
            discovery.pending = [None, None];
        }
        self.sockets.close();
        self.scratch.release();
        if let Some(work) = self.ack.take()
            && work.release_input
            && !self.io.release_frame()
        {
            return Err(Error::Stale);
        }
        Ok(())
    }
    /// Immediate physical retirement, never successful draining or remote delivery.
    pub fn close(&mut self) {
        self.cancel_burst();
        self.io.retire();
        self.publication_source.retire();
        self.transport_attached = false;
        self.pending_mq = None;
        self.sockets.close();
        self.scratch.release();
        self.clear_routes();
        self.effects = VecDeque::new();
        self.effect_bytes = 0;
        self.completions.clear();
        self.ack = None;
        self.closing = true;
        self.closed = true;
    }
    fn clear_routes(&mut self) {
        self.peers.clear();
        self.endpoints.clear();
        self.maintenance_cursor = 0;
    }
    /// No original native/MQ data, queue or peer owner remains active.
    #[must_use]
    pub fn is_quiescent(&self) -> bool {
        self.closed
            && self.effects.is_empty()
            && self.io.queued_frames() == 0
            && self.completions.is_empty()
            && self.sockets.is_quiescent()
    }
    /// Earliest finite original liveness target; no timer/task is created here.
    #[must_use]
    pub fn next_wakeup(&self) -> Option<u64> {
        if self.closing || self.closed {
            return None;
        }
        // Retirement work is already due; blocked effects wait for MQ credit.
        [
            self.endpoints.next_wakeup(),
            self.peers.next_wakeup(),
            self.discovery
                .as_ref()
                .filter(|_| self.transport_attached && !self.restoring)
                .and_then(|state| state.next_wakeup(self.last_clock)),
        ]
        .into_iter()
        .flatten()
        .min()
    }
}
impl<'id> Communicator<'id> {
    fn room(&self, frames: usize, bytes: usize) -> bool {
        self.room_without(frames, bytes, None)
    }
    fn room_without(&self, frames: usize, bytes: usize, completion: Option<Slot>) -> bool {
        self.effect_room(completion)
            .is_some_and(|room| frames <= room.frames && bytes <= room.bytes)
    }
    fn effect_room(&self, completion: Option<Slot>) -> Option<Budget> {
        let held = self.completions.len()
            - usize::from(completion.is_some_and(|slot| self.completions.get(slot).is_some()));
        let capacity = self.configuration.capacity;
        let identities =
            u64::MAX.checked_sub(self.next_effect.checked_add(u64::try_from(held).ok()?)?)?;
        Some(Budget {
            frames: capacity
                .frames
                .checked_sub(self.effects.len().checked_add(held)?)?
                .min(usize::try_from(identities).unwrap_or(usize::MAX)),
            bytes: capacity.bytes.checked_sub(
                self.effect_bytes
                    .checked_add(held.checked_mul(transport::SEND_RESULT_BYTES)?)?,
            )?,
        })
    }
    fn push(&mut self, frame: OwnedFrame, origin: Origin) -> Result<(), Error> {
        if !self.room(1, frame.len()) {
            return Err(Error::WouldBlock);
        }
        let sequence = self.next_effect.checked_add(1).ok_or(Error::Overflow)?;
        self.effect_bytes += frame.len();
        self.effects.push_back(Effect {
            frame,
            origin,
            sequence,
        });
        self.next_effect = sequence;
        self.publication_source.issued(sequence);
        Ok(())
    }
    fn socket_for(&self, target: SocketAddr) -> Option<usize> {
        self.sockets
            .defaults()
            .iter()
            .position(|socket| socket.profile().accepts(target))
    }
    fn prepare_endpoint(
        &mut self,
        peer: PeerId,
        target: SocketAddr,
        now: u64,
        classify: &mut impl FnMut(SocketAddr) -> io::Result<u32>,
    ) -> Result<EndpointAdmission, EndpointPlanError> {
        if let Some((_, endpoint)) = self.endpoints.contact(peer, target, None) {
            return Ok(EndpointAdmission::existing(endpoint));
        }
        let socket = self.socket_for(target).ok_or(Error::InvalidInput)?;
        self.prepare_endpoint_on(peer, target, socket, now, classify)
    }
    fn prepare_endpoint_on(
        &mut self,
        peer: PeerId,
        target: SocketAddr,
        socket: usize,
        now: u64,
        classify: &mut impl FnMut(SocketAddr) -> io::Result<u32>,
    ) -> Result<EndpointAdmission, EndpointPlanError> {
        let original = self
            .sockets
            .get(socket)
            .filter(|socket| !socket.is_closed())
            .ok_or(Error::Closed)?;
        let profile = original.profile();
        let context = self.endpoint_context(now);
        self.endpoints.prepare(
            Path {
                peer,
                target,
                socket,
            },
            profile,
            context,
            classify,
        )
    }
    fn endpoint_context(&self, now: u64) -> EndpointContext {
        EndpointContext {
            local: self.configuration.local,
            transmit: self.configuration.transmit,
            now,
            source: self.publication_source.generation,
        }
    }
    fn commit_endpoint(&mut self, plan: EndpointPlan) -> Result<(), Error> {
        self.push(plan.frame, Origin::Effect)?;
        if let Some(peer) = self.endpoints.insert(plan.insert, self.last_clock)? {
            self.peers.route_acquired(peer);
        }
        if self.restoring {
            self.restore_fence = self.next_effect;
        }
        Ok(())
    }
    fn command(
        &mut self,
        identity: &Identity,
        journal: &mut Journal,
        now: u64,
        entropy: &mut impl Entropy,
        classify: &mut impl FnMut(SocketAddr) -> io::Result<u32>,
    ) -> Result<Option<Activity>, Failure> {
        if self.ack.as_ref().is_some_and(|work| work.release_input) {
            return Ok(None);
        }
        let Some(bytes) = self.io.frame() else {
            return Ok(None);
        };
        let event = Event::decode(bytes)?;
        if let Event::Burst {
            peer,
            rtt_us,
            address,
        } = event
        {
            let ip = std::str::from_utf8(address)
                .ok()
                .and_then(|text| text.parse::<std::net::IpAddr>().ok())
                .ok_or(Error::InvalidInput);
            let result = ip
                .map_err(Failure::Core)
                .and_then(|ip| self.burst_command(peer, rtt_us, ip));
            if result.is_err() {
                self.close();
            }
            return result;
        }
        if !self.room(3, 1024) {
            return Ok(None);
        }
        let mut activity = Activity::Command;
        match event {
            Event::Create {
                request,
                peer,
                address,
            } => {
                let target = transport::parse_address(address);
                let plan = target
                    .map_err(EndpointPlanError::Protocol)
                    .and_then(|target| self.prepare_endpoint(peer, target, now, classify));
                match plan {
                    Ok(EndpointAdmission::New(plan)) => {
                        let reply = frozen(8, |out| transport::created(request, true, out))?;
                        self.commit_endpoint(plan)?;
                        self.push(reply, Origin::Effect)?;
                    }
                    Ok(EndpointAdmission::Live) => self.push(
                        frozen(8, |out| transport::created(request, true, out))?,
                        Origin::Effect,
                    )?,
                    Ok(EndpointAdmission::Retiring) => self.push(
                        frozen(8, |out| transport::created(request, false, out))?,
                        Origin::Effect,
                    )?,
                    Err(EndpointPlanError::Protocol(
                        Error::InvalidInput
                        | Error::NotReady
                        | Error::Capacity
                        | Error::TooLarge
                        | Error::Authentication,
                    )) => self.push(
                        frozen(8, |out| transport::created(request, false, out))?,
                        Origin::Effect,
                    )?,
                    Err(EndpointPlanError::Classification(error)) => {
                        self.push(
                            frozen(8, |out| transport::created(request, false, out))?,
                            Origin::Effect,
                        )?;
                        activity = Activity::ClassificationFailed {
                            peer,
                            target: target?,
                            operation: AddressUse::Create { request },
                            error,
                        };
                    }
                    Err(EndpointPlanError::Protocol(error)) => return Err(error.into()),
                }
            }
            Event::Send {
                qid,
                mid,
                peer,
                message,
            } => {
                let endpoint =
                    self.endpoints
                        .send_slot(qid, peer, self.publication_source.generation);
                let Some(index) = endpoint else {
                    let failure = transport::SendResult::reserve(qid, mid, peer)?.finish(false)?;
                    self.push(failure, Origin::Effect)?;
                    if !self.io.release_frame() {
                        return Err(Error::Stale.into());
                    }
                    return Ok(Some(Activity::Command));
                };
                let endpoint = self.endpoints.get_mut(index).ok_or(Error::Stale)?;
                let target = endpoint.target();
                let socket = self
                    .sockets
                    .get_mut(endpoint.socket())
                    .ok_or(Error::Stale)?;
                if socket.has_pending_send() {
                    return Ok(None);
                }
                let callback = transport::SendResult::reserve(qid, mid, peer)?;
                // Reserve the callback row before preparing a packet or
                // mutating its sender. The effect budget already covers it.
                let reservation = self.completions.reserve_entry_with_floor(1);
                let packet = if let Err(error) = &reservation {
                    Err(*error)
                } else if endpoint.queues().kx == qid {
                    let (stamp, _) = journal.reserve_monotime(1, 1)?;
                    endpoint
                        .sender
                        .initial(identity, message, stamp, now, entropy)
                } else {
                    match endpoint.sender.boxed(identity, message, now, entropy) {
                        Err(Error::NotReady) if message.len() <= endpoint.sender.initial_mtu() => {
                            let (stamp, _) = journal.reserve_monotime(1, 1)?;
                            endpoint
                                .sender
                                .initial(identity, message, stamp, now, entropy)
                        }
                        result => result,
                    }
                };
                match packet {
                    Ok(packet) => {
                        let operation = packet.operation();
                        let mode = packet.mode();
                        let completion = Completion {
                            endpoint: index,
                            generation: endpoint.generation(),
                            operation,
                            mode,
                            callback,
                        };
                        let reservation = reservation?;
                        match socket.queue_with_completion(target, packet, reservation.slot()) {
                            Ok(()) => {
                                let _slot = reservation.insert(completion);
                            }
                            Err(rejected) => {
                                drop(rejected.value);
                                self.fail_endpoint_send(index, completion.callback.finish(false)?)?;
                            }
                        }
                    }
                    Err(
                        Error::TooLarge
                        | Error::NotReady
                        | Error::Capacity
                        | Error::Entropy
                        | Error::Timeout,
                    ) => self.fail_endpoint_send(index, callback.finish(false)?)?,
                    Err(error) => return Err(error.into()),
                }
            }
            Event::Backchannel { peer, ack } => {
                if self.ack.is_some() {
                    return Ok(None);
                }
                self.ack = Some(AckWork {
                    peer,
                    ack,
                    cursor: 0,
                    watermark: self.endpoints.generation(),
                    release_input: true,
                });
                return Ok(Some(Activity::Command));
            }
            Event::IncomingCompleted { .. } | Event::Burst { .. } | Event::Unknown(_) => {}
        }
        if !self.io.release_frame() {
            return Err(Error::Stale.into());
        }
        Ok(Some(activity))
    }
    fn acknowledge(&mut self, now: u64) -> Result<Option<Activity>, Failure> {
        let Some(mut work) = self.ack.take() else {
            return Ok(None);
        };
        let candidate =
            self.endpoints
                .for_peer_from(work.peer, work.cursor)
                .find(|(_, endpoint)| {
                    endpoint.generation() <= work.watermark && self.endpoints.live_at(endpoint, now)
                });
        let Some((index, _)) = candidate else {
            if work.release_input && !self.io.release_frame() {
                return Err(Error::Stale.into());
            }
            return Ok(Some(Activity::Command));
        };
        let room = self.effect_room(None).unwrap_or_default();
        let effect = match self.endpoints.acknowledge(
            index,
            work.peer,
            work.ack,
            now,
            self.publication_source.generation,
            room,
        ) {
            Ok(effect) => effect,
            Err(Error::WouldBlock) => {
                self.ack = Some(work);
                return Ok(None);
            }
            Err(error) => return Err(error.into()),
        };
        if let Some(effect) = effect {
            self.push(effect.frame, Origin::Effect)?;
            if let Some(plan) = effect.new_queue {
                self.endpoints.install_queues(plan)?;
                if self.restoring {
                    self.restore_fence = self.next_effect;
                }
            }
        }
        work.cursor = index.after();
        self.ack = Some(work);
        Ok(Some(Activity::Command))
    }
}

#[cfg(test)]
mod tests;
impl<'id> Communicator<'id> {
    fn admit_effect(&mut self) -> Result<Option<Activity>, Failure> {
        let Some(effect) = self.effects.front() else {
            return Ok(None);
        };
        if !self.io.capacity(effect.frame.len(), Class::Ordinary) {
            return Ok(None);
        }
        self.io.reserve(effect.frame.len(), Class::Ordinary)?;
        let effect = self.effects.pop_front().ok_or(Error::Stale)?;
        let metadata = EffectMeta::from_frame(&effect.frame, effect.sequence)?;
        self.effect_bytes -= effect.frame.len();
        self.io
            .enqueue_owned(
                effect.frame,
                WriteOrigin {
                    kind: effect.origin,
                    sequence: effect.sequence,
                },
                Class::Ordinary,
            )
            .map_err(|rejected| rejected.reason)?;
        self.pending_mq = Some(metadata);
        Ok(Some(Activity::Admitted))
    }
    fn write(&mut self, cx: &mut Context<'_>) -> Poll<Result<Activity, Failure>> {
        match self.io.poll_write(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.transport_failed(Some(error)))),
            Poll::Ready(Ok(progress)) => {
                let metadata = self.pending_mq.as_mut().ok_or(Error::Stale)?;
                if metadata.sequence != progress.origin.sequence {
                    return Poll::Ready(Err(Error::Stale.into()));
                }
                metadata.written_bytes = metadata
                    .written_bytes
                    .checked_add(progress.bytes)
                    .ok_or(Error::Overflow)?;
                if metadata.written_bytes > metadata.total_bytes {
                    return Poll::Ready(Err(Error::Stale.into()));
                }
                let activity = if progress.complete {
                    self.pending_mq = None;
                    // Framing preserves FIFO and the exact opaque original
                    // origin even through partial native writes.
                    if progress.origin.sequence <= self.written_effect {
                        self.close();
                        return Poll::Ready(Err(Error::Stale.into()));
                    }
                    self.written_effect = progress.origin.sequence;
                    self.publication_source.written(progress.origin.sequence);
                    if matches!(progress.origin.kind, Origin::Register) {
                        self.registered = true;
                        Activity::Registered
                    } else {
                        Activity::Io
                    }
                } else {
                    Activity::Io
                };
                Poll::Ready(Ok(activity))
            }
        }
    }
    /// Drain only already-admitted publication/effect frames on the original MQ.
    /// This performs no clock sample, socket receive, encryption, key borrow or
    /// new command admission. Callers can enqueue bounded address withdrawals
    /// before `finish`, then retain this same output owner until write or close.
    pub fn poll_publications(&mut self, cx: &mut Context<'_>) -> Poll<Result<Activity, Failure>> {
        if self.closed {
            return Poll::Ready(Ok(Activity::Closed));
        }
        if self.closing {
            return self.poll_close(cx);
        }
        if !self.transport_attached {
            return Poll::Pending;
        }
        if let Some(activity) = self.admit_effect()? {
            return Poll::Ready(Ok(activity));
        }
        self.write(cx)
    }
    /// Clock/key/journal-free continuation of the same original local shutdown.
    /// Call `finish` once first. No socket receive, encryption, replay admission
    /// or new TRANSPORT command is started here.
    pub fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<Result<Activity, Failure>> {
        if self.closed {
            return Poll::Ready(Ok(Activity::Closed));
        }
        if !self.closing {
            return Poll::Ready(Err(Error::NotReady.into()));
        }
        for offset in 0..3 {
            let step = (self.turn + offset) % 3;
            let activity = match step {
                0 => self.admit_effect()?,
                1 => match self.write(cx) {
                    Poll::Ready(result) => Some(result?),
                    Poll::Pending => None,
                },
                _ => self.maintenance()?,
            };
            if let Some(activity) = activity {
                self.turn = (step + 1) % 3;
                return Poll::Ready(Ok(activity));
            }
        }
        if self.effects.is_empty()
            && self.io.queued_frames() == 0
            && self.endpoints.is_empty()
            && self.peers.is_empty()
            && self.completions.is_empty()
        {
            match self.io.poll_shutdown(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(error)) => {
                    self.close();
                    return Poll::Ready(Err(Failure::Transport(error)));
                }
                Poll::Ready(Ok(())) => {}
            }
            self.io.retire();
            self.publication_source.retire();
            self.transport_attached = false;
            self.effects = VecDeque::new();
            self.closed = true;
            return Poll::Ready(Ok(Activity::Closed));
        }
        Poll::Pending
    }
    fn poll_inner(
        &mut self,
        cx: &mut Context<'_>,
        identity: &Identity,
        journal: &mut Journal,
        now: u64,
        entropy: &mut impl Entropy,
        classify: &mut impl FnMut(SocketAddr) -> io::Result<u32>,
    ) -> Poll<Result<Activity, Failure>> {
        if self.closing {
            return self.poll_close(cx);
        }
        if self.closed {
            return Poll::Ready(Err(Error::Closed.into()));
        }
        if self.identity_phase != identity::Phase::Active {
            return Poll::Pending;
        }
        if let Some(error) = self.poll_native_guard(cx) {
            return Poll::Ready(Err(error));
        }
        if identity.peer() != self.configuration.local
            || journal.local_peer() != self.configuration.local
        {
            self.close();
            return Poll::Ready(Err(Error::Authentication.into()));
        }
        self.advance_liveness(now)?;
        match journal.quiescent() {
            Ok(true) => {}
            Ok(false) => return Poll::Ready(Err(Error::OutcomeUnknown.into())),
            Err(error) => return Poll::Ready(Err(error.into())),
        }
        if !self.transport_attached {
            return match self.expire_detached()? {
                Some(activity) => Poll::Ready(Ok(activity)),
                None => Poll::Pending,
            };
        }
        for offset in 0..10 {
            let step = (self.turn + offset) % 10;
            let activity = match step {
                0 => match self.transmit(cx, now) {
                    Poll::Ready(result) => Some(result?),
                    Poll::Pending => None,
                },
                1 => self.admit_effect()?,
                2 => match self.write(cx) {
                    Poll::Ready(result) => Some(result?),
                    Poll::Pending => None,
                },
                3 if !self.registered => None,
                3 => {
                    if self.io.frame().is_some() {
                        self.command(identity, journal, now, entropy, classify)?
                    } else {
                        match self.io.poll_read(cx) {
                            Poll::Pending => None,
                            Poll::Ready(Ok(ReadStep::Progress { .. })) => Some(Activity::Io),
                            Poll::Ready(Ok(ReadStep::Eof)) => {
                                return Poll::Ready(Err(self.transport_failed(None)));
                            }
                            Poll::Ready(Err(error)) => {
                                return Poll::Ready(Err(self.transport_failed(Some(error))));
                            }
                        }
                    }
                }
                4 => self.poll_incoming(cx, identity, journal, now, classify)?,
                5 => self.acknowledge(now)?,
                6 => self.maintenance()?,
                7 => self.discovery_step(cx, identity, now)?,
                8 => match self.burst_step(cx, now, classify) {
                    Ok(activity) => activity,
                    Err(error) => {
                        self.close();
                        return Poll::Ready(Err(error));
                    }
                },
                _ if self.restoring => self.restore_endpoint()?,
                _ => None,
            };
            if let Some(activity) = activity {
                self.turn = (step + 1) % 10;
                return Poll::Ready(Ok(activity));
            }
        }
        Poll::Pending
    }
}
