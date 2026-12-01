//! One communicator process, with shared service MQs and generation-bound routes.
use crate::{
    Activity, Capacity, Clock, HostError, ServiceCause,
    history::{ReplayHistory, ReplayTask},
    link::Link,
    peer::{Peer, input},
};
mod callbacks;
mod drive;
mod history;
mod resources;
mod sessions;
use callbacks::{Callback, Callbacks};
use drive::{EffectProgress, Task};
use gnunet_crypto::{EddsaPublicKey, Entropy};
use gnunet_service_runtime::{
    connection::Connection,
    framing::{FrameParts, OwnedFrame},
};
use gnunet_tcp_communicator_core::{
    services::{self, Transport},
    session::{Effect, Phase, REPLAY_CAPACITY, ResultKind, Session, Ticket, Time},
};
use gnunet_types::{Error, Rejected};
use history::{Claims, Remote, Store, replay_closing};
pub use resources::Resources;
use sessions::Sessions;
use std::{
    alloc::Layout,
    collections::VecDeque,
    future::{Future, poll_fn},
    io,
    num::NonZeroU32,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct Key(u64);

const CONTROL_BYTES: usize = services::MAX_REPLAY_FRAME_BYTES;
/// Original finite preamble/connectback bounds. This is caller timing metadata,
/// not an authentication or native-write completion capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct HandshakeBounds {
    until: u64,
    hard: tokio::time::Instant,
}
impl HandshakeBounds {
    /// Preserve the exact original targets; no clock is sampled or deadline renewed.
    pub fn new(until: u64, hard: tokio::time::Instant) -> Result<Self, Error> {
        if until == u64::MAX {
            return Err(Error::InvalidInput);
        }
        Ok(Self { until, hard })
    }
    /// Original canonical proto target.
    pub fn until(self) -> u64 {
        self.until
    }
    /// Original fixed native proto target.
    pub fn hard(self) -> tokio::time::Instant {
        self.hard
    }
    /// Validate both original targets before a new session/native effect.
    pub fn check(self, now: u64) -> Result<(), Error> {
        if now >= self.until || tokio::time::Instant::now() >= self.hard {
            Err(Error::Deadline)
        } else {
            Ok(())
        }
    }
}
/// One concrete actually accepted connection's retained native admission facts.
pub struct NativeAdmission<'a> {
    /// Actual physical peer address bytes.
    pub address: &'a [u8],
    /// Existing classifier result for this physical socket.
    pub network: u32,
    /// Actual bytes consumed by the preamble reader, before this host owns it.
    pub prefix: &'a [u8],
    /// Exact original helper targets, never reminted at handoff.
    pub bounds: HandshakeBounds,
    /// Same actual canonical observation supplied to Session construction.
    pub now: u64,
}
/// Local session capability. Its process identity and generation never enter wire bytes.
#[derive(Clone, Debug)]
pub struct SessionId {
    owner: Arc<()>,
    key: Key,
}
impl SessionId {
    /// Compare actual Manager allocations, without minting another session.
    #[must_use]
    pub fn same_process(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.owner, &other.owner)
    }
}
impl PartialEq for SessionId {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.owner, &other.owner) && self.key == other.key
    }
}
impl Eq for SessionId {}

/// An exclusive admission boundary from one communicator process.
#[derive(Clone, Debug)]
pub struct AdmissionMark {
    owner: Arc<()>,
    key: Key,
}

impl AdmissionMark {
    /// Compare admission order within the original communicator process.
    /// The session must still be looked up to confirm it is live.
    #[must_use]
    pub fn precedes(&self, session: &SessionId) -> bool {
        Arc::ptr_eq(&self.owner, &session.owner) && self.key < session.key
    }
}

/// Original session engine after its carrier and callback owners have retired.
pub struct RetiredSession<'a> {
    /// Generation that owned this engine and its backing storage.
    pub id: SessionId,
    /// Closed engine that can return its original backing storage.
    pub core: Box<Session<'a>>,
}

impl std::fmt::Debug for RetiredSession<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetiredSession")
            .field("id", &self.id)
            .finish_non_exhaustive()
    }
}
/// Original CREATE authority in one physical TRANSPORT connection epoch.
#[derive(Clone, Debug)]
pub struct CreateId {
    owner: Arc<()>,
    epoch: u64,
    serial: u64,
}
/// Caller-visible actual outbound request; no connect success is manufactured.
pub struct CreateRequest<'a> {
    /// Complete local authority to acknowledge this exact request.
    pub id: CreateId,
    /// Original official opaque request ID, not the local capability.
    pub wire_id: [u8; 4],
    /// Official expected remote identity.
    pub peer: EddsaPublicKey,
    /// Official communicator address, without the trailing NUL.
    pub address: &'a [u8],
}
/// Process resource bounds. These are local limits, not private protocol fields.
#[derive(Clone, Copy, Debug)]
pub struct ManagerCapacity {
    /// Maximum simultaneous physical peer owners.
    pub sessions: usize,
    /// Maximum waiting TRANSPORT sends per peer, in addition to its active send.
    pub pending_sends: usize,
    /// Maximum original outbound CREATE requests waiting for their actual result.
    pub commands: usize,
}
/// A real progress observation, optionally belonging to one original peer.
#[derive(Clone, Debug)]
pub struct Progress {
    /// Original peer authority, absent for shared service-only progress.
    pub session: Option<SessionId>,
    /// Actual activity; enqueue and native writes remain distinct from callbacks.
    pub activity: Activity,
}
/// Actual original task failure with its peer generation when applicable.
#[derive(Debug)]
pub struct OwnedFailure {
    /// Original physical session; shared service/clock causes have no peer owner.
    pub session: Option<SessionId>,
    /// Original cause, without reconnecting or retiring an unrelated peer.
    pub cause: HostError,
}
impl std::fmt::Display for OwnedFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:?}: {}", self.session, self.cause)
    }
}
impl std::error::Error for OwnedFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.cause)
    }
}
/// One retained caller-created actual native connect attempt.
pub type Connect<'a> =
    Pin<Box<dyn Future<Output = io::Result<Connection>> + std::marker::Send + 'a>>;
struct Prepared {
    key: Key,
    next_qid: u32,
    address: Vec<u8>,
    input: Option<input::Pending>,
    initial: Option<HandshakeBounds>,
}
#[derive(Clone, Copy)]
struct Flow<'a> {
    serial: u64,
    peer: EddsaPublicKey,
    epoch: u64,
    key: Key,
    ticket: Ticket<'a>,
}
impl Callback for Flow<'_> {
    fn session_key(&self) -> Key {
        self.key
    }
}
#[derive(Clone, Copy)]
pub(crate) struct Send {
    qid: [u8; 4],
    mid: [u8; 8],
    peer: EddsaPublicKey,
    epoch: u64,
    // A retained original completion has two once-only local admissions:
    // ACK first, additive capacity second. Keeping the owner across them also
    // supports a one-frame IPC budget without replaying the first frame.
    result_queued: bool,
}
impl Send {
    fn complete(
        &mut self,
        transport: &mut Link,
        current_epoch: u64,
        credit: bool,
        queue: &services::Queue<'_>,
        scratch: &mut [u8],
    ) -> Result<bool, Error> {
        if !transport.online() || self.epoch != current_epoch {
            return Ok(true);
        }
        if !self.result_queued {
            let n = services::sent_result(self.qid, self.mid, self.peer, 1, scratch)?;
            transport.enqueue(&scratch[..n])?;
            self.result_queued = true;
            return Ok(false);
        }
        if credit {
            let n = queue.update(1, scratch)?;
            transport.enqueue(&scratch[..n])?;
        }
        Ok(true)
    }
}
pub(crate) struct PendingSend {
    send: Send,
    message: OwnedFrame,
}
struct Outbound {
    epoch: u64,
    serial: u64,
    wire_id: [u8; 4],
    peer: EddsaPublicKey,
    address: Vec<u8>,
    claimed: bool,
}
#[derive(Clone, Copy, Eq, PartialEq)]
enum Admission {
    Open,
    IdentityRetiring,
    Stopping,
}

/// Process-level TCP communicator. A bounded caller-owned Session pool supplies
/// non-self-referential engine storage; each admitted peer owns only its own socket.
/// One PEERSTORE and one TRANSPORT connection serve every physical session.
/// This process exclusively owns writes to its official TCP monotime namespace:
/// each peer/kind scan and commit is serialized through its actual store result.
/// Caller-supplied engines use the same process PILS identity; callers bind
/// canonical listeners, supply persisted signature monotime, and retain reconnect
/// attempts. Every new scan/store must use the actual process ReplayHistory.
/// Local floor plus frontier durability precedes PS admission. Lost original
/// callbacks retire without replay; late remote REPLACE cannot lower local max.
/// No C service, native DNS shortcut or detached task is embedded.
pub struct Communicator<'a> {
    owner: Arc<()>,
    peers: Sessions<'a>,
    pending_send_limit: usize,
    command_limit: usize,
    queue_capacity: u64,
    callbacks: usize,
    generation: u64,
    peerstore: Link,
    transport: Link,
    peerstore_epoch: u64,
    transport_epoch: u64,
    histories: Claims<'a>,
    history_tainted: bool,
    flows: Callbacks<Flow<'a>>,
    flow_limit: usize,
    rid: u32,
    fc: u64,
    qid: u32,
    command_serial: u64,
    commands: VecDeque<Outbound>,
    scratch: [u8; CONTROL_BYTES],
    peer_read: input::Scratch,
    announce: bool,
    admission: Admission,
    task_cursor: Task,
    timer: Pin<Box<tokio::time::Sleep>>,
    timer_key: Option<(u64, u64)>,
}
fn check_limit<T>(limit: usize) -> Result<(), Error> {
    Layout::array::<T>(limit)
        .map(|_| ())
        .map_err(|_| Error::Capacity)
}

fn reserve_row<T>(rows: &mut VecDeque<T>, limit: usize) -> Result<(), Error> {
    let len = rows.len();
    if len >= limit {
        return Err(Error::Capacity);
    }
    if len == rows.capacity() {
        let capacity = len.saturating_mul(2).max(1).min(limit);
        rows.try_reserve_exact(capacity - len)
            .map_err(|_| Error::Capacity)?;
    }
    Ok(())
}

impl<'a> Communicator<'a> {
    /// Adopt exactly one genuinely connected service pair and register once.
    pub fn new(
        services: [Connection; 2],
        ipc: Capacity,
        capacity: ManagerCapacity,
    ) -> Result<Self, HostError> {
        if capacity.sessions == 0
            || capacity.pending_sends == 0
            || capacity.commands == 0
            || ipc.callbacks == 0
        {
            return Err(Error::InvalidInput.into());
        }
        let queue_capacity = u64::try_from(capacity.pending_sends).map_err(|_| Error::Overflow)?;
        if queue_capacity == u64::MAX {
            return Err(Error::InvalidInput.into());
        }
        let replay_limit = capacity
            .sessions
            .checked_mul(REPLAY_CAPACITY)
            .ok_or(Error::Overflow)?;
        let flow_limit = capacity
            .sessions
            .checked_mul(ipc.callbacks)
            .ok_or(Error::Overflow)?;
        let peers = Sessions::new(capacity.sessions)?;
        let histories = Claims::new(replay_limit)?;
        check_limit::<Flow<'a>>(flow_limit)?;
        check_limit::<Outbound>(capacity.commands)?;
        check_limit::<PendingSend>(capacity.pending_sends)?;
        let [ps, tr] = services;
        let peerstore = Link::new(ps, ipc.ipc_bytes, ipc.ipc_frames)?;
        let mut transport = Link::new_transport(tr, ipc.ipc_bytes, ipc.ipc_frames)?;
        let mut scratch = [0; CONTROL_BYTES];
        let n = services::communicator_available(&mut scratch)?;
        transport.enqueue(&scratch[..n])?;
        Ok(Self {
            owner: Arc::new(()),
            peers,
            pending_send_limit: capacity.pending_sends,
            command_limit: capacity.commands,
            queue_capacity,
            callbacks: ipc.callbacks,
            generation: 0,
            peerstore,
            transport,
            peerstore_epoch: 0,
            transport_epoch: 0,
            histories,
            history_tainted: false,
            flows: Callbacks::new(),
            flow_limit,
            rid: 0,
            fc: 0,
            qid: 0,
            command_serial: 0,
            commands: VecDeque::new(),
            scratch,
            peer_read: input::Scratch::default(),
            announce: false,
            admission: Admission::Open,
            task_cursor: Task::PeerstoreWrite,
            timer: Box::pin(tokio::time::sleep_until(tokio::time::Instant::now())),
            timer_key: None,
        })
    }
    fn id(&self, key: Key) -> SessionId {
        SessionId {
            owner: self.owner.clone(),
            key,
        }
    }
    fn validate(&self, id: &SessionId) -> Result<Key, Error> {
        if !Arc::ptr_eq(&self.owner, &id.owner) {
            return Err(Error::Stale);
        }
        Ok(id.key)
    }
    /// Inspect one original session without granting service callback authority.
    pub fn core(&self, id: &SessionId) -> Result<&Session<'a>, Error> {
        Ok(&self.peers.get(self.validate(id)?)?.core)
    }
    /// Capture the latest successful admission in this process.
    #[must_use]
    pub fn admission_mark(&self) -> AdmissionMark {
        AdmissionMark {
            owner: self.owner.clone(),
            key: Key(self.generation),
        }
    }
    /// Inspect retained sessions strictly newer than this process's mark.
    pub fn sessions_after<'s>(
        &'s self,
        mark: &AdmissionMark,
    ) -> Result<impl Iterator<Item = &'s Session<'a>> + use<'a, 's>, Error> {
        if !Arc::ptr_eq(&self.owner, &mark.owner) {
            return Err(Error::Stale);
        }
        Ok(self.peers.after(mark.key).map(|row| row.peer.core.as_ref()))
    }
    /// Current live owner count, including detached peers draining callbacks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.peers.len()
    }
    /// Whether no physical peer owner is retained.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.peers.is_empty()
    }
    /// Adopt an actual socket and externally allocated engine; refusal returns both.
    pub fn admit(
        &mut self,
        core: Box<Session<'a>>,
        connection: Connection,
        address: &[u8],
        network: u32,
    ) -> Result<SessionId, Rejected<(Box<Session<'a>>, Connection)>> {
        let ready = match self.prepare(address) {
            Ok(p) => p,
            Err(reason) => {
                return Err(Rejected {
                    reason,
                    value: (core, connection),
                });
            }
        };
        Ok(self.install(core, Some(connection), None, ready, network))
    }
    /// Adopt the same actual socket with a retained prefix and original proto
    /// bound. Refusal returns the original engine/socket; no bytes are reread.
    pub fn admit_prefixed(
        &mut self,
        core: Box<Session<'a>>,
        connection: Connection,
        input: NativeAdmission<'_>,
    ) -> Result<SessionId, Rejected<(Box<Session<'a>>, Connection)>> {
        let prepared = (|| -> Result<Prepared, Error> {
            input.bounds.check(input.now)?;
            let mut ready = self.prepare(input.address)?;
            ready.input = input::Pending::prefix(input.prefix)?;
            ready.initial = Some(input.bounds);
            input.bounds.check(input.now)?;
            Ok(ready)
        })();
        match prepared {
            Ok(ready) => Ok(self.install(core, Some(connection), None, ready, input.network)),
            Err(reason) => Err(Rejected {
                reason,
                value: (core, connection),
            }),
        }
    }
    fn prepare(&mut self, address: &[u8]) -> Result<Prepared, Error> {
        if self.admission != Admission::Open
            || address.contains(&0)
            || address.len() > services::MAX_QUEUE_ADDRESS_BYTES
        {
            return Err(Error::InvalidInput);
        }
        self.peers.reserve()?;
        let key = Key(self.generation.checked_add(1).ok_or(Error::Capacity)?);
        let next_qid = self.qid.checked_add(1).ok_or(Error::Capacity)?;
        let mut addr = Vec::new();
        addr.try_reserve_exact(address.len())
            .map_err(|_| Error::Capacity)?;
        addr.extend_from_slice(address);
        Ok(Prepared {
            key,
            next_qid,
            address: addr,
            input: None,
            initial: None,
        })
    }
    fn install(
        &mut self,
        core: Box<Session<'a>>,
        peer: Option<Connection>,
        connecting: Option<Connect<'a>>,
        ready: Prepared,
        network: u32,
    ) -> SessionId {
        let Prepared {
            key,
            next_qid,
            address,
            input,
            initial,
        } = ready;
        self.peers.insert(
            key,
            Peer {
                core,
                peer,
                connecting,
                address,
                network,
                qid: self.qid,
                queue: false,
                reannounce: false,
                input,
                initial,
                pending_send: None,
                sends: VecDeque::new(),
            },
        );
        self.generation = key.0;
        self.qid = next_qid;
        self.id(key)
    }
    /// Admit one retained real native connect future and its outbound core.
    /// The future is polled by this manager and survives canceled drive waits.
    /// Success means ownership of the attempt, not successful TCP/authentication.
    pub fn admit_connecting(
        &mut self,
        core: Box<Session<'a>>,
        connecting: Connect<'a>,
        address: &[u8],
        network: u32,
    ) -> Result<SessionId, Rejected<(Box<Session<'a>>, Connect<'a>)>> {
        let ready = match self.prepare(address) {
            Ok(p) => p,
            Err(reason) => {
                return Err(Rejected {
                    reason,
                    value: (core, connecting),
                });
            }
        };
        Ok(self.install(core, None, Some(connecting), ready, network))
    }
    /// Begin graceful close of exactly one original peer.
    pub fn finish(&mut self, id: &SessionId, time: Time) -> Result<(), HostError> {
        let key = self.validate(id)?;
        self.peers.get_mut(key)?.core.finish(time)?;
        Ok(())
    }
    /// Record actual EOF/fatal loss of one original peer; cleanup is still driven.
    pub fn lost(&mut self, id: &SessionId) -> Result<(), Error> {
        let key = self.validate(id)?;
        self.peers.get_mut(key)?.core.native_lost();
        Ok(())
    }
    /// Mark every original native peer lost without starting authenticated
    /// FINISH. Original service callbacks and physical close still drain.
    pub fn mark_all_lost(&mut self) {
        for index in 0..self.peers.len() {
            self.peers.edit(index).core.native_lost();
        }
    }
    /// Disallow new peers and start bounded graceful close of every original peer.
    pub fn begin_shutdown(&mut self, time: Time) -> Result<(), HostError> {
        self.admission = Admission::Stopping;
        for index in 0..self.peers.len() {
            self.peers.edit(index).core.finish(time)?;
        }
        Ok(())
    }
    /// Stop peer admission while keeping the original address registration live.
    /// The caller retires original peers without signing under another identity.
    pub fn begin_identity_retirement(&mut self) {
        if self.admission != Admission::Stopping {
            self.admission = Admission::IdentityRetiring;
        }
    }
    /// Physical peers, original callbacks and previously admitted service bytes drained.
    #[must_use]
    pub fn is_quiescent(&self) -> bool {
        self.peers.iter().all(|row| {
            let p = &row.peer;
            p.core.phase() == Phase::Closed && p.sends.is_empty() && p.pending_send.is_none()
        }) && self.histories.is_empty()
            && self.flows.is_empty()
            && self.commands.is_empty()
            && self.peerstore.empty()
            && self.transport.empty()
    }
    /// Return the engine only after its peer and callback ownership has fully retired.
    /// New admissions always receive a fresh session generation and queue ID.
    pub fn retire(&mut self, id: &SessionId) -> Result<Box<Session<'a>>, Error> {
        self.retire_at(self.peers.position(self.validate(id)?)?)
    }
    /// Take the oldest fully retired original session, if any. A closed carrier
    /// with outstanding replay or receive callbacks cannot block other sessions.
    pub fn retire_next(&mut self) -> Result<Option<RetiredSession<'a>>, OwnedFailure> {
        let Some(key) = self.peers.next_retirement() else {
            return Ok(None);
        };
        let id = self.id(key);
        let core = self
            .peers
            .position(key)
            .and_then(|position| self.retire_at(position))
            .map_err(|error| OwnedFailure {
                session: Some(id.clone()),
                cause: error.into(),
            })?;
        Ok(Some(RetiredSession { id, core }))
    }
    fn retire_at(&mut self, position: usize) -> Result<Box<Session<'a>>, Error> {
        if !self.peers.ready_to_retire(position) {
            return Err(Error::WouldBlock);
        }
        let p = self.peers.remove(position).ok_or(Error::Stale)?;
        if self.peers.is_empty() && self.flows.is_empty() && self.histories.is_empty() {
            self.flows = Callbacks::new();
            self.histories.release_storage();
            self.peer_read = input::Scratch::default();
        }
        Ok(p.core)
    }
    /// Cumulative session counters and current advertised queue count in constant time.
    #[must_use]
    pub fn metrics(&self) -> gnunet_tcp_communicator_core::metrics::Metrics {
        self.peers.metrics()
    }
    /// Whether a physical PS epoch counter exhausted or source invariants were
    /// lost. Ordinary late remote writes are protected by the durable local
    /// floor; they are not called quiescent merely because MQ was reconnected.
    #[must_use]
    pub fn peerstore_recovery_required(&self) -> bool {
        self.history_tainted
    }
    /// Whether this same original manager currently owns a TRANSPORT MQ.
    /// This is physical attachment, not registration, queue or peer acceptance.
    #[must_use]
    pub fn transport_online(&self) -> bool {
        self.transport.online()
    }
    /// Original service-source generation. Loss advances it; attaching a new MQ
    /// never restores an old CREATE, SEND or receive-flow continuation.
    #[must_use]
    pub const fn transport_epoch(&self) -> u64 {
        self.transport_epoch
    }
    /// All current peer queue replay intents were locally admitted and every
    /// queued IPC byte was actually written on this MQ. No remote ACK is implied.
    /// This observes existing state and does not gate duplex read/write progress.
    #[must_use]
    pub fn transport_reannounced(&self) -> bool {
        self.transport.online()
            && !self.announce
            && self.peers.reannounced()
            && self.transport.empty()
    }
    /// Fail original receive continuations once, retaining physical peers and queues.
    pub fn transport_lost(&mut self, time: Time) -> Result<(), Error> {
        if !self.transport.online() {
            return Ok(());
        }
        self.transport.disconnect();
        let mut first = match self.transport_epoch.checked_add(1) {
            Some(epoch) => {
                self.transport_epoch = epoch;
                None
            }
            None => Some(Error::Capacity),
        };
        self.commands.clear();
        self.announce = false;
        for index in 0..self.peers.len() {
            let mut p = self.peers.edit(index);
            p.pending_send = None;
            p.sends.clear();
            p.reannounce = false;
        }
        while !self.flows.is_empty() {
            match self.flows.settle(0, &mut self.peers) {
                Ok((flow, mut peer)) => {
                    if let Err(error) = peer.core.completed(flow.ticket, false, time.now) {
                        peer.core.native_lost();
                        first.get_or_insert(error);
                    }
                }
                Err(error) => {
                    first.get_or_insert(error);
                }
            }
        }
        self.flows = Callbacks::new();
        match first {
            Some(error) => Err(error),
            None => Ok(()),
        }
    }
    /// Install one actual replacement PEERSTORE connection without reviving old callbacks.
    pub fn attach_peerstore(&mut self, connection: Connection) -> Result<(), Rejected<Connection>> {
        if self.peerstore_epoch == u64::MAX {
            return Err(Rejected {
                reason: Error::Capacity,
                value: connection,
            });
        }
        self.peerstore.attach(connection)
    }
    /// Reconnect once; preserve queue identities and reannounce each surviving queue.
    pub fn attach_transport(&mut self, connection: Connection) -> Result<(), Rejected<Connection>> {
        if self.admission == Admission::Stopping {
            return Err(Rejected {
                reason: Error::Closed,
                value: connection,
            });
        }
        if self.transport_epoch == u64::MAX {
            return Err(Rejected {
                reason: Error::Capacity,
                value: connection,
            });
        }
        self.transport.attach(connection)?;
        self.announce = true;
        for index in 0..self.peers.len() {
            let mut p = self.peers.edit(index);
            // A terminal native session is not a queue on a replacement MQ.
            // The core still retires its original leases through QueueDelete.
            p.queue &= p.core.phase() == Phase::Established;
            p.reannounce = p.queue;
        }
        Ok(())
    }
    fn announce(&mut self) -> Result<(), HostError> {
        if self.announce {
            let n = services::communicator_available(&mut self.scratch)?;
            self.transport.enqueue(&self.scratch[..n])?;
            self.announce = false;
        }
        Ok(())
    }
    /// Publish this actual listener/NAT-owned address on the original MQ. Failed
    /// capacity retains the caller's original intent; registration stays FIFO first.
    pub fn advertise(&mut self, id: u32, address: &[u8], network: u32) -> Result<(), HostError> {
        if self.admission == Admission::Stopping {
            return Err(Error::Closed.into());
        }
        if !self.transport.online() {
            return Err(Error::WouldBlock.into());
        }
        self.announce()?;
        self.transport
            .enqueue_encoded(services::address_add_len(address)?, |frame| {
                services::address_add_owned(id, address, network, u64::MAX, frame)
            })?;
        Ok(())
    }
    /// Withdraw only this original listener address while draining its epoch.
    pub fn withdraw(&mut self, id: u32) -> Result<(), HostError> {
        if !self.transport.online() {
            return Err(Error::WouldBlock.into());
        }
        self.announce()?;
        let n = services::address_remove(id, &mut self.scratch)?;
        self.transport.enqueue(&self.scratch[..n])?;
        Ok(())
    }
    /// Inspect one bounded owned CREATE without borrowing the shared RX frame.
    pub fn command(&self) -> Option<CreateRequest<'_>> {
        self.commands.front().map(|r| CreateRequest {
            id: CreateId {
                owner: self.owner.clone(),
                epoch: r.epoch,
                serial: r.serial,
            },
            wire_id: r.wire_id,
            peer: r.peer,
            address: &r.address,
        })
    }
    /// Claim the original front request before a native side effect. Shutdown
    /// retains this caller-owned result instead of inventing a negative response.
    pub fn claim_create(&mut self, id: &CreateId) -> Result<(), HostError> {
        let request = self.commands.front_mut().ok_or(Error::Stale)?;
        if !Arc::ptr_eq(&id.owner, &self.owner)
            || id.epoch != self.transport_epoch
            || request.epoch != id.epoch
            || request.serial != id.serial
            || request.claimed
        {
            return Err(Error::Stale.into());
        }
        request.claimed = true;
        Ok(())
    }
    /// Acknowledge only this original admitted/failed native connection attempt.
    pub fn created(&mut self, id: &CreateId, accepted: bool) -> Result<(), HostError> {
        let r = self.commands.front().ok_or(Error::Stale)?;
        if !Arc::ptr_eq(&id.owner, &self.owner)
            || id.epoch != self.transport_epoch
            || r.epoch != id.epoch
            || r.serial != id.serial
        {
            return Err(Error::Stale.into());
        }
        let n = services::create_result(r.wire_id, accepted, &mut self.scratch)?;
        self.transport.enqueue(&self.scratch[..n])?;
        self.commands.pop_front();
        Ok(())
    }
    fn reject_send(&mut self, send: Send) -> Result<(), Error> {
        let n = services::sent_result(send.qid, send.mid, send.peer, 0, &mut self.scratch)?;
        self.transport.enqueue(&self.scratch[..n])?;
        Ok(())
    }
    fn withdraw_queue(
        peer: &mut Peer<'_>,
        transport: &mut Link,
        scratch: &mut [u8],
    ) -> Result<bool, Error> {
        if !peer.queue {
            return Ok(false);
        }
        let target = peer.core.target().ok_or(Error::NotReady)?;
        let n = services::Queue::new(
            target,
            peer.qid,
            peer.network,
            peer.core.role(),
            &peer.address,
        )
        .teardown(scratch)?;
        // A bounded cleanup admission precedes local withdrawal. WouldBlock
        // leaves the original route and unsent owners intact for the next turn.
        transport.cleanup(&scratch[..n])?;
        peer.queue = false;
        peer.reannounce = false;
        peer.sends.clear();
        // The active BOX/ratchet and its original continuation still belong to
        // the core; closing a route cannot cancel/replay an admitted record.
        Ok(true)
    }
    fn tr_reply(&mut self, time: Time) -> Result<Option<Activity>, Error> {
        let Some(bytes) = self.transport.frame() else {
            return Ok(None);
        };
        match Transport::decode(bytes)? {
            Transport::Received(id, peer) => {
                let serial = u64::from_ne_bytes(id);
                let index = self
                    .flows
                    .binary_search_by_key(&serial, |r| r.serial)
                    .map_err(|_| Error::Malformed)?;
                let r = self.flows[index];
                if r.peer != peer || r.epoch != self.transport_epoch {
                    return Err(Error::Malformed);
                }
                let (flow, mut owner) = self.flows.settle(index, &mut self.peers)?;
                owner.core.completed(flow.ticket, true, time.now)?;
            }
            Transport::Send(qid, mid, peer, message) => {
                let send = Send {
                    qid: qid.to_be_bytes(),
                    mid,
                    peer,
                    epoch: self.transport_epoch,
                    result_queued: false,
                };
                let target = self.peers.position_of_queue(qid).filter(|&index| {
                    let p = &self.peers.row(index).peer;
                    p.queue && p.core.target() == Some(peer)
                });
                if let Some(index) = target {
                    let mut p = self.peers.edit(index);
                    if p.core.phase() != Phase::Established {
                        Self::withdraw_queue(&mut p, &mut self.transport, &mut self.scratch)?;
                        drop(p);
                        self.reject_send(send)?;
                    } else if p.sends.len() == self.pending_send_limit {
                        // Keep the exact held SEND. Exhausting a local buffer is
                        // not a failed route: negative ACK would make TRANSPORT
                        // delete an otherwise live, authenticated TCP queue.
                        return Err(Error::WouldBlock);
                    } else {
                        let prefix = bytes.len() - message.len();
                        reserve_row(&mut p.sends, self.pending_send_limit)?;
                        let message = self.transport.retain_body(prefix)?;
                        p.sends.push_back(PendingSend { send, message });
                    }
                } else {
                    self.reject_send(send)?;
                }
            }
            Transport::Create(wire_id, peer, address) => {
                if self.admission != Admission::Open {
                    let n = services::create_result(wire_id, false, &mut self.scratch)?;
                    self.transport.enqueue(&self.scratch[..n])?;
                    self.transport.release();
                    return Ok(Some(Activity::Callback));
                }
                if self.commands.len() >= self.command_limit {
                    return Err(Error::WouldBlock);
                }
                let serial = self.command_serial.checked_add(1).ok_or(Error::Capacity)?;
                reserve_row(&mut self.commands, self.command_limit)?;
                let mut owned = Vec::new();
                owned
                    .try_reserve_exact(address.len())
                    .map_err(|_| Error::Capacity)?;
                owned.extend_from_slice(address);
                self.commands.push_back(Outbound {
                    claimed: false,
                    epoch: self.transport_epoch,
                    serial,
                    wire_id,
                    peer,
                    address: owned,
                });
                self.command_serial = serial;
                self.transport.release();
                return Ok(Some(Activity::Registry));
            }
            Transport::Backchannel(..) | Transport::Burst(..) | Transport::Unknown(_) => {}
        }
        self.transport.release();
        Ok(Some(Activity::Callback))
    }
    fn admit_effect(
        &mut self,
        cx: &mut Context<'_>,
        ports: &mut impl ReplayHistory,
        slot: usize,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<EffectProgress, HostError> {
        if self.transport.online() && self.announce {
            let n = services::communicator_available(&mut self.scratch)?;
            self.transport.enqueue(&self.scratch[..n])?;
            self.announce = false;
            return Ok(EffectProgress::Applied(Activity::Admitted));
        }
        let key = self.peers.ready_row(slot).key;
        let mut owner = self.peers.drive_slot(slot);
        let p = &mut *owner;
        if p.core.phase() != Phase::Established
            && Self::withdraw_queue(p, &mut self.transport, &mut self.scratch)?
        {
            return Ok(EffectProgress::Applied(Activity::Admitted));
        }
        if self.transport.online() && p.reannounce {
            if let Some(peer) = p.core.target() {
                let q = services::Queue::new(peer, p.qid, p.network, p.core.role(), &p.address);
                self.transport
                    .enqueue_encoded(q.setup_len()?, |frame| q.setup(self.queue_capacity, frame))?;
            }
            p.reannounce = false;
            return Ok(EffectProgress::Applied(Activity::Admitted));
        }
        if p.pending_send.is_none()
            && let Some(s) = p.sends.front()
        {
            match p.core.send(s.message.bytes()) {
                Ok(()) => {
                    p.pending_send = Some(s.send);
                    p.sends.pop_front();
                    return Ok(EffectProgress::Applied(Activity::Prepared));
                }
                Err(Error::WouldBlock) => {}
                Err(Error::Closed | Error::NotReady) => {
                    p.core.finish(time)?;
                    Self::withdraw_queue(p, &mut self.transport, &mut self.scratch)?;
                    return Ok(EffectProgress::Applied(Activity::Admitted));
                }
                Err(e) => return Err(e.into()),
            }
        }
        let Some(t) = p.core.next_effect()? else {
            return Ok(EffectProgress::Idle);
        };
        match p.core.effect(t)? {
            Effect::ReplayStart {
                kind,
                peer,
                received,
            } => {
                if self.history_tainted {
                    p.core.acknowledge(t, ResultKind::Failed, time, entropy)?;
                    return Err(Error::OutcomeUnknown.into());
                }
                if p.core.phase() == Phase::Closing {
                    p.core.acknowledge(t, ResultKind::Failed, time, entropy)?;
                    return Ok(EffectProgress::Applied(Activity::Admitted));
                }
                let id = self
                    .rid
                    .checked_add(1)
                    .and_then(NonZeroU32::new)
                    .ok_or(Error::Capacity)?;
                let task = ReplayTask::new(
                    SessionId {
                        owner: self.owner.clone(),
                        key,
                    },
                    self.peerstore_epoch,
                    id,
                    peer,
                    kind,
                    received,
                );
                let reply = match self.histories.reserve(task) {
                    Ok(reply) => reply,
                    Err(Error::WouldBlock) => {
                        p.core.defer_effect(t)?;
                        return Ok(EffectProgress::Deferred);
                    }
                    Err(error) => return Err(error.into()),
                };
                let local = match ports.local_floor(reply.task()) {
                    Ok(value) => value,
                    Err(Error::WouldBlock) => {
                        p.core.defer_effect(t)?;
                        return Ok(EffectProgress::Deferred);
                    }
                    Err(error) => {
                        p.core.acknowledge(t, ResultKind::Failed, time, entropy)?;
                        return Err(error.into());
                    }
                };
                let n = services::replay_start(id.get(), peer, kind, &mut self.scratch)?;
                self.peerstore.tagged(&self.scratch[..n], id.get())?;
                reply.admit(&mut owner, t);
                self.rid = id.get();
                owner
                    .core
                    .acknowledge(t, ResultKind::Success, time, entropy)?;
                if let Some(floor) = local {
                    owner.core.replay_floor(t, floor, time)?;
                }
            }
            Effect::ReplayStore { kind, peer, value } => {
                if replay_closing(p.core.phase()) {
                    p.core.acknowledge(t, ResultKind::Failed, time, entropy)?;
                    return Ok(EffectProgress::Applied(Activity::Admitted));
                }
                let reply = self
                    .histories
                    .reserve_store(peer, kind, key, self.peerstore_epoch)?;
                let id = self.rid.checked_add(1).ok_or(Error::Capacity)?;
                let stamp = u64::from_be_bytes(value);
                match ports.poll_store(cx, reply.task(), stamp) {
                    Poll::Pending => {
                        p.core.defer_effect(t)?;
                        return Ok(EffectProgress::Deferred);
                    }
                    Poll::Ready(Err(error)) => {
                        reply.fail()?;
                        p.core.acknowledge(t, ResultKind::Failed, time, entropy)?;
                        return Err(error.into());
                    }
                    Poll::Ready(Ok(())) => {}
                }
                let n = services::replay_store(id, peer, kind, value, &mut self.scratch)?;
                self.peerstore.tagged(&self.scratch[..n], id)?;
                ports.store_admitted(reply.task(), stamp);
                self.rid = id;
                reply.admit(Store {
                    rid: id,
                    ticket: t,
                    canceled: false,
                });
                p.core.acknowledge(t, ResultKind::Success, time, entropy)?;
            }
            Effect::ReplayNext(kind, original) => {
                let peer = p.core.target().ok_or(Error::Stale)?;
                let (task, _) = self
                    .histories
                    .active(peer, kind, key, self.peerstore_epoch)
                    .filter(
                        |(_, remote)| matches!(remote, Remote::Scan(ticket) if *ticket == original),
                    )
                    .ok_or(Error::Stale)?;
                let n = services::replay_next(task.scan(), &mut self.scratch)?;
                self.peerstore.enqueue(&self.scratch[..n])?;
                p.core.acknowledge(t, ResultKind::Success, time, entropy)?;
            }
            Effect::ReplayCancel(kind, store, original) => {
                if let Some(peer) = p.core.target()
                    && let Some((task, remote)) =
                        self.histories.active(peer, kind, key, self.peerstore_epoch)
                {
                    let scan = task.scan_id();
                    match remote {
                        Remote::Store(row) if store && row.ticket == original => {
                            if self.peerstore.online() {
                                self.histories.cancel_store(scan)?;
                            } else {
                                self.peerstore.cancel_offline(row.rid);
                                self.histories.drain(scan)?;
                            }
                        }
                        Remote::Scan(ticket) if !store && ticket == original => {
                            let rid = scan.get();
                            if self.peerstore.online() {
                                let n = services::replay_stop(rid, &mut self.scratch)?;
                                self.peerstore.cleanup(&self.scratch[..n])?;
                            } else {
                                self.peerstore.cancel_offline(rid);
                            }
                            self.histories.drain(scan)?;
                        }
                        _ => {}
                    }
                }
                p.core.acknowledge(t, ResultKind::Success, time, entropy)?;
            }
            Effect::QueueAdd(peer, role) => {
                let q = services::Queue::new(peer, p.qid, p.network, role, &p.address);
                let size = q.setup_len()?;
                if self.transport.online() {
                    self.transport
                        .enqueue_encoded(size, |frame| q.setup(self.queue_capacity, frame))?;
                }
                p.queue = true;
                p.core.acknowledge(t, ResultKind::Success, time, entropy)?;
            }
            Effect::QueueDelete => {
                Self::withdraw_queue(p, &mut self.transport, &mut self.scratch)?;
                p.pending_send = None;
                p.sends.clear();
                p.core.acknowledge(t, ResultKind::Success, time, entropy)?;
            }
            Effect::Receive {
                peer,
                message,
                completion,
            } => {
                if p.core.phase() == Phase::Closing {
                    p.core.acknowledge(t, ResultKind::Failed, time, entropy)?;
                    return Ok(EffectProgress::Applied(Activity::Admitted));
                }
                if !self.transport.online() {
                    p.core
                        .acknowledge(t, ResultKind::Unavailable, time, entropy)?;
                    return Ok(EffectProgress::Applied(Activity::Admitted));
                }
                if p.core.backpressure() >= self.callbacks {
                    return Ok(EffectProgress::Idle);
                }
                let next = self.fc.checked_add(1).ok_or(Error::Capacity)?;
                let id = self.fc.to_ne_bytes();
                let prefix = match services::incoming_prefix(peer, id, message) {
                    Ok(prefix) => prefix,
                    Err(Error::Overflow) => {
                        // The official 88-byte IPC prefix can exceed the local
                        // frame limit even for a valid TCP BOX. Refuse only this
                        // original receive; other peers retain their live flows.
                        p.core.acknowledge(t, ResultKind::Failed, time, entropy)?;
                        return Ok(EffectProgress::Applied(Activity::Admitted));
                    }
                    Err(e) => return Err(e.into()),
                };
                let reply = self.flows.reserve(self.flow_limit)?;
                self.transport
                    .enqueue_parts(FrameParts::new(&prefix, message)?)?;
                reply.admit(
                    &mut owner,
                    Flow {
                        serial: self.fc,
                        peer,
                        ticket: completion,
                        key,
                        epoch: self.transport_epoch,
                    },
                );
                self.fc = next;
                owner
                    .core
                    .acknowledge(t, ResultKind::Queued, time, entropy)?;
            }
            Effect::SendContinue => {
                if let Some(s) = &mut p.pending_send {
                    let q = services::Queue::new(
                        s.peer,
                        u32::from_be_bytes(s.qid),
                        p.network,
                        p.core.role(),
                        &p.address,
                    );
                    if !s.complete(
                        &mut self.transport,
                        self.transport_epoch,
                        p.queue && p.core.phase() == Phase::Established,
                        &q,
                        &mut self.scratch,
                    )? {
                        // Retain the same leased continuation until its
                        // capacity frame is separately admitted. One-slot
                        // MQ budgets therefore never duplicate the ACK.
                        return Ok(EffectProgress::Applied(Activity::Admitted));
                    }
                    p.pending_send = None;
                }
                p.core.acknowledge(t, ResultKind::Success, time, entropy)?;
            }
            Effect::Close => {
                p.peer = None;
                p.connecting = None;
                p.input = None;
                if let Some(peer) = p.core.target() {
                    self.histories.drain_awaiting_store(key, peer)?;
                }
                p.core.acknowledge(t, ResultKind::Success, time, entropy)?;
                return Ok(EffectProgress::Applied(Activity::Closed));
            }
        }
        Ok(EffectProgress::Applied(Activity::Admitted))
    }
    fn service_failure(&mut self, time: Time, ps: bool, cause: ServiceCause) -> HostError {
        HostError::service_failure(ps, cause, || {
            if ps {
                self.peerstore_lost(time)
            } else {
                self.transport_lost(time)
            }
        })
    }
    fn poll_service_tx(
        &mut self,
        cx: &mut Context<'_>,
        time: Time,
        ps: bool,
    ) -> Poll<Result<Activity, HostError>> {
        if !ps
            && self.admission != Admission::Open
            && self.transport.online()
            && let Some(wire_id) = self
                .commands
                .front()
                .filter(|r| !r.claimed)
                .map(|r| r.wire_id)
        {
            let attempt = (|| -> Result<(), HostError> {
                let n = services::create_result(wire_id, false, &mut self.scratch)?;
                self.transport.enqueue(&self.scratch[..n])?;
                self.commands.pop_front();
                Ok(())
            })();
            match attempt {
                Ok(()) => return Poll::Ready(Ok(Activity::Admitted)),
                Err(HostError::Core(Error::WouldBlock)) => {}
                Err(error) => return Poll::Ready(Err(error)),
            }
        }
        if !ps && self.announce && self.transport.online() {
            let attempt = self.announce();
            match attempt {
                Ok(()) => return Poll::Ready(Ok(Activity::Admitted)),
                Err(HostError::Core(Error::WouldBlock)) => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        let result = if ps {
            self.peerstore.poll_tx(cx)
        } else {
            self.transport.poll_tx(cx)
        };
        match result {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(Activity::Io)),
            Poll::Ready(Err(error)) => {
                Poll::Ready(Err(self.service_failure(time, ps, ServiceCause::Io(error))))
            }
            Poll::Pending => Poll::Pending,
        }
    }
    fn poll_service_rx(
        &mut self,
        cx: &mut Context<'_>,
        time: Time,
        ps: bool,
    ) -> Poll<Result<Activity, HostError>> {
        let callback = if ps {
            self.ps_reply(time).map(|v| v.then_some(Activity::Callback))
        } else {
            self.tr_reply(time)
        };
        match callback {
            Ok(Some(a)) => return Poll::Ready(Ok(a)),
            Ok(None) | Err(Error::WouldBlock) => {}
            Err(error) => {
                return Poll::Ready(Err(self.service_failure(
                    time,
                    ps,
                    ServiceCause::Protocol(error),
                )));
            }
        }
        let result = if ps {
            self.peerstore.poll_rx(cx)
        } else {
            self.transport.poll_rx(cx)
        };
        match result {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(Activity::Io)),
            Poll::Ready(Err(error)) => Poll::Ready(Err(self.service_failure(time, ps, error))),
            Poll::Pending => Poll::Pending,
        }
    }
    /// Poll one fair task across shared service directions and ready peer slots.
    pub fn poll_step(
        &mut self,
        cx: &mut Context<'_>,
        time: Time,
        ports: &mut impl ReplayHistory,
        entropy: &mut impl Entropy,
    ) -> Poll<Result<Progress, HostError>> {
        self.poll_step_owned(cx, time, ports, entropy)
            .map(|r| r.map_err(|original| original.cause))
    }
    /// Poll one original task and retain its session identity on actual failure.
    /// The original native cause and shared-service distinction stay unchanged.
    pub fn poll_step_owned(
        &mut self,
        cx: &mut Context<'_>,
        time: Time,
        ports: &mut impl ReplayHistory,
        entropy: &mut impl Entropy,
    ) -> Poll<Result<Progress, OwnedFailure>> {
        if let Some(failure) = self.poll_native_guard(cx) {
            return Poll::Ready(Err(failure));
        }
        self.expire_peer_deadline(time)?;
        if let Poll::Ready(result) = self.poll_replay(cx, ports) {
            return Poll::Ready(result);
        }
        self.poll_tasks(cx, time, ports, entropy)
    }
    /// Check/register original native proto guards before sampling canonical
    /// time or doing IO. Expiry physically closes only that original peer.
    pub fn poll_native_guard(&mut self, cx: &mut Context<'_>) -> Option<OwnedFailure> {
        let (key, cause) = self.peers.poll_native_guard(cx)?;
        Some(OwnedFailure {
            session: Some(self.id(key)),
            cause,
        })
    }
    /// Drive every peer with one logical-clock subscription and earliest retained
    /// native wait. Revisions rebase waits, never protocol deadlines or signed monotime.
    pub fn poll_drive(
        &mut self,
        cx: &mut Context<'_>,
        clock: &mut (impl Clock + ReplayHistory),
        entropy: &mut impl Entropy,
    ) -> Poll<Result<Progress, HostError>> {
        self.poll_drive_owned(cx, clock, entropy)
            .map(|r| r.map_err(|original| original.cause))
    }
    /// Drive with the same retained clock/deadline and original failure identity.
    pub fn poll_drive_owned(
        &mut self,
        cx: &mut Context<'_>,
        clock: &mut (impl Clock + ReplayHistory),
        entropy: &mut impl Entropy,
    ) -> Poll<Result<Progress, OwnedFailure>> {
        if let Some(failure) = self.poll_native_guard(cx) {
            return Poll::Ready(Err(failure));
        }
        // Durable receipts must remain observable even when the clock fails.
        if let Poll::Ready(result) = self.poll_replay(cx, clock) {
            return Poll::Ready(result);
        }
        let time = match clock.read() {
            Ok(t) => t,
            Err(e) => {
                return Poll::Ready(Err(OwnedFailure {
                    session: None,
                    cause: e.into(),
                }));
            }
        };
        self.expire_peer_deadline(time)?;
        if let Poll::Ready(result) = self.poll_tasks(cx, time, clock, entropy) {
            return Poll::Ready(result);
        }
        if clock.poll_change(cx).is_ready() {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let Some(deadline) = self.peers.logical_target() else {
            self.timer_key = None;
            return Poll::Pending;
        };
        let key = (deadline, clock.revision());
        if self.timer_key != Some(key) || self.timer.is_elapsed() {
            let Some(until) = tokio::time::Instant::now().checked_add(
                std::time::Duration::from_micros(deadline.saturating_sub(time.now)),
            ) else {
                return Poll::Ready(Err(OwnedFailure {
                    session: None,
                    cause: Error::Overflow.into(),
                }));
            };
            self.timer.as_mut().reset(until);
            self.timer_key = Some(key);
        }
        if std::future::Future::poll(self.timer.as_mut(), cx).is_ready() {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    }
    /// Cancellation drops only the wait future; original sockets/frames stay owned.
    pub async fn drive(
        &mut self,
        clock: &mut (impl Clock + ReplayHistory),
        entropy: &mut impl Entropy,
    ) -> Result<Progress, HostError> {
        poll_fn(|cx| self.poll_drive(cx, clock, entropy)).await
    }
    /// Wait for one fair actual step at a caller-supplied logical time.
    pub async fn step(
        &mut self,
        time: Time,
        ports: &mut impl ReplayHistory,
        entropy: &mut impl Entropy,
    ) -> Result<Progress, HostError> {
        poll_fn(|cx| self.poll_step(cx, time, ports, entropy)).await
    }
}

#[cfg(test)]
mod completion_tests;
