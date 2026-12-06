//! A bounded actual TCP session. Native and service effects require real ACKs.
//! No socket/peerstore/TRANSPORT plan is reported as an executed operation.
use crate::{
    initial,
    record::{Direction, Receiver, Record, RecordStorage},
    storage::{RecordBacking, Storage},
    wire,
};
use core::fmt;
use gnunet_eddsa::{EddsaPrivateKey, EddsaPublicKey};
use gnunet_session_crypto::{
    Prk, elligator,
    exchange::{self, EcdhePublic, EcdheSecret},
};
use gnunet_types::{Entropy, Error, Rejected};
use gnunet_wire::official::{FrameParts, communicator::DEFAULT_PEER_IDLE_TIMEOUT};
use zeroize::Zeroize;
mod completions;
pub(crate) mod receive;
mod replay;
mod transmit;
pub use completions::CompletionSlot;
use completions::Completions;
use replay::{Operation as ReplayOperation, Replays};
pub use replay::{REPLAY_CAPACITY, ReplayKind, ReplaySlot};
use transmit::{Transmit, TransmitStorage};
/// Maximum writable ciphertext and minimum borrowed transmit storage, in bytes.
pub const CIPHERTEXT_CAPACITY: usize = 2 * 64 * 1024 + wire::BOX_PREFIX;
/// Source active connection idle period, five minutes in microseconds.
pub const IDLE_US: u64 = DEFAULT_PEER_IDLE_TIMEOUT.as_micros() as u64;
/// Source absolute FINISH flush budget, five seconds in microseconds.
pub const FINISH_US: u64 = 5_000_000;
/// Source prototype connection KX deadline, one minute.
pub const PROTO_US: u64 = 60_000_000;
/// Source default rekey interval, one day.
pub const REKEY_US: u64 = 86_400_000_000;
/// Source incoming-address expected lifetime, four hours.
pub const ADDRESS_VALIDITY_US: u64 = 14_400_000_000;
/// Caller-owned nonzero-sized scope. A retained token prevents safe scope reuse.
pub struct Scope {
    _byte: u8,
}
impl Scope {
    /// Create a fresh owner scope. No global atomic/allocator is used.
    #[must_use]
    pub const fn new() -> Self {
        Self { _byte: 0 }
    }
}
impl Default for Scope {
    fn default() -> Self {
        Self::new()
    }
}
/// Role of this physical TCP session.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Role {
    /// Initiator already knows the expected remote identity.
    Outbound,
    /// Acceptor authenticates the remote peer's initial confirmation.
    Inbound,
}

/// Initial TCP key exchange and the expected remote identity, when known.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Handshake {
    /// Initiate a key exchange with this expected remote peer.
    Initiate(EddsaPublicKey),
    /// Receive the first key exchange from a remote peer.
    Accept {
        /// Check the signature-verified sender against this identity before replay processing.
        expected: Option<EddsaPublicKey>,
    },
}

impl Handshake {
    const fn from_target(target: Option<EddsaPublicKey>) -> Self {
        match target {
            Some(peer) => Self::Initiate(peer),
            None => Self::Accept { expected: None },
        }
    }
}

/// Bounded host/session policy, separate from any wire/config extensions.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    /// Simultaneous original replay operations, from 3 to [`REPLAY_CAPACITY`].
    pub max_replay_operations: usize,
    /// Positive maximum unread transport completion count (default 8).
    pub max_backpressure: usize,
    /// Source byte-rekey upper bound; positive, default400MiB.
    pub rekey_max_bytes: u64,
    /// Source time-rekey interval; u64MAX retains FOREVER semantics.
    pub rekey_interval_us: u64,
    /// Finite entropy rejection attempt limit; no fabricated random success.
    pub entropy_attempts: core::num::NonZeroUsize,
}
impl Policy {
    /// Construct the fixed C byte/profile defaults with an explicit entropy budget.
    #[must_use]
    pub const fn reference(attempts: core::num::NonZeroUsize) -> Self {
        Self {
            max_replay_operations: REPLAY_CAPACITY,
            max_backpressure: 8,
            rekey_max_bytes: 400 * 1024 * 1024,
            rekey_interval_us: REKEY_US,
            entropy_attempts: attempts,
        }
    }
}
/// Source time ports: logical GNUNET absolute scheduler time and the separately
/// generated signed persistent monotime. Logical `now` may move backwards.
#[derive(Clone, Copy, Debug)]
pub struct Time {
    /// Current logical GNUNET_TIME_absolute_get microseconds; may regress.
    /// Relative-to-absolute deadlines saturate to the FOREVER sentinel.
    pub now: u64,
    /// Actual GNUnet persistent-monotime equivalent, used in signatures.
    pub signed: u64,
}
/// One validated owned PILS identity/key pair. No Clone/Debug or secret export.
/// ```compile_fail,E0599
/// use gnunet_tcp_communicator_core::session::KeyRing;
/// let keys=KeyRing::from_seed([3;32]);let duplicate=keys.clone();
/// ```
/// ```compile_fail,E0277
/// use gnunet_tcp_communicator_core::session::KeyRing;
/// let keys=KeyRing::from_seed([3;32]);let exposed=format!("{keys:?}");
/// ```
pub struct KeyRing {
    signing: EddsaPrivateKey,
    exchange: EcdheSecret,
}
impl KeyRing {
    /// Derive both source key forms from one owned EdDSA seed and erase the input.
    #[must_use]
    pub fn from_seed(mut seed: [u8; 32]) -> Self {
        let exchange = EcdheSecret::from_eddsa_seed(seed);
        let signing = EddsaPrivateKey::from_seed(seed);
        seed.zeroize();
        Self { signing, exchange }
    }
    /// Current source public identity; no signing or native authority is exported.
    #[must_use]
    pub fn public(&self) -> EddsaPublicKey {
        self.signing.public_key()
    }
}
/// Immutable identity borrowed for the original session generation. Replacing
/// the current PILS identity requires a different owner; it cannot relabel an
/// existing handshake, ciphertext or rekey operation.
///
/// ```compile_fail,E0506
/// use gnunet_tcp_communicator_core::session::{Identity, KeyRing};
/// let mut keys = KeyRing::from_seed([1; 32]);
/// let original = Identity::from_keys(&keys);
/// keys = KeyRing::from_seed([2; 32]);
/// let _peer = original.public();
/// ```
#[derive(Clone, Copy)]
pub struct Identity<'a> {
    signing: &'a EddsaPrivateKey,
    exchange: &'a EcdheSecret,
}
impl<'a> Identity<'a> {
    /// Validate fixed references for a caller that deliberately fixes its PILS epoch.
    pub fn new(signing: &'a EddsaPrivateKey, exchange: &'a EcdheSecret) -> Result<Self, Error> {
        if EcdhePublic::from_edwards(signing.public_key().as_bytes())? != exchange.public_key() {
            return Err(Error::Authentication);
        }
        Ok(Self { signing, exchange })
    }
    /// Borrow one complete validated original key pair without copying its
    /// secrets or admitting a mutable provider during session operations.
    #[must_use]
    pub const fn from_keys(keys: &'a KeyRing) -> Self {
        Self {
            signing: &keys.signing,
            exchange: &keys.exchange,
        }
    }
    fn with<T>(
        self,
        f: impl FnOnce(&EddsaPrivateKey, &EcdheSecret) -> Result<T, Error>,
    ) -> Result<T, Error> {
        f(self.signing, self.exchange)
    }
    /// Read the original public identity without granting key ownership.
    #[must_use]
    pub fn public(self) -> EddsaPublicKey {
        self.signing.public_key()
    }
}
/// Exclusive backing for a TCP session. Firmware lends slices; hosts can
/// allocate the same backing on demand with the `alloc` feature.
pub struct Buffers<'a> {
    receive: RecordBacking<'a>,
    connection: ConnectionBacking<'a>,
}

struct ConnectionBacking<'a> {
    transmit: TransmitStorage<'a>,
    completions: completions::Backing<'a>,
    replay: replay::Backing<'a>,
}
impl<'a> Buffers<'a> {
    /// Lend at least [`wire::MAX_RECORD`] receive bytes, [`CIPHERTEXT_CAPACITY`]
    /// shared transmit bytes, and one slot per allowed transport completion
    /// and replay operation. The transmit slice may include up to another
    /// [`wire::MAX_RECORD`] bytes to admit a BOX ahead of the ciphertext window.
    #[must_use]
    pub const fn borrowed(
        receive: &'a mut [u8],
        transmit: &'a mut [u8],
        completions: &'a mut [CompletionSlot],
        replay: &'a mut [ReplaySlot],
    ) -> Self {
        Self {
            receive: RecordBacking::Borrowed(receive),
            connection: ConnectionBacking {
                transmit: Storage::Borrowed(transmit),
                completions: completions::Backing::borrowed(completions),
                replay: replay::Backing::borrowed(replay),
            },
        }
    }

    /// Create bounded backing that allocates records and operation slots on demand.
    ///
    /// # Errors
    /// Returns [`Error::Capacity`] if the completion limit exceeds the backing layout.
    #[cfg(feature = "alloc")]
    pub fn allocate(completions: core::num::NonZeroUsize) -> Result<Self, Error> {
        Ok(Self {
            receive: RecordBacking::growable(),
            connection: ConnectionBacking {
                transmit: Storage::growable(),
                completions: completions::Backing::owned(completions.get())?,
                replay: replay::Backing::owned(REPLAY_CAPACITY)?,
            },
        })
    }
}
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
enum Kind {
    Replay(ReplayOperation),
    QueueAdd,
    QueueDelete,
    Receive(completions::SlotId),
    SendContinue,
    Close,
    Write,
}
/// Opaque original effect/completion identity, valid only for its originating scope.
#[derive(Clone, Copy, Eq, Hash, PartialEq)]
pub struct Ticket<'a> {
    owner: crate::registry::Instance<'a>,
    serial: u64,
    kind: Kind,
}
impl fmt::Debug for Ticket<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Ticket")
            .field("serial", &self.serial)
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}
/// A physical/service effect; the host must perform exactly this original effect.
#[derive(Clone, Copy, Debug)]
pub enum Effect<'view, 'scope> {
    /// Start a timestamp iterator for this immutable verified peer/kind/value.
    ReplayStart {
        /// Official key kind.
        kind: ReplayKind,
        /// Verified peer.
        peer: EddsaPublicKey,
        /// Received signed monotime, not local wall time.
        received: u64,
    },
    /// Store the exact8-byte BE timestamp, forever/REPLACE, after source comparison.
    ReplayStore {
        /// Original timestamp key.
        kind: ReplayKind,
        /// Verified peer.
        peer: EddsaPublicKey,
        /// Exact received value.
        value: [u8; 8],
    },
    /// Ask the same live iterator for one more record.
    ReplayNext(ReplayKind, Ticket<'scope>),
    /// Cancel the original kind's query(false) or store(true) handle.
    ReplayCancel(ReplayKind, bool, Ticket<'scope>),
    /// Register actual official reliable TCP queue, MTU65535/unlimited/priority0.
    QueueAdd(EddsaPublicKey, Role),
    /// Delete the actual previously registered queue.
    QueueDelete,
    /// Submit the borrowed exact one-message payload with four-hour validity and
    /// this reserved completion capability. Do not retain the borrowed bytes.
    Receive {
        /// Source peer.
        peer: EddsaPublicKey,
        /// Exact already MAC-verified single transport message.
        message: &'view [u8],
        /// Original reserved callback token.
        completion: Ticket<'scope>,
    },
    /// Notify the source MQ only after its plaintext has drained into ciphertext.
    SendContinue,
    /// Close the actual original physical socket; no new/foreign fd may be substituted.
    Close,
}
/// The actual host result of an effect. Started/stored/queued are never inferred.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResultKind {
    /// Actual service operation accepted/finished successfully.
    Success,
    /// Actual backend failure or host profile refusal, not fake admission.
    Failed,
    /// Receive was actually queued and owns its promised callback.
    Queued,
    /// The local TRANSPORT owner finished delivery synchronously.
    Consumed,
    /// Source receive returns SYSERR while TRANSPORT is not available.
    Unavailable,
    /// Source receive returns NO rather than creating callback credit.
    Dropped,
}
/// Bounded diagnostic counters; failure is observable without inventing success.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Diagnostics {
    /// Actual PEERSTORE store admission/callback failures.
    pub replay_store_failures: u64,
    /// Actual TRANSPORT completion failures.
    pub receive_failures: u64,
    /// Explicit service/profile admission failures.
    pub admission_failures: u64,
    /// Original native close returned an error while consuming its authority.
    pub close_failures: u64,
}
/// Distinct source native-write result classes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WriteResult {
    /// Positive actual syscall bytes.
    Bytes(usize),
    /// EAGAIN or EINTR, with no successful progress.
    Retry,
    /// Actual zero send, preserved/rearmed as C does.
    Zero,
    /// Fatal native failure.
    Fatal,
}
/// Source-visible session phase, never a fictional ready connection.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    /// Connected native stream waits for its initial key exchange.
    Initial,
    /// Verified initial message waits for actual replay-operation admission.
    InitialReplay,
    /// A source challenge response is outstanding.
    AwaitingAck,
    /// ACK verified, actual transport queue registration still pending.
    Registering,
    /// Actual queue-add host result succeeded.
    Established,
    /// Existing records then one FINISH must flush or reach the fixed hard deadline.
    Finishing,
    /// Actual service/native cleanup effects are outstanding.
    Closing,
    /// Native resource closed; only original completion callbacks may remain.
    Detached,
    /// Every original completion has drained.
    Closed,
}
#[derive(Clone, Copy)]
enum Pending {
    None,
    InitialResponse,
    InitialAck,
    Record,
    Rekey,
}
struct PreparedInitial {
    bytes: [u8; wire::INITIAL_KX],
    direction: Direction,
    challenge: [u8; 32],
    budget: u64,
}

struct PreparedHandshake {
    target: Option<EddsaPublicKey>,
    initial: Option<PreparedInitial>,
}

struct PreparedConnection<'a> {
    handshake: PreparedHandshake,
    receive: RecordStorage<'a>,
    connection: ConnectionBacking<'a>,
}

/// Exclusively owned bounded session with immutable leased service/native effects.
/// Closing lanes and original completion callbacks remain usable after ordinary
/// serial exhaustion; no physical native handle is cloned or invented here.
pub struct Session<'a> {
    instance: crate::registry::Instance<'a>,
    identity: Identity<'a>,
    role: Role,
    policy: Policy,
    phase: Phase,
    target: Option<EddsaPublicKey>,
    initial: [u8; wire::INITIAL_KX],
    initial_filled: usize,
    receive_storage: Option<RecordStorage<'a>>,
    incoming: Option<Receiver<'a>>,
    outgoing: Option<Direction>,
    tx: Transmit<'a>,
    completions: Completions<'a>,
    challenge: [u8; 32],
    remote_challenge: [u8; 32],
    timeout: u64,
    finish_deadline: u64,
    finish_pending: bool,
    rekey_deadline: u64,
    rekey_left: u64,
    serial: u64,
    leased: Option<Ticket<'a>>,
    write_lease: Option<Ticket<'a>>,
    write_limit: usize,
    write_scheduled: bool,
    native_write_remaining: Option<usize>,
    replay: Replays<'a>,
    replay_first: bool,
    pending: Pending,
    pending_rekey: Option<Prk>,
    advertised: bool,
    queue_add: bool,
    queue_delete: bool,
    continue_send: bool,
    mq_waiting: bool,
    close: bool,
    receive_ready: bool,
    initial_verified: bool,
    unverified_size: usize,
    diagnostics: Diagnostics,
    metrics: crate::metrics::Metrics,
}
fn after(now: u64, delay: u64) -> u64 {
    now.saturating_add(delay)
}
fn expired(deadline: u64, now: u64) -> bool {
    deadline != u64::MAX && now >= deadline
}
impl<'a> Session<'a> {
    /// Attach a caller-owned physical connection attempt/accepted stream. The
    /// host retains its unique native authority and gates IO on actual connection
    /// progress; this constructor never reports that a native connect succeeded.
    pub fn new(
        scope: &'a mut Scope,
        identity: Identity<'a>,
        target: Option<EddsaPublicKey>,
        buffers: Buffers<'a>,
        policy: Policy,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<Self, Error> {
        Self::with_handshake(
            scope,
            identity,
            Handshake::from_target(target),
            buffers,
            policy,
            time,
            entropy,
        )
    }

    pub(crate) fn with_handshake(
        scope: &'a mut Scope,
        identity: Identity<'a>,
        handshake: Handshake,
        buffers: Buffers<'a>,
        policy: Policy,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<Self, Error> {
        let prepared =
            Self::prepare_connection(identity, handshake, buffers, policy, time, entropy)
                .map_err(|rejection| rejection.reason)?;
        Ok(Self::construct(
            crate::registry::Instance {
                scope,
                slot: 0,
                generation: 1,
            },
            identity,
            prepared,
            policy,
            time,
        ))
    }
    /// Consume the unique registry constructor right. Rejection returns both the
    /// original right and every original buffer unchanged, including entropy failure.
    #[cfg_attr(
        target_pointer_width = "64",
        expect(
            clippy::result_large_err,
            reason = "No-allocation rejection preserves the unique admission and every original caller buffer"
        )
    )]
    pub fn managed(
        admission: crate::registry::Admission<'a>,
        identity: Identity<'a>,
        buffers: Buffers<'a>,
        policy: Policy,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<Self, Rejected<(crate::registry::Admission<'a>, Buffers<'a>)>> {
        let prepared = match Self::prepare_connection(
            identity,
            Handshake::from_target(admission.target),
            buffers,
            policy,
            time,
            entropy,
        ) {
            Ok(prepared) => prepared,
            Err(rejection) => {
                return Err(Rejected {
                    reason: rejection.reason,
                    value: (admission, rejection.value),
                });
            }
        };
        Ok(Self::construct(
            admission.instance,
            identity,
            prepared,
            policy,
            time,
        ))
    }
    fn prepare_connection(
        identity: Identity<'a>,
        handshake: Handshake,
        buffers: Buffers<'a>,
        policy: Policy,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<PreparedConnection<'a>, Rejected<Buffers<'a>>> {
        let Buffers {
            receive,
            mut connection,
        } = buffers;
        let receive = match RecordStorage::check(receive) {
            Ok(storage) => storage,
            Err(rejection) => {
                return Err(Rejected {
                    reason: rejection.reason,
                    value: Buffers {
                        receive: rejection.value,
                        connection,
                    },
                });
            }
        };
        match Self::prepare_handshake(identity, handshake, &mut connection, policy, time, entropy) {
            Ok(handshake) => Ok(PreparedConnection {
                handshake,
                receive,
                connection,
            }),
            Err(reason) => Err(Rejected {
                reason,
                value: Buffers {
                    receive: receive.into_backing(),
                    connection,
                },
            }),
        }
    }

    fn prepare_handshake(
        identity: Identity<'a>,
        handshake: Handshake,
        connection: &mut ConnectionBacking<'a>,
        policy: Policy,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<PreparedHandshake, Error> {
        if connection.transmit.limit() < CIPHERTEXT_CAPACITY
            || policy.max_backpressure == 0
            || connection.completions.limit() < policy.max_backpressure
            || policy.rekey_max_bytes == 0
            || !(3..=REPLAY_CAPACITY).contains(&policy.max_replay_operations)
            || connection.replay.limit() < policy.max_replay_operations
        {
            return Err(Error::Capacity);
        }
        match handshake {
            Handshake::Initiate(peer) => {
                let initial = Self::prepare_initial(identity, peer, policy, time, entropy)?;
                connection.transmit.ensure_len(wire::INITIAL_KX)?;
                Ok(PreparedHandshake {
                    target: Some(peer),
                    initial: Some(initial),
                })
            }
            Handshake::Accept { expected } => Ok(PreparedHandshake {
                target: expected,
                initial: None,
            }),
        }
    }
    fn construct(
        instance: crate::registry::Instance<'a>,
        identity: Identity<'a>,
        PreparedConnection {
            handshake: PreparedHandshake { target, initial },
            receive,
            connection,
        }: PreparedConnection<'a>,
        policy: Policy,
        time: Time,
    ) -> Self {
        let role = if initial.is_some() {
            Role::Outbound
        } else {
            Role::Inbound
        };
        let mut s = Self {
            instance,
            identity,
            role,
            policy,
            phase: Phase::Initial,
            target,
            initial: [0; wire::INITIAL_KX],
            initial_filled: 0,
            receive_storage: Some(receive),
            incoming: None,
            outgoing: None,
            tx: Transmit::new(
                connection.transmit,
                initial.as_ref().map_or(&[], |initial| &initial.bytes),
            ),
            completions: Completions::new(connection.completions, policy.max_backpressure),
            challenge: [0; 32],
            remote_challenge: [0; 32],
            timeout: after(
                time.now,
                if role == Role::Inbound {
                    PROTO_US
                } else {
                    IDLE_US
                },
            ),
            finish_deadline: u64::MAX,
            finish_pending: false,
            rekey_deadline: u64::MAX,
            rekey_left: 0,
            serial: 0,
            leased: None,
            write_lease: None,
            write_limit: 0,
            write_scheduled: false,
            native_write_remaining: None,
            replay: Replays::new(connection.replay, policy.max_replay_operations),
            replay_first: true,
            pending: Pending::None,
            pending_rekey: None,
            advertised: false,
            queue_add: false,
            queue_delete: false,
            continue_send: false,
            mq_waiting: false,
            close: false,
            receive_ready: false,
            initial_verified: false,
            unverified_size: 0,
            diagnostics: Diagnostics::default(),
            metrics: crate::metrics::Metrics::default(),
        };
        if let Some(prepared) = initial {
            s.write_scheduled = true;
            s.outgoing = Some(prepared.direction);
            s.challenge = prepared.challenge;
            s.rekey_left = prepared.budget;
            s.rekey_deadline = after(time.now, policy.rekey_interval_us);
        }
        s
    }
    /// Original physical-session generation, without socket or queue authority.
    #[must_use]
    pub const fn instance(&self) -> crate::registry::Instance<'a> {
        self.instance
    }
    /// Return original caller backing only after every actual original resource
    /// and completion was closed. Rejection preserves this unique live session.
    #[expect(
        clippy::result_large_err,
        reason = "No-alloc rejection must return the unique original session and cipher authority"
    )]
    pub fn into_buffers(mut self) -> Result<Buffers<'a>, Rejected<Self>> {
        if self.phase != Phase::Closed {
            return Err(Rejected {
                reason: Error::WouldBlock,
                value: self,
            });
        }
        let Some(receive) = self.receive_storage.take() else {
            return Err(Rejected {
                reason: Error::Conflict,
                value: self,
            });
        };
        Ok(Buffers {
            receive: receive.into_backing(),
            connection: ConnectionBacking {
                transmit: self.tx.take_storage(),
                completions: self.completions.take_backing(),
                replay: self.replay.take_backing(),
            },
        })
    }
    /// Current physical/cryptographic/queue phase, with no inferred host success.
    #[must_use]
    pub const fn phase(&self) -> Phase {
        self.phase
    }
    /// Original physical initiation role, preserved across local IPC reconnection.
    #[must_use]
    pub const fn role(&self) -> Role {
        self.role
    }
    /// The expected remote identity before key exchange, or the verified sender after it.
    #[must_use]
    pub const fn target(&self) -> Option<EddsaPublicKey> {
        self.target
    }
    /// The initial signature-verified peer, separate from the expected remote identity.
    /// Replay processing, challenge completion and actual queue admission are separate.
    #[must_use]
    pub fn authenticated_target(&self) -> Option<EddsaPublicKey> {
        if self.incoming.is_some() {
            self.target
        } else {
            None
        }
    }
    /// Original host/service failure observations; counters saturate.
    #[must_use]
    pub const fn diagnostics(&self) -> Diagnostics {
        self.diagnostics
    }
    /// Actual outstanding source receive completion count.
    #[must_use]
    pub const fn backpressure(&self) -> usize {
        self.completions.queued()
    }
    /// Current persistent ciphertext bytes awaiting a native write.
    #[must_use]
    pub const fn pending_transmit(&self) -> usize {
        self.tx.ciphertext_len()
    }
    /// Release large owned record allocations when the host has no ready work.
    /// Partial input, verified records, staged output and borrowed backing keep
    /// their storage. This does not change session state or its I/O interests.
    pub fn trim_idle_record_storage(&mut self) {
        if let Some(receiver) = &mut self.incoming {
            receiver.trim_idle_storage();
        } else if let Some(storage) = &mut self.receive_storage {
            storage.trim_erased();
        }
        self.tx.trim_idle_storage();
    }
    /// Preserve an earlier actual native-admission preamble deadline. This only
    /// narrows a still-initial session; it does not restart a proto timer or
    /// change any successful KX/ordinary IDLE behavior.
    pub fn limit_initial_deadline(&mut self, until: u64) -> Result<(), Error> {
        if self.phase != Phase::Initial || until == u64::MAX {
            return Err(Error::InvalidInput);
        }
        self.timeout = self.timeout.min(until);
        Ok(())
    }
    /// Source timer deadline. Native read interest may be flow-controlled separately.
    #[must_use]
    pub fn deadline(&self) -> Option<u64> {
        match self.phase {
            Phase::Finishing => Some(self.finish_deadline),
            Phase::Initial
            | Phase::InitialReplay
            | Phase::AwaitingAck
            | Phase::Registering
            | Phase::Established => {
                if self.read_interest() {
                    Some(self.timeout)
                } else {
                    None
                }
            }
            _ => None,
        }
    }
    /// True only when the source would have an enabled ordinary read task.
    #[must_use]
    pub fn read_interest(&self) -> bool {
        match self.phase {
            Phase::Initial => true,
            Phase::AwaitingAck => !self.receive_ready && matches!(self.pending, Pending::None),
            Phase::Established | Phase::Finishing => {
                !self.receive_ready
                    && self.completions.has_room()
                    && matches!(self.pending, Pending::None)
            }
            _ => false,
        }
    }
    /// Whether an actual writable turn is requested (readiness alone is not progress).
    #[must_use]
    pub fn write_interest(&self) -> bool {
        !matches!(self.phase, Phase::Closing | Phase::Detached | Phase::Closed)
            && (self.write_scheduled || self.write_lease.is_some())
    }
    fn next_serial(&mut self) -> Result<u64, Error> {
        let Some(next) = self.serial.checked_add(1) else {
            self.destroy();
            return Err(Error::Capacity);
        };
        Ok(next)
    }
    fn mint(&mut self, kind: Kind) -> Result<Ticket<'a>, Error> {
        let serial = self.next_serial()?;
        self.serial = serial;
        Ok(self.control(kind, serial))
    }
    fn original(&self, t: Ticket<'_>) -> bool {
        self.instance == t.owner
    }
    fn control(&self, kind: Kind, serial: u64) -> Ticket<'a> {
        Ticket {
            owner: self.instance,
            serial,
            kind,
        }
    }
    fn fill(entropy: &mut impl Entropy, out: &mut [u8]) -> Result<(), Error> {
        if entropy.fill(out).is_err() {
            out.zeroize();
            Err(Error::Entropy)
        } else {
            Ok(())
        }
    }
    fn random_below(policy: Policy, entropy: &mut impl Entropy) -> Result<u64, Error> {
        let max = policy.rekey_max_bytes;
        let limit = u64::MAX - (u64::MAX % max);
        for _ in 0..policy.entropy_attempts.get() {
            let mut b = [0; 8];
            Self::fill(entropy, &mut b)?;
            let value = u64::from_ne_bytes(b);
            if value < limit {
                return Ok(value % max);
            }
        }
        Err(Error::Entropy)
    }
    fn prepare_initial(
        identity: Identity<'a>,
        target: EddsaPublicKey,
        policy: Policy,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<PreparedInitial, Error> {
        let mut tweak = [0];
        Self::fill(entropy, &mut tweak)?;
        let special = elligator::Secret::generate(entropy, policy.entropy_attempts)?;
        let budget = Self::random_below(policy, entropy)?;
        let mut challenge = [0; 32];
        Self::fill(entropy, &mut challenge)?;
        let (bytes, direction) = identity.with(|signing, _| {
            initial::prepare(signing, target, &special, tweak[0], time.signed, &challenge)
        })?;
        Ok(PreparedInitial {
            bytes,
            direction,
            challenge,
            budget,
        })
    }
    fn make_initial(&mut self, time: Time, entropy: &mut impl Entropy) -> Result<(), Error> {
        if self.tx.remaining_ciphertext_capacity() < wire::INITIAL_KX {
            return Err(Error::Capacity);
        }
        let prepared = Self::prepare_initial(
            self.identity,
            self.target.ok_or(Error::NotReady)?,
            self.policy,
            time,
            entropy,
        )?;
        self.tx.append(&prepared.bytes)?;
        self.write_scheduled = true;
        self.outgoing = Some(prepared.direction);
        self.challenge = prepared.challenge;
        self.rekey_left = prepared.budget;
        self.rekey_deadline = after(time.now, self.policy.rekey_interval_us);
        Ok(())
    }
    fn send_ack(&mut self, time: Time) -> Result<(), Error> {
        let target = self.target.ok_or(Error::NotReady)?;
        if self.tx.remaining_ciphertext_capacity() < wire::ACK {
            return Err(Error::Capacity);
        }
        let ack = self.identity.with(|signing, _| {
            wire::acknowledgement(signing, target, time.signed, &self.remote_challenge)
        })?;
        let outgoing = self.outgoing.as_mut().ok_or(Error::NotReady)?;
        self.tx.append_with(wire::ACK, |tail| {
            tail.copy_from_slice(&ack);
            outgoing.handshake_fragment(tail)
        })?;
        self.write_scheduled = true;
        Ok(())
    }
    /// Actual lifetime counters plus current locally registered queue state.
    /// This borrows no key, samples no clock and submits no native operation.
    #[must_use]
    pub fn metrics(&self) -> crate::metrics::Metrics {
        let mut metrics = self.metrics;
        metrics.queue(self.advertised);
        metrics
    }
    /// Feed owned-host ciphertext already read from the original socket. A return
    /// smaller than input retains the rest in the host's persistent RX buffer.
    /// Native progress is accounted once using native_read_progress, not on retries.
    pub fn ingest(
        &mut self,
        input: &[u8],
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<usize, Error> {
        if matches!(self.phase, Phase::Closing | Phase::Detached | Phase::Closed) {
            return Err(Error::Closed);
        }
        if self.phase == Phase::Finishing && expired(self.finish_deadline, time.now) {
            self.destroy();
            return Err(Error::Deadline);
        }
        if self.phase == Phase::Initial {
            if expired(self.timeout, time.now) {
                self.destroy();
                return Err(Error::Deadline);
            }
            let n = core::cmp::min(wire::INITIAL_KX - self.initial_filled, input.len());
            self.initial[self.initial_filled..self.initial_filled + n].copy_from_slice(&input[..n]);
            self.initial_filled += n;
            if self.initial_filled == wire::INITIAL_KX {
                let opened = match self.identity.with(|signing, exchange| {
                    initial::open(signing.public_key(), exchange, self.target, &self.initial)
                }) {
                    Ok(x) => x,
                    Err(e) => {
                        self.destroy();
                        return Err(e);
                    }
                };
                let sender = opened.sender();
                let monotonic = opened.monotonic();
                self.remote_challenge = *opened.challenge();
                self.target = Some(sender);
                let storage = self.receive_storage.take().ok_or(Error::NotReady)?;
                self.incoming = Some(Receiver::with_storage(opened.into_direction(), storage));
                self.initial.zeroize();
                self.initial_filled = 0;
                self.replay_start(ReplayKind::Handshake, monotonic)?;
                self.phase = Phase::InitialReplay;
                self.pending = if self.role == Role::Inbound {
                    Pending::InitialResponse
                } else {
                    Pending::InitialAck
                };
            }
            return Ok(n);
        }
        if !self.read_interest() {
            return Ok(0);
        }
        let receiver = self.incoming.as_mut().ok_or(Error::NotReady)?;
        let n = match receiver.push(input) {
            Ok(n) => n,
            Err(Error::WouldBlock) => 0,
            Err(e) => {
                self.finish(time)?;
                return Err(e);
            }
        };
        let first_verification = !receiver.is_verified();
        match receiver.record() {
            Ok(record) => {
                if first_verification && let Record::Box(payload) = record {
                    self.metrics.box_decrypted(payload.len());
                }
                self.pending = Pending::Record;
            }
            Err(Error::WouldBlock) => return Ok(n),
            Err(e) => {
                self.finish(time)?;
                return Err(e);
            }
        }
        self.process_record(time, entropy)?;
        Ok(n)
    }
    /// Record a real positive recv once. Ordinary reads refresh before parsing;
    /// KX keeps its original source deadline until its successful completion.
    pub fn native_read_progress(&mut self, now: u64) {
        if self.phase != Phase::Initial
            && !matches!(self.phase, Phase::Closing | Phase::Detached | Phase::Closed)
        {
            self.timeout = after(now, IDLE_US)
        }
    }
    /// Record actual physical EOF/fatal loss and retire this original stream.
    /// No new record or send continuation is produced. Any already-issued write
    /// and original service/completion leases must still receive their real
    /// results before close can return the caller's backing storage.
    /// A caller aborting a send must close its actual native owner and use this
    /// terminal path; it cannot remove an admitted BOX then reuse its MAC stream.
    pub fn native_lost(&mut self) {
        self.destroy();
    }
    /// Process deferred crypto work after a real backend/resource becomes available.
    pub fn progress(&mut self, time: Time, entropy: &mut impl Entropy) -> Result<(), Error> {
        if matches!(
            self.phase,
            Phase::Finishing | Phase::Closing | Phase::Detached | Phase::Closed
        ) {
            return Ok(());
        }
        match self.pending {
            Pending::InitialResponse if self.replay.handshake_query() => {
                self.make_initial(time, entropy)?;
                self.pending = Pending::None;
                self.phase = Phase::AwaitingAck;
                self.timeout = after(time.now, IDLE_US);
            }
            Pending::InitialAck if self.replay.handshake_query() => {
                self.send_ack(time)?;
                self.pending = Pending::None;
                self.phase = Phase::AwaitingAck;
                self.timeout = after(time.now, IDLE_US);
            }
            Pending::Record => self.process_record(time, entropy)?,
            _ => {}
        }
        Ok(())
    }
    fn process_record(&mut self, time: Time, _entropy: &mut impl Entropy) -> Result<(), Error> {
        if !matches!(self.pending, Pending::Record) {
            return Ok(());
        }
        if !self.initial_verified && self.unverified_size > 256 {
            self.finish(time)?;
            return Err(Error::PermissionDenied);
        }
        let receiver = self.incoming.as_ref().ok_or(Error::NotReady)?;
        let record = receiver.verified_record()?;
        match record {
            Record::Ack(bytes) => {
                if self.phase != Phase::AwaitingAck {
                    self.finish(time)?;
                    return Err(Error::Malformed);
                }
                if self.replay.ack_pending() {
                    return Ok(());
                }
                if let Err(e) = wire::verify_ack(bytes, self.identity.public(), &self.challenge) {
                    self.finish(time)?;
                    return Err(e);
                }
                let stamp =
                    u64::from_be_bytes(bytes[100..108].try_into().map_err(|_| Error::Malformed)?);
                self.replay_start(ReplayKind::Acknowledgement, stamp)?;
                self.incoming.as_mut().ok_or(Error::NotReady)?.release()?;
                self.pending = Pending::None;
                self.phase = Phase::Registering;
                self.unverified_size = self.unverified_size.saturating_add(wire::ACK);
                // Source begins the ACK replay query before role-specific challenge echo
                // and actual queue advertisement. These follow its real start result.
            }
            Record::Box(bytes) => {
                if bytes.len() < 4
                    || u16::from_be_bytes([bytes[0], bytes[1]]) as usize != bytes.len()
                {
                    let n = bytes.len() + wire::BOX_PREFIX;
                    self.incoming.as_mut().ok_or(Error::NotReady)?.release()?;
                    self.unverified_size = self.unverified_size.saturating_add(n);
                    self.pending = Pending::None;
                    return Ok(());
                }
                if !self.completions.has_room() {
                    return Ok(());
                }
                self.receive_ready = true;
                self.pending = Pending::None;
            }
            Record::Rekey(bytes) => {
                let target = self.target.ok_or(Error::NotReady)?;
                let (enc, stamp) = match wire::verify_rekey(bytes, target, self.identity.public()) {
                    Ok(x) => x,
                    Err(e) => {
                        self.finish(time)?;
                        return Err(e);
                    }
                };
                let prk = match self.identity.with(|_, exchange| {
                    exchange::kem_decapsulate(exchange, EcdhePublic::from_bytes(enc))
                }) {
                    Ok(p) => p,
                    Err(e) => {
                        self.finish(time)?;
                        return Err(e);
                    }
                };
                self.replay_start(ReplayKind::Rekey, stamp)?;
                self.pending_rekey = Some(prk);
                self.pending = Pending::Rekey;
            }
            Record::Finish => {
                self.destroy();
            }
        }
        Ok(())
    }
    /// Source MQ admission stages the entire unencrypted BOX and advances its MAC.
    /// The next send waits for the BOX to enter the ciphertext window and for
    /// its original [`Effect::SendContinue`] to settle. The BOX cannot be
    /// canceled on its own once admitted.
    ///
    /// # Errors
    /// Returns [`Error::WouldBlock`] while the previous send awaits continuation
    /// or the BOX cannot fit beside pending ciphertext in borrowed storage.
    /// Invalid framing, allocation refusal and a non-established session also
    /// fail before consuming a MAC step.
    pub fn send(&mut self, message: &[u8]) -> Result<(), Error> {
        self.check_send_ready()?;
        self.stage_box(FrameParts::new(message, &[]).map_err(|_| Error::Malformed)?)
    }

    /// Admit one validated frame without first joining its prefix and suffix.
    /// Both parts are copied into their final BOX storage during the call.
    ///
    /// # Errors
    /// Returns the same readiness and storage errors as [`Self::send`].
    pub fn send_parts(&mut self, message: FrameParts<'_>) -> Result<(), Error> {
        self.check_send_ready()?;
        self.stage_box(message)
    }

    fn check_send_ready(&self) -> Result<(), Error> {
        if self.phase != Phase::Established {
            return Err(Error::NotReady);
        }
        if self.mq_waiting {
            return Err(Error::WouldBlock);
        }
        Ok(())
    }

    fn stage_box(&mut self, message: FrameParts<'_>) -> Result<(), Error> {
        let outgoing = self.outgoing.as_mut().ok_or(Error::NotReady)?;
        let size = wire::BOX_PREFIX + message.encoded_len();
        self.tx
            .stage(size, |tail| outgoing.stage_box(message, tail).map(|_| ()))?;
        self.write_scheduled = true;
        self.mq_waiting = true;
        Ok(())
    }

    /// Observe physical acceptance through the end of this original BOX.
    /// The firmware owner retains its separate TRANSPORT receipt identity.
    pub(crate) fn send_observed(&mut self, message: FrameParts<'_>) -> Result<(), Error> {
        if self.native_write_remaining.is_some() {
            return Err(Error::WouldBlock);
        }
        self.send_parts(message)?;
        // The staged BOX ends the queue, before any later REKEY or BOX.
        self.native_write_remaining = Some(self.tx.len());
        Ok(())
    }

    /// Take the exact native outcome once. An already-issued write can still
    /// complete the original even after teardown has started.
    pub(crate) fn take_native_write(&mut self) -> Option<Result<(), Error>> {
        let outcome = match self.native_write_remaining? {
            0 => Ok(()),
            _ if self.write_lease.is_none()
                && matches!(self.phase, Phase::Closing | Phase::Detached | Phase::Closed) =>
            {
                Err(Error::Closed)
            }
            _ => return None,
        };
        self.native_write_remaining = None;
        Some(outcome)
    }

    fn pump_write(&mut self, time: Time, entropy: &mut impl Entropy) -> Result<(), Error> {
        let result = self.pump_write_inner(time, entropy);
        self.write_scheduled =
            !matches!(self.phase, Phase::Closing | Phase::Detached | Phase::Closed)
                && (!self.tx.is_empty() || (self.mq_waiting && !self.continue_send));
        result
    }
    fn pump_write_inner(&mut self, time: Time, entropy: &mut impl Entropy) -> Result<(), Error> {
        if self.phase == Phase::Finishing && expired(self.finish_deadline, time.now) {
            self.destroy();
            return Ok(());
        }
        // A staged BOX already consumed the next MAC key. Preserve its original
        // plaintext and all earlier ciphertext; generate the single FINISH only
        // after those complete records have actually drained from native TX.
        if self.phase == Phase::Finishing && self.finish_pending && self.tx.is_empty() {
            let outgoing = self.outgoing.as_mut().ok_or(Error::NotReady)?;
            self.tx.append_with(wire::BOX_PREFIX, |tail| {
                outgoing.seal_finish(tail).map(|_| ())
            })?;
            self.finish_pending = false;
        }
        if self.tx.has_staged() {
            let outgoing = self.outgoing.as_mut().ok_or(Error::NotReady)?;
            let n = match self
                .tx
                .encrypt_staged(|tail| outgoing.encrypt_prepared(tail))
            {
                Ok(n) => n,
                Err(error) => {
                    self.destroy();
                    return Err(error);
                }
            };
            self.rekey_left = self.rekey_left.saturating_sub(n as u64);
        }
        if self.phase != Phase::Finishing
            && (self.rekey_left == 0 || expired(self.rekey_deadline, time.now))
            && !self.tx.has_staged()
            && self.tx.remaining_ciphertext_capacity() >= wire::REKEY
            && self.outgoing.is_some()
        {
            let budget = Self::random_below(self.policy, entropy)?;
            let ephemeral = EcdheSecret::generate(entropy)?;
            let (enc, prk) = exchange::kem_encapsulate(
                EcdhePublic::from_edwards(self.target.ok_or(Error::NotReady)?.as_bytes())?,
                &ephemeral,
            )?;
            let plain = self.identity.with(|signing, _| {
                wire::rekey(
                    signing,
                    self.target.ok_or(Error::NotReady)?,
                    enc.as_bytes(),
                    time.signed,
                )
            })?;
            let outgoing = self.outgoing.as_mut().ok_or(Error::NotReady)?;
            self.tx.append_with(wire::REKEY, |tail| {
                outgoing.seal_rekey(&plain, &prk, tail).map(|_| ())
            })?;
            self.rekey_left = budget;
            self.rekey_deadline = after(time.now, self.policy.rekey_interval_us);
        }
        if !self.tx.has_staged() && self.phase != Phase::Finishing && self.mq_waiting {
            self.continue_send = true;
        }
        if self.phase == Phase::Finishing && !self.finish_pending && self.tx.is_empty() {
            self.destroy();
        }
        Ok(())
    }
    /// Enter one actual writable scheduler turn. An empty TX turn can encrypt
    /// pending whole plaintext without pretending a zero-byte syscall occurred.
    pub fn write_ready(
        &mut self,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<Option<Ticket<'a>>, Error> {
        if let Some(ticket) = self.write_lease {
            return Ok(Some(ticket));
        }
        // An already-issued write above keeps its original authority. Before
        // any new lease/crypto, enforce the fixed close bound even when ready
        // input/output would otherwise keep a native timer from being polled.
        if self.phase == Phase::Finishing && expired(self.finish_deadline, time.now) {
            self.destroy();
            return Ok(None);
        }
        if !self.write_interest() {
            return Ok(None);
        }
        self.write_scheduled = false;
        if self.tx.ciphertext_len() == 0 {
            self.pump_write(time, entropy)?;
            if self.tx.ciphertext_len() == 0 {
                return Ok(None);
            }
        }
        // A newly prepared FINISH has no SendContinue effect to wake the host.
        // Lease its actual ciphertext in this same writable turn; preparing it
        // is not a syscall result and does not consume any transmitted bytes.
        let ticket = self.mint(Kind::Write)?;
        self.write_lease = Some(ticket);
        self.write_limit = self.tx.ciphertext_len();
        Ok(Some(ticket))
    }
    /// Borrow original persistent ciphertext for one immutable original write lease.
    pub fn write_bytes(&self, ticket: Ticket<'_>) -> Result<&[u8], Error> {
        if !self.original(ticket) || self.write_lease != Some(ticket) {
            return Err(Error::Stale);
        }
        Ok(&self.tx.pending()[..self.write_limit])
    }
    /// Commit only an actual syscall result. Retry/zero retain exact bytes and
    /// positive partial writes refresh idle and preserve all remaining ciphertext.
    pub fn written(
        &mut self,
        ticket: Ticket<'_>,
        result: WriteResult,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<(), Error> {
        if !self.original(ticket) || self.write_lease != Some(ticket) {
            return Err(Error::Stale);
        }
        match result {
            WriteResult::Bytes(n) => {
                if n == 0 || n > self.write_limit {
                    return Err(Error::InvalidInput);
                }
                // This prefix is already accepted even if encryption or
                // rekeying for subsequent output fails below.
                if let Some(remaining) = &mut self.native_write_remaining {
                    *remaining = remaining.saturating_sub(n);
                }
                self.tx.consume(n);
                self.timeout = after(time.now, IDLE_US);
            }
            WriteResult::Retry | WriteResult::Zero => {}
            WriteResult::Fatal => {
                self.write_lease = None;
                self.destroy();
                return Ok(());
            }
        }
        self.write_lease = None;
        if !matches!(self.phase, Phase::Closing | Phase::Detached | Phase::Closed) {
            self.pump_write(time, entropy)?;
        }
        Ok(())
    }
    /// Begin one bounded authenticated graceful close. Already prepared BOX and
    /// ciphertext keep their original MAC/cipher order; one FINISH follows their
    /// actual drain. Repeated calls preserve that record and the original bound.
    /// No new send is admitted, and no old MQ wait gains a success continuation.
    pub fn finish(&mut self, time: Time) -> Result<(), Error> {
        if matches!(
            self.phase,
            Phase::Finishing | Phase::Closing | Phase::Detached | Phase::Closed
        ) {
            return Ok(());
        }
        if self.outgoing.is_none() {
            self.destroy();
            return Ok(());
        }
        self.phase = Phase::Finishing;
        self.finish_pending = true;
        self.write_scheduled = true;
        self.finish_deadline = after(time.now, FINISH_US);
        self.continue_send = false;
        self.receive_ready = false;
        Ok(())
    }
    /// Apply a real expired scheduled timer. Read-based idle enforcement is only
    /// enabled when its ordinary read task is enabled; FINISH has its own hard cap.
    pub fn tick(&mut self, now: u64) {
        if (self.phase == Phase::Finishing && expired(self.finish_deadline, now))
            || (self.read_interest() && expired(self.timeout, now))
        {
            self.destroy();
        }
    }
    fn destroy(&mut self) {
        if matches!(self.phase, Phase::Closing | Phase::Detached | Phase::Closed) {
            return;
        }
        self.phase = Phase::Closing;
        self.tx.discard_staged();
        self.finish_pending = false;
        self.write_scheduled = false;
        self.close = true;
        self.queue_add = false;
        self.queue_delete = self.advertised;
        self.continue_send = false;
        self.mq_waiting = false;
        self.receive_ready = false;
        self.pending = Pending::None;
        self.pending_rekey = None;
        self.replay
            .close(self.leased.and_then(|ticket| match ticket.kind {
                Kind::Replay(op) => Some(op),
                _ => None,
            }));
    }
    /// Return an unsubmitted replay start/store lease to the fair effect scheduler.
    /// This submits no service operation and acknowledges no result; an original
    /// older iterator can progress while another start waits for its store barrier.
    pub fn defer_effect(&mut self, ticket: Ticket<'_>) -> Result<(), Error> {
        if !self.original(ticket) || self.leased != Some(ticket) {
            return Err(Error::Stale);
        }
        let Kind::Replay(op @ (ReplayOperation::Start(_) | ReplayOperation::Store(_))) =
            ticket.kind
        else {
            return Err(Error::InvalidInput);
        };
        if self.phase == Phase::Closing {
            self.replay.discard(op);
        }
        self.leased = None;
        Ok(())
    }
    /// Lease the next actual service/control operation. An existing lease is
    /// returned unchanged across drive cancellation until its real result arrives.
    pub fn next_effect(&mut self) -> Result<Option<Ticket<'a>>, Error> {
        self.lease_effect(false)
    }

    /// Firmware's synchronous backend drains replay first before releasing
    /// ordinary service effects or the next physical I/O turn.
    pub(crate) fn next_effect_replay_first(&mut self) -> Result<Option<Ticket<'a>>, Error> {
        self.lease_effect(true)
    }

    fn lease_effect(&mut self, replay_first: bool) -> Result<Option<Ticket<'a>>, Error> {
        if let Some(t) = self.leased {
            return Ok(Some(t));
        }
        if self.phase == Phase::Closing {
            if let Some((op, serial)) = self.replay.next_cancel() {
                let ticket = self.control(Kind::Replay(op), serial);
                self.leased = Some(ticket);
                return Ok(Some(ticket));
            }
            if self.queue_delete {
                let t = self.control(Kind::QueueDelete, 0);
                self.leased = Some(t);
                return Ok(Some(t));
            }
            if self.close && self.write_lease.is_none() {
                let t = self.control(Kind::Close, 0);
                self.leased = Some(t);
                return Ok(Some(t));
            }
            return Ok(None);
        }
        if matches!(self.phase, Phase::Detached | Phase::Closed) {
            return Ok(None);
        }
        if !replay_first
            && !self.replay_first
            && let Some(t) = self.next_ordinary_effect()?
        {
            return Ok(Some(t));
        }
        if let Some(ticket) = self.lease_replay()? {
            self.leased = Some(ticket);
            self.replay_first = false;
            return Ok(Some(ticket));
        }
        if replay_first && self.replay.has_pending() {
            return Ok(None);
        }
        self.next_ordinary_effect()
    }
    fn next_ordinary_effect(&mut self) -> Result<Option<Ticket<'a>>, Error> {
        if self.queue_add {
            let t = self.mint(Kind::QueueAdd)?;
            self.leased = Some(t);
            self.replay_first = true;
            return Ok(Some(t));
        }
        if self.continue_send {
            let t = self.mint(Kind::SendContinue)?;
            self.leased = Some(t);
            self.replay_first = true;
            return Ok(Some(t));
        }
        if self.receive_ready && self.completions.has_room() {
            let serial = self.next_serial()?;
            let slot = self.completions.reserve()?;
            self.serial = serial;
            let t = self.control(Kind::Receive(slot), serial);
            self.leased = Some(t);
            self.replay_first = true;
            return Ok(Some(t));
        }
        Ok(None)
    }
    /// Borrow the immutable operation of the exact current lease. Payload and
    /// completion lifetimes are separate: the host may retain only the token.
    /// ```compile_fail,E0502
    /// use gnunet_tcp_communicator_core::session::{Session,Ticket,ResultKind,Time};
    /// use gnunet_types::Entropy;
    /// fn retained<'a>(session:&mut Session<'a>,ticket:Ticket<'a>,rng:&mut impl Entropy){
    ///   let borrowed=session.effect(ticket).unwrap();
    ///   session.acknowledge(ticket,ResultKind::Queued,Time{now:1,signed:1},rng).unwrap();
    ///   let still_used=borrowed;
    /// }
    /// ```
    pub fn effect(&self, ticket: Ticket<'_>) -> Result<Effect<'_, 'a>, Error> {
        if !self.original(ticket) || self.leased != Some(ticket) {
            return Err(Error::Stale);
        }
        let peer = self.target;
        Ok(match ticket.kind {
            Kind::Replay(op) => return self.replay_effect(op, ticket.serial),
            Kind::QueueAdd => Effect::QueueAdd(peer.ok_or(Error::NotReady)?, self.role),
            Kind::QueueDelete => Effect::QueueDelete,
            Kind::SendContinue => Effect::SendContinue,
            Kind::Close => Effect::Close,
            Kind::Receive(_) => {
                let Record::Box(message) = self
                    .incoming
                    .as_ref()
                    .ok_or(Error::NotReady)?
                    .verified_record()?
                else {
                    return Err(Error::Conflict);
                };
                Effect::Receive {
                    peer: peer.ok_or(Error::NotReady)?,
                    message,
                    completion: self.control(ticket.kind, ticket.serial),
                }
            }
            Kind::Write => return Err(Error::InvalidInput),
        })
    }
    /// Acknowledge an effect only after the original host operation actually ran.
    /// Callback-producing operations remain independently live until their callback.
    pub fn acknowledge(
        &mut self,
        ticket: Ticket<'_>,
        result: ResultKind,
        time: Time,
        entropy: &mut impl Entropy,
    ) -> Result<(), Error> {
        if !self.original(ticket) || self.leased != Some(ticket) {
            return Err(Error::Stale);
        }
        if !match ticket.kind {
            Kind::Receive(_) => matches!(
                result,
                ResultKind::Queued
                    | ResultKind::Consumed
                    | ResultKind::Unavailable
                    | ResultKind::Dropped
                    | ResultKind::Failed
            ),
            _ => matches!(result, ResultKind::Success | ResultKind::Failed),
        } {
            return Err(Error::InvalidInput);
        }
        self.record_effect_result(result);
        // Original pre-close callback leases still retire, but their result
        // cannot reopen a graceful close or start a fresh ACK/rekey direction.
        let closing = matches!(self.phase, Phase::Finishing | Phase::Closing);
        match ticket.kind {
            Kind::Replay(op) => {
                self.acknowledge_replay(op, ticket.serial, result, time, entropy)?
            }
            Kind::QueueAdd => {
                self.queue_add = false;
                if result == ResultKind::Success {
                    self.advertised = true;
                    if closing {
                        self.queue_delete = true
                    } else {
                        self.phase = Phase::Established
                    }
                } else if !closing {
                    self.finish(time)?;
                }
            }
            Kind::QueueDelete => {
                self.queue_delete = false;
                self.advertised = false;
            }
            Kind::Receive(slot) => {
                self.finish_receive(slot, ticket.serial, result)?;
            }
            Kind::SendContinue => {
                self.continue_send = false;
                self.mq_waiting = false;
            }
            Kind::Close => {
                if result == ResultKind::Failed {
                    self.diagnostics.close_failures =
                        self.diagnostics.close_failures.saturating_add(1);
                }
                // Success and Failed both consume the host's original close authority;
                // a failed close remains an explicit host result, never retried on a reused fd.
                self.close = false;
                if let Some(receiver) = self.incoming.take() {
                    self.receive_storage = Some(receiver.into_storage());
                }
                self.outgoing = None;
                self.pending_rekey = None;
                self.initial.zeroize();
                self.tx.clear();
                self.trim_idle_record_storage();
                self.phase = if self.completions.queued() == 0 {
                    Phase::Closed
                } else {
                    Phase::Detached
                };
            }
            Kind::Write => return Err(Error::InvalidInput),
        }
        Ok(())
    }

    fn record_effect_result(&mut self, result: ResultKind) {
        self.leased = None;
        if result == ResultKind::Failed {
            self.diagnostics.admission_failures =
                self.diagnostics.admission_failures.saturating_add(1);
        }
    }
    /// Deliver exactly one actual transport message completion, including failure.
    /// Original credits can drain after physical close and cannot target a new scope.
    pub fn completed(
        &mut self,
        completion: Ticket<'_>,
        success: bool,
        now: u64,
    ) -> Result<(), Error> {
        if !self.original(completion) {
            return Err(Error::Stale);
        }
        let Kind::Receive(slot) = completion.kind else {
            return Err(Error::Stale);
        };
        self.completions.complete(slot, completion.serial)?;
        if !success {
            self.metrics.receive_failed();
            self.diagnostics.receive_failures = self.diagnostics.receive_failures.saturating_add(1);
        }
        if self.phase == Phase::Detached && self.completions.queued() == 0 {
            self.phase = Phase::Closed;
        } else if !matches!(self.phase, Phase::Closing | Phase::Detached | Phase::Closed) {
            self.timeout = after(now, IDLE_US);
        }
        Ok(())
    }
}
impl Drop for Session<'_> {
    fn drop(&mut self) {
        self.initial.zeroize();
    }
}

#[cfg(test)]
#[path = "session_tests.rs"]
mod tests;
