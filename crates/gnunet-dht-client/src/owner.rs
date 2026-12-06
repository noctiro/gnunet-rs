use crate::{
    AttemptId, Epoch, GetId, HelloId, Instance, MonitorId, OperationId, identity::Brand, ipc,
};
use alloc::{collections::VecDeque, vec::Vec};
use gnunet_resources::{try_reserve_bounded, try_reserve_bounded_deque, validate_array_capacity};
use gnunet_types::{Error, Rejected};
use gnunet_wire::official::{
    Frame, FrameInput, HEADER_LEN, MAX_MESSAGE_SIZE, OwnedFrame, message_type,
};

mod commands;
mod queries;
mod storage;
use commands::{CommandKind, Commands};
use queries::Queries;
use storage::{RESULT_HASH_BYTES, ResultHistory, SourceBudget, reclaim_queue};

/// Explicit resource policy; retained sources and physical output frames have
/// independent budgets.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Active and draining logical GETs.
    pub gets: usize,
    /// Active and draining monitor registrations.
    pub monitors: usize,
    /// Pending public HELLO observations.
    pub hellos: usize,
    /// Outstanding one-shot operations, including terminal notices not yet taken.
    pub operations: usize,
    /// Original physical attempts issued concurrently.
    pub attempts: usize,
    /// Shared byte budget for GET headers and extension capacity, allocated
    /// result history, and one-shots.
    pub source_bytes: usize,
    /// Maximum distinct hashes per GET. History storage grows on demand.
    pub known_per_get: usize,
    /// Complete outgoing/input frame upper bound, from 144 through 65535 bytes.
    pub frame_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            gets: 32,
            monitors: 16,
            hellos: 16,
            operations: 32,
            attempts: 64,
            source_bytes: 1024 * 1024,
            known_per_get: 128,
            frame_bytes: MAX_MESSAGE_SIZE,
        }
    }
}
/// Original GET parameters. The client assigns opaque wire correlation bytes.
#[derive(Clone, Copy, Debug)]
pub struct Get<'b> {
    /// Exact requested key, including an all-zero key.
    pub key: &'b [u8; 64],
    /// Requested concrete type or ANY0.
    pub block_type: u32,
    /// Original public route options.
    pub options: u32,
    /// Requested replication before service policy.
    pub replication: u32,
    /// Original plugin-specific query bytes.
    pub extended_query: &'b [u8],
}
/// Owned public monitor selectors. Nonzero flag values retain their wire width.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Monitor {
    /// Concrete block type or ANY0.
    pub block_type: u32,
    /// GET selection flag.
    pub get: u16,
    /// RESULT selection flag.
    pub result: u16,
    /// PUT selection flag.
    pub put: u16,
    /// Optional exact key, distinct from Some(all-zero).
    pub key: Option<[u8; 64]>,
}
impl Monitor {
    fn wire(&self) -> ipc::Monitor<'_> {
        ipc::Monitor {
            block_type: self.block_type,
            get: self.get,
            get_response: self.result,
            put: self.put,
            key: self.key.as_ref(),
        }
    }
    fn matches(&self, kind: MonitorKind, block: u32, key: &[u8; 64]) -> bool {
        (self.block_type == 0 || self.block_type == block)
            && self.key.as_ref().is_none_or(|k| k == key)
            && match kind {
                MonitorKind::Get => self.get != 0,
                MonitorKind::Result => self.result != 0,
                MonitorKind::Put => self.put != 0,
            }
    }
}
/// Which public monitor payload was actually received.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MonitorKind {
    /// Official149.
    Get,
    /// Official150.
    Result,
    /// Official151.
    Put,
}
/// Exact purpose of an original immutable output. This enum alone is not an attempt capability.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Action<'a> {
    /// Start/reconstruct this original logical GET on one physical epoch.
    Get(GetId<'a>),
    /// Stop this original logical GET.
    Stop(GetId<'a>),
    /// Original chunk of known hashes.
    Known {
        /// Original GET.
        get: GetId<'a>,
        /// Number of original hashes.
        count: usize,
    },
    /// Start/reconstruct this monitor registration.
    MonitorStart(MonitorId<'a>),
    /// Stop this monitor registration.
    MonitorStop(MonitorId<'a>),
    /// Request an observation, not an authenticated identity.
    Hello(HelloId<'a>),
    /// One original PUT, without a service acknowledgement.
    Put(OperationId<'a>),
    /// One original HELLO offer, without a service acknowledgement.
    Offer(OperationId<'a>),
}
/// Private original output capability; scalar fields cannot reconstruct one.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Attempt<'a> {
    serial: u64,
    epoch: Epoch<'a>,
    action: Action<'a>,
}
impl<'a> Attempt<'a> {
    /// Original physical stream.
    #[must_use]
    pub const fn epoch(self) -> Epoch<'a> {
        self.epoch
    }
    /// Actual logical action.
    #[must_use]
    pub const fn action(self) -> Action<'a> {
        self.action
    }
    /// Diagnostic identity only.
    #[must_use]
    pub const fn id(self) -> AttemptId<'a> {
        AttemptId {
            brand: self.epoch.brand,
            serial: self.serial,
        }
    }
}
/// One original immutable wire frame. Dropping it does not undo its issue;
/// finish its FIFO write or retire that original physical MQ.
pub struct Outbound<'a> {
    attempt: Attempt<'a>,
    frame: OwnedFrame,
}
impl<'a> Outbound<'a> {
    /// Original capability to settle only after an actual complete local write.
    #[must_use]
    pub const fn attempt(&self) -> Attempt<'a> {
        self.attempt
    }
    /// Exact official bytes with no private prefix.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.frame.bytes()
    }
    /// Move the unchanged storage and its erase-on-drop policy to native framing.
    #[must_use]
    pub fn into_parts(self) -> (Attempt<'a>, OwnedFrame) {
        (self.attempt, self.frame)
    }
}
/// Terminal local one-shot outcome; none means service processing or delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Every original frame byte was written to its original local MQ.
    Written,
    /// Cancellation suppressed the operation callback, but its original frame finished writing.
    CanceledWritten,
    /// Physical loss made the local write uncertain; it is never replayed.
    Lost,
    /// A canceled original frame was retired with its physical MQ.
    CanceledLost,
}
/// Original terminal notice, retained until explicitly taken.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Completion<'a> {
    /// Original logical operation.
    pub operation: OperationId<'a>,
    /// Original physical MQ owner, including pending bytes not yet issued.
    pub epoch: Option<Epoch<'a>>,
    /// Local outcome only.
    pub outcome: Outcome,
}
/// What cancellation did to the original owner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Cancel {
    /// Never-issued bytes were removed without a native effect.
    BeforeIssue,
    /// Already-issued bytes must finish their original FIFO or lose that MQ.
    Draining,
}
/// A complete input that did not address a live logical recipient.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Ignored {
    /// Unknown/canceled/old GET ID, key or type; it grants no query authority.
    Result,
    /// No current matching monitor.
    Monitor,
    /// No pending written HELLO observation on this physical epoch.
    Hello,
}
/// Provenance of a received public observation. Payload structure grants no
/// block/path/address authentication.
#[derive(Debug)]
pub enum Event<'a> {
    /// Actual original GET result, without BLOCK or path authenticity assertion.
    Result {
        /// Original logical GET.
        get: GetId<'a>,
        /// Whether this payload hash was already known.
        duplicate: bool,
        /// Whether bounded reconnect history retained its hash.
        remembered: bool,
    },
    /// Actual monitor frame delivered to these original local subscriptions.
    Monitor {
        /// Public kind.
        kind: MonitorKind,
        /// Current matching registrations.
        monitors: Vec<MonitorId<'a>>,
    },
    /// Actual public HELLO snapshot for these written observations.
    Hello {
        /// Original requests fulfilled by this current-MQ snapshot.
        requests: Vec<HelloId<'a>>,
    },
    /// Actual unrelated input was consumed without a fabricated callback.
    Ignored(Ignored),
}
/// Owned complete received observation; erased on drop. Borrowed decoding is
/// explicit and remains unverified protocol metadata.
pub struct Received<'a> {
    epoch: Epoch<'a>,
    event: Event<'a>,
    frame: OwnedFrame,
    result_payload_start: Option<usize>,
}
impl<'a> Received<'a> {
    /// Actual original physical stream.
    #[must_use]
    pub const fn epoch(&self) -> Epoch<'a> {
        self.epoch
    }
    /// Original logical recipients and bounded-history outcome.
    #[must_use]
    pub const fn event(&self) -> &Event<'a> {
        &self.event
    }
    /// Original complete bytes, empty only for explicitly ignored input.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        self.frame.bytes()
    }
    /// Capacity of the allocation holding this observation's complete bytes.
    #[must_use]
    pub fn retained_bytes(&self) -> usize {
        self.frame.retained_bytes()
    }
    /// Take the complete received bytes with their original allocation and
    /// erase-on-drop policy.
    #[must_use]
    pub fn into_frame(self) -> OwnedFrame {
        self.frame
    }
    /// Take the block bytes of an admitted RESULT145 without decoding its metadata again.
    ///
    /// Allocations fitting `maximum_bytes` and containing at most the block size
    /// plus the fixed RESULT header bytes are narrowed in place. Larger allocations
    /// are replaced with a compact copy. The block's authenticity is unchanged.
    ///
    /// # Errors
    /// Returns `Unsupported` for other events, `TooLarge` if the block exceeds
    /// `maximum_bytes`, or `Capacity` if compact backing cannot be allocated.
    pub fn into_result_payload(mut self, maximum_bytes: usize) -> Result<OwnedFrame, Error> {
        let start = self.result_payload_start.ok_or(Error::Unsupported)?;
        let end = self.frame.len();
        let len = end - start;
        if len > maximum_bytes {
            return Err(Error::TooLarge);
        }
        let retained = maximum_bytes.min(len + ipc::RESULT_FIXED_LEN);
        self.frame.retain_range(start..end, retained)?;
        Ok(self.frame)
    }
    /// Decode a RESULT145 without adding authenticity.
    pub fn result(&self) -> Result<ipc::ResultMessage<'_>, Error> {
        ipc::ResultMessage::decode(self.bytes())
    }
    /// Extract a structurally valid HELLO159 URL, including actual None absence.
    pub fn hello_url(&self) -> Result<Option<&[u8]>, Error> {
        match ipc::Request::decode(self.bytes())? {
            ipc::Request::HelloUrl(url) => Ok(url),
            _ => Err(Error::Unsupported),
        }
    }
}
/// Current bounded usage; counts are diagnostics rather than capabilities.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    /// Retained logical GETs including STOP drain.
    pub gets: usize,
    /// Retained monitor registrations including STOP drain.
    pub monitors: usize,
    /// Retained public HELLO requests.
    pub hellos: usize,
    /// Original one-shots, including untaken terminal notices.
    pub operations: usize,
    /// Issued original physical frames not fully written yet.
    pub attempts: usize,
    /// Charged GET headers, extension and result history capacity, and one-shots.
    pub source_bytes: usize,
    /// Permanent close state.
    pub closed: bool,
}
struct Registration<'a> {
    id: MonitorId<'a>,
    spec: Monitor,
    announced: Option<Epoch<'a>>,
    written: Option<Epoch<'a>>,
    canceled: bool,
    stop_issued: bool,
}
struct Observation<'a> {
    id: HelloId<'a>,
    announced: Option<Epoch<'a>>,
    written: Option<Epoch<'a>>,
    canceled: bool,
}
struct CommandSlot<'client, 'a> {
    client: &'client mut Client<'a>,
    epoch: Epoch<'a>,
    id: OperationId<'a>,
    retention: usize,
}

impl<'a> CommandSlot<'_, 'a> {
    fn commit(self, kind: CommandKind, frame: OwnedFrame) -> OperationId<'a> {
        debug_assert!(
            frame.retained_bytes() <= self.retention,
            "the owned frame must fit the command slot"
        );
        let client = self.client;
        client
            .commands
            .push_reserved(self.id, self.epoch, kind, frame, &mut client.sources);
        client.serial = self.id.serial;
        self.id
    }

    fn commit_checked(
        self,
        kind: CommandKind,
        frame: OwnedFrame,
    ) -> Result<OperationId<'a>, Error> {
        if frame.retained_bytes() > self.retention {
            return Err(Error::Capacity);
        }
        Ok(self.commit(kind, frame))
    }
}

#[derive(Clone, Copy)]
enum Selected {
    Query(queries::Work),
    Control(Control),
    Command(usize),
}

#[derive(Clone, Copy)]
enum Control {
    Monitor(usize, bool),
    Hello(usize),
}

impl Control {
    const fn size(self) -> usize {
        match self {
            Self::Monitor(..) => ipc::MONITOR_LEN,
            Self::Hello(_) => HEADER_LEN,
        }
    }
}

/// Bounded pure logical DHT client. The native host must retire original IO
/// before `lost`/`close`; no socket, task, callback or hidden RNG exists here.
pub struct Client<'a> {
    brand: Brand<'a>,
    limits: Limits,
    serial: u64,
    wire_serial: u64,
    wire_exhausted: bool,
    epoch: Option<Epoch<'a>>,
    queries: Queries<'a>,
    monitors: Vec<Registration<'a>>,
    hellos: Vec<Observation<'a>>,
    commands: Commands<'a>,
    // The privately minted Attempt already carries its action and epoch.
    // Keep only its never-reused serial in the FIFO of outstanding writes.
    attempts: VecDeque<u64>,
    sources: SourceBudget,
    domain: usize,
    monitor_cursor: usize,
    hello_cursor: usize,
    closed: bool,
}
impl<'a> Client<'a> {
    /// Initialize bounded metadata without allocating storage or performing native IO.
    pub fn new(instance: &'a mut Instance, limits: Limits) -> Result<Self, Error> {
        if !(ipc::CONTROL_FIXED_LEN + RESULT_HASH_BYTES..=MAX_MESSAGE_SIZE)
            .contains(&limits.frame_bytes)
            || limits.attempts == 0
        {
            return Err(Error::InvalidInput);
        }
        validate_array_capacity::<Registration<'_>>(limits.monitors)?;
        validate_array_capacity::<Observation<'_>>(limits.hellos)?;
        validate_array_capacity::<u64>(limits.attempts)?;
        let brand = Brand(instance);
        Ok(Self {
            brand,
            limits,
            serial: 0,
            wire_serial: 0,
            wire_exhausted: false,
            epoch: None,
            queries: Queries::new(brand, limits.gets)?,
            monitors: Vec::new(),
            hellos: Vec::new(),
            commands: Commands::new(brand, limits.operations)?,
            attempts: VecDeque::new(),
            sources: SourceBudget::new(limits.source_bytes),
            domain: 0,
            monitor_cursor: 0,
            hello_cursor: 0,
            closed: false,
        })
    }
    fn open(&self) -> Result<(), Error> {
        if self.closed {
            Err(Error::Closed)
        } else {
            Ok(())
        }
    }
    fn next_serial(&self) -> Result<u64, Error> {
        self.serial.checked_add(1).ok_or(Error::Overflow)
    }
    fn check_brand(&self, brand: Brand<'a>) -> Result<(), Error> {
        if self.brand == brand {
            Ok(())
        } else {
            Err(Error::InvalidInput)
        }
    }
    fn check_epoch(&self, epoch: Epoch<'a>) -> Result<(), Error> {
        self.open()?;
        self.check_brand(epoch.brand)?;
        if self.epoch == Some(epoch) {
            Ok(())
        } else {
            Err(Error::Stale)
        }
    }
    /// Adopt exactly one new physical MQ after old IO has really retired.
    pub fn connect(&mut self) -> Result<Epoch<'a>, Error> {
        self.open()?;
        if self.epoch.is_some() {
            return Err(Error::Conflict);
        }
        let serial = self.next_serial()?;
        let epoch = Epoch {
            brand: self.brand,
            serial,
        };
        self.serial = serial;
        self.epoch = Some(epoch);
        Ok(epoch)
    }
    /// Current physical stream, with no service/node identity assertion.
    #[must_use]
    pub const fn epoch(&self) -> Option<Epoch<'a>> {
        self.epoch
    }
    /// Whether another physical MQ can be attached.
    #[must_use]
    pub const fn connection_needed(&self) -> bool {
        !self.closed && self.epoch.is_none()
    }
    /// Admission assigns never-reused opaque correlation, starting with legal zero.
    pub fn get(&mut self, g: Get<'_>) -> Result<GetId<'a>, Error> {
        self.open()?;
        if self.queries.is_full() {
            return Err(Error::Capacity);
        }
        if self.wire_exhausted {
            return Err(Error::Overflow);
        }
        let serial = self.next_serial()?;
        let wire = ipc::RequestId(self.wire_serial.to_be_bytes());
        let message = ipc::Get {
            options: g.options,
            replication: g.replication,
            block_type: g.block_type,
            key: g.key,
            id: wire,
            extended_query: g.extended_query,
        };
        let id = GetId {
            brand: self.brand,
            serial,
        };
        self.queries
            .admit(id, message, self.limits.frame_bytes, &mut self.sources)?;
        self.serial = serial;
        if self.wire_serial == u64::MAX {
            self.wire_exhausted = true;
        } else {
            self.wire_serial += 1;
        }
        Ok(id)
    }
    /// Inspect only the original wire correlation data, never reconstruct authority.
    pub fn request_id(&self, id: GetId<'a>) -> Result<ipc::RequestId, Error> {
        self.open()?;
        self.queries.request_id(id)
    }
    /// Atomically retain all distinct explicit known hashes within both source limits.
    ///
    /// # Errors
    /// A canceled or invalid GET, exhausted byte or hash budget, or failed
    /// allocation leaves the original history and replay cursor unchanged.
    pub fn known(&mut self, id: GetId<'a>, hashes: &[[u8; 64]]) -> Result<(), Error> {
        self.open()?;
        self.queries
            .known(id, hashes, self.limits.known_per_get, &mut self.sources)
    }
    /// Stop the original query. Already issued bytes retain FIFO ownership.
    pub fn stop(&mut self, id: GetId<'a>) -> Result<Cancel, Error> {
        self.open()?;
        self.queries.stop(id, &mut self.sources)
    }
    /// Admit a public monitor; it is restored on replacement MQs.
    pub fn monitor(&mut self, spec: Monitor) -> Result<MonitorId<'a>, Error> {
        self.open()?;
        try_reserve_bounded(&mut self.monitors, self.limits.monitors, 1)?;
        let serial = self.next_serial()?;
        let id = MonitorId {
            brand: self.brand,
            serial,
        };
        self.monitors.push(Registration {
            id,
            spec,
            announced: None,
            written: None,
            canceled: false,
            stop_issued: false,
        });
        self.serial = serial;
        Ok(id)
    }
    /// Remove this original monitor, preserving any already-issued partial START.
    pub fn stop_monitor(&mut self, id: MonitorId<'a>) -> Result<Cancel, Error> {
        self.open()?;
        self.check_brand(id.brand)?;
        let i = self
            .monitors
            .iter()
            .position(|m| m.id == id)
            .ok_or(Error::Stale)?;
        if self.monitors[i].canceled {
            return Ok(Cancel::Draining);
        }
        if self.monitors[i].announced == self.epoch && self.epoch.is_some() {
            self.monitors[i].canceled = true;
            Ok(Cancel::Draining)
        } else {
            self.monitors.remove(i);
            Ok(Cancel::BeforeIssue)
        }
    }
    /// Request a public HELLO snapshot. This idempotent observation intent can
    /// be reissued on a fresh MQ; it is not replay of its original physical bytes.
    pub fn hello(&mut self) -> Result<HelloId<'a>, Error> {
        self.open()?;
        try_reserve_bounded(&mut self.hellos, self.limits.hellos, 1)?;
        let serial = self.next_serial()?;
        let id = HelloId {
            brand: self.brand,
            serial,
        };
        self.hellos.push(Observation {
            id,
            announced: None,
            written: None,
            canceled: false,
        });
        self.serial = serial;
        Ok(id)
    }
    /// Suppress this logical observation; an issued header still drains its MQ.
    pub fn cancel_hello(&mut self, id: HelloId<'a>) -> Result<Cancel, Error> {
        self.open()?;
        self.check_brand(id.brand)?;
        let i = self
            .hellos
            .iter()
            .position(|h| h.id == id)
            .ok_or(Error::Stale)?;
        if self.hellos[i].canceled {
            return Ok(Cancel::Draining);
        }
        if self.hellos[i].announced == self.epoch
            && self.hellos[i].written != self.epoch
            && self.epoch.is_some()
        {
            self.hellos[i].canceled = true;
            Ok(Cancel::Draining)
        } else {
            self.hellos.remove(i);
            Ok(Cancel::BeforeIssue)
        }
    }
    fn command_epoch(&self) -> Result<Epoch<'a>, Error> {
        self.open()?;
        self.epoch.ok_or(Error::NotReady)
    }

    fn command_slot(&mut self, wire_len: usize) -> Result<CommandSlot<'_, 'a>, Error> {
        let epoch = self.command_epoch()?;
        if self.commands.is_full() {
            return Err(Error::Capacity);
        }
        if wire_len > self.limits.frame_bytes {
            return Err(Error::TooLarge);
        }
        self.sources.check(wire_len)?;
        let id = OperationId {
            brand: self.brand,
            serial: self.next_serial()?,
        };
        self.commands.reserve()?;
        let retention = self.sources.remaining().min(self.limits.frame_bytes);
        Ok(CommandSlot {
            client: self,
            epoch,
            id,
            retention,
        })
    }
    /// Admit a nonempty original PUT only while an MQ exists. Completion means
    /// local full writing, never service acceptance, replication or durability.
    pub fn put(&mut self, p: ipc::Put<'_>) -> Result<OperationId<'a>, Error> {
        self.command_epoch()?;
        if p.payload.is_empty() {
            return Err(Error::InvalidInput);
        }
        let prefix = p.prefix()?;
        let slot = self.command_slot(prefix.frame_len())?;
        slot.commit_checked(
            CommandKind::Put,
            OwnedFrame::copy_from_parts(prefix.bytes(), p.payload)?,
        )
    }

    /// Admit a PUT backed by the suffix of an owned input frame.
    ///
    /// The declared PUT payload is exactly the bytes from `payload_offset` to
    /// the end of `source`. Reuse its allocation when the new header fits and
    /// the complete allocation fits the current source and frame budgets.
    /// Excess capacity beyond both wire lengths is compacted.
    ///
    /// # Errors
    /// Invalid lengths, unavailable command slots and exhausted source budgets
    /// return the original allocation unchanged, with no issued operation.
    pub fn put_from_frame(
        &mut self,
        prefix: &ipc::PutPrefix,
        mut source: OwnedFrame,
        payload_offset: usize,
    ) -> Result<OperationId<'a>, Rejected<OwnedFrame>> {
        let admitted = self.command_slot(prefix.frame_len()).and_then(|slot| {
            let payload_len = source
                .len()
                .checked_sub(payload_offset)
                .ok_or(Error::Truncated)?;
            if payload_len == 0 || payload_len != prefix.frame_len() - ipc::PUT_FIXED_LEN {
                return Err(Error::InvalidInput);
            }
            let retention = slot.retention.min(source.len().max(prefix.frame_len()));
            source.replace_prefix(payload_offset, prefix.bytes(), retention)?;
            Ok(slot)
        });
        match admitted {
            Ok(slot) => Ok(slot.commit(CommandKind::Put, source)),
            Err(reason) => Err(Rejected {
                reason,
                value: source,
            }),
        }
    }
    /// Offer a parsed, unexpired, signature-checked official URL. The returned
    /// coverage is MetadataOnly for v0.29.1; no address authenticity is inferred.
    #[cfg(feature = "hello-offer")]
    pub fn offer_hello(
        &mut self,
        url: &[u8],
        mut scratch: gnunet_hello::Scratch<'_>,
        limits: gnunet_hello::Limits,
        now: gnunet_types::AbsoluteTime,
    ) -> Result<(OperationId<'a>, gnunet_hello::SignatureCoverage), Error> {
        let n = url
            .len()
            .checked_add(HEADER_LEN + 1)
            .ok_or(Error::Overflow)?;
        let slot = self.command_slot(n)?;
        let hello = scratch.parse_url(url, limits)?;
        let checked = hello.verify_at(gnunet_hello::SignatureProfile::Gnunet029, now)?;
        let coverage = checked.coverage();
        let mut source = zeroize::Zeroizing::new(bytes(n)?);
        ipc::encode_hello(Some(url), false, &mut source)?;
        let operation =
            slot.commit_checked(CommandKind::Offer, OwnedFrame::from_zeroizing(source))?;
        Ok((operation, coverage))
    }
    /// Cancel an original one-shot notification. Issued immutable bytes must
    /// finish or lose that MQ; they are never silently swapped or replayed.
    pub fn cancel(&mut self, id: OperationId<'a>) -> Result<Cancel, Error> {
        self.open()?;
        self.commands.cancel(id, &mut self.sources)
    }
    /// Take one retained original terminal notice; metadata/source capacity is
    /// released only for this same logical operation.
    pub fn completion(&mut self) -> Option<Completion<'a>> {
        let completion = self.commands.completion(&mut self.sources)?;
        if self.closed {
            self.commands.release_if_empty();
        }
        Some(completion)
    }
    fn selected(&self) -> Option<(usize, Selected)> {
        let epoch = self.epoch?;
        if self.closed || self.attempts.len() == self.limits.attempts {
            return None;
        }
        for offset in 0..4 {
            let domain = (self.domain + offset) % 4;
            match domain {
                0 => {
                    if let Some(work) = self.queries.work(self.limits.frame_bytes) {
                        return Some((domain, Selected::Query(work)));
                    }
                }
                1 => {
                    for k in 0..self.monitors.len() {
                        let i = (self.monitor_cursor + k) % self.monitors.len();
                        let m = &self.monitors[i];
                        if (m.canceled && m.announced == Some(epoch) && !m.stop_issued)
                            || (!m.canceled && m.announced != Some(epoch))
                        {
                            return Some((
                                domain,
                                Selected::Control(Control::Monitor(i, m.canceled)),
                            ));
                        }
                    }
                }
                2 => {
                    for k in 0..self.hellos.len() {
                        let i = (self.hello_cursor + k) % self.hellos.len();
                        let h = &self.hellos[i];
                        if !h.canceled && h.announced != Some(epoch) {
                            return Some((domain, Selected::Control(Control::Hello(i))));
                        }
                    }
                }
                _ => {
                    if let Some(bytes) = self.commands.next_size() {
                        return Some((domain, Selected::Command(bytes)));
                    }
                }
            }
        }
        None
    }
    fn selected_size(&self, selected: Selected) -> usize {
        match selected {
            Selected::Query(work) => work.bytes,
            Selected::Control(control) => control.size(),
            Selected::Command(bytes) => bytes,
        }
    }
    /// Extent of the next fair immutable frame, without leasing or mutating it.
    #[must_use]
    pub fn next_size(&self) -> Option<usize> {
        self.selected().map(|(_, s)| self.selected_size(s))
    }
    /// Lease one fair immutable original frame after the host reserves its
    /// corresponding physical framing budget. Dropping it requires MQ retirement.
    pub fn outbound(&mut self) -> Result<Option<Outbound<'a>>, Error> {
        self.open()?;
        let Some((domain, selected)) = self.selected() else {
            return Ok(None);
        };
        let epoch = self.epoch.ok_or(Error::NotReady)?;
        let serial = self.next_serial()?;
        try_reserve_bounded_deque(&mut self.attempts, self.limits.attempts, 1)?;
        let (action, frame) = match selected {
            Selected::Query(work) => self.queries.issue(work, self.limits.frame_bytes)?,
            Selected::Control(control) => self.issue_control(control, epoch)?,
            Selected::Command(_) => self.commands.issue(epoch)?,
        };
        self.domain = (domain + 1) % 4;
        self.serial = serial;
        let attempt = Attempt {
            serial,
            epoch,
            action,
        };
        self.attempts.push_back(serial);
        Ok(Some(Outbound { attempt, frame }))
    }

    fn issue_control(
        &mut self,
        control: Control,
        epoch: Epoch<'a>,
    ) -> Result<(Action<'a>, OwnedFrame), Error> {
        let mut data = bytes(control.size())?;
        let action = match control {
            Control::Monitor(i, stop) => {
                self.monitors[i].spec.wire().encode(stop, &mut data)?;
                self.monitor_cursor = i + 1;
                if stop {
                    self.monitors[i].stop_issued = true;
                    Action::MonitorStop(self.monitors[i].id)
                } else {
                    self.monitors[i].announced = Some(epoch);
                    Action::MonitorStart(self.monitors[i].id)
                }
            }
            Control::Hello(i) => {
                ipc::encode_hello(None, true, &mut data)?;
                self.hello_cursor = i + 1;
                self.hellos[i].announced = Some(epoch);
                Action::Hello(self.hellos[i].id)
            }
        };
        Ok((action, OwnedFrame::new(data)))
    }
    /// Settle exactly the first original FIFO frame after its last native byte.
    /// A foreign or early/out-of-order report leaves every attempt unchanged.
    pub fn written(&mut self, attempt: Attempt<'a>) -> Result<Action<'a>, Error> {
        self.check_epoch(attempt.epoch)?;
        if self.attempts.front() != Some(&attempt.serial) {
            return Err(Error::Stale);
        }
        match attempt.action {
            Action::Get(id) => self.queries.start_written(id)?,
            Action::Stop(id) => self.queries.stop_written(id, &mut self.sources)?,
            Action::Known { get, .. } => self.queries.known_written(get)?,
            Action::MonitorStart(id) => {
                let m = self
                    .monitors
                    .iter_mut()
                    .find(|m| m.id == id)
                    .ok_or(Error::Stale)?;
                m.written = Some(attempt.epoch)
            }
            Action::MonitorStop(id) => {
                let i = self
                    .monitors
                    .iter()
                    .position(|m| m.id == id)
                    .ok_or(Error::Stale)?;
                self.monitors.remove(i);
            }
            Action::Hello(id) => {
                let i = self
                    .hellos
                    .iter()
                    .position(|h| h.id == id)
                    .ok_or(Error::Stale)?;
                if self.hellos[i].canceled {
                    self.hellos.remove(i);
                } else {
                    self.hellos[i].written = Some(attempt.epoch)
                }
            }
            Action::Put(id) | Action::Offer(id) => self.commands.written(id, attempt.epoch)?,
        };
        self.attempts.pop_front();
        reclaim_queue(&mut self.attempts);
        Ok(attempt.action)
    }
    /// Admit one complete borrowed frame, copying its bytes for live recipients.
    ///
    /// # Errors
    /// See [`Self::receive_input`].
    pub fn receive(&mut self, epoch: Epoch<'a>, input: &[u8]) -> Result<Received<'a>, Error> {
        self.receive_input(epoch, input.into())
    }
    /// Admit one complete frame for the current epoch, taking suitable backing storage.
    ///
    /// An ignored frame keeps its bytes in the caller's storage. A live recipient
    /// takes the original allocation if it fits the frame bound or receives a copy.
    ///
    /// # Errors
    /// Invalid epochs, malformed or unsupported frames, and capacity refusals
    /// leave the original bytes and logical receive state unchanged.
    pub fn receive_input(
        &mut self,
        epoch: Epoch<'a>,
        mut input: FrameInput<'_>,
    ) -> Result<Received<'a>, Error> {
        self.check_epoch(epoch)?;
        let bytes = input.bytes();
        if bytes.len() > self.limits.frame_bytes {
            return Err(Error::TooLarge);
        }
        let message_type = Frame::decode(bytes)?.header().message_type();
        let event = match message_type {
            message_type::DHT_CLIENT_RESULT => {
                let result = ipc::ResultMessage::decode(bytes)?;
                let Some(slot) = self.queries.result_target(&result) else {
                    return Ok(ignored(epoch, Ignored::Result));
                };
                let payload_offset = bytes.len() - result.payload.len();
                let (frame, (get, history)) =
                    input.try_retain_with(self.limits.frame_bytes, |bytes, _| {
                        self.queries.observe(
                            slot,
                            &bytes[payload_offset..],
                            self.limits.known_per_get,
                            &mut self.sources,
                        )
                    })?;
                return Ok(Received {
                    epoch,
                    event: Event::Result {
                        get,
                        duplicate: matches!(history, ResultHistory::Duplicate),
                        remembered: !matches!(history, ResultHistory::Untracked),
                    },
                    frame,
                    result_payload_start: Some(payload_offset),
                });
            }
            message_type::DHT_MONITOR_GET
            | message_type::DHT_MONITOR_GET_RESP
            | message_type::DHT_MONITOR_PUT => {
                let (kind, block, key) = match message_type {
                    message_type::DHT_MONITOR_GET => {
                        let m = ipc::MonitorGet::decode(bytes)?;
                        (MonitorKind::Get, m.block_type, m.key)
                    }
                    message_type::DHT_MONITOR_GET_RESP => {
                        let m = ipc::MonitorResult::decode(bytes)?;
                        (MonitorKind::Result, m.block_type, m.key)
                    }
                    _ => {
                        let m = ipc::MonitorPut::decode(bytes)?;
                        (MonitorKind::Put, m.block_type, m.key)
                    }
                };
                let monitors = collect_recipients(self.monitors.iter().filter_map(|m| {
                    (!m.canceled && m.written == Some(epoch) && m.spec.matches(kind, block, key))
                        .then_some(m.id)
                }))?;
                if monitors.is_empty() {
                    return Ok(ignored(epoch, Ignored::Monitor));
                }
                Event::Monitor { kind, monitors }
            }
            message_type::DHT_CLIENT_HELLO_URL => {
                let ipc::Request::HelloUrl(_) = ipc::Request::decode(bytes)? else {
                    return Err(Error::Malformed);
                };
                let ready = |h: &Observation<'a>| !h.canceled && h.written == Some(epoch);
                let requests = collect_recipients(
                    self.hellos.iter().filter_map(|h| ready(h).then_some(h.id)),
                )?;
                if requests.is_empty() {
                    return Ok(ignored(epoch, Ignored::Hello));
                }
                let frame = self.retain_input(input)?;
                self.hellos.retain(|h| !ready(h));
                return Ok(Received {
                    epoch,
                    event: Event::Hello { requests },
                    frame,
                    result_payload_start: None,
                });
            }
            _ => return Err(Error::Unsupported),
        };
        Ok(Received {
            epoch,
            event,
            frame: self.retain_input(input)?,
            result_payload_start: None,
        })
    }
    fn retain_input(&self, mut input: FrameInput<'_>) -> Result<OwnedFrame, Error> {
        let frame = input.try_retain(self.limits.frame_bytes)?;
        Ok(frame)
    }
    /// Retire one original physical MQ after the host has stopped all its IO.
    /// GET/filter/monitor/observation intent survives; one-shots never replay.
    pub fn lost(&mut self, epoch: Epoch<'a>) -> Result<(), Error> {
        self.check_epoch(epoch)?;
        self.epoch = None;
        self.attempts.clear();
        reclaim_queue(&mut self.attempts);
        self.monitors.retain(|m| !m.canceled);
        self.hellos.retain(|h| !h.canceled);
        self.queries.lost(&mut self.sources);
        for m in &mut self.monitors {
            m.announced = None;
            m.written = None;
            m.stop_issued = false
        }
        for h in &mut self.hellos {
            h.announced = None;
            h.written = None
        }
        self.commands.finish_lost();
        Ok(())
    }
    /// Permanently close after native retirement. Outstanding original one-shot
    /// notices remain drainable; no further epoch or operation can be created.
    pub fn close(&mut self) {
        self.closed = true;
        self.epoch = None;
        self.attempts = VecDeque::new();
        self.queries.close(&mut self.sources);
        self.monitors = Vec::new();
        self.hellos = Vec::new();
        self.commands.finish_lost();
        self.commands.release_if_empty();
    }
    /// Read bounded logical usage without reconstructing any capability.
    #[must_use]
    pub fn snapshot(&self) -> Snapshot {
        Snapshot {
            gets: self.queries.len(),
            monitors: self.monitors.len(),
            hellos: self.hellos.len(),
            operations: self.commands.len(),
            attempts: self.attempts.len(),
            source_bytes: self.sources.used(),
            closed: self.closed,
        }
    }
}
fn ignored<'a>(epoch: Epoch<'a>, reason: Ignored) -> Received<'a> {
    Received {
        epoch,
        event: Event::Ignored(reason),
        frame: OwnedFrame::new(Vec::new()),
        result_payload_start: None,
    }
}
fn collect_recipients<T>(mut ids: impl Iterator<Item = T> + Clone) -> Result<Vec<T>, Error> {
    let Some(first) = ids.next() else {
        return Ok(Vec::new());
    };
    let mut recipients = reserved(1 + ids.clone().count())?;
    recipients.push(first);
    recipients.extend(ids);
    Ok(recipients)
}
fn reserved<T>(n: usize) -> Result<Vec<T>, Error> {
    let mut v = Vec::new();
    v.try_reserve_exact(n).map_err(|_| Error::Capacity)?;
    Ok(v)
}
fn bytes(n: usize) -> Result<Vec<u8>, Error> {
    let mut v = reserved(n)?;
    v.resize(n, 0);
    Ok(v)
}
