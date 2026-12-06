//! Bounded official PEERSTORE service state and explicit storage port.
#![no_std]
#![forbid(unsafe_code)]
#[cfg(feature = "alloc")]
extern crate alloc;

mod buffer;
#[cfg(feature = "alloc")]
mod frames;
mod monitor_queue;
mod schedule;
mod selector;
mod slots;

use buffer::{ControlFrame, RecordBytes};
use core::{cell::Cell, ptr};
#[cfg(feature = "alloc")]
pub use frames::{OutputFrame, PreparedFrame, ScanRow, StoreFrame};
use gnunet_types::Error;
pub use gnunet_wire::official::peerstore::{
    Envelope, Filter, Iteration, MAX_ROUND, Monitor, Record, Request, Response,
};
use gnunet_wire::official::{
    FrameParts, MAX_MESSAGE_SIZE,
    peerstore::{RECORD_PREFIX, RecordEncoding},
};
use monitor_queue::{MonitorQueue, Notice};
pub use monitor_queue::{MonitorQueueLimits, MonitorSlot};
use schedule::{Index, Lane, Links, Schedule, Source};
#[cfg(feature = "alloc")]
pub use selector::ScanQuery;
use selector::{SelectorInput, SelectorSlot};
use slots::{Row as SlotRow, Slots};
/// Stable one-service allocation domain. Tokens contain no wire authority.
#[derive(Debug, Default)]
pub struct Instance {
    next: Cell<u64>,
}
impl Instance {
    /// Fresh explicit service domain.
    #[must_use]
    pub const fn new() -> Self {
        Self { next: Cell::new(0) }
    }
}
/// Original actual accepted MQ allocation.
#[derive(Clone, Copy, Debug)]
pub struct Client<'id> {
    domain: &'id Instance,
    index: usize,
    generation: u64,
}
impl PartialEq for Client<'_> {
    fn eq(&self, o: &Self) -> bool {
        ptr::eq(self.domain, o.domain) && self.index == o.index && self.generation == o.generation
    }
}
impl Eq for Client<'_> {}
impl Client<'_> {
    /// Local diagnostic allocation; never a wire id.
    #[must_use]
    pub const fn value(self) -> u64 {
        self.generation
    }

    /// Local slot offset for parallel connection tables. Compare the full token
    /// before using a slot, since a retired offset can be reused.
    #[must_use]
    pub const fn slot_offset(self) -> usize {
        self.index
    }
}
/// Original immutable output, inseparable from its accepted MQ allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Output<'id> {
    client: Client<'id>,
    serial: u64,
}
impl<'id> Output<'id> {
    /// Original actual accepted MQ.
    #[must_use]
    pub const fn client(self) -> Client<'id> {
        self.client
    }
}
/// Original STORE effect bound to retained immutable original record bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Store<'id> {
    client: Client<'id>,
    serial: u64,
    rid: u32,
}
impl<'id> Store<'id> {
    /// Original actual accepted MQ.
    #[must_use]
    pub const fn client(self) -> Client<'id> {
        self.client
    }
    /// Original official request id.
    #[must_use]
    pub const fn request_id(self) -> u32 {
        self.rid
    }
}
#[derive(Clone, Copy, Debug)]
struct StoreState {
    serial: u64,
    rid: u32,
    outcome_unknown: bool,
}
/// Original immutable storage-scan cursor, tied to one operation allocation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Scan<'id> {
    client: Client<'id>,
    slot: usize,
    serial: u64,
    after: u64,
}
impl<'id> Scan<'id> {
    /// Original actual accepted MQ.
    #[must_use]
    pub const fn client(self) -> Client<'id> {
        self.client
    }
    /// Original actual backend cursor.
    #[must_use]
    pub const fn after(self) -> u64 {
        self.after
    }
}
/// Borrowed scan request for an eligible operation before storage admission.
pub struct ScanRequest<'a, 'id> {
    /// Original operation/cursor token.
    pub scan: Scan<'id>,
    /// Original retained selector bytes.
    pub filter: Filter<'a>,
}
/// Original physical-loss metadata. A queued/written record is not app delivery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Loss<'id> {
    /// Original accepted source.
    pub client: Client<'id>,
    /// Original output still retained at stop.
    pub pending: Option<Output<'id>>,
    /// Actual MQ admission was reported.
    pub queued: bool,
    /// Actual positive native write was reported.
    pub exposed: bool,
    /// An actual STORE outcome remained unknown.
    pub unknown_store: Option<u32>,
    /// Original admitted storage effect still owned independently of this MQ.
    pub pending_store: Option<Store<'id>>,
}
/// One client row with a single active frame and optional deferred monitor storage.
#[derive(Debug)]
pub struct ClientSlot<'a> {
    generation: u64,
    live: bool,
    pending: Pending,
    fault: Option<Error>,
    bytes: RecordBytes<'a>,
    monitor_queue: MonitorQueue<'a>,
    schedule: Source,
}
impl<'a> ClientSlot<'a> {
    /// Empty client row with a caller-supplied record buffer.
    #[must_use]
    pub const fn new(bytes: &'a mut [u8]) -> Self {
        Self::empty(RecordBytes::borrowed(bytes), MonitorQueue::empty())
    }

    /// Supply separate storage for credited monitor updates behind the active frame.
    #[must_use]
    pub const fn with_monitor_queue(
        bytes: &'a mut [u8],
        backlog: &'a mut [MonitorSlot<'a>],
    ) -> Self {
        Self::empty(
            RecordBytes::borrowed(bytes),
            MonitorQueue::borrowed(backlog),
        )
    }

    /// Empty client row that allocates record bytes on demand up to `record_bytes`.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub const fn lazy(record_bytes: usize) -> Self {
        Self::empty(RecordBytes::lazy(record_bytes), MonitorQueue::growing())
    }

    const fn empty(bytes: RecordBytes<'a>, monitor_queue: MonitorQueue<'a>) -> Self {
        Self {
            generation: 0,
            live: false,
            pending: Pending::Idle,
            fault: None,
            bytes,
            monitor_queue,
            schedule: Source::new(),
        }
    }

    fn finish_pending(&mut self) {
        self.bytes.clear();
        self.pending = Pending::Idle;
    }
}
impl SlotRow for ClientSlot<'_> {
    #[cfg(feature = "alloc")]
    fn lazy(bytes: usize) -> Self {
        ClientSlot::lazy(bytes)
    }

    fn reset(&mut self) {
        self.finish_pending();
        self.monitor_queue.clear();
        self.live = false;
        self.fault = None;
        self.schedule = Source::new();
    }
}
#[derive(Clone, Copy, Debug)]
struct Operation {
    client: usize,
    generation: u64,
    rid: u32,
    monitor: bool,
    serial: u64,
    seq: u64,
    credit: u64,
    phase: OperationPhase,
}

impl Operation {
    const fn record_id(self) -> u32 {
        if self.monitor { 0 } else { self.rid }
    }

    const fn wants_scan(self) -> bool {
        matches!(self.phase, OperationPhase::Snapshot) && self.credit != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum OperationPhase {
    Snapshot,
    Scanning,
    Sync,
    Live,
}
/// One iterator or monitor row and its bounded filter bytes.
#[derive(Debug)]
pub struct OperationSlot<'a> {
    selector: SelectorSlot<'a>,
    state: Option<Operation>,
    owner_link: Links,
    scan_link: Links,
}
impl<'a> OperationSlot<'a> {
    /// Empty row with a caller-supplied buffer for the combined filter bytes.
    #[must_use]
    pub const fn new(bytes: &'a mut [u8]) -> Self {
        Self {
            selector: SelectorSlot::borrowed(bytes),
            state: None,
            owner_link: Links::new(),
            scan_link: Links::new(),
        }
    }

    /// Empty row that allocates filter bytes on demand up to `filter_bytes`.
    #[cfg(feature = "alloc")]
    #[must_use]
    pub const fn lazy(filter_bytes: usize) -> Self {
        Self {
            selector: SelectorSlot::lazy(filter_bytes),
            state: None,
            owner_link: Links::new(),
            scan_link: Links::new(),
        }
    }

    fn clear(&mut self) {
        self.selector.clear();
        self.state = None;
        self.owner_link = Links::new();
        self.scan_link = Links::new();
    }
}
impl SlotRow for OperationSlot<'_> {
    #[cfg(feature = "alloc")]
    fn lazy(bytes: usize) -> Self {
        OperationSlot::lazy(bytes)
    }

    fn reset(&mut self) {
        self.clear();
    }
}

#[derive(Debug)]
enum Pending {
    Idle,
    Scan(Index),
    Store(StoreState),
    Output(Reply),
}
impl Pending {
    const fn is_idle(&self) -> bool {
        matches!(self, Self::Idle)
    }
}

#[derive(Debug)]
struct Reply {
    serial: u64,
    body: ReplyBody,
    phase: WritePhase,
}
#[derive(Debug)]
enum ReplyBody {
    Record,
    Control(ControlFrame),
    #[cfg(feature = "alloc")]
    SharedRecord(frames::SharedRecordFrame),
}

fn record_envelope(rid: u32, record: Record<'_>) -> Envelope<'_> {
    Envelope {
        rid,
        options: 0,
        reserved: 0,
        record,
    }
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum WritePhase {
    Prepared,
    Scheduled,
    Queued,
    Exposed,
}

impl WritePhase {
    const fn admitted(self) -> bool {
        matches!(self, Self::Queued | Self::Exposed)
    }
}
/// Explicit native-independent storage facts; serials are positive and never
/// reused within this storage namespace, including after durable restart.
#[derive(Clone, Copy, Debug)]
pub struct Row<'a> {
    /// Actual backend sequence, not an IPC RID.
    pub sequence: u64,
    /// Original retained opaque record.
    pub record: Record<'a>,
}
/// Actual storage boundary. Only Ok from store may mean committed. Every error
/// except OutcomeUnknown guarantees no mutation; OutcomeUnknown forbids success
/// and fresh storage work until the original backend resolves or stops.
pub trait Storage {
    /// Commit one MULTIPLE or REPLACE atomically, retaining monotonic sequence.
    fn store(&mut self, record: Record<'_>, replace: bool) -> Result<u64, Error>;
    /// First actual matching UID strictly after the original cursor. No expiry
    /// hiding is inferred: expiration is the explicit maintenance operation.
    fn next(&self, filter: Filter<'_>, after: u64) -> Result<Option<Row<'_>>, Error>;
    /// Atomically expire only records with expiry strictly below now.
    fn expire(&mut self, now: u64) -> Result<u64, Error>;
}
/// Frame and backlog bounds shared by all client rows.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum encoded RECORD/STORE frame including header.
    pub record_bytes: usize,
    /// Per-monitor bounds for live updates waiting behind the active frame.
    pub monitor_queue: MonitorQueueLimits,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            record_bytes: MAX_MESSAGE_SIZE,
            monitor_queue: MonitorQueueLimits::default(),
        }
    }
}
/// The original pending output, which can be borrowed in wire order.
pub struct Prepared<'a, 'id> {
    /// Private original effect token.
    pub output: Output<'id>,
    /// Immutable response slices; a record may split after its fixed prefix.
    pub frame: FrameParts<'a>,
}
/// Bounded service owner. Store, scan and expiry are explicit port calls.
pub struct Service<'id, 'slots, 'bytes> {
    domain: &'id Instance,
    clients: Slots<'slots, ClientSlot<'bytes>>,
    operations: Slots<'slots, OperationSlot<'bytes>>,
    limits: Limits,
    next_output: u64,
    schedule: Schedule,
}
#[cfg(feature = "alloc")]
impl<'id> Service<'id, 'static, 'static> {
    /// Construct finite connection and operation tables that allocate only on
    /// admission. A live operation may hold up to `filter_bytes` selector bytes.
    pub fn new_growing(
        domain: &'id mut Instance,
        clients: usize,
        operations: usize,
        filter_bytes: usize,
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::validate_limits(clients, operations, limits)?;
        Ok(Self::with_slots(
            domain,
            Slots::growing(clients, limits.record_bytes)?,
            Slots::growing(operations, filter_bytes)?,
            limits,
        ))
    }
}
impl<'id, 'slots, 'bytes> Service<'id, 'slots, 'bytes> {
    /// Borrow bounded client and operation rows. Each client row must accept at
    /// least `limits.record_bytes` so one client cannot occupy another's slot.
    ///
    /// # Errors
    /// Returns [`Error::InvalidInput`] for empty tables, in-use rows or invalid
    /// frame limits.
    pub fn new(
        domain: &'id mut Instance,
        clients: &'slots mut [ClientSlot<'bytes>],
        operations: &'slots mut [OperationSlot<'bytes>],
        limits: Limits,
    ) -> Result<Self, Error> {
        Self::validate_limits(clients.len(), operations.len(), limits)?;
        if clients
            .iter()
            .any(|s| s.live || s.bytes.limit() < limits.record_bytes)
            || operations.iter().any(|s| s.state.is_some())
        {
            return Err(Error::InvalidInput);
        }
        Ok(Self::with_slots(
            domain,
            Slots::Fixed(clients),
            Slots::Fixed(operations),
            limits,
        ))
    }
    fn validate_limits(clients: usize, operations: usize, limits: Limits) -> Result<(), Error> {
        if clients == 0
            || operations == 0
            || !(RECORD_PREFIX..=MAX_MESSAGE_SIZE).contains(&limits.record_bytes)
        {
            return Err(Error::InvalidInput);
        }
        Index::new(clients - 1)?;
        Index::new(operations - 1)?;
        Ok(())
    }
    fn with_slots(
        domain: &'id mut Instance,
        clients: Slots<'slots, ClientSlot<'bytes>>,
        operations: Slots<'slots, OperationSlot<'bytes>>,
        limits: Limits,
    ) -> Self {
        Self {
            domain,
            clients,
            operations,
            limits,
            next_output: 0,
            schedule: Schedule::default(),
        }
    }
    /// Maximum actual MQ count allowed by this owner.
    #[must_use]
    pub fn client_capacity(&self) -> usize {
        self.clients.capacity()
    }
    /// Whether this service already owns any attached clients.
    #[must_use]
    pub fn has_clients(&self) -> bool {
        match &self.clients {
            Slots::Fixed(rows) => rows.iter().any(|row| row.live),
            #[cfg(feature = "alloc")]
            Slots::Growing { rows, .. } => !rows.is_empty(),
        }
    }
    /// Complete immutable record frame limit.
    #[must_use]
    pub const fn record_capacity(&self) -> usize {
        self.limits.record_bytes
    }
    fn next_serial(&self) -> Result<u64, Error> {
        self.domain.next.get().checked_add(1).ok_or(Error::Overflow)
    }
    fn index(&self, c: Client<'id>) -> Result<usize, Error> {
        if !ptr::eq(c.domain, self.domain) {
            return Err(Error::StaleGeneration);
        }
        let s = self.clients.get(c.index).ok_or(Error::StaleGeneration)?;
        if !s.live || s.generation != c.generation {
            return Err(Error::StaleGeneration);
        }
        Ok(c.index)
    }
    fn client(&self, index: usize, generation: u64) -> Client<'id> {
        Client {
            domain: self.domain,
            index,
            generation,
        }
    }
    /// Admit only after an actual accepted MQ exists.
    pub fn attach(&mut self) -> Result<Client<'id>, Error> {
        self.attach_reserved(None)
    }

    /// Attach at the next vacant slot, checked against an external reservation.
    /// This lets a caller use the same slot in a parallel connection table.
    ///
    /// # Errors
    /// Returns a conflict if `offset` is not the next vacant slot, or a capacity
    /// or overflow error if no new client can be admitted.
    pub fn attach_at(&mut self, offset: usize) -> Result<Client<'id>, Error> {
        self.attach_reserved(Some(offset))
    }

    fn attach_reserved(&mut self, offset: Option<usize>) -> Result<Client<'id>, Error> {
        let generation = self.next_serial()?;
        let index = self.clients.admit(
            |row| !row.live,
            |slot, row| {
                if offset.is_some_and(|expected| slot != expected) {
                    return Err(Error::Conflict);
                }
                row.generation = generation;
                row.live = true;
                row.fault = None;
                Ok(())
            },
        )?;
        self.domain.next.set(generation);
        Ok(self.client(index, generation))
    }
    fn enqueue(&mut self, index: usize, response: Response<'_>) -> Result<(), Error> {
        match response {
            Response::Record(envelope) => self.enqueue_record(index, &envelope.prepare_record()?),
            Response::StoreResult { .. } | Response::IterateEnd { .. } | Response::MonitorSync => {
                let serial = self.output_serial(index, response.encoded_len()?)?;
                self.publish_reply(
                    index,
                    serial,
                    ReplyBody::Control(ControlFrame::encode(response)?),
                )
            }
        }
    }

    fn output_serial(&self, index: usize, length: usize) -> Result<u64, Error> {
        if !self.clients.row(index)?.pending.is_idle() {
            return Err(Error::WouldBlock);
        }
        if length > self.limits.record_bytes {
            return Err(Error::TooLarge);
        }
        self.next_output.checked_add(1).ok_or(Error::Overflow)
    }

    fn enqueue_record(&mut self, index: usize, record: &RecordEncoding<'_>) -> Result<(), Error> {
        let length = record.encoded_len();
        let serial = self.output_serial(index, length)?;
        self.clients.row_mut(index)?.bytes.retain_record(record)?;
        self.publish_reply(index, serial, ReplyBody::Record)
    }

    fn publish_reply(&mut self, index: usize, serial: u64, body: ReplyBody) -> Result<(), Error> {
        self.prepare_reply(index, serial, body)?;
        self.update_source(index)
    }

    fn prepare_reply(&mut self, index: usize, serial: u64, body: ReplyBody) -> Result<(), Error> {
        self.clients.row_mut(index)?.pending = Pending::Output(Reply {
            serial,
            body,
            phase: WritePhase::Prepared,
        });
        self.next_output = serial;
        Ok(())
    }

    fn promote_monitor(&mut self, index: usize) -> Result<(), Error> {
        let serial = self.output_serial(index, 0)?;
        let row = self.clients.row_mut(index)?;
        let body = row.monitor_queue.promote(&mut row.bytes)?;
        self.prepare_reply(index, serial, body)
    }

    fn start(
        &mut self,
        client: Client<'id>,
        rid: u32,
        filter: Filter<'_>,
        monitor: bool,
        phase: OperationPhase,
    ) -> Result<(), Error> {
        let selector = SelectorInput::new(filter)?;
        let duplicate = if monitor {
            self.clients.row(client.index)?.schedule.monitor.is_some()
        } else {
            self.iterator(client, rid).is_some()
        };
        if duplicate {
            return Err(Error::Conflict);
        }
        let serial = self.next_serial()?;
        let slot = self.operations.admit(
            |row| row.state.is_none() && row.selector.limit() >= selector.len(),
            |_, row| {
                row.selector.retain(selector)?;
                row.state = Some(Operation {
                    client: client.index,
                    generation: client.generation,
                    rid,
                    monitor,
                    serial,
                    seq: 0,
                    credit: 1,
                    phase,
                });
                Ok(())
            },
        )?;
        self.domain.next.set(serial);
        self.register_operation(slot)
    }
    /// Accept one complete original official request. STORE success follows only
    /// actual committed storage, then preserves independent live-monitor credit.
    pub fn receive(
        &mut self,
        client: Client<'id>,
        request: Request<'_>,
        storage: &mut impl Storage,
    ) -> Result<(), Error> {
        if let Request::Store(e) = request {
            let effect = self.begin_store(client, e)?;
            let result = storage.store(e.record, e.options == 1);
            return self.complete_store(effect, e.record, result);
        }
        self.receive_control(client, request)
    }
    /// Accept a non-STORE control without accessing a storage implementation.
    /// Native storage submission/completion is a separate original effect port.
    pub fn receive_control(
        &mut self,
        client: Client<'id>,
        request: Request<'_>,
    ) -> Result<(), Error> {
        let index = self.index(client)?;
        if self.clients.row(index)?.fault.is_some() {
            return Err(Error::Cancelled);
        }
        request.encoded_len()?;
        match request {
            Request::Store(_) => return Err(Error::InvalidInput),
            Request::IterateStart(i) => {
                self.start(client, i.rid, i.filter, false, OperationPhase::Snapshot)?;
            }
            Request::MonitorStart(m) => {
                let phase = if m.iterate_first {
                    OperationPhase::Snapshot
                } else {
                    OperationPhase::Sync
                };
                self.start(client, m.rid, m.filter, true, phase)?;
            }
            Request::IterateStop { rid } => {
                if let Some(slot) = self.iterator(client, rid) {
                    self.retire_operation(slot)?;
                }
            }
            Request::IterateNext { rid, limit } => {
                if limit == 0 {
                    return Err(Error::InvalidInput);
                }
                let slot = self.iterator(client, rid).ok_or(Error::StaleGeneration)?;
                let o = self
                    .operations
                    .row_mut(slot.offset())?
                    .state
                    .as_mut()
                    .ok_or(Error::StaleGeneration)?;
                // An ordered NEXT replaces a finished round, never overwrites
                // still-unemitted credit from a pipelined overlapping round.
                if o.credit != 0 {
                    return Err(Error::WouldBlock);
                }
                o.credit = limit.min(MAX_ROUND);
                self.update_scan(slot.offset())?;
            }
            Request::MonitorNext { limit } => {
                let slot = self
                    .clients
                    .row(index)?
                    .schedule
                    .monitor
                    .ok_or(Error::StaleGeneration)?;
                let o = self
                    .operations
                    .row_mut(slot.offset())?
                    .state
                    .as_mut()
                    .ok_or(Error::StaleGeneration)?;
                let credit = o
                    .credit
                    .checked_add(limit.min(MAX_ROUND))
                    .ok_or(Error::Overflow)?;
                credit
                    .checked_add(u64::from(o.phase == OperationPhase::Scanning))
                    .ok_or(Error::Overflow)?;
                o.credit = credit;
                self.update_scan(slot.offset())?;
            }
        }
        Ok(())
    }
    fn notify(&mut self, record: Record<'_>) -> Result<(), Error> {
        self.notify_with(record, core::convert::identity)
    }

    fn notify_with<'record>(
        &mut self,
        record: Record<'record>,
        prepare: impl FnOnce(Notice<'record>) -> Notice<'record>,
    ) -> Result<(), Error> {
        let mut prepare = Some(prepare);
        let mut notice = None;
        let mut next = self.schedule.first_monitor();
        while let Some(slot) = next {
            let row = self.operations.row(slot.offset())?;
            next = row.owner_link.next;
            let o = row.state.ok_or(Error::StaleGeneration)?;
            if o.credit == 0 || self.clients.row(o.client)?.fault.is_some() {
                continue;
            }
            let filter = row.selector.filter().ok_or(Error::StaleGeneration)?;
            if !filter.matches(record) {
                continue;
            }
            if let Some(prepare) = prepare.take() {
                notice = Some(prepare(Notice::new(record)?));
            }
            let notice = notice.as_mut().ok_or(Error::NotReady)?;
            match self.stage_notice(o.client, notice) {
                Ok(()) => {
                    self.operations
                        .row_mut(slot.offset())?
                        .state
                        .as_mut()
                        .ok_or(Error::StaleGeneration)?
                        .credit -= 1;
                    self.update_scan(slot.offset())?;
                }
                Err(Error::Capacity | Error::TooLarge) => {
                    self.fault_source(o.client, Error::Capacity)?;
                }
                Err(e) => return Err(e),
            }
        }
        Ok(())
    }

    fn stage_notice(&mut self, client: usize, notice: &mut Notice<'_>) -> Result<(), Error> {
        if notice.encoded_len() > self.limits.record_bytes {
            return Err(Error::TooLarge);
        }
        let row = self.clients.row(client)?;
        if row.pending.is_idle() && row.monitor_queue.is_empty() && !self.needs_sync(row) {
            let serial = self.output_serial(client, notice.encoded_len())?;
            let body = notice.stage(&mut self.clients.row_mut(client)?.bytes)?;
            return self.prepare_reply(client, serial, body);
        }
        self.clients.row_mut(client)?.monitor_queue.push(
            notice,
            self.limits.monitor_queue,
            self.limits.record_bytes,
        )
    }

    /// Retain the original STORE before actual backend admission. Rollback is
    /// permitted only if the actual external port refused it without admission.
    pub fn begin_store(
        &mut self,
        client: Client<'id>,
        e: Envelope<'_>,
    ) -> Result<Store<'id>, Error> {
        let (effect, record) = self.validate_store(client, e)?;
        self.retain_store(effect, |body| body.retain_record(&record))?;
        Ok(effect)
    }

    fn validate_store<'a>(
        &self,
        client: Client<'id>,
        e: Envelope<'a>,
    ) -> Result<(Store<'id>, RecordEncoding<'a>), Error> {
        let i = self.index(client)?;
        let row = self.clients.row(i)?;
        if row.fault.is_some() {
            return Err(Error::Cancelled);
        }
        if !row.pending.is_idle() {
            return Err(Error::WouldBlock);
        }
        if e.record.subsystem.is_none() || e.record.key.is_none() {
            return Err(Error::Malformed);
        }
        let record = e.prepare_store()?;
        if record.encoded_len() > self.limits.record_bytes {
            return Err(Error::TooLarge);
        }
        let effects = u64::try_from(self.operations.capacity())
            .map_err(|_| Error::Overflow)?
            .checked_add(1)
            .ok_or(Error::Overflow)?;
        self.next_output
            .checked_add(effects)
            .ok_or(Error::Overflow)?;
        let serial = self.next_serial()?;
        Ok((
            Store {
                client,
                serial,
                rid: e.rid,
            },
            record,
        ))
    }

    fn retain_store<T>(
        &mut self,
        effect: Store<'id>,
        stage: impl FnOnce(&mut RecordBytes<'bytes>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let row = self.clients.row_mut(effect.client.index)?;
        let retained = stage(&mut row.bytes)?;
        row.pending = Pending::Store(StoreState {
            serial: effect.serial,
            rid: effect.rid,
            outcome_unknown: false,
        });
        self.domain.next.set(effect.serial);
        self.update_source(effect.client.index)?;
        Ok(retained)
    }
    fn pending_store(&self, effect: Store<'id>) -> Result<(usize, StoreState), Error> {
        let i = self.index(effect.client)?;
        let Pending::Store(state) = self.clients.row(i)?.pending else {
            return Err(Error::StaleGeneration);
        };
        if state.serial != effect.serial || state.rid != effect.rid {
            return Err(Error::StaleGeneration);
        }
        Ok((i, state))
    }
    /// Only the actual port's never-admitted refusal permits this rollback.
    pub fn store_unsubmitted(&mut self, effect: Store<'id>) -> Result<(), Error> {
        let (i, state) = self.pending_store(effect)?;
        if state.outcome_unknown {
            return Err(Error::OutcomeUnknown);
        }
        self.clients.row_mut(i)?.finish_pending();
        self.update_source(i)
    }
    /// Apply the actual external storage outcome to the exact retained original
    /// record. A foreign result/record cannot change the current generation.
    pub fn complete_store(
        &mut self,
        effect: Store<'id>,
        record: Record<'_>,
        result: Result<u64, Error>,
    ) -> Result<(), Error> {
        let (i, state) = self.pending_store(effect)?;
        let row = self.clients.row(i)?;
        let Request::Store(original) = Request::decode(row.bytes.as_slice())? else {
            return Err(Error::StaleGeneration);
        };
        if original.record != record {
            return Err(Error::Conflict);
        }
        self.apply_store(i, state, result, |service| service.notify(record))
    }

    fn apply_store(
        &mut self,
        index: usize,
        state: StoreState,
        result: Result<u64, Error>,
        notify: impl FnOnce(&mut Self) -> Result<(), Error>,
    ) -> Result<(), Error> {
        if result == Ok(0) {
            return Err(Error::Replay);
        }
        if result == Err(Error::OutcomeUnknown) {
            self.clients.row_mut(index)?.pending = Pending::Store(StoreState {
                outcome_unknown: true,
                ..state
            });
            return Err(Error::OutcomeUnknown);
        }
        let serial = self.next_output.checked_add(1).ok_or(Error::Overflow)?;
        let reply = ControlFrame::encode(Response::StoreResult {
            rid: state.rid,
            result: if result.is_ok() { 1 } else { -1 },
        })?;
        self.clients.row_mut(index)?.bytes.clear();
        self.publish_reply(index, serial, ReplyBody::Control(reply))?;
        if result.is_ok() {
            notify(self)?
        }
        Ok(())
    }
    /// Notify live monitors about a storage commit without a live original IPC
    /// STORE. This emits no STORE result or request receipt.
    pub fn externally_committed(&mut self, record: Record<'_>) -> Result<(), Error> {
        self.notify(record)
    }
    /// Produce at most one local monitor SYNC whose no-iteration start was
    /// actually accepted. Existing-record scans use the separate external port.
    pub fn progress(&mut self) -> Result<bool, Error> {
        let Some(client) = self.schedule.first(Lane::Sync) else {
            return Ok(false);
        };
        let client = client.offset();
        let slot = self
            .clients
            .row(client)?
            .schedule
            .monitor
            .ok_or(Error::StaleGeneration)?;
        self.enqueue(client, Response::MonitorSync)?;
        let op = self
            .operations
            .row_mut(slot.offset())?
            .state
            .as_mut()
            .ok_or(Error::StaleGeneration)?;
        op.phase = OperationPhase::Live;
        Ok(true)
    }
    /// Select one eligible cursor and its filter before reserving storage credit.
    pub fn scan_request(&mut self) -> Option<ScanRequest<'_, 'id>> {
        self.scan_request_where(|_| true)
    }

    /// Select an eligible cursor from sources whose external scan port can admit it.
    /// Declining a source leaves its original cursor and credit pending.
    pub fn scan_request_where(
        &mut self,
        available: impl FnMut(Client<'id>) -> bool,
    ) -> Option<ScanRequest<'_, 'id>> {
        let (slot, op) = self.choose_scan(available)?;
        let slot = slot.offset();
        let filter = self.operations.get(slot)?.selector.filter()?;
        Some(ScanRequest {
            scan: Scan {
                client: self.client(op.client, op.generation),
                slot,
                serial: op.serial,
                after: op.seq,
            },
            filter,
        })
    }
    fn scan_state(&self, scan: Scan<'id>) -> Result<Operation, Error> {
        let i = self.index(scan.client)?;
        let o = self
            .operations
            .get(scan.slot)
            .and_then(|s| s.state)
            .ok_or(Error::StaleGeneration)?;
        if o.client != i
            || o.generation != scan.client.generation
            || o.serial != scan.serial
            || o.seq != scan.after
        {
            return Err(Error::StaleGeneration);
        }
        Ok(o)
    }
    /// Reserve exactly one original record credit for an actual admitted scan;
    /// concurrent live notifications cannot spend that same reserved credit.
    pub fn scan_started(&mut self, scan: Scan<'id>) -> Result<(), Error> {
        self.start_scan(scan, |_| Ok(()))
    }

    /// Reserve one record credit and obtain an independent query for a worker.
    /// A growing row shares its selector; a fixed row copies its caller-owned bytes.
    ///
    /// # Errors
    ///
    /// A stale cursor, unavailable credit or failed allocation leaves credit unchanged.
    #[cfg(feature = "alloc")]
    pub fn start_scan_query(&mut self, scan: Scan<'id>) -> Result<ScanQuery, Error> {
        self.start_scan(scan, |selector| selector.query(scan.after))
    }

    fn start_scan<T>(
        &mut self,
        scan: Scan<'id>,
        prepare: impl FnOnce(&SelectorSlot<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        let operation = self.scan_state(scan)?;
        let client = self.clients.row(operation.client)?;
        if !client.pending.is_idle() || client.fault.is_some() {
            return Err(Error::WouldBlock);
        }
        let index = Index::new(scan.slot)?;
        let row = self.operations.row_mut(scan.slot)?;
        let state = row.state.as_mut().ok_or(Error::StaleGeneration)?;
        if !state.wants_scan() {
            return Err(Error::WouldBlock);
        }
        let query = prepare(&row.selector)?;
        state.phase = OperationPhase::Scanning;
        state.credit -= 1;
        self.clients.row_mut(operation.client)?.pending = Pending::Scan(index);
        self.update_scan(scan.slot)?;
        Ok(query)
    }
    /// Port refused this original scan without admission; refund its reservation.
    pub fn scan_unsubmitted(&mut self, scan: Scan<'id>) -> Result<(), Error> {
        let o = self.scan_state(scan)?;
        if o.phase != OperationPhase::Scanning {
            return Err(Error::InvalidInput);
        }
        let credit = o.credit.checked_add(1).ok_or(Error::Overflow)?;
        let op = self
            .operations
            .row_mut(scan.slot)?
            .state
            .as_mut()
            .ok_or(Error::StaleGeneration)?;
        op.phase = OperationPhase::Snapshot;
        op.credit = credit;
        self.clients.row_mut(o.client)?.pending = Pending::Idle;
        self.update_scan(scan.slot)
    }
    /// Finish an actual scan in its reserved output slot.
    /// STOP/reuse makes the original receipt stale.
    pub fn complete_scan(
        &mut self,
        scan: Scan<'id>,
        result: Result<Option<Row<'_>>, Error>,
    ) -> Result<(), Error> {
        self.apply_scan(scan, result, |service, o, row| {
            service.validate_scan_row(scan, row)?;
            service.enqueue(
                o.client,
                Response::Record(record_envelope(o.record_id(), row.record)),
            )?;
            Ok(row.sequence)
        })
    }

    fn validate_scan_row(&self, scan: Scan<'id>, row: Row<'_>) -> Result<(), Error> {
        let selector = &self.operations.row(scan.slot)?.selector;
        if !selector
            .filter()
            .ok_or(Error::StaleGeneration)?
            .matches(row.record)
        {
            return Err(Error::Conflict);
        }
        if row.sequence <= scan.after {
            return Err(Error::Replay);
        }
        Ok(())
    }

    fn apply_scan<T>(
        &mut self,
        scan: Scan<'id>,
        result: Result<Option<T>, Error>,
        stage_record: impl FnOnce(&mut Self, Operation, T) -> Result<u64, Error>,
    ) -> Result<(), Error> {
        let o = self.scan_state(scan)?;
        if o.phase != OperationPhase::Scanning {
            return Err(Error::InvalidInput);
        }
        let slot = Index::new(scan.slot)?;
        let owner = self.clients.row_mut(o.client)?;
        if !matches!(owner.pending, Pending::Scan(active) if active == slot) {
            return Err(Error::StaleGeneration);
        }
        owner.pending = Pending::Idle;
        let result = self.stage_scan_result(scan, o, result, stage_record);
        // An invalid or unresolved receipt leaves the original reservation in
        // place so it can neither be overwritten nor mistaken for completion.
        if result.is_err() && self.clients.row(o.client)?.pending.is_idle() {
            self.clients.row_mut(o.client)?.pending = Pending::Scan(slot);
        }
        result
    }

    fn stage_scan_result<T>(
        &mut self,
        scan: Scan<'id>,
        o: Operation,
        result: Result<Option<T>, Error>,
        stage_record: impl FnOnce(&mut Self, Operation, T) -> Result<u64, Error>,
    ) -> Result<(), Error> {
        let row = match result {
            Ok(row) => row,
            Err(Error::OutcomeUnknown) => return Err(Error::OutcomeUnknown),
            Err(reason) => {
                if o.monitor {
                    self.fault_source(o.client, reason)?;
                    self.retire_operation(Index::new(scan.slot)?)?;
                    return Ok(());
                }
                self.enqueue(
                    o.client,
                    Response::IterateEnd {
                        rid: o.rid,
                        result: -1,
                    },
                )?;
                self.retire_operation(Index::new(scan.slot)?)?;
                return Ok(());
            }
        };
        if let Some(row) = row {
            match stage_record(self, o, row) {
                Ok(sequence) => {
                    let op = self
                        .operations
                        .row_mut(scan.slot)?
                        .state
                        .as_mut()
                        .ok_or(Error::StaleGeneration)?;
                    op.seq = sequence;
                    op.phase = OperationPhase::Snapshot;
                    self.update_scan(scan.slot)?;
                }
                Err(reason @ (Error::TooLarge | Error::Capacity)) => {
                    self.fault_source(o.client, reason)?;
                    self.retire_operation(Index::new(scan.slot)?)?;
                }
                Err(e) => return Err(e),
            }
        } else {
            self.enqueue(
                o.client,
                if o.monitor {
                    Response::MonitorSync
                } else {
                    Response::IterateEnd {
                        rid: o.rid,
                        result: 1,
                    }
                },
            )?;
            if o.monitor {
                let credit = o.credit.checked_add(1).ok_or(Error::Overflow)?;
                let op = self
                    .operations
                    .row_mut(scan.slot)?
                    .state
                    .as_mut()
                    .ok_or(Error::StaleGeneration)?;
                op.phase = OperationPhase::Live;
                op.credit = credit;
                self.update_scan(scan.slot)?;
            } else {
                self.retire_operation(Index::new(scan.slot)?)?;
            }
        }
        Ok(())
    }
    /// Convenience synchronous port for pure/model/in-process storage. Native
    /// production uses the same original scan receipt with an explicit worker.
    pub fn pump(&mut self, storage: &impl Storage) -> Result<bool, Error> {
        if self.progress()? {
            return Ok(true);
        }
        let Some(request) = self.scan_request() else {
            return Ok(false);
        };
        let scan = request.scan;
        let result = storage.next(request.filter, scan.after);
        self.scan_started(scan)?;
        self.complete_scan(scan, result)?;
        Ok(true)
    }
    /// Actual monitor classification used by official soft shutdown: a monitor
    /// MQ does not extend the service's lifetime. No peer identity is implied.
    pub fn is_monitor(&self, client: Client<'id>) -> Result<bool, Error> {
        let index = self.index(client)?;
        Ok(self.clients.row(index)?.schedule.monitor.is_some())
    }
    /// Actual bounded maintenance, independent of any application MQ credit.
    pub fn expire(&mut self, storage: &mut impl Storage, now: u64) -> Result<u64, Error> {
        storage.expire(now)
    }
    /// A slow monitor's explicit finite-buffer refusal. Caller closes only this
    /// actual MQ after callbacks; no success/credit or silent loss is fabricated.
    pub fn fault(&self) -> Option<(Client<'id>, Error)> {
        let index = self.schedule.first(Lane::Fault)?.offset();
        let source = self.clients.get(index)?;
        Some((self.client(index, source.generation), source.fault?))
    }
    /// Take one readiness notice for a newly prepared output. Its original frame
    /// stays retained until the caller reports its write or detaches the source.
    ///
    /// # Errors
    /// Returns a stale-generation error if the scheduled source is absent.
    pub fn take_ready_output(&mut self) -> Result<Option<Client<'id>>, Error> {
        let Some(index) = self.schedule.first(Lane::Output) else {
            return Ok(None);
        };
        let index = index.offset();
        let source = self.clients.row_mut(index)?;
        let Pending::Output(reply) = &mut source.pending else {
            return Err(Error::StaleGeneration);
        };
        reply.phase = WritePhase::Scheduled;
        let generation = source.generation;
        self.set_lane(index, None)?;
        Ok(Some(self.client(index, generation)))
    }
    /// View one original immutable output without claiming MQ admission.
    pub fn output(&self, client: Client<'id>) -> Result<Option<Prepared<'_, 'id>>, Error> {
        let source = self.clients.row(self.index(client)?)?;
        let Pending::Output(reply) = &source.pending else {
            return Ok(None);
        };
        Ok(Some(Prepared {
            output: Output {
                client,
                serial: reply.serial,
            },
            frame: match &reply.body {
                ReplyBody::Record => FrameParts::new(source.bytes.as_slice(), &[]),
                ReplyBody::Control(frame) => FrameParts::new(frame.as_slice(), &[]),
                #[cfg(feature = "alloc")]
                ReplyBody::SharedRecord(frame) => frame.parts(),
            }?,
        }))
    }
    fn reply(&mut self, output: Output<'id>) -> Result<&mut Reply, Error> {
        let i = self.index(output.client)?;
        if let Pending::Output(reply) = &mut self.clients.row_mut(i)?.pending
            && reply.serial == output.serial
        {
            return Ok(reply);
        }
        Err(Error::StaleGeneration)
    }
    /// Actual immutable frame was admitted by its original physical MQ.
    pub fn queued(&mut self, output: Output<'id>) -> Result<(), Error> {
        let reply = self.reply(output)?;
        if reply.phase.admitted() {
            return Err(Error::Conflict);
        }
        reply.phase = WritePhase::Queued;
        self.update_source(output.client.index)
    }
    /// Actual positive write on the original immutable frame.
    pub fn exposed(&mut self, output: Output<'id>) -> Result<(), Error> {
        let reply = self.reply(output)?;
        if !reply.phase.admitted() {
            return Err(Error::InvalidInput);
        }
        reply.phase = WritePhase::Exposed;
        Ok(())
    }
    /// Full original frame was written; release the original response.
    pub fn written(&mut self, output: Output<'id>) -> Result<(), Error> {
        if self.reply(output)?.phase != WritePhase::Exposed {
            return Err(Error::InvalidInput);
        }
        self.clients.row_mut(output.client.index)?.finish_pending();
        self.update_source(output.client.index)
    }
    /// Detach only after the original physical source stopped. Iterators/monitor
    /// are canceled; an already committed STORE is never rolled back/replayed.
    pub fn detach(&mut self, client: Client<'id>) -> Result<Loss<'id>, Error> {
        let i = self.index(client)?;
        let source = self.clients.row(i)?;
        let mut loss = Loss {
            client,
            pending: None,
            queued: false,
            exposed: false,
            unknown_store: None,
            pending_store: None,
        };
        match &source.pending {
            Pending::Idle | Pending::Scan(_) => {}
            Pending::Store(store) => {
                loss.unknown_store = store.outcome_unknown.then_some(store.rid);
                loss.pending_store = Some(Store {
                    client,
                    serial: store.serial,
                    rid: store.rid,
                });
            }
            Pending::Output(reply) => {
                loss.pending = Some(Output {
                    client,
                    serial: reply.serial,
                });
                loss.queued = reply.phase.admitted();
                loss.exposed = reply.phase == WritePhase::Exposed;
            }
        }
        self.clients.row_mut(i)?.monitor_queue.clear();
        self.retire_operations(i)?;
        self.clients.retire(i)?;
        Ok(loss)
    }
}

#[cfg(test)]
mod tests;
