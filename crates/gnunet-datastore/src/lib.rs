//! Official local DATASTORE semantics over Rust backend ports.
//! The owner starts no service, socket or task and supports caller-owned storage.
#![no_std]
#![forbid(unsafe_code)]
#[cfg(feature = "alloc")]
extern crate alloc;
pub mod backend;
mod storage;
mod work;
use backend::{
    BackendError, ENTRY_OVERHEAD, Failure, Lifecycle, Maintenance, MaintenancePolicy, Usage,
};
use gnunet_types::Error;
use gnunet_wire::official::{
    AbsoluteTime, MAX_MESSAGE_SIZE,
    datastore::{MAX_VALUE_BYTES, Request, Response, Status},
};
pub use storage::{ClientSlot, ReservationSlot};
use storage::{Clients, Reservations, ReserveError};
pub use work::{Command, Completion, Dispatch, ReplyBuffer, WorkId};

/// Minimum caller buffer for any status request, including all bounded diagnostics.
pub const STATUS_BUFFER_BYTES: usize = 128;
/// Caller buffer large enough for any query result.
pub const QUERY_BUFFER_BYTES: usize = MAX_MESSAGE_SIZE;

/// The storage a request needs before it can affect the service or backend.
#[derive(Clone, Copy)]
pub enum ReplyKind {
    /// DROP defers its effect to shutdown and produces no reply.
    None,
    /// A fixed STATUS, potentially followed by a diagnostic.
    Status,
    /// DATA_END or one DATA reply sized after row selection.
    Query,
}

impl ReplyKind {
    /// Classify a decoded official request.
    #[must_use]
    pub const fn for_request(request: Request<'_>) -> Self {
        match request {
            Request::Drop => Self::None,
            Request::Get { .. } | Request::ZeroAnonymity { .. } | Request::Replication => {
                Self::Query
            }
            Request::Reserve { .. }
            | Request::Release { .. }
            | Request::Put(_)
            | Request::Remove { .. } => Self::Status,
        }
    }

    /// Initial buffer requirement, before selecting a DATA result.
    #[must_use]
    pub const fn buffer_bytes(self) -> usize {
        match self {
            Self::None => 0,
            Self::Status => STATUS_BUFFER_BYTES,
            Self::Query => gnunet_wire::official::HEADER_LEN,
        }
    }
}

/// Initial reply space needed at admission. An actual DATA requires its full
/// encoded size before the backend reads its value or decrements its score.
#[must_use]
pub const fn required_output(request: Request<'_>) -> usize {
    ReplyKind::for_request(request).buffer_bytes()
}
/// Exclusive nonzero-sized identity storage for one service owner lifetime.
#[derive(Debug, Default)]
pub struct Instance {
    _private: u8,
}
impl Instance {
    /// Fresh identity storage; it introduces no field on the official wire.
    #[must_use]
    pub const fn new() -> Self {
        Self { _private: 0 }
    }
}
/// Original local physical client identity, never a peer identity or request RID.
#[derive(Clone, Copy, Debug)]
pub struct ClientId<'a> {
    owner: &'a Instance,
    serial: u64,
    slot: usize,
}
impl PartialEq for ClientId<'_> {
    fn eq(&self, other: &Self) -> bool {
        core::ptr::eq(self.owner, other.owner) && self.serial == other.serial
    }
}
impl Eq for ClientId<'_> {}
/// Service policy. Cache space follows the official quota/8 policy.
#[derive(Clone, Copy, Debug)]
pub struct Config {
    /// Logical value bytes plus the official 256-byte entry charge.
    pub quota_bytes: u64,
    /// Local accepted PUT payload limit, at most the u16 IPC payload limit.
    pub max_value_bytes: usize,
    /// Finite reclamation work in each atomic PUT transaction.
    pub max_put_evictions: usize,
    /// Finite reclamation work in each explicit maintenance slice.
    pub max_maintenance_evictions: usize,
}
impl Default for Config {
    fn default() -> Self {
        Self {
            quota_bytes: 1024 * 1024 * 1024,
            max_value_bytes: MAX_VALUE_BYTES,
            max_put_evictions: 4096,
            max_maintenance_evictions: 64,
        }
    }
}
/// Caller-supplied entropy, acquired before backend mutation. No private random
/// wire field is introduced and no process-global RNG is hidden in this owner.
pub trait Entropy {
    /// Actual fresh random bits, or the original source refusal.
    fn next_u64(&mut self) -> Result<u64, Error>;
}
/// Preserved native/backend cause, independent of the intentionally small wire diagnostic.
#[derive(Debug)]
pub enum Fault<E> {
    /// Original backend error, including its commit stage and certainty.
    Backend(E),
    /// Original random-source refusal.
    Entropy(Error),
}
/// Explicit maintenance refusal versus the original backend cause.
#[derive(Debug)]
pub enum WorkError<E> {
    /// Closed/fenced owner or invalid local quota accounting.
    Protocol(Error),
    /// Actual backend error, preserving commit certainty and original cause.
    Backend(E),
}
/// A complete retained response, an actual no-response DROP, or an uncertain
/// backend commit requiring physical close rather than a false failure STATUS.
#[derive(Debug)]
pub enum ReplyAction<E> {
    /// Send exactly this prefix of the caller-owned reply buffer.
    Reply {
        /// Actual encoded official frame bytes.
        bytes: usize,
        /// Actual local cause if the service returned a negative/empty reply.
        fault: Option<Fault<E>>,
    },
    /// DROP only marks drop-on-shutdown; it neither sends ACK nor immediately clears data.
    NoReply,
    /// Do not send a fabricated STATUS/DATA_END; retire the physical connection.
    /// Every later request is refused until external backend recovery and a new owner.
    Close {
        /// Original uncertain backend cause.
        fault: Fault<E>,
    },
}
/// Observable service accounting, distinct from disk pages and private journal files.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Accounting {
    /// Configured hard logical quota.
    pub quota_bytes: u64,
    /// Official quota/8 cache margin.
    pub cache_bytes: u64,
    /// Bytes plus entry overhead still held by actual client reservations.
    pub reserved_bytes: u64,
    /// Current authoritative backend logical charge.
    pub used_bytes: u64,
    /// Current public admission hint; no time freshness is implied.
    pub min_expiration: AbsoluteTime,
    /// A prior DROP requires clearing the backend at service shutdown.
    pub drop_on_shutdown: bool,
    /// An actual uncertain backend commit forbids further ordinary replies.
    pub fenced: bool,
}
/// Complete service owner, with an allocation-free caller-owned storage option.
/// The host must serialize this owner
/// with one matching backend in a dedicated worker, and physically close each
/// actual connection before disconnect. Backend recovery must retire all old
/// connections and reconstruct the owner; no unsafe fence-clear API exists.
pub struct Service<'id, 'slots> {
    owner: &'id Instance,
    clients: Clients<'slots>,
    reservations: Reservations<'slots>,
    config: Config,
    client_serial: u64,
    work_serial: u64,
    work: Option<work::Pending>,
    min_expiration: AbsoluteTime,
    drop_on_shutdown: bool,
    fenced: bool,
    closed: bool,
}

#[cfg(feature = "alloc")]
impl<'id> Service<'id, 'static> {
    /// Bind bounded storage that grows as clients connect and reserve quota.
    /// The configured limits are checked without allocating rows up front.
    pub fn new_growing(
        instance: &'id mut Instance,
        client_limit: usize,
        reservation_limit: usize,
        config: Config,
    ) -> Result<Self, Error> {
        Self::validate(client_limit, config)?;
        Ok(Self::from_storage(
            instance,
            Clients::growing(client_limit)?,
            Reservations::growing(reservation_limit)?,
            config,
        ))
    }
}

impl<'id, 'slots> Service<'id, 'slots> {
    /// Bind initialized caller slots. The caller supplies a ready/recovered backend
    /// for all later calls; changing datasets under an active owner is invalid.
    pub fn new(
        instance: &'id mut Instance,
        clients: &'slots mut [ClientSlot],
        reservations: &'slots mut [ReservationSlot],
        config: Config,
    ) -> Result<Self, Error> {
        Self::validate(clients.len(), config)?;
        Ok(Self::from_storage(
            instance,
            Clients::fixed(clients),
            Reservations::fixed(reservations),
            config,
        ))
    }
    fn validate(client_limit: usize, config: Config) -> Result<(), Error> {
        if client_limit == 0 || config.max_value_bytes > MAX_VALUE_BYTES {
            return Err(Error::InvalidInput);
        }
        Ok(())
    }
    fn from_storage(
        instance: &'id mut Instance,
        clients: Clients<'slots>,
        reservations: Reservations<'slots>,
        config: Config,
    ) -> Self {
        Self {
            owner: instance,
            clients,
            reservations,
            config,
            client_serial: 0,
            work_serial: 0,
            work: None,
            min_expiration: AbsoluteTime::from_micros(0),
            drop_on_shutdown: false,
            fenced: false,
            closed: false,
        }
    }
    fn validate_client(&self, client: ClientId<'id>) -> Result<(), Error> {
        if core::ptr::eq(client.owner, self.owner)
            && self.clients.matches(client.slot, client.serial)
        {
            Ok(())
        } else {
            Err(Error::Stale)
        }
    }
    /// Attach one actually accepted local connection, without a START handshake.
    pub fn connect(&mut self) -> Result<ClientId<'id>, Error> {
        if self.closed {
            return Err(Error::Closed);
        }
        if self.fenced {
            return Err(Error::OutcomeUnknown);
        }
        let serial = self.client_serial.checked_add(1).ok_or(Error::Overflow)?;
        let slot = self.clients.attach(serial)?;
        self.client_serial = serial;
        Ok(ClientId {
            owner: self.owner,
            serial,
            slot,
        })
    }
    /// Release all remaining quota of this actual retired connection.
    /// This remains available while fenced; it sends no fabricated service ACK.
    pub fn disconnect(&mut self, client: ClientId<'id>) -> Result<u64, Error> {
        self.validate_client(client)?;
        if self
            .work
            .as_ref()
            .is_some_and(|work| work.client == client.serial)
        {
            return Err(Error::WouldBlock);
        }
        let released = self.reservations.disconnect(client.serial)?;
        self.clients.detach(client.slot);
        Ok(released)
    }
    /// Current accounting. When fenced, backend usage is only its last known
    /// value and cannot be interpreted as authority to acknowledge new work.
    pub fn accounting(&self, backend: &impl Lifecycle) -> Result<Accounting, Error> {
        Ok(Accounting {
            quota_bytes: self.config.quota_bytes,
            cache_bytes: self.config.quota_bytes / 8,
            reserved_bytes: self.reservations.total(),
            used_bytes: backend.usage().charged()?,
            min_expiration: self.min_expiration,
            drop_on_shutdown: self.drop_on_shutdown,
            fenced: self.fenced,
        })
    }
    fn policy(
        &self,
        now: AbsoluteTime,
        reserved: u64,
        maximum: usize,
    ) -> Result<MaintenancePolicy, Error> {
        let ceiling = self
            .config
            .quota_bytes
            .checked_sub(reserved)
            .ok_or(Error::InvalidInput)?;
        Ok(MaintenancePolicy {
            now,
            ceiling_bytes: ceiling,
            target_bytes: ceiling.saturating_sub(self.config.quota_bytes / 8),
            max_evictions: maximum,
        })
    }
    fn record_hint(&mut self, maintenance: Maintenance) {
        if let Some(expiration) = maintenance.min_expiration {
            self.min_expiration = expiration;
        }
    }
    fn status<E>(
        &self,
        output: &mut [u8],
        code: i32,
        message: Option<&[u8]>,
        hint: AbsoluteTime,
        fault: Option<Fault<E>>,
    ) -> Result<ReplyAction<E>, Error> {
        let bytes = Response::Status(Status {
            code,
            min_expiration: hint,
            message,
        })
        .encode(output)?;
        Ok(ReplyAction::Reply { bytes, fault })
    }
    fn empty<E>(
        &self,
        output: &mut [u8],
        fault: Option<Fault<E>>,
    ) -> Result<ReplyAction<E>, Error> {
        Ok(ReplyAction::Reply {
            bytes: Response::End.encode(output)?,
            fault,
        })
    }
    fn backend_failure<E: BackendError>(
        &mut self,
        error: E,
        output: &mut [u8],
        status: Option<i32>,
        hint: AbsoluteTime,
    ) -> Result<ReplyAction<E>, Error> {
        if error.certainty() == Failure::Unknown {
            self.fenced = true;
            return Ok(ReplyAction::Close {
                fault: Fault::Backend(error),
            });
        }
        match status {
            Some(code) => self.status(
                output,
                code,
                Some(b"Datastore backend operation failed\0"),
                hint,
                Some(Fault::Backend(error)),
            ),
            None => self.empty(output, Some(Fault::Backend(error))),
        }
    }
    fn reserve<E>(
        &mut self,
        client: ClientId<'id>,
        amount: u64,
        entries: u32,
        usage: Usage,
        output: &mut [u8],
    ) -> Result<ReplyAction<E>, Error> {
        let cost = amount.checked_add(u64::from(entries) * ENTRY_OVERHEAD);
        let used = usage.charged()?;
        let fits = cost.is_some_and(|cost| {
            u128::from(used) + u128::from(self.reservations.total()) + u128::from(cost)
                <= u128::from(self.config.quota_bytes)
        });
        if !fits {
            return self.status(
                output,
                0,
                Some(b"Insufficient space to satisfy request\0"),
                self.min_expiration,
                None,
            );
        }
        let cost = cost.ok_or(Error::Overflow)?;
        match self.reservations.reserve(client.serial, cost) {
            Ok(rid) => self.status(output, rid, None, self.min_expiration, None),
            Err(ReserveError::Capacity) => self.status(
                output,
                -1,
                Some(b"Reservation capacity exhausted\0"),
                self.min_expiration,
                None,
            ),
            Err(ReserveError::Identifiers) => self.status(
                output,
                -1,
                Some(b"Reservation identifiers exhausted\0"),
                self.min_expiration,
                None,
            ),
            Err(ReserveError::Accounting(error)) => Err(error),
        }
    }
    /// Run one explicit bounded expiry/cache slice on the dedicated backend
    /// worker. Any uncertain commit fences every subsequent ordinary request.
    pub fn maintain<B: Lifecycle>(
        &mut self,
        backend: &mut B,
        now: AbsoluteTime,
    ) -> Result<Maintenance, WorkError<B::Error>> {
        if self.closed {
            return Err(WorkError::Protocol(Error::Closed));
        }
        if self.fenced {
            return Err(WorkError::Protocol(Error::OutcomeUnknown));
        }
        if self.work.is_some() {
            return Err(WorkError::Protocol(Error::WouldBlock));
        }
        let policy = self
            .policy(
                now,
                self.reservations.total(),
                self.config.max_maintenance_evictions,
            )
            .map_err(WorkError::Protocol)?;
        let result = backend.maintain(policy);
        match result {
            Ok(report) => {
                self.record_hint(report);
                Ok(report)
            }
            Err(error) => {
                if error.certainty() == Failure::Unknown {
                    self.fenced = true;
                }
                Err(WorkError::Backend(error))
            }
        }
    }
    /// Permanently stop this owner and release connection accounting. Only an
    /// actual prior DROP clears a healthy backend, without a wire ACK. Recovery
    /// is required before another mutation if the original outcome is unknown.
    pub fn shutdown<B: Lifecycle>(&mut self, backend: &mut B) -> Result<bool, WorkError<B::Error>> {
        if self.work.is_some() {
            return Err(WorkError::Protocol(Error::WouldBlock));
        }
        self.closed = true;
        self.clients.clear();
        self.reservations.clear();
        if !self.drop_on_shutdown {
            return Ok(false);
        }
        if self.fenced {
            return Err(WorkError::Protocol(Error::OutcomeUnknown));
        }
        match backend.drop_all() {
            Ok(()) => {
                self.drop_on_shutdown = false;
                Ok(true)
            }
            Err(error) => {
                if error.certainty() == Failure::Unknown {
                    self.fenced = true;
                }
                Err(WorkError::Backend(error))
            }
        }
    }
}
