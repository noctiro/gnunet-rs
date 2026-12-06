use gnunet_namecache::Stats;
use gnunet_resources::PackedSlot;
use gnunet_service_runtime::{
    accepted::SocketEvent,
    clock::RuntimeClock,
    credentials::UnixAccess,
    service::{PeerAddress, ServiceOptions},
};
use gnunet_types::Error as Fault;
use std::{io, path::PathBuf, rc::Rc, sync::Arc, time::Duration};

/// Explicit storage selection for a NAMECACHE service.
#[derive(Debug)]
pub enum Backend {
    /// Bounded volatile memory with no state to recover.
    Memory,
    /// Private local storage with exclusive writer ownership.
    Local(LocalStorage),
    /// Validated PostgreSQL settings for the original database session.
    #[cfg(feature = "postgres")]
    Postgres(Box<gnunet_postgres_host::Settings>),
}

impl Backend {
    /// Backend name used in service diagnostics.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Memory => "volatile-memory",
            Self::Local(local) => local.name(),
            #[cfg(feature = "postgres")]
            Self::Postgres(_) => "postgres",
        }
    }

    /// Whether normal shutdown retains state for the next service instance.
    #[must_use]
    pub const fn is_persistent(&self) -> bool {
        !matches!(self, Self::Memory)
    }
}

/// Private file selected for NAMECACHE's local persistent storage.
#[derive(Clone, Debug)]
pub enum LocalStorage {
    /// One atomically published, versioned flat file.
    Flat(PathBuf),
    /// One transactionally updated SQLite database.
    #[cfg(feature = "sqlite")]
    Sqlite(PathBuf),
}

impl LocalStorage {
    /// The official backend selector used for startup diagnostics.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Flat(_) => "flat",
            #[cfg(feature = "sqlite")]
            Self::Sqlite(_) => "sqlite",
        }
    }
}
/// Actual original error. No native failure is replaced with a cache success.
#[derive(Debug)]
pub enum Error {
    /// Core/protocol/resource failure.
    Protocol(Fault),
    /// Original native IO failure.
    Io(io::Error),
    /// Original process clock failure.
    Clock(Fault),
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Protocol(e) => write!(f, "NAMECACHE protocol: {e}"),
            Self::Io(e) => e.fmt(f),
            Self::Clock(e) => write!(f, "NAMECACHE clock: {e}"),
        }
    }
}
impl std::error::Error for Error {}
impl From<Fault> for Error {
    fn from(e: Fault) -> Self {
        Self::Protocol(e)
    }
}
impl From<io::Error> for Error {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
pub(super) struct Domain;
/// Original process-domain source identity. A serial cannot authorize reuse of
/// a retired connection or identify a source in another server instance.
#[derive(Clone)]
pub struct Client {
    pub(super) domain: Rc<Domain>,
    pub(super) serial: u64,
    pub(super) slot: PackedSlot,
}
impl PartialEq for Client {
    fn eq(&self, other: &Self) -> bool {
        Rc::ptr_eq(&self.domain, &other.domain) && self.serial == other.serial
    }
}
impl Eq for Client {}
impl std::fmt::Debug for Client {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("NamecacheClient")
            .field(&self.serial)
            .finish()
    }
}
impl Client {
    /// Diagnostic serial only, not a wire RID or transferable authority.
    pub const fn value(&self) -> u64 {
        self.serial
    }
}
/// Caller-supplied shared service policy and the same process clock/Resolver
/// time domain. Constructing a Server creates no resolver, thread or task.
pub struct Ports {
    /// Canonical listener/address/tolerance/shutdown policy.
    pub options: ServiceOptions,
    /// Actual kernel Unix credentials admission rule.
    pub unix: UnixAccess,
    /// Process-shared canonical logical clock.
    pub clock: Arc<dyn RuntimeClock>,
}
/// Native finite source queues and lifecycle policy, independent of cache bytes.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum simultaneously admitted original MQs.
    pub clients: usize,
    /// Largest whole official input/output frame.
    pub frame_bytes: usize,
    /// Per-source immutable output frames, including partial head.
    pub output_frames: usize,
    /// Per-source queued wire bytes, including the whole frame during a partial write.
    /// Shared backing may retain up to `frame_bytes` additional bytes per source.
    pub output_bytes: usize,
    /// Maximum bytes attempted in one actual read/write syscall.
    pub io_slice_bytes: usize,
    /// First complete input bound from actual source admission.
    pub first_input: Duration,
    /// Original input frame lifetime, including output-credit waits.
    pub input_lifetime: Duration,
    /// Oldest retained output lifetime; later frames do not renew it.
    pub output_lifetime: Duration,
    /// Explicit logical cache cleanup interval; clock rollback keeps its target.
    pub maintenance_interval: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            clients: 32,
            frame_bytes: 65535,
            output_frames: 4,
            output_bytes: 4 * 65535,
            io_slice_bytes: 65535,
            first_input: Duration::from_secs(30),
            input_lifetime: Duration::from_secs(30),
            output_lifetime: Duration::from_secs(30),
            maintenance_interval: Duration::from_secs(3600),
        }
    }
}
/// Actual original-source retirement cause. Other live sources keep ownership
/// and are not closed by a malformed peer, local source timeout or source IO error.
#[derive(Debug)]
pub enum CloseCause {
    /// Actual EOF.
    Eof,
    /// Original source IO failure.
    Io(io::Error),
    /// Malformed source frame or source-local processing failure.
    Protocol(Fault),
    /// Finite source input/output deadline.
    Deadline,
    /// Service close or finished drain.
    Shutdown,
}
/// Public metadata only; no request frame, encrypted payload or block key dump.
#[derive(Debug)]
pub enum Event {
    /// Actual canonical socket option/accept observation.
    Socket(SocketEvent),
    /// Actual access rule rejection.
    Rejected(PeerAddress),
    /// Original credential-query IO failure; only this unadmitted socket closes.
    AdmissionIo {
        /// Original accepted address.
        address: PeerAddress,
        /// Actual kernel/credential lookup cause.
        error: io::Error,
    },
    /// Source allocation/identity admission failed before any request effect.
    AdmissionFault {
        /// Original accepted address.
        address: PeerAddress,
        /// Actual source admission failure.
        reason: Fault,
    },
    /// Actual admitted original source.
    Accepted(Client),
    /// Physical original source closure.
    Closed {
        /// Original source.
        client: Client,
        /// Original cause.
        cause: CloseCause,
    },
    /// Completed backend call for this live source, before result queueing.
    Result {
        /// Original source.
        client: Client,
        /// Original connection-local RID.
        rid: u32,
        /// True for DELETE; false for CACHE.
        delete: bool,
        /// Actual signed backend result.
        result: i32,
    },
    /// Actual immutable reply admitted to this original source queue.
    Queued {
        /// Original source.
        client: Client,
        /// Original connection-local RID.
        rid: u32,
        /// Non-reused local frame serial.
        write: u64,
    },
    /// Actual complete local frame write; peer processing is not inferred.
    Written {
        /// Original source.
        client: Client,
        /// Original connection-local RID.
        rid: u32,
        /// Original frame serial.
        write: u64,
    },
    /// Expired queries removed during lookup or clock maintenance.
    Expired {
        /// Actual removed distinct queries.
        count: usize,
    },
}
/// One bounded caller-driven turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// Actual bounded native/domain activity.
    Activity,
    /// Original caller wait bound reached.
    WaitDeadline,
    /// All sources have drained or physically stopped.
    Stopped,
}
/// Actual request, source and expiry counters.
#[derive(Clone, Copy, Debug, Default)]
pub struct Report {
    /// Actual source admissions.
    pub accepted: u64,
    /// Actual source closures.
    pub closed: u64,
    /// Actual handled official requests.
    pub handled: u64,
    /// Actual complete local output writes.
    pub written: u64,
    /// Queries discarded by expiry during lookup or maintenance.
    pub expired: u64,
}
/// Source and cache state sampled at shutdown.
#[derive(Clone, Copy, Debug)]
pub struct Shutdown {
    /// Source counters.
    pub report: Report,
    /// Retained cache allocation summary at stop.
    pub cache: Stats,
}
