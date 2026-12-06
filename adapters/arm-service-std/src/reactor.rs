//! Actual ARM IPC/native reactor. All OS owners survive a canceled Driver::drive.
//! Managed listener readiness never accepts; accepted control sockets use a
//! different owner. Ordinary work precedes source IDLE restart callbacks.
mod children;
mod clients;
mod drive;
mod timers;

use self::clients::{ControlListeners, Sessions};
use crate::{
    framed,
    listeners::ManagedListeners,
    process::{
        self, ChildRegistry, LaunchError, OriginalChild, ProcessLimits, Reaped, SpawnResult,
    },
    registry::Registry,
};
use gnunet_arm_core::wire::ServiceInfo;
use gnunet_arm_service_core::{
    ChildId, ClientId, NativeEffect, NativeTicket, Owner, OwnerId, Phase, ServiceId, SpawnOutcome,
    TimerAction, TimerEffect, TimerId,
};
use gnunet_resources::{try_reserve_bounded_deque, validate_array_capacity};
#[cfg(feature = "service")]
use gnunet_service_runtime::LocalListenerAccess;
use gnunet_service_runtime::{
    BoundListeners,
    acl::AccessPolicy,
    credentials::UnixAccess,
    framing::{HEADER_LEN, MAX_MESSAGE_SIZE},
};
use std::{
    collections::VecDeque,
    fmt,
    future::Future,
    io,
    pin::Pin,
    task::{Context, Poll},
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::time::{Instant, Sleep};

// Reuse the initial allocation for small bursts of startup or IPC work.
const RETAINED_IDLE_ROWS: usize = 4;

/// Host/resource failure. Native authority and leased tickets remain owned.
#[derive(Debug)]
pub enum Error {
    /// Formal state rejected this exact operation.
    Core(gnunet_arm_service_core::Error),
    /// Actual managed listener lifecycle failed.
    Listener(crate::listeners::Error),
    /// Native preparation, wait or signal failed.
    Native(LaunchError),
    /// Native control listener accept failed.
    Io(io::Error),
    /// UTC could not be obtained; original observation is retained for retry.
    Clock(io::Error),
    /// Explicit host metadata or transport capacity is exhausted.
    Capacity,
    /// Host backing or the native child quota refused admission; no child exists.
    AdmissionCapacity,
    /// Registry/owner/original native capability do not agree.
    Mapping,
    /// A pre-existing foreign completion was recovered without acknowledging it as this daemon child.
    ForeignCompletion(Reaped),
    /// Invalid driver configuration or lifecycle phase.
    State,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ARM reactor: {self:?}")
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Listener(error) => Some(error),
            Self::Native(error) => Some(error),
            Self::Io(error) | Self::Clock(error) => Some(error),
            _ => None,
        }
    }
}
impl From<gnunet_arm_service_core::Error> for Error {
    fn from(e: gnunet_arm_service_core::Error) -> Self {
        Self::Core(e)
    }
}
impl From<crate::listeners::Error> for Error {
    fn from(e: crate::listeners::Error) -> Self {
        Self::Listener(e)
    }
}
impl From<LaunchError> for Error {
    fn from(e: LaunchError) -> Self {
        Self::Native(e)
    }
}
/// Source absolute UTC clock, in microseconds. It is not an invented wire field.
pub trait Clock {
    /// Obtain source handling time without mutating the process-wide time profile.
    fn utc(&mut self) -> io::Result<u64>;
}
/// Real system UTC; a pre-epoch clock is a visible error rather than time zero.
pub struct SystemClock;
impl Clock for SystemClock {
    fn utc(&mut self) -> io::Result<u64> {
        let elapsed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(io::Error::other)?;
        Ok(u64::try_from(elapsed.as_micros()).unwrap_or(u64::MAX))
    }
}
/// Finite memory and work profile, separate from official configuration keys.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Simultaneously retained control streams.
    pub clients: usize,
    /// Maximum registry entries and tracked children, at least the registry length.
    pub services: usize,
    /// Maximum complete official input frame, at most 65,535 bytes.
    pub frame_bytes: usize,
    /// Durable remaining TX bytes per client.
    pub tx_bytes: usize,
    /// Durable envelope metadata per client.
    pub tx_frames: usize,
    /// Maximum actual socket read/write slice per syscall.
    pub io_slice: usize,
    /// Settlement operations before yielding without polling unrelated I/O.
    pub settlement_budget: usize,
    /// Retained diagnostic observations; excess increments a visible count.
    pub diagnostics: usize,
    /// Shared source-native process bounds.
    pub process: ProcessLimits,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            clients: 32,
            services: 256,
            frame_bytes: MAX_MESSAGE_SIZE,
            tx_bytes: 4 * MAX_MESSAGE_SIZE,
            tx_frames: 1025,
            io_slice: MAX_MESSAGE_SIZE,
            settlement_budget: 64,
            diagnostics: 64,
            process: ProcessLimits::default(),
        }
    }
}
/// Actual native/stream observations; no application readiness is inferred.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Counters {
    /// Actual qualified child '.' observations on the native startup transport.
    /// This is independent of formal STARTED and is not inferred on Unix.
    pub startup_ready: u64,
    /// Native termination requests accepted after post-admission setup failure;
    /// neither process death nor consuming reap is implied.
    pub preparation_retired: u64,
    /// Actually admitted control streams.
    pub accepted: u64,
    /// Actual control descriptor closes.
    pub closed: u64,
    /// Explicit local resource closes, distinct from optional source notification drops.
    pub resource_closes: u64,
    /// Actually dispatched official input frames.
    pub received: u64,
    /// Complete borrowed envelopes copied into durable TX.
    pub handed_off: u64,
    /// Actual shared-process admitted children.
    pub spawned: u64,
    /// Actual no-child refusals.
    pub spawn_refused: u64,
    /// Actual pipe/native TERM attempts, including OS refusal.
    pub term_attempts: u64,
    /// Actual forced native termination attempts; never a death/reap receipt.
    pub kill_attempts: u64,
    /// Actual consuming wait observations acknowledged by core.
    pub reaped: u64,
    /// Actual original IDLE timer registrations dispatched into the owner.
    pub timer_callbacks: u64,
    /// Diagnostic observations omitted because the queue was full or could not grow.
    pub diagnostics_omitted: u64,
}
/// Bounded nonfatal diagnostic, corresponding to source logging sites.
#[derive(Debug)]
pub enum Diagnostic {
    /// Actual source-nonfatal accepted-socket initialization diagnostic.
    AcceptedSocket(gnunet_native::network::Diagnostic),
    /// Fatal initialization closed the accepted socket; earlier warnings remain.
    AcceptedSocketFailure(gnunet_native::network::InitializationError),
    /// Native accept failed; the listener remains owned. A raw EMFILE only
    /// changes the service suspension reason and is not logged as a warning.
    Accept(io::Error),
    /// A Unix credential check refused only the original unadmitted stream.
    Credentials(io::Error),
    /// Actual no-child refusal diagnostic.
    Spawn(Option<io::Error>),
    /// Actual finite host preparation refusal, before any child existed.
    Admission(Error),
    /// Original cooperative-control, exit-observation or native stop diagnostic.
    Signal(LaunchError),
    /// Original native startup/bootstrap failure, distinct from process admission.
    Startup(LaunchError),
    /// Native cleanup did not confirm unloading the original exited account profile.
    #[cfg(windows)]
    Profile {
        /// Original child that held the loaded profile.
        child: OriginalChild,
        /// Cleanup failure or observation deadline, independent of the actual exit code.
        outcome: gnunet_native::process::ProfileRetirement,
    },
    /// A malformed/truncated/native-failed peer was logically retired. The
    /// self-stop requester's persisted descriptor remains in external State.
    Peer(framed::Error),
}
struct Child<'scope> {
    core: ChildId<'scope>,
    original: OriginalChild,
    control: process::Control,
    service: usize,
}
enum Native<'scope> {
    Spawn {
        ticket: NativeTicket<'scope>,
        child: ChildId<'scope>,
        service: ServiceId<'scope>,
        pipe: bool,
        stage: SpawnStage,
    },
    Term {
        ticket: NativeTicket<'scope>,
        child: ChildId<'scope>,
        attempted: bool,
    },
}
enum SpawnStage {
    Preparing {
        #[cfg(windows)]
        account: Option<process::AccountPreparation>,
    },
    Acknowledging(SpawnOutcome),
}
impl<'scope> From<NativeEffect<'_, 'scope>> for Native<'scope> {
    fn from(effect: NativeEffect<'_, 'scope>) -> Self {
        match effect {
            NativeEffect::Spawn {
                ticket,
                child,
                service,
                pipe_control,
                ..
            } => Self::Spawn {
                ticket,
                child,
                service,
                pipe: pipe_control,
                stage: SpawnStage::Preparing {
                    #[cfg(windows)]
                    account: None,
                },
            },
            NativeEffect::Term { ticket, child } => Self::Term {
                ticket,
                child,
                attempted: false,
            },
        }
    }
}
struct ChildCompletion {
    event: Reaped,
    usage: Option<process::ResourceUsage>,
}
struct Timer<'scope> {
    id: TimerId<'scope>,
    at_utc: u64,
    sleep: Option<Pin<Box<Sleep>>>,
}
/// Control socket policy fixed for the lifetime of the reactor.
#[derive(Default)]
pub struct ControlAccess {
    tcp: AccessPolicy,
    unix: Option<UnixAccess>,
}
impl ControlAccess {
    /// Pair the parsed TCP rules with the local policy, if explicitly configured.
    pub const fn new(tcp: AccessPolicy, unix: Option<UnixAccess>) -> Self {
        Self { tcp, unix }
    }
    #[cfg(feature = "service")]
    pub(crate) fn local_listener_access(&self) -> LocalListenerAccess {
        self.unix.map(Into::into).unwrap_or_default()
    }
    pub(crate) fn unix_access(&self) -> UnixAccess {
        self.unix.unwrap_or_default()
    }
}

/// Caller-owned physical reactor state. Dropping a Driver borrow does not drop
/// this value, its partial stream cursors, leased operations or native mappings.
/// The independent ChildRegistry must be retained and drained after final use.
pub struct State<'scope, 'registry> {
    owner: Option<OwnerId<'scope>>,
    registry: &'registry Registry,
    control: Option<ControlListeners>,
    access: ControlAccess,
    sessions: Sessions<'scope>,
    next_ordinary: usize,
    next_child: usize,
    children: Vec<Child<'scope>>,
    pending_native: Option<Native<'scope>>,
    native_waiting: bool,
    // A poll can yield or be canceled after performing only part of a callback.
    unreported_progress: bool,
    pending_reap: Option<ChildCompletion>,
    resource_event: Option<ResourceEvent>,
    retired: bool,
    timer: Option<Timer<'scope>>,
    pending_timer: Option<TimerEffect<'scope>>,
    scanning: bool,
    shutdown_requested: bool,
    shutdown_sending: bool,
    initialized: bool,
    diagnostics: VecDeque<Diagnostic>,
    limits: Limits,
    counters: Counters,
}
impl<'scope, 'registry> State<'scope, 'registry> {
    /// Fix the service inventory and admission policy and own the control
    /// listeners. Client and child backing grows before admission.
    pub fn new(
        control: BoundListeners,
        limits: Limits,
        registry: &'registry Registry,
        access: ControlAccess,
    ) -> Result<Self, Error> {
        if limits.clients == 0
            || limits.services == 0
            || registry.services().len() > limits.services
            || !(HEADER_LEN..=MAX_MESSAGE_SIZE).contains(&limits.frame_bytes)
            || limits.tx_bytes < HEADER_LEN
            || limits.tx_frames == 0
            || limits.io_slice == 0
            || limits.settlement_budget == 0
        {
            return Err(Error::Capacity);
        }
        validate_array_capacity::<Child<'scope>>(limits.services).map_err(|_| Error::Capacity)?;
        validate_array_capacity::<Diagnostic>(limits.diagnostics).map_err(|_| Error::Capacity)?;
        Ok(Self {
            owner: None,
            registry,
            control: Some(ControlListeners::new(control)),
            access,
            sessions: Sessions::new(limits.clients)?,
            next_ordinary: 0,
            next_child: 0,
            children: Vec::new(),
            pending_native: None,
            native_waiting: false,
            unreported_progress: false,
            pending_reap: None,
            resource_event: None,
            retired: false,
            timer: None,
            pending_timer: None,
            scanning: false,
            shutdown_requested: false,
            shutdown_sending: false,
            initialized: false,
            diagnostics: VecDeque::new(),
            limits,
            counters: Counters::default(),
        })
    }
    /// Clock-free emergency physical IO retirement. This does not acknowledge
    /// pure listener/native/timer effects or claim managed children were reaped.
    /// The original dedicated ChildRegistry must still be signaled/drained.
    pub fn retire_io(&mut self) -> RetiredIo {
        self.retired = true;
        let report = RetiredIo {
            clients: self.client_count(),
            persisted: self.persisted_count(),
            control: self.control.is_some(),
        };
        drop(self.control.take());
        self.sessions.clear();
        self.timer = None;
        self.pending_timer = None;
        #[cfg(windows)]
        if let Some(Native::Spawn {
            stage: SpawnStage::Preparing { account },
            ..
        }) = &mut self.pending_native
        {
            *account = None;
        }
        report
    }
    /// One real consuming exit/resource observation retained independently from the
    /// formal acknowledgment. No later reap proceeds until caller takes it.
    pub fn take_resource_event(&mut self) -> Option<ResourceEvent> {
        self.resource_event.take()
    }
    /// Move auxiliary native owners out of scoped core mappings after terminal
    /// service failure. The caller reserves backing before starting children.
    #[cfg(feature = "service")]
    pub(crate) fn retain_native(
        &mut self,
        registry: &ChildRegistry,
        retained: &mut Vec<process::RetainedChild>,
    ) {
        for child in self.children.drain(..) {
            if registry.owns(&child.original) {
                retained.push(process::RetainedChild {
                    original: child.original,
                    _control: child.control,
                });
            }
        }
    }
    /// Actual cumulative observations, retained across temporary driver borrows.
    pub fn counters(&self) -> Counters {
        self.counters
    }
    /// Consume one bounded source diagnostic.
    pub fn take_diagnostic(&mut self) -> Option<Diagnostic> {
        let diagnostic = self.diagnostics.pop_front();
        if self.diagnostics.is_empty() && self.diagnostics.capacity() > RETAINED_IDLE_ROWS {
            self.diagnostics = VecDeque::new();
        }
        diagnostic
    }
    /// Read the immutable registered service for an actual original child.
    /// Cleanup uses this after a wait error; a bare/reused PID grants no match.
    pub fn service_for_child(&self, child: &OriginalChild) -> Option<usize> {
        self.children
            .iter()
            .find(|c| c.original == *child)
            .map(|c| c.service)
    }
    /// Original actual native mappings, independently retained in ChildRegistry.
    pub fn children(&self) -> impl Iterator<Item = &OriginalChild> {
        self.children.iter().map(|c| &c.original)
    }
    /// Persisted requester sockets retained after generic cleanup, closing when
    /// this external State is explicitly retired or dropped.
    pub fn persisted_count(&self) -> usize {
        self.sessions.persisted_count()
    }
    /// Number of active control sessions, excluding persisted retired sockets.
    pub fn client_count(&self) -> usize {
        self.sessions.len()
    }
    fn diagnostic(&mut self, d: Diagnostic) {
        if try_reserve_bounded_deque(&mut self.diagnostics, self.limits.diagnostics, 1).is_ok() {
            self.diagnostics.push_back(d);
        } else {
            self.counters.diagnostics_omitted = self.counters.diagnostics_omitted.saturating_add(1);
        }
    }
}
/// Actual clock-free emergency descriptor ownership retirement, not child death.
#[derive(Clone, Copy, Debug)]
pub struct RetiredIo {
    /// Actual active connection owners dropped.
    pub clients: usize,
    /// Actual persisted self-stop connection owners dropped.
    pub persisted: usize,
    /// Actual control BoundListeners owner was consumed.
    pub control: bool,
}
/// Exact original native resource observation. Service is an immutable registry index;
/// no arbitrary PID/name can be substituted by the foreground logger.
#[derive(Debug)]
pub struct ResourceEvent {
    /// Original registered service index.
    pub service: usize,
    /// Actual consuming wait observation for its original child.
    pub event: Reaped,
    /// Actual native counters/query errors, never inferred from signals or elapsed time.
    pub usage: process::ResourceUsage,
}
/// One completed source callback settlement or completed generic runtime cleanup.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Activity {
    /// At least one actual operation progressed; calling again continues driving.
    Progress,
    /// Managed cleanup completed; persisted requester sockets remain in State until drop.
    Closed,
}
/// Borrowed driver; native ownership is always in external State/ChildRegistry.
pub struct Driver<'view, 'scope, 'spec, 'slots, 'bytes, C> {
    owner: &'view mut Owner<'scope, 'spec, 'slots, 'bytes>,
    managed: &'view mut ManagedListeners<'scope>,
    children: &'view mut ChildRegistry,
    state: &'view mut State<'scope, 'spec>,
    launch: process::LaunchContext<'view>,
    rows: &'view mut [ServiceInfo<'spec>],
    clock: &'view mut C,
}
impl<'view, 'scope, 'spec, 'slots, 'bytes, C: Clock>
    Driver<'view, 'scope, 'spec, 'slots, 'bytes, C>
{
    /// Bind exact service identities and prepare native child-exit observation.
    /// ChildRegistry is dedicated to this daemon for the complete State lifetime:
    /// do not mix another launcher/consumer's children or completed-event queue.
    /// Unrelated visible live children are refused before any consuming wait;
    /// unexpected completed credit is returned as Error::ForeignCompletion.
    /// LaunchContext carries the native platform's explicit inputs. Unix callers
    /// prepare SIGCHLD before registry enumeration; Windows retains individual
    /// original-handle waits. No privilege, daemon or readiness success is implied.
    pub fn new(
        owner: &'view mut Owner<'scope, 'spec, 'slots, 'bytes>,
        managed: &'view mut ManagedListeners<'scope>,
        children: &'view mut ChildRegistry,
        state: &'view mut State<'scope, 'spec>,
        launch: process::LaunchContext<'view>,
        rows: &'view mut [ServiceInfo<'spec>],
        clock: &'view mut C,
    ) -> Result<Self, Error> {
        if state.retired {
            return Err(Error::State);
        }
        if state
            .owner
            .is_some_and(|original| original != owner.identity())
        {
            return Err(Error::Mapping);
        }
        // Check the borrowed registry once. All native admissions through this
        // exclusive driver borrow publish their mapping before returning.
        if children.children().any(|original| {
            !state
                .children
                .iter()
                .any(|owned| owned.original == *original)
        }) {
            return Err(Error::Mapping);
        }
        process::prepare(children)?;
        let services = state.registry.services();
        if rows.len() < services.len() {
            return Err(Error::Capacity);
        }
        if !state.initialized {
            if owner.phase() != Phase::Configuring {
                return Err(Error::State);
            }
            if owner.service(services.len()).is_some() {
                return Err(Error::Mapping);
            }
            for (index, service) in services.iter().enumerate() {
                let id = owner.service(index).ok_or(Error::Mapping)?;
                let info = owner.info(id)?;
                if info.name != service.name || info.binary != service.binary {
                    return Err(Error::Mapping);
                }
            }
            // Attachment can partially register listeners on error; retain the
            // exact owner from that point forward.
            state.owner = Some(owner.identity());
            managed.attach(owner)?;
            state.initialized = true;
        }
        Ok(Self {
            owner,
            managed,
            children,
            state,
            launch,
            rows,
            clock,
        })
    }
    /// Request actual generic manual shutdown. Listener close and native TERM
    /// remain subsequent real operations; this does not report them completed.
    pub fn shutdown(&mut self) {
        self.state.shutdown_requested = true;
    }
    /// Borrow current observations without transferring native authority.
    pub fn counters(&self) -> Counters {
        self.state.counters
    }
    /// Consume one bounded nonfatal actual diagnostic.
    pub fn take_diagnostic(&mut self) -> Option<Diagnostic> {
        self.state.take_diagnostic()
    }
    /// Consume one actual resource record so its caller can write it before
    /// the next consuming reap. Canceling drive does not discard this receipt.
    pub fn take_resource_event(&mut self) -> Option<ResourceEvent> {
        self.state.take_resource_event()
    }
    /// Current official service state, from the original formal owner.
    pub fn service_info(
        &self,
        index: usize,
    ) -> Result<gnunet_arm_service_core::ServiceInfo<'spec>, Error> {
        if index >= self.state.registry.services().len() {
            return Err(Error::Mapping);
        }
        let id = self
            .owner
            .service(index)
            .ok_or(gnunet_arm_service_core::Error::Stale)?;
        self.owner.info(id).map_err(Error::from)
    }
    /// Current startup/shutdown phase; no native readiness is inferred.
    pub fn phase(&self) -> Phase {
        self.owner.phase()
    }
    /// Number of active control sessions, excluding persisted retired sockets.
    pub fn client_count(&self) -> usize {
        self.state.client_count()
    }
    fn utc(&mut self) -> Result<u64, Error> {
        self.clock.utc().map_err(Error::Clock)
    }
}
