//! Long-lived official STATISTICS client with a caller-owned Unix/TCP driver.
//!
//! Mutations are admitted synchronously to a bounded virtual MQ. Socket retries
//! do not change that MQ's identity. An established connection failure retires
//! its epoch and re-registers live watches with fresh wire WIDs.
//!
//! Configured owners use the exact canonical clock source supplied by their
//! shared Resolver context; raw Unix owners explicitly select SystemClock.
//! Each enabled owner reserves one distinct clock subscription at construction,
//! in addition to any native CLIENT retry timer. Close releases that subscription
//! even if the closed handle is retained. Wait budgets remain native Tokio time.
//! A time-port refusal after command admission is reported by drive while the
//! returned original operation ID remains admitted. It never becomes a native
//! connection loss or a fabricated callback. Error continuations return before
//! their original retry deadline is registered from a fresh source sample.
//! Frame storage grows on demand. A transmit allocation refusal leaves the
//! original action queued; `drive` can retry and report exhausted capacity.
#![doc = include_str!("handle_lifetimes.md")]

use crate::IpcError;
use gnunet_client::{
    statistics::{Selector, Set, Statistic, WatchValue},
    statistics_handle::{
        ConnectionEpoch, DestroyReport, GetCompletion, GetFlow, GetId, HeapNames, Inbound,
        Outbound, SetterAdmission, StatisticsHandle as ProtocolCore, WatchId,
    },
};
use gnunet_client_host::{ConnectionAttempt as Connect, Endpoint, EndpointSource as Source};
use gnunet_config::Configuration;
use gnunet_service_runtime::framing::{FrameReadError, FrameReader, ReadStep};
use gnunet_types::{AbsoluteTime, Error};
use gnunet_wire::official::{HEADER_LEN, MAX_MESSAGE_SIZE};
use std::{
    future::{Future, poll_fn},
    io,
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};

/// Caller-owned allocation-free identity for one STATISTICS client owner.
pub use gnunet_client::statistics_handle::Instance;

type Core<'owner, const A: usize, const N: usize, const W: usize, const WW: usize, const T: usize> =
    ProtocolCore<'owner, A, N, W, WW, T, HeapNames>;

#[cfg(test)]
mod tests;

/// Host buffers and per-write fairness, independent of core action capacities.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum complete request/response size, between 4 and 65535.
    pub max_frame_bytes: usize,
    /// Maximum bytes in one actual socket write. Must be nonzero. This can
    /// fragment a frame without changing any official protocol bytes.
    pub write_chunk_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_frame_bytes: MAX_MESSAGE_SIZE,
            write_chunk_bytes: MAX_MESSAGE_SIZE,
        }
    }
}

/// Synchronous callback effects, borrowing names/data only for this invocation.
#[derive(Clone, Copy, Debug)]
pub enum Event<'owner, 'a> {
    /// One row belonging to the original current GET.
    GetValue {
        /// Original request generation.
        get: GetId<'owner>,
        /// Exact official row.
        statistic: Statistic<'a>,
    },
    /// An enabled GET continuation. Explicit cancellation suppresses this event.
    GetComplete(GetCompletion<'owner>),
    /// One notification, using its original logical selector after reconnect.
    WatchValue {
        /// Stable logical subscription generation.
        watch: WatchId<'owner>,
        /// Original registration, never supplied by the server.
        selector: Selector<'a>,
        /// Exact server notification fields.
        notification: WatchValue,
    },
    /// A socket is ready in this virtual MQ epoch.
    Connected(ConnectionEpoch<'owner>),
    /// Initial socket establishment failed; queued work remains in this epoch.
    ConnectRetry {
        /// Original virtual MQ epoch.
        epoch: ConnectionEpoch<'owner>,
        /// Delay registered in the selected logical source after the actual
        /// native failure. Clock revisions can change the physical wait.
        retry_after: Duration,
    },
    /// Service configuration prevented MQ creation. Pending operations remain
    /// coalescible and have no connection epoch. The detailed failure can be
    /// taken with `StatisticsHandle::take_connect_error` after this callback.
    ConnectionUnavailable {
        /// Next STATISTICS-owner retry, independent of socket retry backoff.
        next_attempt: AbsoluteTime,
    },
    /// An established connection was retired. Unsent actions may reconnect;
    /// admitted mutations are not replayed or acknowledged by this event.
    ConnectionLost {
        /// Retired epoch.
        epoch: ConnectionEpoch<'owner>,
        /// Classified failure.
        cause: Error,
    },
    /// All original operations and sockets have been retired.
    Destroyed(DestroyReport),
}

/// Result of driving one progress/callback step. A wait deadline does not
/// cancel any original GET or extend the core's admitted destruction deadline.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// An actual I/O, timer or callback step was performed.
    Activity,
    /// The initially lazy owner has no connection, work or timer to drive.
    Idle,
    /// This call's optional waiting budget elapsed; all partial cursors remain.
    WaitDeadline,
    /// The owner is permanently closed and all terminal effects were consumed.
    Closed,
}

fn bytes(capacity: usize) -> Result<Vec<u8>, Error> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(capacity)
        .map_err(|_| Error::Capacity)?;
    bytes.resize(capacity, 0);
    Ok(bytes)
}
type ClockSource = Arc<dyn gnunet_service_runtime::clock::RuntimeClock>;
fn clock_error(error: Error) -> IpcError {
    let kind = if error == Error::Capacity {
        io::ErrorKind::OutOfMemory
    } else {
        io::ErrorKind::Other
    };
    IpcError::Io(gnunet_client_host::resolution::PortError::mark(
        io::Error::new(kind, error),
    ))
}
fn clock_now(source: &ClockSource) -> Result<AbsoluteTime, IpcError> {
    Ok(source.sample().map_err(clock_error)?.now)
}

fn validate_size(limits: Limits, fixed: usize, selector: Selector<'_>) -> Result<(), Error> {
    if selector.subsystem.contains(&0) || selector.name.contains(&0) {
        return Err(Error::InvalidInput);
    }
    let size = fixed
        .checked_add(selector.subsystem.len())
        .and_then(|n| n.checked_add(selector.name.len()))
        .and_then(|n| n.checked_add(2))
        .ok_or(Error::Overflow)?;
    if size > MAX_MESSAGE_SIZE {
        return Err(Error::TooLarge);
    }
    if size > limits.max_frame_bytes {
        return Err(Error::Capacity);
    }
    Ok(())
}
enum PumpError {
    Boundary(IpcError),
    OutputAllocation,
}

impl From<IpcError> for PumpError {
    fn from(error: IpcError) -> Self {
        Self::Boundary(error)
    }
}

impl From<Error> for PumpError {
    fn from(error: Error) -> Self {
        Self::Boundary(error.into())
    }
}

impl From<PumpError> for IpcError {
    fn from(error: PumpError) -> Self {
        match error {
            PumpError::Boundary(error) => error,
            PumpError::OutputAllocation => Error::Capacity.into(),
        }
    }
}

// The native write in flight and one waiting successor.
const TX_ENVELOPES: usize = 2;
const TX_REUSE_BYTES: usize = 4 * 1024;

struct Transmission<'owner> {
    frame: Outbound<'owner>,
    written: usize,
    first_attempt: bool,
}

struct Envelope<'owner> {
    bytes: Vec<u8>,
    sending: Option<Transmission<'owner>>,
}

impl<'owner> Envelope<'owner> {
    const fn new() -> Self {
        Self {
            bytes: Vec::new(),
            sending: None,
        }
    }

    fn prepare(&mut self, size: usize, limit: usize) -> Result<&mut [u8], PumpError> {
        if size > limit {
            return Err(Error::Capacity.into());
        }
        if size > self.bytes.capacity() {
            let capacity = if size <= TX_REUSE_BYTES {
                size.next_power_of_two().min(limit)
            } else {
                size
            };
            self.bytes
                .try_reserve_exact(capacity - self.bytes.len())
                .map_err(|_| PumpError::OutputAllocation)?;
        }
        if self.bytes.len() < size {
            self.bytes.resize(size, 0);
        }
        Ok(&mut self.bytes[..size])
    }

    fn finish(&mut self) {
        self.sending = None;
        if self.bytes.capacity() > TX_REUSE_BYTES {
            self.bytes = Vec::new();
        }
    }
}

struct Scheduler<'owner> {
    source: Source,
    endpoint: Option<Endpoint>,
    unavailable: Option<AbsoluteTime>,
    unavailable_pending: bool,
    pending_clock_error: Option<gnunet_client_host::resolution::PortError>,
    last_connect_error: Option<IpcError>,
    epoch: Option<ConnectionEpoch<'owner>>,
    envelopes: [Envelope<'owner>; TX_ENVELOPES],
    limits: Limits,
    head: usize,
    len: usize,
    socket_retry: Option<gnunet_client_host::resolution::ResolutionTimer>,
    socket_ready: bool,
    socket_port_error: Option<gnunet_client_host::resolution::PortError>,
    pending_native_error: Option<io::Error>,
    socket_backoff: Duration,
    socket_round: u64,
}
impl<'owner> Scheduler<'owner> {
    fn new(limits: Limits, source: Source) -> Self {
        Self {
            source,
            endpoint: None,
            unavailable: None,
            unavailable_pending: false,
            pending_clock_error: None,
            last_connect_error: None,
            epoch: None,
            envelopes: [const { Envelope::new() }; TX_ENVELOPES],
            limits,
            head: 0,
            len: 0,
            socket_retry: None,
            socket_ready: false,
            socket_port_error: None,
            pending_native_error: None,
            socket_backoff: Duration::ZERO,
            socket_round: 0,
        }
    }
    fn sync_epoch(&mut self, epoch: Option<ConnectionEpoch<'owner>>) {
        if self.epoch == epoch {
            return;
        }
        self.epoch = epoch;
        self.envelopes = [const { Envelope::new() }; TX_ENVELOPES];
        self.head = 0;
        self.len = 0;
        self.socket_retry = None;
        self.socket_ready = epoch.is_some();
        self.socket_port_error = None;
        self.pending_native_error = None;
        self.socket_backoff = Duration::ZERO;
        self.socket_round = 0;
        self.endpoint = None;
        // An epoch change retires transport state, not an unreported caller
        // time-source failure. drive observes that original boundary separately.
        self.unavailable_pending = false;
    }
    fn remember_clock_error(&mut self, error: &io::Error) {
        // One unobserved host boundary remains the original cause even when
        // another operation encounters a different refusal before drive.
        if self.pending_clock_error.is_none() {
            self.pending_clock_error =
                gnunet_client_host::resolution::PortError::from_io(error).cloned();
        }
    }
    fn pump<const A: usize, const N: usize, const W: usize, const WW: usize, const T: usize>(
        &mut self,
        core: &mut Core<'owner, A, N, W, WW, T>,
        source: &ClockSource,
        register_allowed: bool,
    ) -> Result<(), PumpError> {
        self.sync_epoch(core.connection_epoch());
        if core.ready_destroy_pending() {
            return Ok(());
        }
        if core.retry_registration_pending()
            && (!register_allowed || core.pending_completions() != 0)
        {
            return Ok(());
        }
        if core.retry_registration_pending() {
            // C reconnect_later calls add_delayed only after do_disconnect's
            // synchronous continuation. This one post-return sample owns the
            // new target. A previous or subsequent sample must not replace it
            // or create an MQ immediately after a between-read rollback.
            core.register_retry(clock_now(source)?)?;
            if self.unavailable_pending {
                self.unavailable = core.next_wakeup();
                self.unavailable_pending = false;
            }
            return Ok(());
        }
        let now = if core.is_closed() {
            AbsoluteTime::from_micros(0)
        } else {
            clock_now(source)?
        };
        core.tick(now)?;
        if core.is_closed() {
            self.sync_epoch(None);
            self.pending_clock_error = None;
            self.unavailable = None;
            return Ok(());
        }
        let mut endpoint = None;
        if core.connection_epoch().is_none() && core.connection_needed(now) {
            match self.source.resolve() {
                Ok(resolved) => {
                    core.begin_connection(now)?;
                    endpoint = Some(resolved);
                }
                Err(error) => {
                    core.prepare_connection_unavailable(now)?;
                    self.unavailable_pending = true;
                    self.last_connect_error = Some(error.into());
                    if register_allowed {
                        core.register_retry(clock_now(source)?)?;
                        self.unavailable = core.next_wakeup();
                        self.unavailable_pending = false;
                    }
                }
            }
        }
        self.sync_epoch(core.connection_epoch());
        if let Some(endpoint) = endpoint {
            self.endpoint = Some(endpoint);
        }
        if let Some(epoch) = self.epoch {
            while self.len < TX_ENVELOPES {
                let index = (self.head + self.len) % TX_ENVELOPES;
                let envelope = &mut self.envelopes[index];
                let frame = match core.next_request_with(epoch, |size| {
                    envelope.prepare(size, self.limits.max_frame_bytes)
                }) {
                    Ok(Some(frame)) => frame,
                    Ok(None) => break,
                    // An already admitted write may free the space that the
                    // next envelope needs. Do not prevent it from finishing.
                    Err(PumpError::OutputAllocation) if self.len != 0 => break,
                    Err(error) => return Err(error),
                };
                envelope.sending = Some(Transmission {
                    frame,
                    written: 0,
                    first_attempt: false,
                });
                self.len += 1;
            }
        }
        Ok(())
    }
    fn pump_admitted<
        const A: usize,
        const N: usize,
        const W: usize,
        const WW: usize,
        const T: usize,
    >(
        &mut self,
        core: &mut Core<'owner, A, N, W, WW, T>,
        source: &ClockSource,
        register_allowed: bool,
    ) -> Result<(), IpcError> {
        match self.pump(core, source, register_allowed) {
            Err(PumpError::Boundary(IpcError::Io(error)))
                if gnunet_client_host::resolution::PortError::from_io(&error).is_some() =>
            {
                self.remember_clock_error(&error);
                Ok(())
            }
            // The caller already owns its operation ID. Drive retries the
            // unsubmitted head and surfaces persistent allocation failure.
            Ok(()) | Err(PumpError::OutputAllocation) => Ok(()),
            Err(error) => Err(error.into()),
        }
    }
    fn pop(&mut self) {
        self.envelopes[self.head].finish();
        self.head = (self.head + 1) % TX_ENVELOPES;
        self.len -= 1;
    }
}

/// Restricted callback access to this same original owner. Commands admitted
/// here are scheduled before another buffered row can dispatch. Destruction is
/// deliberately absent: the C API forbids destroying a handle in GET completion.
pub struct CallbackContext<
    'owner,
    'a,
    const A: usize,
    const N: usize,
    const W: usize,
    const WW: usize,
    const T: usize,
> {
    core: &'a mut Core<'owner, A, N, W, WW, T>,
    scheduler: &'a mut Scheduler<'owner>,
    subsystem: &'a [u8],
    clock_source: &'a ClockSource,
    register_allowed: bool,
}
impl<'owner, const A: usize, const N: usize, const W: usize, const WW: usize, const T: usize>
    CallbackContext<'owner, '_, A, N, W, WW, T>
{
    fn pump(&mut self) -> Result<(), IpcError> {
        self.scheduler
            .pump_admitted(self.core, self.clock_source, self.register_allowed)
    }
    /// Queue/coalesce an absolute value in the creating subsystem.
    pub fn set(
        &mut self,
        name: &[u8],
        value: u64,
        persistent: bool,
    ) -> Result<SetterAdmission, IpcError> {
        validate_size(
            self.scheduler.limits,
            Set::FIXED_SIZE,
            Selector {
                subsystem: self.subsystem,
                name,
            },
        )?;
        let result = self.core.set(name, value, persistent)?;
        self.pump()?;
        Ok(result)
    }
    /// Queue/coalesce a signed update. Calling update(0) is a complete no-op.
    pub fn update(
        &mut self,
        name: &[u8],
        delta: i64,
        persistent: bool,
    ) -> Result<SetterAdmission, IpcError> {
        if delta == 0 {
            return Ok(self.core.update(name, delta, persistent)?);
        }
        validate_size(
            self.scheduler.limits,
            Set::FIXED_SIZE,
            Selector {
                subsystem: self.subsystem,
                name,
            },
        )?;
        let result = self.core.update(name, delta, persistent)?;
        self.pump()?;
        Ok(result)
    }
    /// Queue a GET with independent empty-string wildcards.
    pub fn get(&mut self, selector: Selector<'_>) -> Result<GetId<'owner>, IpcError> {
        validate_size(self.scheduler.limits, HEADER_LEN, selector)?;
        let id = self.core.get(selector)?;
        self.pump()?;
        Ok(id)
    }
    /// Cancel a GET from this same owner. An active query still drains its END.
    pub fn get_cancel(&mut self, get: GetId<'owner>) -> Result<(), IpcError> {
        self.core.get_cancel(get)?;
        Ok(())
    }
    /// Register an exact selector and retain its logical identity across sockets.
    pub fn watch(&mut self, selector: Selector<'_>) -> Result<WatchId<'owner>, IpcError> {
        validate_size(self.scheduler.limits, HEADER_LEN, selector)?;
        let id = self.core.watch(selector)?;
        self.pump()?;
        Ok(id)
    }
    /// Cancel only this owner's logical watch; no wire unwatch message exists.
    pub fn watch_cancel(&mut self, watch: WatchId<'owner>) -> Result<(), IpcError> {
        self.core.watch_cancel(watch)?;
        Ok(())
    }
    /// Whether an original GET still owns a stream tombstone or completion.
    #[must_use]
    pub fn owns_get(&self, get: GetId<'owner>) -> bool {
        self.core.owns_get(get)
    }
    /// Whether a GET can still dispatch a row or continuation. Applications
    /// with per-ID closures can release cancelled or interrupted-aborted state
    /// even though the C-compatible owner deliberately emits no continuation.
    #[must_use]
    pub fn get_callbacks_enabled(&self, get: GetId<'owner>) -> bool {
        self.core.get_callbacks_enabled(get)
    }
    /// Whether this original logical watch still owns callback authority.
    #[must_use]
    pub fn owns_watch(&self, watch: WatchId<'owner>) -> bool {
        self.core.owns_watch(watch)
    }
}

enum IoEvent<'owner> {
    Connected(ConnectionEpoch<'owner>),
    Retry(ConnectionEpoch<'owner>, Duration),
    Lost(ConnectionEpoch<'owner>, Error),
    Frame(ConnectionEpoch<'owner>),
    Activity,
    WaitDeadline,
    Idle,
    Closed,
    Unavailable(AbsoluteTime),
}

/// Caller-owned Unix/TCP host for the official queued STATISTICS owner.
///
/// No task or unbounded channel is created. Public queue methods admit virtual
/// MQ envelopes synchronously, even before the socket is ready. `drive` performs
/// actual work. Dropping one drive future preserves partial RX/TX cursors;
/// cancelling an original GET is explicit. Dropping the driver closes its socket
/// and all callback authority. IDs are valid only for this same instance.
pub struct StatisticsHandle<
    'owner,
    const A: usize,
    const N: usize,
    const W: usize,
    const WW: usize,
    const T: usize,
> {
    core: Core<'owner, A, N, W, WW, T>,
    subsystem: Vec<u8>,
    clock_source: ClockSource,
    clock_subscription: Option<Box<dyn gnunet_service_runtime::clock::ClockSubscription>>,
    clock_revision: u64,
    scheduler: Scheduler<'owner>,
    io_epoch: Option<ConnectionEpoch<'owner>>,
    reader: Option<FrameReader>,
    connecting: Option<Connect>,
    watch_names: Vec<u8>,
    timer: Option<Pin<Box<Sleep>>>,
    last_io_error: Option<io::Error>,
    read_first: bool,
}
impl<'owner, const A: usize, const N: usize, const W: usize, const WW: usize, const T: usize>
    StatisticsHandle<'owner, A, N, W, WW, T>
{
    /// Create a lazy owner. No socket or runtime task is created by this call.
    /// Disabled owners return None, matching official create(DISABLE=YES).
    pub fn new(
        instance: &'owner mut Instance,
        path: impl AsRef<Path>,
        subsystem: &[u8],
        enabled: bool,
        limits: Limits,
    ) -> Result<Option<Self>, IpcError> {
        Self::with_source(
            instance,
            Source::unix(path.as_ref().to_path_buf()),
            subsystem,
            enabled,
            limits,
        )
    }
    fn with_source(
        instance: &'owner mut Instance,
        source: Source,
        subsystem: &[u8],
        enabled: bool,
        limits: Limits,
    ) -> Result<Option<Self>, IpcError> {
        let Some(core) = Core::new(instance, subsystem, enabled)? else {
            return Ok(None);
        };
        if !(HEADER_LEN..=MAX_MESSAGE_SIZE).contains(&limits.max_frame_bytes)
            || limits.write_chunk_bytes == 0
        {
            return Err(Error::InvalidInput.into());
        }
        let clock_source = source.clock();
        let clock_subscription = clock_source.subscribe().map_err(clock_error)?;
        Ok(Some(Self {
            core,
            subsystem: subsystem.to_vec(),
            clock_source,
            clock_subscription: Some(clock_subscription),
            clock_revision: 0,
            scheduler: Scheduler::new(limits, source),
            io_epoch: None,
            reader: None,
            connecting: None,
            watch_names: bytes(N)?,
            timer: None,
            last_io_error: None,
            read_first: false,
        }))
    }
    /// Snapshot the official configuration and read DISABLE. Only YES disables.
    /// Service endpoint validation is lazy, like C create: invalid configuration
    /// produces ConnectionUnavailable when work is queued, retaining the pending
    /// actions for the owner's real retry instead of creating a fictitious MQ.
    pub fn from_config(
        instance: &'owner mut Instance,
        config: &Configuration,
        resolution: gnunet_client_host::resolution::SharedResolution,
        subsystem: &[u8],
        limits: Limits,
    ) -> Result<Option<Self>, IpcError> {
        if matches!(config.get_yesno(b"statistics", b"DISABLE"), Ok(true)) {
            return Ok(None);
        }
        Self::with_source(
            instance,
            Source::configuration(config.duplicate()?, b"statistics", resolution),
            subsystem,
            true,
            limits,
        )
    }
    /// Retain the caller's live statistics configuration identity. DISABLE is
    /// read once at creation; later MQ creation rereads endpoint fields while
    /// an existing MQ retains its cached TCP and samples only live UNIXPATH.
    /// Resolver selection remains independently owned by the supplied context.
    pub fn from_live_config(
        instance: &'owner mut Instance,
        config: gnunet_client_host::LiveConfiguration,
        resolution: gnunet_client_host::resolution::SharedResolution,
        subsystem: &[u8],
        limits: Limits,
    ) -> Result<Option<Self>, IpcError> {
        if matches!(
            config.snapshot()?.get_yesno(b"statistics", b"DISABLE"),
            Ok(true)
        ) {
            return Ok(None);
        }
        Self::with_source(
            instance,
            Source::live(config, b"statistics", resolution),
            subsystem,
            true,
            limits,
        )
    }
    fn context(&mut self) -> CallbackContext<'owner, '_, A, N, W, WW, T> {
        CallbackContext {
            core: &mut self.core,
            scheduler: &mut self.scheduler,
            subsystem: &self.subsystem,
            clock_source: &self.clock_source,
            register_allowed: false,
        }
    }
    fn admission_context(&mut self) -> CallbackContext<'owner, '_, A, N, W, WW, T> {
        let mut context = self.context();
        context.register_allowed = true;
        context
    }
    fn sync_transport(&mut self) {
        self.scheduler.sync_epoch(self.core.connection_epoch());
        if self.io_epoch != self.scheduler.epoch {
            self.reader = None;
            self.connecting = None;
            self.io_epoch = self.scheduler.epoch;
        }
        if self.core.is_closed() {
            self.clock_subscription = None;
            self.timer = None;
        }
    }
    fn pump(&mut self) -> Result<(), IpcError> {
        let result = self
            .scheduler
            .pump(&mut self.core, &self.clock_source, true);
        self.sync_transport();
        result.map_err(Into::into)
    }
    /// Queue an absolute value, using this handle's creating subsystem.
    pub fn set(
        &mut self,
        name: &[u8],
        value: u64,
        persistent: bool,
    ) -> Result<SetterAdmission, IpcError> {
        let result = self.admission_context().set(name, value, persistent);
        self.sync_transport();
        result
    }
    /// Queue a signed relative update. Zero creates no action or connection.
    pub fn update(
        &mut self,
        name: &[u8],
        delta: i64,
        persistent: bool,
    ) -> Result<SetterAdmission, IpcError> {
        let result = self.admission_context().update(name, delta, persistent);
        self.sync_transport();
        result
    }
    /// Queue a GET and return its original generational identity.
    pub fn get(&mut self, selector: Selector<'_>) -> Result<GetId<'owner>, IpcError> {
        let result = self.admission_context().get(selector);
        self.sync_transport();
        result
    }
    /// Cancel queued/current GET callbacks without assigning its END to another query.
    pub fn get_cancel(&mut self, get: GetId<'owner>) -> Result<(), IpcError> {
        let result = self.admission_context().get_cancel(get);
        self.sync_transport();
        result
    }
    /// Register a logical watch, retained across connection epochs.
    pub fn watch(&mut self, selector: Selector<'_>) -> Result<WatchId<'owner>, IpcError> {
        let result = self.admission_context().watch(selector);
        self.sync_transport();
        result
    }
    /// Cancel a logical watch from this same instance.
    pub fn watch_cancel(&mut self, watch: WatchId<'owner>) -> Result<(), IpcError> {
        let result = self.admission_context().watch_cancel(watch);
        self.sync_transport();
        result
    }
    /// Apply the official destroy(sync_first) queue-length condition and fixed
    /// shutdown deadline. Drive until Destroyed to dispatch enabled continuations.
    /// A processing confirmation never claims durable storage.
    pub fn destroy(&mut self, sync_first: bool) -> Result<(), IpcError> {
        let deferred = sync_first
            && self.core.connection_epoch().is_some()
            && self.core.mq_nontransmitted_length() != 0;
        let now = if deferred {
            clock_now(&self.clock_source)?
        } else {
            AbsoluteTime::from_micros(0)
        };
        self.core.begin_destroy(sync_first, now)?;
        let result = self
            .scheduler
            .pump_admitted(&mut self.core, &self.clock_source, true);
        self.sync_transport();
        result
    }
    /// Select a finite processing-confirmation budget independently of retry
    /// backoff. Queue admission and real DISCONNECT/CONFIRM semantics match
    /// `destroy`; this starts no background task and never replays a mutation.
    pub fn destroy_with_timeout(
        &mut self,
        sync_first: bool,
        timeout: Duration,
    ) -> Result<(), IpcError> {
        let micros = u64::try_from(timeout.as_micros()).map_err(|_| Error::Overflow)?;
        self.core.begin_destroy_with_timeout(
            sync_first,
            clock_now(&self.clock_source)?,
            gnunet_types::Duration(micros),
        )?;
        self.sync_transport();
        Ok(())
    }
    /// Drain setters and request actual processing confirmation from the current
    /// connection, including when all setter frames have already been written.
    /// This explicit Rust policy uses the official DISCONNECT/CONFIRM exchange;
    /// it changes neither `destroy`'s queue condition nor older-epoch accounting.
    /// With no current connection, close immediately without creating a new one.
    pub fn confirm_and_destroy(&mut self, timeout: Duration) -> Result<(), IpcError> {
        let micros = u64::try_from(timeout.as_micros()).map_err(|_| Error::Overflow)?;
        let now = if self.core.connection_epoch().is_some() {
            clock_now(&self.clock_source)?
        } else {
            AbsoluteTime::from_micros(0)
        };
        self.core
            .begin_confirmed_destroy(now, gnunet_types::Duration(micros))?;
        self.sync_transport();
        Ok(())
    }
    /// Whether no queued/current/transmit/continuation work remains. Idle live
    /// watches retain the connection and still need driving for notifications.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        self.core.is_idle()
    }
    /// Whether final destruction has permanently retired this owner.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.core.is_closed()
    }
    /// Most recent actual OS failure, independently of classified callbacks.
    pub fn take_io_error(&mut self) -> Option<io::Error> {
        self.last_io_error.take()
    }
    /// Take an unconsumed configuration/MQ-creation failure, or the last socket
    /// failure. This is diagnostic state, never an acknowledgement of a setter.
    pub fn take_connect_error(&mut self) -> Option<IpcError> {
        self.scheduler
            .last_connect_error
            .take()
            .or_else(|| self.last_io_error.take().map(IpcError::Io))
    }
    /// Current virtual connection identity; it can exist before socket readiness.
    #[must_use]
    pub fn connection_epoch(&self) -> Option<ConnectionEpoch<'owner>> {
        self.core.connection_epoch()
    }
    /// Whether an original GET still owns a queued/current request or a
    /// completion; a cancelled current request remains only to drain its END.
    #[must_use]
    pub fn owns_get(&self, get: GetId<'owner>) -> bool {
        self.core.owns_get(get)
    }
    /// Whether this GET can still dispatch any callback. Use this to retire
    /// application-owned per-ID closures after explicit cancellation or an
    /// aborted iteration interrupted by connection loss, which has no terminal
    /// callback in the official C lifecycle.
    #[must_use]
    pub fn get_callbacks_enabled(&self, get: GetId<'owner>) -> bool {
        self.core.get_callbacks_enabled(get)
    }
    /// Whether an original logical watch remains registered in this owner.
    #[must_use]
    pub fn owns_watch(&self, watch: WatchId<'owner>) -> bool {
        self.core.owns_watch(watch)
    }

    fn lose(
        &mut self,
        epoch: ConnectionEpoch<'owner>,
        cause: Error,
    ) -> Result<IoEvent<'owner>, IpcError> {
        if self.core.connection_epoch() == Some(epoch) {
            self.core.prepare_connection_lost(epoch, cause)?;
        }
        self.sync_transport();
        Ok(IoEvent::Lost(epoch, cause))
    }
    fn poll_timer(
        &mut self,
        context: &mut Context<'_>,
        deadline: Option<Instant>,
    ) -> Poll<Result<IoEvent<'owner>, IpcError>> {
        let now = clock_now(&self.clock_source)?;
        let core_wake = self
            .core
            .next_wakeup()
            .filter(|at| at.as_micros() != u64::MAX)
            .map(|at| {
                Instant::now()
                    .checked_add(Duration::from_micros(
                        at.as_micros().saturating_sub(now.as_micros()),
                    ))
                    .ok_or(Error::Overflow)
            })
            .transpose()?;
        let wake = [deadline, core_wake].into_iter().flatten().min();
        let Some(wake) = wake else {
            return Poll::Pending;
        };
        let timer = self
            .timer
            .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(wake)));
        timer.as_mut().reset(wake);
        timer.as_mut().poll(context).map(|()| Ok(IoEvent::Activity))
    }
    fn poll_write(
        &mut self,
        context: &mut Context<'_>,
        deadline: Option<Instant>,
    ) -> Poll<Result<IoEvent<'owner>, IpcError>> {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Poll::Ready(Ok(IoEvent::WaitDeadline));
        }
        if self.scheduler.len == 0 {
            return Poll::Pending;
        }
        let Some(reader) = self.reader.as_ref() else {
            return Poll::Pending;
        };
        let stream = reader.connection();
        match stream.poll_write_ready(context) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(error)) => {
                self.last_io_error = Some(error);
                let epoch = self.io_epoch.ok_or(Error::Stale)?;
                return Poll::Ready(self.lose(epoch, Error::Io));
            }
            Poll::Ready(Ok(())) => {}
        }
        // Checking readiness does not count as the C MQ's first actual attempt.
        // try_write after readiness corresponds to socket_send, including EAGAIN.
        if !self.core.ready_destroy_pending() {
            self.core.tick(clock_now(&self.clock_source)?)?;
        }
        if self.core.is_closed() {
            self.pump()?;
            return Poll::Ready(Ok(IoEvent::Closed));
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Poll::Ready(Ok(IoEvent::WaitDeadline));
        }
        let envelope = &mut self.scheduler.envelopes[self.scheduler.head];
        let sending = envelope.sending.as_mut().ok_or(Error::Stale)?;
        let frame = sending.frame;
        let end = frame.len.min(
            sending
                .written
                .saturating_add(self.scheduler.limits.write_chunk_bytes),
        );
        let result = stream.try_write(&envelope.bytes[sending.written..end]);
        let count = match result {
            // client.c treats an actual zero-byte send like EAGAIN: an
            // irreversible first attempt, but not a full frame or remote ACK.
            Ok(0) => None,
            Ok(count) => Some(count),
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock
                    || error.kind() == io::ErrorKind::Interrupted =>
            {
                None
            }
            Err(error) => {
                self.last_io_error = Some(error);
                return Poll::Ready(self.lose(frame.epoch, Error::Io));
            }
        };
        if let Some(count) = count {
            sending.written += count;
        }
        if sending.written == frame.len {
            self.core.on_frame_written(frame.epoch, frame.transmit)?;
            self.scheduler.pop();
        } else if !sending.first_attempt {
            sending.first_attempt = true;
            self.core
                .on_first_send_attempt(frame.epoch, frame.transmit)?;
        }
        self.pump()?;
        Poll::Ready(Ok(IoEvent::Activity))
    }
    fn poll_read(
        &mut self,
        context: &mut Context<'_>,
        deadline: Option<Instant>,
    ) -> Poll<Result<IoEvent<'owner>, IpcError>> {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Poll::Ready(Ok(IoEvent::WaitDeadline));
        }
        let Some(reader) = self.reader.as_mut() else {
            return Poll::Pending;
        };
        let epoch = self.io_epoch.ok_or(Error::Stale)?;
        if !self.core.ready_destroy_pending() {
            self.core.tick(clock_now(&self.clock_source)?)?;
        }
        if self.core.is_closed() {
            self.pump()?;
            return Poll::Ready(Ok(IoEvent::Closed));
        }
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Poll::Ready(Ok(IoEvent::WaitDeadline));
        }
        match reader.poll_read(context) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(FrameReadError::Io(error))) => {
                self.last_io_error = Some(error);
                Poll::Ready(self.lose(epoch, Error::Io))
            }
            Poll::Ready(Ok(ReadStep::Eof)) => Poll::Ready(self.lose(epoch, Error::Io)),
            Poll::Ready(Err(FrameReadError::Truncated)) => {
                Poll::Ready(self.lose(epoch, Error::Truncated))
            }
            Poll::Ready(Err(FrameReadError::MalformedLength)) => {
                Poll::Ready(self.lose(epoch, Error::InvalidInput))
            }
            Poll::Ready(Err(FrameReadError::FrameLimit | FrameReadError::Allocation)) => {
                Poll::Ready(self.lose(epoch, Error::Capacity))
            }
            Poll::Ready(Ok(ReadStep::Progress { complete: true, .. })) => {
                Poll::Ready(Ok(IoEvent::Frame(epoch)))
            }
            Poll::Ready(Ok(ReadStep::Progress {
                complete: false, ..
            })) => Poll::Ready(Ok(IoEvent::Activity)),
        }
    }
    fn register_socket_failure(
        &mut self,
        epoch: ConnectionEpoch<'owner>,
    ) -> Result<IoEvent<'owner>, IpcError> {
        let delay = self
            .scheduler
            .socket_backoff
            .max(Duration::from_millis(1))
            .saturating_mul(2)
            .min(Duration::from_secs(900));
        // Time registration is after the actual socket failure. Refusal leaves
        // the exact native error and old backoff intact; only registration may
        // be retried, never its consumed native connect effect.
        let timer = self.scheduler.source.timer(delay)?;
        let error = self
            .scheduler
            .pending_native_error
            .take()
            .ok_or(Error::NotReady)?;
        self.scheduler.socket_retry = Some(timer);
        self.scheduler.socket_backoff = delay;
        self.last_io_error = Some(error);
        Ok(IoEvent::Retry(epoch, delay))
    }
    fn poll_io(
        &mut self,
        context: &mut Context<'_>,
        deadline: Option<Instant>,
    ) -> Poll<Result<IoEvent<'owner>, IpcError>> {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Poll::Ready(Ok(IoEvent::WaitDeadline));
        }
        if self.core.is_closed() {
            self.sync_transport();
            return Poll::Ready(Ok(IoEvent::Closed));
        }
        if let Some(subscription) = &mut self.clock_subscription {
            match subscription.poll_changed(context, self.clock_revision) {
                Poll::Ready(Err(error)) => return Poll::Ready(Err(clock_error(error))),
                Poll::Ready(Ok(sample)) => self.clock_revision = sample.revision,
                Poll::Pending => {}
            }
            let sample = self.clock_source.sample().map_err(clock_error)?;
            self.clock_revision = sample.revision;
            match subscription.poll_changed(context, sample.revision) {
                Poll::Ready(Err(error)) => return Poll::Ready(Err(clock_error(error))),
                Poll::Ready(Ok(_)) => {
                    context.waker().wake_by_ref();
                    return Poll::Ready(Ok(IoEvent::Activity));
                }
                Poll::Pending => {}
            }
        }
        self.pump()?;
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Poll::Ready(Ok(IoEvent::WaitDeadline));
        }
        if self.core.is_closed() {
            return Poll::Ready(Ok(IoEvent::Closed));
        }
        if let Some(next_attempt) = self.scheduler.unavailable.take() {
            return Poll::Ready(Ok(IoEvent::Unavailable(next_attempt)));
        }
        if self.core.pending_completions() != 0 {
            return Poll::Ready(Ok(IoEvent::Activity));
        }
        let Some(epoch) = self.scheduler.epoch else {
            if self.core.next_wakeup().is_none() {
                return Poll::Ready(Ok(IoEvent::Idle));
            }
            return self.poll_timer(context, deadline);
        };
        if self.reader.is_none() {
            if let Some(error) = &self.scheduler.socket_port_error {
                return Poll::Ready(Err(IpcError::Io(error.to_io())));
            }
            if self.scheduler.pending_native_error.is_some() {
                return Poll::Ready(self.register_socket_failure(epoch));
            }
            if self.connecting.is_none() {
                if let Some(timer) = &mut self.scheduler.socket_retry {
                    match timer.as_mut().poll(context) {
                        Poll::Ready(Ok(())) => {
                            self.scheduler.socket_retry = None;
                            self.scheduler.socket_ready = true;
                        }
                        Poll::Ready(Err(error)) => {
                            let error = gnunet_client_host::resolution::PortError::mark(error);
                            self.scheduler.socket_port_error =
                                gnunet_client_host::resolution::PortError::from_io(&error).cloned();
                            self.scheduler.socket_retry = None;
                            return Poll::Ready(Err(IpcError::Io(error)));
                        }
                        Poll::Pending => {}
                    }
                }
                if self.scheduler.socket_ready {
                    let endpoint = self.scheduler.endpoint.clone().ok_or(Error::NotReady)?;
                    self.connecting = Some(endpoint.attempt(self.scheduler.socket_round));
                    self.scheduler.socket_round = self.scheduler.socket_round.wrapping_add(1);
                    self.scheduler.socket_ready = false;
                }
            }
            if let Some(connecting) = &mut self.connecting {
                match Pin::new(connecting).poll(context) {
                    Poll::Ready(Ok(stream)) => {
                        self.connecting = None;
                        let limit = self.scheduler.limits.max_frame_bytes;
                        self.reader = Some(FrameReader::new(stream, limit, limit)?);
                        self.scheduler.socket_retry = None;
                        return Poll::Ready(Ok(IoEvent::Connected(epoch)));
                    }
                    Poll::Ready(Err(error)) => {
                        if gnunet_client_host::resolution::PortError::from_io(&error).is_some() {
                            // The original attempt retains its terminal refusal.
                            // Keep the epoch/envelopes and native backoff intact.
                            return Poll::Ready(Err(IpcError::Io(error)));
                        }
                        self.connecting = None;
                        self.scheduler.pending_native_error = Some(error);
                        return Poll::Ready(self.register_socket_failure(epoch));
                    }
                    Poll::Pending => {}
                }
            }
            return self.poll_timer(context, deadline);
        }
        self.read_first = !self.read_first;
        let first = if self.read_first {
            self.poll_read(context, deadline)
        } else {
            self.poll_write(context, deadline)
        };
        if first.is_ready() {
            return first;
        }
        let second = if self.read_first {
            self.poll_write(context, deadline)
        } else {
            self.poll_read(context, deadline)
        };
        if second.is_ready() {
            return second;
        }
        self.poll_timer(context, deadline)
    }

    /// Drive one step and dispatch its synchronous callback. `deadline` bounds
    /// this wait only; None has no wait budget. Dropping this future preserves
    /// cursor/epoch state, and does not call get_cancel or disconnect the owner.
    /// Return flow is used only for GET row iteration; WATCH ignores it as C does.
    pub async fn drive(
        &mut self,
        deadline: Option<Instant>,
        callback: impl FnMut(
            Event<'owner, '_>,
            &mut CallbackContext<'owner, '_, A, N, W, WW, T>,
        ) -> GetFlow,
    ) -> Result<Progress, IpcError> {
        let progress = self.drive_step(deadline, callback).await?;
        if self.core.is_idle()
            && let Some(reader) = &mut self.reader
        {
            reader.trim_idle();
        }
        if progress == Progress::Activity {
            tokio::task::yield_now().await;
        }
        Ok(progress)
    }
    async fn drive_step(
        &mut self,
        deadline: Option<Instant>,
        mut callback: impl FnMut(
            Event<'owner, '_>,
            &mut CallbackContext<'owner, '_, A, N, W, WW, T>,
        ) -> GetFlow,
    ) -> Result<Progress, IpcError> {
        if (self.core.retry_registration_pending() || self.core.is_closed())
            && let Some(completion) = self.core.take_completion()
        {
            callback(Event::GetComplete(completion), &mut self.context());
            self.pump()?;
            return Ok(Progress::Activity);
        }
        if self.core.ready_destroy_pending() {
            self.core.finalize_ready_destroy()?;
        }
        if !self.core.is_closed()
            && let Some(error) = self.scheduler.pending_clock_error.take()
        {
            return Err(IpcError::Io(error.to_io()));
        }
        self.pump()?;
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return Ok(Progress::WaitDeadline);
        }
        if let Some(completion) = self.core.take_completion() {
            callback(Event::GetComplete(completion), &mut self.context());
            self.pump()?;
            return Ok(Progress::Activity);
        }
        if let Some(report) = self.core.take_destroy_report() {
            callback(Event::Destroyed(report), &mut self.context());
            self.pump()?;
            return Ok(Progress::Closed);
        }
        let event = if let Some(epoch) = self.io_epoch
            && self.reader.as_ref().and_then(FrameReader::frame).is_some()
        {
            IoEvent::Frame(epoch)
        } else {
            poll_fn(|context| self.poll_io(context, deadline)).await?
        };
        match event {
            IoEvent::WaitDeadline => return Ok(Progress::WaitDeadline),
            IoEvent::Idle => return Ok(Progress::Idle),
            IoEvent::Closed => {
                if self.core.pending_completions() != 0 {
                    return Ok(Progress::Activity);
                }
                if let Some(report) = self.core.take_destroy_report() {
                    callback(Event::Destroyed(report), &mut self.context());
                }
                return Ok(Progress::Closed);
            }
            IoEvent::Activity => {}
            IoEvent::Connected(epoch) => {
                callback(Event::Connected(epoch), &mut self.context());
            }
            IoEvent::Retry(epoch, retry_after) => {
                callback(
                    Event::ConnectRetry { epoch, retry_after },
                    &mut self.context(),
                );
            }
            IoEvent::Unavailable(next_attempt) => {
                callback(
                    Event::ConnectionUnavailable { next_attempt },
                    &mut self.context(),
                );
            }
            IoEvent::Lost(epoch, cause) => {
                callback(Event::ConnectionLost { epoch, cause }, &mut self.context());
            }
            IoEvent::Frame(epoch) => self.dispatch_frame(epoch, &mut callback)?,
        }
        self.pump()?;
        Ok(Progress::Activity)
    }

    fn dispatch_frame(
        &mut self,
        epoch: ConnectionEpoch<'owner>,
        callback: &mut impl FnMut(
            Event<'owner, '_>,
            &mut CallbackContext<'owner, '_, A, N, W, WW, T>,
        ) -> GetFlow,
    ) -> Result<(), IpcError> {
        // A time-source refusal leaves the complete frame on this same reader.
        let now = clock_now(&self.clock_source)?;
        let reader = self.reader.as_mut().ok_or(Error::Stale)?;
        let mut context = CallbackContext {
            core: &mut self.core,
            scheduler: &mut self.scheduler,
            subsystem: &self.subsystem,
            clock_source: &self.clock_source,
            register_allowed: false,
        };
        let receive_error = reader
            .consume_frame(|input| -> Result<_, Error> {
                match context.core.receive_staged(epoch, input, now) {
                    Ok(Inbound::None) => {}
                    Ok(Inbound::GetValue { get, statistic }) => {
                        let flow = callback(Event::GetValue { get, statistic }, &mut context);
                        context.core.get_value_result(get, flow)?;
                    }
                    Ok(Inbound::WatchValue {
                        watch,
                        notification,
                    }) => {
                        let selector = context.core.watch_selector(watch, &mut self.watch_names)?;
                        callback(
                            Event::WatchValue {
                                watch,
                                selector,
                                notification,
                            },
                            &mut context,
                        );
                    }
                    Err(error) => return Ok(Some(error)),
                }
                Ok(None)
            })
            .ok_or(Error::Stale)??;
        if let Some(cause) = receive_error {
            self.pump()?;
            // A destroy deadline reached between reading and dispatch keeps its
            // original destruction report and does not emit ConnectionLost.
            if cause != Error::Deadline || !self.core.is_closed() {
                callback(Event::ConnectionLost { epoch, cause }, &mut self.context());
            }
        }
        Ok(())
    }
}
