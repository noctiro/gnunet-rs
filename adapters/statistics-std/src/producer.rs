//! Shared bounded original-source STATISTICS counter/gauge producer.
//! Reuses the admitted native handle; no new runtime, task, protocol or recovery owner.
use crate::{
    IpcError,
    handle::{self, DriveError, StatisticsHandle},
};
use gnunet_client::{
    statistics::{Selector, Set},
    statistics_handle::{ConnectionEpoch, DestroyOutcome, DestroyReport, GetFlow, SetterAdmission},
};
use gnunet_client_host::{EndpointSource, LiveConfiguration, resolution::SharedResolution};
use gnunet_service_runtime::clock::RuntimeClock;
use std::{
    fmt,
    future::Future,
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};
const NAME_BYTES: usize = 128;
type Handle<'id> = StatisticsHandle<'id, 2, NAME_BYTES, 1, 1, 2>;
/// Meaning of one source coordinate; no mutation grants a remote receipt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Kind {
    /// A nondecreasing actual source total, emitted as positive signed chunks.
    Counter,
    /// A nondecreasing source total emitted as negative chunks against another
    /// counter on the same official key. Only locally whole-written increments
    /// from that counter grant decrement credit.
    CounterDecrease {
        /// Coordinate of the positive counter in this producer's metric list.
        against: usize,
    },
    /// A current inventory value, emitted with an absolute official SET.
    Gauge,
}
/// Fixed official name, operation kind and persistence request of one metric.
#[derive(Clone, Copy, Debug)]
pub struct Metric {
    /// Exact official C-string bytes, without the trailing NUL.
    pub name: &'static [u8],
    /// Source value meaning and official SET/UPDATE selection.
    pub kind: Kind,
    /// Official wire persistence flag, never a storage acknowledgement.
    pub persistent: bool,
}
impl Metric {
    /// Define a cumulative positive counter.
    pub const fn counter(name: &'static [u8], persistent: bool) -> Self {
        Self {
            name,
            kind: Kind::Counter,
            persistent,
        }
    }
    /// Define the negative contribution paired with a positive counter.
    /// The producer checks that `against` selects the only positive counter
    /// on the same key with the same persistence policy.
    pub const fn counter_decrease(name: &'static [u8], persistent: bool, against: usize) -> Self {
        Self {
            name,
            kind: Kind::CounterDecrease { against },
            persistent,
        }
    }
    /// Define an absolute current gauge, which may increase or decrease.
    pub const fn gauge(name: &'static [u8], persistent: bool) -> Self {
        Self {
            name,
            kind: Kind::Gauge,
            persistent,
        }
    }
}

fn valid_metric(metrics: &[Metric], i: usize) -> bool {
    let metric = metrics[i];
    if let Kind::CounterDecrease { against } = metric.kind
        && !metrics.get(against).is_some_and(|positive| {
            positive.kind == Kind::Counter
                && positive.name == metric.name
                && positive.persistent == metric.persistent
        })
    {
        return false;
    }
    metrics[..i].iter().enumerate().all(|(j, previous)| {
        previous.name != metric.name
            || matches!(metric.kind, Kind::CounterDecrease { against } if against == j)
            || matches!(previous.kind, Kind::CounterDecrease { against } if against == i)
    })
}
/// A diagnostic snapshot supplied by the original business owner.
#[derive(Clone, Copy, Debug)]
pub struct Snapshot<const N: usize> {
    /// Real cumulative totals/current gauge values in the fixed metric order.
    pub values: [u64; N],
    /// The business observer could not represent an actual observation exactly.
    pub overflowed: bool,
}
impl<const N: usize> Snapshot<N> {
    /// Preserve actual source values and their independent overflow observation.
    pub const fn new(values: [u64; N], overflowed: bool) -> Self {
        Self { values, overflowed }
    }
}
/// Once-selected metadata and bounds for this one original producer allocation.
pub struct Configuration<const N: usize> {
    /// Exact official subsystem name.
    pub subsystem: &'static [u8],
    /// Immutable metric definitions; this allocation never retags an index.
    pub metrics: &'static [Metric; N],
    /// Explicit current baseline. Prior counter observations are not replayed;
    /// gauges still emit their actual initial absolute value, including zero.
    pub initial: Snapshot<N>,
    /// Finite native mutation resources and lifetime.
    pub limits: Limits,
}
/// Explicit original native operation and per-frame resource bounds.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Fixed native limit for each original SET or UPDATE.
    pub operation: Duration,
    /// Actual complete native frame capacity, from128 through4096.
    pub max_frame_bytes: usize,
    /// Fair native write quantum, positive and no larger than frame capacity.
    pub write_chunk_bytes: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            operation: Duration::from_secs(5),
            max_frame_bytes: 256,
            write_chunk_bytes: 256,
        }
    }
}

/// STATISTICS producer operation or frame limits are outside the supported range.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidLimits;

impl fmt::Display for InvalidLimits {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("invalid STATISTICS producer limits")
    }
}

impl std::error::Error for InvalidLimits {}

impl Limits {
    /// Check this finite resource policy without creating any source/socket.
    pub fn validate(self) -> Result<(), InvalidLimits> {
        if self.operation.is_zero()
            || self.operation.as_micros() >= u64::MAX as u128
            || Instant::now().checked_add(self.operation).is_none()
            || !(128..=4096).contains(&self.max_frame_bytes)
            || self.write_chunk_bytes == 0
            || self.write_chunk_bytes > self.max_frame_bytes
        {
            return Err(InvalidLimits);
        }
        Ok(())
    }
}
/// Original error/fence reason, with no invented wire outcome.
#[derive(Debug)]
pub enum Cause {
    /// Actual selected STATISTICS owner refusal, possibly after admission.
    Ipc(IpcError),
    /// Original native operation or final-drain hard bound expired.
    Deadline,
    /// Real original connected MQ was retired; no old mutation is replayed.
    ConnectionLost {
        /// Actual retired native epoch, for diagnostics only.
        epoch: u64,
        /// Original native classified cause.
        reason: gnunet_types::Error,
        /// An additional error returned by the poll that observed the loss.
        subsequent: Option<DriveError>,
    },
    /// The shared native owner reported a genuine failed/discarding final drain.
    Destroy {
        /// Exact actual report, not a synthesized processing acknowledgement.
        report: DestroyReport,
    },
    /// A caller supplied another Core's/reset counters to this original publisher.
    CounterRegression {
        /// Original official counter index in the fixed metric definitions.
        counter: usize,
    },
    /// Source clock was not the same exact Arc as the original service clock.
    ClockIdentity,
    /// Explicit invalid finite configuration.
    InvalidLimits,
    /// Actual callback counters/time exceeded finite representation.
    ObservationOverflow,
    /// The exclusive single-mutation lifecycle was violated.
    Invariant,
}
/// Original failure plus independent native/error-after-callback/cleanup facts.
#[derive(Debug)]
pub struct Failure {
    /// First actual refusal or independently reached original native deadline.
    pub cause: Cause,
    retirement: RetirementErrors,
}
impl Failure {
    fn new(cause: Cause) -> Self {
        Self {
            cause,
            retirement: RetirementErrors::default(),
        }
    }

    /// An additional error returned by the poll that observed the loss.
    #[must_use]
    pub fn subsequent(&self) -> Option<&DriveError> {
        match &self.cause {
            Cause::ConnectionLost { subsequent, .. } => subsequent.as_ref(),
            _ => None,
        }
    }

    /// Original OS error retained separately by the native owner.
    #[must_use]
    pub fn transport(&self) -> Option<&io::Error> {
        self.retirement.transport.as_ref()
    }

    /// Independent failure while selecting or opening the connection.
    #[must_use]
    pub fn connection(&self) -> Option<&IpcError> {
        self.retirement.connection.as_ref()
    }

    /// The protocol state machine's refusal to begin immediate retirement.
    #[must_use]
    pub fn cleanup(&self) -> Option<&gnunet_types::Error> {
        self.retirement.cleanup.as_ref()
    }
}

#[derive(Debug, Default)]
struct RetirementErrors {
    transport: Option<io::Error>,
    connection: Option<IpcError>,
    cleanup: Option<gnunet_types::Error>,
}
impl fmt::Display for Failure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "STATISTICS original={:?}; transport={:?}; connection={:?}; cleanup={:?}",
            self.cause,
            self.transport(),
            self.connection(),
            self.cleanup()
        )
    }
}
impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            Cause::Ipc(error) => Some(error),
            _ => self
                .subsequent()
                .map(|e| e as &dyn std::error::Error)
                .or_else(|| self.transport().map(|e| e as &dyn std::error::Error))
                .or_else(|| self.connection().map(|e| e as &dyn std::error::Error))
                .or_else(|| self.cleanup().map(|e| e as &dyn std::error::Error)),
        }
    }
}
/// Exact value of one original official setter, fixed at admission.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Value {
    /// Signed relative chunk and the corresponding original source coordinate.
    Delta {
        /// Exact signed amount passed to the official UPDATE.
        amount: i64,
        /// Previous cumulative source coordinate plus the chunk's magnitude.
        target: u64,
    },
    /// Absolute gauge value; a later snapshot cannot change this frame.
    Absolute(u64),
}
impl Value {
    fn target(self) -> u64 {
        match self {
            Self::Delta { target, .. } | Self::Absolute(target) => target,
        }
    }
}
/// Original one-frame intent. Epoch is diagnostic, never a peer identity.
#[derive(Clone, Copy, Debug)]
pub struct Pending {
    /// Exact immutable metric index.
    pub counter: usize,
    /// Original unchanged wire setter value.
    pub value: Value,
    /// Original fixed native target, intersected with the final drain target.
    pub hard: Instant,
    /// Actual connected native epoch, if it has already been observed.
    pub epoch: Option<u64>,
}
/// Original factual accounting; no field proves remote processing/persistence.
#[derive(Clone, Copy, Debug)]
pub struct Report<const N: usize> {
    /// Actual explicit source baseline; counter history at/before it is excluded.
    pub baseline: [u64; N],
    /// Latest real source snapshot supplied to this allocation.
    pub observed: [u64; N],
    /// Original source coordinate after a same-epoch whole frame write. None
    /// means no setter was wholly written; it does not certify the baseline.
    pub settled: [Option<u64>; N],
    /// One original mutation whose local transfer remains pending.
    pub pending: Option<Pending>,
    /// Retired original mutation with uncertain exposure, permanently not replayed.
    pub unknown: Option<Pending>,
    /// Last actual connected native epoch.
    pub epoch: Option<u64>,
    /// Actual native Destroyed observation, including unconfirmed metadata.
    pub destroyed: Option<DestroyReport>,
    /// Official statistics.DISABLE created no native source.
    pub disabled: bool,
    /// No actual native owner remains.
    pub closed: bool,
    /// An actual failure/abort permanently fenced this allocation.
    pub fenced: bool,
}
/// One bounded actual producer step.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Progress {
    /// Real native/admission/destruction progress, not a remote acknowledgement.
    Activity,
    /// The original same-source frame was actually wholly written locally.
    Written {
        /// Actual immutable metric index.
        counter: usize,
        /// Original unchanged setter value, not the newest observed snapshot.
        value: Value,
    },
    /// Actual original native owner retired, or official disable.
    Closed,
}
struct Mutation<'id> {
    info: Pending,
    epoch: Option<ConnectionEpoch<'id>>,
}
#[derive(Default)]
struct Events<'id> {
    connected: Option<ConnectionEpoch<'id>>,
    lost: Option<(ConnectionEpoch<'id>, gnunet_types::Error)>,
    destroyed: Option<DestroyReport>,
}

/// One reusable actual native STATISTICS producer with constant caller-selected storage.
/// One original setter is outstanding; no GET/WATCH or competing mutation is submitted.
/// A lost/error source is permanently fenced; it is never recreated to replay an
/// uncertain relative delta. Explicit new publishers start from an explicit fresh
/// current baseline, rather than claiming the old delta was delivered.
pub struct Producer<'id, const N: usize> {
    owner: Option<Handle<'id>>,
    limits: Limits,
    metrics: &'static [Metric; N],
    cursor: usize,
    pending: Option<Mutation<'id>>,
    connected: Option<ConnectionEpoch<'id>>,
    operation_alarm: Option<Pin<Box<Sleep>>>,
    closing: Option<Instant>,
    close_alarm: Option<Pin<Box<Sleep>>>,
    destroying: bool,
    report: Report<N>,
}
impl<'id, const N: usize> Producer<'id, N> {
    /// Keep the original live config, Resolver and SAME actual clock Arc.
    /// `initial` belongs to this original Core and establishes a non-delivery
    /// baseline, including on an explicit fresh publisher after a prior loss.
    pub fn new(
        instance: &'id mut handle::Instance,
        live: LiveConfiguration,
        resolution: SharedResolution,
        clock: Arc<dyn RuntimeClock>,
        configuration: Configuration<N>,
    ) -> Result<Self, Failure> {
        let Configuration {
            subsystem,
            metrics,
            initial,
            limits,
        } = configuration;
        limits
            .validate()
            .map_err(|InvalidLimits| Failure::new(Cause::InvalidLimits))?;
        if initial.overflowed {
            return Err(Failure::new(Cause::ObservationOverflow));
        }
        if N == 0
            || subsystem.is_empty()
            || subsystem.len() >= NAME_BYTES
            || metrics.iter().enumerate().any(|(i, metric)| {
                let size = Set {
                    selector: Selector {
                        subsystem,
                        name: metric.name,
                    },
                    flags: 0,
                    value: 0,
                }
                .encoded_len();
                metric.name.is_empty()
                    || metric.name.len() >= NAME_BYTES
                    || !size.is_ok_and(|n| n <= limits.max_frame_bytes)
                    || !valid_metric(metrics, i)
            })
        {
            return Err(Failure::new(Cause::InvalidLimits));
        }
        let source = EndpointSource::live(live.clone(), b"statistics", resolution.clone());
        if !Arc::ptr_eq(&source.clock(), &clock) {
            return Err(Failure::new(Cause::ClockIdentity));
        }
        let owner = Handle::from_live_config(
            instance,
            live,
            resolution,
            subsystem,
            handle::Limits {
                max_frame_bytes: limits.max_frame_bytes,
                write_chunk_bytes: limits.write_chunk_bytes,
            },
        )
        .map_err(|e| Failure::new(Cause::Ipc(e)))?;
        let baseline = initial.values;
        let disabled = owner.is_none();
        Ok(Self {
            owner,
            limits,
            metrics,
            cursor: 0,
            pending: None,
            connected: None,
            operation_alarm: None,
            closing: None,
            close_alarm: None,
            destroying: false,
            report: Report {
                baseline,
                observed: baseline,
                settled: [None; N],
                pending: None,
                unknown: None,
                epoch: None,
                destroyed: None,
                disabled,
                closed: disabled,
                fenced: false,
            },
        })
    }
    /// Read metadata only; taking a report never grants retry/delivery authority.
    #[must_use]
    pub fn report(&self) -> Report<N> {
        self.report
    }
    /// True only when no actual native owner remains, including official disable.
    #[must_use]
    pub fn is_closed(&self) -> bool {
        self.report.closed
    }
    fn snapshot(&mut self, snapshot: Snapshot<N>) -> Result<(), Failure> {
        if snapshot.overflowed {
            return Err(self.fail(Cause::ObservationOverflow));
        }
        if let Some(counter) = snapshot
            .values
            .iter()
            .zip(&self.report.observed)
            .enumerate()
            .position(|(i, (now, old))| self.metrics[i].kind != Kind::Gauge && now < old)
        {
            return Err(self.fail(Cause::CounterRegression { counter }));
        }
        self.report.observed = snapshot.values;
        Ok(())
    }
    /// Supply real source facts and admit at most one original setter. Queuing
    /// does not advance settled coordinates or prove remote processing.
    pub fn refresh(&mut self, snapshot: Snapshot<N>) -> Result<bool, Failure> {
        if self.report.closed || self.closing.is_some() {
            return Ok(false);
        }
        self.snapshot(snapshot)?;
        self.admit()
    }
    fn next_value(&self) -> Option<(usize, Value)> {
        let position = |i: usize| self.report.settled[i].unwrap_or(self.report.baseline[i]);
        for offset in 0..N {
            let i = (self.cursor + offset) % N;
            let desired = self.report.observed[i];
            match self.metrics[i].kind {
                Kind::Counter | Kind::CounterDecrease { .. } => {
                    let current = position(i);
                    let mut magnitude = desired - current;
                    let decrease = match self.metrics[i].kind {
                        Kind::CounterDecrease { against } => {
                            let increases = position(against) - self.report.baseline[against];
                            let decreases = current - self.report.baseline[i];
                            magnitude = magnitude.min(increases - decreases);
                            true
                        }
                        _ => false,
                    };
                    let amount = i64::try_from(magnitude).unwrap_or(i64::MAX);
                    if amount != 0 {
                        return Some((
                            i,
                            Value::Delta {
                                amount: if decrease { -amount } else { amount },
                                target: current + amount.unsigned_abs(),
                            },
                        ));
                    }
                }
                Kind::Gauge if self.report.settled[i] != Some(desired) => {
                    return Some((i, Value::Absolute(desired)));
                }
                Kind::Gauge => {}
            }
        }
        None
    }
    fn admit(&mut self) -> Result<bool, Failure> {
        if self.pending.is_some() || self.destroying || self.report.closed {
            return Ok(false);
        }
        let Some(handle) = &self.owner else {
            return Err(self.fail(Cause::Invariant));
        };
        if handle.is_closed() {
            return Err(self.fail(Cause::Ipc(IpcError::Closed)));
        }
        if !handle.is_idle() {
            return Err(self.fail(Cause::Invariant));
        }
        let Some((counter, value)) = self.next_value() else {
            return Ok(false);
        };
        let now = Instant::now();
        if self.closing.is_some_and(|hard| now >= hard) {
            return Err(self.fail(Cause::Deadline));
        }
        let Some(hard) = now.checked_add(self.limits.operation) else {
            return Err(self.fail(Cause::InvalidLimits));
        };
        let hard = self.closing.map_or(hard, |closing| hard.min(closing));
        if let Some(alarm) = &mut self.operation_alarm {
            alarm.as_mut().reset(hard);
        } else {
            self.operation_alarm = Some(Box::pin(tokio::time::sleep_until(hard)));
        }
        let epoch = handle.connection_epoch();
        let info = Pending {
            counter,
            value,
            hard,
            epoch: epoch.map(ConnectionEpoch::value),
        };
        // Keep intent before the setter, which can fail after actual admission.
        self.pending = Some(Mutation { info, epoch });
        self.report.pending = Some(info);
        let Some(handle) = self.owner.as_mut() else {
            return Err(self.fail(Cause::Invariant));
        };
        let definition = self.metrics[counter];
        let result = match value {
            Value::Delta { amount, .. } => {
                handle.update(definition.name, amount, definition.persistent)
            }
            Value::Absolute(value) => handle.set(definition.name, value, definition.persistent),
        };
        match result {
            Ok(SetterAdmission::Queued) => {
                let epoch = handle.connection_epoch();
                if let Some(p) = &mut self.pending {
                    p.epoch = epoch;
                    p.info.epoch = epoch.map(ConnectionEpoch::value);
                    self.report.pending = Some(p.info);
                }
                self.cursor = (counter + 1) % N;
                Ok(true)
            }
            Ok(_) => Err(self.fail(Cause::Invariant)),
            Err(error) => Err(self.fail(Cause::Ipc(error))),
        }
    }
    /// Original native deadlines FIRST. This registers/checks only local Sleep
    /// owners; no source sampling, Resolver access or socket IO occurs here.
    /// Failure uses immediate destroy(false)+Drop, which physically retires the
    /// original source and does not sample its canonical clock after Core closes.
    pub fn poll_native_guard(&mut self, cx: &mut Context<'_>) -> Poll<Result<Progress, Failure>> {
        if self.report.closed {
            return Poll::Pending;
        }
        let operation = self.pending.is_some()
            && self
                .operation_alarm
                .as_mut()
                .is_some_and(|a| a.as_mut().poll(cx).is_ready());
        let closing = self
            .close_alarm
            .as_mut()
            .is_some_and(|a| a.as_mut().poll(cx).is_ready());
        if operation || closing {
            Poll::Ready(Err(self.fail(Cause::Deadline)))
        } else {
            Poll::Pending
        }
    }
    /// Poll actual same-source native IO. Lost/error paths fence BEFORE any idle
    /// observation can be interpreted as an original successful whole write.
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        wait: Option<Instant>,
    ) -> Poll<Result<Progress, Failure>> {
        if let Poll::Ready(result) = self.poll_native_guard(cx) {
            return Poll::Ready(result);
        }
        if self.report.closed {
            return Poll::Ready(Ok(Progress::Closed));
        }
        let admitted = match self.admit() {
            Ok(v) => v,
            Err(e) => return Poll::Ready(Err(e)),
        };
        // A newly admitted mutation must register its ORIGINAL native hard in
        // this very poll before a canonical-clock/native future can stay Pending.
        if let Poll::Ready(result) = self.poll_native_guard(cx) {
            return Poll::Ready(result);
        }

        if self.closing.is_some()
            && !self.destroying
            && self.pending.is_none()
            && self.next_value().is_none()
        {
            self.destroying = true;
            if let Some(handle) = &mut self.owner
                && let Err(error) = handle.destroy(true)
            {
                return Poll::Ready(Err(self.fail(Cause::Ipc(error))));
            }
        }
        if self.pending.is_none() && !self.destroying {
            return if admitted {
                Poll::Ready(Ok(Progress::Activity))
            } else {
                Poll::Pending
            };
        }
        let mut events = Events::default();
        let result = {
            let Some(handle) = &mut self.owner else {
                return Poll::Ready(Err(self.fail(Cause::Invariant)));
            };
            let mut driving = std::pin::pin!(handle.drive_native(wait, |event, _context| {
                match event {
                    handle::Event::Connected(epoch) => events.connected = Some(epoch),
                    handle::Event::ConnectionLost { epoch, cause } => {
                        events.lost = Some((epoch, cause))
                    }
                    handle::Event::Destroyed(report) => events.destroyed = Some(report),
                    _ => {}
                }
                GetFlow::Continue
            }));
            driving.as_mut().poll(cx)
        };
        self.report.destroyed = events.destroyed.or(self.report.destroyed);
        if let Some((epoch, reason)) = events.lost {
            self.report.epoch = Some(epoch.value());
            let subsequent = match result {
                Poll::Ready(Err(error)) => Some(error),
                _ => None,
            };
            return Poll::Ready(Err(self.fail(Cause::ConnectionLost {
                epoch: epoch.value(),
                reason,
                subsequent,
            })));
        }
        let result = match result {
            Poll::Ready(Err(error)) => {
                return Poll::Ready(Err(self.fail(Cause::Ipc(error.into()))));
            }
            Poll::Ready(Ok(progress)) => Poll::Ready(progress),
            Poll::Pending => Poll::Pending,
        };
        if let Some(epoch) = events.connected {
            if self.connected.is_some_and(|old| old != epoch)
                || self
                    .pending
                    .as_ref()
                    .and_then(|p| p.epoch)
                    .is_some_and(|old| old != epoch)
            {
                return Poll::Ready(Err(self.fail(Cause::Invariant)));
            }
            self.connected = Some(epoch);
            self.report.epoch = Some(epoch.value());
            if let Some(p) = &mut self.pending {
                p.epoch = Some(epoch);
                p.info.epoch = Some(epoch.value());
                self.report.pending = Some(p.info);
            }
        }
        if let Some(report) = events.destroyed {
            // Destroy can clear queues without whole-writing a setter. Never
            // reclassify this as delivery, even if the resulting Core is idle.
            if self.pending.is_some() {
                self.burn_pending();
                self.report.fenced = true;
            }
            if report.queued_mutations_discarded != 0
                || matches!(
                    report.outcome,
                    DestroyOutcome::Deadline | DestroyOutcome::ConnectionLost
                )
            {
                return Poll::Ready(Err(self.fail(Cause::Destroy { report })));
            }
            self.owner = None;
            self.report.closed = true;
            return Poll::Ready(Ok(Progress::Closed));
        }
        if !self.destroying
            && let Some(p) = &self.pending
        {
            let same = self.owner.as_ref().is_some_and(|handle| {
                !handle.is_closed() && handle.is_idle() && handle.connection_epoch() == p.epoch
            }) && p.epoch.is_some()
                && p.epoch == self.connected;
            if same {
                let counter = p.info.counter;
                let value = p.info.value;
                let target = value.target();
                if let Value::Delta { amount, target } = value
                    && self.report.settled[counter]
                        .unwrap_or(self.report.baseline[counter])
                        .checked_add(amount.unsigned_abs())
                        != Some(target)
                {
                    return Poll::Ready(Err(self.fail(Cause::Invariant)));
                }
                self.report.settled[counter] = Some(target);
                self.pending = None;
                self.report.pending = None;
                return Poll::Ready(Ok(Progress::Written { counter, value }));
            }
        }
        match result {
            Poll::Ready(handle::Progress::Closed) => {
                Poll::Ready(Err(self.fail(Cause::Ipc(IpcError::Closed))))
            }
            Poll::Ready(_) => Poll::Ready(Ok(Progress::Activity)),
            Poll::Pending if admitted => Poll::Ready(Ok(Progress::Activity)),
            Poll::Pending => Poll::Pending,
        }
    }
    /// Freeze one final actual Core snapshot and one unchanged native drain hard
    /// target. Repeat calls neither replace counters nor extend that grace.
    pub fn begin_close(&mut self, snapshot: Snapshot<N>, grace: Duration) -> Result<(), Failure> {
        if self.report.closed || self.closing.is_some() {
            return Ok(());
        }
        if grace.is_zero() || grace.as_micros() >= u64::MAX as u128 {
            return Err(self.fail(Cause::InvalidLimits));
        }
        let Some(hard) = Instant::now().checked_add(grace) else {
            return Err(self.fail(Cause::InvalidLimits));
        };
        self.snapshot(snapshot)?;
        self.closing = Some(hard);
        self.close_alarm = Some(Box::pin(tokio::time::sleep_until(hard)));
        Ok(())
    }
    /// Explicit clock-free forced retirement when another original source has
    /// already failed. Pending relative work remains Unknown and is never replayed.
    /// Caller retains its independent original failure; this returns only an actual
    /// failure of retiring this same statistics owner, not a fabricated cancellation.
    pub fn abort(&mut self) -> Result<(), Failure> {
        if self.report.closed {
            return Ok(());
        }
        let mut retirement = self.fence();
        if let Some(error) = retirement.cleanup.take() {
            return Err(Failure {
                cause: Cause::Ipc(error.into()),
                retirement,
            });
        }
        Ok(())
    }
    fn burn_pending(&mut self) {
        if let Some(p) = self.pending.take() {
            self.report.unknown = Some(p.info);
        }
        self.report.pending = None;
    }
    fn fence(&mut self) -> RetirementErrors {
        self.burn_pending();
        self.report.fenced = true;
        self.report.closed = true;
        let Some(mut handle) = self.owner.take() else {
            return RetirementErrors::default();
        };
        // take_connect_error can also consume the OS error; take it first.
        let transport = handle.take_io_error();
        let connection = handle.take_connect_error();
        let cleanup = if handle.is_closed() {
            None
        } else {
            handle.discard().err()
        };
        RetirementErrors {
            transport,
            connection,
            cleanup,
        }
    }

    fn fail(&mut self, cause: Cause) -> Failure {
        Failure {
            cause,
            retirement: self.fence(),
        }
    }
}
impl<const N: usize> Drop for Producer<'_, N> {
    fn drop(&mut self) {
        let _unobserved_retirement = self.abort();
    }
}
