//! Real accepted-MQ ownership and caller-driven original provider coordination.
use crate::{SystemProviders, gns, namestore as ns};
use gnunet_reclaim::{
    business::{
        self, Action, Completion, Effect, End, Exposure, Factory, Job, Output, Provider, Source,
    },
    ipc::{Iteration, Request},
};
use gnunet_service_runtime::{
    accepted::AcceptState,
    clock::ClockSubscription,
    framing::{Accounting, Budget, Limits as FrameLimits},
    readiness::FramedSources,
    service::{Listener, ShutdownMode},
};
use gnunet_types::Error as Fault;
use std::{
    future::{Future, poll_fn},
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};
mod backend;
mod client;
mod jobs;
mod lifecycle;
mod metrics;
pub use metrics::{METRIC_NAMES, Metrics};
mod types;
use self::{
    client::Peer,
    jobs::{Entry, Jobs, Tag},
};
pub use types::*;
type GnsClient<'g> = gns::BoundedClient<'g, 1, { gns::MAX_NAME_BYTES }>;
struct Native<T> {
    tag: Tag,
    effect: Effect,
    source: Source,
    epoch: T,
    total: usize,
    sent: usize,
    cancelling: bool,
    retire_at: Option<Instant>,
    forced: bool,
}
struct Store<'n> {
    binding: Native<ns::Epoch<'n>>,
    operation: ns::Operation<'n>,
    known_code: Option<u32>,
}
struct Query<'g> {
    binding: Native<gns::Epoch<'g>>,
    query: gns::QueryId<'g>,
    // Same native read remains queued after genuine old-MQ retirement.
    reconnecting: bool,
    kind: business::LookupKind,
    started: Instant,
    callback_recorded: bool,
}
struct Scan<'n> {
    tag: Tag,
    effect: Effect,
    iterator: ns::ZoneIterator<'n>,
    source: Option<Source>,
    epoch: Option<ns::Epoch<'n>>,
    total: usize,
    sent: usize,
}
/// A bounded production RECLAIM SERVICE. Caller storage brands outlive it; a
/// single shared NAMESTORE MQ and a single existing GNS-client MQ serve all jobs.
/// One additional real NAMESTORE scan MQ exists only during its original scan.
pub struct Server<'n, 'g> {
    factory: Factory,
    limits: Limits,
    ports: Ports,
    providers: SystemProviders,
    peers: FramedSources<Peer>,
    jobs: Jobs,
    domain: Rc<Domain>,
    next_client: u64,
    next_output: u64,
    ns_instance: &'n ns::Instance,
    ns: ns::Client<'n>,
    ns_limits: ns::Limits,
    ns_source: Option<(ns::Epoch<'n>, Source)>,
    ns_active: Option<Store<'n>>,
    ns_retry: Option<Instant>,
    gns: GnsClient<'g>,
    gns_source: Option<(gns::Epoch<'g>, Source)>,
    gns_active: Option<Query<'g>>,
    gns_retry: Option<Instant>,
    scan: Option<Scan<'n>>,
    writer: Option<Tag>,
    identity: Source,
    entropy: Source,
    credential: Source,
    accept: AcceptState,
    subscription: Box<dyn ClockSubscription>,
    revision: u64,
    last_now: u64,
    timer: Pin<Box<Sleep>>,
    class: usize,
    listener_cursor: usize,
    shutdown: Option<ShutdownMode>,
    closed: bool,
    yield_due: bool,
    report: Report,
    metrics: Metrics,
}
impl Limits {
    fn framing(self) -> FrameLimits {
        FrameLimits {
            frame_bytes: self.frame_bytes,
            ordinary: Budget {
                frames: 1,
                bytes: self.frame_bytes,
            },
            reserved: Budget::default(),
            accounting: Accounting::Retained,
            io_slice_bytes: self.io_slice_bytes,
        }
    }
    fn validate(self) -> Result<(), Fault> {
        self.framing().validate()?;
        if self.clients == 0
            || self.clients > 1024
            || self.operations == 0
            || self.operations > 1024
            || self.per_client == 0
            || self.per_client > self.operations
            || self.frame_bytes < 128
        {
            return Err(Fault::InvalidInput);
        }
        for d in [
            self.first_input,
            self.input_lifetime,
            self.output_lifetime,
            self.operation_lifetime,
            self.retirement_grace,
        ] {
            if d.is_zero()
                || Instant::now().checked_add(d).is_none()
                || d.as_micros() > u128::from(u64::MAX - 1)
            {
                return Err(Fault::Deadline);
            }
        }
        Ok(())
    }
}
impl<'n, 'g> Server<'n, 'g> {
    /// Construct actual bounded clients with explicit shared sources/clock and
    /// supplied real system provider owner. No socket or background task opens
    /// here; actual Connected callbacks authorize source bindings later.
    pub fn new(
        ns_instance: &'n ns::Instance,
        gns_instance: &'g mut gns::Instance,
        core: business::Limits,
        limits: Limits,
        ports: Ports,
        providers: SystemProviders,
    ) -> Result<Self, Error> {
        limits.validate()?;
        if core.jobs != limits.operations
            || core.frame_bytes != limits.frame_bytes
            || core.sources < 6
            || !Arc::ptr_eq(&ports.clock, &ports.namestore.clock())
            || !Arc::ptr_eq(&ports.clock, &ports.gns.clock())
        {
            return Err(Fault::Conflict.into());
        }
        let factory = Factory::new(core)?;
        let identity = factory.bind(Provider::Identity)?;
        let entropy = factory.bind(Provider::Entropy)?;
        let credential = factory.bind(Provider::Credential)?;
        let ns_limits = ns::Limits {
            operations: 1,
            source_bytes: limits.frame_bytes,
            frame_bytes: limits.frame_bytes,
            io_slice_bytes: limits.io_slice_bytes,
            records: core.records,
            label_bytes: 255,
            record_sets: 1,
            retirement_grace: limits.retirement_grace,
            reconnect: true,
            ..ns::Limits::default()
        };
        let ns = ns::Client::new(ns_instance, ports.namestore.duplicate()?, ns_limits)?;
        let gns = GnsClient::new(
            gns_instance,
            ports.gns.duplicate()?,
            gns::Limits {
                frame_bytes: limits.frame_bytes,
                records: core.records,
                output: Budget {
                    frames: 1,
                    bytes: limits.frame_bytes,
                },
                io_slice_bytes: limits.io_slice_bytes,
            },
        )?;
        let sample = ports.clock.sample().map_err(Error::Clock)?;
        let subscription = ports.clock.subscribe().map_err(Error::Clock)?;
        Ok(Self {
            factory,
            limits,
            ports,
            providers,
            peers: FramedSources::new(limits.clients)?,
            jobs: Jobs::new(limits.operations)?,
            domain: Rc::new(Domain { _private: 0 }),
            next_client: 0,
            next_output: 0,
            ns_instance,
            ns,
            ns_limits,
            ns_source: None,
            ns_active: None,
            ns_retry: None,
            gns,
            gns_source: None,
            gns_active: None,
            gns_retry: None,
            scan: None,
            writer: None,
            identity,
            entropy,
            credential,
            accept: AcceptState::default(),
            subscription,
            revision: sample.revision,
            last_now: sample.now.as_micros(),
            timer: Box::pin(tokio::time::sleep(Duration::ZERO)),
            class: 0,
            listener_cursor: 0,
            shutdown: None,
            closed: false,
            yield_due: false,
            report: Report::default(),
            metrics: Metrics::default(),
        })
    }
    fn entry(&self, tag: Tag) -> Result<&Entry, Fault> {
        self.jobs.entry(tag).ok_or(Fault::StaleGeneration)
    }
    fn entry_mut(&mut self, tag: Tag) -> Result<&mut Entry, Fault> {
        self.jobs.edit(tag).ok_or(Fault::StaleGeneration)
    }
    /// Current actual local counters; no secret-bearing diagnostics.
    #[must_use]
    pub const fn report(&self) -> Report {
        self.report
    }
    /// Actual GNS callback counters, including empty results, on this same owner.
    /// Reading does no provider IO or timestamp synthesis.
    #[must_use]
    pub const fn metrics(&self) -> Metrics {
        self.metrics
    }
}
