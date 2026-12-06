//! Official hello_add composition: exact iteration -> skip-newer or REPLACE store.
use crate::*;
use gnunet_topology::VerifiedFrame;
use gnunet_wire::official::peerstore::{HELLO_KEY, HELLO_SUBSYSTEM};
use std::collections::VecDeque;

mod incoming;
use incoming::{Incoming, Receipt};

/// Original actual HELLO-add terminal observation, retaining CORE ingress scope.
#[derive(Debug)]
pub struct Outcome<'id> {
    /// Original sender source, not a new peer connection.
    pub core_epoch: core::ConnectionEpoch<'id>,
    /// Actual original sender public identity.
    pub sender: [u8; 32],
    /// Actual original PEERSTORE operation if admitted.
    pub operation: ps::Operation<'id>,
    /// Actual responding source if any.
    pub epoch: Option<ps::Epoch<'id>>,
    /// Exact outcome category.
    pub status: Status,
}
/// No local queue/write is called stored.
#[derive(Clone, Copy, Debug)]
pub enum Status {
    /// Actual original STORE_RESULT (one is GNUNET_OK).
    Store(i32),
    /// Actual scan saw a newer valid record; original iterator stopped.
    ExistingNewer(ps::Outcome),
    /// Original RPC ended locally; an exposed store may be unknown.
    Local(ps::Outcome),
    /// Original operation deadline before a STORE was admitted.
    NotSubmitted(Fault),
    /// Original source retired without an available authoritative store outcome.
    Indeterminate(Fault),
}
enum Stage<'id> {
    Iterating {
        operation: ps::Operation<'id>,
        message: core::Message,
    },
    ReadyStore(core::Message),
    Storing(ps::Operation<'id>),
    Stopping(ps::Operation<'id>),
}
impl<'id> Stage<'id> {
    const fn operation(&self) -> Option<ps::Operation<'id>> {
        match self {
            Self::Iterating { operation, .. }
            | Self::Storing(operation)
            | Self::Stopping(operation) => Some(*operation),
            Self::ReadyStore(_) => None,
        }
    }
}
struct Job<'id> {
    input: Receipt<'id>,
    stage: Stage<'id>,
    last: ps::Operation<'id>,
    epoch: Option<ps::Epoch<'id>>,
    grant: bool,
    drain: Option<Instant>,
    retired: bool,
}
impl Job<'_> {
    fn start_drain(&mut self, at: Instant, grace: Duration) -> Result<(), Fault> {
        self.drain = Some(
            self.input
                .bound
                .hard
                .min(at)
                .checked_add(grace)
                .ok_or(Fault::Overflow)?,
        );
        Ok(())
    }
}
pub(crate) struct Port<'id> {
    client: ps::Client<'id>,
    monitor: ps::Client<'id>,
    monitor_op: Option<ps::Operation<'id>>,
    monitor_grant: bool,
    pending: VecDeque<Incoming<'id>>,
    job: Option<Job<'id>>,
    scratch: Vec<u8>,
    limits: Limits,
    first: bool,
    synced: Option<ps::Epoch<'id>>,
    paused: Option<Instant>,
}
fn temporary(e: &gnunet_client_host::ConnectError) -> bool {
    matches!(
        e,
        gnunet_client_host::ConnectError::Protocol(
            Fault::Capacity | Fault::WouldBlock | Fault::NotReady
        )
    )
}
impl<'id> Port<'id> {
    pub fn new(
        general: &'id mut ps::Instance,
        monitor: &'id mut ps::Instance,
        source: EndpointSource,
        limits: Limits,
    ) -> Result<Self, Error> {
        let native = ps::Limits {
            operations: 1,
            source_bytes: 2 * 65535,
            output: gnunet_service_runtime::framing::Budget {
                frames: 4,
                bytes: 4 * 65535,
            },
            io_slice_bytes: limits.io_slice,
            retirement_grace_micros: u64::try_from(limits.grace.as_micros())
                .map_err(|_| Fault::Overflow)?,
            ..Default::default()
        };
        Ok(Self {
            client: ps::Client::new(general, source.duplicate()?, native)?,
            monitor: ps::Client::new_monitor(monitor, source, native)?,
            monitor_op: None,
            monitor_grant: false,
            pending: VecDeque::new(),
            job: None,
            scratch: alloc(limits.hello.maximum_address_bytes)?,
            limits,
            first: false,
            synced: None,
            paused: None,
        })
    }
    pub fn synced(&self) -> Option<ps::Epoch<'id>> {
        self.synced
    }
    pub fn begin_monitor(&mut self, until: Option<u64>) -> Result<bool, Error> {
        if self.monitor_op.is_some() {
            return Ok(false);
        }
        let op = self.monitor.monitor(
            ps::Filter {
                peer: None,
                subsystem: Some(HELLO_SUBSYSTEM),
                key: Some(HELLO_KEY),
            },
            true,
            until,
        )?;
        self.monitor_op = Some(op);
        Ok(true)
    }
    fn output(job: Job<'id>, op: ps::Operation<'id>, status: Status) -> Outcome<'id> {
        Outcome {
            core_epoch: job.input.epoch,
            sender: job.input.sender,
            operation: op,
            epoch: job.epoch,
            status,
        }
    }
    pub fn expire(
        &mut self,
        now: Option<u64>,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        let Some(job) = &mut self.job else {
            return Ok(());
        };
        let at = Instant::now();
        if !job.retired && job.drain.is_some_and(|d| at >= d) {
            let progress = self.client.reconnect()?;
            if let ps::Progress::Lost { .. } = progress {
                observe(Event::Lost("peerstore add original drain expired"));
            }
            job.retired = true;
            return Ok(());
        }
        if job.drain.is_none()
            && (at >= job.input.bound.hard || now.is_some_and(|n| n >= job.input.bound.until))
        {
            match job.stage.operation() {
                Some(op) => {
                    let _cancel = self.client.cancel(op)?;
                    job.start_drain(at, self.limits.grace)?;
                }
                None => {
                    let old = self.job.take().ok_or(Fault::Stale)?; // No STORE admitted; scan op is already terminal.
                    let operation = old.last;
                    observe(Event::HelloAdd(Self::output(
                        old,
                        operation,
                        Status::NotSubmitted(Fault::Deadline),
                    )));
                }
            }
        }
        Ok(())
    }
    pub fn next_native(&self) -> Option<Instant> {
        self.job
            .as_ref()
            .filter(|j| !j.retired)
            .map(|j| j.drain.unwrap_or(j.input.bound.hard))
    }
    pub fn next_logical(&self) -> Option<u64> {
        self.job
            .as_ref()
            .filter(|j| j.drain.is_none())
            .map(|j| j.input.bound.until)
    }
    pub fn rotate(&mut self, observe: &mut impl FnMut(Event<'id>)) -> Result<(), Error> {
        let a = self.client.reconnect();
        let b = self.monitor.reconnect();
        self.monitor_grant = false;
        self.synced = None;
        observe(Event::Lost("explicit peerstore source rotation"));
        match (a, b) {
            (Err(primary), Err(cleanup)) => {
                observe(Event::Cleanup(
                    "PEERSTORE monitor independent cleanup",
                    Error::Native(cleanup),
                ));
                Err(primary.into())
            }
            (Err(error), _) | (_, Err(error)) => Err(error.into()),
            _ => Ok(()),
        }
    }
    pub fn close(&mut self) -> Result<(), Error> {
        self.pending = VecDeque::new();
        let a = self.client.close();
        let b = self.monitor.close();
        a?;
        b?;
        Ok(())
    }
    pub fn close_observed(&mut self, observe: &mut impl FnMut(Event<'id>)) -> Result<(), Error> {
        self.pending = VecDeque::new();
        let a = self.client.close();
        let b = self.monitor.close();
        self.synced = None;
        while let Some(event) = self.client.next_event() {
            if let ps::Progress::Completed {
                epoch,
                operation,
                outcome,
                ..
            } = event
                && let Some(mut job) = self.job.take()
            {
                job.epoch = epoch;
                let status = match outcome {
                    ps::Outcome::StoreResult(raw) => Status::Store(raw),
                    _ => Status::Local(outcome),
                };
                observe(Event::HelloAdd(Self::output(job, operation, status)));
            }
        }
        while self.monitor.next_event().is_some() {}
        // Preserve the exact original input/RPC even when its callback was unavailable.
        if let Some(job) = self.job.take() {
            let operation = job.last;
            let status = if matches!(job.stage, Stage::ReadyStore(_)) {
                Status::NotSubmitted(Fault::Closed)
            } else {
                Status::Indeterminate(Fault::OutcomeUnknown)
            };
            observe(Event::HelloAdd(Self::output(job, operation, status)));
        }
        match (a, b) {
            (Err(primary), Err(cleanup)) => {
                observe(Event::Cleanup(
                    "PEERSTORE monitor independent cleanup",
                    Error::Native(cleanup),
                ));
                Err(primary.into())
            }
            (Err(error), _) | (_, Err(error)) => Err(error.into()),
            _ => Ok(()),
        }
    }
    fn maintain(&mut self, now: u64, observe: &mut impl FnMut(Event<'id>)) -> Result<bool, Error> {
        if self.monitor_grant
            && let Some(op) = self.monitor_op
        {
            match self.monitor.next(op, 1) {
                Ok(()) => {
                    self.monitor_grant = false;
                    return Ok(true);
                }
                Err(e) if temporary(&e) => {}
                Err(e) => return Err(e.into()),
            }
        }
        if let Some(job) = &mut self.job
            && job.drain.is_none()
            && now < job.input.bound.until
        {
            match &job.stage {
                Stage::ReadyStore(message) => {
                    match self.client.store(
                        ps::Record {
                            peer: job.input.peer,
                            expiry: job.input.expiry,
                            subsystem: Some(HELLO_SUBSYSTEM),
                            key: Some(HELLO_KEY),
                            value: message.as_ref(),
                        },
                        1,
                        job.input.bound.until,
                    ) {
                        Ok(op) => {
                            job.stage = Stage::Storing(op);
                            job.last = op;
                            job.epoch = None;
                            return Ok(true);
                        }
                        Err(e) if temporary(&e) => {}
                        Err(ps::Error::Protocol(Fault::Deadline)) => {
                            let old = self.job.take().ok_or(Fault::Stale)?;
                            let operation = old.last;
                            observe(Event::HelloAdd(Self::output(
                                old,
                                operation,
                                Status::NotSubmitted(Fault::Deadline),
                            )));
                            return Ok(true);
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                Stage::Iterating { operation, .. } if job.grant => {
                    match self.client.next(*operation, 1) {
                        Ok(()) => {
                            job.grant = false;
                            return Ok(true);
                        }
                        Err(e) if temporary(&e) => {}
                        Err(ps::Error::Protocol(Fault::Deadline)) => {
                            // The client already started retiring the scan.
                            job.grant = false;
                            job.start_drain(Instant::now(), self.limits.grace)?;
                            return Ok(true);
                        }
                        Err(e) => return Err(e.into()),
                    }
                }
                _ => {}
            }
        }
        Ok(false)
    }
    fn general(
        &mut self,
        progress: ps::Progress<'id>,
        now: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        match progress {
            ps::Progress::Record(record) => {
                let Some(job) = &mut self.job else {
                    return Err(Fault::Stale.into());
                };
                if !matches!(job.stage, Stage::Iterating { operation, .. } if operation == record.operation())
                {
                    return Err(Fault::Stale.into());
                }
                job.epoch = Some(record.epoch());
                let stored = record.record()?.record;
                if stored.peer != job.input.peer {
                    return Err(Fault::Malformed.into());
                }
                let newer = if stored.value.is_empty() || stored.expiry <= now {
                    false
                } else {
                    match VerifiedFrame::verify(
                        stored.value,
                        &mut self.scratch,
                        self.limits.hello,
                        self.limits.profile,
                        now,
                    ) {
                        Ok(frame) => {
                            *frame.verified().hello().peer().as_bytes() == job.input.peer
                                && frame.verified().hello().expiration().as_micros()
                                    > job.input.expiry
                        }
                        Err(_) => false,
                    }
                };
                if newer {
                    let op = record.operation();
                    self.client.cancel(op)?;
                    job.stage = Stage::Stopping(op);
                    job.grant = false;
                } else {
                    job.grant = true;
                }
            }
            ps::Progress::Written {
                epoch, operation, ..
            } => {
                if let Some(job) = &mut self.job
                    && job.stage.operation() == Some(operation)
                {
                    job.epoch = Some(epoch);
                }
            }
            ps::Progress::Completed {
                epoch,
                operation,
                outcome,
                ..
            } => {
                let Some(job) = self.job.as_mut() else {
                    return Ok(());
                };
                if job.stage.operation() != Some(operation) {
                    return Err(Fault::Stale.into());
                }
                job.epoch = epoch;
                let old = self.job.take().ok_or(Fault::Stale)?;
                if matches!(outcome, ps::Outcome::IterationEnd(1))
                    && old.drain.is_none()
                    && let Stage::Iterating { message, .. } = old.stage
                {
                    self.job = Some(Job {
                        stage: Stage::ReadyStore(message),
                        ..old
                    });
                    return Ok(());
                }
                let status = match (&old.stage, outcome) {
                    (Stage::Stopping(_), _) => Status::ExistingNewer(outcome),
                    (_, ps::Outcome::StoreResult(raw)) => Status::Store(raw),
                    _ => Status::Local(outcome),
                };
                observe(Event::HelloAdd(Self::output(old, operation, status)));
            }
            ps::Progress::Lost { .. } => observe(Event::Lost("peerstore general")),
            ps::Progress::ConnectRetry { error, .. } => {
                observe(Event::Io("peerstore retry", error))
            }
            ps::Progress::Unavailable(e) => return Err(e.into()),
            ps::Progress::Capacity(_) => {
                self.paused = Some(
                    Instant::now()
                        .checked_add(self.limits.tick)
                        .ok_or(Fault::Overflow)?,
                );
                observe(Event::Capacity("peerstore native record"));
            }
            _ => {}
        }
        Ok(())
    }
    fn monitoring(
        &mut self,
        progress: ps::Progress<'id>,
        engine: &mut Engine,
        now: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Result<(), Error> {
        match progress {
            ps::Progress::Record(record) => {
                if Some(record.operation()) != self.monitor_op {
                    return Err(Fault::Stale.into());
                }
                let stored = record.record()?.record;
                if stored.subsystem != Some(HELLO_SUBSYSTEM) || stored.key != Some(HELLO_KEY) {
                    return Err(Fault::Malformed.into());
                }
                if stored.value.is_empty() {
                    engine.remove_hello(stored.peer, now)
                } else if stored.expiry > now
                    && let Ok(frame) = VerifiedFrame::verify(
                        stored.value,
                        &mut self.scratch,
                        self.limits.hello,
                        self.limits.profile,
                        now,
                    )
                {
                    if *frame.verified().hello().peer().as_bytes() != stored.peer {
                        return Err(Fault::Malformed.into());
                    }
                    let coverage = frame.verified().coverage();
                    match engine.learn(frame, now) {
                        Ok(_) => observe(Event::Hello(stored.peer, coverage)),
                        Err(Fault::Capacity) => observe(Event::Capacity("hello inventory")),
                        Err(e) => return Err(e.into()),
                    }
                }
                self.monitor_grant = true;
            }
            ps::Progress::Sync { epoch, operation } => {
                if Some(operation) != self.monitor_op {
                    return Err(Fault::Stale.into());
                }
                self.synced = Some(epoch);
                observe(Event::Sync(epoch));
            }
            ps::Progress::Lost { .. } => {
                self.monitor_grant = false;
                self.synced = None;
                observe(Event::Lost(
                    "peerstore monitor; fresh epoch requires actual SYNC",
                ));
            }
            ps::Progress::Completed { .. } => {
                self.monitor_op = None;
            }
            ps::Progress::ConnectRetry { error, .. } => observe(Event::Io("monitor retry", error)),
            ps::Progress::Unavailable(e) => return Err(e.into()),
            ps::Progress::Capacity(_) => {
                self.paused = Some(
                    Instant::now()
                        .checked_add(self.limits.tick)
                        .ok_or(Fault::Overflow)?,
                );
                observe(Event::Capacity("peerstore monitor record"));
            }
            _ => {}
        }
        Ok(())
    }
    pub fn poll(
        &mut self,
        cx: &mut Context<'_>,
        engine: &mut Engine,
        now: u64,
        observe: &mut impl FnMut(Event<'id>),
    ) -> Poll<Result<(), Error>> {
        if self.paused.is_some_and(|at| Instant::now() < at) {
            return Poll::Pending;
        }
        self.paused = None;
        if self.maintain(now, observe)? {
            return Poll::Ready(Ok(()));
        }
        for off in 0..2 {
            if (off == 0) == self.first {
                let step = {
                    let f = self.client.drive(None);
                    let mut f = std::pin::pin!(f);
                    f.as_mut().poll(cx)
                };
                if let Poll::Ready(result) = step {
                    self.first = !self.first;
                    self.general(result?, now, observe)?;
                    return Poll::Ready(Ok(()));
                }
            } else {
                let step = {
                    let f = self.monitor.drive(None);
                    let mut f = std::pin::pin!(f);
                    f.as_mut().poll(cx)
                };
                if let Poll::Ready(result) = step {
                    self.first = !self.first;
                    self.monitoring(result?, engine, now, observe)?;
                    return Poll::Ready(Ok(()));
                }
            }
        }
        Poll::Pending
    }
}
impl Drop for Port<'_> {
    fn drop(&mut self) {
        let _closed = self.close();
    }
}
