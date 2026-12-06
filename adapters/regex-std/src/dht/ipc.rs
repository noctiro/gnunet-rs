//! One original DHT reader shared by bounded REGEX jobs.
use super::{Event, Failure, Get, Provider, Put};
use gnunet_dht_client_host as client;
use gnunet_regex_service::{JobId, Reply};
use gnunet_resources::try_reserve_bounded;
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_types::{BlockType, Error as Fault};
use gnunet_wire::official::{
    AbsoluteTime, FrameBuffer, MAX_MESSAGE_SIZE, OwnedFrame,
    dht::ipc::{self, PUT_FIXED_LEN},
};
use std::{
    error::Error,
    fmt,
    future::Future,
    mem,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};

#[cfg(test)]
mod tests;

/// DHT IPC job, buffer and phase limits.
#[derive(Clone, Copy, Debug)]
pub struct IpcLimits {
    /// Maximum original jobs, including terminal metadata awaiting release.
    pub operations: usize,
    /// Independent retained native request and queued PUT body budgets.
    /// Each queued PUT also reserves one fixed wire prefix under `operations`.
    pub bytes: usize,
    /// Maximum original xquery extent, including its terminator.
    pub query_bytes: usize,
    /// Maximum original state/accepting payload.
    pub block_bytes: usize,
    /// Maximum combined predecessor identities copied from one original reply.
    pub paths: usize,
    /// Original PUT and GET registration/STOP write lifetime, not a search TTL.
    pub output_lifetime: Duration,
    /// Original partial response lifetime, beginning with its first actual byte.
    pub partial_input: Duration,
    /// Maximum bytes in one original native syscall.
    pub io_slice_bytes: usize,
}
impl Default for IpcLimits {
    fn default() -> Self {
        Self {
            operations: 1024,
            bytes: 32 * 1024 * 1024,
            query_bytes: 4097,
            block_bytes: gnunet_regex::MAX_BLOCK_BYTES - 1,
            paths: 128,
            output_lifetime: Duration::from_secs(30),
            partial_input: Duration::from_secs(15),
            io_slice_bytes: MAX_MESSAGE_SIZE,
        }
    }
}
struct WaitingPut {
    prefix: ipc::PutPrefix,
    expiration: AbsoluteTime,
    payload: OwnedFrame,
}
impl WaitingPut {
    fn new(put: ipc::Put<'_>, body_limit: usize) -> Result<Self, Fault> {
        if put.payload.len() > body_limit {
            return Err(Fault::Capacity);
        }
        let waiting = Self {
            prefix: put.prefix()?,
            expiration: put.expiration,
            payload: FrameBuffer::copy_from(put.payload, PUT_FIXED_LEN)?.freeze(),
        };
        if waiting.retained_body_bytes() > body_limit {
            return Err(Fault::Capacity);
        }
        Ok(waiting)
    }

    fn retained_body_bytes(&self) -> usize {
        self.payload.retained_bytes() - PUT_FIXED_LEN
    }
}
enum Operation<'a> {
    Get(client::GetId<'a>),
    Waiting(WaitingPut),
    Put(client::OperationId<'a>),
    Refused,
}
struct Row<'a> {
    job: JobId,
    operation: Operation<'a>,
    hard: Option<Instant>,
    retiring: bool,
    quiet: bool,
    terminal: Option<client::Outcome>,
    failure: Option<Failure>,
}
struct ReplyOwner<'a> {
    job: JobId,
    received: client::Received<'a>,
    get_path: Vec<[u8; 32]>,
    put_path: Vec<[u8; 32]>,
}
enum Pending<'a> {
    Rejected(JobId, gnunet_regex_service::Error),
    Reply(ReplyOwner<'a>),
    Complete(JobId),
    Failed(JobId),
    Source(Failure),
}
impl Pending<'_> {
    fn job(&self) -> Option<&JobId> {
        match self {
            Self::Reply(reply) => Some(&reply.job),
            Self::Complete(job) | Self::Failed(job) | Self::Rejected(job, _) => Some(job),
            Self::Source(_) => None,
        }
    }
}
/// Original one-shot terminal observation. The local outcome never proves remote
/// storage, replication or processing; canceled writes retain their real fact.
#[derive(Debug)]
pub struct PutRetirement {
    /// Actual native client outcome for this same original PUT.
    pub outcome: client::Outcome,
}
impl fmt::Display for PutRetirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "original REGEX DHT PUT locally retired: {:?}",
            self.outcome
        )
    }
}
impl Error for PutRetirement {}
#[derive(Debug)]
struct SourceLoss(client::LossCause);
impl fmt::Display for SourceLoss {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "original REGEX DHT source lost: {:?}", self.0)
    }
}
impl Error for SourceLoss {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        match &self.0 {
            client::LossCause::Io(error) => Some(error),
            client::LossCause::Protocol(error) | client::LossCause::Resource(error) => Some(error),
            _ => None,
        }
    }
}
#[derive(Debug)]
struct Independent {
    original: Failure,
    cleanup: Failure,
}
impl fmt::Display for Independent {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}; independent DHT cleanup: {}",
            self.original, self.cleanup
        )
    }
}
impl Error for Independent {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        Some(self.original.as_ref())
    }
}
/// DHT IPC provider. GETs are persistent; finite bounds apply
/// to registration/STOP/PUT and partial native input, never the full search.
/// The outer factory owns Instance; no task, Resolver or self-reference is added.
pub struct IpcProvider<'a> {
    client: client::Client<'a>,
    clock: Arc<dyn RuntimeClock>,
    limits: IpcLimits,
    rows: Vec<Row<'a>>,
    refused: Option<JobId>,
    pending: Option<Pending<'a>>,
    deferred_source: Option<Failure>,
    startup: Option<Instant>,
    connection: Option<Instant>,
    partial: Option<Instant>,
    alarm: Option<Pin<Box<Sleep>>>,
    alarm_at: Option<Instant>,
    closing: bool,
    cursor: usize,
}
impl<'a> IpcProvider<'a> {
    /// Construct the original DHT client without starting I/O.
    pub fn new(
        instance: &'a mut client::Instance,
        source: client::EndpointSource,
        limits: IpcLimits,
        startup_until: Instant,
    ) -> Result<Self, Failure> {
        if limits.operations == 0
            || limits.operations > 65536
            || limits.bytes < MAX_MESSAGE_SIZE
            || limits
                .operations
                .checked_mul(PUT_FIXED_LEN)
                .and_then(|prefixes| limits.bytes.checked_add(prefixes))
                .is_none()
            || limits.query_bytes == 0
            || limits.query_bytes > 65536
            || limits.block_bytes == 0
            || limits.block_bytes >= gnunet_regex::MAX_BLOCK_BYTES
            || limits.paths > 65535
            || limits.io_slice_bytes == 0
            || Instant::now() >= startup_until
        {
            return Err(Fault::InvalidInput.into());
        }
        for duration in [limits.output_lifetime, limits.partial_input] {
            if duration.is_zero() || Instant::now().checked_add(duration).is_none() {
                return Err(Fault::Deadline.into());
            }
        }
        let mut client_limits = client::Limits::default();
        client_limits.protocol.gets = limits.operations;
        client_limits.protocol.operations = limits.operations;
        client_limits.protocol.monitors = 0;
        client_limits.protocol.hellos = 0;
        client_limits.protocol.known_per_get = 0;
        client_limits.protocol.attempts = 1;
        client_limits.protocol.frame_bytes = MAX_MESSAGE_SIZE;
        client_limits.protocol.source_bytes = limits.bytes;
        client_limits.output.frames = 1;
        client_limits.output.bytes = MAX_MESSAGE_SIZE;
        client_limits.io_slice_bytes = limits.io_slice_bytes;
        let clock = source.clock();
        Ok(Self {
            client: client::Client::new(instance, source, client_limits)?,
            clock,
            limits,
            rows: Vec::new(),
            refused: None,
            pending: None,
            deferred_source: None,
            startup: Some(startup_until),
            connection: None,
            partial: None,
            alarm: None,
            alarm_at: None,
            closing: false,
            cursor: 0,
        })
    }
    /// Only an actual currently attached local DHT MQ qualifies initial readiness.
    pub fn ready(&self) -> bool {
        !self.closing && self.client.epoch().is_some()
    }
    fn index(&self, job: &JobId) -> Result<usize, Failure> {
        self.rows
            .iter()
            .position(|row| row.job == *job)
            .ok_or_else(|| Fault::Stale.into())
    }
    fn due(&self) -> Result<Instant, Failure> {
        Instant::now()
            .checked_add(self.limits.output_lifetime)
            .ok_or_else(|| Fault::Overflow.into())
    }
    fn reserve(&mut self, job: &JobId) -> Result<usize, Failure> {
        if self.rows.iter().any(|row| row.job == *job) {
            return Err(Fault::Conflict.into());
        }
        if self.refused.is_some() {
            return Err(Fault::NotReady.into());
        }
        let reserved = if self.closing {
            Err(Fault::Closed)
        } else {
            try_reserve_bounded(&mut self.rows, self.limits.operations, 1)
        };
        if let Err(error) = reserved {
            // A refusal before DHT admission still needs an exact identity for
            // quiescent/release, even when growing the table itself failed.
            self.refused = Some(job.clone());
            return Err(error.into());
        }
        let at = self.rows.len();
        self.rows.push(Row {
            job: job.clone(),
            operation: Operation::Refused,
            hard: None,
            retiring: false,
            quiet: true,
            terminal: None,
            failure: None,
        });
        Ok(at)
    }
    fn discard_closed_storage(&mut self) {
        if self.closing && self.rows.is_empty() {
            self.rows = Vec::new();
        }
    }
    fn remove_row(&mut self, index: usize) {
        self.rows.swap_remove(index);
        self.discard_closed_storage();
    }
    fn collected(&mut self, completion: client::Completion<'a>) -> Result<(), Failure> {
        let row = self
            .rows
            .iter_mut()
            .find(|row| matches!(row.operation, Operation::Put(id) if id == completion.operation))
            .ok_or(Fault::Stale)?;
        if row.terminal.is_some() {
            return Err(Fault::Conflict.into());
        }
        row.quiet = true;
        row.hard = None;
        row.terminal = Some(completion.outcome);
        Ok(())
    }
    fn collect(&mut self) -> Result<(), Failure> {
        while let Some(completion) = self.client.take_completion() {
            self.collected(completion)?;
        }
        Ok(())
    }
    fn detached(&mut self) {
        self.connection = None;
        self.partial = None;
        for row in &mut self.rows {
            if row.retiring && matches!(row.operation, Operation::Get(_)) {
                row.quiet = true;
                row.hard = None;
            }
        }
    }
    fn detach(&mut self) -> Result<(), Failure> {
        let result = self.client.retire_io();
        self.detached();
        match result {
            Ok(_) => self.collect(),
            Err(original) => {
                let _actual = self.client.close();
                self.closing = true;
                self.detached();
                let cleanup = self.collect().err();
                Err(match cleanup {
                    Some(cleanup) => Box::new(Independent {
                        original: Box::new(original),
                        cleanup,
                    }) as Failure,
                    None => Box::new(original),
                })
            }
        }
    }
    fn stop_row(&mut self, at: usize) -> Result<(), Failure> {
        self.collect()?;
        if self.rows[at].quiet {
            return Ok(());
        }
        self.rows[at].retiring = true;
        let result = match &self.rows[at].operation {
            Operation::Get(id) => self.client.stop(*id),
            Operation::Put(id) => self.client.cancel(*id),
            Operation::Waiting(_) | Operation::Refused => {
                self.rows[at].operation = Operation::Refused;
                self.rows[at].quiet = true;
                self.rows[at].hard = None;
                return Ok(());
            }
        };
        match result {
            Ok(client::Cancel::BeforeIssue) => {
                self.rows[at].quiet = true;
                self.rows[at].hard = None;
                self.rows[at].operation = Operation::Refused;
                Ok(())
            }
            Ok(client::Cancel::Draining) => {
                if self.rows[at].hard.is_none() {
                    self.rows[at].hard = Some(self.due()?);
                }
                Ok(())
            }
            Err(error) => Err(Box::new(error)),
        }
    }
    fn queued_put_body_bytes(&self) -> Result<usize, Fault> {
        self.rows.iter().try_fold(0usize, |sum, row| {
            let bytes = if let Operation::Waiting(wait) = &row.operation {
                wait.retained_body_bytes()
            } else {
                0
            };
            sum.checked_add(bytes).ok_or(Fault::Overflow)
        })
    }
    fn issue_waiting(&mut self) -> Result<bool, Failure> {
        if self.closing || self.client.epoch().is_none() {
            return Ok(false);
        }
        let Some(at) = self
            .rows
            .iter()
            .position(|row| !row.retiring && matches!(row.operation, Operation::Waiting(_)))
        else {
            return Ok(false);
        };
        let now = self.clock.sample()?.now;
        let row = &mut self.rows[at];
        let Operation::Waiting(wait) = mem::replace(&mut row.operation, Operation::Refused) else {
            return Err(Fault::Conflict.into());
        };
        let expired = now > wait.expiration || row.hard.is_some_and(|hard| Instant::now() >= hard);
        let result = if expired {
            Err(Fault::Deadline.into())
        } else if wait.payload.is_empty() {
            // Match borrowed PUT admission, which refuses an empty body before
            // reserving a DHT command slot.
            Err(client::Error::from(Fault::InvalidInput).into())
        } else {
            self.client
                .put_from_frame(&wait.prefix, wait.payload, 0)
                .map_err(|rejected| Failure::from(client::Error::from(rejected.reason)))
        };
        match result {
            Ok(id) => row.operation = Operation::Put(id),
            Err(error) => {
                row.quiet = true;
                row.hard = None;
                row.failure = Some(error);
            }
        }
        Ok(true)
    }
    fn select_terminal(&mut self) -> Result<bool, Failure> {
        if self.pending.is_some() {
            return Ok(true);
        }
        let length = self.rows.len();
        for step in 0..length {
            let at = (self.cursor + step) % length;
            let row = &mut self.rows[at];
            if !row.quiet {
                continue;
            }
            if let Some(outcome) = row.terminal.take() {
                self.cursor = (at + 1) % length;
                if outcome == client::Outcome::Written && row.failure.is_none() {
                    self.pending = Some(Pending::Complete(row.job.clone()));
                } else {
                    let actual: Failure = Box::new(PutRetirement { outcome });
                    row.failure = Some(match row.failure.take() {
                        Some(original) => Box::new(Independent {
                            original,
                            cleanup: actual,
                        }),
                        None => actual,
                    });
                    self.pending = Some(Pending::Failed(row.job.clone()));
                }
                return Ok(true);
            }
            if row.failure.is_some() {
                self.cursor = (at + 1) % length;
                self.pending = Some(Pending::Failed(row.job.clone()));
                return Ok(true);
            }
        }
        Ok(false)
    }
    fn observed(&mut self) -> Result<Event<'_>, Failure> {
        match self.pending.as_ref().ok_or(Fault::NotReady)? {
            Pending::Rejected(job, error) => Ok(Event::Rejected {
                job: job.clone(),
                error: *error,
            }),
            Pending::Complete(job) => Ok(Event::PutComplete(job.clone())),
            Pending::Failed(job) => {
                let row = &self.rows[self.index(job)?];
                Ok(Event::Failed {
                    job: job.clone(),
                    error: row.failure.as_deref().ok_or(Fault::NotReady)?,
                })
            }
            Pending::Source(error) => Ok(Event::SourceFailure {
                error: error.as_ref(),
            }),
            Pending::Reply(owner) => {
                let result = owner.received.result()?;
                Ok(Event::Reply {
                    job: owner.job.clone(),
                    reply: Reply {
                        expires: result.expiration.as_micros(),
                        key: *result.key,
                        kind: result.block_type,
                        block: result.payload,
                        get_path: &owner.get_path,
                        put_path: &owner.put_path,
                    },
                })
            }
        }
    }
    fn inbound(&mut self, received: client::Received<'a>) -> Result<(), Failure> {
        self.partial = None;
        let client::Event::Result { get, .. } = received.event() else {
            return Ok(());
        };
        let Some(at) = self.rows.iter().position(|row| {
            !row.retiring && matches!(row.operation, Operation::Get(id) if id == *get)
        }) else {
            return Ok(());
        };
        let result = received.result()?;
        if result.payload.len() > self.limits.block_bytes
            || result
                .get_path
                .len()
                .checked_add(result.put_path.len())
                .is_none_or(|n| n > self.limits.paths)
        {
            self.pending = Some(Pending::Rejected(
                self.rows[at].job.clone(),
                gnunet_regex_service::Error::Capacity,
            ));
            return Ok(());
        }
        let mut get_path = Vec::new();
        let mut put_path = Vec::new();
        get_path
            .try_reserve_exact(result.get_path.len())
            .map_err(|_| Fault::Capacity)?;
        put_path
            .try_reserve_exact(result.put_path.len())
            .map_err(|_| Fault::Capacity)?;
        for (path, source) in [
            (&mut get_path, result.get_path),
            (&mut put_path, result.put_path),
        ] {
            for element in source.elements() {
                path.push(*element.signer());
            }
        }
        self.pending = Some(Pending::Reply(ReplyOwner {
            job: self.rows[at].job.clone(),
            received,
            get_path,
            put_path,
        }));
        Ok(())
    }
    fn source_failure(&mut self, error: Failure) -> Result<(), Failure> {
        if self.pending.is_none() {
            self.pending = Some(Pending::Source(error));
        } else if self.deferred_source.is_none() {
            self.deferred_source = Some(error);
        } else {
            return Err(Box::new(Independent {
                original: self.deferred_source.take().ok_or(Fault::NotReady)?,
                cleanup: error,
            }));
        }
        Ok(())
    }
    fn earliest(&self) -> Option<Instant> {
        self.rows
            .iter()
            .filter_map(|row| row.hard)
            .chain(self.startup)
            .chain(self.connection)
            .chain(self.partial)
            .min()
    }
    fn native_guard(&mut self, cx: &mut Context<'_>) -> Result<bool, Failure> {
        // Original settled PUT notices win over a later guard/cancel decision.
        self.collect()?;
        let target = self.earliest();
        if target != self.alarm_at {
            self.alarm_at = target;
            self.alarm = target.map(|at| Box::pin(tokio::time::sleep_until(at)));
        }
        if let Some(alarm) = &mut self.alarm {
            let _registered = alarm.as_mut().poll(cx);
        }
        let now = Instant::now();
        if self.startup.is_some_and(|hard| now >= hard) {
            self.startup = None;
            let original: Failure = Fault::Deadline.into();
            let cleanup = self.close().err();
            return Err(match cleanup {
                Some(cleanup) => Box::new(Independent { original, cleanup }),
                None => original,
            });
        }
        if self.connection.is_some_and(|hard| now >= hard)
            || self.partial.is_some_and(|hard| now >= hard)
        {
            if let Err(cleanup) = self.detach() {
                return Err(Box::new(Independent {
                    original: Fault::Deadline.into(),
                    cleanup,
                }));
            }
            self.source_failure(Fault::Deadline.into())?;
            return Ok(true);
        }
        if let Some(at) = self
            .rows
            .iter()
            .position(|row| !row.quiet && row.hard.is_some_and(|hard| now >= hard))
        {
            if let Err(cleanup) = self.stop_row(at).and_then(|()| self.detach()) {
                return Err(Box::new(Independent {
                    original: Fault::Deadline.into(),
                    cleanup,
                }));
            }
            self.rows[at].hard = None;
            if !self.rows[at].quiet {
                return Err(Fault::NotReady.into());
            }
            if self.rows[at].failure.is_none() {
                self.rows[at].failure = Some(Fault::Deadline.into());
            }
            return Ok(true);
        }
        Ok(false)
    }
    fn progress(&mut self, progress: client::Progress<'a>) -> Result<(), Failure> {
        match progress {
            client::Progress::Connected(_) => {
                self.startup = None;
                self.connection = None;
                self.partial = None;
                let hard = self.due()?;
                for row in &mut self.rows {
                    if !row.quiet
                        && !row.retiring
                        && row.hard.is_none()
                        && matches!(row.operation, Operation::Get(_))
                    {
                        row.hard = Some(hard);
                    }
                }
            }
            client::Progress::Completed(completion) => self.collected(completion)?,
            client::Progress::Written {
                action: client::Action::Get(id),
                ..
            } => {
                if let Some(row) = self
                    .rows
                    .iter_mut()
                    .find(|row| matches!(row.operation, Operation::Get(get) if get == id))
                    && !row.retiring
                {
                    row.hard = None;
                }
            }
            client::Progress::Written {
                action: client::Action::Stop(id),
                ..
            } => {
                if let Some(row) = self
                    .rows
                    .iter_mut()
                    .find(|row| matches!(row.operation, Operation::Get(get) if get == id))
                {
                    row.quiet = true;
                    row.hard = None;
                }
            }
            client::Progress::Inbound(received) => self.inbound(received)?,
            client::Progress::Lost { cause, .. } => {
                self.detached();
                self.collect()?;
                self.pending = Some(Pending::Source(Box::new(SourceLoss(cause))));
            }
            client::Progress::ConnectRetry { error, .. } => {
                self.connection = None;
                self.pending = Some(Pending::Source(Box::new(error)));
            }
            client::Progress::Unavailable(error) => {
                self.pending = Some(Pending::Source(Box::new(error)))
            }
            client::Progress::Capacity(_) => {
                self.pending = Some(Pending::Source(Fault::Capacity.into()))
            }
            client::Progress::Activity { read_bytes, .. }
                if read_bytes > 0 && self.partial.is_none() =>
            {
                self.partial = Some(
                    Instant::now()
                        .checked_add(self.limits.partial_input)
                        .ok_or(Fault::Overflow)?,
                );
            }
            client::Progress::Closed if !self.closing => {
                return Err(Fault::Closed.into());
            }
            _ => {}
        }
        Ok(())
    }
}
impl Provider for IpcProvider<'_> {
    fn clock(&self) -> Arc<dyn RuntimeClock> {
        self.clock.clone()
    }
    fn put(&mut self, job: JobId, request: Put<'_>) -> Result<(), Failure> {
        let at = self.reserve(&job)?;
        let hard = self.due()?;
        let put = ipc::Put {
            block_type: request.kind,
            options: request.options,
            replication: request.replication,
            expiration: AbsoluteTime::from_micros(request.expires),
            key: &request.key,
            payload: request.block,
        };
        if !matches!(
            BlockType(put.block_type),
            BlockType::REGEX | BlockType::REGEX_ACCEPT
        ) || put.payload.len() > self.limits.block_bytes
            || self.clock.sample()?.now > put.expiration
        {
            return Err(Fault::InvalidInput.into());
        }
        if self.client.epoch().is_some() {
            let id = self.client.put(put)?;
            self.rows[at].operation = Operation::Put(id);
        } else {
            let remaining = self
                .limits
                .bytes
                .checked_sub(self.queued_put_body_bytes()?)
                .ok_or(Fault::Capacity)?;
            self.rows[at].operation = Operation::Waiting(WaitingPut::new(put, remaining)?);
        }
        self.rows[at].quiet = false;
        self.rows[at].hard = Some(hard);
        Ok(())
    }
    fn get(&mut self, job: JobId, request: Get<'_>) -> Result<(), Failure> {
        let at = self.reserve(&job)?;
        let hard = self.due()?;
        let valid_query = match BlockType(request.kind) {
            BlockType::REGEX => request.xquery.last() == Some(&0),
            BlockType::REGEX_ACCEPT => request.xquery.is_empty(),
            _ => false,
        };
        if !valid_query || request.xquery.len() > self.limits.query_bytes {
            return Err(Fault::InvalidInput.into());
        }
        let id = self.client.get(client::Get {
            key: &request.key,
            block_type: request.kind,
            options: request.options,
            replication: request.replication,
            extended_query: request.xquery,
        })?;
        self.rows[at].operation = Operation::Get(id);
        self.rows[at].quiet = false;
        self.rows[at].hard = Some(hard);
        Ok(())
    }
    fn retire(&mut self, job: &JobId) -> Result<(), Failure> {
        let at = self.index(job)?;
        self.stop_row(at)
    }
    fn quiescent(&self, job: &JobId) -> Result<bool, Failure> {
        if self.refused.as_ref() == Some(job) {
            return Ok(true);
        }
        let row = &self.rows[self.index(job)?];
        Ok(row.quiet && !matches!(&self.pending, Some(Pending::Reply(reply)) if reply.job == *job))
    }
    fn release(&mut self, job: &JobId) -> Result<bool, Failure> {
        if !self.quiescent(job)? {
            return Ok(false);
        }
        if self.refused.as_ref() == Some(job) {
            self.refused = None;
            return Ok(true);
        }
        let at = self.index(job)?;
        if self.pending.as_ref().and_then(Pending::job) == Some(job)
            || self.rows[at].terminal.is_some()
            || self.rows[at].failure.is_some()
        {
            return Ok(false);
        }
        self.remove_row(at);
        Ok(true)
    }
    fn poll_native_guard(&mut self, cx: &mut Context<'_>) -> Result<bool, Failure> {
        self.native_guard(cx)
    }
    fn poll_next(&mut self, cx: &mut Context<'_>) -> Poll<Result<Event<'_>, Failure>> {
        self.native_guard(cx)?;
        if self.pending.is_none()
            && let Some(error) = self.deferred_source.take()
        {
            self.pending = Some(Pending::Source(error));
        }
        if self.pending.is_none() {
            self.collect()?;
            if !self.select_terminal()? && !self.is_closed() {
                if self.issue_waiting()? {
                    cx.waker().wake_by_ref();
                } else {
                    if !self.closing && self.client.epoch().is_none() && self.connection.is_none() {
                        self.connection = Some(self.due()?);
                    }
                    match self.client.poll_with_input(cx, self.earliest(), true) {
                        Poll::Pending => return Poll::Pending,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(Box::new(error))),
                        Poll::Ready(Ok(progress)) => self.progress(progress)?,
                    }
                }
                self.select_terminal()?;
            }
        }
        if self.pending.is_some() {
            Poll::Ready(self.observed())
        } else {
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
    fn consume(&mut self) -> Result<Option<Failure>, Failure> {
        // Every fallible preflight occurs while the exact original event is
        // still held. Err therefore permits retry without losing its cause.
        let terminal = match self.pending.as_ref().ok_or(Fault::NotReady)? {
            Pending::Complete(job) | Pending::Failed(job) => {
                let at = self.index(job)?;
                if !self.rows[at].quiet
                    || matches!(self.pending.as_ref(), Some(Pending::Failed(_)))
                        && self.rows[at].failure.is_none()
                {
                    return Err(Fault::NotReady.into());
                }
                Some(at)
            }
            _ => None,
        };
        let pending = self.pending.take().ok_or(Fault::NotReady)?;
        match (pending, terminal) {
            (Pending::Source(error), None) => Ok(Some(error)),
            (Pending::Reply(_) | Pending::Rejected(_, _), None) => Ok(None),
            (Pending::Complete(_), Some(at)) => {
                self.remove_row(at);
                Ok(None)
            }
            (Pending::Failed(job), Some(at)) => {
                let Some(error) = self.rows[at].failure.take() else {
                    self.pending = Some(Pending::Failed(job));
                    return Err(Fault::NotReady.into());
                };
                self.remove_row(at);
                Ok(Some(error))
            }
            (pending, _) => {
                self.pending = Some(pending);
                Err(Fault::NotReady.into())
            }
        }
    }
    fn close(&mut self) -> Result<(), Failure> {
        self.closing = true;
        self.startup = None;
        self.connection = None;
        self.partial = None;
        self.alarm = None;
        self.alarm_at = None;
        // Includes an idle native connect with no epoch. Existing complete PUT
        // notices survive the actual close, so collect never invents Lost.
        let _actual = self.client.close();
        for row in &mut self.rows {
            row.retiring = true;
            row.hard = None;
            if !matches!(row.operation, Operation::Put(_)) {
                row.operation = Operation::Refused;
                row.quiet = true;
            }
        }
        self.discard_closed_storage();
        self.collect()
    }
    fn is_closed(&self) -> bool {
        self.closing
            && self.pending.is_none()
            && self.deferred_source.is_none()
            && self
                .rows
                .iter()
                .all(|row| row.quiet && row.terminal.is_none() && row.failure.is_none())
    }
}
