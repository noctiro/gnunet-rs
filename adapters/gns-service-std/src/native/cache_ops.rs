//! Shared NAMECACHE operation admission, replies and retirement.

use super::{
    CacheReport, Error, Report, cache,
    requests::{self, Deadline, Queue, Request, Requests},
};
use crate::{Bounds, Close, Shared, Value};
use gnunet_types::Error as Fault;
use std::{
    cell::RefCell,
    rc::Rc,
    task::{Context, Poll, Waker},
};
use tokio::time::Instant;

pub(super) type SharedCache<'id> = Rc<RefCell<State<'id>>>;
pub(super) type Token<'id> = requests::Token<cache::Operation<'id>>;

pub(super) enum Input<'a> {
    Lookup(&'a [u8; cache::ipc::QUERY_LEN]),
    Store(&'a cache::SignedFrame),
}

enum Outcome {
    Lookup(Option<cache::OwnedSignedFrame>),
    Stored(i32),
    Local {
        reason: cache::LocalReason,
        submission: cache::Submission,
    },
    Malformed,
}

impl Outcome {
    fn into_value(self, operation: cache::Operation<'_>) -> Result<Value, Error<'_>> {
        match self {
            Self::Lookup(block) => Ok(Value::Cache(block)),
            Self::Stored(status) => Ok(Value::Stored(status)),
            Self::Local { reason, submission } => Err(Error::CacheLocal {
                operation,
                reason,
                submission,
            }),
            Self::Malformed => Err(Fault::Malformed.into()),
        }
    }
}

enum Phase {
    Active(Instant),
    Cancelling,
    Settled(Option<Outcome>),
}

struct Row<'id> {
    report: CacheReport<'id>,
    phase: Phase,
    wake: Option<Waker>,
    frame_bytes: usize,
}

impl<'id> Request for Row<'id> {
    type Id = cache::Operation<'id>;

    fn id(&self) -> Self::Id {
        self.report.operation
    }

    fn serial(id: Self::Id) -> u64 {
        id.diagnostic()
    }

    fn deadline(&self) -> Option<Deadline> {
        match self.phase {
            Phase::Active(at) => Some(Deadline {
                queue: Queue::Active,
                at,
            }),
            Phase::Cancelling | Phase::Settled(_) => None,
        }
    }
}

impl Row<'_> {
    fn complete(&mut self, done: cache::Completion<'_>) {
        let outcome = match done.outcome {
            cache::Outcome::Lookup(block) if self.report.kind == cache::Kind::Lookup => {
                self.report.lookup_reply = true;
                Outcome::Lookup(block.map(cache::Block::into_signed))
            }
            cache::Outcome::Cache(status) if self.report.kind == cache::Kind::Cache => {
                self.report.status = Some(status);
                Outcome::Stored(status)
            }
            cache::Outcome::Local { reason, submission } => {
                self.report.local = Some(reason);
                self.report.submission = submission;
                Outcome::Local { reason, submission }
            }
            _ => Outcome::Malformed,
        };
        self.phase = Phase::Settled(Some(outcome));
        if let Some(wake) = self.wake.take() {
            wake.wake();
        }
    }
}

pub(super) struct State<'id> {
    client: cache::Client<'id>,
    rows: Requests<Row<'id>>,
    pending: Option<Error<'id>>,
    closed: bool,
    pub(super) close_report: Option<cache::Loss<'id>>,
}

impl<'id> State<'id> {
    pub(super) fn new(client: cache::Client<'id>, capacity: usize) -> Result<Self, Fault> {
        Ok(Self {
            client,
            rows: Requests::new(capacity)?,
            pending: None,
            closed: false,
            close_report: None,
        })
    }

    pub(super) fn admit(
        &mut self,
        input: Input<'_>,
        bounds: Bounds,
    ) -> Result<Token<'id>, Error<'id>> {
        super::guard(bounds)?;
        if self.closed {
            return Err(Fault::Closed.into());
        }
        self.rows.admit(|| {
            let until = bounds.until().as_micros();
            let (operation, kind, frame_bytes) = match input {
                Input::Lookup(key) => {
                    super::guard(bounds)?;
                    (
                        self.client.lookup(key, until)?,
                        cache::Kind::Lookup,
                        cache::ipc::QUERY_MESSAGE_LEN,
                    )
                }
                Input::Store(block) => {
                    let bytes = cache::ipc::BLOCK_PREFIX
                        .checked_add(block.bytes().len())
                        .ok_or(Fault::Overflow)?;
                    super::guard(bounds)?;
                    (
                        self.client.cache_signed(block, until)?,
                        cache::Kind::Cache,
                        bytes,
                    )
                }
            };
            // A metadata refusal after admission must retire the original owner.
            let request_id = match self.client.request_id(operation) {
                Ok(rid) => rid,
                Err(error) => {
                    if let Some(report) = self.client.close() {
                        self.pending = Some(Error::CacheLoss {
                            report,
                            cause: cache::LossCause::Requested,
                        });
                    }
                    self.closed = true;
                    return Err(error.into());
                }
            };
            Ok(Row {
                report: CacheReport {
                    operation,
                    request_id,
                    kind,
                    epoch: None,
                    submission: cache::Submission::Unsent,
                    status: None,
                    lookup_reply: false,
                    local: None,
                    cancellation: None,
                },
                phase: Phase::Active(bounds.hard()),
                wake: None,
                frame_bytes,
            })
        })
    }

    fn observe(&mut self, progress: cache::Progress<'id>) -> Option<Error<'id>> {
        match progress {
            cache::Progress::Completed(done) => {
                let Some(token) = self.rows.find(done.operation) else {
                    return Some(Error::CacheOrphan(done));
                };
                self.rows
                    .change(token, |row| {
                        row.report.epoch = done.epoch;
                        row.complete(done);
                    })
                    .err()
                    .map(Error::from)
            }
            cache::Progress::Queued {
                operation, epoch, ..
            } => {
                let token = self.rows.find(operation)?;
                self.rows
                    .change(token, |row| row.report.epoch = Some(epoch))
                    .err()
                    .map(Error::from)
            }
            cache::Progress::Written {
                operation, epoch, ..
            } => {
                let token = self.rows.find(operation)?;
                self.rows
                    .change(token, |row| {
                        row.report.epoch = Some(epoch);
                        row.report.submission = cache::Submission::Written {
                            bytes: row.frame_bytes,
                        };
                    })
                    .err()
                    .map(Error::from)
            }
            cache::Progress::Lost { report, cause } => Some(Error::CacheLoss { report, cause }),
            cache::Progress::ConnectRetry { error, .. } => Some(Error::Connect(error)),
            cache::Progress::Unavailable(error) => Some(error.into()),
            cache::Progress::Closed => {
                self.closed = true;
                None
            }
            _ => None,
        }
    }

    pub(super) fn native_guard(&mut self, cx: &mut Context<'_>) -> Option<Error<'id>> {
        if let Some(error) = self.pending.take() {
            return Some(error);
        }
        if let Some((at, token)) = self.rows.first(Queue::Active)
            && at <= Instant::now()
            && let Some(error) = self.cancel(token)
        {
            return Some(error);
        }
        self.client
            .poll_native_guard(cx)
            .and_then(|event| self.observe(event))
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Shared<Error<'id>>> {
        if let Some(error) = self.native_guard(cx) {
            return Poll::Ready(Shared::Failed(error));
        }
        // The native owner also counts canceled requests still draining their suffixes.
        if self.client.pending() == 0 {
            return Poll::Pending;
        }
        if self.closed {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let hard = self.rows.first(Queue::Active).map(|(at, _)| at);
        match self.client.poll(cx, hard) {
            Poll::Pending | Poll::Ready(Ok(cache::Progress::Closed)) => Poll::Pending,
            Poll::Ready(Err(error)) => Poll::Ready(Shared::Failed(error.into())),
            Poll::Ready(Ok(event)) => {
                let recovered = matches!(&event, cache::Progress::Connected(_));
                match self.observe(event) {
                    Some(error) => Poll::Ready(Shared::Failed(error)),
                    None if recovered => Poll::Ready(Shared::Recovered),
                    None => Poll::Ready(Shared::Activity),
                }
            }
        }
    }

    pub(super) fn value(
        &mut self,
        token: Token<'id>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Value, Error<'id>>> {
        match self.rows.change(token, |row| {
            super::watch(&mut row.wake, cx);
            match &mut row.phase {
                Phase::Settled(value) => value
                    .take()
                    .map(|outcome| outcome.into_value(row.report.operation)),
                _ => None,
            }
        }) {
            Ok(Some(value)) => Poll::Ready(value),
            Ok(None) => Poll::Pending,
            Err(error) => Poll::Ready(Err(error.into())),
        }
    }

    pub(super) fn cancel(&mut self, token: Token<'id>) -> Option<Error<'id>> {
        let operation = match self.rows.change(token, |row| {
            if matches!(row.phase, Phase::Active(_)) {
                row.phase = Phase::Cancelling;
                Some(row.report.operation)
            } else {
                None
            }
        }) {
            Ok(Some(operation)) => operation,
            Ok(None) => return None,
            Err(error) => return Some(error.into()),
        };
        match self.client.cancel(operation) {
            Ok(cancellation) => self
                .rows
                .change(token, |row| row.report.cancellation = Some(cancellation))
                .err()
                .map(Error::from),
            Err(error) => {
                // Retire the original MQ, preserving every operation's local completion.
                match self.client.reconnect() {
                    Ok(event) => self.pending = self.observe(event),
                    Err(other) => self.pending = Some(other.into()),
                }
                Some(error.into())
            }
        }
    }

    pub(super) fn retired(
        &mut self,
        token: Token<'id>,
        cx: &mut Context<'_>,
    ) -> Poll<Close<Report<'id>, Error<'id>>> {
        match self.rows.change(token, |row| {
            super::watch(&mut row.wake, cx);
            let Phase::Settled(value) = &mut row.phase else {
                return None;
            };
            // Yield an unconsumed failure before releasing the original report.
            Some(
                value
                    .take()
                    .and_then(|outcome| outcome.into_value(row.report.operation).err()),
            )
        }) {
            Ok(Some(Some(error))) => return Poll::Ready(Close::Failed(error)),
            Ok(Some(None)) => {}
            Ok(None) => return Poll::Pending,
            Err(error) => return Poll::Ready(Close::Failed(error.into())),
        }
        match self.rows.remove(token) {
            Ok(row) => Poll::Ready(Close::Closed(Report::Cache(row.report))),
            Err(error) => Poll::Ready(Close::Failed(error.into())),
        }
    }

    pub(super) fn close(&mut self) {
        if !self.closed {
            self.close_report = self.client.close();
            self.closed = true;
        }
    }

    pub(super) fn recover(&mut self) -> Result<(), Error<'id>> {
        if self.closed {
            return Err(Fault::Closed.into());
        }
        self.client.recover_ports()?;
        Ok(())
    }

    pub(super) fn retained(&self) -> usize {
        self.rows.len()
    }

    pub(super) fn is_closed(&self) -> bool {
        self.closed && self.client.pending() == 0 && self.pending.is_none()
    }
}
