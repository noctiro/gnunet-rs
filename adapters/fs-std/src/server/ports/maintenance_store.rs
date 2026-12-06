//! One serial DATASTORE queue for cache writes, replication and advertisements.
use gnunet_datastore_host::{self as ds, Client, Interruption, Operation, Outcome, Step};
use gnunet_service_runtime::{clock::RuntimeClock, framing::OwnedFrame};
use gnunet_types::{Duration as Timeout, Error};
use gnunet_wire::official::datastore::{Data, Request};
use std::{
    error::Error as StdError,
    fmt,
    future::Future,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::time::Instant;

/// Original actual port/source failure, retaining native certainty and cause.
pub type Failure = Box<dyn StdError + Send + Sync>;
/// Original native terminal, including a real late reply and interrupted outcome.
pub struct Terminal {
    /// Original local operation label supplied at admission, never wire data.
    pub token: u64,
    /// Actual original DATASTORE completion certainty, never inferred from code0.
    pub outcome: Outcome,
    /// Original caller interruption, independent of any actual late reply.
    pub interruption: Option<Interruption>,
    /// Original actual DATA/STATUS/END, absent for local/lost completions.
    pub frame: Option<OwnedFrame>,
    /// Original MQ/setup failure, if observed before this completion.
    pub cause: Option<Failure>,
    /// Independent physical close/drain failure, preserving the original cause.
    pub cleanup: Option<Failure>,
}
impl fmt::Debug for Terminal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FsStorageTerminal")
            .field("token", &self.token)
            .field("outcome", &self.outcome)
            .field("interruption", &self.interruption)
            .field("frame_bytes", &self.frame.as_ref().map(OwnedFrame::len))
            .field("cause", &self.cause)
            .field("cleanup", &self.cleanup)
            .finish()
    }
}
impl fmt::Display for Terminal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "original FS storage completion: {self:?}")
    }
}
impl StdError for Terminal {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        self.cause
            .as_ref()
            .or(self.cleanup.as_ref())
            .map(|e| e.as_ref() as &(dyn StdError + 'static))
    }
}
/// One bounded native storage progress action; idle is Pending, never fake END.
pub enum Progress {
    /// Actual native IO/connection/timeout progress.
    Activity,
    /// Original actual terminal, retained independently of later work.
    Complete(Terminal),
}
/// Operations owned by the serial FS maintenance queue.
pub enum Command<'a> {
    /// Cache one verified block.
    Put(Data<'a>),
    /// Select a candidate and update its replication score.
    Replication,
    /// Select the next zero-anonymity value of a nonzero block type.
    ZeroAnonymity {
        /// Official block-type number.
        kind: u32,
        /// Backend cursor.
        next_uid: u64,
    },
}

pub(crate) fn ready_on(port: &dyn Port, clock: &Arc<dyn RuntimeClock>) -> bool {
    port.idle() && Arc::ptr_eq(clock, &port.clock())
}

/// Dedicated explicit serialized DATASTORE connection. Mutation/selection tokens
/// are retained until their original actual completion or physical retirement.
pub trait Port {
    /// Same source-clock identity; the driver rejects a different clock.
    fn clock(&self) -> Arc<dyn RuntimeClock>;
    /// Open to new work, with no retained operation from a previous owner.
    fn idle(&self) -> bool;
    /// Explicit permanent original-owner retirement, not a row-level failure.
    fn closed(&self) -> bool;
    /// Admit one copied original official request. Conflict preserves prior work.
    fn start(&mut self, token: u64, command: Command<'_>) -> Result<(), Failure>;
    /// Drive and settle original work without side-effect replay.
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Progress, Failure>>;
    /// Poll under an original absolute native bound. A port without that
    /// capability refuses explicitly; ordinary GAP polling remains unchanged.
    fn poll_until(
        &mut self,
        _cx: &mut Context<'_>,
        _hard: Instant,
    ) -> Poll<Result<Progress, Failure>> {
        Poll::Ready(Err(Error::Unsupported.into()))
    }
    /// Cancel the exact active caller token, physically retire its original
    /// native source if needed and transfer its actual terminal. No clock sample
    /// or fabricated completion is allowed at this cleanup boundary.
    fn cancel_retained(&mut self, _token: u64) -> Result<Terminal, Failure> {
        Err(Error::Unsupported.into())
    }
    /// Stop future admission; already admitted operations drain their original
    /// finite deadline/receipt without inventing a cancellation or completion.
    fn request_retire(&mut self) -> Result<(), Failure>;
    /// Physical close must return the original terminal separately from cleanup.
    fn close(&mut self) -> Result<Option<Terminal>, Failure>;
}
struct Active<'id> {
    token: u64,
    operation: Operation<'id>,
    cause: Option<Failure>,
}
/// Actual unmodified Rust native DATASTORE client, with one original request.
pub struct Datastore<'id, 'slots> {
    client: Client<'id, 'slots>,
    timeout: Timeout,
    active: Option<Active<'id>>,
    closed: bool,
    retiring: bool,
}
impl<'id, 'slots> Datastore<'id, 'slots> {
    /// Consume one explicit idle native client, without opening an extra worker.
    pub fn new(client: Client<'id, 'slots>, timeout: Timeout) -> Result<Self, Failure> {
        if client.pending() != 0
            || client.retained_replies() != (0, 0)
            || timeout.0 == 0
            || timeout.0 > client.protocol_limits().max_lifetime.0
        {
            return Err(Error::InvalidInput.into());
        }
        Ok(Self {
            client,
            timeout,
            active: None,
            closed: false,
            retiring: false,
        })
    }
    fn completed(&mut self) -> Result<Option<Terminal>, Failure> {
        let Some(active) = self.active.as_ref() else {
            return Ok(None);
        };
        let taken = match self.client.take(active.operation) {
            Ok(t) => t,
            Err(ds::Error::Protocol(Error::NotReady)) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let active = self.active.take().ok_or(Error::StaleGeneration)?;
        Ok(Some(Terminal {
            token: active.token,
            outcome: taken.completion.outcome,
            interruption: taken.completion.interruption,
            frame: taken.into_frame(),
            cause: active.cause,
            cleanup: None,
        }))
    }
    fn failed(&mut self, cause: Failure) -> Result<Progress, Failure> {
        self.closed = true;
        if let Some(a) = &mut self.active
            && a.cause.is_none()
        {
            a.cause = Some(cause)
        }
        let physical = self.client.close().map_err(|e| Box::new(e) as Failure);
        let terminal = self.completed()?;
        match (physical, terminal) {
            (Ok(()), Some(t)) => Ok(Progress::Complete(t)),
            (Err(e), Some(mut t)) => {
                t.cleanup = Some(e);
                Err(Box::new(t))
            }
            (Err(e), None) => Err(e),
            (Ok(()), None) => Err(Error::Closed.into()),
        }
    }
}
impl Datastore<'_, '_> {
    fn poll_original(
        &mut self,
        cx: &mut Context<'_>,
        hard: Option<Instant>,
    ) -> Poll<Result<Progress, Failure>> {
        if self.active.is_none() {
            return Poll::Pending;
        }
        match self.completed() {
            Ok(Some(t)) => return Poll::Ready(Ok(Progress::Complete(t))),
            Ok(None) => {}
            Err(e) => return Poll::Ready(Err(e)),
        }
        let step = {
            let mut wait = std::pin::pin!(self.client.drive(hard));
            wait.as_mut().poll(cx)
        };
        match step {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(self.failed(e.into())),
            Poll::Ready(Ok(Step::Unavailable(e))) => Poll::Ready(self.failed(e.into())),
            Poll::Ready(Ok(Step::Closed)) => {
                self.closed = true;
                match self.completed() {
                    Ok(Some(t)) => Poll::Ready(Ok(Progress::Complete(t))),
                    Ok(None) => Poll::Ready(Err(Error::Closed.into())),
                    Err(e) => Poll::Ready(Err(e)),
                }
            }
            Poll::Ready(Ok(Step::Lost { cause, .. })) => {
                if let Some(a) = &mut self.active {
                    a.cause = Some(Box::new(NativeLoss(cause)))
                }
                match self.completed() {
                    Ok(Some(t)) => Poll::Ready(Ok(Progress::Complete(t))),
                    Ok(None) => Poll::Ready(Ok(Progress::Activity)),
                    Err(e) => Poll::Ready(Err(e)),
                }
            }
            Poll::Ready(Ok(Step::ConnectRetry { error, .. })) => {
                if let Some(a) = &mut self.active
                    && a.cause.is_none()
                {
                    a.cause = Some(error.into())
                }
                Poll::Ready(Ok(Progress::Activity))
            }
            Poll::Ready(Ok(_)) => Poll::Ready(Ok(Progress::Activity)),
        }
    }
}
impl Port for Datastore<'_, '_> {
    fn clock(&self) -> Arc<dyn RuntimeClock> {
        self.client.clock()
    }
    fn idle(&self) -> bool {
        !self.closed && !self.retiring && self.active.is_none()
    }
    fn closed(&self) -> bool {
        self.closed
    }
    fn start(&mut self, token: u64, command: Command<'_>) -> Result<(), Failure> {
        if self.closed || self.retiring {
            return Err(Error::Closed.into());
        }
        if self.active.is_some() {
            return Err(Error::Conflict.into());
        }
        let request = match command {
            Command::Put(data) => Request::Put(data),
            Command::Replication => Request::Replication,
            Command::ZeroAnonymity { kind, next_uid } => Request::ZeroAnonymity { kind, next_uid },
        };
        let operation = self.client.submit(request, None, self.timeout)?;
        self.active = Some(Active {
            token,
            operation,
            cause: None,
        });
        Ok(())
    }
    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Progress, Failure>> {
        self.poll_original(cx, None)
    }
    fn poll_until(
        &mut self,
        cx: &mut Context<'_>,
        hard: Instant,
    ) -> Poll<Result<Progress, Failure>> {
        self.poll_original(cx, Some(hard))
    }
    fn cancel_retained(&mut self, token: u64) -> Result<Terminal, Failure> {
        if self
            .active
            .as_ref()
            .is_none_or(|active| active.token != token)
        {
            return Err(Error::StaleGeneration.into());
        }
        if let Some(terminal) = self.completed()? {
            return Ok(terminal);
        }
        let operation = self
            .active
            .as_ref()
            .ok_or(Error::StaleGeneration)?
            .operation;
        if let Some(Step::Lost { cause, .. }) = self.client.cancel_and_retire(operation)?
            && let Some(active) = &mut self.active
            && active.cause.is_none()
        {
            active.cause = Some(Box::new(NativeLoss(cause)));
        }
        self.completed()?.ok_or_else(|| Error::NotReady.into())
    }
    fn request_retire(&mut self) -> Result<(), Failure> {
        self.retiring = true;
        Ok(())
    }
    fn close(&mut self) -> Result<Option<Terminal>, Failure> {
        self.closed = true;
        let physical = self.client.close();
        let terminal = self.completed()?;
        match physical {
            Ok(()) => Ok(terminal),
            Err(e) => {
                if let Some(mut t) = terminal {
                    t.cleanup = Some(e.into());
                    Err(Box::new(t))
                } else {
                    Err(e.into())
                }
            }
        }
    }
}
#[derive(Debug)]
struct NativeLoss(ds::Loss);
impl fmt::Display for NativeLoss {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "original DATASTORE MQ loss: {:?}", self.0)
    }
}
impl StdError for NativeLoss {}
