//! Exactly one explicit bounded disk worker. The caller owns start/drain/join.
//! Commands carry immutable cuts or exact selected-object identifiers.
use crate::backend::{Body, Committed, Failure, Namespace, ObjectId, SnapshotCut, Store};
use gnunet_types::Error;
use std::{
    sync::Arc,
    task::{Context, Poll},
    thread::{self, JoinHandle},
};
use tokio::sync::{mpsc, oneshot};
use zeroize::Zeroizing;
/// One actual original worker admission, private domain and checked serial.
#[derive(Clone, Debug)]
pub struct Job {
    namespace: Namespace,
    domain: Arc<()>,
    serial: u64,
}
impl PartialEq for Job {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.domain, &other.domain)
            && self.serial == other.serial
            && self.namespace == other.namespace
    }
}
impl Eq for Job {}
impl Job {
    /// Original qualified worker namespace, diagnostic metadata only.
    #[must_use]
    pub const fn namespace(&self) -> Namespace {
        self.namespace
    }

    /// Diagnostic only; cannot reconstruct actual completion authority.
    #[must_use]
    pub const fn value(&self) -> u64 {
        self.serial
    }
}
struct WriteCut {
    job: Job,
    expected: u64,
    cut: SnapshotCut,
}

enum Command {
    Write(WriteCut),
    Read {
        object: ObjectId,
        reply: oneshot::Sender<ObjectRead>,
    },
}

fn admission_error<T>(error: mpsc::error::TrySendError<T>) -> Error {
    match error {
        mpsc::error::TrySendError::Full(_) => Error::WouldBlock,
        mpsc::error::TrySendError::Closed(_) => Error::Closed,
    }
}

/// Result of reading one immutable object selected by the held root. A later
/// write can replace it; the consumer checks selection again before use.
pub struct ObjectRead {
    object: ObjectId,
    result: Result<Zeroizing<Vec<u8>>, Failure>,
}

impl ObjectRead {
    /// Consume the original object identity and checked read result.
    pub fn into_parts(self) -> (ObjectId, Result<Zeroizing<Vec<u8>>, Failure>) {
        (self.object, self.result)
    }
}
/// A private actual worker result. No arbitrary successful constructor is exposed.
pub struct Completion {
    job: Job,
    result: Result<Committed, Arc<Failure>>,
    selected: Option<ObjectId>,
}
impl Completion {
    /// Actual original job from the one owned worker channel.
    #[must_use]
    pub fn job(&self) -> &Job {
        &self.job
    }

    /// Exact original object written and selected by this cut. An ordinary
    /// checkpoint carries existing selections forward without minting an ID.
    #[must_use]
    pub const fn selected_object(&self) -> Option<&ObjectId> {
        self.selected.as_ref()
    }
    /// Consume original physical persistence outcome, with no secret payload.
    pub fn into_parts(self) -> (Job, Result<Committed, Arc<Failure>>) {
        (self.job, self.result)
    }
}
/// Only actual thread join yields this report; it contains public metadata only.
#[derive(Debug)]
pub struct Stopped {
    /// Namespace of the actual joined original writer.
    pub namespace: Namespace,
    /// Last definitely committed generation, not an attempted-write counter.
    pub generation: u64,
    /// Actual disk worker commands finished.
    pub completed: u64,
    /// Original independent store failure when present.
    pub failure: Option<Arc<Failure>>,
}
/// One explicit storage thread, one admitted job, one bounded completion. There
/// is no per-client worker, ambient thread creation or late detached publisher.
pub struct Worker {
    namespace: Namespace,
    domain: Arc<()>,
    sender: Option<mpsc::Sender<Command>>,
    receiver: mpsc::Receiver<Completion>,
    thread: Option<JoinHandle<Stopped>>,
    next: u64,
    pending: Pending,
    ended: bool,
}

enum Pending {
    Idle,
    Write,
    Read(oneshot::Receiver<ObjectRead>),
}
impl Worker {
    /// Explicitly start the sole disk thread after configured UID/GID setup.
    pub fn start(mut store: Store) -> Result<Self, std::io::Error> {
        let namespace = store.namespace();
        let (sender, mut requests) = mpsc::channel::<Command>(1);
        let (results, receiver) = mpsc::channel(1);
        let domain = Arc::new(());
        let thread = thread::Builder::new()
            .name(namespace.thread_name().into())
            .spawn(move || {
                let mut completed = 0u64;
                while let Some(command) = requests.blocking_recv() {
                    match command {
                        Command::Write(command) => {
                            let (result, selected) =
                                match store.commit_cut_selected(command.expected, command.cut) {
                                    Ok((receipt, object)) => (Ok(receipt), object),
                                    Err(error) => (Err(error), None),
                                };
                            let failed = result.is_err();
                            completed = completed.saturating_add(1);
                            if results
                                .blocking_send(Completion {
                                    job: command.job,
                                    result,
                                    selected,
                                })
                                .is_err()
                                || failed
                            {
                                break;
                            }
                        }
                        Command::Read { object, reply } if !reply.is_closed() => {
                            let result = store.read_object(&object);
                            drop(reply.send(ObjectRead { object, result }));
                            completed = completed.saturating_add(1);
                        }
                        Command::Read { .. } => (),
                    }
                }
                Stopped {
                    namespace,
                    generation: store.generation(),
                    completed,
                    failure: store.failure().cloned(),
                }
            })?;
        Ok(Self {
            namespace,
            domain,
            sender: Some(sender),
            receiver,
            thread: Some(thread),
            next: 0,
            pending: Pending::Idle,
            ended: false,
        })
    }
    /// Original immutable qualified namespace of this explicit worker.
    #[must_use]
    pub const fn namespace(&self) -> Namespace {
        self.namespace
    }
    /// Actual original single-command admission capacity, including unobserved result.
    #[must_use]
    pub fn available(&self) -> bool {
        self.sender.is_some() && matches!(self.pending, Pending::Idle) && !self.ended
    }
    /// Reserve actual owned body into the original queue. Admission failure
    /// returns the original body unchanged; no successful job is minted.
    pub fn submit(&mut self, expected: u64, body: impl Into<Body>) -> Result<Job, (Error, Body)> {
        self.submit_cut(expected, SnapshotCut::checkpoint(body))
            .map_err(|(error, cut)| (error, cut.into_checkpoint()))
    }

    /// Admit a checkpoint and its immutable object edit as one worker job.
    /// A refused admission returns the original cut without publishing it.
    pub fn submit_cut(
        &mut self,
        expected: u64,
        cut: SnapshotCut,
    ) -> Result<Job, (Error, SnapshotCut)> {
        if !self.available() {
            return Err((
                if self.sender.is_some() {
                    Error::WouldBlock
                } else {
                    Error::Closed
                },
                cut,
            ));
        }
        let Some(serial) = self.next.checked_add(1) else {
            return Err((Error::Overflow, cut));
        };
        let job = Job {
            namespace: self.namespace,
            domain: self.domain.clone(),
            serial,
        };
        let Some(sender) = &self.sender else {
            return Err((Error::Closed, cut));
        };
        let permit = match sender.try_reserve() {
            Ok(permit) => permit,
            Err(error) => return Err((admission_error(error), cut)),
        };
        permit.send(Command::Write(WriteCut {
            job: job.clone(),
            expected,
            cut,
        }));
        self.next = serial;
        self.pending = Pending::Write;
        Ok(job)
    }

    /// Admit one read under the same worker lease as commits. Another read or
    /// write waits for its completion to be consumed. An admitted read does
    /// not change the root or its generation.
    ///
    /// # Errors
    /// Refuses an occupied or closed worker without starting a read.
    pub fn submit_object_read(&mut self, object: &ObjectId) -> Result<(), Error> {
        let sender = self.sender.as_ref().ok_or(Error::Closed)?;
        if !self.available() {
            return Err(Error::WouldBlock);
        }
        let (reply, receiver) = oneshot::channel();
        sender
            .try_send(Command::Read {
                object: object.clone(),
                reply,
            })
            .map_err(admission_error)?;
        self.pending = Pending::Read(receiver);
        Ok(())
    }

    /// Poll the admitted read without advancing or acknowledging a write.
    /// Canceling this poll leaves the same read owned by the worker.
    pub fn poll_object_read(
        &mut self,
        cx: &mut Context<'_>,
    ) -> Poll<Result<Option<ObjectRead>, Error>> {
        use std::{future::Future, pin::Pin};
        let Pending::Read(object) = &mut self.pending else {
            return Poll::Ready(Ok(None));
        };
        match Pin::new(object).poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(result) => {
                self.pending = Pending::Idle;
                Poll::Ready(result.map(Some).map_err(|_| Error::Closed))
            }
        }
    }
    /// Poll only an actual private completion. Waiting future cancellation keeps
    /// the same channel/result/job and cannot replay or abandon the admitted write.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Completion>, Error>> {
        match self.receiver.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(completion)) => {
                if !matches!(self.pending, Pending::Write)
                    || !Arc::ptr_eq(&completion.job.domain, &self.domain)
                    || completion.job.namespace != self.namespace
                {
                    return Poll::Ready(Err(Error::Stale));
                }
                self.pending = Pending::Idle;
                if completion.result.is_err() {
                    self.request_stop();
                }
                Poll::Ready(Ok(Some(completion)))
            }
            Poll::Ready(None) => {
                self.ended = true;
                if matches!(self.pending, Pending::Write) {
                    self.pending = Pending::Idle;
                    Poll::Ready(Err(Error::OutcomeUnknown))
                } else {
                    Poll::Ready(Ok(None))
                }
            }
        }
    }
    /// Refuse new jobs while preserving the original admitted IO until its actual outcome.
    pub fn request_stop(&mut self) {
        drop(self.sender.take());
    }
    /// Close admission, consume every original actual completion, then join the
    /// real original thread. OS filesystem calls can block: a socket deadline is
    /// not a claimed cancellation of an in-progress fsync/rename.
    pub async fn shutdown(
        &mut self,
        mut observe: impl FnMut(Completion),
    ) -> Result<Stopped, Error> {
        self.request_stop();
        self.cancel_read();
        let mut first = None;
        while !self.ended {
            match std::future::poll_fn(|cx| self.poll(cx)).await {
                Ok(Some(c)) => observe(c),
                Ok(None) => {}
                Err(e) => {
                    if first.is_none() {
                        first = Some(e);
                    }
                }
            }
        }
        let stopped = std::future::poll_fn(|cx| self.poll_join(cx)).await?;
        match first {
            Some(e) => Err(e),
            None => Ok(stopped),
        }
    }
    /// Join only after actual result-channel termination; no guessed quiescence.
    pub fn poll_join(&mut self, cx: &mut Context<'_>) -> Poll<Result<Stopped, Error>> {
        if !self.ended || !matches!(self.pending, Pending::Idle) || self.sender.is_some() {
            return Poll::Ready(Err(Error::WouldBlock));
        }
        let Some(thread) = &self.thread else {
            return Poll::Ready(Err(Error::Stale));
        };
        if !thread.is_finished() {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let thread = self.thread.take().ok_or(Error::Stale)?;
        Poll::Ready(thread.join().map_err(|_| Error::OutcomeUnknown))
    }

    fn cancel_read(&mut self) {
        if matches!(self.pending, Pending::Read(_)) {
            self.pending = Pending::Idle;
        }
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.cancel_read();
        self.request_stop();
        self.receiver.close(); // Wake a blocked result sender before joining.
        if let Some(thread) = self.thread.take() {
            // No detached filesystem writer can outlive the original store/fence
            // owner. This emergency fallback may wait for actual OS IO progress.
            let _joined = thread.join();
        }
    }
}
