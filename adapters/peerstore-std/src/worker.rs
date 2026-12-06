//! Explicit one-thread bounded storage worker. The foreground calls start and
//! owns stop/drain/join; constructing the socket Server never creates a thread.
use crate::backend::{Failure, Store};
use gnunet_peerstore::{ScanQuery, ScanRow, Storage, StoreFrame};
use gnunet_types::Error;
use std::{
    sync::Arc,
    task::{Context, Poll},
    thread::{self, JoinHandle},
};
use tokio::sync::mpsc as async_mpsc;
/// Original job in this explicit worker domain, never encoded on the wire.
#[derive(Clone, Debug)]
pub struct Job {
    domain: Arc<()>,
    number: u64,
}
impl PartialEq for Job {
    fn eq(&self, o: &Self) -> bool {
        Arc::ptr_eq(&self.domain, &o.domain) && self.number == o.number
    }
}
impl Eq for Job {}
impl Job {
    /// Local diagnostic serial, not reconstructed authority.
    #[must_use]
    pub const fn value(&self) -> u64 {
        self.number
    }
}
pub(crate) enum Command {
    Store(StoreFrame),
    Scan(ScanQuery),
    Expire(u64),
}

struct Submitted {
    job: Job,
    command: Command,
}
pub(crate) enum ResultData {
    Store {
        request: StoreFrame,
        result: Result<u64, Error>,
    },
    Scan(Result<Option<ScanRow>, Error>),
    Expire(Result<u64, Error>),
}
/// Private actual thread completion. No public arbitrary-success constructor.
pub struct Completion {
    job: Job,
    pub(crate) data: ResultData,
}
impl Completion {
    /// Exact original worker job; only actual receive mints Completion.
    #[must_use]
    pub fn job(&self) -> &Job {
        &self.job
    }
}
/// Original final worker report, only available after real thread termination.
#[derive(Debug)]
pub struct Stopped {
    /// Native WAL naming barrier receipt. SQLite owns its own file barriers.
    pub directory_sync: Option<gnunet_native::DirectorySync>,
    /// Original storage uncertainty or close failure.
    pub failure: Option<Failure>,
    /// Rows in the last known committed view; failure retains uncertainty.
    pub records: usize,
    /// Last known committed sequence, without resolving a retained failure.
    pub sequence: u64,
    /// Actual commands completed by the worker, including known refusals.
    pub completed: u64,
}
fn execute(storage: &mut Store, command: Command) -> ResultData {
    let unavailable = storage.poisoned();
    match command {
        Command::Store(request) => {
            let result = if unavailable {
                Err(Error::Cancelled)
            } else {
                storage.store_frame(&request)
            };
            ResultData::Store { request, result }
        }
        Command::Scan(query) => {
            let result = if unavailable {
                Err(Error::Cancelled)
            } else {
                storage.scan(query.filter(), query.after())
            };
            ResultData::Scan(result)
        }
        Command::Expire(now) => ResultData::Expire(if unavailable {
            Err(Error::Cancelled)
        } else {
            storage.expire(now)
        }),
    }
}
/// Explicit actual worker ownership, one bounded command/result channel pair.
/// Dropping this owner is not a quiescence receipt; call request_stop, keep
/// polling original completions, and join the original thread before exit.
#[must_use = "Drain and join the explicitly started original storage worker."]
pub struct Worker {
    domain: Arc<()>,
    sender: Option<async_mpsc::Sender<Submitted>>,
    receiver: async_mpsc::Receiver<Completion>,
    thread: Option<JoinHandle<Stopped>>,
    capacity: usize,
    inflight: usize,
    next: u64,
    ended: bool,
}
impl Worker {
    /// Explicitly start exactly one storage thread for the whole service.
    /// Commands and receipts retain FIFO order with bounded, demand-grown queues.
    pub fn start(mut storage: Store, capacity: usize) -> Result<Self, std::io::Error> {
        if !(1..=4096).contains(&capacity) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "worker capacity must be from 1 through 4096",
            ));
        }
        let (sender, mut commands) = async_mpsc::channel::<Submitted>(capacity);
        let (results, receiver) = async_mpsc::channel(capacity);
        let domain = Arc::new(());
        let thread = thread::Builder::new()
            .name("gnunet-peerstore-storage".into())
            .spawn(move || {
                let mut completed = 0_u64;
                while let Some(submitted) = commands.blocking_recv() {
                    let data = execute(&mut storage, submitted.command);
                    completed = completed.saturating_add(1);
                    if results
                        .blocking_send(Completion {
                            job: submitted.job,
                            data,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                let mut stopped = Stopped {
                    directory_sync: storage.directory_sync(),
                    records: storage.records(),
                    sequence: storage.sequence(),
                    failure: storage.take_failure(),
                    completed,
                };
                if let Err(close) = storage.close() {
                    if let Some(original) = &mut stopped.failure {
                        original.cleanup = Some(std::io::Error::other(close));
                    } else {
                        stopped.failure = Some(close);
                    }
                }
                stopped
            })?;
        Ok(Self {
            domain,
            sender: Some(sender),
            receiver,
            thread: Some(thread),
            capacity,
            inflight: 0,
            next: 0,
            ended: false,
        })
    }
    /// Original fixed admitted-job budget, including results not yet observed.
    #[must_use]
    pub const fn capacity(&self) -> usize {
        self.capacity
    }
    /// Whether another original command may be admitted without waiting.
    #[must_use]
    pub fn available(&self) -> bool {
        self.sender.is_some() && self.inflight < self.capacity
    }
    /// Reserve the actual channel before a producer transfers input or changes state.
    pub(crate) fn submit<T>(
        &mut self,
        prepare: impl FnOnce() -> Result<(Command, T), Error>,
    ) -> Result<(Job, T), Error> {
        if !self.available() {
            return Err(if self.sender.is_none() {
                Error::Closed
            } else {
                Error::WouldBlock
            });
        }
        let number = self.next.checked_add(1).ok_or(Error::Overflow)?;
        let job = Job {
            domain: self.domain.clone(),
            number,
        };
        let permit = self
            .sender
            .as_ref()
            .ok_or(Error::Closed)?
            .try_reserve()
            .map_err(|e| match e {
                async_mpsc::error::TrySendError::Full(_) => Error::WouldBlock,
                async_mpsc::error::TrySendError::Closed(_) => Error::Closed,
            })?;
        let (command, effect) = prepare()?;
        permit.send(Submitted {
            job: job.clone(),
            command,
        });
        self.next = number;
        self.inflight += 1;
        Ok((job, effect))
    }
    /// Poll only actual private completions. Cancellation keeps them queued.
    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Completion>, Error>> {
        match self.receiver.poll_recv(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Some(c)) => {
                if !Arc::ptr_eq(&self.domain, &c.job.domain) || self.inflight == 0 {
                    return Poll::Ready(Err(Error::StaleGeneration));
                }
                self.inflight -= 1;
                let unknown = match &c.data {
                    ResultData::Store { result, .. } => result == &Err(Error::OutcomeUnknown),
                    ResultData::Scan(result) => matches!(result, Err(Error::OutcomeUnknown)),
                    ResultData::Expire(result) => result == &Err(Error::OutcomeUnknown),
                };
                if unknown {
                    self.request_stop()
                }
                Poll::Ready(Ok(Some(c)))
            }
            Poll::Ready(None) => {
                self.ended = true;
                if self.inflight != 0 {
                    self.inflight = 0;
                    Poll::Ready(Err(Error::OutcomeUnknown))
                } else {
                    Poll::Ready(Ok(None))
                }
            }
        }
    }
    /// Refuse new admission, then let the original worker drain every already
    /// admitted command. Closing a client alone never cancels committed disk IO.
    pub fn request_stop(&mut self) {
        drop(self.sender.take())
    }
    /// Whether the original thread still needs its explicit actual join.
    #[must_use]
    pub fn needs_join(&self) -> bool {
        self.thread.is_some()
    }
    /// Explicit startup-error cleanup. Every actually received original receipt
    /// is returned to the supplied observer before the original thread is joined.
    pub async fn shutdown(
        &mut self,
        mut observe: impl FnMut(Completion),
    ) -> Result<Stopped, Error> {
        self.request_stop();
        let mut failure = None;
        while !self.ended {
            match core::future::poll_fn(|cx| self.poll(cx)).await {
                Ok(Some(c)) => observe(c),
                Ok(None) => {}
                Err(e) => {
                    if failure.is_none() {
                        failure = Some(e)
                    }
                }
            }
        }
        let stopped = core::future::poll_fn(|cx| self.poll_join(cx)).await?;
        match failure {
            Some(e) => Err(e),
            None => Ok(stopped),
        }
    }
    /// Join only the original actual thread after result-channel quiescence.
    /// Before then this returns WouldBlock and retains the original JoinHandle.
    pub fn poll_join(&mut self, cx: &mut Context<'_>) -> Poll<Result<Stopped, Error>> {
        if !self.ended || self.inflight != 0 || self.sender.is_some() {
            return Poll::Ready(Err(Error::WouldBlock));
        }
        let Some(thread) = self.thread.as_ref() else {
            return Poll::Ready(Err(Error::StaleGeneration));
        };
        if !thread.is_finished() {
            cx.waker().wake_by_ref();
            return Poll::Pending;
        }
        let thread = self.thread.take().ok_or(Error::StaleGeneration)?;
        Poll::Ready(thread.join().map_err(|_| Error::OutcomeUnknown))
    }
}
