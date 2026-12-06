//! One serialized backend owner. Borrowed pure identities never cross this port.
use super::{Error, Limits, request::ReceivedRequest};
use gnunet_datastore::{
    Config, Entropy, Fault, Instance, ReplyAction, ReplyBuffer, ReplyKind, Service, WorkError,
    backend::{Backend, BackendError},
};
use gnunet_service_runtime::{clock::RuntimeClock, framing::OwnedFrame};
use gnunet_types::Error as ProtocolError;
use gnunet_wire::official::{AbsoluteTime, FrameBuffer, HEADER_LEN, datastore::STATUS_LEN};
use std::{
    collections::HashMap,
    future::Future,
    io,
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    thread,
};
use tokio::{
    sync::{mpsc, oneshot},
    task::coop,
};

pub(super) enum Command {
    Attach(u64),
    Request {
        client: u64,
        request: ReceivedRequest,
    },
    Detach(u64),
    Maintain,
    Stop,
}
pub(super) enum Action {
    Attached,
    Reply(Reply),
    NoReply,
    Detached,
    Maintained,
    Stopped { dropped: bool },
}
pub(super) enum Reply {
    Status([u8; STATUS_LEN]),
    End([u8; HEADER_LEN]),
    Owned(OwnedFrame),
}
pub(super) struct Answer {
    pub action: Result<Action, Arc<Error>>,
    pub diagnostic: Option<Arc<Error>>,
}
struct Job {
    command: Command,
    response: oneshot::Sender<Answer>,
}
type Permit = Pin<
    Box<dyn Future<Output = Result<mpsc::OwnedPermit<Job>, mpsc::error::SendError<()>>> + Send>,
>;

enum Admission {
    New(mpsc::Sender<Job>),
    Waiting(Permit),
}

struct Submission {
    admission: Admission,
    job: Job,
}

impl Submission {
    fn poll(self, cx: &mut Context<'_>) -> Result<Option<Self>, Arc<Error>> {
        let Self { admission, job } = self;
        let (mut permit, job): (Permit, _) = match admission {
            Admission::New(sender) => {
                let Poll::Ready(budget) = coop::poll_proceed(cx) else {
                    return Ok(Some(Self {
                        admission: Admission::New(sender),
                        job,
                    }));
                };
                match sender.try_send(job) {
                    Ok(()) => {
                        budget.made_progress();
                        return Ok(None);
                    }
                    Err(mpsc::error::TrySendError::Full(job)) => {
                        (Box::pin(sender.reserve_owned()), job)
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        return Err(Arc::new(Error::WorkerGone));
                    }
                }
            }
            Admission::Waiting(permit) => (permit, job),
        };
        match permit.as_mut().poll(cx) {
            Poll::Pending => Ok(Some(Self {
                admission: Admission::Waiting(permit),
                job,
            })),
            Poll::Ready(Err(_)) => Err(Arc::new(Error::WorkerGone)),
            Poll::Ready(Ok(permit)) => {
                drop(permit.send(job));
                Ok(None)
            }
        }
    }
}

// The same immutable job and its original result receiver survive every wait.
pub(super) struct Pending {
    submission: Option<Submission>,
    response: oneshot::Receiver<Answer>,
}
impl Pending {
    fn new(sender: mpsc::Sender<Job>, command: Command) -> Self {
        let (response, receiver) = oneshot::channel();
        Self {
            submission: Some(Submission {
                admission: Admission::New(sender),
                job: Job { command, response },
            }),
            response: receiver,
        }
    }

    pub fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Answer, Arc<Error>>> {
        if let Some(submission) = self.submission.take() {
            self.submission = submission.poll(cx)?;
            if self.submission.is_some() {
                return Poll::Pending;
            }
        }
        Pin::new(&mut self.response)
            .poll(cx)
            .map(|result| result.map_err(|_| Arc::new(Error::WorkerGone)))
    }
}
pub(super) struct Worker {
    sender: Option<mpsc::Sender<Job>>,
    thread: Option<thread::JoinHandle<Result<(), Arc<Error>>>>,
    join_wait: Option<Pin<Box<tokio::time::Sleep>>>,
    exited: oneshot::Receiver<()>,
    exit_observed: bool,
    joined: bool,
    cancelled: Arc<AtomicBool>,
}
impl Worker {
    pub async fn start<B>(
        config: Config,
        limits: Limits,
        clock: Arc<dyn RuntimeClock>,
        initialize: impl FnOnce() -> Result<B, B::Error> + Send + 'static,
    ) -> Result<Self, Arc<Error>>
    where
        B: Backend,
        B::Error: std::error::Error + Send + Sync + 'static,
    {
        let (sender, receiver) = mpsc::channel(limits.worker_queue);
        let (started, ready) = oneshot::channel();
        let (exited, exit) = oneshot::channel();
        let cancelled = Arc::new(AtomicBool::new(false));
        let stop = cancelled.clone();
        let thread = thread::Builder::new()
            .name("gnunet-datastore".to_owned())
            .spawn(move || {
                let result = run(config, limits, clock, receiver, started, stop, initialize);
                match exited.send(()) {
                    Ok(()) | Err(()) => {}
                }
                result
            })
            .map_err(|error| Arc::new(Error::Io(error)))?;
        let mut worker = Self {
            sender: Some(sender),
            thread: Some(thread),
            join_wait: None,
            exited: exit,
            exit_observed: false,
            joined: false,
            cancelled,
        };
        match ready.await {
            Ok(Ok(())) => Ok(worker),
            Ok(Err(error)) => {
                worker.sender = None;
                let _joined = worker.join().await;
                Err(error)
            }
            Err(_) => {
                worker.sender = None;
                let _joined = worker.join().await;
                Err(Arc::new(Error::WorkerGone))
            }
        }
    }
    pub fn submit(&self, command: Command) -> Result<Pending, Arc<Error>> {
        let sender = self
            .sender
            .as_ref()
            .ok_or_else(|| Arc::new(Error::WorkerGone))?
            .clone();
        Ok(Pending::new(sender, command))
    }
    pub async fn join(&mut self) -> Result<(), Arc<Error>> {
        self.sender = None;
        std::future::poll_fn(|cx| {
            if self.joined {
                return Poll::Ready(Ok(()));
            }
            let Some(thread) = &self.thread else {
                return Poll::Ready(Err(Arc::new(Error::WorkerGone)));
            };
            if !thread.is_finished() {
                if !self.exit_observed {
                    if Pin::new(&mut self.exited).poll(cx).is_pending() {
                        return Poll::Pending;
                    }
                    self.exit_observed = true;
                }
                // run() and backend Drop have returned. Still wait for the
                // actual thread (including TLS destructors) before joining.
                let timer = self.join_wait.get_or_insert_with(|| {
                    Box::pin(tokio::time::sleep(std::time::Duration::from_millis(10)))
                });
                if timer.as_mut().poll(cx).is_ready() {
                    self.join_wait = None;
                    cx.waker().wake_by_ref();
                }
                return Poll::Pending;
            }
            let Some(thread) = self.thread.take() else {
                return Poll::Ready(Err(Arc::new(Error::WorkerGone)));
            };
            let result = thread
                .join()
                .map_err(|_| Arc::new(Error::WorkerPanicked))
                .and_then(|result| result);
            self.joined = true;
            self.join_wait = None;
            Poll::Ready(result)
        })
        .await
    }
    pub fn quiesced(&self) -> bool {
        self.joined
    }
}
impl Drop for Worker {
    fn drop(&mut self) {
        self.cancelled.store(true, Ordering::Release);
        self.sender = None;
    }
}
struct Random {
    error: Option<io::Error>,
}
impl Entropy for Random {
    fn next_u64(&mut self) -> Result<u64, ProtocolError> {
        let mut bytes = [0; 8];
        match getrandom::fill(&mut bytes) {
            Ok(()) => Ok(u64::from_ne_bytes(bytes)),
            Err(error) => {
                self.error = Some(io::Error::other(error));
                Err(ProtocolError::Io)
            }
        }
    }
}
fn fault<E>(error: Fault<E>, random: &mut Random) -> Arc<Error>
where
    E: BackendError + std::error::Error + Send + Sync + 'static,
{
    Arc::new(match error {
        Fault::Backend(error) => Error::Backend {
            certainty: error.certainty(),
            source: Box::new(error),
        },
        Fault::Entropy(error) => match random.error.take() {
            Some(error) => Error::Io(error),
            None => Error::Protocol(error),
        },
    })
}
fn backend_error<E>(error: E) -> Arc<Error>
where
    E: BackendError + std::error::Error + Send + Sync + 'static,
{
    Arc::new(Error::Backend {
        certainty: error.certainty(),
        source: Box::new(error),
    })
}

fn work_error<E>(error: WorkError<E>) -> Arc<Error>
where
    E: BackendError + std::error::Error + Send + Sync + 'static,
{
    match error {
        WorkError::Protocol(error) => Arc::new(Error::Protocol(error)),
        WorkError::Backend(error) => backend_error(error),
    }
}

fn protocol_error(error: ProtocolError) -> Arc<Error> {
    Arc::new(Error::Protocol(error))
}

enum ReplyFrame<'a> {
    None,
    Status(&'a mut Option<FrameBuffer>),
    Query {
        header: [u8; HEADER_LEN],
        frame: Option<FrameBuffer>,
    },
}

impl ReplyBuffer for ReplyFrame<'_> {
    fn prepare(&mut self, length: usize) -> Result<&mut [u8], ProtocolError> {
        let frame: &mut Option<FrameBuffer> = match self {
            Self::None => {
                return if length == 0 {
                    Ok(&mut [])
                } else {
                    Err(ProtocolError::Conflict)
                };
            }
            Self::Status(frame) => frame,
            Self::Query { header, frame } if length <= HEADER_LEN => {
                *frame = None;
                return Ok(&mut header[..length]);
            }
            Self::Query { frame, .. } => frame,
        };
        if frame
            .as_ref()
            .is_none_or(|frame| frame.bytes().len() != length)
        {
            *frame = Some(FrameBuffer::zeroed(length, 0)?);
        }
        frame
            .as_mut()
            .map(FrameBuffer::bytes_mut)
            .ok_or(ProtocolError::Conflict)
    }
}

impl<'a> ReplyFrame<'a> {
    fn new(kind: ReplyKind, status: &'a mut Option<FrameBuffer>) -> Self {
        match kind {
            ReplyKind::None => Self::None,
            ReplyKind::Status => Self::Status(status),
            ReplyKind::Query => Self::Query {
                header: [0; HEADER_LEN],
                frame: None,
            },
        }
    }

    fn finish(self, length: usize) -> Result<Reply, ProtocolError> {
        let frame = match self {
            Self::None => return Err(ProtocolError::Conflict),
            Self::Status(frame) if length == STATUS_LEN => {
                let bytes = frame.as_ref().ok_or(ProtocolError::Conflict)?.bytes();
                return Ok(Reply::Status(reply_prefix(bytes)?));
            }
            Self::Status(frame) => frame.take(),
            Self::Query { header, frame } if length == HEADER_LEN => {
                // A failed DATA read may encode DATA_END in the owned frame's head.
                let bytes = frame.as_ref().map_or(header.as_slice(), FrameBuffer::bytes);
                return Ok(Reply::End(reply_prefix(bytes)?));
            }
            Self::Query { frame, .. } => frame,
        };
        let mut frame = frame.ok_or(ProtocolError::Conflict)?.freeze();
        if length != frame.len() {
            frame.retain_range(0..length, frame.retained_bytes())?;
        }
        Ok(Reply::Owned(frame))
    }
}

fn reply_prefix<const N: usize>(bytes: &[u8]) -> Result<[u8; N], ProtocolError> {
    bytes.first_chunk().copied().ok_or(ProtocolError::Conflict)
}

fn run<B>(
    config: Config,
    limits: Limits,
    clock: Arc<dyn RuntimeClock>,
    mut receiver: mpsc::Receiver<Job>,
    started: oneshot::Sender<Result<(), Arc<Error>>>,
    cancelled: Arc<AtomicBool>,
    initialize: impl FnOnce() -> Result<B, B::Error>,
) -> Result<(), Arc<Error>>
where
    B: Backend,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let mut instance = Instance::new();
    let startup = Service::new_growing(&mut instance, limits.clients, limits.reservations, config)
        .map_err(protocol_error)
        .and_then(|service| {
            if started.is_closed() {
                return Err(protocol_error(ProtocolError::Cancelled));
            }
            let backend = initialize().map_err(backend_error)?;
            Ok((service, backend))
        });
    let (mut service, mut backend) = match startup {
        Ok(owners) => owners,
        Err(error) => {
            match started.send(Err(error.clone())) {
                Ok(()) | Err(_) => {}
            }
            return Err(error);
        }
    };
    let mut clients = HashMap::new();
    let mut status = None;
    if started.send(Ok(())).is_err() {
        let outcome = service
            .shutdown(&mut backend)
            .map(|_| ())
            .map_err(work_error);
        return outcome.and(backend.close().map_err(backend_error));
    }
    let mut random = Random { error: None };
    let mut first_fatal = None;
    while let Some(job) = receiver.blocking_recv() {
        let stop = matches!(&job.command, Command::Stop);
        if cancelled.load(Ordering::Acquire)
            && !matches!(&job.command, Command::Detach(_) | Command::Stop)
        {
            match job.response.send(Answer {
                action: Err(Arc::new(Error::Protocol(ProtocolError::Cancelled))),
                diagnostic: None,
            }) {
                Ok(()) | Err(_) => {}
            }
            continue;
        }
        random.error = None;
        let mut diagnostic = None;
        let action = (|| match job.command {
            Command::Attach(native) => {
                if clients.contains_key(&native) {
                    return Err(protocol_error(ProtocolError::Conflict));
                }
                if clients.len() == limits.clients {
                    return Err(protocol_error(ProtocolError::Capacity));
                }
                clients
                    .try_reserve(1)
                    .map_err(|_| protocol_error(ProtocolError::Capacity))?;
                let client = service.connect().map_err(protocol_error)?;
                clients.insert(native, client);
                Ok(Action::Attached)
            }
            Command::Detach(native) => {
                if let Some(&client) = clients.get(&native) {
                    service.disconnect(client).map_err(protocol_error)?;
                    clients.remove(&native);
                    if clients.is_empty() {
                        clients.shrink_to_fit();
                    }
                }
                Ok(Action::Detached)
            }
            Command::Request { client, request } => {
                let client = clients
                    .get(&client)
                    .copied()
                    .ok_or_else(|| protocol_error(ProtocolError::Stale))?;
                let request = request.map_err(protocol_error)?;
                let now = AbsoluteTime::from_micros(
                    clock
                        .sample()
                        .map_err(|error| Arc::new(Error::Protocol(error)))?
                        .now
                        .as_micros(),
                );
                let mut output = ReplyFrame::new(request.reply(), &mut status);
                let disposition = service
                    .handle_buffer(
                        client,
                        request.borrow(),
                        &mut backend,
                        &mut output,
                        now,
                        &mut random,
                    )
                    .map_err(protocol_error)?;
                match disposition {
                    ReplyAction::Reply {
                        bytes,
                        fault: notice,
                    } => {
                        diagnostic = notice.map(|error| fault(error, &mut random));
                        Ok(Action::Reply(output.finish(bytes).map_err(protocol_error)?))
                    }
                    ReplyAction::NoReply => Ok(Action::NoReply),
                    ReplyAction::Close { fault: error } => Err(fault(error, &mut random)),
                }
            }
            Command::Maintain => {
                let now = AbsoluteTime::from_micros(
                    clock
                        .sample()
                        .map_err(|error| Arc::new(Error::Protocol(error)))?
                        .now
                        .as_micros(),
                );
                service.maintain(&mut backend, now).map_err(work_error)?;
                Ok(Action::Maintained)
            }
            Command::Stop => {
                let dropped = service.shutdown(&mut backend).map_err(work_error)?;
                Ok(Action::Stopped { dropped })
            }
        })();
        if let Err(error) = &action
            && error.fatal()
            && first_fatal.is_none()
        {
            first_fatal = Some(error.clone());
        }
        let stop_error = if stop {
            action.as_ref().err().cloned()
        } else {
            None
        };
        match job.response.send(Answer { action, diagnostic }) {
            Ok(()) | Err(_) => {}
        }
        if stop {
            let outcome = first_fatal.or(stop_error).map_or(Ok(()), Err);
            return outcome.and(backend.close().map_err(backend_error));
        }
    }
    let shutdown = service
        .shutdown(&mut backend)
        .map(|_| ())
        .map_err(work_error);
    first_fatal
        .map_or(shutdown, Err)
        .and(backend.close().map_err(backend_error))
}

#[cfg(test)]
mod tests {
    use super::{
        AbsoluteTime, Action, Answer, Command, FrameBuffer, Job, Pending, Reply, STATUS_LEN, mpsc,
    };
    use crate::server::request;
    use gnunet_wire::official::{
        MessageHeader,
        datastore::{DATA_LEN, DataHeader, Request},
        message_type::DATASTORE_PUT,
    };
    use std::task::{Context, Poll, Waker};

    fn complete(
        receiver: &mut mpsc::Receiver<Job>,
        pending: &mut Pending,
        expected: u64,
        cx: &mut Context<'_>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let original = receiver.try_recv()?;
        if !matches!(original.command, Command::Attach(id) if id == expected) {
            return Err(format!("unexpected command before attachment {expected}").into());
        }
        original
            .response
            .send(Answer {
                action: Ok(Action::Attached),
                diagnostic: None,
            })
            .map_err(|_| "original command lost its response receiver")?;
        if !matches!(
            pending.poll(cx),
            Poll::Ready(Ok(Answer {
                action: Ok(Action::Attached),
                ..
            }))
        ) {
            return Err(format!("attachment {expected} missed its original response").into());
        }
        Ok(())
    }

    #[test]
    fn a_full_queue_keeps_each_command_and_its_original_waiting_order()
    -> Result<(), Box<dyn std::error::Error>> {
        let (sender, mut receiver) = mpsc::channel(1);
        let fields = DataHeader {
            reservation: 3,
            kind: 2,
            priority: 5,
            anonymity: 7,
            replication: 11,
            uid: 13,
            expiration: AbsoluteTime::from_micros(17),
            key: &[0x8e; 64],
        };
        let value = &[0x93; 8192];
        let length = DATA_LEN + value.len();
        let mut frame = FrameBuffer::copy_with_prefix(value, DATA_LEN, 0)?;
        // The canonical PUT encoder zeros UID; exercise a noncanonical but
        // accepted input so the handoff also checks preservation of that field.
        fields.encode_response(frame.bytes_mut())?;
        MessageHeader::from_total_size(DATASTORE_PUT, length)?.encode(frame.bytes_mut())?;
        let value_address = frame.bytes()[DATA_LEN..].as_ptr();
        let request = request::prepare(frame.input(), |_| Ok(()))?;
        assert!(frame.is_empty(), "the original buffer moved into the job");
        let mut first = Pending::new(sender.clone(), Command::Attach(1));
        let mut second = Pending::new(sender.clone(), Command::Request { client: 1, request });
        let mut third = Pending::new(sender, Command::Attach(3));
        let mut cx = Context::from_waker(Waker::noop());

        assert!(
            matches!(receiver.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "unpolled commands must not enter the queue"
        );
        for pending in [&mut first, &mut second, &mut third] {
            assert!(
                pending.poll(&mut cx).is_pending(),
                "no response has arrived"
            );
        }

        complete(&mut receiver, &mut first, 1, &mut cx)?;
        // Poll the later waiter before the older one after receiving the first.
        assert!(
            third.poll(&mut cx).is_pending(),
            "third command still waiting"
        );
        assert!(
            matches!(receiver.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "third command cannot take the second command's permit"
        );
        assert!(
            second.poll(&mut cx).is_pending(),
            "second response not sent"
        );
        let original = receiver.try_recv()?;
        let Command::Request { client: 1, request } = original.command else {
            return Err("the original PUT did not retain its queue position".into());
        };
        let original_put = request?;
        let Request::Put(put) = original_put.borrow() else {
            return Err("worker received a different request".into());
        };
        assert_eq!(put, fields.with_value(value));
        assert_eq!(put.value.as_ptr(), value_address);
        original
            .response
            .send(Answer {
                action: Ok(Action::Reply(Reply::Status([0; STATUS_LEN]))),
                diagnostic: None,
            })
            .map_err(|_| "the PUT lost its original response receiver")?;
        assert!(matches!(
            second.poll(&mut cx),
            Poll::Ready(Ok(Answer {
                action: Ok(Action::Reply(Reply::Status(_))),
                ..
            }))
        ));
        assert!(third.poll(&mut cx).is_pending(), "third response not sent");
        complete(&mut receiver, &mut third, 3, &mut cx)?;
        Ok(())
    }
}
