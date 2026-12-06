//! One transaction port shared by asynchronous and blocking SQL owners.

use super::{Completion, Failure, Fault, Job, Stopped};
use gnunet_namestore::Persistence;
use std::{
    future::Future,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::{sync::mpsc, task::JoinHandle};

#[cfg(feature = "postgres")]
mod postgres;
#[cfg(feature = "sqlite")]
mod sqlite;

#[cfg(feature = "postgres")]
pub(super) use postgres::start as start_postgres;
#[cfg(feature = "sqlite")]
pub(super) use sqlite::start as start_sqlite;

type Done = Result<u64, Failure>;

#[derive(Clone, Debug)]
pub(super) struct JobId(Arc<()>, u64);

impl PartialEq for JobId {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0) && self.1 == other.1
    }
}

impl Eq for JobId {}

struct Request {
    generation: u64,
    mutation: Persistence,
}

struct Mailbox {
    requests: mpsc::Receiver<Request>,
    replies: mpsc::Sender<Done>,
}

#[derive(Default)]
struct Settlement {
    completed: u64,
    failure: Option<Failure>,
}

impl Settlement {
    fn observe(&mut self, outcome: &Done) -> bool {
        self.completed = self.completed.saturating_add(1);
        self.failure = outcome.as_ref().err().cloned();
        self.failure.is_none()
    }

    fn finish(self, generation: u64, close: Result<(), Failure>) -> Stopped {
        Stopped {
            generation,
            completed: self.completed,
            failure: self.failure.or(close.err()),
        }
    }
}

pub(super) struct Worker {
    requests: Option<mpsc::Sender<Request>>,
    replies: mpsc::Receiver<Done>,
    pending: Option<Job>,
    task: Option<JoinHandle<Stopped>>,
    domain: Arc<()>,
    next: u64,
}

impl Worker {
    fn start(spawn: impl FnOnce(Mailbox) -> JoinHandle<Stopped>) -> Self {
        let (request_port, requests) = mpsc::channel(1);
        let (replies, reply_port) = mpsc::channel(1);
        let task = spawn(Mailbox { requests, replies });
        Self {
            requests: Some(request_port),
            replies: reply_port,
            pending: None,
            task: Some(task),
            domain: Arc::new(()),
            next: 0,
        }
    }

    pub(super) fn available(&self) -> bool {
        self.requests
            .as_ref()
            .is_some_and(|requests| !requests.is_closed())
            && self.pending.is_none()
    }

    pub(super) fn submit(&mut self, generation: u64, mutation: Persistence) -> Result<Job, Fault> {
        let requests = self.requests.as_ref().ok_or(Fault::Closed)?;
        if self.pending.is_some() {
            return Err(Fault::WouldBlock);
        }
        let next = self.next.checked_add(1).ok_or(Fault::Overflow)?;
        requests
            .try_send(Request {
                generation,
                mutation,
            })
            .map_err(|error| match error {
                mpsc::error::TrySendError::Full(_) => Fault::WouldBlock,
                mpsc::error::TrySendError::Closed(_) => Fault::Closed,
            })?;
        let job = Job(super::JobId::Sql(JobId(Arc::clone(&self.domain), next)));
        self.pending = Some(job.clone());
        self.next = next;
        Ok(job)
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<Option<Completion>, Fault>> {
        if self.pending.is_some() {
            let result = std::task::ready!(self.replies.poll_recv(cx));
            let job = self.pending.take().ok_or(Fault::Stale)?;
            if !result.as_ref().is_some_and(Result::is_ok) {
                self.request_stop();
            }
            return Poll::Ready(
                result
                    .map(|result| Some(Completion(job, result)))
                    .ok_or(Fault::OutcomeUnknown),
            );
        }
        if self.requests.is_some() {
            Poll::Pending
        } else {
            Poll::Ready(Ok(None))
        }
    }

    pub(super) fn request_stop(&mut self) {
        drop(self.requests.take());
    }

    pub(super) fn poll_join(&mut self, cx: &mut Context<'_>) -> Poll<Result<Stopped, Fault>> {
        if self.pending.is_some() || self.requests.is_some() {
            return Poll::Ready(Err(Fault::WouldBlock));
        }
        let task = self.task.as_mut().ok_or(Fault::Stale)?;
        let result = std::task::ready!(Pin::new(task).poll(cx));
        drop(self.task.take());
        Poll::Ready(result.map_err(|_| Fault::OutcomeUnknown))
    }
}
