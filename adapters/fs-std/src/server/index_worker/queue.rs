//! Weak waiters and one serialized admission boundary for the original worker.
use super::{Answer, Error, Job, Reply};
use gnunet_types::Error as ProtocolError;
use std::{
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, Weak},
    task::{Context, Poll},
};
use tokio::sync::{AcquireError, OwnedSemaphorePermit, Semaphore, TryAcquireError, mpsc, oneshot};

struct Queued {
    job: Job,
    slot: OwnedSemaphorePermit,
}
pub(super) struct Receiver(mpsc::UnboundedReceiver<Queued>);
impl Receiver {
    pub(super) fn blocking_recv(&mut self) -> Option<Job> {
        self.0.blocking_recv().map(Self::release)
    }
    fn release(queued: Queued) -> Job {
        // Release queue capacity before executing the blocking operation.
        drop(queued.slot);
        queued.job
    }
    #[cfg(test)]
    fn try_recv(&mut self) -> Result<Job, mpsc::error::TryRecvError> {
        self.0.try_recv().map(Self::release)
    }
}

pub(super) struct Queue {
    sender: Mutex<Option<mpsc::UnboundedSender<Queued>>>,
    slots: Arc<Semaphore>,
}
pub(super) enum Refusal {
    Full,
    Closed,
}
impl Queue {
    pub(super) fn new(capacity: usize) -> (Arc<Self>, Receiver) {
        let (sender, receiver) = mpsc::unbounded_channel();
        (
            Arc::new(Self {
                sender: Mutex::new(Some(sender)),
                slots: Arc::new(Semaphore::new(capacity)),
            }),
            Receiver(receiver),
        )
    }
    pub(super) fn try_send<T>(
        &self,
        make_job: impl FnOnce(Reply<T>) -> Job,
    ) -> Result<oneshot::Receiver<Answer<T>>, Refusal> {
        let slot = self.try_slot()?;
        let (reply, result) = oneshot::channel();
        self.send(make_job(reply), slot)?;
        Ok(result)
    }
    fn try_slot(&self) -> Result<OwnedSemaphorePermit, Refusal> {
        Arc::clone(&self.slots)
            .try_acquire_owned()
            .map_err(|error| match error {
                TryAcquireError::Closed => Refusal::Closed,
                TryAcquireError::NoPermits => Refusal::Full,
            })
    }
    fn send(&self, job: Job, slot: OwnedSemaphorePermit) -> Result<(), Refusal> {
        let Ok(sender) = self.sender.lock() else {
            return Err(Refusal::Closed);
        };
        match sender.as_ref() {
            // The only send path requires one permit owned by this queue.
            // Each queued envelope retains that slot until its actual dequeue.
            Some(sender) => sender
                .send(Queued { job, slot })
                .map_err(|_| Refusal::Closed),
            None => Err(Refusal::Closed),
        }
    }
    pub(super) fn close(&self) {
        // Admission and close share one short, nonblocking critical section.
        // A concurrently upgraded weak port cannot submit after this boundary.
        if let Ok(mut sender) = self.sender.lock() {
            *sender = None;
        }
        self.slots.close();
    }
}

type Permit = Pin<Box<dyn Future<Output = Result<OwnedSemaphorePermit, AcquireError>> + Send>>;

enum Phase {
    Unsent { job: Job, permit: Option<Permit> },
    Admitted,
    Finished,
}

pub(in super::super) struct Pending<T> {
    queue: Weak<Queue>,
    phase: Phase,
    result: oneshot::Receiver<Answer<T>>,
}
impl<T> Pending<T> {
    pub(super) fn new(queue: &Arc<Queue>, make_job: impl FnOnce(Reply<T>) -> Job) -> Self {
        let (reply, result) = oneshot::channel();
        Self {
            queue: Arc::downgrade(queue),
            phase: Phase::Unsent {
                job: make_job(reply),
                permit: None,
            },
            result,
        }
    }
    /// Only a successful queue send admits work to the original index thread.
    pub(in super::super) fn admitted(&self) -> bool {
        matches!(self.phase, Phase::Admitted)
    }
    pub(in super::super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Answer<T>> {
        match std::mem::replace(&mut self.phase, Phase::Finished) {
            Phase::Unsent { job, mut permit } => {
                let queue = self
                    .queue
                    .upgrade()
                    .ok_or_else(|| Arc::new(Error::WorkerGone))?;
                let slot = match permit.as_mut() {
                    None => match queue.try_slot() {
                        Ok(slot) => Some(slot),
                        Err(Refusal::Full) => None,
                        Err(Refusal::Closed) => {
                            return Poll::Ready(Err(Arc::new(Error::WorkerGone)));
                        }
                    },
                    Some(_) => None,
                };
                let slot = match slot {
                    Some(slot) => slot,
                    None => {
                        // The uncontended path never boxes a waiter. A contended job
                        // registers once and keeps its FIFO place across polls.
                        let waiter = permit.get_or_insert_with(|| {
                            Box::pin(Arc::clone(&queue.slots).acquire_owned())
                        });
                        match waiter.as_mut().poll(cx) {
                            Poll::Pending => {
                                self.phase = Phase::Unsent { job, permit };
                                return Poll::Pending;
                            }
                            Poll::Ready(Ok(slot)) => slot,
                            Poll::Ready(Err(_)) => {
                                return Poll::Ready(Err(Arc::new(Error::WorkerGone)));
                            }
                        }
                    }
                };
                queue
                    .send(job, slot)
                    .map_err(|_| Arc::new(Error::WorkerGone))?;
            }
            Phase::Admitted => {}
            Phase::Finished => {
                return Poll::Ready(Err(Arc::new(Error::Protocol(ProtocolError::Stale))));
            }
        }
        match Pin::new(&mut self.result).poll(cx) {
            Poll::Pending => {
                self.phase = Phase::Admitted;
                Poll::Pending
            }
            Poll::Ready(result) => {
                Poll::Ready(result.unwrap_or_else(|_| Err(Arc::new(Error::WorkerGone))))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::task::{Wake, Waker};

    #[derive(Default)]
    struct Wakes(std::sync::atomic::AtomicUsize);
    impl Wake for Wakes {
        fn wake(self: Arc<Self>) {
            self.wake_by_ref();
        }
        fn wake_by_ref(self: &Arc<Self>) {
            self.0.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        }
    }

    #[test]
    fn close_wakes_unissued_work_and_preserves_original_admitted_receipt()
    -> Result<(), mpsc::error::TryRecvError> {
        let (queue, mut receiver) = Queue::new(1);
        let mut admitted = Pending::new(&queue, Job::CollectGarbage);
        let mut waiting = Pending::new(&queue, |reply| Job::Next { after: None, reply });
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);
        assert!(admitted.poll(&mut cx).is_pending());
        assert!(waiting.poll(&mut cx).is_pending());
        queue.close();
        assert!(wakes.0.load(std::sync::atomic::Ordering::Relaxed) > 0);
        drop(queue);
        assert!(matches!(
            waiting.poll(&mut cx),
            Poll::Ready(Err(error)) if matches!(error.as_ref(), Error::WorkerGone)
        ));
        let Job::CollectGarbage(reply) = receiver.try_recv()? else {
            return Err(mpsc::error::TryRecvError::Empty);
        };
        assert!(reply.send(Ok(())).is_ok());
        assert!(matches!(admitted.poll(&mut cx), Poll::Ready(Ok(()))));
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Disconnected)
        ));
        Ok(())
    }

    #[test]
    fn dequeued_capacity_wakes_the_same_waiter_without_replaying_a_job()
    -> Result<(), mpsc::error::TryRecvError> {
        let (queue, mut receiver) = Queue::new(1);
        let mut first = Pending::new(&queue, Job::CollectGarbage);
        let mut second = Pending::new(&queue, |reply| Job::Next { after: None, reply });
        let wakes = Arc::new(Wakes::default());
        let waker = Waker::from(Arc::clone(&wakes));
        let mut cx = Context::from_waker(&waker);
        assert!(first.poll(&mut cx).is_pending());
        assert!(second.poll(&mut cx).is_pending());
        let Job::CollectGarbage(original) = receiver.try_recv()? else {
            return Err(mpsc::error::TryRecvError::Empty);
        };
        assert!(wakes.0.load(std::sync::atomic::Ordering::Relaxed) > 0);
        assert!(
            matches!(queue.try_send(Job::CollectGarbage), Err(Refusal::Full)),
            "a later readonly request stole the original waiter's capacity"
        );
        assert!(second.poll(&mut cx).is_pending());
        let Job::Next {
            after: None,
            reply: next,
        } = receiver.try_recv()?
        else {
            return Err(mpsc::error::TryRecvError::Empty);
        };
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        assert!(original.send(Ok(())).is_ok());
        assert!(next.send(Err(Arc::new(Error::WorkerGone))).is_ok());
        assert!(matches!(first.poll(&mut cx), Poll::Ready(Ok(()))));
        assert!(matches!(second.poll(&mut cx), Poll::Ready(Err(_))));
        Ok(())
    }
}
