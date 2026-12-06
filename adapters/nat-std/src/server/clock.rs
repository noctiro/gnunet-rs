use crate::Failure;
use gnunet_service_runtime::clock::{ClockSubscription, RuntimeClock};
use std::{
    sync::Arc,
    task::{Context, Poll},
};

/// Reactor-wide subscription used for maintenance, including when no job waits.
pub(super) struct Clock {
    source: Arc<dyn RuntimeClock>,
    subscription: Box<dyn ClockSubscription>,
    revision: u64,
}

impl Clock {
    pub(super) fn new(source: Arc<dyn RuntimeClock>) -> Result<Self, Failure> {
        let subscription = source.subscribe()?;
        let revision = source.sample()?.revision;
        Ok(Self {
            source,
            subscription,
            revision,
        })
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<u64, Failure>> {
        match self.subscription.poll_changed(cx, self.revision) {
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error.into())),
            Poll::Ready(Ok(sample)) => self.revision = sample.revision,
            Poll::Pending => {}
        }
        let sample = self.source.sample()?;
        match self.subscription.poll_changed(cx, sample.revision) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Ready(Ok(_)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Pending => {
                self.revision = sample.revision;
                Poll::Ready(Ok(sample.now.as_micros()))
            }
        }
    }
}
