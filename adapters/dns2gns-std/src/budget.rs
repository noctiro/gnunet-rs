//! Original finite query lifetime; polling never renews either target.
use crate::{RequestError, StopReason};
use gnunet_service_runtime::clock::{Bounds, Deadline, RuntimeClock};
use gnunet_types::{AbsoluteTime, Error as Fault};
use std::{
    cell::Cell,
    future::{Future, poll_fn},
    pin::Pin,
    rc::Rc,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::time::Instant;

/// Original deadline pair and first stop reason, shared by the task and its work.
pub(crate) struct Lifetime {
    bounds: Bounds,
    stopped: Cell<Option<StopReason>>,
}

impl Lifetime {
    pub(crate) fn new(bounds: Bounds) -> Self {
        Self {
            bounds,
            stopped: Cell::new(None),
        }
    }

    pub(crate) const fn hard(&self) -> Instant {
        self.bounds.hard()
    }

    pub(crate) const fn until(&self) -> u64 {
        self.bounds.expires()
    }

    pub(crate) const fn bounds(&self) -> Bounds {
        self.bounds
    }

    pub(crate) fn stopped(&self) -> bool {
        self.stopped.get().is_some()
    }

    pub(crate) fn stop(&self, reason: StopReason) {
        if !self.stopped() {
            self.stopped.set(Some(reason));
        }
    }

    pub(crate) fn check_native(&self) -> Result<(), RequestError> {
        if let Some(reason) = self.stopped.get() {
            return Err(RequestError::Stopped(reason));
        }
        if Instant::now() >= self.hard() {
            self.stop(StopReason::NativeDeadline);
            return Err(RequestError::Stopped(StopReason::NativeDeadline));
        }
        Ok(())
    }

    pub(crate) fn now(&self, clock: &dyn RuntimeClock) -> Result<u64, RequestError> {
        self.check_native()?;
        let now = clock.sample().map_err(RequestError::Protocol)?.now;
        self.check_native()?;
        if now.as_micros() >= self.until() {
            return Err(RequestError::LogicalDeadline);
        }
        Ok(now.as_micros())
    }
}

pub(crate) struct Budget {
    pub(crate) clock: Arc<dyn RuntimeClock>,
    pub(crate) lifetime: Rc<Lifetime>,
    logical: Pin<Box<Deadline>>,
}
impl Budget {
    pub(crate) fn new(
        clock: Arc<dyn RuntimeClock>,
        lifetime: Rc<Lifetime>,
    ) -> Result<Self, RequestError> {
        lifetime.check_native()?;
        let logical = Deadline::at(clock.clone(), AbsoluteTime::from_micros(lifetime.until()))
            .map_err(RequestError::Protocol)?;
        lifetime.check_native()?;
        Ok(Self {
            clock,
            lifetime,
            logical: Box::pin(logical),
        })
    }
    pub(crate) fn now(&self) -> Result<u64, RequestError> {
        self.lifetime.now(&*self.clock)
    }
    pub(crate) fn poll_guard(&mut self, cx: &mut Context<'_>) -> Result<(), RequestError> {
        self.lifetime.check_native()?;
        match self.logical.as_mut().poll(cx) {
            Poll::Ready(Ok(())) => return Err(RequestError::LogicalDeadline),
            Poll::Ready(Err(error)) => return Err(RequestError::Protocol(error)),
            Poll::Pending => {}
        }
        self.lifetime.check_native()
    }
    pub(crate) async fn wait<F: Future>(&mut self, future: F) -> Result<F::Output, RequestError> {
        let mut future = std::pin::pin!(future);
        poll_fn(|cx| {
            if let Err(error) = self.poll_guard(cx) {
                return Poll::Ready(Err(error));
            }
            future.as_mut().poll(cx).map(Ok)
        })
        .await
    }
    pub(crate) async fn yield_turn(&mut self) -> Result<(), RequestError> {
        let mut yielded = false;
        self.wait(poll_fn(|cx| {
            if yielded {
                Poll::Ready(())
            } else {
                yielded = true;
                cx.waker().wake_by_ref();
                Poll::Pending
            }
        }))
        .await
    }
}
pub(crate) fn duration_micros(value: std::time::Duration) -> Result<u64, Fault> {
    let micros = u64::try_from(value.as_micros()).map_err(|_| Fault::Overflow)?;
    if micros == 0 || micros == u64::MAX {
        return Err(Fault::InvalidInput);
    }
    Ok(micros)
}
