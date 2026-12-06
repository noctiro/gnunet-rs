//! Finite commands own the shared runtime guard; an unlimited wait owns no timer.
use gnunet_service_runtime::clock::{Bounds, BoundsError, DeadlineGuard, RuntimeClock};
use std::{
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::Instant;

pub(super) struct Budget(Option<DeadlineGuard>);

impl Budget {
    pub(super) fn new(source: Arc<dyn RuntimeClock>, timeout: u64) -> Result<Self, BoundsError> {
        if timeout == u64::MAX {
            return Ok(Self(None));
        }
        let bounds = Bounds::after(source.as_ref(), Duration::from_micros(timeout))?;
        DeadlineGuard::new(source, bounds).map(|guard| Self(Some(guard)))
    }

    pub(super) fn hard(&self) -> Option<Instant> {
        self.0.as_ref().map(|guard| guard.bounds().hard())
    }

    pub(super) fn check_native(&self) -> Result<(), BoundsError> {
        self.0
            .as_ref()
            .map_or(Ok(()), |guard| guard.bounds().check_native())
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), BoundsError>> {
        match &mut self.0 {
            Some(guard) => guard.poll(cx).map_ok(|_| ()),
            None => Poll::Ready(Ok(())),
        }
    }
}
