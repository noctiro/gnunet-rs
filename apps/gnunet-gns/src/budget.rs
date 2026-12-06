//! One original optional total budget. FOREVER has no fabricated native alarm.
use gnunet_gns_api_host::lookup;
use gnunet_service_runtime::clock::{Bounds, Deadline, RuntimeClock};
use gnunet_types::{AbsoluteTime, Error};
use std::{future::Future, pin::Pin, sync::Arc, task::Context, time::Duration};
use tokio::time::{Instant, Sleep};
pub(super) struct Budget {
    pub bounds: lookup::Bounds,
    native: Option<Pin<Box<Sleep>>>,
    logical: Option<Pin<Box<Deadline>>>,
}
impl Budget {
    pub(super) fn new(source: Arc<dyn RuntimeClock>, timeout: u64) -> Result<Self, Error> {
        let hard = if timeout == u64::MAX {
            None
        } else {
            Some(
                Instant::now()
                    .checked_add(Duration::from_micros(timeout))
                    .ok_or(Error::Overflow)?,
            )
        };
        let native = hard.map(|value| Box::pin(tokio::time::sleep_until(value)));
        let bounds = if let Some(hard) = hard {
            let until = AbsoluteTime::from_micros(
                source
                    .sample()?
                    .now
                    .as_micros()
                    .checked_add(timeout)
                    .ok_or(Error::Overflow)?,
            );
            lookup::Bounds::Bounded(Bounds::from_targets(until, hard).map_err(|_| Error::Overflow)?)
        } else {
            lookup::Bounds::Forever
        };
        if hard.is_some_and(|value| Instant::now() >= value) {
            return Err(Error::Deadline);
        }
        let logical = match bounds {
            lookup::Bounds::Forever => None,
            lookup::Bounds::Bounded(bounds) => Some(Box::pin(Deadline::at(
                source,
                AbsoluteTime::from_micros(bounds.expires()),
            )?)),
        };
        if hard.is_some_and(|value| Instant::now() >= value) {
            return Err(Error::Deadline);
        }
        Ok(Self {
            bounds,
            native,
            logical,
        })
    }
    pub(super) fn native_guard(&mut self, cx: &mut Context<'_>) -> Result<(), Error> {
        if self
            .bounds
            .hard()
            .is_some_and(|value| Instant::now() >= value)
            || self
                .native
                .as_mut()
                .is_some_and(|alarm| alarm.as_mut().poll(cx).is_ready())
        {
            return Err(Error::Deadline);
        }
        Ok(())
    }
    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Result<(), Error> {
        self.native_guard(cx)?;
        if let Some(deadline) = &mut self.logical
            && let std::task::Poll::Ready(result) = deadline.as_mut().poll(cx)
        {
            result?;
            return Err(Error::Deadline);
        }
        self.native_guard(cx)
    }
}
