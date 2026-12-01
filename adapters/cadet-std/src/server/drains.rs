//! Fixed deadline ownership for accepted application Destroy requests.

use gnunet_cadet::service::{Channel, Client, Service};
use gnunet_service_runtime::clock::{
    AbsoluteTime, Bounds, BoundsError, ClockSubscription, RuntimeClock,
};
use gnunet_types::Error;
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};

const DESTROY_DRAIN: Duration = Duration::from_secs(120);

pub(super) fn bounds(clock: &dyn RuntimeClock) -> Result<Bounds, Error> {
    Bounds::after(clock, DESTROY_DRAIN).map_err(|error| match error {
        BoundsError::Deadline => Error::Deadline,
        BoundsError::Overflow => Error::Overflow,
        BoundsError::Clock(cause) => cause,
    })
}

struct Drain<'id> {
    channel: Channel<'id>,
    bounds: Bounds,
}

impl<'id> Drain<'id> {
    fn live(&self, service: &Service<'id, '_, '_>) -> bool {
        service
            .channel_info(self.channel)
            .is_ok_and(|info| info.draining)
    }
}

pub(super) struct Drains<'id> {
    rows: Vec<Drain<'id>>,
    limit: usize,
    subscription: Box<dyn ClockSubscription>,
    revision: u64,
    timer: Option<Pin<Box<Sleep>>>,
}

impl<'id> Drains<'id> {
    pub(super) fn new(limit: usize, clock: &dyn RuntimeClock) -> Result<Self, Error> {
        Ok(Self {
            rows: Vec::new(),
            limit,
            subscription: clock.subscribe()?,
            revision: clock.sample()?.revision,
            timer: None,
        })
    }

    // The pure owner calls this only before its first transition to draining.
    pub(super) fn insert(&mut self, channel: Channel<'id>, bounds: Bounds) -> Result<(), Error> {
        let used = self.rows.len();
        if used >= self.limit {
            return Err(Error::Conflict);
        }
        if used == self.rows.capacity() {
            let capacity = used.saturating_mul(2).max(1).min(self.limit);
            self.rows
                .try_reserve_exact(capacity - used)
                .map_err(|_| Error::Capacity)?;
        }
        self.rows.push(Drain { channel, bounds });
        Ok(())
    }

    pub(super) fn has_client(&self, client: Client<'id>, service: &Service<'id, '_, '_>) -> bool {
        self.rows
            .iter()
            .any(|drain| drain.channel.client() == client && drain.live(service))
    }

    pub(super) fn forget_client(&mut self, client: Client<'id>) {
        self.rows.retain(|drain| drain.channel.client() != client);
        self.release_idle();
    }

    fn release_idle(&mut self) {
        if self.rows.is_empty() {
            self.rows = Vec::new();
            self.timer = None;
        }
    }

    fn reap(
        &mut self,
        service: &mut Service<'id, '_, '_>,
        canonical: Option<AbsoluteTime>,
        expired: &mut impl FnMut(Channel<'id>),
    ) -> Result<bool, Error> {
        let native = Instant::now();
        let before = self.rows.len();
        let mut failure = None;
        self.rows.retain(|row| {
            if failure.is_some() {
                return true;
            }
            if !row.live(service) {
                return false;
            }
            let due = native >= row.bounds.hard()
                || canonical.is_some_and(|now| now.as_micros() >= row.bounds.expires());
            if !due {
                return true;
            }
            if let Err(error) = service.expire_destroy(row.channel) {
                failure = Some(error);
                return true;
            }
            expired(row.channel);
            false
        });
        let changed = before != self.rows.len();
        self.release_idle();
        failure.map_or(Ok(changed), Err)
    }

    pub(super) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        service: &mut Service<'id, '_, '_>,
        clock: &dyn RuntimeClock,
        mut expired: impl FnMut(Channel<'id>),
    ) -> Result<bool, Error> {
        if self.rows.is_empty() {
            return Ok(false);
        }
        // Native expiry wins before any potentially failing clock observation.
        if self.reap(service, None, &mut expired)? {
            return Ok(true);
        }
        if let Poll::Ready(result) = self.subscription.poll_changed(cx, self.revision) {
            self.revision = result?.revision;
        }
        let sample = clock.sample()?;
        self.revision = sample.revision;
        let changed = self.reap(service, Some(sample.now), &mut expired)?;
        if let Some(target) = self.rows.iter().map(|drain| drain.bounds.hard()).min() {
            let timer = self
                .timer
                .get_or_insert_with(|| Box::pin(tokio::time::sleep_until(target)));
            if timer.deadline() != target {
                timer.as_mut().reset(target);
            }
            if timer.as_mut().poll(cx).is_ready() {
                cx.waker().wake_by_ref();
            }
        }
        Ok(changed)
    }

    #[cfg(test)]
    pub(super) fn recorded(&self, channel: Channel<'id>) -> Option<Bounds> {
        self.rows
            .iter()
            .find(|drain| drain.channel == channel)
            .map(|row| row.bounds)
    }
}
