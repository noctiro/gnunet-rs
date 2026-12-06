//! UTC authority and independent native scheduling for one Resolver.
use crate::HostError;
use gnunet_dns::AbsoluteTime;
use gnunet_service_runtime::clock::{ClockSubscription, RuntimeClock};
use gnunet_types::{Error, MonoInstant};
use std::{
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::Instant;

/// Explicit UTC authority for Resolver cache and datagram timestamps.
pub enum UtcSource {
    /// A synchronous sampler without change notifications.
    Sample(fn() -> Result<AbsoluteTime, Error>),
    /// The application's clock with one owned change subscription.
    Shared(Arc<dyn RuntimeClock>),
}

/// Host time and entropy inputs. Native deadlines keep their original epoch.
pub struct Ports {
    /// Stable monotonic origin, retained across drive calls and cancellation.
    pub epoch: Instant,
    /// UTC source, independent of the monotonic origin.
    pub utc: UtcSource,
    /// Unbiased integer port returning a value below the supplied nonzero bound.
    pub random_below: fn(u32) -> Result<u32, Error>,
}

impl Ports {
    /// Use OS entropy and the supplied shared clock with a fresh native epoch.
    pub fn with_clock(source: Arc<dyn RuntimeClock>) -> Self {
        Self {
            epoch: Instant::now(),
            utc: UtcSource::Shared(source),
            random_below: crate::system_random_below,
        }
    }
}

pub(super) struct ActivePorts {
    epoch: Instant,
    utc: UtcSource,
    updates: Option<ClockUpdates>,
    pub(super) random_below: fn(u32) -> Result<u32, Error>,
}

impl ActivePorts {
    pub(super) fn prepare(ports: Ports) -> Self {
        Self {
            epoch: ports.epoch,
            utc: ports.utc,
            updates: None,
            random_below: ports.random_below,
        }
    }

    pub(super) fn subscribe(&mut self) -> Result<(), HostError> {
        if let UtcSource::Shared(source) = &self.utc {
            let listener = source.subscribe().map_err(HostError::Clock)?;
            let revision = source.sample().map_err(HostError::Clock)?.revision;
            self.updates = Some(ClockUpdates { listener, revision });
        }
        Ok(())
    }

    pub(super) fn stop(&mut self) {
        self.updates = None;
    }

    pub(super) fn utc(&self) -> &UtcSource {
        &self.utc
    }

    pub(super) fn wait_parts(&mut self) -> (&UtcSource, Option<&mut ClockUpdates>) {
        (&self.utc, self.updates.as_mut())
    }

    pub(super) fn mono(&self) -> Result<MonoInstant, Error> {
        let elapsed = Instant::now()
            .checked_duration_since(self.epoch)
            .ok_or(Error::TimeUncertain)?;
        Ok(MonoInstant(
            u64::try_from(elapsed.as_micros()).map_err(|_| Error::Overflow)?,
        ))
    }

    pub(super) fn at(&self, instant: MonoInstant) -> Result<Instant, Error> {
        self.epoch
            .checked_add(Duration::from_micros(instant.0))
            .ok_or(Error::Overflow)
    }
}

impl UtcSource {
    pub(super) fn sample(&self) -> Result<AbsoluteTime, Error> {
        match self {
            Self::Sample(sample) => sample(),
            Self::Shared(source) => source.sample().map(|sample| sample.now),
        }
    }
}

pub(super) struct ClockUpdates {
    listener: Box<dyn ClockSubscription>,
    revision: u64,
}

impl ClockUpdates {
    pub(super) fn poll_changed(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), HostError>> {
        self.listener.poll_changed(cx, self.revision).map(|result| {
            let sample = result.map_err(HostError::Clock)?;
            self.revision = sample.revision;
            Ok(())
        })
    }
}
