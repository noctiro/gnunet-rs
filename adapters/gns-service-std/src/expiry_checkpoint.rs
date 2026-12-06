//! Bound checkpoint I/O to one worker and one immutable resolver cut.

use gnunet_gns::{Instance, Limits, Resolver};
use gnunet_snapshot_host::{
    backend::{Body, Failure, Limits as StoreLimits, Loaded, Namespace, Store},
    worker::{Job, Worker},
};
use gnunet_types::Error;
use std::{
    fmt,
    future::Future,
    io,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::Sleep;

#[cfg(test)]
mod tests;

const NAMESPACE: Namespace = Namespace::GnsResolutionExpiry;
const COALESCE: Duration = Duration::from_millis(50);

/// Original error from opening, restoring or advancing a GNS expiry checkpoint.
#[derive(Debug)]
pub struct ExpiryCheckpointError(Cause);

#[derive(Debug)]
enum Cause {
    State(Error),
    Io(io::Error),
    Store(Arc<Failure>),
}

impl fmt::Display for ExpiryCheckpointError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "GNS expiry checkpoint: ")?;
        match &self.0 {
            Cause::State(error) => fmt::Display::fmt(error, f),
            Cause::Io(error) => fmt::Display::fmt(error, f),
            Cause::Store(error) => fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for ExpiryCheckpointError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(match &self.0 {
            Cause::State(error) => error,
            Cause::Io(error) => error,
            Cause::Store(error) => error.as_ref(),
        })
    }
}

impl From<Error> for ExpiryCheckpointError {
    fn from(error: Error) -> Self {
        Self(Cause::State(error))
    }
}

pub(crate) struct Checkpoint {
    worker: Worker,
    generation: u64,
    confirmed: u64,
    failed: bool,
    phase: Phase,
}

pub(crate) enum Location<P> {
    Direct(P),
    Managed { root: P, directory: P },
}

impl Location<&Path> {
    fn into_owned(self) -> Location<PathBuf> {
        match self {
            Self::Direct(directory) => Location::Direct(directory.to_path_buf()),
            Self::Managed { root, directory } => Location::Managed {
                root: root.to_path_buf(),
                directory: directory.to_path_buf(),
            },
        }
    }
}

pub(crate) enum Eligibility {
    Committed,
    Pending,
    Failed,
}

impl Eligibility {
    pub(crate) fn of(checkpoint: Option<&Checkpoint>, revision: u64) -> Self {
        checkpoint.map_or(Self::Committed, |checkpoint| {
            checkpoint.eligibility(revision)
        })
    }
}

/// A committed prefix is runnable. With no writer or a failed writer, every
/// waiter can run and check its individual eligibility.
#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum WakeCutoff {
    Through(u64),
    All,
}

impl WakeCutoff {
    pub(crate) fn of(checkpoint: Option<&Checkpoint>) -> Self {
        match checkpoint {
            Some(checkpoint) if !checkpoint.failed => Self::Through(checkpoint.confirmed),
            _ => Self::All,
        }
    }

    pub(crate) fn includes(self, revision: u64) -> bool {
        match self {
            Self::Through(confirmed) => revision <= confirmed,
            Self::All => true,
        }
    }
}

enum Phase {
    Idle,
    Coalescing(Pin<Box<Sleep>>),
    Writing {
        job: Job,
        generation: u64,
        revision: u64,
    },
    Draining,
    Joining,
    Stopped,
}

/// The opened store and its recovered cut, before the reactor
/// creates its resolver instance or starts the commit worker.
pub(crate) struct Recovery {
    limits: Limits,
    store: Store,
    recovered: Loaded,
}

impl Recovery {
    pub(crate) fn prepare(
        limits: Limits,
        location: Location<impl AsRef<Path>>,
    ) -> Result<Self, ExpiryCheckpointError> {
        let limit = Resolver::expiry_checkpoint_byte_limit(limits)?;
        let store_limits = StoreLimits { body_bytes: limit };
        let (store, recovered) = match location {
            Location::Direct(directory) => Store::open_durable(NAMESPACE, directory, store_limits),
            Location::Managed { root, directory } => Store::open_durable_with_provisioning(
                NAMESPACE,
                root.as_ref(),
                directory.as_ref(),
                store_limits,
            ),
        }
        .map_err(|error| ExpiryCheckpointError(Cause::Store(Arc::new(error))))?;
        Ok(Self {
            limits,
            store,
            recovered,
        })
    }

    pub(crate) async fn prepare_hosted(
        limits: Limits,
        location: Location<&Path>,
    ) -> Result<Self, ExpiryCheckpointError> {
        let location = location.into_owned();
        tokio::task::spawn_blocking(move || Self::prepare(limits, location))
            .await
            .map_err(|error| ExpiryCheckpointError(Cause::Io(io::Error::other(error))))?
    }

    pub(crate) const fn limits(&self) -> Limits {
        self.limits
    }

    pub(crate) fn restore(
        self,
        instance: &mut Instance,
    ) -> Result<(Resolver<'_>, Checkpoint), ExpiryCheckpointError> {
        let Self {
            limits,
            store,
            recovered,
        } = self;
        let generation = recovered.generation();
        let body = recovered.into_body();
        let resolver = Resolver::with_expiry_checkpoint(
            instance,
            limits,
            (generation != 0).then_some(body.as_slice()),
        )?;
        let worker =
            Worker::start(store).map_err(|error| ExpiryCheckpointError(Cause::Io(error)))?;
        Ok((
            resolver,
            Checkpoint {
                worker,
                generation,
                confirmed: 0,
                failed: false,
                phase: Phase::Idle,
            },
        ))
    }
}

impl Checkpoint {
    #[cfg(test)]
    pub(crate) fn open<'a>(
        instance: &'a mut Instance,
        limits: Limits,
        location: Location<impl AsRef<Path>>,
    ) -> Result<(Resolver<'a>, Self), ExpiryCheckpointError> {
        Recovery::prepare(limits, location)?.restore(instance)
    }

    pub(crate) fn stopped(&self) -> bool {
        matches!(self.phase, Phase::Stopped)
    }

    pub(crate) fn eligibility(&self, revision: u64) -> Eligibility {
        if revision <= self.confirmed {
            Eligibility::Committed
        } else if self.failed {
            Eligibility::Failed
        } else {
            Eligibility::Pending
        }
    }

    fn stop(&mut self) {
        self.worker.request_stop();
        self.phase = Phase::Draining;
    }

    fn submit(&mut self, resolver: &mut Resolver<'_>) -> Result<(), ExpiryCheckpointError> {
        let generation = self.generation.checked_add(1).ok_or(Error::Overflow)?;
        let revision = resolver.expiry_revision();
        let bytes = resolver.take_expiry_checkpoint()?.ok_or(Error::NotReady)?;
        let body = Body::encoded(bytes.len(), move |out| out.write_all(&bytes));
        let job = self
            .worker
            .submit(self.generation, body)
            .map_err(|(error, _)| error)?;
        self.phase = Phase::Writing {
            job,
            generation,
            revision,
        };
        Ok(())
    }

    pub(crate) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        resolver: &mut Resolver<'_>,
        closing: bool,
    ) -> Result<(), ExpiryCheckpointError> {
        let result = self.advance(cx, resolver, closing);
        if result.is_err() {
            self.failed = true;
            if !self.stopped() {
                self.stop();
                cx.waker().wake_by_ref();
            }
        }
        result
    }

    fn advance(
        &mut self,
        cx: &mut Context<'_>,
        resolver: &mut Resolver<'_>,
        closing: bool,
    ) -> Result<(), ExpiryCheckpointError> {
        loop {
            match &mut self.phase {
                Phase::Idle if !resolver.expiry_checkpoint_pending() => {
                    if !closing {
                        return Ok(());
                    }
                    self.stop();
                }
                Phase::Idle if !closing => {
                    self.phase = Phase::Coalescing(Box::pin(tokio::time::sleep(COALESCE)));
                }
                Phase::Coalescing(timer) => {
                    if !closing && timer.as_mut().poll(cx).is_pending() {
                        return Ok(());
                    }
                    self.submit(resolver)?;
                }
                Phase::Idle => self.submit(resolver)?,
                Phase::Writing {
                    job,
                    generation,
                    revision,
                } => match self.worker.poll(cx) {
                    Poll::Pending => return Ok(()),
                    Poll::Ready(result) => {
                        let completion = result?.ok_or(Error::OutcomeUnknown)?;
                        let (completed_job, result) = completion.into_parts();
                        if &completed_job != job {
                            return Err(Error::Stale.into());
                        }
                        let committed =
                            result.map_err(|error| ExpiryCheckpointError(Cause::Store(error)))?;
                        if committed.namespace() != NAMESPACE
                            || committed.generation() != *generation
                        {
                            return Err(Error::Stale.into());
                        }
                        resolver.acknowledge_expiry_checkpoint(*revision)?;
                        self.generation = *generation;
                        self.confirmed = *revision;
                        self.phase = Phase::Idle;
                    }
                },
                Phase::Draining => match self.worker.poll(cx) {
                    Poll::Pending => return Ok(()),
                    Poll::Ready(result) => {
                        if result?.is_none() {
                            self.phase = Phase::Joining;
                        }
                    }
                },
                Phase::Joining => match self.worker.poll_join(cx) {
                    Poll::Pending => return Ok(()),
                    Poll::Ready(result) => {
                        self.phase = Phase::Stopped;
                        result?;
                    }
                },
                Phase::Stopped => return Ok(()),
            }
        }
    }
}
