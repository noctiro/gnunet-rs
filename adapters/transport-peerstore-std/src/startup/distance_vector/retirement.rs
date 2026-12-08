//! Settle the bridge's original native, actor and durable owners.

use super::{Drive, Signal, plain};
use crate::{Error, Runtime};
use gnunet_transport::dv_bridge::Source;
use gnunet_transport_dv_bridge_host::{Actor, Bridge, session::tasks::Tasks};
use gnunet_transport_dv_store_host::{Provider, Shutdown};
use gnunet_types::Error as Fault;
use std::{
    error::Error as StdError,
    fmt,
    future::{Future, poll_fn},
    io,
    task::Poll,
    time::Duration,
};
use tokio::time::Instant;

type Failure = Box<dyn StdError>;

#[derive(Debug)]
struct Failures {
    original: Failure,
    cleanup: Vec<Failure>,
}

impl fmt::Display for Failures {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "{}", self.original)?;
        for error in &self.cleanup {
            write!(out, "; DV cleanup: {error}")?;
        }
        Ok(())
    }
}

impl StdError for Failures {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        Some(self.original.as_ref())
    }
}

#[derive(Default)]
struct Errors(Option<Failures>);

impl Errors {
    fn add(&mut self, error: impl Into<Failure>) {
        let error = error.into();
        match &mut self.0 {
            Some(failures) => failures.cleanup.push(error),
            None => {
                self.0 = Some(Failures {
                    original: error,
                    cleanup: Vec::new(),
                });
            }
        }
    }

    fn record(&mut self, result: Result<(), impl Into<Failure>>) {
        if let Err(error) = result {
            self.add(error);
        }
    }

    fn record_store(&mut self, report: Shutdown) {
        if let Some(error) = report.original {
            self.add(error);
        }
        if let Some(error) = report.validation {
            self.add(error);
        }
        match report.worker {
            Ok(stopped) => {
                if let Some(error) = stopped.failure {
                    self.add(error);
                }
            }
            Err(error) => self.add(error),
        }
    }

    fn finish(self) -> Result<(), Failure> {
        match self.0 {
            None => Ok(()),
            Some(failures) if failures.cleanup.is_empty() => Err(failures.original),
            Some(failures) => Err(Box::new(failures)),
        }
    }
}

/// Join an adopted provider even if its bridge could not attach.
pub(super) async fn join_actor(actor: &mut Actor<'_, '_, '_, '_, '_>) -> Result<(), Failure> {
    let mut errors = Errors::default();
    errors.record_store(actor.shutdown(|_| {}).await);
    if let Some(error) = actor.take_cleanup_error() {
        errors.add(error);
    }
    errors.finish()
}

/// Join storage started for an actor that did not adopt it.
pub(super) async fn join_provider(provider: &mut Provider<'_>) -> Result<(), Failure> {
    let mut errors = Errors::default();
    errors.record_store(provider.shutdown(|_| {}).await);
    errors.finish()
}

pub(super) enum Completion {
    Settled,
    HostStopped,
}

async fn join_with_host<'owner>(
    actor: &mut Actor<'_, '_, '_, '_, '_>,
    runtime: &mut Runtime<'owner>,
    control: &mut impl Drive<'owner>,
    errors: &mut Errors,
) -> Completion {
    let mut joining = std::pin::pin!(join_actor(actor));
    let mut drive_host = true;
    let mut completion = Completion::Settled;
    poll_fn(|cx| {
        // The host's own PILS identity may also have changed. Its original
        // server must wait for detach before reconciliation can progress.
        let mut again = false;
        if drive_host && !runtime.dv_rotation_pending() {
            match control.poll(cx, runtime, &mut plain) {
                Poll::Ready(Ok(Signal::Stop | Signal::Drained)) => {
                    completion = Completion::HostStopped;
                    drive_host = false;
                }
                Poll::Ready(Err(error)) => {
                    errors.add(error);
                    drive_host = false;
                }
                Poll::Ready(Ok(_)) => again = true,
                Poll::Pending => {}
            }
        }
        match joining.as_mut().poll(cx) {
            Poll::Ready(result) => {
                errors.record(result);
                Poll::Ready(())
            }
            Poll::Pending => {
                if again {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            }
        }
    })
    .await;
    completion
}

async fn drain_native<'id>(
    runtime: &mut Runtime<'_>,
    actor: &mut Actor<'id, '_, '_, '_, '_>,
    bridge: &mut Bridge<'id>,
    tasks: &mut Tasks,
    source: &Source,
    hard: Instant,
) -> Result<(), Failure> {
    let mut timeout = std::pin::pin!(tokio::time::sleep_until(hard));
    loop {
        let done = poll_fn(|cx| {
            if Instant::now() >= hard || timeout.as_mut().poll(cx).is_ready() {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "original TRANSPORT DV native retirement deadline",
                )
                .into()));
            }
            let (changed, settled) = runtime.with_dv_retirement(source, |server| {
                let changed = tasks
                    .drain(bridge, actor, server)
                    .map_err(Error::DistanceVector)?;
                let settled = actor.input_tokens().next().is_none()
                    && actor.output_tokens().next().is_none()
                    && bridge.native_outputs_pending() == 0
                    && bridge.pending_flow_control() == 0
                    && server.dv_source_debts(source) == 0;
                Ok((changed, settled))
            })?;
            if let Poll::Ready(result) = runtime.poll_dv_retirement(cx, source, hard) {
                result?;
            }
            // The original 1203 is now owned by IPC; unrelated queued output
            // cannot keep this source alive. Its actual cursor stays on the MQ.
            if settled || changed {
                Poll::Ready(Ok::<_, Failure>(settled))
            } else {
                Poll::Pending
            }
        })
        .await?;
        if done {
            return Ok(());
        }
        tokio::task::yield_now().await;
    }
}

/// Retire after the scheduler and transmit lane have stopped admitting work.
/// The native grace bounds only sockets. The original disk worker is joined
/// explicitly even when a filesystem call outlives that grace.
pub(super) async fn retire<'id, 'owner>(
    runtime: &mut Runtime<'owner>,
    control: Option<&mut impl Drive<'owner>>,
    actor: &mut Actor<'id, '_, '_, '_, '_>,
    bridge: &mut Bridge<'id>,
    tasks: &mut Tasks,
    grace: Duration,
) -> Result<Completion, Failure> {
    let source = bridge.source().clone();
    let hard = Instant::now().checked_add(grace);
    let mut errors = Errors::default();
    let started = runtime.with_dv_retirement(&source, |server| {
        bridge
            .begin_close(server, actor)
            .map_err(Error::DistanceVector)
    });
    let native = match (started, hard) {
        (Err(error), _) => Err(error.into()),
        (Ok(()), None) => Err(Fault::Overflow.into()),
        (Ok(()), Some(hard)) => drain_native(runtime, actor, bridge, tasks, &source, hard).await,
    };
    let completion = match (native, control) {
        (Ok(()), Some(control)) => join_with_host(actor, runtime, control, &mut errors).await,
        (native, _) => {
            errors.record(native);
            errors.record(join_actor(actor).await);
            Completion::Settled
        }
    };
    // Finish the original debts that can settle after the worker returns.
    // Native retirement already targets their own streams and leases.
    loop {
        match runtime.with_dv_retirement(&source, |server| {
            tasks
                .drain(bridge, actor, server)
                .map_err(Error::DistanceVector)
        }) {
            Ok(true) => tokio::task::yield_now().await,
            Ok(false) => break,
            Err(error) => {
                errors.add(error);
                break;
            }
        }
    }
    let detached = match hard {
        Some(hard) => tokio::time::timeout_at(
            hard,
            poll_fn(|cx| runtime.poll_dv_detach(cx, &source, bridge, actor, hard)),
        )
        .await
        .map_err(|_| Error::Protocol(Fault::Deadline))
        .flatten(),
        None => runtime.with_dv_retirement(&source, |server| {
            bridge.close(server, actor).map_err(Error::DistanceVector)
        }),
    };
    errors.record(detached);
    errors.finish().map(|()| completion)
}
