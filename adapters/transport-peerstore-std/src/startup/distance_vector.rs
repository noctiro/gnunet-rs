//! One independently branded DV session on the embedded TRANSPORT server.

use super::control::{Drive, Failure, Signal, plain};
use crate::Runtime;
use gnunet_client_host::EndpointSource;
use gnunet_config::Configuration;
use gnunet_transport::{PeerId, dv::routes};
use gnunet_transport_dv_bridge_host::session::{
    bootstrap::{self, Bootstrap},
    resources::Pools,
    settings::{Policy, Timing},
};
use gnunet_transport_dv_crypto as crypto;
use gnunet_transport_dv_runtime_host as actor;
use gnunet_transport_dv_store_host as store;
use gnunet_types::{AbsoluteTime, Error};
use std::{
    future::{Future, poll_fn},
    path::Path,
    task::Poll,
    time::Duration,
};
use tokio::time::Instant;

mod active;
mod retirement;

pub(super) struct Settings {
    session: Policy,
    timing: Timing,
}

impl Settings {
    pub(super) fn read(config: &Configuration, journal: &Path) -> Result<Self, Failure> {
        let timing = Timing::read(config)?;
        let session = Policy::read_with_default(
            config,
            journal,
            journal.with_file_name("transport-rust-dv"),
            timing.operation,
        )?;
        Ok(Self { session, timing })
    }
}

enum Exit {
    Rotate,
    Retry(Failure),
    Stop,
}

/// Rebuild after actual DV retirement. The outer deployment and its listeners
/// stay alive, as do direct links whose authenticated identity did not change.
pub(super) async fn serve<'id>(
    runtime: &mut Runtime<'id>,
    control: &mut impl Drive<'id>,
    endpoint: &EndpointSource,
    settings: &Settings,
) -> Result<(), Failure> {
    loop {
        match epoch(runtime, control, endpoint, settings).await? {
            Exit::Stop => return Ok(()),
            Exit::Rotate => tokio::task::yield_now().await,
            Exit::Retry(original) => {
                active::diagnostic(format_args!("original source retired: {original}"));
                if matches!(
                    wait_retry(runtime, control, settings.timing.retirement).await?,
                    Exit::Stop
                ) {
                    return Ok(());
                }
            }
        }
    }
}

async fn epoch<'id>(
    runtime: &mut Runtime<'id>,
    control: &mut impl Drive<'id>,
    endpoint: &EndpointSource,
    settings: &Settings,
) -> Result<Exit, Failure> {
    let mut pils_id = gnunet_pils::client::Instance::new();
    let policy = runtime.dv_bootstrap_policy(settings.timing);
    let mut bootstrap = Bootstrap::new(&mut pils_id, endpoint.duplicate()?, policy)?;
    let ready = loop {
        let result = poll_fn(|cx| {
            let control = control.poll(cx, runtime, &mut plain);
            match control {
                Poll::Ready(Ok(Signal::Stop | Signal::Drained)) => return Poll::Ready(Ok(None)),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                _ => {}
            }
            match bootstrap.poll(cx, |identity, clock, now| {
                runtime
                    .dv_candidate(
                        PeerId(*identity.peer().as_bytes()),
                        clock,
                        AbsoluteTime::from_micros(now),
                    )
                    .map_err(Failure::from)
            }) {
                Poll::Ready(ready) => Poll::Ready(ready.map(|ready| Some(Some(ready)))),
                Poll::Pending if control.is_ready() => Poll::Ready(Ok(Some(None))),
                Poll::Pending => Poll::Pending,
            }
        })
        .await;
        match result {
            Ok(Some(Some(ready))) => break ready,
            Ok(Some(None)) => tokio::task::yield_now().await,
            Ok(None) => {
                bootstrap.close();
                return Ok(Exit::Stop);
            }
            Err(error) => {
                bootstrap.close();
                if !bootstrap::is_source_loss(error.as_ref()) {
                    return Err(error);
                }
                return Ok(Exit::Retry(error));
            }
        }
    };
    let identity = ready.identity();
    let (mut client, owner, budget) = ready.into_parts();
    let runtime_id = actor::Instance::new();
    let crypto_id = crypto::Instance::new();
    let routes_id = routes::Instance::new();
    let source = crypto_id.source(
        PeerId(*identity.peer().as_bytes()),
        runtime.dv_times()?.absolute().as_micros(),
        budget.until.min(identity.expiration()).as_micros(),
    )?;
    let mut pools = Pools::new(settings.session.pools)?;
    let storage = pools.storage()?;
    let mut provider = Some(store::Provider::open(
        &settings.session.store,
        store::Limits {
            records: settings.session.records,
        },
    )?);
    let mut limits = settings.session.actor;
    let Some(remaining) = budget
        .hard
        .checked_duration_since(Instant::now())
        .filter(|remaining| !remaining.is_zero())
    else {
        let _original = client.close();
        if let Some(provider) = &mut provider {
            retirement::join_provider(provider).await?;
        }
        return Ok(Exit::Retry(Error::Deadline.into()));
    };
    limits.source = remaining;
    limits.input = settings.timing.input;
    limits.retirement_grace = settings.timing.retirement;
    let mut actor = match actor::Runtime::adopt(
        &runtime_id,
        &source,
        &routes_id,
        client,
        &mut provider,
        storage,
        limits,
    ) {
        Ok(actor) => actor,
        Err(original) => {
            let cleanup = match &mut provider {
                Some(provider) => retirement::join_provider(provider).await,
                None => Ok(()),
            };
            return finish(Err(original.into()), cleanup);
        }
    };
    if let Err(original) = actor.restrict_source_hard(budget.hard) {
        return finish(
            Ok(Exit::Retry(original.into())),
            retirement::join_actor(&mut actor).await,
        );
    }
    let mut bridge = match runtime.dv_attach(owner, &actor, settings.session.bridge) {
        Ok(bridge) => bridge,
        Err(original) => {
            return finish(
                Err(original.into()),
                retirement::join_actor(&mut actor).await,
            );
        }
    };
    let mut tasks = Default::default();
    let exit = match active::Session::new(&actor, &bridge, owner, &settings.session) {
        Ok(mut session) => {
            let result = poll_fn(|cx| {
                session.poll(cx, runtime, control, &mut bridge, &mut actor, &mut tasks)
            })
            .await;
            let cleanup = session.close(&mut actor);
            finish(result, cleanup)
        }
        Err(error) => Err(error),
    };
    let continuing = matches!(&exit, Ok(Exit::Rotate | Exit::Retry(_))).then_some(control);
    let cleanup = retirement::retire(
        runtime,
        continuing,
        &mut actor,
        &mut bridge,
        &mut tasks,
        settings.timing.retirement,
    )
    .await;
    match cleanup {
        Ok(retirement::Completion::HostStopped) => Ok(Exit::Stop),
        other => finish(exit, other.map(|_| ())),
    }
}

async fn wait_retry<'id>(
    runtime: &mut Runtime<'id>,
    control: &mut impl Drive<'id>,
    delay: Duration,
) -> Result<Exit, Failure> {
    let at = Instant::now().checked_add(delay).ok_or(Error::Overflow)?;
    let mut retry = std::pin::pin!(tokio::time::sleep_until(at));
    loop {
        let result = poll_fn(|cx| match control.poll(cx, runtime, &mut plain) {
            Poll::Ready(Ok(Signal::Stop | Signal::Drained)) => Poll::Ready(Ok(Some(Exit::Stop))),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            original => {
                if retry.as_mut().poll(cx).is_ready() {
                    Poll::Ready(Ok(Some(Exit::Rotate)))
                } else if original.is_ready() {
                    Poll::Ready(Ok(None))
                } else {
                    Poll::Pending
                }
            }
        })
        .await?;
        if let Some(exit) = result {
            return Ok(exit);
        }
        tokio::task::yield_now().await;
    }
}

#[derive(Debug)]
struct CleanupFailure {
    original: Failure,
    cleanup: Failure,
}

impl std::fmt::Display for CleanupFailure {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(out, "{}; DV cleanup: {}", self.original, self.cleanup)
    }
}

impl std::error::Error for CleanupFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.original.as_ref())
    }
}

fn finish(original: Result<Exit, Failure>, cleanup: Result<(), Failure>) -> Result<Exit, Failure> {
    match (original, cleanup) {
        (result, Ok(())) => result,
        (Ok(Exit::Retry(original)) | Err(original), Err(cleanup)) => {
            Err(Box::new(CleanupFailure { original, cleanup }))
        }
        (Ok(_), Err(cleanup)) => Err(cleanup),
    }
}
