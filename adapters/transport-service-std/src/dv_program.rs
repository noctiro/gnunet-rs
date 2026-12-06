//! Actual standard SERVICE DV assembly. All branded domains, Source, fixed
//! slots and plaintext loans live in this async caller scope, never inside a
//! self-referential owner or an implicitly spawned runtime task.
use crate::{
    Failure, Failures,
    dv_control::{Receipts, Service, Turn},
    dv_epoch::Bootstrap,
    dv_schedule::Scheduler,
    generation::Reservations,
    owner::{Owner, poll_native},
    sender::DvScope,
};
use gnunet_client_host::EndpointSource;
use gnunet_transport::PeerId;
use gnunet_transport_dv_bridge_host::{
    Actor, Bridge,
    session::{resources::Pools, transmit::Transmit},
};
use gnunet_transport_dv_crypto::Instance as CryptoInstance;
use gnunet_transport_dv_runtime_host as runtime;
use gnunet_transport_dv_store_host as store;
use gnunet_types::{Entropy, Error};
use std::{
    future::{Future, poll_fn},
    task::Poll,
    time::Duration,
};
use tokio::time::Instant;

mod drive;
mod retirement;

use drive::{Drive, Signal};
use retirement::{join_setup, join_unadopted};

/// The adopted source and its original native scope move together into retirement.
/// The identity, provider and buffer storage are still lent by the caller.
struct ActiveEpoch<'id, 'source, 'pils, 'slots, 'out, 'owner> {
    actor: Actor<'id, 'source, 'pils, 'slots, 'out>,
    bridge: Bridge<'id>,
    scheduler: Scheduler<'id, 'pils, 'owner>,
    transmit: Transmit<'id>,
    scope: DvScope<'owner>,
    drive: Drive,
    cleanup: Vec<Failure>,
}
/// Completed source supervision; no original native/crypto token escapes.
pub(crate) struct Outcome {
    pub(crate) result: Result<(), Failure>,
    pub(crate) allow_restart: bool,
}
/// This exact startup boundary preserves its original typed cause and source
/// chain; independent retirement/join failures remain in Epoch.cleanup.
#[derive(Debug)]
struct BridgeAdmissionFailure {
    original: Failure,
}
impl std::fmt::Display for BridgeAdmissionFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TRANSPORT DV bridge admission: {}", self.original)
    }
}
impl std::error::Error for BridgeAdmissionFailure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(self.original.as_ref())
    }
}
enum Exit {
    Rotate,
    Lost(Failure),
    Stop,
    Control(Failure),
    Fatal(Failure),
}
struct Epoch {
    exit: Exit,
    cleanup: Vec<Failure>,
    safe: bool,
}
fn stopped(cleanup: Vec<Failure>) -> Outcome {
    Outcome {
        result: if cleanup.is_empty() {
            Ok(())
        } else {
            Err(Box::new(Failures {
                original: None,
                cleanup,
            }))
        },
        allow_restart: false,
    }
}
fn failure(original: Failure, cleanup: Vec<Failure>, allow_restart: bool) -> Outcome {
    Outcome {
        result: Err(Box::new(Failures {
            original: Some(original),
            cleanup,
        })),
        allow_restart,
    }
}
/// Real same-process sources are rebuilt only after their original physical
/// work/provider joins settled. Read-only bootstrap retries are fresh sources;
/// old mutation/frame/range/nonce operations are never replayed.
pub(crate) async fn serve<'owner, E: Entropy, P: Entropy>(
    service: &mut Service<'_, '_, '_, '_>,
    owner: &mut Owner<'owner, E>,
    reservations: &mut Reservations,
    endpoint: &EndpointSource,
    entropy: &mut P,
) -> Outcome {
    let mut recent = Vec::new();
    if let Err(_error) = recent.try_reserve_exact(32) {
        return failure(Box::new(Error::Capacity), Vec::new(), false);
    }
    let mut failures = 0u32;
    loop {
        let mut notes = match Receipts::new(service.reports.clone()) {
            Ok(notes) => notes,
            Err(error) => return failure(Box::new(error), recent, false),
        };
        if service.stop_requested() {
            loop {
                let result = poll_fn(|cx| {
                    service.poll(cx, owner, reservations, &mut notes, &mut poll_native)
                })
                .await;
                while let Some(event) = notes.pop() {
                    notes.reports.observe(event);
                }
                match result {
                    Ok(Turn::Stop) => return stopped(recent),
                    Ok(Turn::Activity) => tokio::task::yield_now().await,
                    Err(error) => return failure(error, recent, owner.native_restart_requested()),
                }
            }
        }
        let epoch = epoch(service, owner, reservations, endpoint, entropy, &mut notes).await;
        while let Some(event) = notes.pop() {
            notes.reports.observe(event);
        }
        match epoch.exit {
            Exit::Stop => {
                recent.extend(epoch.cleanup);
                return stopped(recent);
            }
            Exit::Control(error) => {
                recent.extend(epoch.cleanup);
                return failure(
                    error,
                    recent,
                    epoch.safe && owner.native_restart_requested(),
                );
            }
            Exit::Fatal(error) => {
                recent.extend(epoch.cleanup);
                return failure(error, recent, false);
            }
            Exit::Rotate if epoch.safe && epoch.cleanup.is_empty() => {
                failures = 0;
                recent.clear();
                continue;
            }
            Exit::Rotate => {
                recent.extend(epoch.cleanup);
                return failure(Box::new(Error::OutcomeUnknown), recent, false);
            }
            Exit::Lost(error) if epoch.safe && epoch.cleanup.is_empty() => {
                service.reports.diagnostic(format_args!(
                    "TRANSPORT original DV source retired: {error}"
                ));
                if recent.len() == 32 {
                    return failure(error, recent, false);
                }
                recent.push(error);
                failures = failures.saturating_add(1);
            }
            Exit::Lost(error) => {
                recent.extend(epoch.cleanup);
                return failure(error, recent, false);
            }
        }
        if service.stop_requested() {
            continue;
        }
        let delay = Duration::from_millis(100u64.checked_shl(failures.min(8)).unwrap_or(25_600));
        let target = match Instant::now().checked_add(delay) {
            Some(target) => target,
            None => return failure(Box::new(Error::Overflow), recent, false),
        };
        let mut timer = std::pin::pin!(tokio::time::sleep_until(target));
        loop {
            let result = poll_fn(|cx| {
                let control = service.poll(cx, owner, reservations, &mut notes, &mut poll_native);
                if let Poll::Ready(Err(error)) = control {
                    return Poll::Ready(Err(error));
                }
                if matches!(control, Poll::Ready(Ok(Turn::Stop))) {
                    return Poll::Ready(Ok(true));
                }
                if timer.as_mut().poll(cx).is_ready() {
                    return Poll::Ready(Ok(false));
                }
                if control.is_ready() {
                    Poll::Ready(Ok(false))
                } else {
                    Poll::Pending
                }
            })
            .await;
            while let Some(event) = notes.pop() {
                notes.reports.observe(event);
            }
            match result {
                Err(error) => return failure(error, recent, owner.native_restart_requested()),
                Ok(true) => return stopped(recent),
                Ok(false) if Instant::now() >= target => break,
                Ok(false) => tokio::task::yield_now().await,
            }
        }
    }
}
async fn epoch<'owner, E: Entropy, P: Entropy>(
    service: &mut Service<'_, '_, '_, '_>,
    owner: &mut Owner<'owner, E>,
    reservations: &mut Reservations,
    endpoint: &EndpointSource,
    entropy: &mut P,
    notes: &mut Receipts<'owner>,
) -> Epoch {
    let mut cleanup = Vec::new();
    let runtime_id = runtime::Instance::new();
    let crypto_id = CryptoInstance::new();
    let route_id = gnunet_transport::dv::routes::Instance::new();
    let mut pils_id = gnunet_pils::client::Instance::new();
    // Qualification/open is an explicit synchronous OS startup boundary. It
    // occurs before this DV client's initial/source targets are minted; no
    // claim of forcibly canceling an OS open/fsync is made.
    let mut provider = match store::Provider::open(
        &service.settings.dv.store,
        store::Limits {
            records: service.settings.dv.records,
        },
    ) {
        Ok(provider) => Some(provider),
        Err(error) => {
            return Epoch {
                exit: Exit::Fatal(Box::new(error)),
                cleanup,
                safe: false,
            };
        }
    };
    let boot = endpoint
        .duplicate()
        .map_err(|error| Box::new(error) as Failure)
        .and_then(|endpoint| Bootstrap::new(&mut pils_id, endpoint, service.settings));
    let mut bootstrap = match boot {
        Ok(bootstrap) => bootstrap,
        Err(error) => {
            if let Some(provider) = &mut provider {
                let _clean =
                    join_unadopted(provider, service, owner, reservations, notes, &mut cleanup)
                        .await;
            }
            return Epoch {
                exit: Exit::Fatal(error),
                cleanup,
                safe: false,
            };
        }
    };
    let ready = loop {
        let mut actual = None;
        let result = poll_fn(|cx| {
            let control = service.poll(cx, owner, reservations, notes, &mut poll_native);
            if let Poll::Ready(Err(error)) = control {
                return Poll::Ready(Err((Exit::Control(error), false)));
            }
            if matches!(control, Poll::Ready(Ok(Turn::Stop))) {
                return Poll::Ready(Err((Exit::Stop, true)));
            }
            match bootstrap.poll(cx, owner) {
                Poll::Ready(Ok(ready)) => {
                    actual = Some(ready);
                    Poll::Ready(Ok(true))
                }
                Poll::Ready(Err(error)) => Poll::Ready(Err((Exit::Lost(error), true))),
                Poll::Pending => {
                    if control.is_ready() {
                        Poll::Ready(Ok(false))
                    } else {
                        Poll::Pending
                    }
                }
            }
        })
        .await;
        while let Some(event) = notes.pop() {
            notes.reports.observe(event);
        }
        match result {
            Ok(true) => match actual {
                Some(ready) => break ready,
                None => {
                    bootstrap.close();
                    if let Some(provider) = &mut provider {
                        let _clean = join_unadopted(
                            provider,
                            service,
                            owner,
                            reservations,
                            notes,
                            &mut cleanup,
                        )
                        .await;
                    }
                    return Epoch {
                        exit: Exit::Fatal(Box::new(Error::OutcomeUnknown)),
                        cleanup,
                        safe: false,
                    };
                }
            },
            Ok(false) => tokio::task::yield_now().await,
            Err((exit, safe)) => {
                bootstrap.close();
                let joined = match &mut provider {
                    Some(provider) => {
                        join_unadopted(provider, service, owner, reservations, notes, &mut cleanup)
                            .await
                    }
                    None => false,
                };
                return Epoch {
                    exit,
                    cleanup,
                    safe: safe && joined,
                };
            }
        }
    };
    let identity = ready.identity();
    let (mut client, scope, original) = ready.into_parts();
    if Instant::now() >= original.hard || owner.dv_scope().as_ref() != Some(&scope) {
        let _closed = client.close();
        let joined = match &mut provider {
            Some(provider) => {
                join_unadopted(provider, service, owner, reservations, notes, &mut cleanup).await
            }
            None => false,
        };
        return Epoch {
            exit: Exit::Rotate,
            cleanup,
            safe: joined,
        };
    }
    let times = match owner.dv_times(&scope) {
        Ok(times) => times,
        Err(error) => {
            let _closed = client.close();
            let joined = match &mut provider {
                Some(provider) => {
                    join_unadopted(provider, service, owner, reservations, notes, &mut cleanup)
                        .await
                }
                None => false,
            };
            return Epoch {
                exit: Exit::Control(Box::new(error)),
                cleanup,
                safe: joined,
            };
        }
    };
    let source = match crypto_id.source(
        PeerId(*identity.peer().as_bytes()),
        times.absolute().as_micros(),
        original.until.min(identity.expiration()).as_micros(),
    ) {
        Ok(source) => source,
        Err(error) => {
            let _closed = client.close();
            let joined = match &mut provider {
                Some(provider) => {
                    join_unadopted(provider, service, owner, reservations, notes, &mut cleanup)
                        .await
                }
                None => false,
            };
            return Epoch {
                exit: Exit::Fatal(Box::new(error)),
                cleanup,
                safe: joined,
            };
        }
    };
    // Source and all domains precede Pools. Actor only BORROWS these externally
    // stable slots/loans through this async scope; no self-reference or leak.
    let mut pools = match Pools::new(service.settings.dv.pools) {
        Ok(pools) => pools,
        Err(error) => {
            source.retire();
            let _closed = client.close();
            if let Some(provider) = &mut provider {
                let _joined =
                    join_unadopted(provider, service, owner, reservations, notes, &mut cleanup)
                        .await;
            }
            return Epoch {
                exit: Exit::Fatal(Box::new(error)),
                cleanup,
                safe: false,
            };
        }
    };
    let storage = match pools.storage() {
        Ok(storage) => storage,
        Err(error) => {
            source.retire();
            let _closed = client.close();
            if let Some(provider) = &mut provider {
                let _joined =
                    join_unadopted(provider, service, owner, reservations, notes, &mut cleanup)
                        .await;
            }
            return Epoch {
                exit: Exit::Fatal(Box::new(error)),
                cleanup,
                safe: false,
            };
        }
    };
    if Instant::now() >= original.hard {
        source.retire();
        let _closed = client.close();
        let joined = match &mut provider {
            Some(provider) => {
                join_unadopted(provider, service, owner, reservations, notes, &mut cleanup).await
            }
            None => false,
        };
        return Epoch {
            exit: Exit::Lost(Box::new(Error::Deadline)),
            cleanup,
            safe: joined,
        };
    }
    let mut limits = service.settings.dv.actor;
    let Some(remaining) = original
        .hard
        .checked_duration_since(Instant::now())
        .filter(|duration| !duration.is_zero())
    else {
        source.retire();
        let _closed = client.close();
        let joined = match &mut provider {
            Some(provider) => {
                join_unadopted(provider, service, owner, reservations, notes, &mut cleanup).await
            }
            None => false,
        };
        return Epoch {
            exit: Exit::Lost(Box::new(Error::Deadline)),
            cleanup,
            safe: joined,
        };
    };
    limits.source = remaining;
    limits.input = service.settings.pils.input;
    limits.retirement_grace = service.settings.pils.retire;
    let runtime = runtime::Runtime::adopt(
        &runtime_id,
        &source,
        &route_id,
        client,
        &mut provider,
        storage,
        limits,
    );
    let mut actor = match runtime {
        Ok(actor) => actor,
        Err(error) => {
            source.retire();
            if let Some(provider) = &mut provider {
                let _joined =
                    join_unadopted(provider, service, owner, reservations, notes, &mut cleanup)
                        .await;
            }
            return Epoch {
                exit: Exit::Fatal(Box::new(error)),
                cleanup,
                safe: false,
            };
        }
    };
    if let Err(error) = actor.restrict_source_hard(original.hard) {
        let clean = join_setup(
            &mut actor,
            service,
            owner,
            reservations,
            notes,
            &mut cleanup,
        )
        .await;
        return Epoch {
            exit: Exit::Lost(Box::new(error)),
            cleanup,
            safe: clean,
        };
    }
    let native_epoch = match owner.dv_native_epoch() {
        Ok(epoch) => epoch,
        Err(error) => {
            let _clean = join_setup(
                &mut actor,
                service,
                owner,
                reservations,
                notes,
                &mut cleanup,
            )
            .await;
            return Epoch {
                exit: Exit::Fatal(Box::new(error)),
                cleanup,
                safe: false,
            };
        }
    };
    let adopted = owner
        .dv_server(&scope)
        .map_err(|error| Box::new(error) as Failure)
        .and_then(|server| {
            Bridge::adopt_at(server, &actor, service.settings.dv.bridge, native_epoch)
                .map_err(|error| Box::new(error) as Failure)
        })
        .map_err(|original| Box::new(BridgeAdmissionFailure { original }) as Failure);
    let mut bridge = match adopted {
        Ok(bridge) => bridge,
        Err(error) => {
            let _clean = join_setup(
                &mut actor,
                service,
                owner,
                reservations,
                notes,
                &mut cleanup,
            )
            .await;
            return Epoch {
                exit: Exit::Fatal(error),
                cleanup,
                safe: false,
            };
        }
    };
    let scheduler = Scheduler::new(
        &actor,
        scope.clone(),
        owner.dv_clock(),
        service.settings.dv.scheduler,
    );
    let scheduler = match scheduler {
        Ok(scheduler) => scheduler,
        Err(error) => {
            match owner.dv_server(&scope) {
                Ok(server) => {
                    if let Err(error) = bridge.begin_close(server, &mut actor) {
                        cleanup.push(Box::new(error));
                    }
                }
                Err(error) => cleanup.push(Box::new(error)),
            }
            let _clean = join_setup(
                &mut actor,
                service,
                owner,
                reservations,
                notes,
                &mut cleanup,
            )
            .await;
            if let Ok(server) = owner.dv_server(&scope)
                && let Err(error) = bridge.close(server, &actor)
            {
                cleanup.push(Box::new(error));
            }
            return Epoch {
                exit: Exit::Fatal(error),
                cleanup,
                safe: false,
            };
        }
    };
    let mut active = ActiveEpoch {
        actor,
        bridge,
        scheduler,
        transmit: Transmit::new(),
        scope,
        drive: Drive::new(service.settings.dv.quantum, service.reports.clone()),
        cleanup,
    };
    let exit = loop {
        let result =
            poll_fn(|cx| active.poll(cx, service, owner, reservations, entropy, notes)).await;
        match result {
            Ok(Signal::Activity) => tokio::task::yield_now().await,
            Ok(Signal::Stop) => break Exit::Stop,
            Ok(Signal::Rebuild) => break Exit::Rotate,
            Err(error) => {
                break if owner.is_stopped() {
                    Exit::Control(error)
                } else {
                    Exit::Lost(error)
                };
            }
        }
    };
    let (cleanup, safe) = active.retire(service, owner, reservations, notes).await;
    Epoch {
        exit,
        cleanup,
        safe,
    }
}
