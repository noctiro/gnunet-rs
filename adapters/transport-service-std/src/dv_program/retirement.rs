//! Provider joins and retirement through the source's original native and durable owners.
use super::{ActiveEpoch, drive::Drive};
use crate::{
    Failure,
    dv_control::{Receipts, Service, Turn},
    generation::{Reservations, retirement},
    owner::{Owner, poll_native},
};
use gnunet_transport_dv_bridge_host::Actor;
use gnunet_transport_dv_store_host as store;
use gnunet_types::{Entropy, Error};
use std::{
    future::{Future, poll_fn},
    task::{Context, Poll},
};
use tokio::time::Instant;

fn observe_store(reports: &crate::foreground::Reports, event: store::Event<'_>) {
    // The actual provider already owns/applies its original receipt. Reporting
    // a returned event does not convert canceled/Unknown work into committed.
    reports.diagnostic(format_args!(
        "TRANSPORT DV original provider event: {event:?}"
    ));
}
fn report_shutdown(report: store::Shutdown, cleanup: &mut Vec<Failure>) -> bool {
    let mut clean = true;
    if let Some(error) = report.validation {
        cleanup.push(Box::new(error));
        clean = false;
    }
    match report.worker {
        Err(error) => {
            cleanup.push(Box::new(error));
            clean = false;
        }
        Ok(stopped) => {
            if let Some(error) = stopped.failure {
                cleanup.push(Box::new(error));
                clean = false;
            }
        }
    }
    if let Some(error) = report.original {
        cleanup.push(Box::new(error));
        clean = false;
    }
    clean
}

/// Join a provider that never entered a runtime.
pub(super) async fn join_unadopted<'id, 'owner, E: Entropy>(
    provider: &mut store::Provider<'id>,
    service: &mut Service<'_, '_, '_, '_>,
    owner: &mut Owner<'owner, E>,
    reservations: &mut Reservations,
    notes: &mut Receipts<'owner>,
    cleanup: &mut Vec<Failure>,
) -> bool {
    provider.request_stop();
    let reports = service.reports.clone();
    let shutdown = provider.shutdown(|event| observe_store(&reports, event));
    join_before_adoption(shutdown, service, owner, reservations, notes, cleanup).await
}

/// Join the runtime's provider before the source admits any DV work.
pub(super) async fn join_setup<'owner, E: Entropy>(
    actor: &mut Actor<'_, '_, '_, '_, '_>,
    service: &mut Service<'_, '_, '_, '_>,
    owner: &mut Owner<'owner, E>,
    reservations: &mut Reservations,
    notes: &mut Receipts<'owner>,
    cleanup: &mut Vec<Failure>,
) -> bool {
    actor.close();
    let reports = service.reports.clone();
    let shutdown = actor.shutdown(|event| observe_store(&reports, event));
    join_before_adoption(shutdown, service, owner, reservations, notes, cleanup).await
}

async fn join_before_adoption<'owner, E: Entropy>(
    shutdown: impl Future<Output = store::Shutdown>,
    service: &mut Service<'_, '_, '_, '_>,
    owner: &mut Owner<'owner, E>,
    reservations: &mut Reservations,
    notes: &mut Receipts<'owner>,
    cleanup: &mut Vec<Failure>,
) -> bool {
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        let turn = poll_fn(|cx| {
            // A socket or Resolver failure cannot replace the provider's result.
            if let Poll::Ready(report) = shutdown.as_mut().poll(cx) {
                return Poll::Ready(Ok(Some(report)));
            }
            let control = poll_control(cx, service, owner, reservations, notes, cleanup);
            while let Some(event) = notes.pop() {
                notes.reports.observe(event);
            }
            control.map_ok(|()| None)
        })
        .await;
        match turn {
            Ok(Some(report)) => return report_shutdown(report, cleanup),
            Ok(None) => tokio::task::yield_now().await,
            Err(error) => {
                cleanup.push(error);
                cleanup.extend(owner.stop(&mut |event| notes.observe(event)));
            }
        }
    }
}

fn poll_control<'owner, E: Entropy>(
    cx: &mut Context<'_>,
    service: &mut Service<'_, '_, '_, '_>,
    owner: &mut Owner<'owner, E>,
    reservations: &mut Reservations,
    notes: &mut Receipts<'owner>,
    cleanup: &mut Vec<Failure>,
) -> Poll<Result<(), Failure>> {
    if owner.is_stopped() {
        return service.poll_cleanup(cx);
    }
    if let Turn::Stop =
        std::task::ready!(service.poll(cx, owner, reservations, notes, &mut poll_native))?
    {
        cleanup.extend(owner.stop(&mut |event| notes.observe(event)));
    }
    Poll::Ready(Ok(()))
}

/// The stopped Owner gives up its original reservation drain at most once.
#[expect(
    clippy::large_enum_variant,
    reason = "One drain per retiring source; keep it inline so shutdown needs no allocation to take ownership"
)]
enum StoppedReservation<'owner> {
    AwaitingStop,
    Draining(retirement::Drain<'owner>),
    Finished,
}

impl<'owner> StoppedReservation<'owner> {
    fn poll<E: Entropy>(
        &mut self,
        cx: &mut Context<'_>,
        owner: &mut Owner<'owner, E>,
        reservations: &mut Reservations,
        notes: &mut Receipts<'owner>,
        cleanup: &mut Vec<Failure>,
    ) -> Poll<()> {
        if !owner.is_stopped() {
            return Poll::Pending;
        }
        if matches!(self, Self::AwaitingStop) {
            *self = match owner.take_reservation_drain() {
                Ok(Some(drain)) => Self::Draining(drain),
                Ok(None) => Self::Finished,
                Err(error) => {
                    cleanup.push(Box::new(error));
                    Self::Finished
                }
            };
        }
        let Self::Draining(original) = self else {
            return Poll::Pending;
        };
        let outcome = match original.poll(cx, reservations) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(outcome) => outcome,
        };
        *self = Self::Finished;
        match outcome {
            Ok(outcome) => {
                match &outcome {
                    retirement::ReservationOutcome::Failed { error, .. } => {
                        cleanup.push(error.boxed());
                    }
                    retirement::ReservationOutcome::Mismatched { .. } => {
                        cleanup.push(Box::new(Error::Stale));
                    }
                    _ => {}
                }
                notes.observe(crate::owner::Event::ReservationRetired(outcome));
            }
            Err(error) => cleanup.push(Box::new(error)),
        }
        Poll::Ready(())
    }

    fn finished(&self) -> bool {
        matches!(self, Self::Finished)
    }
}

#[derive(Debug)]
struct Unsettled {
    inputs: usize,
    outputs: usize,
    native: usize,
    flow: usize,
    range: Option<crate::generation::Request>,
}
impl std::fmt::Display for Unsettled {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "original DV retirement incomplete: input={} output={} native={} flow={} range={:?}",
            self.inputs, self.outputs, self.native, self.flow, self.range
        )
    }
}
impl std::error::Error for Unsettled {}
impl<'owner> ActiveEpoch<'_, '_, '_, '_, '_, 'owner> {
    pub(super) async fn retire<E: Entropy>(
        self,
        service: &mut Service<'_, '_, '_, '_>,
        owner: &mut Owner<'owner, E>,
        reservations: &mut Reservations,
        notes: &mut Receipts<'owner>,
    ) -> (Vec<Failure>, bool) {
        let Self {
            mut actor,
            mut bridge,
            mut scheduler,
            mut transmit,
            scope,
            mut drive,
            mut cleanup,
        } = self;
        let (actor, bridge, scheduler, scope) = (&mut actor, &mut bridge, &mut scheduler, &scope);
        scheduler.close(actor);
        transmit.close();
        actor.close();
        let mut safe = true;
        match owner.dv_server(scope) {
            Ok(server) => {
                let result = bridge.begin_close(server, actor);
                if let Some(original) = server.take_native_retirement() {
                    service
                        .reports
                        .observe(crate::owner::Event::NativeRetired(original));
                }
                if let Err(error) = result {
                    cleanup.push(Box::new(error));
                    safe = false;
                }
            }
            Err(error) => {
                cleanup.push(Box::new(error));
                safe = false;
            }
        }
        let hard = Instant::now().checked_add(service.settings.pils.retire);
        let mut forced = false;
        let mut grace = std::pin::pin!(hard.map(tokio::time::sleep_until));
        let mut drain = StoppedReservation::AwaitingStop;
        loop {
            let before = cleanup.len();
            let local = drive.drain(owner, actor, bridge, scope, |error| {
                cleanup.push(error);
                safe = false;
            });
            drive.retirements(owner, scope);
            if let Err(error) = Drive::receipts(actor, owner, scheduler, notes) {
                cleanup.push(error);
                safe = false;
            }
            let settled = actor.input_tokens().next().is_none()
                && actor.output_tokens().next().is_none()
                && bridge.native_outputs_pending() == 0
                && bridge.pending_flow_control() == 0;
            if settled {
                break;
            }
            let expired = hard.is_none_or(|hard| Instant::now() >= hard);
            if expired && !forced {
                // This is actual physical source retirement, not a per-packet
                // CANCEL/unsent claim. It may terminate other original MQ work.
                forced = true;
                safe = false;
                cleanup.extend(owner.stop(&mut |event| notes.observe(event)));
                if let Ok(server) = owner.dv_server(scope)
                    && let Err(error) = bridge.begin_close(server, actor)
                {
                    cleanup.push(Box::new(error));
                }
            } else if expired && forced {
                cleanup.push(Box::new(Unsettled {
                    inputs: actor.input_tokens().count(),
                    outputs: actor.output_tokens().count(),
                    native: bridge.native_outputs_pending(),
                    flow: bridge.pending_flow_control(),
                    range: scheduler.pending_range().cloned(),
                }));
                break;
            }
            // All tracked transfers were retired above. Standard cleanup polling
            // cannot admit new DV work: the source is retiring and raw RX stays
            // held behind its original gate until discard/physical retirement.
            let result = poll_fn(|cx| {
                if let Some(grace) = grace.as_mut().as_pin_mut()
                    && grace.poll(cx).is_ready()
                {
                    return Poll::Ready(Ok(()));
                }
                if drain
                    .poll(cx, owner, reservations, notes, &mut cleanup)
                    .is_ready()
                {
                    return Poll::Ready(Ok(()));
                }
                let ports = poll_control(cx, service, owner, reservations, notes, &mut cleanup);
                match ports {
                    Poll::Pending if local => Poll::Ready(Ok(())),
                    other => other,
                }
            })
            .await;
            if let Err(error) = result {
                cleanup.push(error);
                safe = false;
                cleanup.extend(owner.stop(&mut |event| notes.observe(event)));
            }
            if cleanup.len() != before {
                safe = false;
            }
            tokio::task::yield_now().await;
        }
        // The qualified Provider is joined even if native metadata failed to settle.
        // Its real completion is polled first and never replaced by Resolver error.
        let report = {
            let reports = service.reports.clone();
            let shutdown = actor.shutdown(|event| observe_store(&reports, event));
            let mut shutdown = std::pin::pin!(shutdown);
            loop {
                let result = poll_fn(|cx| {
                    if let Poll::Ready(actual) = shutdown.as_mut().poll(cx) {
                        return Poll::Ready(Ok(Some(actual)));
                    }
                    if drain
                        .poll(cx, owner, reservations, notes, &mut cleanup)
                        .is_ready()
                    {
                        return Poll::Ready(Ok(None));
                    }
                    poll_control(cx, service, owner, reservations, notes, &mut cleanup)
                        .map_ok(|()| None)
                })
                .await;
                match result {
                    Ok(Some(report)) => break report,
                    Ok(None) => tokio::task::yield_now().await,
                    Err(error) => {
                        cleanup.push(error);
                        safe = false;
                        cleanup.extend(owner.stop(&mut |event| notes.observe(event)));
                    }
                }
            }
        };
        safe &= report_shutdown(report, &mut cleanup);
        if let Some(error) = actor.take_cleanup_error() {
            cleanup.push(Box::new(error));
            safe = false;
        }
        if let Some(error) = scheduler.take_cleanup_error() {
            cleanup.push(error);
            safe = false;
        }
        if let Err(error) = Drive::receipts(actor, owner, scheduler, notes) {
            cleanup.push(error);
            safe = false;
        }
        // The stopped owner may also have an admitted Flow range or publication
        // stamp. Finish that same drain even when DV has no pending request.
        while scheduler.pending_range().is_some() || (owner.is_stopped() && !drain.finished()) {
            let result = poll_fn(|cx| {
                if drain
                    .poll(cx, owner, reservations, notes, &mut cleanup)
                    .is_ready()
                {
                    return Poll::Ready(Ok(()));
                }
                // A completed or absent drain cannot wake us for a missing range receipt.
                if owner.is_stopped() && drain.finished() {
                    return Poll::Ready(Ok(()));
                }
                poll_control(cx, service, owner, reservations, notes, &mut cleanup)
            })
            .await;
            if let Err(error) = result {
                cleanup.push(error);
                safe = false;
                cleanup.extend(owner.stop(&mut |event| notes.observe(event)));
            }
            if let Err(error) = Drive::receipts(actor, owner, scheduler, notes) {
                cleanup.push(error);
                safe = false;
            }
            if owner.is_stopped() && drain.finished() && scheduler.pending_range().is_some() {
                cleanup.push(Box::new(Unsettled {
                    inputs: actor.input_tokens().count(),
                    outputs: actor.output_tokens().count(),
                    native: bridge.native_outputs_pending(),
                    flow: bridge.pending_flow_control(),
                    range: scheduler.pending_range().cloned(),
                }));
                safe = false;
                break;
            }
            tokio::task::yield_now().await;
        }
        // Finishing the join grants no incoming processing/ACK. Any final actual
        // returned rows are consumed under their original tokens before gate close.
        for _ in 0..service
            .settings
            .dv
            .actor
            .inputs
            .saturating_add(service.settings.dv.actor.outputs)
            .saturating_mul(2)
            .saturating_add(8)
        {
            let changed = drive.drain(owner, actor, bridge, scope, |error| {
                cleanup.push(error);
                safe = false;
            });
            drive.retirements(owner, scope);
            if !changed {
                break;
            }
        }
        let detached = match hard {
            Some(hard) => tokio::time::timeout_at(
                hard,
                poll_fn(|cx| {
                    let result = owner.poll_dv_detach(cx, scope, bridge, actor, hard);
                    drive.retirements(owner, scope);
                    result
                }),
            )
            .await
            .map_err(|_| Failure::from(Error::Deadline))
            .flatten(),
            None => owner
                .dv_server(scope)
                .map_err(Failure::from)
                .and_then(|server| bridge.close(server, actor).map_err(Failure::from)),
        };
        drive.retirements(owner, scope);
        if let Err(error) = detached {
            cleanup.push(error);
            safe = false;
        }
        safe &= cleanup.is_empty();
        (cleanup, safe)
    }
}
