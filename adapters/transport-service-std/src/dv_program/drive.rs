//! Fair polling of an adopted source, using its caller-owned process ports.
use super::ActiveEpoch;
use crate::{
    Failure,
    dv_control::{Receipts, Service, Turn},
    dv_schedule::{self, Scheduler},
    generation::Reservations,
    owner::{Owner, TransportSigner, TransportTurn},
    sender::DvScope,
};
use gnunet_transport::Times;
use gnunet_transport_dv_bridge_host::{
    Actor, Bridge,
    session::{
        tasks::{self, Tasks},
        transmit,
        work::{Pass, WorkClass},
    },
};
use gnunet_transport_dv_runtime_host as actor;
use gnunet_transport_ipc_host::Server;
use gnunet_types::{Entropy, Error};
use std::{
    borrow::BorrowMut,
    num::NonZeroUsize,
    task::{Context, Poll},
};

struct StampPort<'turn, 'id, 'pils, 'owner, E: Entropy> {
    owner: &'turn mut Owner<'owner, E>,
    scheduler: &'turn mut Scheduler<'id, 'pils, 'owner>,
    scope: &'turn DvScope<'owner>,
}

impl<'id, 'source, 'pils, 'slots, 'out, E: Entropy, const N: usize>
    transmit::Port<Actor<'id, 'source, 'pils, 'slots, 'out, N>>
    for StampPort<'_, 'id, 'pils, '_, E>
{
    type Error = Failure;

    fn times(&mut self) -> Result<Times, Failure> {
        Ok(self.owner.dv_times(self.scope)?)
    }

    fn server(&mut self) -> Result<&mut Server, Failure> {
        Ok(self.owner.dv_server(self.scope)?)
    }

    fn take_stamp(
        &mut self,
        actor: &mut Actor<'id, 'source, 'pils, 'slots, 'out, N>,
        budget: actor::Budget,
    ) -> Result<Option<u64>, Failure> {
        let current = self.owner.dv_scope();
        let clock = self.owner.dv_clock();
        self.scheduler
            .claim_stamp(actor, current.as_ref(), budget)?
            .map(|stamp| stamp.consume(actor, current.as_ref(), &clock, budget))
            .transpose()
    }
}

struct TaskPort<'turn, 'owner, E: Entropy> {
    owner: &'turn mut Owner<'owner, E>,
    scope: &'turn DvScope<'owner>,
}

impl<E: Entropy> tasks::ActivePort for TaskPort<'_, '_, E> {
    type Error = Failure;
    type Signer = TransportSigner;

    fn server(&mut self) -> Result<&mut Server, Self::Error> {
        Ok(self.owner.dv_server(self.scope)?)
    }

    fn times(&mut self) -> Result<Times, Self::Error> {
        Ok(self.owner.dv_times(self.scope)?)
    }

    fn delivery(
        &mut self,
    ) -> Result<(Times, &mut Server, impl BorrowMut<Self::Signer>), Self::Error> {
        let times = self.owner.dv_times(self.scope)?;
        let signer = self.owner.dv_signer(self.scope)?;
        Ok((times, self.owner.dv_server(self.scope)?, signer))
    }
}

/// A real process request or actual source transition, not remote completion.
pub(super) enum Signal {
    Activity,
    Stop,
    Rebuild,
}
pub(super) struct Drive {
    reports: crate::foreground::Reports,
    classes: Pass,
    tasks: Tasks,
}

impl Drive {
    pub(super) fn new(quantum: NonZeroUsize, reports: crate::foreground::Reports) -> Self {
        Self {
            reports,
            classes: Pass::new(quantum),
            tasks: Tasks::default(),
        }
    }
    pub(super) fn retirements<'owner, E: Entropy>(
        &self,
        owner: &mut Owner<'owner, E>,
        scope: &DvScope<'owner>,
    ) {
        if let Ok(server) = owner.dv_server(scope)
            && let Some(original) = server.take_native_retirement()
        {
            self.reports
                .observe(crate::owner::Event::NativeRetired(original));
        }
    }
    pub(super) fn receipts<'id, 'source, 'pils, 'slots, 'out, 'owner, E: Entropy>(
        actor: &mut Actor<'id, 'source, 'pils, 'slots, 'out>,
        owner: &Owner<'owner, E>,
        scheduler: &mut Scheduler<'id, 'pils, 'owner>,
        notes: &mut Receipts<'owner>,
    ) -> Result<(), Failure> {
        while let Some(event) = notes.pop() {
            let mut original = Some(event);
            if let Some(event) = dv_schedule::observe_owner(scheduler, actor, owner, &mut original)
            {
                observe_schedule(&notes.reports, event, actor.is_closed())?;
            }
            if let Some(original) = original {
                notes.reports.observe(original);
            }
        }
        Ok(())
    }
    fn output_one<'id, 'owner, E: Entropy>(
        &mut self,
        owner: &mut Owner<'owner, E>,
        actor: &mut Actor<'id, '_, '_, '_, '_>,
        bridge: &mut Bridge<'id>,
        scope: &DvScope<'owner>,
    ) -> Result<bool, Failure> {
        let mut port = TaskPort { owner, scope };
        let progress = self.tasks.output(bridge, actor, &mut port)?;
        Ok(self.observe_task(progress, "output"))
    }

    fn input_one<'id, 'owner, E: Entropy>(
        &mut self,
        owner: &mut Owner<'owner, E>,
        actor: &mut Actor<'id, '_, '_, '_, '_>,
        bridge: &mut Bridge<'id>,
        scope: &DvScope<'owner>,
    ) -> Result<bool, Failure> {
        let mut port = TaskPort { owner, scope };
        let progress = self.tasks.input(bridge, actor, &mut port)?;
        Ok(self.observe_task(progress, "inner frame"))
    }

    fn observe_task(&self, progress: tasks::Progress, lane: &str) -> bool {
        match progress {
            tasks::Progress::Idle => false,
            tasks::Progress::Advanced => true,
            tasks::Progress::Retired(error) => {
                self.reports.diagnostic(format_args!(
                    "TRANSPORT DV original {lane} retired: {error}"
                ));
                true
            }
        }
    }

    pub(super) fn drain<'id, 'owner, E: Entropy>(
        &mut self,
        owner: &mut Owner<'owner, E>,
        actor: &mut Actor<'id, '_, '_, '_, '_>,
        bridge: &mut Bridge<'id>,
        scope: &DvScope<'owner>,
        mut observe: impl FnMut(Failure),
    ) -> bool {
        match owner.dv_server(scope) {
            Ok(server) => self
                .tasks
                .drain_with(bridge, actor, server, |error| observe(error.into())),
            Err(error) => {
                observe(error.into());
                false
            }
        }
    }
}

impl<'owner> ActiveEpoch<'_, '_, '_, '_, '_, 'owner> {
    pub(super) fn poll<E: Entropy, P: Entropy>(
        &mut self,
        cx: &mut Context<'_>,
        service: &mut Service<'_, '_, '_, '_>,
        owner: &mut Owner<'owner, E>,
        reservations: &mut Reservations,
        entropy: &mut P,
        notes: &mut Receipts<'owner>,
    ) -> Poll<Result<Signal, Failure>> {
        let Self {
            actor,
            bridge,
            scheduler,
            transmit,
            scope,
            drive,
            cleanup,
        } = self;
        let control = {
            let mut native = |cx: &mut Context<'_>, context: TransportTurn<'_, 'owner, E>| {
                bridge
                    .poll_native(actor, cx, context)
                    .map(|result| result.map_err(Failure::from))
            };
            service.poll(cx, owner, reservations, notes, &mut native)
        };
        if matches!(&control, Poll::Ready(Err(_)) | Poll::Ready(Ok(Turn::Stop))) {
            scheduler.close(actor);
            actor.close();
            cleanup.extend(owner.stop(&mut |event| notes.observe(event)));
        } else if owner.dv_scope().as_ref() != Some(scope) {
            scheduler.close(actor);
            actor.close();
        }
        if let Err(original) = Drive::receipts(actor, owner, scheduler, notes) {
            scheduler.close(actor);
            actor.close();
            cleanup.extend(owner.stop(&mut |event| notes.observe(event)));
            if let Poll::Ready(Err(first)) = control {
                cleanup.push(original);
                return Poll::Ready(Err(first));
            }
            return Poll::Ready(Err(original));
        }
        match control {
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(Turn::Stop)) => return Poll::Ready(Ok(Signal::Stop)),
            _ => {}
        }
        if owner.dv_scope().as_ref() != Some(scope) || actor.is_closed() {
            return Poll::Ready(Ok(Signal::Rebuild));
        }
        drive.classes.begin();
        let mut changed = control.is_ready();
        if changed {
            drive.classes.advanced();
        }
        while let Some(class) = drive.classes.take() {
            let step = (|| -> Result<bool, Failure> {
                match class {
                    WorkClass::SyncTopology => {
                        let times = owner.dv_times(scope)?;
                        let server = owner.dv_server(scope)?;
                        Ok(tasks::sync_topology(bridge, actor, server, times)?)
                    }
                    WorkClass::Receive => {
                        let times = owner.dv_times(scope)?;
                        let server = owner.dv_server(scope)?;
                        Ok(tasks::receive(bridge, actor, server, times, |error| {
                            drive.reports.diagnostic(format_args!(
                                "TRANSPORT DV original input refusal: {error}"
                            ));
                        })?)
                    }
                    WorkClass::Schedule => match dv_schedule::poll(
                        scheduler,
                        cx,
                        actor,
                        owner,
                        reservations,
                        entropy,
                        &mut |event| notes.observe(event),
                    ) {
                        Poll::Ready(Ok(event)) => {
                            observe_schedule(&notes.reports, event, actor.is_closed())?;
                            Ok(true)
                        }
                        Poll::Ready(Err(error)) => Err(error),
                        Poll::Pending => Ok(false),
                    },
                    WorkClass::Transmit => {
                        let mut port = StampPort {
                            owner,
                            scheduler,
                            scope,
                        };
                        match transmit.drive(bridge, actor, &mut port, entropy)? {
                            transmit::Progress::Idle | transmit::Progress::WaitingForRange => {
                                Ok(false)
                            }
                            transmit::Progress::Retired | transmit::Progress::Submitted(_) => {
                                Ok(true)
                            }
                            transmit::Progress::Refused(actual) => {
                                if !temporary_actor(&actual.error) {
                                    drive.reports.diagnostic(format_args!(
                                        "TRANSPORT DV original virtual TX refusal: {}",
                                        actual.error
                                    ));
                                }
                                Ok(false)
                            }
                        }
                    }
                    WorkClass::PollActor => {
                        let result = actor.poll(cx);
                        match result {
                            Poll::Pending => Ok(false),
                            Poll::Ready(Err(error)) => Err(Box::new(error)),
                            Poll::Ready(Ok(actor::Step::Activity | actor::Step::Store(_))) => {
                                Ok(true)
                            }
                            Poll::Ready(Ok(actor::Step::Failed {
                                token,
                                error,
                                context,
                            })) => {
                                let child = match &context.state {
                                    actor::FailureState::Input {
                                        forwarding_child: Some(child),
                                        ..
                                    } => Some(child.token),
                                    actor::FailureState::Output { .. } => Some(token),
                                    _ => None,
                                };
                                // Diagnostic lookup must not sample time, drive
                                // IO or refuse the original failure/retirement.
                                let native = child.and_then(|child| {
                                    owner
                                        .dv_server(scope)
                                        .ok()
                                        .and_then(|server| bridge.output_diagnostic(server, child))
                                });
                                drive.reports.diagnostic(format_args!(
                                    "TRANSPORT DV actual job {token:?} failed: {error}; original={context:?}; original_child_native={native:?}"
                                ));
                                if actor.is_closed() {
                                    return Err(Box::new(error));
                                }
                                Ok(true)
                            }
                            // These are actual one-time state transitions. Their
                            // consumer may already have run in this pass, so
                            // retain another bounded pass without inventing IO
                            // progress. Repeated terminal hints below do not.
                            Poll::Ready(Ok(
                                actor::Step::LearnReady { .. }
                                | actor::Step::OutputReady(_)
                                | actor::Step::DeliveryReady(_),
                            )) => {
                                scheduler.scan_changed();
                                drive.classes.advanced();
                                Ok(false)
                            }
                            Poll::Ready(Ok(_)) => Ok(false),
                        }
                    }
                    WorkClass::Output => drive.output_one(owner, actor, bridge, scope),
                    WorkClass::Input => drive.input_one(owner, actor, bridge, scope),
                }
            })();
            drive.retirements(owner, scope);
            match step {
                Ok(progress) => {
                    changed |= progress;
                    if progress {
                        drive.classes.advanced();
                    }
                }
                Err(error) => return Poll::Ready(Err(error)),
            }
            if let Err(error) = Drive::receipts(actor, owner, scheduler, notes) {
                return Poll::Ready(Err(error));
            }
            if actor.is_closed() || owner.dv_scope().as_ref() != Some(scope) {
                return Poll::Ready(Ok(Signal::Rebuild));
            }
        }
        // Native guards can physically close a MQ without an IO callback. Read
        // its actual retained transfer states and release only original FC.
        let settled = drive.tasks.settle(bridge, actor, owner.dv_server(scope)?);
        drive.retirements(owner, scope);
        if settled? {
            changed = true;
            drive.classes.advanced();
        }
        // A child's wake can be coalesced with an earlier parent continuation.
        // Keep its explicit local scan debt until every nested pass is complete.
        drive
            .classes
            .retain_children(scheduler.scan_pending() || actor.input_scan_pending());
        if changed {
            Poll::Ready(Ok(Signal::Activity))
        } else {
            if drive.classes.pending() {
                // Only a clipped scan or one-time new readiness owes this
                // continuation. Stable blocked owners do not refresh the debt.
                cx.waker().wake_by_ref();
            }
            Poll::Pending
        }
    }
}

fn temporary_actor(error: &actor::Error) -> bool {
    matches!(
        error,
        actor::Error::Protocol(Error::Capacity | Error::WouldBlock | Error::NotReady)
    )
}
fn observe_schedule(
    reports: &crate::foreground::Reports,
    event: dv_schedule::Event<'_>,
    closed: bool,
) -> Result<(), Failure> {
    match event {
        dv_schedule::Event::Failed { error, .. } if closed => Err(error),
        dv_schedule::Event::Failed { error, .. } => {
            reports.diagnostic(format_args!(
                "TRANSPORT DV actual scheduled job failed: {error}"
            ));
            Ok(())
        }
        _ => Ok(()),
    }
}
