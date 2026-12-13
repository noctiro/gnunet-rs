//! Active deployment ports for the shared DV lanes.

use super::{Drive, Exit, Failure, Signal};
use crate::{
    Error, Runtime,
    runtime::{DvPorts, Random},
    sender_time::{self, DvCommit, DvRequest, DvScope},
    signing::Validation,
};
use gnunet_pils::client::Identity;
use gnunet_transport::{PeerId, Times};
use gnunet_transport_dv_bridge_host::{
    Actor, Bridge,
    session::{
        bootstrap::retryable_loss,
        schedule::{Event, Scheduler},
        settings::Policy,
        tasks::{self, Tasks},
        transmit::{self, Transmit},
        work::{Pass, WorkClass},
    },
};
use gnunet_transport_dv_runtime_host as actor;
use gnunet_transport_ipc_host::Server;
use gnunet_types::Error as Fault;
use std::task::{Context, Poll};

type Schedule<'id, 'pils> = Scheduler<'id, 'pils, DvScope<'id>, DvRequest<'id>, DvCommit<'id>>;

pub(super) struct Session<'id, 'pils, 'owner> {
    owner: Identity<'owner>,
    scope: DvScope<'id>,
    schedule: Schedule<'id, 'pils>,
    transmit: Transmit<'id>,
    pass: Pass,
}

impl<'id, 'pils, 'owner> Session<'id, 'pils, 'owner> {
    pub(super) fn new(
        actor: &Actor<'id, '_, 'pils, '_, '_>,
        bridge: &Bridge<'id>,
        owner: Identity<'owner>,
        settings: &Policy,
    ) -> Result<Self, Failure> {
        let scope = DvScope::new(
            bridge.source().clone(),
            actor.epoch_id(),
            PeerId(*owner.peer().as_bytes()),
            owner.expiration(),
        );
        Ok(Self {
            owner,
            schedule: Scheduler::new(actor, scope.clone(), actor.clock(), settings.scheduler)?,
            scope,
            transmit: Transmit::new(),
            pass: Pass::new(settings.quantum),
        })
    }

    pub(super) fn close(
        &mut self,
        actor: &mut Actor<'id, '_, 'pils, '_, '_>,
    ) -> Result<(), Failure> {
        self.schedule.close(actor);
        self.transmit.close();
        actor.close();
        if let Some(error) = self.schedule.take_cleanup_error() {
            return Err(error);
        }
        // Journal commits synchronously: there is no asynchronous range
        // receipt to wait for after this scope stops.
        if self.schedule.pending_range().is_some() {
            return Err(Fault::OutcomeUnknown.into());
        }
        Ok(())
    }

    pub(super) fn poll(
        &mut self,
        cx: &mut Context<'_>,
        runtime: &mut Runtime<'owner>,
        control: &mut impl Drive<'owner>,
        bridge: &mut Bridge<'id>,
        actor: &mut Actor<'id, '_, 'pils, '_, '_>,
        tasks: &mut Tasks,
    ) -> Poll<Result<Exit, Failure>> {
        let control = control.poll(cx, runtime, &mut |cx, turn| {
            bridge
                .poll_native(actor, cx, turn)
                .map_err(Error::DistanceVector)
        });
        match control {
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(Signal::Stop | Signal::Drained)) => return Poll::Ready(Ok(Exit::Stop)),
            _ => {}
        }
        if runtime.dv_rotation_pending() || actor.is_closed() {
            return Poll::Ready(Ok(Exit::Rotate));
        }
        let mut ports = runtime.dv_active(bridge.source(), &self.owner)?;
        let times = ports.clock.sample()?;
        self.pass.begin();
        if control.is_ready() {
            self.pass.advanced();
        }
        while let Some(work) = self.pass.take() {
            let progress = match work {
                WorkClass::SyncTopology => {
                    tasks::sync_topology(bridge, actor, ports.server, times)?
                }
                WorkClass::Receive => {
                    tasks::receive(bridge, actor, ports.server, times, |error| {
                        diagnostic(format_args!("original input refused: {error}"));
                    })?
                }
                WorkClass::Schedule => {
                    let mut receipt = None;
                    let current = self.scope.current(ports.server, actor.epoch_id());
                    let progress = self.schedule.poll(
                        cx,
                        actor,
                        current,
                        &mut Random,
                        &mut |scope, budget| {
                            receipt = sender_time::reserve_dv(
                                ports.journal,
                                ports.clock,
                                ports.server,
                                scope,
                                budget,
                            )?;
                            Ok(receipt.as_ref().map(|actual| actual.request().clone()))
                        },
                    );
                    if let Some(actual) = receipt {
                        let event = self
                            .schedule
                            .observe_range(actor, current, &self.scope, actual)
                            .ok_or(Fault::OutcomeUnknown)?;
                        observe(event, actor.is_closed())?;
                    }
                    if let Poll::Ready(event) = progress {
                        if matches!(&event, Ok(Event::ScopeRetired)) {
                            return Poll::Ready(Ok(Exit::Rotate));
                        }
                        observe(event?, actor.is_closed())?;
                        true
                    } else {
                        false
                    }
                }
                WorkClass::Transmit => {
                    let mut port = SendPort {
                        server: ports.server,
                        times,
                        schedule: &mut self.schedule,
                        scope: &self.scope,
                    };
                    match self.transmit.drive(bridge, actor, &mut port, &mut Random)? {
                        transmit::Progress::Submitted(_) | transmit::Progress::Retired => true,
                        transmit::Progress::Refused(actual) => {
                            diagnostic(format_args!(
                                "original virtual transmit refused: {}",
                                actual.error
                            ));
                            false
                        }
                        transmit::Progress::Idle | transmit::Progress::WaitingForRange => false,
                    }
                }
                WorkClass::PollActor => match actor.poll(cx) {
                    Poll::Pending => false,
                    Poll::Ready(Err(error)) => {
                        return Poll::Ready(if retry_source(&error) {
                            Ok(Exit::Retry(error.into()))
                        } else {
                            Err(error.into())
                        });
                    }
                    Poll::Ready(Ok(actor::Step::Activity | actor::Step::Store(_))) => true,
                    Poll::Ready(Ok(
                        actor::Step::LearnReady { .. }
                        | actor::Step::OutputReady(_)
                        | actor::Step::DeliveryReady(_),
                    )) => {
                        self.schedule.scan_changed();
                        self.pass.advanced();
                        false
                    }
                    Poll::Ready(Ok(actor::Step::Failed {
                        token,
                        error,
                        context,
                    })) => {
                        if actor.is_closed() {
                            return Poll::Ready(Err(error.into()));
                        }
                        diagnostic(format_args!(
                            "original task {token:?} failed: {error}; {context:?}"
                        ));
                        true
                    }
                    Poll::Ready(Ok(actor::Step::Stopped)) => return Poll::Ready(Ok(Exit::Rotate)),
                    Poll::Ready(Ok(_)) => false,
                },
                WorkClass::Output => task_progress(tasks.output(
                    bridge,
                    actor,
                    &mut task_ports(&mut ports, times),
                )?),
                WorkClass::Input => {
                    task_progress(tasks.input(bridge, actor, &mut task_ports(&mut ports, times))?)
                }
            };
            if actor.is_closed() {
                return Poll::Ready(Ok(Exit::Rotate));
            }
            if progress {
                self.pass.advanced();
            }
        }
        if tasks.settle(bridge, actor, ports.server)? {
            self.pass.advanced();
        }
        self.pass
            .retain_children(self.schedule.scan_pending() || actor.input_scan_pending());
        schedule_continuation(cx, &control, &self.pass);
        Poll::Pending
    }
}

fn schedule_continuation(cx: &Context<'_>, control: &Poll<Result<Signal, Failure>>, pass: &Pass) {
    if control.is_ready() || pass.pending() {
        cx.waker().wake_by_ref();
    }
}

#[test]
fn control_activity_survives_a_complete_idle_lane_rotation() -> Result<(), Fault> {
    use gnunet_service_runtime::readiness::ReadySources;
    use std::{num::NonZeroUsize, task::Waker};

    let mut sources = ReadySources::new(1)?;
    sources.insert(|_| Ok(()))?;
    sources.begin(Waker::noop());
    let (_, wake) = sources.next_ready().ok_or(Fault::NotFound)?;
    let context = Context::from_waker(&wake);
    let mut pass = Pass::new(NonZeroUsize::MAX);
    pass.begin();
    pass.advanced();
    while pass.take().is_some() {}
    assert!(!pass.pending());
    schedule_continuation(&context, &Poll::Pending, &pass);
    assert!(!sources.has_ready());
    schedule_continuation(&context, &Poll::Ready(Ok(Signal::Activity)), &pass);
    assert!(sources.has_ready());
    Ok(())
}

fn task_ports<'turn, 'a, 'id>(
    ports: &'turn mut DvPorts<'a, 'id>,
    times: Times,
) -> tasks::Active<'turn, Validation<'a, 'id>> {
    tasks::Active::new(ports.server, times, &mut ports.signer)
}

fn task_progress(progress: tasks::Progress) -> bool {
    match progress {
        tasks::Progress::Idle => false,
        tasks::Progress::Advanced => true,
        tasks::Progress::Retired(error) => {
            diagnostic(format_args!("original task retired: {error}"));
            true
        }
    }
}

fn observe(event: Event<'_, DvRequest<'_>>, closed: bool) -> Result<(), Failure> {
    if let Event::Failed { error, .. } = event {
        if closed {
            return Err(error);
        }
        diagnostic(format_args!("original scheduled task failed: {error}"));
    }
    Ok(())
}

fn retry_source(error: &actor::Error) -> bool {
    matches!(error, actor::Error::Source { cause, .. } if retryable_loss(cause))
}

pub(super) fn diagnostic(message: std::fmt::Arguments<'_>) {
    use std::io::Write;
    let _reported = writeln!(std::io::stderr().lock(), "TRANSPORT DV {message}");
}

struct SendPort<'a, 'id, 'pils> {
    server: &'a mut Server,
    times: Times,
    schedule: &'a mut Schedule<'id, 'pils>,
    scope: &'a DvScope<'id>,
}

impl<'id, 'src, 'pils, 'slots, 'out> transmit::Port<Actor<'id, 'src, 'pils, 'slots, 'out>>
    for SendPort<'_, 'id, 'pils>
{
    type Error = Failure;

    fn times(&mut self) -> Result<Times, Failure> {
        Ok(self.times)
    }

    fn server(&mut self) -> Result<&mut Server, Failure> {
        Ok(self.server)
    }

    fn take_stamp(
        &mut self,
        actor: &mut Actor<'id, 'src, 'pils, 'slots, 'out>,
        budget: actor::Budget,
    ) -> Result<Option<u64>, Failure> {
        let current = self.scope.current(self.server, actor.epoch_id());
        let Some(stamp) = self.schedule.claim_stamp(actor, current, budget)? else {
            return Ok(None);
        };
        stamp
            .consume(actor, current, &actor.clock(), budget)
            .map(Some)
    }
}
