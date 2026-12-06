//! The original DHT client and Resolver remain owned through every exit path.
use crate::{
    Cause, Settings,
    budget::Budget,
    control::Control,
    output::Output,
    request::{Active, Delivery},
};
use gnunet_dht_client_host::{self as dht, Client, Instance, Outcome, Progress};
use gnunet_program_host::{binary_io, reporting::Reporter};
use gnunet_resolver_broker::{BrokerError, Driver, DriverEvent};
use gnunet_service_runtime::clock::{BoundsError, RuntimeClock};
use gnunet_service_startup::ParentControl;
use gnunet_types::Error as Fault;
use std::{
    cell::Cell,
    fmt,
    future::{Future, poll_fn},
    io,
    rc::Rc,
    sync::Arc,
    task::Poll,
    time::Duration,
};

pub(super) struct Inputs {
    pub settings: Settings,
    pub endpoint: dht::EndpointSource,
    pub resolver: Driver<8, 64>,
    pub clock: Arc<dyn RuntimeClock>,
    pub reporter: Reporter,
    pub stop: Rc<Cell<bool>>,
    pub parent: Option<ParentControl>,
}
#[derive(Debug, Default)]
pub(super) struct Report {
    pub code: u8,
    results: u64,
    timed_out: bool,
    stopped: bool,
    whole_one_shot_written: bool,
    hello_received: bool,
    connect_retries: u64,
    first_connect_error: Option<io::Error>,
    resolver_io: Option<io::Error>,
    resolver_connect: Option<BrokerError>,
    resolver_disconnected: bool,
    closed: Option<dht::Snapshot>,
    output_unfinished: bool,
    output: Option<binary_io::RetiredSet<1>>,
}
#[derive(Debug)]
struct Failed {
    original: Option<Cause>,
    disconnect: Option<BrokerError>,
    report: Report,
}
impl Report {
    fn stop(&mut self, streaming: bool) -> io::Result<()> {
        self.stopped = true;
        if streaming {
            Ok(())
        } else {
            Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "DHT stopped before the requested operation completed",
            ))
        }
    }
}
impl fmt::Display for Failed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "DHT command original={:?}; Resolver close={:?}; terminal facts={:?}",
            self.original, self.disconnect, self.report
        )
    }
}
impl std::error::Error for Failed {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.original
            .as_deref()
            .or_else(|| self.disconnect.as_ref().map(|e| e as _))
            .or_else(|| {
                self.report
                    .output
                    .as_ref()
                    .filter(|output| !output.successful())
                    .map(|output| output as _)
            })
    }
}
enum Step<'a> {
    Dht(Result<Progress<'a>, dht::Error>),
    Resolver(Result<gnunet_resolver_broker::Progress, BrokerError>),
    Output(io::Result<usize>),
    Stop(Result<(), Cause>),
    Expired(BoundsError),
}
pub(super) async fn run(inputs: Inputs) -> Result<Report, Cause> {
    let Inputs {
        settings,
        endpoint,
        mut resolver,
        clock,
        reporter,
        stop,
        parent,
    } = inputs;
    let mut instance = Instance::new();
    let mut client = None;
    let mut report = Report::default();
    let mut output = Output::new();
    let original = async {
        let mut control = Control::new(parent, stop, reporter.clone())?;
        let streaming = settings.command.streams_results();
        if streaming && settings.timeout == 0 {
            report.timed_out = true;
            return Ok::<(), Cause>(());
        }
        let mut budget = Budget::new(clock.clone(), settings.timeout)?;
        // Stop and native expiry precede request admission and later polls.
        let gate = poll_fn(|cx| {
            let stop = control.poll(cx);
            if stop.is_pending() {
                std::task::ready!(budget.poll(cx))?;
            }
            Poll::Ready(Ok::<_, BoundsError>(stop))
        })
        .await?;
        if let Poll::Ready(result) = gate {
            result?;
            report.stop(streaming)?;
            return Ok::<(), Cause>(());
        }
        let owner = client.insert(Client::new(
            &mut instance,
            endpoint,
            settings.command.limits(),
        )?);
        let mut active = settings.command.start(owner, clock.as_ref())?;
        let mut cursor = 0;
        let resolver_state = Cell::new(None);
        loop {
            if report.hello_received && output.finished() {
                break;
            }
            let step = {
                let hard = budget.hard();
                let mut driving = std::pin::pin!(owner.drive(hard));
                let mut resolving = std::pin::pin!(resolver.drive_waiting(hard, |event| {
                    if matches!(event, DriverEvent::Lost { .. } | DriverEvent::Unavailable) {
                        resolver_state.set(Some(event));
                    }
                }));
                poll_fn(|cx| {
                    if let Poll::Ready(result) = control.poll(cx) {
                        return Poll::Ready(Step::Stop(result));
                    }
                    if let Err(error) = std::task::ready!(budget.poll(cx)) {
                        return Poll::Ready(Step::Expired(error));
                    }
                    // Rotate the first owner; a hot Resolver cannot starve output
                    // or DHT. Result backpressure retains its original bounded MQ.
                    for offset in 0..3 {
                        if let Err(error) = budget.check_native() {
                            return Poll::Ready(Step::Expired(error));
                        }
                        match (cursor + offset) % 3 {
                            0 if output.finished() => {
                                if let Poll::Ready(result) = driving.as_mut().poll(cx) {
                                    return Poll::Ready(Step::Dht(result));
                                }
                            }
                            1 => {
                                if let Poll::Ready(result) = resolving.as_mut().poll(cx) {
                                    return Poll::Ready(Step::Resolver(result));
                                }
                            }
                            2 => {
                                if let Poll::Ready(result) = output.poll(cx) {
                                    return Poll::Ready(Step::Output(result));
                                }
                            }
                            _ => {}
                        }
                    }
                    Poll::Pending
                })
                .await
            };
            cursor = (cursor + 1) % 3;
            if let Some(event) = resolver_state.take() {
                if settings.verbose {
                    reporter.debug("dht.resolver.activity", format_args!("{event:?}"));
                }
                if matches!(event, DriverEvent::Lost { .. } | DriverEvent::Unavailable) {
                    return Err(format!("original Resolver source unavailable: {event:?}").into());
                }
            }
            if let Some(error) = resolver.take_io_error() {
                report.resolver_io.get_or_insert(error);
            }
            if let Some(error) = resolver.take_connect_error() {
                report.resolver_connect.get_or_insert(error);
            }
            match step {
                Step::Stop(result) => {
                    result?;
                    report.stop(streaming)?;
                    break;
                }
                Step::Expired(BoundsError::Deadline) if streaming => {
                    if !output.finished() {
                        return Err("DHT timeout interrupted the original result output".into());
                    }
                    report.timed_out = true;
                    break;
                }
                Step::Expired(error) => return Err(error.into()),
                Step::Output(result) => {
                    result?;
                }
                Step::Resolver(result) => {
                    result?;
                }
                Step::Dht(result) => match result? {
                    Progress::Connected(_) => {
                        active.connected(owner, clock.as_ref(), settings.verbose, &reporter)?;
                    }
                    Progress::Inbound(received) => {
                        match active.deliver(&received, &mut output, report.results, &reporter)? {
                            Delivery::Row => report.results = report.results.saturating_add(1),
                            Delivery::Hello => report.hello_received = true,
                            Delivery::Ignored => {}
                        }
                    }
                    Progress::Completed(completion) => {
                        if !matches!(active, Active::Issued(id) if id == completion.operation) {
                            return Err(
                                "DHT completion does not belong to original one-shot".into()
                            );
                        }
                        if completion.outcome != Outcome::Written {
                            return Err(format!(
                                "original DHT one-shot terminal outcome: {:?}",
                                completion.outcome
                            )
                            .into());
                        }
                        report.whole_one_shot_written = true;
                        break;
                    }
                    Progress::ConnectRetry { error, .. } => {
                        report.connect_retries = report.connect_retries.saturating_add(1);
                        report.first_connect_error.get_or_insert(error);
                    }
                    Progress::Unavailable(error) => return Err(error.into()),
                    Progress::Lost { cause, .. } => {
                        if settings.verbose {
                            reporter.debug("dht.stream.lost", format_args!("{cause:?}"));
                        }
                        // GET remains in the same logical owner. Issued PUT is
                        // never resubmitted; its original terminal notice follows.
                    }
                    Progress::Capacity(_) => return Err(Fault::Capacity.into()),
                    Progress::Closed => {
                        return Err("original DHT client closed before completion".into());
                    }
                    Progress::WaitDeadline
                    | Progress::Written { .. }
                    | Progress::Activity { .. } => {}
                },
            }
        }
        Ok(())
    }
    .await
    .err();
    let cleanup = std::time::Instant::now() + Duration::from_secs(3);
    // Closing the original native client retires its MQ; no fabricated STOP
    // receipt, acknowledgement, worker termination or quiescence claim.
    if let Some(owner) = &mut client {
        let _close = owner.close();
        report.closed = Some(owner.snapshot());
    }
    drop(client);
    if let Some(error) = resolver.take_io_error() {
        report.resolver_io.get_or_insert(error);
    }
    if let Some(error) = resolver.take_connect_error() {
        report.resolver_connect.get_or_insert(error);
    }
    let disconnect = resolver.disconnect().err();
    report.resolver_disconnected = disconnect.is_none();
    drop(resolver);
    report.output_unfinished = !output.finished();
    report.output = Some(binary_io::settle([output.retire()], cleanup).await);
    if settings.verbose {
        reporter.debug("dht.command.closed", format_args!("{report:?}"));
    }
    if original.is_some()
        || disconnect.is_some()
        || report
            .output
            .as_ref()
            .is_some_and(|output| !output.successful())
    {
        Err(Box::new(Failed {
            original,
            disconnect,
            report,
        }))
    } else {
        Ok(report)
    }
}
