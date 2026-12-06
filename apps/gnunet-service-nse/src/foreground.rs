//! Shared NSE service, source-bound statistics and selected diagnostics.
use super::{Failure, statistics};
use gnunet_config::Configuration;
use gnunet_nse_host::{Limits, startup};
use gnunet_program_host::{policy::Level, reporting::Reporter, service, shared_clock::SharedClock};
use gnunet_service_runtime::{BoundListeners, accepted::SocketEvent};
use gnunet_service_startup::StopSignals;
use std::{
    cell::Cell,
    future::{Future, poll_fn},
    io::{self, Write},
    sync::Arc,
    task::Poll,
};

struct AdmissionReporter<'a>(&'a Reporter);

impl startup::AdmissionDiagnostics for AdmissionReporter<'_> {
    fn report(&mut self, failure: startup::AdmissionFailure) -> Result<(), Failure> {
        self.0.warning(
            "nse.admission",
            format_args!(
                "nse unadmitted subscriber {:?}: {}",
                failure.peer, failure.error
            ),
        );
        if self.failed() {
            return Err(Box::new(failure.error));
        }
        Ok(())
    }

    fn failed(&self) -> bool {
        self.0.failed()
    }
}

pub(super) async fn run(
    config: &Configuration,
    bound: BoundListeners,
    mut stop: StopSignals,
    clock: SharedClock,
    reports: Reporter,
    notification: impl Future<Output = Result<(), Failure>>,
) -> Result<(), Failure> {
    let ready = Cell::new(false);
    let shutdown = poll_fn(|cx| {
        reports.register(cx);
        if reports.failed() {
            return Poll::Ready(Ok(()));
        }
        stop.poll_stop(cx)
            .map(|result| result.map_err(io::Error::other))
    });
    let on_ready = |bound: &BoundListeners, peer: [u8; 32]| {
        if ready.get() {
            return Ok(());
        }
        for error in bound.failures() {
            reports.warning(
                "nse.listener.alternate",
                format_args!("nse alternate listener: {error}"),
            );
        }
        if reports.failed() {
            return Err(io::Error::other(
                "NSE selected logger failed before readiness",
            ));
        }
        let mut output = io::stdout().lock();
        write!(output, "READY ")?;
        for byte in peer {
            write!(output, "{byte:02x}")?;
        }
        writeln!(output)?;
        output.flush()?;
        ready.set(true);
        Ok(())
    };
    let observe_socket = |event| {
        if matches!(&event, SocketEvent::Failed(error) if error.is_emfile()) {
            return;
        }
        let level = if matches!(&event, SocketEvent::Failed(_)) {
            Level::WARNING
        } else {
            Level::DEBUG
        };
        reports.message(level, "nse.socket", format_args!("nse socket: {event:?}"));
    };
    let mut instance = gnunet_statistics_host::handle::Instance::new();
    let result = startup::foreground_listening_with_clock(
        config,
        bound,
        Limits::default(),
        startup::ForegroundHooks {
            ready: on_ready,
            shutdown,
            observe_socket,
            diagnostics: AdmissionReporter(&reports),
        },
        notification,
        Arc::new(clock),
        statistics::Factory::new(&mut instance),
    )
    .await;
    let report = service::retain_diagnostic(result, reports.take_error())?;
    if let Some(histogram) = report.histogram
        && (histogram.failure.is_some() || histogram.dropped != 0)
    {
        reports.warning(
            "nse.histogram",
            format_args!("NSE receive timestamps: {histogram:?}"),
        );
    }
    if !ready.get() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "NSE stopped before actual activation",
        )
        .into());
    }
    let mut output = io::stdout().lock();
    writeln!(output, "STOPPED {report:?}")?;
    output.flush()?;
    Ok(())
}
