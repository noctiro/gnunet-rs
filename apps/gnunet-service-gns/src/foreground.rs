//! Process readiness, logging and signals for the hosted GNS reactor.

use crate::{Cause, control::Signals};
use gnunet_gns_service_host::startup::{self, Control, Reports, Stopped};
use gnunet_program_host::{reporting::Reporter, service::acknowledge_ready};
use gnunet_service_startup::ControlReceiver;
use std::{
    fmt,
    future::Future,
    io::{self, Write},
    task::{Context, Poll},
    time::Duration,
};

pub(super) async fn run(
    inputs: startup::Inputs<'_>,
    parent: Option<ControlReceiver>,
    reporter: &Reporter,
    notify: impl Future<Output = Result<(), Cause>>,
) -> Result<(), Cause> {
    let mut control = Process {
        signals: Signals::new(parent)?,
        reporter,
        notify: Some(notify),
    };
    startup::run(inputs, &mut control).await
}

struct Process<'a, F> {
    signals: Signals,
    reporter: &'a Reporter,
    notify: Option<F>,
}

#[derive(Clone, Copy)]
struct Logging<'a>(&'a Reporter);

impl Reports for Logging<'_> {
    fn register(self, cx: &Context<'_>) {
        self.0.register(cx);
    }

    fn failed(self) -> bool {
        self.0.failed()
    }

    fn debug(self, site: &'static str, args: fmt::Arguments<'_>) {
        self.0.debug(site, args);
    }

    fn warning(self, site: &'static str, args: fmt::Arguments<'_>) {
        self.0.warning(site, args);
    }

    fn take_error(self) -> Option<io::Error> {
        self.0.take_error()
    }
}

impl<'a, F: Future<Output = Result<(), Cause>>> Control for Process<'a, F> {
    type Reports = Logging<'a>;

    fn reports(&self) -> Self::Reports {
        Logging(self.reporter)
    }

    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Cause>> {
        self.signals
            .poll_stop(cx)
            .map(|result| result.map_err(Into::into))
    }

    fn poll_escalation(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Cause>> {
        self.poll_stop(cx)
    }

    async fn announce(&mut self, budget: Duration) -> Result<(), Cause> {
        let original = self
            .notify
            .take()
            .ok_or("GNS readiness already acknowledged")?;
        {
            let mut out = io::stdout().lock();
            writeln!(
                out,
                "READY gns wire=0.29.1 listeners=bound dependency-clients=configured"
            )?;
            out.flush()?;
        }
        acknowledge_ready(original, &mut self.signals, self.reporter, budget).await
    }

    fn stopped(&self, report: Stopped<'_>) -> io::Result<()> {
        let mut out = io::stdout().lock();
        writeln!(
            out,
            "STOPPED gns local-operations-closed={} shared-provider={:?} optional-refresh={:?}",
            report.local_closed, report.provider, report.refresh
        )?;
        out.flush()
    }
}
