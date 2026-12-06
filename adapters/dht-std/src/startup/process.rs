//! Standalone process controls and the Resolver for configured service addresses.
use super::{
    Cause, Ready, Settings,
    control::{Control, Reports, stopping},
    foreground,
};
use crate::{GnunetPorts, Ports, Report};
use gnunet_client_host::EndpointSource;
use gnunet_config::Configuration;
use gnunet_program_host::{
    reporting::Reporter, service::acknowledge_ready, shared_clock::SharedClock,
};
use gnunet_resolver_broker::{Driver, LiveConfiguration, broker, native_profile};
use gnunet_service_runtime::{BoundListeners, clock::RuntimeClock, network::SocketPolicy};
use gnunet_service_startup::{ControlReceiver, StopSignals};
use std::{
    fmt,
    future::Future,
    io::{self, Write},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
mod route;
use route::Routes;

/// Original resources retained by the executable's native service shell.
pub struct ProcessSettings<'a> {
    /// Daemon configuration for the original Resolver and service endpoints.
    pub config: &'a Configuration,
    /// Already qualified DHT policy used to plan the listener permissions.
    pub settings: &'a Settings,
    /// Bound or activated listeners held by the process shell.
    pub bound: &'a BoundListeners,
    /// Original registered parent-control stream when managed.
    pub parent: Option<ControlReceiver>,
    /// The same clock used for configuration skew and logging.
    pub clock: SharedClock,
    /// Actual selected executable diagnostics.
    pub reports: &'a Reporter,
}

/// Drive the daemon foreground with its native process and parent controls.
/// The process shell retains listeners through the original driver retirement.
///
/// # Errors
/// Returns the original startup, service, readiness or retirement failure.
pub async fn serve_process(
    inputs: ProcessSettings<'_>,
    notify_ready: impl Future<Output = Result<(), Cause>>,
) -> Result<(), Cause> {
    let ProcessSettings {
        config,
        settings,
        bound,
        parent,
        clock,
        reports,
    } = inputs;
    let mut signals = StopSignals::new(parent)?;
    if stopping(reports, |cx| signals.poll_stop(cx).map_err(Into::into)).await? {
        return Ok(());
    }
    let live = LiveConfiguration::new(config.duplicate()?);
    let clock: Arc<dyn RuntimeClock> = Arc::new(clock);
    let (context, resolver) = broker::<128, 256>(
        live.clone(),
        gnunet_resolver_broker::Limits::default(),
        native_profile()?,
        clock.clone(),
    )?;
    let source = |name: &'static [u8]| {
        EndpointSource::live(live.clone(), name, context.resolution_context())
    };
    let ports = Ports {
        underlays: settings.underlays.map_gnunet(|()| GnunetPorts {
            core: source(b"core"),
            nse: Some(source(b"nse")),
            peerstore: source(b"peerstore"),
            transport: source(b"transport"),
        }),
        pils: source(b"pils"),
        clock,
        options: settings.options.clone(),
        unix: settings.access,
    };
    let (routes, changes) = Routes::start(settings.underlays.uses_ip(), reports)?;
    let mut notify_ready = std::pin::pin!(notify_ready);
    let mut control = Process {
        signals,
        reports,
        notify: notify_ready.as_mut(),
        resolver: Some(resolver),
        routes,
    };
    let result = foreground::run(
        settings,
        bound,
        ports,
        &mut control,
        &SocketPolicy::default(),
        changes,
    )
    .await
    .map(|_| ());
    foreground::combine_cleanup(result, control.routes.close().err().map(Into::into))
}

struct Process<'a, F> {
    signals: StopSignals,
    reports: &'a Reporter,
    notify: Pin<&'a mut F>,
    resolver: Option<Driver<128, 256>>,
    routes: Routes,
}

impl<'a, F: Future<Output = Result<(), Cause>>> Control for Process<'a, F> {
    type Reports = &'a Reporter;

    fn reports(&self) -> Self::Reports {
        self.reports
    }

    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Cause>> {
        self.signals.poll_stop(cx).map_err(Into::into)
    }

    async fn announce(
        &mut self,
        peer: Ready,
        count: usize,
        settings: &Settings,
    ) -> Result<(), Cause> {
        {
            let mut out = io::stdout().lock();
            write!(out, "READY dht peer=")?;
            for byte in peer.peer {
                write!(out, "{byte:02x}")?;
            }
            writeln!(
                out,
                " wire=0.29.1 listeners={count} core-underlay={} ip-underlay={}",
                settings.underlays.uses_gnunet(),
                settings.underlays.uses_ip()
            )?;
            out.flush()?;
        }
        acknowledge_ready(
            self.notify.as_mut(),
            &mut self.signals,
            self.reports,
            settings.shutdown_grace,
        )
        .await
    }

    fn poll_resolver(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Cause>> {
        let Some(resolver) = self.resolver.as_mut() else {
            return Poll::Pending;
        };
        let reports = self.reports;
        let mut driving = std::pin::pin!(resolver.drive_waiting(None, |event| {
            reports.debug("dht.resolver.activity", format_args!("Resolver: {event:?}"));
        }));
        driving.as_mut().poll(cx).map_ok(|_| ()).map_err(Into::into)
    }

    fn close_resolver(&mut self) -> Result<(), Cause> {
        self.disconnect_resolver()
    }

    fn poll_network(&mut self, cx: &mut Context<'_>) -> Result<(), Cause> {
        Ok(self.routes.poll(cx, self.reports)?)
    }

    fn stopped(&self, report: &Report) -> io::Result<()> {
        let mut out = io::stdout().lock();
        writeln!(out, "STOPPED dht original={report:?}")?;
        out.flush()
    }
}

impl<F> Process<'_, F> {
    fn disconnect_resolver(&mut self) -> Result<(), Cause> {
        if let Some(mut resolver) = self.resolver.take() {
            resolver.disconnect()?;
        }
        Ok(())
    }
}

impl<F> Drop for Process<'_, F> {
    fn drop(&mut self) {
        drop(self.routes.close());
        drop(self.disconnect_resolver());
    }
}

impl Reports for &Reporter {
    fn register(self, cx: &Context<'_>) {
        Reporter::register(self, cx);
    }

    fn failed(self) -> bool {
        Reporter::failed(self)
    }

    #[track_caller]
    fn debug(self, site: &'static str, args: fmt::Arguments<'_>) {
        Reporter::debug(self, site, args);
    }

    #[track_caller]
    fn warning(self, site: &'static str, args: fmt::Arguments<'_>) {
        Reporter::warning(self, site, args);
    }

    fn take_error(self) -> Option<io::Error> {
        Reporter::take_error(self)
    }
}
