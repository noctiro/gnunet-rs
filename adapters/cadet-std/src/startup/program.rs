//! CADET composition for the native service process and its selected diagnostics.
use super::{
    control,
    drive::{self, Inputs, Stage},
    peer,
    reports::Reports,
    resolver::Resolver,
    settings,
    statistics::{self, Policy},
};
use crate::server::Report;
use gnunet_client_host::{EndpointSource, LiveConfiguration};
use gnunet_config::Configuration;
use gnunet_program_host::{
    policy::Level,
    reporting::Reporter,
    service::native::{Context, Readiness},
};
use gnunet_service_runtime::{clock::RuntimeClock, credentials::UnixAccess};
use gnunet_service_startup::StopSignals;
use std::{
    error::Error,
    io::{self, Write},
    sync::Arc,
    task::{Context as TaskContext, Poll},
    time::Duration,
};

pub use super::statistics::{Publisher, PublisherContext};
pub use gnunet_cadet::statistics::{COUNT, GAUGES, NAMES, Snapshot};

/// Native process driver clock capacity for CADET.
pub const CLOCK_SLOTS: usize = 4096;

/// Validated service and publication policy for one native process.
pub struct Settings {
    service: settings::Settings,
    statistics: Policy,
}

impl Settings {
    /// Read the service resource, peer and publication policy before admission.
    ///
    /// # Errors
    /// Returns the original configuration or resource bound failure.
    pub fn read(config: &Configuration) -> Result<Self, Box<dyn Error>> {
        Ok(Self {
            service: settings::Settings::read_with_monotime(config, None)?,
            statistics: Policy::read(config)?,
        })
    }

    /// Credential policy for the local listeners and client connections.
    #[must_use]
    pub fn unix_access(&self) -> UnixAccess {
        self.service.unix
    }

    /// Native deadline budget for each diagnostic publication operation.
    #[must_use]
    pub fn statistics_timeout(&self) -> Duration {
        self.statistics.operation
    }
}

pub(super) struct Control<'a> {
    signals: StopSignals,
    readiness: Option<Readiness<'a>>,
    reports: Reporter,
}

impl Control<'_> {
    pub(super) fn poll_stop(&mut self, cx: &mut TaskContext<'_>) -> Poll<io::Result<()>> {
        self.signals.poll_stop(cx).map_err(io::Error::other)
    }

    pub(super) async fn announce(
        &mut self,
        peer: [u8; 32],
        payload: Option<usize>,
        stopped: bool,
    ) -> Result<(), Box<dyn Error>> {
        let Some(readiness) = self.readiness.take() else {
            return Ok(());
        };
        if stopped {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "CADET stopped before readiness",
            )
            .into());
        }
        if self.reports.failed() {
            return Err(io::Error::other(
                "CADET actual selected logger failed before readiness; original error retained",
            )
            .into());
        }
        self.reports.message(
            Level::INFO,
            "cadet.ready",
            format_args!(
                "CADET actual verified PILS identity and {} owner ready",
                if payload.is_some() {
                    "CORE/PILS/Node"
                } else {
                    "local Server"
                }
            ),
        );
        if self.reports.failed() {
            return Err(io::Error::other(
                "CADET selected readiness diagnostic failed; original error retained",
            )
            .into());
        }
        write_ready(peer, payload)?;
        readiness.signal(&mut self.signals, &self.reports).await
    }
}

fn write_ready(peer: [u8; 32], payload: Option<usize>) -> io::Result<()> {
    let mut out = io::stdout().lock();
    write!(out, "READY cadet peer=")?;
    for byte in peer {
        write!(out, "{byte:02x}")?;
    }
    if let Some(bytes) = payload {
        writeln!(
            out,
            " peer-backend=core-direct monitoring=peers-tunnels-path-tunnel payload-pool-bytes={bytes}"
        )?;
    } else {
        writeln!(out, " peer-backend=unavailable monitoring=unsupported")?;
    }
    out.flush()
}

fn write_stopped(report: Report, peer_enabled: bool) -> io::Result<()> {
    let mut out = io::stdout().lock();
    writeln!(
        out,
        "STOPPED cadet accepted={} inputs={} outputs={} written-frames={} written-bytes={} closed={} local-mq-stopped=true peer-backend={} remote-effects-quiesced=not-claimed",
        report.accepted,
        report.inputs,
        report.outputs,
        report.written_frames,
        report.written_bytes,
        report.closed,
        if peer_enabled {
            "core-direct"
        } else {
            "unavailable"
        }
    )?;
    out.flush()
}

/// Serve the native invocation with its original listeners, diagnostics and parent control.
///
/// The publisher uses the invocation's configuration, Resolver broker and clock.
///
/// # Errors
/// Returns the original setup, service, output or retirement failure.
pub async fn serve<'publisher>(
    context: Context<'_, Settings>,
    publisher: impl FnOnce(PublisherContext) -> Result<Box<dyn Publisher + 'publisher>, Box<dyn Error>>
    + 'publisher,
) -> Result<(), Box<dyn Error>> {
    let Context {
        config,
        settings: Settings {
            service,
            statistics: policy,
        },
        listeners,
        signals,
        clock,
        reports,
        readiness,
    } = context;
    let peer_enabled = service.peer.enabled;
    let reporter = Reports::process(reports.clone());
    let control = control::Control::program(Control {
        signals,
        readiness: Some(readiness),
        reports,
    });
    let clock: Arc<dyn RuntimeClock> = Arc::new(clock);
    let live = LiveConfiguration::new(config.duplicate()?);
    let (resolver, resolution) = Resolver::program(live.clone(), clock.clone())?;
    let source =
        |section: &'static [u8]| EndpointSource::live(live.clone(), section, resolution.clone());
    let pils = source(b"pils");
    let peers = peer::Endpoints {
        core: source(b"core"),
        dht: Some(source(b"dht")),
        transport: source(b"transport"),
        dh: source(b"pils"),
        signing: source(b"pils"),
    };
    let statistics = statistics::Owner::new(
        publisher,
        PublisherContext {
            live,
            resolution,
            clock: clock.clone(),
            operation: policy.operation,
            initial: Snapshot::new(),
        },
        policy.shutdown_grace,
        reporter.clone(),
    );
    let mut outcome = drive::run(
        service,
        listeners,
        Inputs {
            pils,
            peers,
            resolver,
            statistics,
            clock,
            control,
            reports: reporter,
        },
    )
    .await?;
    if let Err(error) = write_stopped(outcome.report, peer_enabled) {
        outcome.failures.record(Stage::Output, Box::new(error));
    }
    outcome.finish().map(|_| ())
}
