//! Host-owned native IPC and lifecycle for the ordinary NAT service.
use super::{Drive, Turn, settings, turn};
use crate::{
    Failure,
    server::{self, Event, Progress, Report, Server},
    settings::Reversal,
};
use gnunet_config::Configuration;
use gnunet_resolver_broker::{BrokerError, LiveConfiguration};
use gnunet_service_runtime::{
    BoundListeners, clock::RuntimeClock, network::SocketPolicy, network_change::NetworkChanges,
    service::ShutdownMode,
};
use std::{
    error::Error,
    fmt,
    future::{Future, poll_fn},
    io,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::time::Instant;

/// Original settings and capabilities for one host-owned NAT service.
pub struct EmbeddedSettings<'a> {
    /// Official configuration and listener namespace.
    pub config: &'a Configuration,
    /// The owning node's runtime clock.
    pub clock: Arc<dyn RuntimeClock>,
    /// Native interface change hints.
    pub changes: NetworkChanges,
    /// Original egress policy for newly allocated Internet sockets.
    pub socket_policy: SocketPolicy,
    /// Selected NAT reversal authority.
    pub reversal: Reversal,
}

struct ListeningPlan<'a> {
    config: &'a Configuration,
    listener: settings::ListenerSettings,
    providers: settings::ProviderSettings,
    clock: Arc<dyn RuntimeClock>,
    changes: NetworkChanges,
    socket_policy: SocketPolicy,
}

impl<'a> ListeningPlan<'a> {
    fn prepare(settings: EmbeddedSettings<'a>) -> Result<Self, Failure> {
        let EmbeddedSettings {
            config,
            clock,
            changes,
            socket_policy,
            reversal,
        } = settings;
        if config.have_value(server::Mode::Nat.service(), b"USERNAME") {
            return Err("embedded NAT requires the host's current account".into());
        }
        if reversal.uses_programs() && socket_policy.is_protected() {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "NAT helper processes cannot apply the application's socket protection",
            )
            .into());
        }
        let (listener, providers) = settings::embedded(config, reversal)?;
        Ok(Self {
            config,
            listener,
            providers,
            clock,
            changes,
            socket_policy,
        })
    }
}

/// Failures observed on the same original service exit.
#[derive(Debug, Default)]
pub struct EmbeddedFailure {
    /// Startup, observer or original service-drive error.
    pub original: Option<Failure>,
    /// Error retiring existing provider work.
    pub retirement: Option<Failure>,
    /// Error disconnecting the original Resolver connection.
    pub resolver: Option<BrokerError>,
    /// Errors closing owned listener paths.
    pub listeners: Vec<io::Error>,
    /// Original report if provider cleanup remains incomplete.
    pub incomplete: Option<Report>,
}

impl fmt::Display for EmbeddedFailure {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NAT service retirement {self:?}")
    }
}

impl Error for EmbeddedFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.original
            .as_deref()
            .or(self.retirement.as_deref())
            .or(self.resolver.as_ref().map(|error| error as &dyn Error))
            .or(self.listeners.first().map(|error| error as &dyn Error))
    }
}

impl EmbeddedFailure {
    fn finish(self, report: Report) -> Result<Report, Failure> {
        if self.source().is_some() || self.incomplete.is_some() {
            Err(Box::new(self))
        } else {
            Ok(report)
        }
    }
}

/// Run official NAT registration and native discovery in the caller's runtime.
/// Interface scans, STUN and UPnP follow the provided egress policy. Privileged
/// reversal uses the explicit helper authority. A protected socket policy and
/// process helpers are incompatible and are rejected before binding.
pub async fn serve_embedded(
    settings: EmbeddedSettings<'_>,
    ready: impl FnOnce(&BoundListeners) -> io::Result<()>,
    stop: impl Future<Output = io::Result<()>>,
    mut observe: impl FnMut(Event),
) -> Result<Report, Failure> {
    let mut stop = std::pin::pin!(stop);
    let bind = async {
        let plan = ListeningPlan::prepare(settings)?;
        let listeners = BoundListeners::bind_configured(
            plan.config,
            server::Mode::Nat.service(),
            plan.listener.ports.unix.into(),
        )
        .await?;
        Ok::<_, Failure>((plan, listeners))
    };
    let Some(result) = until_stop(bind, stop.as_mut()).await? else {
        return Ok(Report::default());
    };
    let (plan, mut bound) = result?;
    let mut failures = EmbeddedFailure::default();
    let result = serve_listening(
        plan,
        &bound,
        ready,
        stop.as_mut(),
        &mut observe,
        &mut failures,
    )
    .await;
    failures.listeners = bound.close().err().unwrap_or_default();
    let report = match result {
        Ok(report) => report,
        Err(error) => {
            failures.original = Some(error);
            Report::default()
        }
    };
    failures.finish(report)
}

async fn serve_listening(
    plan: ListeningPlan<'_>,
    bound: &BoundListeners,
    ready: impl FnOnce(&BoundListeners) -> io::Result<()>,
    mut stop: Pin<&mut impl Future<Output = io::Result<()>>>,
    observe: &mut impl FnMut(Event),
    failures: &mut EmbeddedFailure,
) -> Result<Report, Failure> {
    let ListeningPlan {
        config,
        listener,
        providers,
        clock,
        changes,
        socket_policy,
    } = plan;
    if until_stop(std::future::ready(()), stop.as_mut())
        .await?
        .is_none()
    {
        return Ok(Report::default());
    }
    let service_config = config.duplicate()?;
    let live = LiveConfiguration::new(config.duplicate()?);
    let profile = gnunet_resolver_broker::native_profile()?;
    let (context, mut resolver) =
        gnunet_resolver_broker::broker::<64, 1024>(live, providers.resolver, profile, clock)?;
    let mut server = match Server::new_discovery(
        service_config,
        providers.discovery,
        providers.core,
        listener.native,
        listener.ports,
        server::ProviderPorts {
            resolver: context.resolution_context(),
            changes,
            socket_policy,
        },
    ) {
        Ok(server) => server,
        Err(error) => {
            failures.resolver = resolver.disconnect().err();
            return Err(error);
        }
    };
    let result = async {
        let publish = async { ready(bound) };
        let Some(readiness) = until_stop(publish, stop.as_mut()).await? else {
            return Ok(());
        };
        readiness?;
        let listeners = bound.listeners();
        let mut until = None;
        let mut auxiliary_first = false;
        loop {
            let check_stop = |cx: &mut Context<'_>| {
                if until.is_some() {
                    Poll::Pending
                } else {
                    stop.as_mut().poll(cx).map_err(Into::into)
                }
            };
            let progress = turn(
                Drive {
                    server: &mut server,
                    listeners: &listeners,
                    until,
                    auxiliary_first,
                },
                check_stop,
                &mut *observe,
                async {
                    resolver.drive_waiting(until, |_| {}).await?;
                    Ok(())
                },
            )
            .await?;
            auxiliary_first = !auxiliary_first;
            match progress {
                Turn::Stop => {
                    let deadline = Instant::now()
                        .checked_add(listener.grace)
                        .ok_or("NAT retirement deadline overflow")?;
                    server.request_shutdown(ShutdownMode::Soft);
                    until = Some(deadline);
                }
                Turn::Server(Progress::Stopped | Progress::WaitDeadline) => break Ok(()),
                Turn::Auxiliary | Turn::Server(Progress::Activity) => {}
            }
        }
    }
    .await;
    server.abort(observe);
    failures.retirement = poll_fn(|cx| server.poll_retirement(cx, observe))
        .await
        .err();
    let report = server.report();
    failures.incomplete = (report.pending != 0 || report.unresolved != 0).then_some(report);
    failures.resolver = resolver.disconnect().err();
    result.map(|()| report)
}

async fn until_stop<T>(
    work: impl Future<Output = T>,
    mut stop: Pin<&mut impl Future<Output = io::Result<()>>>,
) -> io::Result<Option<T>> {
    let mut work = std::pin::pin!(work);
    poll_fn(|cx| {
        if let Poll::Ready(result) = stop.as_mut().poll(cx) {
            return Poll::Ready(result.map(|()| None));
        }
        work.as_mut().poll(cx).map(|result| Ok(Some(result)))
    })
    .await
}

#[cfg(all(test, unix, feature = "reversal"))]
mod tests {
    use super::*;
    use crate::{helpers::Paths, settings::HelperPrograms};
    use gnunet_service_runtime::clock::SystemClock;
    use std::path::PathBuf;

    #[test]
    fn helper_authority_requires_absolute_file_paths() -> io::Result<()> {
        let root = std::env::current_dir()?;
        for server in [PathBuf::from("gnunet-helper-nat-server"), root.clone()] {
            let selected = HelperPrograms::new(server, root.join("gnunet-helper-nat-client"));
            if !matches!(selected, Err(error) if error.kind() == io::ErrorKind::InvalidInput) {
                return Err(io::Error::other(
                    "accepted a relative or directory helper path",
                ));
            }
        }
        Ok(())
    }

    #[test]
    fn protected_socket_policy_rejects_helpers_before_binding() -> Result<(), Failure> {
        let config = Configuration::default();
        let runtime = tokio::runtime::Builder::new_current_thread().build()?;
        let result = runtime.block_on(serve_embedded(
            EmbeddedSettings {
                config: &config,
                clock: Arc::new(SystemClock),
                changes: NetworkChanges::default(),
                socket_policy: SocketPolicy::protected(|_| Ok(())),
                // Validation of deployment paths is separate. No executable
                // file or native I/O driver is needed for policy rejection.
                reversal: Reversal::Programs(HelperPrograms {
                    paths: Paths {
                        server: "observer".into(),
                        client: "sender".into(),
                    },
                }),
            },
            |_| Err(io::Error::other("protected NAT reached readiness")),
            std::future::pending(),
            |_| {},
        ));
        if !matches!(result, Err(error) if error.downcast_ref::<io::Error>()
            .is_some_and(|error| error.kind() == io::ErrorKind::Unsupported))
        {
            return Err(
                "NAT helper and protected socket policy were not rejected at startup".into(),
            );
        }
        Ok(())
    }
}
