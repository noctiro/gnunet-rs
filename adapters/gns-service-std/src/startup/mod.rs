//! Hosted GNS lifecycle for a caller that owns listeners and run control.

mod control;
mod diagnostics;
mod embedded;
mod resolver;
mod settings;

pub use control::{Control, Reports, Stopped};
pub use embedded::{
    DnsBootstrap, EmbeddedDns, EmbeddedInputs, ExpiryCheckpoint, LocalEndpoints, run_embedded,
};
pub use settings::Settings;

use crate as host;
use crate::{
    Manager,
    auxiliary::{self, NameserverLookup, dns, registry, system},
    dependencies,
    expiry_checkpoint::{Location, Recovery},
    server::{self, Event, Server},
};
use control::stop_requested;
use diagnostics::{Failure, Observations, observe};
use gnunet_client_host::{EndpointSource, LiveConfiguration};
use gnunet_config::Configuration;
use gnunet_resolver_broker::{broker, native_profile};
use gnunet_service_runtime::{
    BoundListeners, clock::RuntimeClock, network::SocketPolicy, service::ShutdownMode,
};
use gnunet_types::Error as Fault;
use resolver::{Resolver, State};
use settings::{ExpiryLocation, Policy};
use std::{
    future::{Future, poll_fn},
    path::Path,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::{Instant, Sleep};

/// An original initialization, runtime, or retirement failure.
pub type Cause = Box<dyn std::error::Error>;

const RECOVERY_DELAY: Duration = Duration::from_secs(1);

struct Timer {
    hard: Instant,
    alarm: Pin<Box<Sleep>>,
}
impl Timer {
    fn new(duration: Duration) -> Result<Self, Cause> {
        let hard = Instant::now()
            .checked_add(duration)
            .ok_or("GNS native target overflow")?;
        Ok(Self {
            hard,
            alarm: Box::pin(tokio::time::sleep_until(hard)),
        })
    }
    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        Instant::now() >= self.hard || self.alarm.as_mut().poll(cx).is_ready()
    }
}

enum Serving {
    Active,
    Draining(Timer),
}

impl Serving {
    fn is_active(&self) -> bool {
        matches!(self, Self::Active)
    }

    fn expired(&mut self, cx: &mut Context<'_>) -> bool {
        match self {
            Self::Active => false,
            Self::Draining(timer) => timer.expired(cx),
        }
    }

    fn poll_stop(
        &self,
        control: &mut impl Control,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), Cause>> {
        match self {
            Self::Active => control.poll_stop(cx),
            Self::Draining(_) => control.poll_escalation(cx),
        }
    }
}

/// Validated configuration and original resources of one GNS service.
pub struct Inputs<'a> {
    /// Checked GNS policy, resource limits and their original configuration.
    pub settings: &'a Settings<'a>,
    /// Listeners retained by the caller through local retirement.
    pub bound: &'a BoundListeners,
    /// Common native clock used by IPC and dependencies.
    pub clock: Arc<dyn RuntimeClock>,
    /// Authority used by every direct DNS egress socket.
    pub socket_policy: SocketPolicy,
}

/// Serve official GNS IPC for a standalone deployment on the caller's
/// I/O-enabled Tokio runtime. Dependencies and DNS bootstrap come from the
/// service configuration and the host's native settings.
///
/// Stop control remains live through startup. Once serving, retire the original
/// local work before closing the original Resolver connection.
///
/// # Errors
/// Returns the initiating failure and any independent cleanup failures.
pub async fn run(input: Inputs<'_>, control: &mut impl Control) -> Result<(), Cause> {
    let Inputs {
        settings,
        bound,
        clock,
        socket_policy,
    } = input;
    if stop_requested(control.reports(), control).await? {
        return Ok(());
    }
    let policy = &settings.policy;
    let files_registry = (settings.protocols.is_some() || settings.services.is_some()).then(|| {
        registry::Files::from_paths(
            settings.protocols.as_deref(),
            settings.services.as_deref(),
            policy.registry,
        )
        .map_err(Arc::new)
    });
    let (dns, nameserver_lookup) = settings.dns(clock.clone(), socket_policy)?;
    let expiry: Option<Location<&Path>> = match &settings.expiry {
        ExpiryLocation::Direct(directory) => Some(Location::Direct(directory)),
        ExpiryLocation::Managed(location) => Some(Location::Managed {
            root: &location.root,
            directory: &location.directory,
        }),
        ExpiryLocation::Volatile => None,
    };
    run_prepared(
        Prepared {
            policy,
            bound,
            clock,
            resolver: LiveConfiguration::new(settings.configuration.duplicate()?),
            dependencies: Dependencies::Configured {
                config: settings.configuration,
                interception: settings.interception,
            },
            dns,
            nameserver_lookup,
            files_registry,
            expiry,
        },
        control,
    )
    .await
}

enum Dependencies<'a> {
    Configured {
        config: &'a Configuration,
        interception: Option<crate::interceptor::Limits>,
    },
    Private(LocalEndpoints),
}

struct Prepared<'a> {
    policy: &'a Policy,
    bound: &'a BoundListeners,
    clock: Arc<dyn RuntimeClock>,
    resolver: LiveConfiguration,
    dependencies: Dependencies<'a>,
    dns: dns::RecursiveDns,
    nameserver_lookup: NameserverLookup,
    files_registry: Option<Result<registry::Files, Arc<registry::Error>>>,
    expiry: Option<Location<&'a Path>>,
}

async fn run_prepared(input: Prepared<'_>, control: &mut impl Control) -> Result<(), Cause> {
    let mut resolver_report = State::default();
    let result = drive(input, control, &mut resolver_report).await;
    resolver_report.finish(result)
}

async fn drive(
    input: Prepared<'_>,
    control: &mut impl Control,
    resolver_report: &mut State,
) -> Result<(), Cause> {
    let Prepared {
        policy,
        bound,
        clock: source_clock,
        resolver: live,
        dependencies,
        dns,
        nameserver_lookup,
        files_registry,
        expiry,
    } = input;
    let reports = control.reports();
    if stop_requested(reports, control).await? {
        return Ok(());
    }
    let recovery = if let Some(location) = expiry {
        // Once admitted, finish the original open even if a stop arrives.
        // Poll stop again before installing the cut, starting the commit
        // worker, or granting readiness.
        let opened = Recovery::prepare_hosted(policy.core, location).await;
        let stopped = stop_requested(reports, control).await;
        match (opened, stopped) {
            (Ok(recovery), Ok(false)) => Some(recovery),
            (Ok(_), Ok(true)) => return Ok(()),
            (Err(original), Err(signal)) => {
                return Err(Box::new(Failure {
                    original: Some(original.into()),
                    signal: Some(signal),
                    ..Failure::default()
                }));
            }
            (Err(error), _) => return Err(error.into()),
            (_, Err(error)) => return Err(error),
        }
    } else {
        None
    };
    let mut observations = Observations::default();
    let (context, driver) = broker::<128, 256>(
        live.clone(),
        policy.resolver,
        native_profile()?,
        source_clock.clone(),
    )?;
    let mut resolver = Resolver::new(driver, resolver_report);
    let (sources, interception) = match dependencies {
        Dependencies::Configured {
            config,
            interception,
        } => {
            let resolution = context.resolution_context();
            let interception = interception.map(|limits| {
                (
                    EndpointSource::live(live.clone(), b"dns", resolution.clone()),
                    config,
                    limits,
                )
            });
            let sources = dependencies::Sources {
                namecache: EndpointSource::live(live.clone(), b"namecache", resolution.clone()),
                revocation: EndpointSource::live(live.clone(), b"revocation", resolution.clone()),
                dht: EndpointSource::live(live, b"dht", resolution),
            };
            (sources, interception)
        }
        Dependencies::Private(endpoints) => (endpoints.sources(&source_clock), None),
    };
    let system = system::Factory::new(context, source_clock.clone(), policy.system)?;
    let auxiliary = match files_registry {
        Some(files) => auxiliary::Auxiliary::with_registry(system, dns, files)?,
        None => auxiliary::Auxiliary::with_system_registry(system, dns)?,
    }
    .with_nameserver_lookup(nameserver_lookup);
    if let Some(error) = auxiliary.registry_preparation_error() {
        observations.initial_registry = Some(Arc::clone(error));
        reports.warning(
            "gns.registry.unavailable",
            format_args!("GNS protocol and service registry unavailable ({error})"),
        );
    }
    let mut domains = dependencies::Domains::new();
    let provider = dependencies::Backend::new(
        &mut domains,
        sources,
        source_clock.clone(),
        policy.dependency_limits,
        auxiliary,
    )
    .map_err(dependencies::Error::into_owned)?;
    let mut instance = host::Instance::new();
    let mut manager = match recovery {
        Some(recovery) => {
            Manager::with_checkpoint_recovery(&mut instance, provider, policy.refresh, recovery)?
        }
        None => Manager::new_with_refresh(&mut instance, provider, policy.core, policy.refresh)?,
    };
    let mut frontend = server::Instance::new();
    let mut server = Server::new(
        &mut frontend,
        &mut manager,
        source_clock,
        policy.options.clone(),
        policy.access,
        policy.frontend,
    )?;
    if let Some((source, config, limits)) = interception {
        server.enable_interception(source, config.duplicate()?, limits)?;
    }
    let listeners = bound.listeners();
    let mut failure = Failure {
        observations,
        ..Failure::default()
    };
    let mut recover: Option<Timer> = None;
    let mut resolver_backoff: Option<Timer> = None;
    let mut serving = Serving::Active;
    let mut cursor = false;
    let outcome: Result<(), Cause> = async {
        if stop_requested(reports, control).await? {
            return Ok(());
        }
        control.announce(policy.shutdown_grace).await?;
        loop {
            enum Turn {
                Activity,
                Stop,
                Expired,
                Stopped,
                Failed,
            }
            let turn = poll_fn(|cx| -> Poll<Result<Turn, Cause>> {
                if serving.expired(cx) {
                    return Poll::Ready(Ok(Turn::Expired));
                }
                reports.register(cx);
                if reports.failed() {
                    return Poll::Ready(Ok(Turn::Stop));
                }
                if let Poll::Ready(result) = serving.poll_stop(control, cx) {
                    match result {
                        Ok(()) => {}
                        Err(error) => failure.signal = Some(error),
                    }
                    return Poll::Ready(Ok(Turn::Stop));
                }
                // Native source/query guards precede any canonical-capability use.
                if let Some(event) = server.poll_native_guard(cx)? {
                    let stopped = matches!(event, Event::Stopped);
                    if observe(event, reports, &mut failure.observations)
                        && serving.is_active()
                        && recover.is_none()
                    {
                        recover = Some(Timer::new(RECOVERY_DELAY)?);
                    }
                    return Poll::Ready(Ok(if stopped {
                        Turn::Stopped
                    } else {
                        Turn::Activity
                    }));
                }
                if recover.as_mut().is_some_and(|timer| timer.expired(cx)) {
                    recover = None;
                    if let Err(error) = server.recover_clock() {
                        failure.observations.frontend(error, reports);
                        recover = Some(Timer::new(RECOVERY_DELAY)?);
                    }
                    if !reports.failed()
                        && let Err(error) = server.provider_mut().recover_cache_ports()
                    {
                        failure.observations.native(error, reports);
                        recover = Some(Timer::new(RECOVERY_DELAY)?);
                    }
                    if !reports.failed()
                        && let Err(error) = server.provider_mut().recover_dht_ports()
                    {
                        failure.observations.native(error, reports);
                        recover = Some(Timer::new(RECOVERY_DELAY)?);
                    }
                    return Poll::Ready(Ok(Turn::Activity));
                }
                let mut activity = false;
                for offset in 0..2 {
                    if reports.failed() {
                        return Poll::Ready(Ok(Turn::Stop));
                    }
                    if serving.expired(cx) {
                        return Poll::Ready(Ok(Turn::Expired));
                    }
                    if (usize::from(cursor) + offset) % 2 == 0 {
                        if resolver_backoff
                            .as_mut()
                            .is_some_and(|timer| !timer.expired(cx))
                        {
                            continue;
                        }
                        resolver_backoff = None;
                        match resolver.poll(cx, reports) {
                            Poll::Pending => {}
                            Poll::Ready(Ok(_)) => activity = true,
                            Poll::Ready(Err(error)) => {
                                reports.warning(
                                    "gns.resolver.failed",
                                    format_args!(
                                        "GNS shared Resolver remains the original owner: {error}"
                                    ),
                                );
                                failure.observations.resolver_errors =
                                    failure.observations.resolver_errors.saturating_add(1);
                                if failure.observations.first_resolver.is_none() {
                                    failure.observations.first_resolver = Some(error)
                                }
                                resolver_backoff = Some(Timer::new(RECOVERY_DELAY)?);
                                if serving.is_active() {
                                    recover = Some(Timer::new(RECOVERY_DELAY)?);
                                }
                                activity = true;
                            }
                        }
                    } else if let Poll::Ready(result) = server.poll(cx, &listeners) {
                        match result {
                            Ok(event) => {
                                let stopped = matches!(event, Event::Stopped);
                                if observe(event, reports, &mut failure.observations)
                                    && serving.is_active()
                                    && recover.is_none()
                                {
                                    recover = Some(Timer::new(RECOVERY_DELAY)?);
                                }
                                if stopped {
                                    return Poll::Ready(Ok(Turn::Stopped));
                                }
                                activity = true;
                            }
                            Err(error) => {
                                failure.running = Some(error);
                                return Poll::Ready(Ok(Turn::Failed));
                            }
                        }
                    }
                }
                if activity {
                    Poll::Ready(Ok(Turn::Activity))
                } else {
                    Poll::Pending
                }
            })
            .await?;
            cursor = !cursor;
            match turn {
                Turn::Activity => tokio::task::yield_now().await,
                Turn::Stopped | Turn::Failed => break,
                Turn::Expired => {
                    server.force_stop();
                    break;
                }
                Turn::Stop => {
                    recover = None;
                    if !reports.failed()
                        && failure.signal.is_none()
                        && serving.is_active()
                        && policy.options.shutdown == ShutdownMode::Soft
                    {
                        serving = Serving::Draining(Timer::new(policy.shutdown_grace)?);
                        server.request_stop(ShutdownMode::Soft);
                    } else {
                        server.force_stop();
                        break;
                    }
                }
            }
        }
        Ok(())
    }
    .await;
    failure.original = outcome.err();
    // No post-Server error path bypasses retirement. No fresh query/provider is
    // admitted here; original operation/native deadlines remain unchanged.
    server.force_stop();
    while !failure.observations.local_closed {
        let result = poll_fn(|cx| {
            if let Some(event) = server.poll_native_guard(cx)? {
                return Poll::Ready(Ok(event));
            }
            reports.register(cx);
            match server.poll(cx, &[]) {
                Poll::Ready(result) => Poll::Ready(result),
                Poll::Pending => {
                    // Only the still-original Driver's retained debts are driven.
                    // A failed logger gates all further Resolver/native admissions.
                    if !reports.failed() {
                        let ready = resolver_backoff
                            .as_mut()
                            .is_none_or(|timer| timer.expired(cx));
                        if ready {
                            match resolver.poll(cx, reports) {
                                Poll::Ready(Err(error)) => {
                                    failure.observations.resolver_errors =
                                        failure.observations.resolver_errors.saturating_add(1);
                                    if failure.observations.first_resolver.is_none() {
                                        failure.observations.first_resolver = Some(error)
                                    }
                                    resolver_backoff =
                                        Some(Timer::new(RECOVERY_DELAY).map_err(|_| {
                                            server::Error::Protocol(Fault::Overflow)
                                        })?);
                                    cx.waker().wake_by_ref();
                                }
                                Poll::Ready(Ok(_)) => cx.waker().wake_by_ref(),
                                Poll::Pending => {}
                            }
                        }
                    }
                    Poll::Pending
                }
            }
        })
        .await;
        match result {
            Ok(event) => {
                observe(event, reports, &mut failure.observations);
            }
            Err(error) => {
                failure.cleanup_errors = failure.cleanup_errors.saturating_add(1);
                if failure.cleanup.is_none() {
                    failure.cleanup = Some(error)
                }
                // All original hard guards still execute on the next turn. This is
                // bounded by existing operation bounds, never a renewed grace.
                tokio::task::yield_now().await;
            }
        }
    }
    failure.observations.provider = Some(server.manager().provider().report().into_owned());
    failure.observations.refresh = Some(server.manager().refresh_stats());
    drop(server);
    resolver.close();
    failure.output = control
        .stopped(Stopped {
            local_closed: failure.observations.local_closed,
            provider: failure.observations.provider.as_ref(),
            refresh: failure.observations.refresh.as_ref(),
        })
        .err();
    reports.debug(
        "gns.stopped",
        format_args!("GNS actual retirement {:?}", failure.observations),
    );
    failure.logging = reports.take_error();
    if failure.failed() {
        Err(Box::new(failure))
    } else {
        Ok(())
    }
}
