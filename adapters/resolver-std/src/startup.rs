//! Resolver assembly using official service configuration and one DNS authority.
mod configuration;
mod upstreams;
#[cfg(any(feature = "system-dns", not(any(target_os = "macos", windows))))]
use crate::MachineDiagnostic;
#[cfg(feature = "system-dns")]
use crate::SystemDns;
use crate::{
    DnsBackend, Host, HostSettings, HostStorage, Limits, MachineInputs, Ports, Report,
    storage::{Geometry, Store},
};
#[cfg(unix)]
pub use configuration::ConfiguredIdentityMismatch;
pub use configuration::{
    SECTION, configuration, native_family, unix_access, verify_configured_identity,
};
use gnunet_config::Configuration;
use gnunet_idna::{Backend, NativeProfile, Workspace};
use gnunet_resolver_service_core::storage::Limits as CoreLimits;
#[cfg(unix)]
use gnunet_service_runtime::Activation;
use gnunet_service_runtime::{BoundListeners, service_options};
use gnunet_service_runtime::{
    clock::{RuntimeClock, SystemClock},
    network::SocketPolicy,
    service::ShutdownMode,
};
use std::{
    error::Error,
    future::{Future, poll_fn},
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::Poll,
};
pub use upstreams::{
    UpstreamChanges, UpstreamSnapshot, UpstreamUpdates, Upstreams, upstream_updates,
};
/// Run the same real owner under an already selected process identity. This
/// embedding path uses actual native UTC and introduces no daemonization or
/// process-wide privilege mutation; standard binaries prepare listeners before
/// USERNAME and pass their clock to `serve_standalone`.
#[cfg(unix)]
pub async fn foreground(
    config: &Configuration,
    activation: Activation,
    files: MachineInputs,
    endpoints: &[SocketAddr],
    ready: impl FnOnce(&BoundListeners) -> io::Result<()>,
    shutdown: impl Future<Output = io::Result<()>>,
    observe: impl FnMut(crate::SocketEvent),
) -> Result<Report, Box<dyn Error>> {
    verify_configured_identity(config)?;
    let unix = unix_access(config)?;
    let listeners = BoundListeners::prepare_before_identity(config, SECTION, activation)?;
    let listeners = listeners.finish_with_access(unix.into()).await?;
    serve_datagram(
        ListeningSettings {
            config,
            listeners,
            clock: Arc::new(SystemClock),
        },
        DatagramInputs::new(files, endpoints),
        |bound| std::future::ready(ready(bound)),
        shutdown,
        observe,
    )
    .await
}

/// Run official Resolver IPC over configured native TCP, using the same bounded
/// protocol engine, machine inputs, DNSSTUB and cleanup as the listening entry.
/// The selected process account must already be active; this does not launch a
/// supervisor, detach, impersonate or accept local-socket activation handles.
pub async fn foreground_tcp(
    config: &Configuration,
    files: MachineInputs,
    endpoints: &[SocketAddr],
    ready: impl FnOnce(&BoundListeners) -> io::Result<()>,
    shutdown: impl Future<Output = io::Result<()>>,
    observe: impl FnMut(crate::SocketEvent),
) -> Result<Report, Box<dyn Error>> {
    verify_configured_identity(config)?;
    let listeners = BoundListeners::bind_tcp(config, SECTION)?;
    serve_datagram(
        ListeningSettings {
            config,
            listeners,
            clock: Arc::new(SystemClock),
        },
        DatagramInputs::new(files, endpoints),
        |bound| std::future::ready(ready(bound)),
        shutdown,
        observe,
    )
    .await
}

/// Run configured local and TCP IPC on every native platform under the already
/// selected process account. This owns real AF_UNIX nodes and their native
/// filesystem policy, with the same Resolver engine, machine inputs and teardown
/// as other listening entries. It never adopts activation, detaches, changes
/// process identity or substitutes a TCP listener for a configured local path.
pub async fn foreground_configured(
    config: &Configuration,
    inputs: MachineInputs,
    endpoints: &[SocketAddr],
    ready: impl FnOnce(&BoundListeners) -> io::Result<()>,
    shutdown: impl Future<Output = io::Result<()>>,
    observe: impl FnMut(crate::SocketEvent),
) -> Result<Report, Box<dyn Error>> {
    let listeners = bind_configured(config).await?;
    serve_datagram(
        ListeningSettings {
            config,
            listeners,
            clock: Arc::new(SystemClock),
        },
        DatagramInputs::new(inputs, endpoints),
        |bound| std::future::ready(ready(bound)),
        shutdown,
        observe,
    )
    .await
}

/// Explicit DNS authority for an embedded Resolver.
pub enum EmbeddedDns<'a> {
    /// Hosts, DNS cache and UDP pipeline.
    Datagram(DatagramInputs<'a>),
    /// Delegate names, search and results to the operating system.
    #[cfg(feature = "system-dns")]
    System(SystemDns),
}

/// Startup data and socket policy for the datagram backend.
pub struct DatagramInputs<'a> {
    /// Hosts and resolver literals.
    pub inputs: MachineInputs,
    /// Additional servers, including original port and IPv6 scope.
    pub endpoints: &'a [SocketAddr],
    /// Live snapshots replace the startup endpoints, including revocation.
    pub updates: UpstreamChanges,
    /// Prepare original upstream UDP sockets and their replacements.
    pub socket_policy: SocketPolicy,
}

impl<'a> DatagramInputs<'a> {
    /// Use fixed startup inputs and the default upstream socket policy.
    pub fn new(inputs: MachineInputs, endpoints: &'a [SocketAddr]) -> Self {
        Self {
            inputs,
            endpoints,
            updates: UpstreamChanges::default(),
            socket_policy: SocketPolicy::default(),
        }
    }
}

/// Explicit inputs for a Resolver owned by another application's runtime.
pub struct EmbeddedSettings<'a> {
    /// Service configuration containing the selected `resolver` listeners and policy.
    pub config: &'a Configuration,
    /// Exclusive UDP or system-policy backend.
    pub dns: EmbeddedDns<'a>,
    /// The application's shared logical clock. The service reserves its own subscription.
    pub clock: Arc<dyn RuntimeClock>,
}

/// Bind configured listeners without activation and drive the normal Resolver service.
/// The caller supplies an active Tokio I/O and time driver, readiness publication and
/// the stop future. An already requested stop bypasses binding and construction.
/// A stop during startup cancels pending binding or readiness, closes owned listeners,
/// and returns the actual report, or a zero report before a Host was constructed.
/// Readiness runs after Host, inputs and listeners are prepared. The callback's future
/// must tolerate cancellation if it is still pending when a stop is requested.
/// The caller controls the configured local endpoint namespace throughout binding.
pub async fn serve_embedded<Ready: Future<Output = io::Result<()>>>(
    settings: EmbeddedSettings<'_>,
    ready: impl FnOnce(&BoundListeners) -> Ready,
    shutdown: impl Future<Output = io::Result<()>>,
    observe: impl FnMut(crate::SocketEvent),
) -> Result<Report, Box<dyn Error>> {
    let mut shutdown = std::pin::pin!(shutdown);
    let Some(listeners) = until_stop(shutdown.as_mut(), bind_configured(settings.config)).await?
    else {
        return Ok(Report::default());
    };
    let EmbeddedSettings { config, dns, clock } = settings;
    serve_listening(
        ListeningSettings {
            config,
            clock,
            listeners,
        },
        Lifecycle::Embedded,
        || Ok(dns),
        ready,
        shutdown,
        observe,
    )
    .await
}

async fn bind_configured(config: &Configuration) -> Result<BoundListeners, Box<dyn Error>> {
    verify_configured_identity(config)?;
    let access = unix_access(config)?;
    BoundListeners::bind_configured(config, SECTION, access.into()).await
}

enum Lifecycle {
    Foreground,
    Embedded,
}

/// Finished IPC listeners, the configuration they belong to and the service clock.
pub struct ListeningSettings<'a> {
    /// Service configuration containing the Resolver policy.
    pub config: &'a Configuration,
    /// Finished listeners; the service owns their cleanup.
    pub listeners: BoundListeners,
    /// The clock from which the host reserves a subscription.
    pub clock: Arc<dyn RuntimeClock>,
}

enum Completion {
    StoppedBeforeConstruction,
    Constructed,
}

async fn stop_requested(
    mut shutdown: Pin<&mut impl Future<Output = io::Result<()>>>,
) -> io::Result<bool> {
    poll_fn(|cx| {
        Poll::Ready(match shutdown.as_mut().poll(cx) {
            Poll::Ready(result) => result.map(|()| true),
            Poll::Pending => Ok(false),
        })
    })
    .await
}

async fn until_stop<T, E: Into<Box<dyn Error>>>(
    mut shutdown: Pin<&mut impl Future<Output = io::Result<()>>>,
    operation: impl Future<Output = Result<T, E>>,
) -> Result<Option<T>, Box<dyn Error>> {
    let mut operation = std::pin::pin!(operation);
    poll_fn(|cx| {
        if let Poll::Ready(result) = shutdown.as_mut().poll(cx) {
            return Poll::Ready(result.map(|()| None).map_err(Into::into));
        }
        operation
            .as_mut()
            .poll(cx)
            .map(|result| result.map(Some).map_err(Into::into))
    })
    .await
}

#[derive(Debug)]
/// Independent construction/drive, host cleanup and endpoint cleanup failures.
pub struct ForegroundFailure {
    /// Original configuration, construction or drive failure.
    pub original: Option<Box<dyn Error>>,
    /// Independent Immediate host cleanup failure, if a host was constructed.
    pub cleanup: Option<crate::HostError>,
    /// Failed endpoint removal and its original retry owner, after socket close.
    pub listener_cleanup: Option<ListenerCleanupFailure>,
    /// Actual host counters; absent when host construction never completed.
    pub report: Option<Report>,
}
/// Endpoint cleanup failure retaining the original file-object/inode owners.
#[derive(Debug)]
pub struct ListenerCleanupFailure {
    /// Errors observed on the first explicit close, in path visitation order.
    pub errors: Vec<io::Error>,
    /// Original failed node owners. Retry `remaining.close()` after resolving
    /// the native error; this set no longer has live listening sockets.
    pub remaining: BoundListeners,
}
impl std::fmt::Display for ForegroundFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Resolver foreground did not settle")?;
        if let Some(error) = &self.original {
            write!(f, ": {error}")?;
        }
        if let Some(error) = &self.cleanup {
            write!(f, "; independent cleanup: {error}")?;
        }
        if let Some(cleanup) = &self.listener_cleanup {
            write!(f, "; endpoint cleanup: {:?}", cleanup.errors)?;
        }
        write!(f, "; actual report: {:?}", self.report)
    }
}
impl Error for ForegroundFailure {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.original
            .as_deref()
            .or_else(|| {
                self.cleanup
                    .as_ref()
                    .map(|error| error as &(dyn Error + 'static))
            })
            .or_else(|| {
                self.listener_cleanup
                    .as_ref()?
                    .errors
                    .first()
                    .map(|error| error as &(dyn Error + 'static))
            })
    }
}
/// Run the datagram backend with finished listeners. Await the caller's
/// readiness publication after initialization and before accepting requests.
/// Construction and publication failures retain host and listener cleanup errors.
pub async fn serve_datagram<Ready: Future<Output = io::Result<()>>>(
    settings: ListeningSettings<'_>,
    dns: DatagramInputs<'_>,
    ready: impl FnOnce(&BoundListeners) -> Ready,
    shutdown: impl Future<Output = io::Result<()>>,
    observe: impl FnMut(crate::SocketEvent),
) -> Result<Report, Box<dyn Error>> {
    serve_listening(
        settings,
        Lifecycle::Foreground,
        || Ok(EmbeddedDns::Datagram(dns)),
        ready,
        shutdown,
        observe,
    )
    .await
}

/// Run the normal process with finished listeners and the selected clock.
/// macOS and Windows delegate live lookups to system DNS. Other platforms load
/// bounded machine inputs for UDP and report discovery failures before readiness.
#[cfg(any(feature = "system-dns", not(any(target_os = "macos", windows))))]
pub async fn serve_standalone<Ready: Future<Output = io::Result<()>>>(
    settings: ListeningSettings<'_>,
    report_input: impl FnMut(&MachineDiagnostic) -> io::Result<()>,
    ready: impl FnOnce(&BoundListeners) -> Ready,
    shutdown: impl Future<Output = io::Result<()>>,
    observe: impl FnMut(crate::SocketEvent),
) -> Result<Report, Box<dyn Error>> {
    serve_listening(
        settings,
        Lifecycle::Foreground,
        || standalone_dns(report_input),
        ready,
        shutdown,
        observe,
    )
    .await
}

#[cfg(all(feature = "system-dns", any(target_os = "macos", windows)))]
fn standalone_dns(
    _: impl FnMut(&MachineDiagnostic) -> io::Result<()>,
) -> io::Result<EmbeddedDns<'static>> {
    SystemDns::new().map(EmbeddedDns::System)
}

#[cfg(not(any(target_os = "macos", windows)))]
fn standalone_dns(
    mut report_input: impl FnMut(&MachineDiagnostic) -> io::Result<()>,
) -> io::Result<EmbeddedDns<'static>> {
    const MACHINE_FILE_LIMIT: usize = 16 * 1024 * 1024;
    let mut inputs = MachineInputs::production(MACHINE_FILE_LIMIT);
    for diagnostic in inputs.diagnostics.drain(..) {
        report_input(&diagnostic)?;
    }
    Ok(EmbeddedDns::Datagram(DatagramInputs::new(inputs, &[])))
}

async fn serve_listening<'a, Ready: Future<Output = io::Result<()>>>(
    settings: ListeningSettings<'_>,
    lifecycle: Lifecycle,
    prepare_dns: impl FnOnce() -> io::Result<EmbeddedDns<'a>>,
    ready: impl FnOnce(&BoundListeners) -> Ready,
    shutdown: impl Future<Output = io::Result<()>>,
    mut observe: impl FnMut(crate::SocketEvent),
) -> Result<Report, Box<dyn Error>> {
    let ListeningSettings {
        config,
        clock,
        listeners: mut bound,
    } = settings;
    let embedded = matches!(lifecycle, Lifecycle::Embedded);
    let mut shutdown = std::pin::pin!(shutdown);
    let mut cleanup = None;
    let mut report = None;
    let result = async {
        if embedded && stop_requested(shutdown.as_mut()).await? {
            return Ok(Completion::StoppedBeforeConstruction);
        }
        verify_configured_identity(config)?;
        let unix = unix_access(config)?;
        let options = service_options(config, SECTION, ShutdownMode::Immediate)?;
        let dns = prepare_dns()?;
        let (mut backing, mut staging) = match &dns {
            #[cfg(feature = "system-dns")]
            EmbeddedDns::System(_) => {
                // Native policy has no host table or dynamic DNS record cache here.
                let geometry = Geometry {
                    hosts: 0,
                    buckets: 0,
                    records: 0,
                    byte_pool: 256 * 1024,
                    ..Geometry::default()
                };
                (Store::new_system(geometry)?, Store::new_system(geometry)?)
            }
            EmbeddedDns::Datagram(_) => {
                let geometry = Geometry::default();
                (Store::new(geometry)?, Store::new(geometry)?)
            }
        };
        let storage = HostStorage {
            live: backing.buffers(),
            staging: staging.buffers(),
            limits: CoreLimits {
                max_name_bytes: 65535,
                max_record_bytes: 65535,
                cname_hops: 32,
            },
            epoch: 1,
        };
        let mut work = Workspace::new();
        let idna = Backend::new(
            &mut work,
            gnunet_idna::Limits::GNUNET,
            NativeProfile::Libunistring1_5Unicode18_0,
        );
        let (backend, datagram_inputs) = match dns {
            EmbeddedDns::Datagram(DatagramInputs {
                inputs,
                endpoints,
                updates,
                socket_policy,
            }) => (
                DnsBackend::Datagram {
                    sockets: 128,
                    policy: socket_policy,
                },
                Some((inputs, endpoints, updates)),
            ),
            #[cfg(feature = "system-dns")]
            EmbeddedDns::System(system) => (DnsBackend::System(system), None),
        };
        let mut host = Host::<_>::new_reporting(
            storage,
            &idna,
            HostSettings {
                ports: Ports::with_clock(clock),
                family: native_family()?,
                limits: Limits::default(),
                service: options,
                unix_access: unix,
            },
            backend,
            |clock_report, clock_cleanup| {
                report = Some(clock_report);
                cleanup = clock_cleanup;
            },
        )?;
        let result = async {
            let mut upstream_updates =
                if let Some((files, endpoints, mut updates)) = datagram_inputs {
                    host.load_machine_bytes(&files.hosts, &files.resolv)?;
                    if let Some(domain) = &files.search_domain {
                        host.set_search_domain(Some(domain))?;
                    }
                    // DNSSTUB prepends registrations. Reverse the native snapshot
                    // to preserve its first-attempt order and IPv6 scopes.
                    for address in files.dns_endpoints.iter().rev() {
                        host.add_dns_endpoint(*address)?;
                    }
                    for address in endpoints {
                        host.add_dns_endpoint(*address)?;
                    }
                    updates.publish_startup(host.upstream.datagrams()?.stub.server_endpoints())?;
                    updates
                } else {
                    UpstreamChanges::default()
                };
            if let Some(snapshot) = upstream_updates.take_pending() {
                host.replace_dns_endpoints(&snapshot)?;
            }
            if embedded {
                if stop_requested(shutdown.as_mut()).await?
                    || until_stop(shutdown.as_mut(), ready(&bound))
                        .await?
                        .is_none()
                {
                    return Ok(());
                }
            } else {
                ready(&bound).await?;
            }
            let listeners = bound.listeners();
            let outcome = until_stop(shutdown.as_mut(), async {
                loop {
                    tokio::select! {
                        biased;
                        snapshot = upstream_updates.next() => {
                            host.replace_dns_endpoints(&snapshot)?;
                            tokio::task::yield_now().await;
                        }
                        result = host.drive(&listeners, None, &mut observe) => break result,
                    }
                }
            })
            .await?;
            if embedded && let Some(progress) = outcome {
                return Err(io::Error::other(format!(
                    "Resolver drive returned {progress:?} before caller shutdown"
                ))
                .into());
            }
            Ok(())
        }
        .await;
        cleanup = host.shutdown(ShutdownMode::Immediate).err();
        report = Some(host.report());
        drop(host);
        result.map(|()| Completion::Constructed)
    }
    .await;
    let listener_cleanup = match bound.close() {
        Ok(()) => None,
        Err(errors) => Some(ListenerCleanupFailure {
            errors,
            remaining: bound,
        }),
    };
    if result.is_err() || cleanup.is_some() || listener_cleanup.is_some() {
        return Err(Box::new(ForegroundFailure {
            original: result.err(),
            cleanup,
            listener_cleanup,
            report,
        }));
    }
    if matches!(result, Ok(Completion::StoppedBeforeConstruction)) {
        return Ok(Report::default());
    }
    report.ok_or_else(|| {
        io::Error::other("Resolver completed without a constructed host report").into()
    })
}
