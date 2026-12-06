//! Official CLIENT socket attempts with one explicit process Resolver port.
//! No per-query Resolver MQ, hidden global, or native DNS substitution exists.
mod probes;

use crate::{
    ConnectError, ConnectGuard, live_configuration::LiveConfiguration, resolution::PortError,
};
use gnunet_config::{Configuration, ProcessEnvironment};
use gnunet_service_runtime::connection::Connection;
#[cfg(any(unix, windows))]
use gnunet_service_runtime::local::Stream as UnixStream;
use probes::Probes;
use std::{
    borrow::Cow,
    future::{Future, poll_fn},
    io,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
type SocketFuture = Pin<Box<dyn Future<Output = io::Result<Connection>> + Send>>;
/// One owned connection attempt. It submits no application frames. A terminal
/// port refusal can be observed again without replaying socket or DNS effects.
#[must_use = "the connection attempt must be polled or explicitly dropped"]
pub struct ConnectionAttempt {
    state: AttemptState,
}

enum AttemptState {
    Pending(SocketFuture),
    Refused(PortError),
    Complete,
}

impl Future for ConnectionAttempt {
    type Output = io::Result<Connection>;
    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let state = &mut self.get_mut().state;
        let result = match state {
            AttemptState::Pending(future) => std::task::ready!(future.as_mut().poll(cx)),
            AttemptState::Refused(error) => return Poll::Ready(Err(error.to_io())),
            AttemptState::Complete => return Poll::Ready(Err(io::ErrorKind::NotConnected.into())),
        };
        *state = match result.as_ref().err().and_then(PortError::from_io) {
            Some(error) => AttemptState::Refused(error.clone()),
            None => AttemptState::Complete,
        };
        Poll::Ready(result)
    }
}
#[derive(Clone)]
pub(crate) enum Source {
    Fixed {
        endpoint: std::sync::Arc<Endpoint>,
        clock: std::sync::Arc<dyn gnunet_service_runtime::clock::RuntimeClock>,
    },
    Unix {
        path: PathBuf,
        clock: std::sync::Arc<dyn gnunet_service_runtime::clock::RuntimeClock>,
    },
    Configuration {
        config: Arc<Configuration>,
        service: &'static [u8],
        resolution: crate::resolution::SharedResolution,
    },
    Live {
        config: LiveConfiguration,
        service: &'static [u8],
        resolution: crate::resolution::SharedResolution,
    },
}
struct Target {
    hostname: Vec<u8>,
    port: u16,
}
struct BasicEndpoint {
    unix: Option<PathBuf>,
    tcp: Option<Target>,
}
#[derive(Clone)]
struct LiveInputs {
    service: LiveConfiguration,
    section: &'static [u8],
}
#[derive(Clone)]
pub(crate) struct Endpoint {
    live: Option<LiveInputs>,
    service: std::sync::Arc<BasicEndpoint>,
    resolution: Option<crate::resolution::SharedResolution>,
    limits: crate::resolution::ResolutionLimits,
}
fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message.into())
}
fn basic(config: &Configuration, service: &[u8]) -> Result<BasicEndpoint, ConnectError> {
    let unix = if config.get(service, b"UNIXPATH").is_some() {
        let path = config.get_filename(service, b"UNIXPATH", &ProcessEnvironment)?;
        if path.as_os_str().is_empty() {
            return Err(gnunet_config::Error::InvalidValue.into());
        }
        Some(path)
    } else {
        None
    };
    let tcp = config
        .get_number(service, b"PORT")
        .ok()
        .and_then(|port| u16::try_from(port).ok())
        .filter(|port| *port != 0)
        .zip(config.get(service, b"HOSTNAME"))
        .filter(|(_, hostname)| !hostname.is_empty())
        .map(|(port, hostname)| Target {
            hostname: hostname.to_vec(),
            port,
        });
    if unix.is_none() && tcp.is_none() {
        return Err(gnunet_config::Error::InvalidValue.into());
    }
    Ok(BasicEndpoint { unix, tcp })
}

impl Source {
    pub(crate) fn fixed_configuration(
        config: &Configuration,
        service: &[u8],
        resolution: crate::resolution::SharedResolution,
    ) -> Result<Self, ConnectError> {
        let clock = resolution.clock();
        let endpoint = configured_endpoint(config, service, resolution)?;
        Ok(Self::fixed(endpoint, clock))
    }

    fn fixed(
        endpoint: Endpoint,
        clock: std::sync::Arc<dyn gnunet_service_runtime::clock::RuntimeClock>,
    ) -> Self {
        Self::Fixed {
            endpoint: std::sync::Arc::new(endpoint),
            clock,
        }
    }

    pub(crate) fn duplicate(&self) -> Result<Self, ConnectError> {
        match self {
            Self::Configuration {
                config,
                service,
                resolution,
            } => Ok(Self::Configuration {
                config: Arc::new(config.duplicate()?),
                service,
                resolution: resolution.clone(),
            }),
            _ => Ok(self.clone()),
        }
    }

    pub(crate) fn snapshots<const N: usize>(
        sources: [&Self; N],
    ) -> Result<[Self; N], ConnectError> {
        let mut fixed: Vec<Self> = Vec::new();
        fixed
            .try_reserve_exact(N)
            .map_err(|_| gnunet_types::Error::Capacity)?;
        for (at, source) in sources.iter().enumerate() {
            let next = match source {
                Self::Live {
                    config,
                    service,
                    resolution,
                } => {
                    let prior = sources[..at].iter().position(
                        |s| matches!(s, Self::Live { config: old, .. } if config.same(old)),
                    );
                    let snapshot = match prior {
                        Some(index) => match &fixed[index] {
                            Self::Configuration { config, .. } => config.clone(),
                            _ => return Err(gnunet_types::Error::Conflict.into()),
                        },
                        None => Arc::new(config.snapshot()?),
                    };
                    Self::Configuration {
                        config: snapshot,
                        service,
                        resolution: resolution.clone(),
                    }
                }
                _ => source.duplicate()?,
            };
            fixed.push(next);
        }
        fixed
            .try_into()
            .map_err(|_| gnunet_types::Error::Conflict.into())
    }
    pub(crate) fn configuration_snapshot(&self) -> Result<Option<Configuration>, ConnectError> {
        match self {
            Self::Fixed { .. } => Ok(None),
            Self::Unix { .. } => Ok(None),
            Self::Configuration { config, .. } => Ok(Some(config.duplicate()?)),
            Self::Live { config, .. } => config.snapshot().map(Some),
        }
    }
    pub(crate) fn unix(path: PathBuf) -> Self {
        Self::Unix {
            path,
            clock: std::sync::Arc::new(gnunet_service_runtime::clock::SystemClock),
        }
    }
    pub(crate) fn clock(&self) -> std::sync::Arc<dyn gnunet_service_runtime::clock::RuntimeClock> {
        match self {
            Self::Unix { clock, .. } | Self::Fixed { clock, .. } => clock.clone(),
            Self::Configuration { resolution, .. } | Self::Live { resolution, .. } => {
                resolution.clock()
            }
        }
    }
    /// Register native CLIENT retry in the same source as its selected process
    /// resolver. Direct Unix embeddings select the canonical native wall source.
    pub(crate) fn timer(
        &self,
        duration: Duration,
    ) -> io::Result<crate::resolution::ResolutionTimer> {
        match self {
            Self::Fixed { endpoint, clock } => match &endpoint.resolution {
                Some(resolution) => resolution.timer(duration).map_err(PortError::mark),
                None => native_timer(clock, duration),
            },
            Self::Configuration { resolution, .. } | Self::Live { resolution, .. } => {
                resolution.timer(duration).map_err(PortError::mark)
            }
            Self::Unix { clock, .. } => native_timer(clock, duration),
        }
    }
    pub(crate) fn resolve(&self) -> Result<Endpoint, ConnectError> {
        match self {
            Self::Fixed { endpoint, .. } => Ok((**endpoint).clone()),
            Self::Unix { path, .. } => Ok(Endpoint {
                live: None,
                service: std::sync::Arc::new(BasicEndpoint {
                    unix: Some(path.clone()),
                    tcp: None,
                }),
                resolution: None,
                limits: Default::default(),
            }),
            Self::Configuration {
                config,
                service,
                resolution,
            } => configured_endpoint(config, service, resolution.clone()),
            Self::Live {
                config,
                service,
                resolution,
            } => {
                let selected = config.current()?;
                Ok(Endpoint {
                    live: Some(LiveInputs {
                        service: config.clone(),
                        section: service,
                    }),
                    service: std::sync::Arc::new(basic(&selected, service)?),
                    resolution: Some(resolution.clone()),
                    limits: Default::default(),
                })
            }
        }
    }
    pub(crate) fn fixed_endpoint(&self) -> Result<Self, ConnectError> {
        let endpoint = match self {
            Self::Fixed { .. } => return Ok(self.clone()),
            // A frozen endpoint must not retain retargetable live UNIXPATH.
            Self::Live {
                config,
                service,
                resolution,
            } => {
                let selected = config.current()?;
                configured_endpoint(&selected, service, resolution.clone())?
            }
            _ => self.resolve()?,
        };
        Ok(Self::fixed(endpoint, self.clock()))
    }
    pub(crate) fn fixed_storage_bytes(&self) -> Result<Option<usize>, ConnectError> {
        let Self::Fixed { endpoint, .. } = self else {
            return Ok(None);
        };
        let names = endpoint
            .service
            .unix
            .as_ref()
            .map_or(0, PathBuf::capacity)
            .checked_add(
                endpoint
                    .service
                    .tcp
                    .as_ref()
                    .map_or(0, |v| v.hostname.capacity()),
            )
            .ok_or(gnunet_types::Error::Overflow)?;
        let metadata = std::mem::size_of::<Endpoint>()
            .checked_add(std::mem::size_of::<BasicEndpoint>())
            .and_then(|n| n.checked_add(4 * std::mem::size_of::<usize>()))
            .ok_or(gnunet_types::Error::Overflow)?;
        Ok(Some(
            names
                .checked_add(metadata)
                .ok_or(gnunet_types::Error::Overflow)?,
        ))
    }
}

pub(crate) fn configured_endpoint(
    config: &Configuration,
    service: &[u8],
    resolution: crate::resolution::SharedResolution,
) -> Result<Endpoint, ConnectError> {
    Ok(Endpoint {
        live: None,
        service: std::sync::Arc::new(basic(config, service)?),
        resolution: Some(resolution),
        limits: Default::default(),
    })
}

fn native_timer(
    clock: &std::sync::Arc<dyn gnunet_service_runtime::clock::RuntimeClock>,
    duration: Duration,
) -> io::Result<crate::resolution::ResolutionTimer> {
    let timer = gnunet_service_runtime::clock::Deadline::after(clock.clone(), duration)
        .map_err(|error| PortError::mark(io::Error::other(error)))?;
    Ok(Box::pin(async move {
        timer
            .await
            .map_err(|error| PortError::mark(io::Error::other(error)))
    }))
}
pub(crate) fn live_endpoint(
    config: LiveConfiguration,
    service: &'static [u8],
    resolution: crate::resolution::SharedResolution,
) -> Result<Endpoint, ConnectError> {
    Source::Live {
        config,
        service,
        resolution,
    }
    .resolve()
}
pub(crate) fn set_limits(
    endpoint: &mut Endpoint,
    limits: crate::resolution::ResolutionLimits,
) -> Result<(), ConnectError> {
    if limits.max_address_probes == 0 {
        return Err(gnunet_types::Error::InvalidInput.into());
    }
    endpoint.limits = limits;
    Ok(())
}
fn live_unix(configuration: &Configuration, service: &[u8]) -> io::Result<Option<PathBuf>> {
    if configuration.get(service, b"UNIXPATH").is_none() {
        return Ok(None);
    }
    match configuration.get_filename(service, b"UNIXPATH", &ProcessEnvironment) {
        Ok(path) => Ok((!path.as_os_str().is_empty()).then_some(path)),
        Err(error @ gnunet_config::Error::Capacity)
        | Err(error @ gnunet_config::Error::Overflow) => Err(io::Error::new(
            io::ErrorKind::OutOfMemory,
            error.to_string(),
        )),
        Err(_) => Ok(None),
    }
}
impl Endpoint {
    pub(crate) fn attempt(&self, round: u64, guard: Option<ConnectGuard>) -> ConnectionAttempt {
        let endpoint = self.clone();
        let state = AttemptState::Pending(match self.resolution.clone() {
            Some(resolution) => Box::pin(attempt_shared(endpoint, round, resolution, guard)),
            None => Box::pin(attempt_unix_only(endpoint, round, guard)),
        });
        ConnectionAttempt { state }
    }

    fn unix_for_attempt(&self, round: u64) -> io::Result<Option<Cow<'_, Path>>> {
        if !round.is_multiple_of(2) && self.service.tcp.is_some() {
            return Ok(None);
        }
        match &self.live {
            Some(live) => {
                let selected = live.service.current().map_err(io::Error::other)?;
                Ok(live_unix(&selected, live.section)?.map(Cow::Owned))
            }
            None => Ok(self.service.unix.as_deref().map(Cow::Borrowed)),
        }
    }
}
fn native_guard(guard: &Option<ConnectGuard>) -> io::Result<()> {
    match guard {
        Some(guard) => guard().map_err(PortError::mark),
        None => Ok(()),
    }
}
#[cfg(any(unix, windows))]
async fn connect_unix(
    path: &Path,
    guard: Option<ConnectGuard>,
) -> io::Result<gnunet_service_runtime::connection::Connection> {
    let path = gnunet_service_runtime::network::shorten_unixpath(path.into())?;
    native_guard(&guard)?;
    let mut connecting = std::pin::pin!(UnixStream::connect(path));
    poll_fn(|cx| {
        native_guard(&guard)?;
        connecting.as_mut().poll(cx)
    })
    .await
    .map(gnunet_service_runtime::connection::Connection::from_unix)
}
#[cfg(not(any(unix, windows)))]
async fn connect_unix(
    _: &Path,
    guard: Option<ConnectGuard>,
) -> io::Result<gnunet_service_runtime::connection::Connection> {
    native_guard(&guard)?;
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "native local socket backend is unavailable; configure official TCP IPC",
    ))
}

/// One CLIENT attempt using an explicitly shared official process Resolver.
async fn attempt_shared(
    endpoint: Endpoint,
    round: u64,
    resolution: crate::resolution::SharedResolution,
    guard: Option<ConnectGuard>,
) -> io::Result<Connection> {
    native_guard(&guard)?;
    let mut unix_error = None;
    if let Some(path) = endpoint.unix_for_attempt(round)? {
        match connect_unix(&path, guard.clone()).await {
            Ok(stream) => {
                native_guard(&guard)?;
                return Ok(stream);
            }
            Err(error) if PortError::from_io(&error).is_some() => return Err(error),
            Err(error) => unix_error = Some(error),
        }
    }
    let Some(target) = &endpoint.service.tcp else {
        return Err(unix_error.unwrap_or_else(|| invalid("no official service endpoint")));
    };
    native_guard(&guard)?;
    let Some(mut query) = resolution
        .lookup(&target.hostname, CONNECT_TIMEOUT)
        .map_err(PortError::mark)?
    else {
        // Native start_connect receives no handle and no callback here;
        // it schedules no connect-failure task. Only owner destruction ends
        // this original attempt; selection updates do not invent a retry.
        return std::future::pending().await;
    };
    let mut probes = Probes::new(resolution, endpoint.limits.max_address_probes, &guard);
    let mut complete = false;
    let stream = poll_fn(|cx| {
        while !complete {
            native_guard(&guard)?;
            match query.poll_endpoint(cx, target.port) {
                Poll::Ready(Ok(Some(address))) => {
                    if let Err(error) = probes.add(address, cx) {
                        return Poll::Ready(Err(error));
                    }
                    if let Err(error) = query.address_effect_done() {
                        return Poll::Ready(Err(PortError::mark(error)));
                    }
                }
                Poll::Ready(Ok(None)) => complete = true,
                Poll::Ready(Err(error)) => {
                    return Poll::Ready(Err(PortError::mark(error)));
                }
                Poll::Pending => break,
            }
        }
        if let Poll::Ready(result) = probes.poll(cx) {
            return Poll::Ready(result);
        }
        if complete && probes.is_empty() {
            Poll::Ready(Err(probes.failure()))
        } else {
            Poll::Pending
        }
    })
    .await?;
    // A successful TCP probe does not cancel dns_active in client.c. Keep
    // the real subscription, ignoring later values until END/timeout/drop.
    let lease = query.connected().map_err(PortError::mark)?;
    native_guard(&guard)?;
    stream
        .with_lease(lease)
        .map_err(|rejected| io::Error::other(rejected.reason))
}

async fn attempt_unix_only(
    endpoint: Endpoint,
    round: u64,
    guard: Option<ConnectGuard>,
) -> io::Result<Connection> {
    native_guard(&guard)?;
    if endpoint.service.tcp.is_some() {
        return Err(invalid("TCP endpoint requires explicit process Resolver"));
    }
    let path = endpoint
        .unix_for_attempt(round)?
        .ok_or_else(|| invalid("no Unix endpoint"))?;
    let stream = connect_unix(&path, guard.clone()).await?;
    native_guard(&guard)?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    type TestResult = Result<(), Box<dyn std::error::Error>>;
    fn config() -> Configuration {
        Configuration::new(Default::default())
    }
    #[test]
    fn expanded_unix_validation_precedes_tcp_and_raw_empty_is_a_relative_path() -> TestResult {
        let mut cfg = config();
        cfg.set_value(b"statistics", b"PORT", Some(b"12345"))?;
        cfg.set_value(b"statistics", b"HOSTNAME", Some(b"127.0.0.1"))?;
        assert!(basic(&cfg, b"statistics")?.tcp.is_some());
        cfg.set_value(b"statistics", b"UNIXPATH", Some(b""))?;
        assert!(basic(&cfg, b"statistics")?.unix.is_some());
        // C filename_expand("") is cwd + '/', not an absent endpoint. A
        // genuine expansion/capacity failure must still precede valid TCP.
        let limits = gnunet_config::Limits {
            max_expanded_bytes: 1,
            ..Default::default()
        };
        let mut limited = Configuration::new(limits);
        limited.set_value(b"statistics", b"PORT", Some(b"12345"))?;
        limited.set_value(b"statistics", b"HOSTNAME", Some(b"127.0.0.1"))?;
        limited.set_value(b"statistics", b"UNIXPATH", Some(b"relative"))?;
        assert!(basic(&limited, b"statistics").is_err());
        cfg.set_value(
            b"statistics",
            b"UNIXPATH",
            Some(b"/tmp/valid-gnunet-socket"),
        )?;
        cfg.set_value(b"statistics", b"PORT", Some(b"999999"))?;
        let endpoint = basic(&cfg, b"statistics")?;
        assert!(endpoint.unix.is_some());
        assert!(endpoint.tcp.is_none());
        cfg.set_value(b"statistics", b"UNIXPATH", None)?;
        assert!(basic(&cfg, b"statistics").is_err());
        Ok(())
    }
}
