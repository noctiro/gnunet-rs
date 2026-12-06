//! Local REVOCATION startup for the node reactor.
use crate::{
    configuration::RuntimeSettings,
    server::{Instances, Ports, Progress, Recovered, Report, Server, Shutdown, Sources},
};
use gnunet_client_host::EndpointSource;
use gnunet_config::Configuration;
use gnunet_service_runtime::{
    BoundListeners, LocalListenerAccess, clock::RuntimeClock, local::qualify_private_endpoints,
};
use std::{
    error::Error,
    fmt,
    future::{Future, poll_fn},
    io,
    path::{Component, Path, PathBuf},
    pin::pin,
    sync::Arc,
    task::Poll,
};

/// The node's distinct local IPC paths under one existing private directory.
#[derive(Debug)]
pub struct LocalEndpoints {
    /// The REVOCATION listener bound by this service.
    pub revocation: PathBuf,
    /// The original CORE client endpoint used for flooding.
    pub core: PathBuf,
    /// The original SETU endpoint used for reconciliation.
    pub setu: PathBuf,
}

impl LocalEndpoints {
    fn paths(&self) -> [&Path; 3] {
        [&self.revocation, &self.core, &self.setu]
    }

    fn validate_store(&self, store: &Path) -> io::Result<()> {
        if !store.is_absolute()
            || store.file_name().is_none()
            || store.components().any(|part| part == Component::ParentDir)
            || store.as_os_str().as_encoded_bytes().contains(&0)
            || self
                .paths()
                .iter()
                .any(|endpoint| store.starts_with(endpoint) || endpoint.starts_with(store))
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "REVOCATION needs an absolute snapshot path separate from its IPC endpoints",
            ));
        }
        Ok(())
    }
}

/// Resources supplied by the node that owns the REVOCATION lifetime.
pub struct EmbeddedSettings<'config> {
    /// Official proof parameters and REVOCATION host limits.
    pub config: &'config Configuration,
    /// Direct local IPC selectors.
    pub endpoints: LocalEndpoints,
    /// Marked snapshot directory. Its parent must already exist.
    pub store: PathBuf,
    /// The same canonical clock used by the node's CORE and SETU services.
    pub clock: Arc<dyn RuntimeClock>,
}

/// The listener and recovered inventory can accept local requests.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ready {
    /// The actual committed inventory generation recovered or created at startup.
    pub inventory_generation: u64,
}

#[derive(Debug, Default)]
struct Failures {
    original: Option<Box<dyn Error>>,
    listeners: Vec<io::Error>,
    service: Option<crate::server::Error>,
    storage: Option<crate::server::Error>,
    verification: Option<gnunet_types::Error>,
    network: Option<crate::server::Error>,
}

impl Failures {
    fn complete(mut self, shutdown: Shutdown) -> Result<Report, Box<dyn Error>> {
        self.service = shutdown.failure;
        self.storage = match shutdown.storage {
            Ok(stopped) => stopped.failure.map(crate::server::Error::Storage),
            Err(error) => Some(error.into()),
        };
        self.verification = shutdown.verification.err();
        self.network = shutdown.network.err();
        self.finish(shutdown.report)
    }

    fn finish(self, report: Report) -> Result<Report, Box<dyn Error>> {
        if self.source().is_some() {
            Err(Box::new(self))
        } else {
            Ok(report)
        }
    }
}

impl fmt::Display for Failures {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "REVOCATION startup, service or cleanup failure: {self:?}"
        )
    }
}

impl Error for Failures {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.original
            .as_deref()
            .or_else(|| self.listeners.first().map(|e| e as &dyn Error))
            .or_else(|| self.service.as_ref().map(|e| e as &dyn Error))
            .or_else(|| self.storage.as_ref().map(|e| e as &dyn Error))
            .or_else(|| self.verification.as_ref().map(|e| e as &dyn Error))
            .or_else(|| self.network.as_ref().map(|e| e as &dyn Error))
    }
}

/// Serve REVOCATION on the caller's I/O reactor with direct CORE and SETU sources.
/// The listener and recovery finish before `on_ready`; reconciliation proceeds
/// on the original sources during service polling. Complete `stop` and keep this
/// future live until it has closed the listener and joined the original workers.
/// Admitted snapshot recovery and writes settle before this future returns.
pub async fn serve_embedded(
    settings: EmbeddedSettings<'_>,
    stop: impl Future<Output = io::Result<()>>,
    on_ready: impl FnOnce(Ready) -> io::Result<()>,
) -> Result<Report, Box<dyn Error>> {
    let EmbeddedSettings {
        config,
        endpoints,
        store,
        clock,
    } = settings;
    endpoints.validate_store(&store)?;
    let _ipc = qualify_private_endpoints(endpoints.paths().into_iter())?;
    let runtime = RuntimeSettings::read(config)?;
    let mut stop = pin!(stop);
    let mut bound = {
        let mut binding = pin!(BoundListeners::bind_local(
            endpoints.revocation,
            LocalListenerAccess::Owner
        ));
        let bound = poll_fn(|cx| {
            if let Poll::Ready(stopped) = stop.as_mut().poll(cx) {
                return Poll::Ready(stopped.map(|()| None));
            }
            binding.as_mut().poll(cx).map_ok(Some)
        })
        .await?;
        let Some(bound) = bound else {
            return Ok(Report::default());
        };
        bound
    };

    let mut core = gnunet_core_client_host::Instance::new();
    let setu = gnunet_setu_client_host::Instance::new();
    let startup: Result<Option<Recovered>, Box<dyn Error>> = async {
        // Once submitted, wait through recovery: it owns the writer lease and
        // can already be publishing the first canonical image.
        let recovered = tokio::task::spawn_blocking(move || {
            Recovered::open(&store, runtime.policy, runtime.limits)
        })
        .await
        .map_err(io::Error::other)??;
        let stopped = poll_fn(|cx| {
            Poll::Ready(match stop.as_mut().poll(cx) {
                Poll::Ready(result) => result.map(|()| true),
                Poll::Pending => Ok(false),
            })
        })
        .await?;
        Ok((!stopped).then_some(recovered))
    }
    .await;
    let server: Result<Option<Server<'_>>, Box<dyn Error>> = match startup {
        Ok(Some(recovered)) => Server::start(
            recovered,
            Instances {
                core: &mut core,
                setu: &setu,
            },
            Sources {
                core: EndpointSource::unix_with_clock(endpoints.core, clock.clone()),
                setu: EndpointSource::unix_with_clock(endpoints.setu, clock.clone()),
                core_order: runtime.core_order,
            },
            Ports {
                options: runtime.options,
                unix: runtime.unix,
                clock,
            },
        )
        .map(Some)
        .map_err(Into::into),
        Ok(None) => Ok(None),
        Err(error) => Err(error),
    };
    let mut server = match server {
        Ok(Some(server)) => server,
        stopped_or_failed => {
            return Failures {
                original: stopped_or_failed.err(),
                listeners: bound.close().err().unwrap_or_default(),
                ..Failures::default()
            }
            .finish(Report::default());
        }
    };
    let listeners = bound.listeners();
    let mut on_ready = Some(on_ready);
    let result = poll_fn(|cx| {
        if let Poll::Ready(result) = stop.as_mut().poll(cx) {
            return Poll::Ready(result.map_err(|e| Box::new(e) as Box<dyn Error>));
        }
        if let Some(ready) = on_ready.take() {
            ready(Ready {
                inventory_generation: server.inventory().generation(),
            })?;
        }
        match server.poll(cx, &listeners, None, &mut |_| {}) {
            Poll::Ready(Ok(Progress::Activity)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Ok(Progress::Stopped)) => Poll::Ready(Ok(())),
            Poll::Ready(Ok(Progress::WaitDeadline)) => {
                Poll::Ready(Err(gnunet_types::Error::Conflict.into()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Pending => Poll::Pending,
        }
    })
    .await;
    server.close_all(&mut |_| {});
    drop(listeners);
    let faults = Failures {
        original: result.err(),
        listeners: bound.close().err().unwrap_or_default(),
        ..Failures::default()
    };
    faults.complete(server.shutdown(|_| {}).await)
}

#[cfg(test)]
mod tests;
