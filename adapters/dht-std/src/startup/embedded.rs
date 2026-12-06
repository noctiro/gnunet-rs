//! Embedded DHT owns a private endpoint and uses the caller's lifecycle.
use super::{Cause, Ready, Settings, control::Control, foreground};
use crate::{GnunetPorts, Ports, Report};
use gnunet_client_host::EndpointSource;
use gnunet_config::Configuration;
use gnunet_native::filesystem::Directory;
use gnunet_service_runtime::{
    BoundListeners, LocalListenerAccess, clock::RuntimeClock, local::qualify_private_endpoints,
    network::SocketPolicy, network_change::NetworkChanges,
};
use std::{
    error::Error,
    fmt,
    future::Future,
    io,
    path::{Path, PathBuf},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

/// Original local endpoints already selected by an embedded node.
/// The paths used by enabled underlays belong to the same existing private IPC directory.
#[derive(Debug)]
pub struct LocalEndpoints {
    /// The DHT local client endpoint created by this service.
    pub dht: PathBuf,
    /// The node's public PILS identity/signing endpoint.
    pub pils: PathBuf,
    /// The node's authenticated CORE underlay endpoint.
    pub core: PathBuf,
    /// The node's PEERSTORE HELLO monitor and writer endpoint.
    pub peerstore: PathBuf,
    /// The node's TRANSPORT application hints endpoint.
    pub transport: PathBuf,
    /// The node's optional live network size estimate endpoint.
    pub nse: Option<PathBuf>,
}

impl LocalEndpoints {
    fn qualify(&self, uses_gnunet: bool) -> io::Result<Directory> {
        let local = [self.dht.as_path(), self.pils.as_path()];
        if !uses_gnunet {
            return qualify_private_endpoints(local.into_iter());
        }
        let gnunet = [
            self.core.as_path(),
            self.peerstore.as_path(),
            self.transport.as_path(),
        ];
        qualify_private_endpoints(local.into_iter().chain(gnunet).chain(self.nse.as_deref()))
    }
}

/// Resources for serving the native DHT on an application's runtime.
pub struct EmbeddedSettings<'a> {
    /// DHT resource policy, underlay configuration and the shared PILS profile.
    pub config: &'a Configuration,
    /// Original private local endpoints selected by the node owner.
    pub endpoints: LocalEndpoints,
    /// The same clock as the node's other services.
    pub clock: Arc<dyn RuntimeClock>,
    /// Original application egress policy for every direct DHTU-IP socket.
    pub socket_policy: SocketPolicy,
    /// Node-owned network hints for direct IP. The default uses timed scans.
    pub changes: NetworkChanges,
}

#[derive(Debug)]
struct ListenerClose {
    original: Option<Cause>,
    errors: Vec<io::Error>,
}
impl fmt::Display for ListenerClose {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(error) = &self.original {
            write!(f, "{error}. ")?;
        }
        write!(
            f,
            "DHT could not remove its original IPC endpoint: {:?}",
            self.errors
        )
    }
}
impl Error for ListenerClose {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.original
            .as_deref()
            .or_else(|| self.errors.first().map(|error| error as &dyn Error))
    }
}

/// Drive the original DHT owner on the caller's I/O-enabled Tokio runtime.
/// Keep the private IPC namespace and upstream services live through retirement.
/// Complete `stop` to begin bounded native drain. The first successful readiness
/// callback identifies the current local peer. Direct local sources create no Resolver.
/// With no explicit NSE endpoint, routing uses its built-in estimate until another
/// configured underlay supplies one. Direct-IP binding follows explicit DHTU policy.
///
/// # Errors
/// Returns the original resource, readiness, control or retirement failure.
pub async fn serve_embedded(
    inputs: EmbeddedSettings<'_>,
    stop: impl Future<Output = io::Result<()>>,
    on_ready: impl FnOnce(Ready) -> io::Result<()>,
) -> Result<Report, Box<dyn Error>> {
    let EmbeddedSettings {
        config,
        endpoints,
        clock,
        socket_policy,
        changes,
    } = inputs;
    let settings = Settings::read(config)?;
    let _directory = endpoints.qualify(settings.underlays.uses_gnunet())?;
    let mut stop = std::pin::pin!(stop);
    let mut bound = tokio::select! {
        biased;
        requested = stop.as_mut() => {
            requested?;
            return Ok(Report::default());
        }
        listener = BoundListeners::bind_local(endpoints.dht.clone(), LocalListenerAccess::Owner) => listener?,
    };
    let source = |path: &Path| EndpointSource::unix_with_clock(path.to_owned(), clock.clone());
    let ports = Ports {
        underlays: settings.underlays.map_gnunet(|()| GnunetPorts {
            core: source(&endpoints.core),
            nse: endpoints.nse.as_deref().map(source),
            peerstore: source(&endpoints.peerstore),
            transport: source(&endpoints.transport),
        }),
        pils: source(&endpoints.pils),
        clock,
        options: settings.options.clone(),
        unix: settings.access,
    };
    let mut control = Embedded::new(stop.as_mut(), on_ready);
    let result = foreground::run(
        &settings,
        &bound,
        ports,
        &mut control,
        &socket_policy,
        changes,
    )
    .await;
    match bound.close() {
        Ok(()) => result,
        Err(errors) => Err(Box::new(ListenerClose {
            original: result.err(),
            errors,
        })),
    }
}

struct Embedded<'a, S, N> {
    stop: Option<Pin<&'a mut S>>,
    notify: Option<N>,
}

impl<'a, S, N> Embedded<'a, S, N> {
    fn new(stop: Pin<&'a mut S>, notify: N) -> Self {
        Self {
            stop: Some(stop),
            notify: Some(notify),
        }
    }
}

impl<S, N> Control for Embedded<'_, S, N>
where
    S: Future<Output = io::Result<()>>,
    N: FnOnce(Ready) -> io::Result<()>,
{
    type Reports = ();

    fn reports(&self) {}

    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Cause>> {
        let Some(future) = self.stop.as_mut() else {
            return Poll::Pending;
        };
        match future.as_mut().poll(cx) {
            Poll::Ready(result) => {
                self.stop = None;
                Poll::Ready(result.map_err(Into::into))
            }
            Poll::Pending => Poll::Pending,
        }
    }

    async fn announce(&mut self, peer: Ready, _: usize, _: &Settings) -> Result<(), Cause> {
        let notify = self
            .notify
            .take()
            .ok_or_else(|| io::Error::other("DHT readiness already submitted"))?;
        Ok(notify(peer)?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test(flavor = "current_thread")]
    async fn embedded_stop_is_consumed_before_native_drain() -> Result<(), Cause> {
        let mut source = std::pin::pin!(std::future::ready(Ok(())));
        let mut control = Embedded::new(source.as_mut(), |_| -> io::Result<()> {
            Err(io::Error::other("unexpected readiness"))
        });
        if !control.stopping().await? || control.stopping().await? {
            return Err("DHT stop was not observed exactly once".into());
        }
        Ok(())
    }
}
