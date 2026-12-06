//! Local NAMECACHE startup on an embedding node's reactor.

use crate::server::{self, Backend, Limits, Ports, Progress, Report, Server};
pub use gnunet_namecache::Limits as CacheLimits;
use gnunet_namecache::Stats;
use gnunet_service_runtime::{
    BoundListeners, LocalListenerAccess,
    clock::RuntimeClock,
    credentials::UnixAccess,
    local::qualify_private_endpoints,
    service::{ServiceOptions, ShutdownMode},
};
use std::{
    error::Error,
    fmt,
    future::{Future, poll_fn},
    io, iter,
    path::PathBuf,
    pin::pin,
    sync::Arc,
    task::Poll,
    time::Duration,
};
use tokio::time::Instant;

/// Resources supplied by the node that owns NAMECACHE's lifetime.
pub struct EmbeddedSettings {
    /// Literal socket path within an existing private IPC directory.
    pub endpoint: PathBuf,
    /// Original cache storage and recovery choice.
    pub backend: Backend,
    /// Cache entries, ciphertext and metadata bounds.
    pub cache_limits: CacheLimits,
    /// Native connection and queue bounds.
    pub limits: Limits,
    /// Actual peer credential admission policy, in addition to the socket's owner-only access.
    pub unix: UnixAccess,
    /// Ignore unknown types while still rejecting malformed known requests.
    pub tolerant: bool,
    /// The canonical clock shared by the node and other services.
    pub clock: Arc<dyn RuntimeClock>,
    /// The client drain policy for an orderly stop.
    pub shutdown: Shutdown,
}

/// Immediate shutdown or a checked, bounded drain of admitted requests.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct Shutdown(Option<Duration>);

impl Shutdown {
    /// Close the original clients as soon as stop is requested.
    pub const IMMEDIATE: Self = Self(None);

    /// Give admitted requests and queued replies at most `grace` to finish.
    ///
    /// # Errors
    /// Refuses a zero duration or an unrepresentable native deadline.
    pub fn soft(grace: Duration) -> io::Result<Self> {
        if grace.is_zero() || std::time::Instant::now().checked_add(grace).is_none() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid NAMECACHE shutdown grace",
            ));
        }
        Ok(Self(Some(grace)))
    }

    fn mode(self) -> ShutdownMode {
        if self.0.is_some() {
            ShutdownMode::Soft
        } else {
            ShutdownMode::Immediate
        }
    }
}

/// The native listener is bound and the cache has finished recovery.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Ready {
    /// Actual cache allocation and entry count at startup.
    pub cache: Stats,
}

type Cause = Box<dyn Error>;

/// Serve official NAMECACHE on the caller's I/O and time reactor.
///
/// Complete `stop` and let the future finish so it can release the listener and
/// retire the original storage. Keep the private path namespace stable until then.
/// A stop during recovery waits for the original open and skips `on_ready`.
///
/// # Errors
/// Reports startup, service or stop failure together with any independent failures
/// removing the original listener and retiring storage.
pub async fn serve_embedded(
    settings: EmbeddedSettings,
    stop: impl Future<Output = io::Result<()>>,
    on_ready: impl FnOnce(Ready) -> io::Result<()>,
) -> Result<Report, Cause> {
    let EmbeddedSettings {
        endpoint,
        backend,
        cache_limits,
        limits,
        unix,
        tolerant,
        clock,
        shutdown,
    } = settings;
    let mut stop = pin!(stop);
    let Some((_directory, mut bound)) = ({
        let mut bind = pin!(async {
            let directory = qualify_private_endpoints(iter::once(endpoint.as_path()))?;
            let bound = BoundListeners::bind_local(endpoint, LocalListenerAccess::Owner).await?;
            Ok((directory, bound))
        });
        poll_fn(|cx| {
            if let Poll::Ready(result) = stop.as_mut().poll(cx) {
                return Poll::Ready(result.map(|()| None));
            }
            bind.as_mut().poll(cx).map_ok(Some)
        })
        .await?
    }) else {
        return Ok(Report::default());
    };

    // Recovery may already hold a writer lease in a running blocking operation.
    // Don't drop its waiter on stop: keep the original owner until retirement.
    let ports = Ports {
        options: ServiceOptions {
            tolerant,
            shutdown: shutdown.mode(),
            ..ServiceOptions::default()
        },
        unix,
        clock,
    };
    let mut server = match Server::open(&backend, cache_limits, limits, ports).await {
        Ok(server) => server,
        Err(error) => {
            return Retirement {
                original: Some(error.into()),
                listener: bound.close().err().unwrap_or_default(),
                storage: None,
            }
            .finish(Report::default());
        }
    };
    let outcome: Result<Option<Duration>, Cause> = {
        let listener = bound.iter().next();
        let mut ready = Some(on_ready);
        poll_fn(|cx| {
            if let Poll::Ready(result) = stop.as_mut().poll(cx) {
                return Poll::Ready(result.map(|()| shutdown.0).map_err(Into::into));
            }
            if let Some(notify) = ready.take() {
                notify(Ready {
                    cache: server.cache_stats(),
                })?;
            }
            match server.poll(cx, listener.as_slice(), None, &mut |_| {}) {
                Poll::Ready(Ok(Progress::Activity)) => {
                    cx.waker().wake_by_ref();
                    Poll::Pending
                }
                Poll::Ready(Ok(Progress::Stopped)) => Poll::Ready(Ok(None)),
                Poll::Ready(Ok(Progress::WaitDeadline)) => {
                    Poll::Ready(Err(gnunet_types::Error::Conflict.into()))
                }
                Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
                Poll::Pending => Poll::Pending,
            }
        })
        .await
    };
    if !matches!(&outcome, Ok(Some(_))) {
        server.close_all(&mut |_| {});
    }
    let listener = bound.close().err().unwrap_or_default();
    let original = match outcome {
        Ok(Some(grace)) => drain(&mut server, grace).await.err(),
        Ok(None) => None,
        Err(error) => Some(error),
    };
    let storage = server.retire_storage(|_| {}).await.err();
    Retirement {
        original,
        listener,
        storage,
    }
    .finish(server.report())
}

async fn drain(server: &mut Server, grace: Duration) -> Result<(), Cause> {
    let until = Instant::now()
        .checked_add(grace)
        .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?;
    server.request_shutdown(ShutdownMode::Soft);
    loop {
        match server.drive(&[], Some(until), |_| {}).await? {
            Progress::Activity => {}
            Progress::Stopped | Progress::WaitDeadline => return Ok(()),
        }
    }
}

#[derive(Debug)]
struct Retirement {
    original: Option<Cause>,
    listener: Vec<io::Error>,
    storage: Option<server::Error>,
}

impl Retirement {
    fn finish(self, report: Report) -> Result<Report, Cause> {
        if self.source().is_some() {
            Err(Box::new(self))
        } else {
            Ok(report)
        }
    }
}

impl fmt::Display for Retirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "NAMECACHE startup, service or cleanup failure: {self:?}")
    }
}

impl Error for Retirement {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.original
            .as_deref()
            .or_else(|| self.listener.first().map(|error| error as &dyn Error))
            .or_else(|| self.storage.as_ref().map(|error| error as &dyn Error))
    }
}

#[cfg(test)]
mod tests;
