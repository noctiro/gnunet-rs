//! Local SETU service using the embedding node's original CADET listener.

use super::{Cause, Owners, Settings};
use crate::server::{self, Progress};
use gnunet_client_host::EndpointSource;
use gnunet_service_runtime::{BoundListeners, clock::RuntimeClock, service::ShutdownMode};
use std::{
    error::Error,
    fmt,
    future::{Future, poll_fn},
    io,
    path::PathBuf,
    sync::Arc,
    task::Poll,
};
use tokio::time::Instant;

/// The original SETU and CADET endpoints in one node's private namespace.
pub struct LocalEndpoints {
    /// Local listener owned by this SETU service.
    pub setu: PathBuf,
    /// The running node's original CADET service.
    pub cadet: PathBuf,
}

/// Serve SETU on the caller's I/O and time reactor. CADET must already be ready.
/// The caller keeps the endpoint namespace stable and signals stop before
/// retiring CADET. Once a soft stop arrives, its original grace is enforced and
/// the one-shot stop future is no longer polled.
///
/// # Errors
/// Returns the original startup, service or stop error together with any
/// independent server and listener retirement errors.
pub async fn serve_local(
    settings: &Settings,
    endpoints: LocalEndpoints,
    clock: Arc<dyn RuntimeClock>,
    stop: impl Future<Output = io::Result<()>>,
    ready: impl FnOnce() -> io::Result<()>,
) -> Result<(), Cause> {
    let mut stop = std::pin::pin!(stop);
    let stopped = poll_fn(|cx| {
        Poll::Ready(match stop.as_mut().poll(cx) {
            Poll::Ready(result) => result.map(|()| true),
            Poll::Pending => Ok(false),
        })
    })
    .await?;
    if stopped {
        return Ok(());
    }
    let mut owners = Owners::new(settings)?;
    let mut server = owners.server(EndpointSource::unix_with_clock(endpoints.cadet, clock))?;
    let mut bound = {
        let mut binding = std::pin::pin!(BoundListeners::bind_local(
            endpoints.setu,
            settings.access().into(),
        ));
        let Some(bound) = poll_fn(|cx| {
            if let Poll::Ready(result) = stop.as_mut().poll(cx) {
                return Poll::Ready(result.map(|()| None));
            }
            binding.as_mut().poll(cx).map(|result| result.map(Some))
        })
        .await?
        else {
            return Ok(());
        };
        bound
    };
    let outcome: Result<(), Cause> = async {
        let listeners = bound.listeners();
        ready()?;
        let mut grace = None;
        loop {
            let progress = poll_fn(|cx| {
                if grace.is_none()
                    && let Poll::Ready(result) = stop.as_mut().poll(cx)
                {
                    return Poll::Ready(result.map(|()| None).map_err(Cause::from));
                }
                server
                    .poll(cx, &listeners, grace, &mut |_| {})
                    .map(|result| result.map(Some).map_err(Cause::from))
            })
            .await?;
            match progress {
                Some(Progress::Activity) => tokio::task::yield_now().await,
                Some(Progress::WaitDeadline | Progress::Stopped) => return Ok(()),
                None if settings.shutdown() == ShutdownMode::Soft => {
                    grace = Some(
                        Instant::now()
                            .checked_add(settings.shutdown_grace())
                            .ok_or_else(|| io::Error::from(io::ErrorKind::InvalidInput))?,
                    );
                    server.request_shutdown(ShutdownMode::Soft);
                }
                None => return Ok(()),
            }
        }
    }
    .await;
    let server = server.shutdown(|_| {}).failure;
    let listeners = bound.close().err().unwrap_or_default();
    let original = outcome.err();
    if original.is_some() || server.is_some() || !listeners.is_empty() {
        Err(Box::new(Retirement {
            original,
            server,
            listeners,
        }))
    } else {
        Ok(())
    }
}

#[derive(Debug)]
struct Retirement {
    original: Option<Cause>,
    server: Option<server::Error>,
    listeners: Vec<io::Error>,
}

impl fmt::Display for Retirement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "SETU original={:?}; server retirement={:?}; listener retirement={:?}",
            self.original, self.server, self.listeners
        )
    }
}

impl Error for Retirement {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.original
            .as_deref()
            .or(self.server.as_ref().map(|error| error as &dyn Error))
            .or(self.listeners.first().map(|error| error as &dyn Error))
    }
}
