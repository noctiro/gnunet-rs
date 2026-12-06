//! TOPOLOGY with private IPC endpoints and a caller-owned lifetime.

use crate::{Error, Event, Instances, Lifetime, Limits, Progress, Runtime, Sources};
use gnunet_client_host::EndpointSource;
use gnunet_service_runtime::clock::RuntimeClock;
use gnunet_types::Error as Fault;
use std::{
    fmt,
    future::{Future, poll_fn},
    io,
    path::PathBuf,
    pin::pin,
    sync::Arc,
    task::Poll,
};

/// Endpoints already owned by the node. TOPOLOGY opens clients only.
pub struct LocalEndpoints {
    /// Authenticated peer and HELLO gossip IPC.
    pub core: PathBuf,
    /// Local signed identity IPC.
    pub pils: PathBuf,
    /// The node's shared public record owner and monitor IPC.
    pub peerstore: PathBuf,
    /// Connection preference IPC.
    pub transport: PathBuf,
}

/// Original errors while driving and retiring TOPOLOGY.
#[derive(Debug)]
pub struct Failure {
    /// Primary startup, stop request, or runtime error.
    pub drive: Option<Error>,
    /// Primary source retirement error, when independently observed.
    pub retirement: Option<Error>,
    /// Other source retirement errors, with the original operation name.
    pub additional: Vec<(&'static str, Error)>,
}

impl fmt::Display for Failure {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "embedded TOPOLOGY: {self:?}")
    }
}

impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.drive
            .as_ref()
            .or(self.retirement.as_ref())
            .or_else(|| self.additional.first().map(|(_, failure)| failure))
            .map(|error| error as _)
    }
}

/// Drive TOPOLOGY until `stop` completes; keep this future alive through cleanup.
/// `on_ready` receives the agreed local CORE/PILS identity once the original
/// PEERSTORE monitor has synchronized and TRANSPORT is attached.
pub async fn serve(
    endpoints: LocalEndpoints,
    limits: Limits,
    clock: Arc<dyn RuntimeClock>,
    stop: impl Future<Output = io::Result<()>>,
    on_ready: impl FnOnce([u8; 32]) -> io::Result<()>,
) -> Result<(), Failure> {
    let endpoint = |path| EndpointSource::unix_with_clock(path, clock.clone());
    let sources = Sources {
        core: endpoint(endpoints.core),
        pils: endpoint(endpoints.pils),
        peerstore: endpoint(endpoints.peerstore),
        transport: endpoint(endpoints.transport),
    };
    let mut instances = Instances::new();
    let mut runtime = Runtime::new(&mut instances, sources, limits, Lifetime::CallerOwned)
        .map_err(|drive| Failure {
            drive: Some(drive),
            retirement: None,
            additional: Vec::new(),
        })?;
    let mut stop = pin!(stop);
    let mut on_ready = Some(on_ready);
    let mut additional = Vec::new();
    let mut observe = |event| {
        if let Event::Cleanup(source, error) = event {
            additional.push((source, error));
        }
    };
    let drive = poll_fn(|cx| {
        if let Poll::Ready(result) = stop.as_mut().poll(cx) {
            return Poll::Ready(result.map_err(Error::from));
        }
        if runtime.readiness().complete()
            && let Some(ready) = on_ready.take()
        {
            let peer = runtime.engine().local().ok_or(Fault::Stale)?;
            ready(peer)?;
        }
        match runtime.poll(cx, None, &mut observe) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Progress::Activity)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Ok(Progress::Stopped | Progress::WaitDeadline)) => {
                Poll::Ready(Err(Fault::Closed.into()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
        }
    })
    .await
    .err();
    let existing_retirement = runtime.take_cleanup_error();
    let retirement = runtime.close(&mut observe).err().or(existing_retirement);
    if drive.is_none() && retirement.is_none() && additional.is_empty() {
        Ok(())
    } else {
        Err(Failure {
            drive,
            retirement,
            additional,
        })
    }
}
