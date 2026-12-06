//! Managed storage and local endpoint wiring for name resolution.

use crate::lifecycle::{Readiness, ReadyNotice, Stop};
use gnunet_config::Configuration;
use gnunet_gns_service_host::startup as gns;
use gnunet_namecache_host::{
    embedded as namecache,
    server::{Backend, LocalStorage},
};
use gnunet_revocation_host::embedded as revocation;
use gnunet_service_runtime::{
    BoundListeners, LocalListenerAccess, clock::RuntimeClock, network::SocketPolicy,
};
use std::{
    error::Error,
    fmt,
    future::Future,
    io,
    path::{Path, PathBuf},
    pin::{Pin, pin},
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

pub(crate) const NAMECACHE: &str = "namecache";
pub(crate) const REVOCATION: &str = "revocation";
pub(crate) const GNS: &str = "gns";

pub(crate) struct Local<'a> {
    pub(crate) config: &'a Configuration,
    pub(crate) ipc: &'a Path,
    pub(crate) state: &'a Path,
    pub(crate) clock: &'a Arc<dyn RuntimeClock>,
}

impl Local<'_> {
    pub(crate) async fn cache(
        &self,
        stop: Stop<'_>,
        mut status: Readiness,
    ) -> Result<(), gns::Cause> {
        namecache::serve_embedded(
            namecache::EmbeddedSettings {
                endpoint: self.ipc.join(NAMECACHE),
                backend: Backend::Local(LocalStorage::Flat(self.state.join("namecache.db"))),
                cache_limits: Default::default(),
                limits: Default::default(),
                unix: Default::default(),
                tolerant: false,
                clock: self.clock.clone(),
                shutdown: namecache::Shutdown::IMMEDIATE,
            },
            stop.wait(),
            |_| status.publish(ReadyNotice::Local),
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn revocations(
        &self,
        stop: Stop<'_>,
        mut status: Readiness,
    ) -> Result<(), gns::Cause> {
        revocation::serve_embedded(
            revocation::EmbeddedSettings {
                config: self.config,
                endpoints: revocation::LocalEndpoints {
                    revocation: self.ipc.join(REVOCATION),
                    core: self.ipc.join("core"),
                    setu: self.ipc.join("setu"),
                },
                store: self.state.join("revocation-state"),
                clock: self.clock.clone(),
            },
            stop.wait(),
            |_| status.publish(ReadyNotice::Local),
        )
        .await?;
        Ok(())
    }

    pub(crate) async fn resolve(
        &self,
        endpoint: PathBuf,
        dns: gns::EmbeddedDns,
        socket_policy: SocketPolicy,
        stop: Stop<'_>,
        status: Readiness,
    ) -> Result<(), gns::Cause> {
        let mut stop = pin!(stop.wait());
        let mut bound = tokio::select! {
            biased;
            stopped = &mut stop => return Ok(stopped?),
            result = BoundListeners::bind_local(endpoint, LocalListenerAccess::Owner) => result?,
        };
        let checkpoint = self.state.join("gns-expiry");
        let result = gns::run_embedded(
            gns::EmbeddedInputs {
                config: self.config,
                bound: &bound,
                clock: self.clock.clone(),
                endpoints: gns::LocalEndpoints {
                    namecache: self.ipc.join(NAMECACHE),
                    revocation: self.ipc.join(REVOCATION),
                    dht: self.ipc.join("dht"),
                    resolver: self.ipc.join("resolver"),
                },
                expiry: gns::ExpiryCheckpoint {
                    root: self.state,
                    directory: &checkpoint,
                },
                dns,
                socket_policy,
            },
            &mut Control { stop, status },
        )
        .await;
        match bound.close() {
            Ok(()) => result,
            Err(listeners) => Err(Box::new(ListenerCleanup {
                original: result.err(),
                listeners,
            })),
        }
    }
}

struct Control<'a, F> {
    stop: Pin<&'a mut F>,
    status: Readiness,
}

impl<F: Future<Output = io::Result<()>>> gns::Control for Control<'_, F> {
    type Reports = ();

    fn reports(&self) {}

    fn poll_stop(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), gns::Cause>> {
        self.stop.as_mut().poll(cx).map_err(Into::into)
    }

    async fn announce(&mut self, _: Duration) -> Result<(), gns::Cause> {
        self.status.publish(ReadyNotice::Local)?;
        Ok(())
    }
}

#[derive(Debug)]
struct ListenerCleanup {
    original: Option<gns::Cause>,
    listeners: Vec<io::Error>,
}

impl fmt::Display for ListenerCleanup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if let Some(original) = &self.original {
            write!(f, "{original}; ")?;
        }
        f.write_str("GNS listener cleanup")?;
        for error in &self.listeners {
            write!(f, ": {error}")?;
        }
        Ok(())
    }
}

impl Error for ListenerCleanup {
    fn source(&self) -> Option<&(dyn Error + 'static)> {
        self.original
            .as_deref()
            .or_else(|| self.listeners.first().map(|error| error as &dyn Error))
    }
}
