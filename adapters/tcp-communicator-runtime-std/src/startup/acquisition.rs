//! Acquire the service pair before admitting a TCP identity generation.

use super::{Diagnostic, Failure, identity, observation, publication};
use crate::{dial::Dial, statistics::Statistics};
use gnunet_client_host::EndpointSource;
use gnunet_pils::client::{Identity, LocalKeyStatus};
use gnunet_pils_host::client::{Client, Progress};
use gnunet_resolver_broker::{Driver, DriverEvent};
use gnunet_service_runtime::{clock::RuntimeClock, connection::Connection};
use gnunet_tcp_communicator_host::ServiceConnections;
use gnunet_types::Error;
use std::{
    future::{Future, poll_fn},
    io,
    path::Path,
    pin::{Pin, pin},
    sync::Arc,
    task::{Context, Poll},
};

/// A checked start: use the existing publication owner or both fresh services.
/// Generation may later retire the original owner or store its successor here.
pub(super) struct Start<'run, 'nat, 'listen> {
    connections: Option<ServiceConnections>,
    retained: &'run mut Option<publication::Owner<'nat, 'static, 'listen>>,
}

impl<'run, 'nat, 'listen> Start<'run, 'nat, 'listen> {
    pub(super) fn into_parts(
        self,
    ) -> (
        Option<ServiceConnections>,
        &'run mut Option<publication::Owner<'nat, 'static, 'listen>>,
    ) {
        (self.connections, self.retained)
    }
}

struct Service {
    dial: Dial,
    connection: Option<Connection>,
}

impl Service {
    fn new(endpoint: EndpointSource) -> Self {
        Self {
            dial: Dial::new(endpoint),
            connection: None,
        }
    }

    fn discard_unused(&mut self) -> Result<(), Error> {
        if self.connection.take().is_some() {
            self.dial.restart()?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Pils,
    Peerstore,
    Transport,
    Statistics,
}

impl Source {
    fn next(self) -> Self {
        match self {
            Self::Pils => Self::Peerstore,
            Self::Peerstore => Self::Transport,
            Self::Transport => Self::Statistics,
            Self::Statistics => Self::Pils,
        }
    }
}

pub(super) struct ClientDials {
    peerstore: Service,
    transport: Service,
    next: Source,
}

impl ClientDials {
    pub(super) fn new(peerstore: EndpointSource, transport: EndpointSource) -> Self {
        Self {
            peerstore: Service::new(peerstore),
            transport: Service::new(transport),
            next: Source::Pils,
        }
    }

    pub(super) fn transport(&mut self) -> &mut Dial {
        &mut self.transport.dial
    }

    fn connected(&self) -> bool {
        self.peerstore.connection.is_some() && self.transport.connection.is_some()
    }

    pub(super) fn start<'run, 'nat, 'listen>(
        &mut self,
        retained: &'run mut Option<publication::Owner<'nat, 'static, 'listen>>,
    ) -> Result<Start<'run, 'nat, 'listen>, Error> {
        let connections = if retained.is_some() {
            None
        } else if self.connected() {
            Some(ServiceConnections {
                peerstore: self.peerstore.connection.take().ok_or(Error::NotReady)?,
                transport: self.transport.connection.take().ok_or(Error::NotReady)?,
            })
        } else {
            return Err(Error::NotReady);
        };
        Ok(Start {
            connections,
            retained,
        })
    }

    pub(super) fn restart(&mut self) -> Result<(), Error> {
        self.peerstore.dial.restart()?;
        self.transport.dial.restart()
    }
}

pub(super) struct Waiting<'run, 'id, S: ?Sized, D: Statistics> {
    pub sources: Sources<'run, 'id, D>,
    pub resolver: &'run mut Driver<128, 256>,
    pub shutdown: Pin<&'run mut S>,
    pub key_file: &'run Path,
    pub observe_resolver: &'run mut dyn FnMut(DriverEvent),
}

impl<'id, S, D> Waiting<'_, 'id, S, D>
where
    S: Future<Output = io::Result<()>> + ?Sized,
    D: Statistics,
{
    pub(super) async fn wait(mut self) -> Result<Option<Identity<'id>>, Failure> {
        loop {
            let stop = stopped(self.shutdown.as_mut(), self.sources.failed).await;
            if !matches!(stop, Ok(false)) {
                let _original = self.sources.pils.close();
                stop?;
                return Ok(None);
            }
            if let Some(original) = &mut self.sources.continuity {
                poll_fn(|cx| Poll::Ready(original.guard(cx))).await?;
            }
            if let Some(identity) = self.sources.pils.identity() {
                self.sources.check_key(identity, self.key_file)?;
                if self.sources.reusing_publication || self.sources.clients.connected() {
                    return Ok(Some(identity));
                }
            }
            if !self.drive().await? {
                let _original = self.sources.pils.close();
                return Ok(None);
            }
            tokio::task::yield_now().await;
        }
    }

    async fn drive(&mut self) -> Result<bool, Failure> {
        let mut resolving = pin!(
            self.resolver
                .drive_waiting(None, &mut *self.observe_resolver)
        );
        let sources = &mut self.sources;
        poll_fn(|cx| {
            if let Some(stop) = poll_stop(self.shutdown.as_mut(), sources.failed, cx) {
                return Poll::Ready(stop.map(|()| false).map_err(Failure::from));
            }
            if let Some(original) = &mut sources.continuity {
                original.guard(cx)?;
            }
            let resolving = match resolving.as_mut().poll(cx) {
                Poll::Ready(result) => {
                    result?;
                    true
                }
                Poll::Pending => false,
            };
            if (sources.failed)() {
                return Poll::Ready(Ok(false));
            }
            let first = sources.clients.next;
            let mut source = first;
            loop {
                let progress = sources.poll(source, cx)?;
                source = source.next();
                if progress {
                    sources.clients.next = source;
                    return Poll::Ready(Ok(true));
                }
                if (sources.failed)() {
                    return Poll::Ready(Ok(false));
                }
                if source == first {
                    return if resolving {
                        Poll::Ready(Ok(true))
                    } else {
                        Poll::Pending
                    };
                }
            }
        })
        .await
    }
}

pub(super) struct Sources<'run, 'id, D: Statistics> {
    pub clients: &'run mut ClientDials,
    pub pils: &'run mut Client<'id>,
    pub continuity: &'run mut Option<identity::Continuity<'id>>,
    pub statistics: &'run mut Option<observation::Owner<D>>,
    pub source: &'run Arc<dyn RuntimeClock>,
    pub reusing_publication: bool,
    pub observe_pils: &'run mut dyn for<'p> FnMut(&Progress<'p>),
    pub diagnose: &'run mut dyn FnMut(Diagnostic),
    pub failed: &'run dyn Fn() -> bool,
}

impl<'id, D: Statistics> Sources<'_, 'id, D> {
    fn check_key(&mut self, identity: Identity<'id>, key_file: &Path) -> Result<(), Failure> {
        if let Some(original) = &self.continuity {
            original.verify(identity, self.source.as_ref())?;
        }
        if self.pils.local_key_status() != LocalKeyStatus::Matched {
            let mut guard_io = || match &mut self.continuity {
                Some(original) => original.guard_io(self.source.as_ref()),
                None => Ok(()),
            };
            guard_io()?;
            let master = gnunet_pils_host::identity::load_existing(key_file)?.into_master_key();
            guard_io()?;
            if self.pils.enable_local_key(master)? != LocalKeyStatus::Matched {
                return Err(Error::Authentication.into());
            }
        }
        Ok(())
    }

    fn poll(&mut self, source: Source, cx: &mut Context<'_>) -> Result<bool, Failure> {
        let service = match source {
            Source::Pils => return self.poll_pils(cx),
            Source::Statistics => {
                return Ok(self.statistics.as_mut().is_some_and(|owner| {
                    owner.guard(cx, (self.failed)()) || owner.poll(cx, (self.failed)())
                }));
            }
            Source::Peerstore => &mut self.clients.peerstore,
            Source::Transport => &mut self.clients.transport,
        };
        if self.reusing_publication
            || service.connection.is_some()
            || self
                .continuity
                .as_ref()
                .is_some_and(identity::Continuity::paused)
        {
            return Ok(false);
        }
        if let Some(retry) = service.dial.take_retry() {
            (self.diagnose)(Diagnostic::Retry(retry));
        }
        if (self.failed)() {
            return Ok(false);
        }
        match service.dial.poll(cx) {
            Poll::Ready(connection) => {
                service.connection = Some(connection?);
                Ok(true)
            }
            Poll::Pending => Ok(false),
        }
    }

    fn poll_pils(&mut self, cx: &mut Context<'_>) -> Result<bool, Failure> {
        let progress = match &mut self.continuity {
            Some(original) => original.poll_source(self.pils, self.source.as_ref(), cx),
            None => self
                .pils
                .poll_guarded(cx, None, &mut || Ok(()))
                .map(|r| r.map_err(Failure::from)),
        };
        let Poll::Ready(progress) = progress else {
            return Ok(false);
        };
        if identity::observe_initial(
            progress?,
            self.observe_pils,
            self.continuity,
            self.source.clone(),
        )? {
            // These original acquisitions never carried a domain request.
            self.clients.peerstore.discard_unused()?;
            self.clients.transport.discard_unused()?;
        }
        Ok(true)
    }
}

fn poll_stop<S: Future<Output = io::Result<()>> + ?Sized>(
    shutdown: Pin<&mut S>,
    failed: &dyn Fn() -> bool,
    cx: &mut Context<'_>,
) -> Option<io::Result<()>> {
    if failed() {
        return Some(Ok(()));
    }
    match shutdown.poll(cx) {
        Poll::Ready(result) => Some(result),
        Poll::Pending => None,
    }
}

pub(super) async fn stopped<S: Future<Output = io::Result<()>> + ?Sized>(
    mut shutdown: Pin<&mut S>,
    failed: &dyn Fn() -> bool,
) -> io::Result<bool> {
    poll_fn(|cx| {
        Poll::Ready(match poll_stop(shutdown.as_mut(), failed, cx) {
            Some(result) => result.map(|()| true),
            None => Ok(failed()),
        })
    })
    .await
}
