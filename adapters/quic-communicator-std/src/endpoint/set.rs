//! Native QUIC endpoints owned by one communicator registration and admission budget.
use crate::{
    bindings::{BindPlan, ByDialClass, DialClass},
    credentials::Tls,
    endpoint::{
        self, Closed, ConfiguredTls, Connecting, ConnectionRoute, DriverId, Endpoint, EndpointId,
        Failure, Limits, native,
    },
    socket::{Gate, Statistics},
};
use gnunet_service_runtime::network::{BindAttemptError, SocketPolicy};
use gnunet_types::Error;
use std::{
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll},
};
use tokio::time::Instant;

pub(crate) struct Endpoints {
    native: Vec<Endpoint>,
    bound: Box<[SocketAddr]>,
    dial_sources: ByDialClass<DialSource>,
    gate: Arc<Gate>,
    accept_cursor: usize,
}

#[derive(Default)]
enum DialSource {
    #[default]
    Unavailable,
    Inferred(EndpointId),
    Explicit(EndpointId),
    Ambiguous,
}

impl DialSource {
    fn record(&mut self, owner: EndpointId, explicit: bool) {
        *self = match (explicit, &*self) {
            (true, _) => Self::Explicit(owner),
            (false, Self::Explicit(_)) => return,
            (false, Self::Unavailable) => Self::Inferred(owner),
            (false, Self::Inferred(_) | Self::Ambiguous) => Self::Ambiguous,
        };
    }

    const fn owner(&self) -> Result<EndpointId, Error> {
        match *self {
            Self::Inferred(owner) | Self::Explicit(owner) => Ok(owner),
            Self::Unavailable => Err(Error::Unsupported),
            Self::Ambiguous => Err(Error::Conflict),
        }
    }
}

impl ByDialClass<DialSource> {
    fn route(
        &self,
        remote: SocketAddr,
        peer: impl Fn(EndpointId) -> Result<ConnectionRoute, Error>,
        scoped: impl Iterator<Item = Result<ConnectionRoute, Error>>,
    ) -> Result<ConnectionRoute, Error> {
        let class = DialClass::for_address(remote);
        let source = &self[class];
        if class == DialClass::V6LinkLocal
            && matches!(remote, SocketAddr::V6(v6) if v6.scope_id() != 0)
        {
            // An already scoped destination constrains the route before any
            // default can disambiguate listeners within the same link.
            if let DialSource::Explicit(owner) = *source
                && let Ok(route) = peer(owner)
            {
                return Ok(route);
            }
            return select_scoped(scoped);
        }
        peer(source.owner()?)
    }
}

impl Endpoints {
    pub(crate) fn bind(
        plan: BindPlan,
        tls: Tls,
        limits: Limits,
        hard: Instant,
        socket_policy: &SocketPolicy,
    ) -> Result<Self, Failure> {
        let requested_count = plan.len();
        let requested_sources = plan.dial_sources();
        let tls = endpoint::configure(tls, limits)?;
        // Retain each original socket. No Quinn driver starts until all
        // required binds have succeeded.
        let mut sockets = Vec::new();
        sockets
            .try_reserve_exact(requested_count)
            .map_err(|_| Error::Capacity)?;
        plan.try_bind(|index, route| {
            if Instant::now() >= hard {
                return Err(BindAttemptError::Failed(Error::Deadline.into()));
            }
            sockets.push((index, native::Bound::bind(route, socket_policy)?));
            Ok(())
        })?;
        sockets.sort_unstable_by_key(|(index, _)| *index);
        Self::adopt(sockets, requested_sources, &tls, limits.connections, hard)
    }

    fn adopt(
        sockets: Vec<(usize, native::Bound)>,
        requested_sources: ByDialClass<Option<usize>>,
        tls: &ConfiguredTls,
        connections: usize,
        hard: Instant,
    ) -> Result<Self, Failure> {
        let count = sockets.len();
        let mut bound = Vec::new();
        bound
            .try_reserve_exact(count)
            .map_err(|_| Error::Capacity)?;
        let mut native = Vec::new();
        native
            .try_reserve_exact(count)
            .map_err(|_| Error::Capacity)?;
        let gate = Gate::new(hard);
        // Quinn needs one pending Initial per live socket even if they share
        // only one admissible application row. Partition this separate budget.
        let pre_admission = connections.max(count);
        let mut dial_sources = ByDialClass::<DialSource>::default();
        for (index, (requested, socket)) in sockets.into_iter().enumerate() {
            let owner = EndpointId::at(index)?;
            let address = socket.route.address();
            bound.push(address);
            let class = DialClass::for_address(address);
            dial_sources[class].record(owner, requested_sources[class] == Some(requested));
            let pending = pre_admission / count + usize::from(index < pre_admission % count);
            native.push(Endpoint::adopt(
                owner,
                socket,
                tls,
                connections,
                pending,
                hard,
                &gate,
            )?);
        }
        Ok(Self {
            native,
            bound: bound.into_boxed_slice(),
            dial_sources,
            gate,
            accept_cursor: 0,
        })
    }

    pub(crate) fn local_addresses(&self) -> &[SocketAddr] {
        &self.bound
    }

    fn get(&self, owner: EndpointId) -> Result<&Endpoint, Error> {
        self.native.get(owner.index()).ok_or(Error::Stale)
    }

    fn get_mut(&mut self, owner: EndpointId) -> Result<&mut Endpoint, Error> {
        self.native.get_mut(owner.index()).ok_or(Error::Stale)
    }

    pub(crate) fn dial(
        &mut self,
        remote: SocketAddr,
        admit: impl FnOnce(ConnectionRoute) -> Result<(), Error>,
    ) -> Result<Connecting, Failure> {
        let route = self.dial_sources.route(
            remote,
            |owner| self.get(owner)?.peer(remote),
            self.native.iter().map(|endpoint| endpoint.peer(remote)),
        )?;
        self.get_mut(route.owner())?.dial(route, admit)
    }

    pub(crate) fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
        mut admit: impl FnMut(ConnectionRoute) -> Result<(), Error>,
    ) -> Poll<Result<Connecting, Failure>> {
        let count = self.native.len();
        for offset in 0..count {
            let index = (self.accept_cursor + offset) % count;
            let endpoint = self.native.get_mut(index).ok_or(Error::Conflict)?;
            if let Poll::Ready(result) = endpoint.poll_accept(cx, &mut admit) {
                self.accept_cursor = (index + 1) % count;
                return Poll::Ready(result);
            }
        }
        Poll::Pending
    }

    pub(crate) fn is_poisoned(&self) -> bool {
        self.native.iter().any(Endpoint::is_poisoned)
    }

    pub(crate) fn poll_drivers(&mut self, cx: &mut Context<'_>) -> Result<bool, Failure> {
        let mut progress = false;
        for endpoint in &mut self.native {
            progress |= endpoint.poll_drivers(cx)?;
        }
        Ok(progress)
    }

    pub(crate) fn driver_done(&self, driver: &DriverId) -> Result<bool, Failure> {
        self.get(driver.owner)?.driver_done(driver)
    }

    pub(crate) fn release_driver(&mut self, driver: &DriverId) -> Result<(), Failure> {
        self.get_mut(driver.owner)?.release_driver(driver)
    }

    pub(crate) fn retire_driver_at(
        &mut self,
        driver: &DriverId,
        at: Instant,
    ) -> Result<(), Failure> {
        self.get_mut(driver.owner)?.retire_driver_at(driver, at)
    }

    pub(crate) fn driver_was_canceled(&self, driver: &DriverId) -> Result<bool, Failure> {
        self.get(driver.owner)?.driver_was_canceled(driver)
    }

    pub(crate) fn cancel_driver(&mut self, driver: &DriverId) -> Result<bool, Failure> {
        self.get_mut(driver.owner)?.cancel_driver(driver)
    }

    pub(crate) fn statistics(&self) -> Statistics {
        self.gate.statistics()
    }

    pub(crate) fn begin_close(&mut self) {
        for endpoint in &mut self.native {
            endpoint.begin_close();
        }
    }

    pub(crate) fn quiescent(&self) -> bool {
        self.native.iter().all(Endpoint::quiescent)
    }

    pub(crate) fn close(mut self) -> Closed {
        self.begin_close();
        let mut closed = Closed {
            forced_drivers: 0,
            handles_dropped: true,
        };
        for endpoint in self.native {
            let report = endpoint.close();
            closed.forced_drivers += report.forced_drivers;
            closed.handles_dropped &= report.handles_dropped;
        }
        closed
    }
}

fn select_scoped(
    candidates: impl Iterator<Item = Result<ConnectionRoute, Error>>,
) -> Result<ConnectionRoute, Error> {
    let mut selected = None;
    let mut reason = Error::Unsupported;
    for candidate in candidates {
        match candidate {
            Ok(route) if selected.is_none() => selected = Some(route),
            // A destination scope can name a link and still leave several
            // listeners on it. Do not pick one from iteration order.
            Ok(_) => return Err(Error::Conflict),
            Err(Error::Unsupported) => {}
            Err(error) => reason = error,
        }
    }
    selected.ok_or(reason)
}

#[cfg(all(test, feature = "fresh-tls"))]
mod tests;
