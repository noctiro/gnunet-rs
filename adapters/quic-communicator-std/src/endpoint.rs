//! One actual Quinn endpoint, no default detached runtime or implicit DNS.
use crate::{
    credentials::Tls,
    drivers::{Construct, Drivers, Id},
    local_keys,
    route::{Listener, PeerRoute},
    socket::{Gate, Socket},
};
use gnunet_types::Error as Protocol;
use std::{
    future::Future,
    io,
    net::SocketAddr,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};
use tokio::time::Instant;
mod native;
mod set;
pub(crate) use set::Endpoints;

/// Caller resource policy for actual QUIC backend allocations/windows.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Simultaneous accepting/established/draining connections.
    pub connections: usize,
    /// Per-connection concurrent bidi stream credit.
    pub bidi: u32,
    /// Per-connection receive window bytes.
    pub receive_bytes: u32,
    /// Per-stream receive window bytes.
    pub stream_bytes: u32,
    /// Per-connection provider send window bytes.
    pub send_bytes: u64,
    /// Pending QUIC initial bytes per incoming attempt.
    pub initial_bytes: u64,
    /// Native QUIC idle limit, distinct from source hard.
    pub idle: Duration,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            connections: 32,
            bidi: 32,
            receive_bytes: 65536,
            stream_bytes: 16384,
            send_bytes: 65536,
            initial_bytes: 4096,
            idle: Duration::from_secs(30),
        }
    }
}
#[derive(Debug)]
pub(crate) enum Failure {
    Protocol(Protocol),
    Io(io::Error),
    Connect(quinn::ConnectError),
    Accept(quinn::ConnectionError),
    BackendInvariant,
}
impl From<Protocol> for Failure {
    fn from(e: Protocol) -> Self {
        Self::Protocol(e)
    }
}
impl From<io::Error> for Failure {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
pub(crate) struct Connecting {
    pub(crate) driver: DriverId,
    pub(crate) connecting: quinn::Connecting,
    pub(crate) route: ConnectionRoute,
}

/// An index into the source's immutable listener set.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct EndpointId(u8);

impl EndpointId {
    fn at(index: usize) -> Result<Self, Protocol> {
        u8::try_from(index)
            .map(Self)
            .map_err(|_| Protocol::Capacity)
    }

    fn index(self) -> usize {
        usize::from(self.0)
    }
}

/// The native peer route and the original local listener that checked it.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct ConnectionRoute {
    owner: EndpointId,
    peer: PeerRoute,
}

impl ConnectionRoute {
    fn new(owner: EndpointId, listener: Listener, address: SocketAddr) -> Result<Self, Protocol> {
        Ok(Self {
            owner,
            peer: listener.peer(address)?,
        })
    }

    #[cfg(all(test, feature = "fresh-tls"))]
    pub(crate) fn test_route(
        owner: u8,
        listener: Listener,
        address: SocketAddr,
    ) -> Result<Self, Protocol> {
        Self::new(EndpointId(owner), listener, address)
    }

    pub(crate) const fn owner(self) -> EndpointId {
        self.owner
    }

    pub(crate) const fn address(self) -> SocketAddr {
        self.peer.address()
    }

    pub(crate) const fn label(self) -> SocketAddr {
        self.peer.label()
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct DriverId {
    owner: EndpointId,
    id: Id,
}
/// Actual endpoint/source shutdown observations. Dropped backend handles close
/// their real sockets, but std/Quinn expose no separate kernel close errno API.
#[derive(Clone, Copy, Debug)]
pub struct Closed {
    /// Original backend driver futures force-dropped after grace.
    pub forced_drivers: usize,
    /// Endpoint/socket-owning handles were dropped.
    pub handles_dropped: bool,
}
pub(crate) struct Endpoint {
    owner: EndpointId,
    inner: Option<quinn::Endpoint>,
    client: quinn::ClientConfig,
    drivers: Drivers,
    endpoint_driver: Id,
    failed_driver: Option<Id>,
    gate: Arc<Gate>,
    hard: Instant,
    listener: Listener,
    stopped: bool,
}
impl Endpoint {
    #[cfg(all(test, feature = "fresh-tls"))]
    pub(crate) fn bind(
        address: SocketAddr,
        tls: Tls,
        limits: Limits,
        hard: Instant,
    ) -> Result<Self, Failure> {
        let tls = configure(tls, limits)?;
        let socket = native::Bound::bind(
            gnunet_service_runtime::network::listener_socket::BindAddress::new(address)
                .map_err(|_| Protocol::InvalidInput)?,
            &Default::default(),
        )
        .map_err(|error| error.into_error())?;
        Self::adopt(
            EndpointId(0),
            socket,
            &tls,
            limits.connections,
            limits.connections,
            hard,
            &Gate::new(hard),
        )
    }
    fn adopt(
        owner: EndpointId,
        bound: native::Bound,
        tls: &ConfiguredTls,
        connections: usize,
        pending: usize,
        hard: Instant,
        gate: &Arc<Gate>,
    ) -> Result<Self, Failure> {
        if Instant::now() >= hard {
            return Err(Protocol::Deadline.into());
        }
        let mut server = tls.server.clone();
        server.max_incoming(pending);
        server.incoming_buffer_size_total(
            tls.initial_bytes
                .checked_mul(pending as u64)
                .ok_or(Protocol::Overflow)?,
        );
        let config = local_keys::endpoint_config()?;
        let gate = gate.clone();
        let listener = bound.route;
        let socket = Arc::new(Socket::from_bound(bound.socket, listener, gate.clone())?);
        let mut drivers = Drivers::new(connections, gate.clone())?;
        let admission = drivers.reserve()?;
        let (endpoint_driver, inner) = match admission.construct(|runtime| {
            quinn::Endpoint::new_with_abstract_socket(config, Some(server), socket, runtime)
        }) {
            Ok(admitted) => admitted,
            Err(Construct::Backend(error)) => return Err(error.into()),
            Err(Construct::Protocol(error)) => return Err(error.into()),
            Err(Construct::MissingDriver(endpoint)) => {
                endpoint.close(quinn::VarInt::from_u32(0), b"");
                drop(endpoint);
                gate.close();
                return Err(Failure::BackendInvariant);
            }
            Err(Construct::Spawned { error, .. }) => {
                gate.close();
                let _actual = drivers.force_drop();
                return Err(error.into());
            }
        };
        Ok(Self {
            owner,
            inner: Some(inner),
            client: tls.client.clone(),
            drivers,
            endpoint_driver,
            failed_driver: None,
            gate,
            hard,
            listener,
            stopped: false,
        })
    }
    fn peer(&self, address: SocketAddr) -> Result<ConnectionRoute, Protocol> {
        ConnectionRoute::new(self.owner, self.listener, address)
    }
    /// A constructor created a real retained driver before returning its error.
    /// The whole source must retire it before another command is admitted.
    pub(crate) fn is_poisoned(&self) -> bool {
        self.failed_driver.is_some()
    }
    /// Reserve the caller's row and this endpoint's driver before starting a dial.
    fn dial(
        &mut self,
        route: ConnectionRoute,
        admit: impl FnOnce(ConnectionRoute) -> Result<(), Protocol>,
    ) -> Result<Connecting, Failure> {
        if self.stopped || Instant::now() >= self.hard {
            return Err(Protocol::Closed.into());
        }
        if route.owner != self.owner {
            return Err(Protocol::Stale.into());
        }
        let endpoint = self.inner.as_ref().ok_or(Protocol::Closed)?;
        admit(route)?;
        let admission = self.drivers.reserve()?;
        let config = self.client.clone();
        match admission.construct(|_| endpoint.connect_with(config, route.address(), "gnunet")) {
            Ok((driver, connecting)) => Ok(Connecting {
                driver: DriverId {
                    owner: self.owner,
                    id: driver,
                },
                connecting,
                route,
            }),
            Err(Construct::Backend(e)) => Err(Failure::Connect(e)),
            Err(Construct::Protocol(e)) => Err(e.into()),
            Err(Construct::MissingDriver(connecting)) => {
                drop(connecting);
                Err(Failure::BackendInvariant)
            }
            Err(Construct::Spawned { error, id }) => {
                self.failed_driver = Some(id);
                Err(Failure::Connect(error))
            }
        }
    }
    /// Reserve the caller's row only once an admissible Incoming exists. Both
    /// reservations must succeed before Quinn can create a connection driver.
    fn poll_accept(
        &mut self,
        cx: &mut Context<'_>,
        admit: impl FnOnce(ConnectionRoute) -> Result<(), Protocol>,
    ) -> Poll<Result<Connecting, Failure>> {
        if self.stopped || Instant::now() >= self.hard {
            return Poll::Ready(Err(Protocol::Closed.into()));
        }
        let endpoint = self.inner.as_ref().ok_or(Protocol::Closed)?;
        let incoming = {
            let accept = endpoint.accept();
            let mut accept = std::pin::pin!(accept);
            match accept.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(None) => return Poll::Ready(Err(Protocol::Closed.into())),
                Poll::Ready(Some(incoming)) => incoming,
            }
        };
        let route = match self.peer(incoming.remote_address()).and_then(|route| {
            admit(route)?;
            Ok(route)
        }) {
            Ok(route) => route,
            Err(reason) => {
                incoming.refuse();
                return Poll::Ready(Err(reason.into()));
            }
        };
        let admission = match self.drivers.reserve() {
            Ok(admission) => admission,
            Err(e) => {
                incoming.refuse();
                return Poll::Ready(Err(e.into()));
            }
        };
        Poll::Ready(match admission.construct(|_| incoming.accept()) {
            Ok((driver, connecting)) => Ok(Connecting {
                driver: DriverId {
                    owner: self.owner,
                    id: driver,
                },
                connecting,
                route,
            }),
            Err(Construct::Backend(e)) => Err(Failure::Accept(e)),
            Err(Construct::Protocol(e)) => Err(e.into()),
            Err(Construct::MissingDriver(connecting)) => {
                drop(connecting);
                Err(Failure::BackendInvariant)
            }
            Err(Construct::Spawned { error, id }) => {
                self.failed_driver = Some(id);
                Err(Failure::Accept(error))
            }
        })
    }
    /// Drive the ready backend futures under the original source guard.
    pub(crate) fn poll_drivers(&mut self, cx: &mut Context<'_>) -> Result<bool, Failure> {
        let gate = &self.gate;
        let hard = self.hard;
        let progress = self.drivers.poll_turn(cx, || {
            if let Some(error) = gate.take_error() {
                return Err(Failure::Io(error));
            }
            if Instant::now() >= hard {
                gate.close();
                return Err(Protocol::Deadline.into());
            }
            Ok(())
        })?;
        if let Some(error) = gate.take_error() {
            return Err(Failure::Io(error));
        }
        Ok(progress)
    }
    pub(crate) fn driver_done(&self, driver: &DriverId) -> Result<bool, Failure> {
        Ok(self.drivers.done(&driver.id)?)
    }
    pub(crate) fn release_driver(&mut self, driver: &DriverId) -> Result<(), Failure> {
        Ok(self.drivers.retire_done(&driver.id)?)
    }
    pub(crate) fn retire_driver_at(
        &mut self,
        driver: &DriverId,
        at: Instant,
    ) -> Result<(), Failure> {
        if driver.id == self.endpoint_driver {
            return Err(Protocol::InvalidInput.into());
        }
        Ok(self.drivers.retire_at(&driver.id, at)?)
    }
    pub(crate) fn driver_was_canceled(&self, driver: &DriverId) -> Result<bool, Failure> {
        Ok(self.drivers.was_canceled(&driver.id)?)
    }
    /// The original process endpoint/socket/driver survives a connection cut.
    pub(crate) fn cancel_driver(&mut self, driver: &DriverId) -> Result<bool, Failure> {
        if driver.id == self.endpoint_driver {
            return Err(Protocol::InvalidInput.into());
        }
        Ok(self.drivers.cancel(&driver.id)?)
    }
    /// Stops admission and requests real original endpoint/connection closure;
    /// pending backend futures remain caller-driven until final actual teardown.
    pub(crate) fn begin_close(&mut self) {
        self.stopped = true;
        self.drivers.stop_admission();
        if let Some(endpoint) = self.inner.take() {
            endpoint.close(quinn::VarInt::from_u32(0), b"");
            // Healthy EndpointDriver completes only after no application
            // Endpoint refs remain AND all actual connection drivers drain.
            drop(endpoint);
        }
    }
    pub(crate) fn quiescent(&self) -> bool {
        self.drivers.is_quiescent()
    }
    /// Call after original app handles/IO debts were retired. No new clock is
    /// needed for hard/clock-failure cleanup; force-drop is reported explicitly.
    pub(crate) fn close(mut self) -> Closed {
        self.begin_close();
        self.gate.close();
        Closed {
            forced_drivers: self.drivers.force_drop(),
            handles_dropped: true,
        }
    }
}

pub(super) struct ConfiguredTls {
    client: quinn::ClientConfig,
    server: quinn::ServerConfig,
    initial_bytes: u64,
}

pub(super) fn configure(mut tls: Tls, limits: Limits) -> Result<ConfiguredTls, Failure> {
    if limits.connections == 0
        || limits.connections > 65535
        || limits.bidi < 2
        || limits.receive_bytes < limits.stream_bytes
        || limits.stream_bytes < 4096
        || limits.send_bytes < 4096
        || limits.initial_bytes == 0
        || limits.idle.is_zero()
    {
        return Err(Protocol::InvalidInput.into());
    }
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(quinn::VarInt::from_u32(limits.bidi));
    transport.max_concurrent_uni_streams(quinn::VarInt::from_u32(3));
    transport.receive_window(quinn::VarInt::from_u32(limits.receive_bytes));
    transport.stream_receive_window(quinn::VarInt::from_u32(limits.stream_bytes));
    transport.send_window(limits.send_bytes);
    transport.datagram_receive_buffer_size(None);
    transport.datagram_send_buffer_size(0);
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(limits.idle).map_err(|_| Protocol::InvalidInput)?,
    ));
    let transport = Arc::new(transport);
    tls.client.transport_config(transport.clone());
    tls.server.transport_config(transport);
    tls.server.migration(false);
    tls.server.incoming_buffer_size(limits.initial_bytes);
    Ok(ConfiguredTls {
        client: tls.client,
        server: tls.server,
        initial_bytes: limits.initial_bytes,
    })
}

#[cfg(all(test, feature = "fresh-tls"))]
#[path = "endpoint/tests.rs"]
mod tests;
