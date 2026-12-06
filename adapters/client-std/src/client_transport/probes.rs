//! TCP probe ownership from Resolver address admission through socket handoff.

use super::{CONNECT_TIMEOUT, native_guard};
use crate::{
    ConnectGuard,
    resolution::{PortError, ResolutionTimer, SharedResolution},
};
use gnunet_service_runtime::connection::Connection;
use std::{
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    task::{Context, Poll},
};
use tokio::net::TcpStream;

type SocketConnect = Pin<Box<dyn Future<Output = io::Result<TcpStream>> + Send>>;

enum Probe {
    Connecting {
        socket: SocketConnect,
        deadline: ResolutionTimer,
    },
    Connected(Option<TcpStream>),
}

impl Probe {
    fn start(
        address: SocketAddr,
        resolution: &SharedResolution,
        guard: &Option<ConnectGuard>,
        cx: &mut Context<'_>,
    ) -> io::Result<Self> {
        native_guard(guard)?;
        // Start the native connection in the address callback, before sampling
        // the original write deadline. An immediate socket failure uses no timer.
        let mut socket = Box::pin(TcpStream::connect(address));
        let connected = match socket.as_mut().poll(cx) {
            Poll::Ready(result) => Some(result?),
            Poll::Pending => None,
        };
        let deadline = resolution.timer(CONNECT_TIMEOUT).map_err(PortError::mark)?;
        native_guard(guard)?;
        if let Some(stream) = connected {
            stream.set_nodelay(true)?;
            Ok(Self::Connected(Some(stream)))
        } else {
            Ok(Self::Connecting { socket, deadline })
        }
    }

    fn poll(
        &mut self,
        guard: &Option<ConnectGuard>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<TcpStream>> {
        native_guard(guard)?;
        match self {
            Self::Connected(stream) => Poll::Ready(
                stream
                    .take()
                    .ok_or_else(|| io::ErrorKind::NotConnected.into()),
            ),
            Self::Connecting { socket, deadline } => match socket.as_mut().poll(cx) {
                Poll::Ready(result) => {
                    let stream = result?;
                    native_guard(guard)?;
                    stream.set_nodelay(true)?;
                    Poll::Ready(Ok(stream))
                }
                Poll::Pending => match deadline.as_mut().poll(cx) {
                    Poll::Ready(Ok(())) => Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "official TCP address probe expired",
                    ))),
                    Poll::Ready(Err(error)) => Poll::Ready(Err(PortError::mark(error))),
                    Poll::Pending => Poll::Pending,
                },
            },
        }
    }
}

pub(super) struct Probes<'a> {
    resolution: SharedResolution,
    guard: &'a Option<ConnectGuard>,
    limit: usize,
    sockets: Vec<Probe>,
    issued: usize,
    last_error: Option<io::Error>,
}

impl<'a> Probes<'a> {
    pub(super) fn new(
        resolution: SharedResolution,
        limit: usize,
        guard: &'a Option<ConnectGuard>,
    ) -> Self {
        Self {
            resolution,
            guard,
            limit,
            sockets: Vec::new(),
            issued: 0,
            last_error: None,
        }
    }

    pub(super) fn add(&mut self, address: SocketAddr, cx: &mut Context<'_>) -> io::Result<()> {
        if self.issued >= self.limit {
            return Err(PortError::mark(io::Error::new(
                io::ErrorKind::OutOfMemory,
                "official client address-probe capacity exhausted",
            )));
        }
        self.sockets
            .try_reserve(1)
            .map_err(|_| PortError::mark(io::ErrorKind::OutOfMemory.into()))?;
        match Probe::start(address, &self.resolution, self.guard, cx) {
            Ok(probe) => self.sockets.push(probe),
            Err(error) if PortError::from_io(&error).is_some() => return Err(error),
            Err(error) => self.last_error = Some(error),
        }
        self.issued += 1;
        Ok(())
    }

    pub(super) fn poll(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<Connection>> {
        let mut index = 0;
        while index < self.sockets.len() {
            match self.sockets[index].poll(self.guard, cx) {
                Poll::Ready(Ok(stream)) => {
                    self.sockets.clear();
                    return Poll::Ready(Ok(Connection::from_tcp(stream)));
                }
                Poll::Ready(Err(error)) => {
                    if PortError::from_io(&error).is_some() {
                        return Poll::Ready(Err(error));
                    }
                    drop(self.sockets.remove(index));
                    self.last_error = Some(error);
                }
                Poll::Pending => index += 1,
            }
        }
        Poll::Pending
    }

    pub(super) fn is_empty(&self) -> bool {
        self.sockets.is_empty()
    }

    pub(super) fn failure(&mut self) -> io::Error {
        self.last_error.take().unwrap_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                "official resolver returned no usable addresses",
            )
        })
    }
}
