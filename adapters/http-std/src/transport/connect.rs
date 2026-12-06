//! Direct and proxied socket attempts for one HTTP job.

use super::{
    Proxy, ProxyKind, Socket, SocketDiagnostic, Tls, connect_tunnel, hostname, socks, socks5_auth,
};
use crate::{
    Error, Fault, HttpLimits,
    bounded_io::{Counted, Counters, IoLease},
};
use gnunet_client_host::resolution::{AddressLookup, SharedResolution};
use gnunet_service_runtime::{connection::ConnectionLease, network::SocketPolicy};
use std::{
    future::{Future, poll_fn},
    io,
    net::IpAddr,
    pin::Pin,
    rc::Rc,
    sync::{Arc, atomic::Ordering},
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    time::Instant,
};
use url::Url;

/// All attempts and redirects consume the same job's deadline and I/O budget.
pub(crate) struct Connector<'job> {
    pub(crate) resolution: &'job SharedResolution,
    pub(crate) tls: &'job Tls,
    pub(crate) lease: &'job Rc<IoLease>,
    pub(crate) counts: &'job Arc<Counters>,
    pub(crate) limits: &'job HttpLimits,
    pub(crate) socket_policy: &'job SocketPolicy,
}

/// Which peer reads the HTTP request line and proxy credentials.
#[derive(Clone, Copy)]
pub(crate) enum RequestTarget<'proxy> {
    Origin,
    ForwardProxy(&'proxy Proxy),
}

impl Connector<'_> {
    pub(crate) async fn connect<'proxy>(
        &self,
        url: &Url,
        proxy: Option<&'proxy Proxy>,
    ) -> Result<(Socket, RequestTarget<'proxy>), Error> {
        let host = hostname(url)?;
        let port = url.port_or_known_default().ok_or(Fault::InvalidInput)?;
        let (socket, target) = if let Some(proxy) = proxy {
            match proxy.kind {
                ProxyKind::Http | ProxyKind::Http10 => {
                    let mut io = self.proxy_socket(proxy).await?;
                    if url.scheme() == "https" {
                        connect_tunnel(&mut io, proxy, url, self.limits.header_bytes).await?;
                        (io, RequestTarget::Origin)
                    } else {
                        (io, RequestTarget::ForwardProxy(proxy))
                    }
                }
                ProxyKind::Socks4a | ProxyKind::Socks5Hostname => {
                    let mut io = self.proxy_socket(proxy).await?;
                    if proxy.kind == ProxyKind::Socks5Hostname {
                        socks5_auth(&mut io, proxy).await?
                    }
                    let address = match url.host() {
                        Some(url::Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
                        Some(url::Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
                        _ => None,
                    };
                    socks(&mut io, proxy, &host, port, address).await?;
                    (io, RequestTarget::Origin)
                }
                ProxyKind::Socks4 | ProxyKind::Socks5 => {
                    // Proxy lookup/socket effects happen separately before taking each
                    // target callback. Never hold an unused target callback while doing
                    // another Resolver/native connection attempt.
                    let first_io = self.proxy_socket(proxy).await?;
                    let mut initial = Some(first_io);
                    let timeout = self.remaining();
                    let mut lookup = if proxy.kind == ProxyKind::Socks4 {
                        self.resolution.lookup_ipv4(host.as_bytes(), timeout)?
                    } else {
                        self.resolution.lookup(host.as_bytes(), timeout)?
                    }
                    .ok_or(Fault::Unavailable)?;
                    loop {
                        let mut io = match initial.take() {
                            Some(io) => io,
                            None => self.proxy_socket(proxy).await?,
                        };
                        if proxy.kind == ProxyKind::Socks5 {
                            socks5_auth(&mut io, proxy).await?
                        }
                        let address = poll_fn(|cx| lookup.poll_next(cx))
                            .await?
                            .ok_or(Fault::Unavailable)?;
                        let result = acknowledge(
                            &mut *lookup,
                            socks(&mut io, proxy, &host, port, Some(address)),
                        )
                        .await;
                        match result {
                            Ok(()) => {
                                let drain = lookup.connected()?;
                                let io = Box::new(Leased {
                                    inner: io,
                                    _lookup: drain,
                                }) as Socket;
                                break (io, RequestTarget::Origin);
                            }
                            Err(Error::Fault(Fault::Unavailable)) => {
                                drop(io);
                                tokio::task::yield_now().await;
                            }
                            Err(error) => return Err(error),
                        }
                    }
                }
            }
        } else {
            (self.tcp(&host, port).await?, RequestTarget::Origin)
        };
        Ok((self.tls.for_endpoint(socket, url).await?, target))
    }

    fn remaining(&self) -> Duration {
        self.lease
            .bounds()
            .hard()
            .saturating_duration_since(Instant::now())
    }

    async fn tcp(&self, host: &str, port: u16) -> Result<Socket, Error> {
        self.lease.check()?;
        let mut lookup = self
            .resolution
            .lookup(host.as_bytes(), self.remaining())?
            .ok_or(Fault::Unavailable)?;
        let mut last = None;
        loop {
            let endpoint = poll_fn(|cx| lookup.poll_endpoint(cx, port)).await?;
            let Some(endpoint) = endpoint else {
                return Err(last
                    .unwrap_or_else(|| {
                        io::Error::new(
                            io::ErrorKind::NotFound,
                            "shared Resolver returned no address",
                        )
                    })
                    .into());
            };
            self.lease.check()?;
            self.counts
                .probes
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |used| {
                    (used < self.limits.probes).then(|| used + 1)
                })
                .map_err(|_| Fault::Capacity)?;
            let attempt = async {
                let socket = self.socket_policy.tcp_socket(endpoint)?;
                self.lease.check()?;
                socket.connect(endpoint).await.map_err(Error::Io)
            };
            match acknowledge(&mut *lookup, attempt).await {
                Ok(socket) => {
                    let (socket, diagnostics) =
                        gnunet_service_runtime::accepted::initialize_tcp_stream(socket)
                            .map_err(Error::Initialization)?;
                    if !diagnostics.is_empty() {
                        let mut retained = self
                            .counts
                            .diagnostics
                            .lock()
                            .map_err(|_| Fault::Conflict)?;
                        for diagnostic in diagnostics {
                            retained.push(SocketDiagnostic {
                                probe: self.counts.probes.load(Ordering::Relaxed),
                                diagnostic,
                            });
                        }
                    }
                    let retained = lookup.connected()?;
                    return Ok(Box::new(Counted {
                        inner: Leased {
                            inner: socket,
                            _lookup: retained,
                        },
                        lease: self.lease.clone(),
                        counts: self.counts.clone(),
                        maximum: self.limits.wire_bytes,
                    }));
                }
                Err(Error::Io(error)) => last = Some(error),
                Err(error) => return Err(error),
            }
            tokio::task::yield_now().await;
        }
    }

    async fn proxy_socket(&self, proxy: &Proxy) -> Result<Socket, Error> {
        let endpoint =
            Url::parse(std::str::from_utf8(&proxy.endpoint).map_err(|_| Fault::InvalidInput)?)?;
        let host = hostname(&endpoint)?;
        let port = endpoint.port().unwrap_or(1080);
        let socket = self.tcp(&host, port).await?;
        self.tls.for_endpoint(socket, &endpoint).await
    }
}

async fn acknowledge<T, F: Future<Output = Result<T, Error>>>(
    lookup: &mut dyn AddressLookup,
    future: F,
) -> Result<T, Error> {
    let mut future = Box::pin(future);
    let mut acknowledged = false;
    poll_fn(|cx| {
        let result = future.as_mut().poll(cx);
        if !acknowledged {
            lookup.address_effect_done()?;
            acknowledged = true;
        }
        result
    })
    .await
}

struct Leased<Inner> {
    inner: Inner,
    _lookup: Box<dyn ConnectionLease>,
}
impl<Inner: AsyncRead + Unpin> AsyncRead for Leased<Inner> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}
impl<Inner: AsyncWrite + Unpin> AsyncWrite for Leased<Inner> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        b: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, b)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
