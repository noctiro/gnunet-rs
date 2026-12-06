//! Actual dedicated-socket external-IP STUN probe. The application's existing
//! transport socket is never taken over by this monitor.
use crate::{
    Error,
    deadline::{Bounds, Gate},
    stun::{Event, Limits, Request, Servers},
};
use gnunet_client_host::resolution::SharedResolution;
use gnunet_service_runtime::{clock::RuntimeClock, network::SocketPolicy};
use gnunet_types::Error as Fault;
use std::{
    future::poll_fn,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    task::Poll,
};
use tokio::io::ReadBuf;

/// Divide both remaining deadlines when each sequential attempt starts. An
/// early refusal leaves the unused time available to the remaining servers.
pub(crate) fn attempts<'a>(
    servers: &'a Servers,
    clock: &'a dyn RuntimeClock,
    bounds: Bounds,
) -> impl Iterator<Item = Result<(&'a [u8], u16, Bounds), Error>> + 'a {
    let endpoints = servers.iter();
    let count = endpoints.len();
    endpoints
        .zip((1..=count).rev())
        .map(move |((host, port), left)| {
            let start = tokio::time::Instant::now();
            let now = bounds.check(clock)?;
            let left = u32::try_from(left).map_err(|_| Fault::Overflow)?;
            let expires = now + (bounds.expires() - now).div_ceil(u64::from(left));
            let hard = start + (bounds.hard() - start) / left;
            Ok((host, port, bounds.tightened(expires, hard)))
        })
}

/// Perform a real original bounded IPv4 STUN transaction, returning only the
/// server's matched mapped-address claim. It is not a remote reachability test.
pub async fn external_ipv4(
    resolver: SharedResolution,
    clock: Arc<dyn RuntimeClock>,
    server: &[u8],
    port: u16,
    bounds: Bounds,
    max_datagrams: usize,
) -> Result<Ipv4Addr, Error> {
    external_ipv4_with_socket_policy(
        resolver,
        clock,
        server,
        port,
        bounds,
        max_datagrams,
        SocketPolicy::default(),
    )
    .await
}

/// Run the bounded STUN probe using the application's original socket policy.
pub async fn external_ipv4_with_socket_policy(
    resolver: SharedResolution,
    clock: Arc<dyn RuntimeClock>,
    server: &[u8],
    port: u16,
    bounds: Bounds,
    max_datagrams: usize,
    socket_policy: SocketPolicy,
) -> Result<Ipv4Addr, Error> {
    if max_datagrams == 0 {
        return Err(Fault::InvalidInput.into());
    }
    let mut gate = Gate::new_with_socket_policy(clock.clone(), bounds, socket_policy)?;
    // One complete UDP payload fits without a truncated oversized datagram
    // masquerading as a shorter valid STUN response. Keep this out of the
    // future's inline storage and fail before creating a socket on allocation loss.
    let mut received = Vec::new();
    received
        .try_reserve_exact(65536)
        .map_err(|_| Fault::Capacity)?;
    received.resize(65536, 0);
    let socket = Arc::new(gate.bind_udp(SocketAddr::from(([0, 0, 0, 0], 0))).await?);
    let mut request = Request::start(
        resolver,
        clock,
        socket.clone(),
        server,
        port,
        bounds,
        Limits::default(),
    )?;
    let mut finished = false;
    let mut datagrams = 0usize;
    poll_fn(|cx| {
        match gate.poll(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => {
                request.cancel();
                return Poll::Ready(Err(e));
            }
            Poll::Ready(Ok(_)) => {}
        }
        if !finished {
            match request.poll(cx) {
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(Event::Finished { written: 0, .. })) => {
                    return Poll::Ready(Err(Fault::NotFound.into()));
                }
                Poll::Ready(Ok(Event::Finished { .. })) => finished = true,
                Poll::Ready(Ok(_)) => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Pending => {}
            }
        }
        if datagrams >= max_datagrams {
            return Poll::Ready(Err(Fault::Capacity.into()));
        }
        let mut read = ReadBuf::new(&mut received);
        match socket.poll_recv_from(cx, &mut read) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
            Poll::Ready(Ok(sender)) => {
                datagrams += 1;
                match request.on_datagram(&socket, sender, read.filled()) {
                    Ok(Some(gnunet_nat::address::SocketAddress::V4 { ip, .. })) => {
                        Poll::Ready(Ok(Ipv4Addr::from(ip)))
                    }
                    Ok(_) => {
                        cx.waker().wake_by_ref();
                        Poll::Pending
                    }
                    Err(e) => Poll::Ready(Err(e)),
                }
            }
        }
    })
    .await
}

#[cfg(test)]
mod tests;
