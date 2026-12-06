//! Tokio readiness for the original Quinn UDP socket and ancillary data.
use crate::route::{Listener, is_link_local};
use quinn::{AsyncUdpSocket, UdpPoller, udp};
use std::{
    io::{self, IoSliceMut},
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, ready},
};
use tokio::{io::Interest, net::UdpSocket};

#[derive(Debug)]
pub(super) struct ReactorSocket {
    io: UdpSocket,
    protocol: udp::UdpSocketState,
    listener: Listener,
}

impl ReactorSocket {
    pub(super) fn new(socket: std::net::UdpSocket, listener: Listener) -> io::Result<Self> {
        let protocol = udp::UdpSocketState::new((&socket).into())?;
        let io = UdpSocket::from_std(socket)?;
        Ok(Self {
            io,
            protocol,
            listener,
        })
    }
}

#[derive(Debug)]
struct Writable(Arc<ReactorSocket>);

impl UdpPoller for Writable {
    fn poll_writable(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        // The private endpoint owner polls every original Quinn driver with
        // the same caller context. The readiness slot needs only that waker.
        self.0.io.poll_send_ready(cx)
    }
}

impl AsyncUdpSocket for ReactorSocket {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable(self))
    }

    fn try_send(&self, packet: &udp::Transmit<'_>) -> io::Result<()> {
        self.io.try_io(Interest::WRITABLE, || {
            match scoped_transmit(self.listener, packet)? {
                Some(scoped) => self.protocol.try_send((&self.io).into(), &scoped),
                None => self.protocol.try_send((&self.io).into(), packet),
            }
        })
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        buffers: &mut [IoSliceMut<'_>],
        meta: &mut [udp::RecvMeta],
    ) -> Poll<io::Result<usize>> {
        ready!(self.io.poll_recv_ready(cx))?;
        match self.io.try_io(Interest::READABLE, || {
            self.protocol.recv((&self.io).into(), buffers, meta)
        }) {
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                // try_io cleared this readiness after a cached hint. Give the
                // caller one turn to register again before any further I/O.
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            result => Poll::Ready(result.inspect(|&count| {
                if self.listener.address().is_ipv6() {
                    for entry in meta.iter_mut().take(count) {
                        received(self.listener, entry);
                    }
                }
            })),
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(self.listener.address())
    }

    fn max_transmit_segments(&self) -> usize {
        self.protocol.max_gso_segments()
    }

    fn max_receive_segments(&self) -> usize {
        self.protocol.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        self.protocol.may_fragment()
    }
}

fn received(listener: Listener, meta: &mut udp::RecvMeta) {
    if listener.zone().is_some() {
        // A specific bound socket can authorize a missing peer zone. A zone
        // or destination from the kernel that contradicts that bind cannot.
        if meta.dst_ip.is_none_or(|ip| ip == listener.address().ip())
            && let Ok(peer) = listener.peer(meta.addr)
        {
            meta.addr = peer.address();
            return;
        }
    } else if !is_link_local(meta.addr.ip()) && !meta.dst_ip.is_some_and(is_link_local) {
        return;
    }
    // Keep each metadata entry in place beside its receive buffer. Quinn
    // treats a zero-length entry as an empty datagram, without a buffer move.
    meta.len = 0;
}

fn scoped_transmit<'a>(
    listener: Listener,
    packet: &udp::Transmit<'a>,
) -> io::Result<Option<udp::Transmit<'a>>> {
    if listener.zone().is_none() {
        return Ok(None);
    }
    let peer = listener
        .peer(packet.destination)
        .map_err(io::Error::other)?;
    if packet
        .src_ip
        .is_some_and(|ip| ip != listener.address().ip())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "Quinn source differs from the scoped listener",
        ));
    }
    Ok(Some(udp::Transmit {
        destination: peer.address(),
        // quinn-udp would encode only the source IP, with no interface
        // index. The scoped bind already fixes the exact source address.
        src_ip: None,
        ..packet.clone()
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scoped_io_retains_the_original_bound_source_and_packet_storage()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = Listener::test_route("[fe80::1%7]:2086".parse()?);
        let wildcard = Listener::test_route("[::]:2086".parse()?);
        let remote = "[fe80::2]:2086".parse()?;
        let base = udp::RecvMeta {
            addr: remote,
            len: 10,
            stride: 10,
            ecn: Some(udp::EcnCodepoint::Ect0),
            dst_ip: Some(listener.address().ip()),
        };
        let mut meta = base;
        received(listener, &mut meta);
        assert_eq!(meta.addr, "[fe80::2%7]:2086".parse()?);
        assert_eq!(meta.len, base.len);
        let sent = udp::Transmit {
            destination: meta.addr,
            ecn: meta.ecn,
            contents: b"datagrams",
            segment_size: Some(5),
            src_ip: meta.dst_ip,
        };
        let scoped = scoped_transmit(listener, &sent)?.ok_or("scoped send required")?;
        assert_eq!(scoped.destination, meta.addr);
        assert_eq!(scoped.src_ip, None);
        assert_eq!(scoped.ecn, sent.ecn);
        assert_eq!(scoped.segment_size, sent.segment_size);
        assert_eq!(scoped.contents.as_ptr(), sent.contents.as_ptr());

        let mut wrong_zone = udp::RecvMeta {
            addr: "[fe80::2%8]:2086".parse()?,
            ..base
        };
        received(listener, &mut wrong_zone);
        assert_eq!(wrong_zone.len, 0);
        let mut wrong_destination = udp::RecvMeta {
            dst_ip: Some("fe80::3".parse()?),
            ..base
        };
        received(listener, &mut wrong_destination);
        assert_eq!(wrong_destination.len, 0);
        received(wildcard, &mut meta);
        assert_eq!(meta.len, 0);
        Ok(())
    }
}
