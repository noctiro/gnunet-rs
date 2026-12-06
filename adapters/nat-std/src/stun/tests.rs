use super::*;
use gnunet_client_host::resolution::{AddressLookup, ResolutionContext, ResolutionTimer};
use gnunet_service_runtime::{clock::SystemClock, connection::ConnectionLease};
use std::{
    io,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    time::Duration,
};

struct Resolver {
    clock: Arc<dyn RuntimeClock>,
    answers: [IpAddr; 3],
}

impl ResolutionContext for Resolver {
    fn clock(&self) -> Arc<dyn RuntimeClock> {
        self.clock.clone()
    }

    fn lookup(&self, _: &[u8], _: Duration) -> io::Result<Option<Box<dyn AddressLookup>>> {
        Ok(Some(Box::new(Answers {
            pending: false,
            addresses: self.answers.into_iter(),
        })))
    }

    fn timer(&self, _: Duration) -> io::Result<ResolutionTimer> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

struct Answers {
    pending: bool,
    addresses: std::array::IntoIter<IpAddr, 3>,
}

impl AddressLookup for Answers {
    fn poll_next(&mut self, _: &mut Context<'_>) -> Poll<io::Result<Option<IpAddr>>> {
        assert!(!self.pending, "previous Resolver callback was not returned");
        let address = self.addresses.next();
        self.pending = address.is_some();
        Poll::Ready(Ok(address))
    }

    fn address_effect_done(&mut self) -> io::Result<()> {
        assert!(std::mem::take(&mut self.pending));
        Ok(())
    }

    fn connected(self: Box<Self>) -> io::Result<Box<dyn ConnectionLease>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

fn round_trip(local: IpAddr, other: IpAddr) -> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let client = Arc::new(UdpSocket::bind((local, 0)).await?);
            let server = UdpSocket::bind((local, 0)).await?;
            let server_addr = server.local_addr()?;
            let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
            let resolver = Arc::new(Resolver {
                clock: clock.clone(),
                answers: [other, local, local],
            });
            let bounds = Bounds::after(clock.as_ref(), Duration::from_secs(3))?;
            let mut request = Request::start(
                resolver,
                clock,
                client.clone(),
                b"stun.test",
                server_addr.port(),
                bounds,
                Limits { addresses: 1 },
            )?;
            let mut written = None;
            loop {
                match request.drive().await? {
                    Event::Activity => {}
                    Event::Written {
                        server,
                        transaction,
                    } => {
                        assert_eq!(SocketAddr::from(server), server_addr);
                        assert!(written.replace(transaction).is_none());
                    }
                    Event::SendFailed { error, .. } => return Err(error.into()),
                    Event::Finished { written, failed } => {
                        assert_eq!((written, failed), (1, 0));
                        break;
                    }
                }
            }

            let mut packet = [0; 64];
            let (length, source) =
                tokio::time::timeout_at(bounds.hard(), server.recv_from(&mut packet)).await??;
            let received = stun::Message::decode(&packet[..length])?;
            assert_eq!(received.class(), stun::Class::Request);
            assert_eq!(Some(*received.transaction()), written);
            assert_eq!(source, client.local_addr()?);

            let transaction = *received.transaction();
            let mut mapped = [0; 20];
            mapped[2..4].copy_from_slice(&source.port().to_be_bytes());
            let len = match local {
                IpAddr::V4(ip) => {
                    mapped[1] = 1;
                    mapped[4..8].copy_from_slice(&ip.octets());
                    8
                }
                IpAddr::V6(ip) => {
                    mapped[1] = 2;
                    mapped[4..20].copy_from_slice(&ip.octets());
                    20
                }
            };
            let mut reply = stun::Writer::new(
                &mut packet,
                stun::BINDING,
                stun::Class::Success,
                &transaction,
            )?;
            reply.push(stun::MAPPED_ADDRESS, &mapped[..len])?;
            server.send_to(reply.as_bytes(), source).await?;
            let (len, sender) =
                tokio::time::timeout_at(bounds.hard(), client.recv_from(&mut packet)).await??;
            assert_eq!(
                request.on_datagram(&client, sender, &packet[..len])?,
                Some(source.into())
            );
            Ok(())
        })
}

#[test]
fn ipv4_probe_uses_its_bound_family_and_address_budget() -> Result<(), Box<dyn std::error::Error>> {
    round_trip(Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into())
}

#[test]
fn ipv6_probe_uses_its_bound_family_and_address_budget() -> Result<(), Box<dyn std::error::Error>> {
    round_trip(Ipv6Addr::LOCALHOST.into(), Ipv4Addr::LOCALHOST.into())
}
