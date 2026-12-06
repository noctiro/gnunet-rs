//! Address deltas on loopback NAT clients with one output slot per stream.

use super::*;
use crate::manager::Manager;
use gnunet_client_host::resolution::{AddressLookup, ResolutionContext, ResolutionTimer};
use gnunet_nat::{address::SocketAddress, stun};
use gnunet_service_runtime::clock::{RuntimeClock, SystemClock};
use std::{io, net::Ipv6Addr};

struct Offline(Arc<dyn RuntimeClock>);

impl ResolutionContext for Offline {
    fn clock(&self) -> Arc<dyn RuntimeClock> {
        self.0.clone()
    }

    fn lookup(&self, _: &[u8], _: Duration) -> io::Result<Option<Box<dyn AddressLookup>>> {
        Err(io::Error::other("unexpected DNS lookup for passive STUN"))
    }

    fn timer(&self, _: Duration) -> io::Result<ResolutionTimer> {
        Err(io::Error::other(
            "unexpected resolver timer for passive STUN",
        ))
    }
}

struct Subscriber {
    server: Server,
    client: TcpStream,
    source: Source,
    profile: Profile,
}

impl Subscriber {
    async fn new() -> Result<Self, Failure> {
        let profile = native_profile()?;
        let mut config = Configuration::default();
        config.deserialize(b"[nat]\nENABLE_UPNP=NO\nENABLE_IPSCAN=NO\n", None)?;
        let settings = Settings::read(&config)?;
        let mut server = Server::new_discovery(
            config,
            settings,
            state::Limits::default(),
            Limits {
                clients: 2,
                output_frames: 1,
                io_slice_bytes: 3,
                ..Limits::default()
            },
            Ports {
                options: ServiceOptions::default(),
                unix: UnixAccess::default(),
            },
            ProviderPorts {
                resolver: Arc::new(Offline(Arc::new(SystemClock))),
                changes: NetworkChanges::default(),
                socket_policy: SocketPolicy::default(),
            },
        )?;
        let (client, source) = Self::connect(&mut server, profile).await?;
        Ok(Self {
            server,
            client,
            source,
            profile,
        })
    }

    async fn connect(
        server: &mut Server,
        profile: Profile,
    ) -> Result<(TcpStream, Source), Failure> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let mut client = TcpStream::connect(listener.local_addr()?).await?;
        let mut storage = [0; 16];
        let mut bindings = nat::AddressWriter::new(&mut storage, profile);
        bindings.push(nat::Address::V4 {
            ip: [0; 4],
            port: 2086,
        })?;
        let request = nat::Request::Register {
            flags: nat::ADDRESSES,
            protocol: gnunet_nat::PortProtocol::Udp.number(),
            addresses: bindings.addresses(),
            section: b"test\0",
        };
        let mut frame = vec![0; request.encoded_len(profile)?];
        request.encode(profile, &mut frame)?;
        client.write_all(&frame).await?;
        let mut accepted = None;
        let source = loop {
            server
                .drive(&[Listener::Tcp(&listener)], None, |event| {
                    if let Event::Accepted(source) = event {
                        accepted = Some(source);
                    }
                })
                .await?;
            if let Some(source) = accepted
                && manager(server)?.core().registration(source)?.is_some()
            {
                break source;
            }
        };
        Ok((client, source))
    }

    // One fixed STUN server replaces its previous external-IP observation.
    fn mapped(&mut self, ip: [u8; 4]) -> Result<(), Failure> {
        self.mapped_by([192, 0, 2, 1], ip)
    }

    fn mapped_by(&mut self, server_ip: [u8; 4], ip: [u8; 4]) -> Result<(), Failure> {
        let mut sender = [0; 16];
        nat::Address::V4 {
            ip: server_ip,
            port: 3478,
        }
        .encode(self.profile, &mut sender)?;
        let mut buffer = [0; 32];
        let mut packet =
            stun::Writer::new(&mut buffer, stun::BINDING, stun::Class::Success, &[0; 12])?;
        packet.push(
            stun::MAPPED_ADDRESS,
            &[0, 1, 0x20, 0x86, ip[0], ip[1], ip[2], ip[3]],
        )?;
        manager(&mut self.server)?.request(
            self.source,
            nat::Request::Stun {
                sender: nat::RawAddress::decode(&sender, self.profile)?,
                payload: packet.as_bytes(),
            },
            &mut |_| {},
        )
    }

    async fn queued(&mut self) -> Result<(), Failure> {
        loop {
            let mut queued = false;
            self.server
                .drive(&[], None, |event| {
                    queued |= matches!(event, Event::Queued { .. })
                })
                .await?;
            if queued {
                return Ok(());
            }
        }
    }

    async fn change(&mut self) -> Result<(i32, [u8; 4]), Failure> {
        let previous = self.server.report().written;
        while self.server.report().written == previous {
            self.server.drive(&[], None, |_| {}).await?;
        }
        Self::read_change(&mut self.client, self.profile).await
    }

    async fn read_change(
        client: &mut TcpStream,
        profile: Profile,
    ) -> Result<(i32, [u8; 4]), Failure> {
        let len = client.read_u16().await?;
        let mut frame = [0; 28]; // NAT_ADDRESS_CHANGE with an IPv4 sockaddr.
        if usize::from(len) != frame.len() {
            return Err("unexpected NAT address change length".into());
        }
        frame[..2].copy_from_slice(&len.to_be_bytes());
        client.read_exact(&mut frame[2..]).await?;
        let nat::Response::AddressChange {
            add_remove,
            class,
            address,
        } = nat::Response::decode(&frame, profile)?
        else {
            return Err("expected an address change".into());
        };
        let nat::Address::V4 { ip, port: 0 } = address.address() else {
            return Err("expected the portless IPv4 STUN address".into());
        };
        if class.0 != (nat::AddressClass::GLOBAL.0 | nat::AddressClass::EXTERN.0) {
            return Err("wrong address class".into());
        }
        Ok((add_remove, ip))
    }
}

fn manager(server: &mut Server) -> Result<&mut Manager, Failure> {
    match &mut server.application {
        Application::Discovery(discovery) => Ok(&mut discovery.manager),
        _ => Err("expected discovery server".into()),
    }
}

#[test]
fn manual_ipv6_reaches_only_same_family_registrations_with_listener_disabled() -> Result<(), Failure>
{
    run(async {
        let mut config = Configuration::default();
        config.deserialize(
            b"[nat]\nDISABLEV6=YES\nENABLE_UPNP=NO\nENABLE_IPSCAN=NO\n[test]\nHOLE_EXTERNAL=[::1]:31086\n",
            None,
        )?;
        let settings = Settings::read(&config)?;
        let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
        let mut manager = Manager::new(
            config,
            settings,
            state::Limits::default(),
            Arc::new(Offline(clock.clone())),
            clock,
            NetworkChanges::default(),
        )?;
        let ip = Ipv6Addr::LOCALHOST.octets();
        let profile = native_profile()?;
        for binding in [
            nat::Address::V4 {
                ip: Ipv4Addr::LOCALHOST.octets(),
                port: 2086,
            },
            nat::Address::V6 {
                ip,
                port: 2086,
                flow: 0,
                scope: 0,
            },
        ] {
            let source = manager.source_attached()?;
            let mut storage = [0; 28];
            let mut bindings = nat::AddressWriter::new(&mut storage, profile);
            bindings.push(binding)?;
            manager.request(
                source,
                nat::Request::Register {
                    flags: nat::ADDRESSES,
                    protocol: gnunet_nat::PortProtocol::Udp.number(),
                    addresses: bindings.addresses(),
                    section: b"test\0",
                },
                &mut |_| {},
            )?;
            let notification = manager.take_notification_for(source);
            if matches!(binding, nat::Address::V6 { .. }) {
                assert_eq!(
                    notification,
                    Some(state::EventKind::AddressChange {
                        added: true,
                        value: state::Advertised {
                            address: SocketAddress::V6 {
                                ip,
                                port: 31086,
                                flow: 0,
                                scope: 0,
                            },
                            class: nat::AddressClass(
                                nat::AddressClass::GLOBAL.0 | nat::AddressClass::MANUAL.0
                            ),
                        },
                    })
                );
            } else {
                assert_eq!(notification, None);
            }
            assert_eq!(manager.take_notification(), None);
        }
        Ok(())
    })
}

#[test]
fn subscriber_receives_new_observations_while_another_write_is_held() -> Result<(), Failure> {
    run(async {
        let mut slow = Subscriber::new().await?;
        let (mut client, fast) = Subscriber::connect(&mut slow.server, slow.profile).await?;
        let slow_slot =
            Server::peer_slot(&slow.server.peers, slow.source).ok_or("missing slow subscriber")?;
        let fast_slot =
            Server::peer_slot(&slow.server.peers, fast).ok_or("missing fast subscriber")?;
        let first = [203, 0, 113, 1];
        let second = [203, 0, 113, 2];
        slow.mapped(first)?;
        // Start one physical frame on the slow stream, then hold its write polls
        // to simulate missing write readiness independently of kernel buffer size.
        while slow
            .server
            .peers
            .get(slow_slot)
            .ok_or("slow subscriber closed")?
            .io
            .written_prefix_bytes()
            == 0
        {
            poll_fn(|cx| slow.server.peer(cx, slow_slot, &mut |_| {})).await?;
        }
        let prefix = slow
            .server
            .peers
            .get(slow_slot)
            .ok_or("slow subscriber closed")?
            .io
            .written_prefix_bytes();
        slow.mapped_by([192, 0, 2, 2], second)?;
        for ip in [first, second] {
            let mut written = false;
            while !written {
                poll_fn(|cx| {
                    slow.server.peer(cx, fast_slot, &mut |event| {
                        written |= matches!(event, Event::Written { source, .. } if source == fast);
                    })
                })
                .await?;
            }
            assert_eq!(
                Subscriber::read_change(&mut client, slow.profile).await?,
                (1, ip)
            );
        }
        let held = &slow
            .server
            .peers
            .get(slow_slot)
            .ok_or("slow subscriber closed")?
            .io;
        assert_eq!(held.queued_frames(), 1);
        assert_eq!(held.written_prefix_bytes(), prefix);

        // Restore normal reactor polling; the held stream retains both events.
        assert_eq!(slow.change().await?, (1, first));
        assert_eq!(slow.change().await?, (1, second));
        Ok(())
    })
}

#[test]
fn subscriber_only_receives_removals_for_written_addresses() -> Result<(), Failure> {
    run(async {
        let mut peer = Subscriber::new().await?;
        let first = [203, 0, 113, 1];
        let second = [203, 0, 113, 2];
        peer.mapped(first)?;
        peer.queued().await?;
        assert_eq!(peer.server.report().written, 0);
        peer.mapped(second)?;
        assert_eq!(peer.change().await?, (1, second));
        peer.mapped(first)?;
        assert_eq!(peer.change().await?, (0, second));
        assert_eq!(peer.change().await?, (1, first));
        peer.mapped(second)?;
        assert_eq!(peer.change().await?, (0, first));
        assert_eq!(peer.change().await?, (1, second));
        Ok(())
    })
}

#[test]
fn obsolete_partially_written_address_closes_its_stream() -> Result<(), Failure> {
    run(async {
        let mut peer = Subscriber::new().await?;
        peer.mapped([203, 0, 113, 1])?;
        peer.queued().await?;
        let slot =
            Server::peer_slot(&peer.server.peers, peer.source).ok_or("missing subscriber")?;
        let written = loop {
            peer.server.drive(&[], None, |_| {}).await?;
            let peer = peer
                .server
                .peers
                .get(slot)
                .ok_or("subscriber closed before write")?;
            let written = peer.io.written_prefix_bytes();
            if written != 0 {
                break written;
            }
        };
        peer.mapped([203, 0, 113, 2])?;
        while peer.server.report().closed == 0 {
            peer.server.drive(&[], None, |_| {}).await?;
        }
        let mut bytes = Vec::new();
        peer.client.read_to_end(&mut bytes).await?;
        assert_eq!(bytes.len(), written);
        assert_eq!(peer.server.report().written, 0);
        Ok(())
    })
}
