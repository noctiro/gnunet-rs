use super::*;
use gnunet_config::Configuration;
use std::net::Ipv4Addr;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

#[cfg(feature = "providers")]
mod discovery;

fn run(test: impl Future<Output = Result<(), Failure>>) -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(Duration::from_secs(10), test).await? })
}

async fn read_proposal(client: &mut TcpStream) -> Result<Configuration, Failure> {
    let size = client.read_u16().await?;
    if size < 12 {
        return Err("short NAT-AUTO response".into());
    }
    let mut bytes = vec![0; usize::from(size)];
    bytes[..2].copy_from_slice(&size.to_be_bytes());
    client.read_exact(&mut bytes[2..]).await?;
    let response = nat_auto::Response::decode(&bytes)?;
    if response.status != nat_auto::Status::SUCCESS
        || response.nat_type != nat_auto::NatType::UNCLASSIFIED
    {
        return Err(format!("unexpected NAT-AUTO response codes: {response:?}").into());
    }
    let mut config = Configuration::default();
    config.deserialize(response.configuration_diff, None)?;
    Ok(config)
}

fn append_request(frames: &mut Vec<u8>, configuration: &[u8]) -> Result<(), Failure> {
    let request = nat_auto::Request { configuration };
    let start = frames.len();
    frames.resize(start + request.encoded_len()?, 0);
    request.encode(&mut frames[start..])?;
    Ok(())
}

#[test]
fn auto_serves_a_new_client_while_an_existing_pipeline_is_busy() -> Result<(), Failure> {
    run(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let listeners = [Listener::Tcp(&listener)];
        let mut server = Server::new_auto(
            Arc::new(ProjectData::default()),
            Limits {
                io_slice_bytes: 7,
                ..Limits::default()
            },
            Ports {
                options: ServiceOptions::default(),
                unix: UnixAccess::default(),
            },
        )?;
        let mut busy = TcpStream::connect(listener.local_addr()?).await?;
        let mut pipeline = Vec::new();
        let backlog = 16;
        for _ in 0..backlog {
            append_request(&mut pipeline, b"[nat]\nENABLE_UPNP = YES\n")?;
        }
        busy.write_all(&pipeline).await?;
        while server.report().written == 0 {
            server.drive(&listeners, None, |_| {}).await?;
        }

        let mut newcomer = TcpStream::connect(listener.local_addr()?).await?;
        let mut request = Vec::new();
        append_request(&mut request, b"[nat]\nENABLE_UPNP = NO\n")?;
        newcomer.write_all(&request).await?;
        let mut new_source = None;
        let mut new_reply = false;
        while !new_reply {
            server
                .drive(&listeners, None, |event| match event {
                    Event::Accepted(source) => new_source = Some(source),
                    Event::Written { source, .. } => new_reply = Some(source) == new_source,
                    _ => {}
                })
                .await?;
        }
        assert!(
            server.report().written <= backlog,
            "busy client drained before new client received its reply"
        );
        assert_eq!(
            read_proposal(&mut newcomer)
                .await?
                .get(b"nat", b"ENABLE_UPNP"),
            Some(b"YES".as_slice())
        );
        Ok(())
    })
}

#[test]
fn auto_writes_each_pipeline_reply_before_dispatching_the_next_request() -> Result<(), Failure> {
    run(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let listeners = [Listener::Tcp(&listener)];
        let mut server = Server::new_auto(
            Arc::new(ProjectData::default()),
            Limits {
                io_slice_bytes: 7,
                first_input: Duration::from_secs(1),
                ..Limits::default()
            },
            Ports {
                options: ServiceOptions::default(),
                unix: UnixAccess::default(),
            },
        )?;
        let mut client = TcpStream::connect(listener.local_addr()?).await?;
        let mut pipeline = Vec::new();
        for configuration in [
            b"[nat]\nENABLE_UPNP = NO\n".as_slice(),
            b"[nat]\nENABLE_UPNP = YES\n",
        ] {
            append_request(&mut pipeline, configuration)?;
        }
        client.write_all(&pipeline).await?;

        let mut writes = Vec::new();
        while server.report().written != 2 {
            server
                .drive(&listeners, None, |event| match event {
                    Event::Queued { source, write } => writes.push((source, write, false)),
                    Event::Written { source, write } => writes.push((source, write, true)),
                    _ => {}
                })
                .await?;
        }
        assert_eq!(server.report().accepted, 1);
        let source = writes.first().ok_or("no response was queued")?.0;
        assert_eq!(
            writes,
            [
                (source, 1, false),
                (source, 1, true),
                (source, 2, false),
                (source, 2, true)
            ]
        );
        assert_eq!(
            read_proposal(&mut client)
                .await?
                .get(b"nat", b"ENABLE_UPNP"),
            Some(b"YES".as_slice())
        );
        assert_eq!(
            read_proposal(&mut client)
                .await?
                .get(b"nat", b"ENABLE_UPNP"),
            None
        );

        let mut expired = None;
        while server.report().pending != 0 {
            server
                .drive(&listeners, None, |event| {
                    if let Event::Closed {
                        source,
                        cause: CloseCause::Deadline,
                    } = event
                    {
                        expired = Some(source);
                    }
                })
                .await?;
        }
        assert_eq!(expired, Some(source));
        assert_eq!(client.read(&mut [0]).await?, 0);

        let client = TcpStream::connect(listener.local_addr()?).await?;
        while server.report().accepted != 2 {
            server.drive(&listeners, None, |_| {}).await?;
        }
        drop(client);
        let mut saw_eof = false;
        while server.report().pending != 0 {
            server
                .drive(&listeners, None, |event| {
                    saw_eof |= matches!(
                        event,
                        Event::Closed {
                            cause: CloseCause::Eof,
                            ..
                        }
                    );
                })
                .await?;
        }
        assert!(saw_eof);

        let mut client = TcpStream::connect(listener.local_addr()?).await?;
        while server.report().accepted != 3 {
            server.drive(&listeners, None, |_| {}).await?;
        }
        server.request_shutdown(ShutdownMode::Soft);
        while server.drive(&listeners, None, |_| {}).await? != Progress::Stopped {}
        assert_eq!(server.report().closed, 3);
        assert_eq!(server.report().pending, 0);
        assert_eq!(client.read(&mut [0]).await?, 0);
        Ok(())
    })
}

#[cfg(feature = "challenge")]
#[test]
fn admitted_challenges_survive_request_close_and_drain_on_stop() -> Result<(), Failure> {
    use gnunet_service_runtime::clock::SystemClock;
    use tokio::net::UdpSocket;

    run(async {
        for is_tcp in [false, true] {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let listeners = [Listener::Tcp(&listener)];
            let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let mut server = Server::new_test(
                challenge::Settings::new(4, Duration::from_secs(5), None)?,
                Arc::new(SystemClock),
                SocketPolicy::default(),
                Limits::default(),
                Ports {
                    options: ServiceOptions::default(),
                    unix: UnixAccess::default(),
                },
            )?;
            let mut client = TcpStream::connect(listener.local_addr()?).await?;
            let request = nat::TestRequest {
                destination: Ipv4Addr::LOCALHOST.octets(),
                port: if is_tcp {
                    tcp.local_addr()?
                } else {
                    udp.local_addr()?
                }
                .port(),
                data: [0x81, 0x24],
                is_tcp: i32::from(is_tcp),
            };
            let mut bytes = [0; nat::TestRequest::LEN];
            request.encode(&mut bytes)?;
            client.write_all(&bytes).await?;
            let source = loop {
                server.drive(&listeners, None, |_| {}).await?;
                if let Some(source) = server.peers.iter().find_map(|(_, peer)| {
                    matches!(peer.session, Session::TestAdmitted).then_some(peer.source)
                }) {
                    break source;
                }
            };
            server.close(source, &mut |_| {})?;
            assert_eq!(client.read(&mut [0]).await?, 0);
            assert_eq!(server.report().pending, 1);

            server.request_shutdown(ShutdownMode::Soft);
            let mut sent = None;
            while server
                .drive(&listeners, None, |event| {
                    if let Event::Challenge(challenge::Event::Written { source }) = event {
                        sent = Some(source);
                    }
                })
                .await?
                != Progress::Stopped
            {}
            assert_eq!(sent, Some(source));
            assert_eq!(server.report().pending, 0);
            assert_eq!(server.report().written, 0);

            let mut response = [0; 3];
            let size = if is_tcp {
                let (mut connection, _) = tcp.accept().await?;
                connection.read_exact(&mut response[..2]).await?;
                assert_eq!(connection.read(&mut response[2..]).await?, 0);
                2
            } else {
                udp.recv_from(&mut response).await?.0
            };
            assert_eq!(&response[..size], &request.data);
        }
        Ok(())
    })
}
