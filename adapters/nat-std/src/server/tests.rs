use super::*;
use std::net::Ipv4Addr;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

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

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert loopback service behavior"
)]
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
            let request = nat_auto::Request { configuration };
            let start = pipeline.len();
            pipeline.resize(start + request.encoded_len()?, 0);
            request.encode(&mut pipeline[start..])?;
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

#[cfg(feature = "service")]
#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert loopback service behavior"
)]
fn test_challenge_survives_its_one_shot_request_connection() -> Result<(), Failure> {
    use gnunet_resolver_broker::LiveConfiguration;
    use gnunet_service_runtime::clock::{RuntimeClock, SystemClock};
    use tokio::net::UdpSocket;

    run(async {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let listeners = [Listener::Tcp(&listener)];
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let config = Configuration::default();
        let discovery = Settings::read_embedded(&config, None)?;
        let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
        let (context, _driver) = gnunet_resolver_broker::broker::<8, 256>(
            LiveConfiguration::new(config.duplicate()?),
            gnunet_resolver_broker::Limits {
                max_frame_bytes: 65535,
                io_chunk_bytes: 4096,
                max_queued_frames: 8,
            },
            gnunet_resolver_broker::native_profile()?,
            clock,
        )?;
        let mut server = Server::new_managed(
            config,
            discovery,
            state::Limits::default(),
            Limits::default(),
            Ports {
                options: ServiceOptions::default(),
                unix: UnixAccess::default(),
            },
            ProviderPorts {
                resolver: context.resolution_context(),
                changes: NetworkChanges::default(),
                socket_policy: SocketPolicy::default(),
            },
            ProviderMode::Test,
        )?;
        let mut client = TcpStream::connect(listener.local_addr()?).await?;
        let request = nat::TestRequest {
            destination: Ipv4Addr::LOCALHOST.octets(),
            port: receiver.local_addr()?.port(),
            data: [0x81, 0x24],
            is_tcp: 0,
        };
        let mut bytes = [0; nat::TestRequest::LEN];
        request.encode(&mut bytes)?;
        client.write_all(&bytes).await?;
        while server.report().closed == 0 || server.report().pending != 0 {
            server.drive(&listeners, None, |_| {}).await?;
        }
        assert_eq!(client.read(&mut [0]).await?, 0);
        let mut response = [0; 3];
        let (size, _) = receiver.recv_from(&mut response).await?;
        assert_eq!(&response[..size], &request.data);
        assert_eq!(server.report().written, 0);
        Ok(())
    })
}
