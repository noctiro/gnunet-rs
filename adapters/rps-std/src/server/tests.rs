//! Exercise the original CADET bytes and host scheduling with a local MQ.

#![expect(
    clippy::panic_in_result_fn,
    reason = "assertions identify the original native and core ownership failures"
)]

use super::*;
use gnunet_wire::official::{
    RelativeTime,
    cadet::{Request, Response},
};
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{UnixListener, UnixStream},
};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error + Send + Sync>>;
const MAIN: [u8; 64] = [2; 64];
const SUB: [u8; 64] = [3; 64];
const SENDER: Peer = [4; 32];
const HINT: Peer = [5; 32];
static NEXT_SOCKET: AtomicU64 = AtomicU64::new(0);

struct Socket(PathBuf);

impl Socket {
    fn bind() -> TestResult<(Self, UnixListener)> {
        let path = std::env::temp_dir().join(format!(
            "gnrs-rps-{}-{}.sock",
            std::process::id(),
            NEXT_SOCKET.fetch_add(1, Ordering::Relaxed)
        ));
        let listener = UnixListener::bind(&path)?;
        Ok((Self(path), listener))
    }
}

impl Drop for Socket {
    fn drop(&mut self) {
        let _removed = std::fs::remove_file(&self.0);
    }
}

#[derive(Default)]
struct Fixture {
    core: gnunet_rps::Instance,
    cadet: cadet::Instance,
    ports: [cadet::PortSlot; 2],
    channels: [cadet::ChannelSlot; 2],
}

impl Fixture {
    fn server(&mut self, socket: &Socket, io_slice_bytes: usize) -> TestResult<Server<'_, '_>> {
        let cadet = cadet::Client::new(
            &mut self.cadet,
            cadet::EndpointSource::unix(socket.0.clone()),
            &mut self.ports,
            &mut self.channels,
            cadet::Limits {
                io_slice_bytes,
                ..cadet::Limits::default()
            },
        )?;
        let core = Service::new(
            &mut self.core,
            [1; 32],
            MAIN,
            gnunet_rps::Config::default(),
            gnunet_rps::Limits::default(),
            cadet.clock().sample()?.now.as_micros(),
            &mut NativeRandom::default(),
        )?;
        Ok(Server::new(
            core,
            cadet,
            Limits::default(),
            ServiceOptions::default(),
            UnixAccess::default(),
        )?)
    }
}

fn run(future: impl Future<Output = TestResult>) -> TestResult {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async { tokio::time::timeout(Duration::from_secs(5), future).await? })
}

async fn drive_until<'id, 'slots>(
    server: &mut Server<'id, 'slots>,
    condition: impl Fn(&Server<'id, 'slots>) -> bool,
) -> TestResult {
    while !condition(server) {
        assert_eq!(server.drive(&[], None, |_| {}).await?, Progress::Activity);
    }
    Ok(())
}

async fn read_frame(remote: &mut UnixStream) -> TestResult<Vec<u8>> {
    let mut header = [0; 4];
    remote.read_exact(&mut header).await?;
    let mut bytes = vec![0; MessageHeader::decode(&header)?.size()];
    bytes[..header.len()].copy_from_slice(&header);
    remote.read_exact(&mut bytes[header.len()..]).await?;
    Ok(bytes)
}

async fn port_open(remote: &mut UnixStream, expected: [u8; 64]) -> TestResult {
    let frame = read_frame(remote).await?;
    assert_eq!(
        Request::decode(&frame)?,
        Request::PortOpen { port: expected }
    );
    Ok(())
}

async fn respond(remote: &mut UnixStream, response: Response<'_>) -> TestResult {
    let mut bytes = [0; 128];
    let length = response.encode(&mut bytes)?;
    remote.write_all(&bytes[..length]).await?;
    Ok(())
}

async fn ingest(
    server: &mut Server<'_, '_>,
    remote: &mut UnixStream,
    response: Response<'_>,
) -> TestResult {
    respond(remote, response).await?;
    loop {
        match server.cadet.drive(None).await? {
            event @ (cadet::Step::Incoming { .. }
            | cadet::Step::Data(_)
            | cadet::Step::Destroyed(_)) => {
                assert!(server.native_event(event, &mut |_| {})?);
                return Ok(());
            }
            cadet::Step::Activity { .. } => {}
            _ => return Err("expected original CADET channel input".into()),
        }
    }
}

fn request<'id>(
    server: &mut Server<'id, '_>,
    client: Client<'id>,
    request: ClientRequest<'_>,
) -> TestResult {
    let now = server.now()?;
    server
        .core
        .client_request(client, request, now, &mut server.random, &mut server.rank)?;
    Ok(())
}

fn subgroup<'id>(server: &mut Server<'id, '_>, client: Client<'id>) -> TestResult<GroupId<'id>> {
    request(
        server,
        client,
        ClientRequest::SubStart {
            reserved: [0; 4],
            round_interval: RelativeTime::from_micros(30_000_000),
            group: SUB,
        },
    )?;
    Ok(server.core.client_group(client)?)
}

async fn announced<'id>(server: &mut Server<'id, '_>, group: GroupId<'id>) -> TestResult {
    drive_until(server, |server| {
        server
            .port_for_group(group)
            .and_then(|slot| server.ports.get(slot))
            .is_some_and(|p| server.cadet.port_announced(p.port).unwrap_or(false))
    })
    .await
}

#[test]
fn group_retirement_overtakes_a_waiting_action_and_preserves_original_exposure() -> TestResult {
    run(async {
        for exposed in [false, true] {
            let (socket, listener) = Socket::bind()?;
            let mut fixture = Fixture::default();
            let mut server = fixture.server(&socket, 1)?;
            drive_until(&mut server, Server::ready).await?;
            let (mut original, _) = listener.accept().await?;
            port_open(&mut original, MAIN).await?;
            let member = server.core.attach_client()?;
            let group = subgroup(&mut server, member)?;
            announced(&mut server, group).await?;
            port_open(&mut original, SUB).await?;
            let old_slot = server.port_for_group(group).ok_or(Fault::NotFound)?;
            let old_port = server.ports.get(old_slot).ok_or(Fault::NotFound)?.port;
            let epoch = server.cadet.epoch().ok_or(Fault::NotReady)?;

            server.discover(group, SENDER)?;
            let id = server.core.effect().ok_or(Fault::NotReady)?.id;
            assert!(server.effect(&mut |_| {})?);
            if exposed {
                let step = server.cadet.drive(None).await?;
                assert!(matches!(
                    step,
                    cadet::Step::Activity {
                        written_bytes: 1,
                        ..
                    }
                ));
                server.native_event(step, &mut |_| {})?;
            }

            let main = server.core.attach_client()?;
            request(&mut server, main, ClientRequest::ViewRequest { updates: 1 })?;
            server.core.detach_client(member)?;
            let ordinary = server.core.effect().ok_or(Fault::NotReady)?;
            assert!(matches!(ordinary.action, Action::ClientView { .. }));
            let ordinary_id = ordinary.id;
            let mut terminal = None;
            assert!(server.guards(&mut |event| {
                if let Event::EffectTerminal(receipt) = event
                    && receipt.effect.id == id
                {
                    terminal = Some(receipt.completion);
                }
            })?);
            assert_eq!(
                terminal,
                Some(if exposed {
                    Completion::Lost(Fault::Cancelled)
                } else {
                    Completion::Unsent(Fault::Cancelled)
                })
            );
            assert_eq!(server.core.effect().ok_or(Fault::NotReady)?.id, ordinary_id);
            if exposed {
                original.read_exact(&mut [0]).await?;
            }
            assert_eq!(original.read(&mut [0]).await?, 0, "old source must close");

            let initial = server.ports.first(0).ok_or(Fault::NotReady)?.0;
            tokio::time::sleep(Duration::from_millis(1)).await;
            assert!(server.effect(&mut |_| {})?);
            let close = server.core.effect().ok_or(Fault::NotReady)?.id;
            assert!(server.effect(&mut |_| {})?);
            assert!(server.ports.first(0).is_some_and(|(at, _)| at > initial));
            let mut terminal = None;
            assert!(server.guards(&mut |event| {
                if let Event::EffectTerminal(receipt) = event
                    && receipt.effect.id == close
                {
                    terminal = Some(receipt.completion);
                }
            })?);
            assert_eq!(terminal, Some(Completion::Unsent(Fault::Cancelled)));
            assert!(server.port_for_group(group).is_none());
            assert!(server.cadet.port_hash(old_port).is_err());

            let fresh = subgroup(&mut server, main)?;
            assert_ne!(fresh, group);
            announced(&mut server, fresh).await?;
            drive_until(&mut server, Server::ready).await?;
            let (mut replacement, _) = listener.accept().await?;
            let first = read_frame(&mut replacement).await?;
            let second = read_frame(&mut replacement).await?;
            let announced_ports = [Request::decode(&first)?, Request::decode(&second)?];
            assert!(announced_ports.contains(&Request::PortOpen { port: MAIN }));
            assert!(announced_ports.contains(&Request::PortOpen { port: SUB }));
            assert_ne!(server.cadet.epoch(), Some(epoch));
        }
        Ok(())
    })
}

async fn incoming(
    server: &mut Server<'_, '_>,
    remote: &mut UnixStream,
    wire: u32,
    peer: Peer,
) -> TestResult<Slot> {
    ingest(
        server,
        remote,
        Response::ChannelCreate {
            channel: wire,
            peer,
            port: MAIN,
            options: 0,
        },
    )
    .await?;
    Ok(server
        .peer_channel(server.main_group(), peer)
        .ok_or(Fault::NotFound)?)
}

#[test]
fn remote_close_keeps_the_held_pull_reply_until_local_revocation() -> TestResult {
    run(async {
        for revoke in [false, true] {
            let (socket, listener) = Socket::bind()?;
            let mut fixture = Fixture::default();
            let mut server = fixture.server(&socket, cadet::Limits::default().io_slice_bytes)?;
            drive_until(&mut server, Server::ready).await?;
            let (mut remote, _) = listener.accept().await?;
            port_open(&mut remote, MAIN).await?;
            let group = server.main_group();
            server.discover_main(SENDER)?;
            drive_until(&mut server, |server| {
                server
                    .peer_channel(group, SENDER)
                    .and_then(|slot| server.channels.get(slot))
                    .is_some_and(|channel| !channel.state.opening)
            })
            .await?;
            let slot = server.peer_channel(group, SENDER).ok_or(Fault::NotFound)?;
            let channel = server.channels.get(slot).ok_or(Fault::NotFound)?.original;
            let wire = channel.wire_id();
            assert!(
                matches!(Request::decode(&read_frame(&mut remote).await?)?, Request::ChannelCreate { channel, peer: SENDER, .. } if channel == wire)
            );
            for _ in 0..2 {
                respond(&mut remote, Response::Ack { channel: wire }).await?;
            }
            drive_until(&mut server, |server| server.report().peer_frames == 2).await?;
            for expected in [PeerMessage::CheckLive, PeerMessage::PullRequest] {
                assert!(
                    matches!(Request::decode(&read_frame(&mut remote).await?)?, Request::Data { channel, messages, .. }
                    if channel == wire && PeerMessage::decode(messages)? == expected)
                );
            }

            let mut reply = [0; 64];
            let len = PeerMessage::PullReply { peers: &[HINT] }.encode(&mut reply)?;
            ingest(
                &mut server,
                &mut remote,
                Response::Data {
                    channel: wire,
                    priority: 0,
                    messages: &reply[..len],
                },
            )
            .await?;
            ingest(
                &mut server,
                &mut remote,
                Response::ChannelDestroy { channel: wire },
            )
            .await?;
            assert!(server.peer_channel(group, SENDER).is_none());
            assert!(server.channels.input_alarm().is_some());
            if revoke {
                let original = server.channels.close_alarm();
                server.channels.revoke(
                    group,
                    Some(&SENDER),
                    Instant::now() + Duration::from_secs(1),
                );
                assert!(server.channels.input_alarm().is_none());
                assert_eq!(server.channels.close_alarm(), original);
            }
            while server.channel_index(channel).is_some() {
                assert!(server.peer_work(&mut |_| {})?);
            }
            assert_eq!(server.report().receive_done, 0);
            if revoke {
                assert!(
                    server.core.effect().is_none(),
                    "revoked input created a probe"
                );
            } else {
                assert!(
                    matches!(server.core.effect().map(|e| &e.action), Some(Action::Connect { peer, .. }) if *peer == HINT)
                );
            }

            let reused = incoming(&mut server, &mut remote, 1, SENDER).await?;
            assert_eq!(reused, slot, "the same host slot should be reused");
            let replacement = server.channels.get(reused).ok_or(Fault::NotFound)?.original;
            assert_ne!(replacement, channel);
            assert_eq!(server.channel_index(channel), None);
            assert_eq!(server.channel_index(replacement), Some(reused));
        }
        Ok(())
    })
}

#[test]
fn send_deadlines_are_consumed_once_even_when_queued_frames_leave_out_of_order() -> TestResult {
    run(async {
        let (socket, listener) = Socket::bind()?;
        let mut fixture = Fixture::default();
        let mut server = fixture.server(&socket, cadet::Limits::default().io_slice_bytes)?;
        drive_until(&mut server, Server::ready).await?;
        let (mut remote, _) = listener.accept().await?;
        port_open(&mut remote, MAIN).await?;
        let group = server.main_group();
        let first = incoming(&mut server, &mut remote, 1, SENDER).await?;
        let second = incoming(&mut server, &mut remote, 2, HINT).await?;
        let first = server.channels.get(first).ok_or(Fault::NotFound)?.original;
        let second = server.channels.get(second).ok_or(Fault::NotFound)?.original;

        for peer in [SENDER, HINT, SENDER, HINT] {
            let now = server.now()?;
            server.core.peer_message(
                group,
                peer,
                PeerMessage::PullRequest,
                now,
                &mut server.random,
                &mut server.rank,
            )?;
            assert!(server.effect(&mut |_| {})?);
        }
        let latest = server.sends.get(3).ok_or(Fault::NotFound)?.hard;
        assert_eq!(server.sends.take_due(latest), Some(first));
        for index in [1, 0] {
            let removed = server.sends.remove(index).ok_or(Fault::NotFound)?;
            server
                .core
                .complete_effect(removed.id, Completion::Unsent(Fault::Closed))?;
        }
        assert_eq!(server.sends.take_due(latest), Some(first));
        assert_eq!(server.sends.take_due(latest), Some(second));
        assert_eq!(server.sends.take_due(latest), None);
        assert!(server.sends.deadline().is_none());
        let retained = server
            .sends
            .get(0)
            .ok_or(Fault::NotFound)?
            .frame
            .retained_bytes()
            + server
                .sends
                .get(1)
                .ok_or(Fault::NotFound)?
                .frame
                .retained_bytes();
        let remaining = server.limits.peer_bytes - retained;
        assert!(server.sends.fits(remaining));
        assert!(
            !server.sends.fits(remaining + 1),
            "due frames still own their allocation"
        );
        while let Some(frame) = server.sends.remove(0) {
            server
                .core
                .complete_effect(frame.id, Completion::Unsent(Fault::Closed))?;
        }
        assert!(server.sends.fits(server.limits.peer_bytes));
        Ok(())
    })
}
