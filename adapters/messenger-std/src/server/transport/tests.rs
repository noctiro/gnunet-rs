//! Native IPC receipts, peer admission and original source lifetime.
use super::*;
use crate::test_support::{Directory, retained_peer};
use gnunet_service_runtime::{
    clock::SystemClock,
    local::{Listener, Stream},
};
use gnunet_wire::official::cadet::{Request as CadetRequest, Response as CadetResponse};

mod history;
mod ingress;

type Failure = Box<dyn std::error::Error>;
struct FixtureEntropy;
impl Entropy for FixtureEntropy {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Fault> {
        bytes.fill(0);
        Ok(())
    }
}
fn check(condition: bool) -> Result<(), Failure> {
    if condition {
        Ok(())
    } else {
        Err("native output ownership invariant".into())
    }
}

fn framed_task<'c>(
    server: &mut Server<'c, '_, '_, FixtureEntropy, 1>,
    channel: cadet::Channel<'c>,
    delivery: Delivery<'c>,
    sequence: u64,
    until: Instant,
) -> Result<TaskId, Failure> {
    let row = server
        .tunnels
        .iter()
        .position(|tunnel| {
            tunnel
                .as_ref()
                .is_some_and(|tunnel| tunnel.channel == channel)
        })
        .ok_or(Fault::NotFound)?;
    server.fanout.clear();
    server.fanout.push(Destination::Peer { row, channel })?;
    let mut before = sequence.checked_sub(1).ok_or(Fault::InvalidInput)?;
    check(
        server
            .fanout
            .publish(delivery, &mut server.tasks, &mut before, until)?,
    )?;
    let (id, _) = server
        .tasks
        .lane(Lane::Peer(row))
        .next()
        .ok_or(Fault::NotFound)?;
    server.tasks.mark_queued(id)?;
    Ok(id)
}
async fn read_exact(stream: &Stream, bytes: &mut [u8]) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        stream.readable().await?;
        match stream.try_read(&mut bytes[offset..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => offset += n,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
async fn response(stream: &Stream, response: CadetResponse<'_>) -> Result<(), Failure> {
    let mut bytes = [0; 8];
    let length = response.encode(&mut bytes)?;
    write_all(stream, &bytes[..length]).await
}

async fn write_all(stream: &Stream, bytes: &[u8]) -> Result<(), Failure> {
    let mut offset = 0;
    while offset < bytes.len() {
        stream.writable().await?;
        match stream.try_write(&bytes[offset..]) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero).into()),
            Ok(n) => offset += n,
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(())
}

async fn grant_credit<'c>(
    client: &mut cadet::Client<'c, '_>,
    stream: &Stream,
    channel: cadet::Channel<'c>,
) -> Result<(), Failure> {
    let wire = client.channel_info(channel)?.wire_id;
    response(stream, CadetResponse::Ack { channel: wire }).await?;
    loop {
        match client.drive(None).await? {
            cadet::Step::Credit {
                channel: actual,
                available: 1,
            } if actual == channel => return Ok(()),
            cadet::Step::Activity { .. } => {}
            _ => return Err("original credit absent".into()),
        }
    }
}

async fn credit_starvation<'c>(
    server: &mut Server<'c, '_, '_, FixtureEntropy, 1>,
    stream: &Stream,
    first: cadet::Channel<'c>,
    second: cadet::Channel<'c>,
    delivery: Delivery<'c>,
    until: Instant,
) -> Result<(), Failure> {
    server.fanout.clear();
    for (row, channel) in [first, second].into_iter().enumerate() {
        server.fanout.push(Destination::Peer { row, channel })?;
    }
    let before = server.next_sequence;
    check(server.fanout.publish(
        delivery,
        &mut server.tasks,
        &mut server.next_sequence,
        until,
    )?)?;

    check(server.cadet.channel_info(first)?.send_credit == 0)?;
    check(server.peer_task(&mut |_| {})?)?;
    check(server.peer_output.as_ref().is_some_and(|output| {
        output.target.channel() == Some(second)
            && output.sequence == before + 2
            && output.until == until
    }))?;
    check(server.discard_peer_output(&mut |_| {})?)?;

    grant_credit(&mut server.cadet, stream, first).await?;
    check(server.peer_task(&mut |_| {})?)?;
    check(server.peer_output.as_ref().is_some_and(|output| {
        output.target.channel() == Some(first)
            && output.sequence == before + 1
            && output.until == until
    }))?;
    check(server.discard_peer_output(&mut |_| {})?)?;
    check(server.tasks.is_empty())
}

#[test]
fn output_credit_cancellation_and_expiry_are_channel_scoped() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async { tokio::time::timeout(Duration::from_secs(30), unwritten()).await? })
}
async fn unwritten() -> Result<(), Failure> {
    let directory = Directory::new()?;
    let path = directory.0.join("c");
    let listener = Listener::bind(&path)?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let mut domain = core::Instance::new();
    let mut cadet_domain = cadet::Instance::new();
    let mut pils_domain = pc::Instance::new();
    let mut ports = [cadet::PortSlot::new()];
    let mut channels = [cadet::ChannelSlot::new(); 4];
    let limits = Limits {
        clients: 1,
        rooms: 1,
        client_rooms: 1,
        tunnels: 4,
        deliveries: 8,
        signatures: 1,
        min_routers: 0,
        io_slice_bytes: 1,
        ..Limits::default()
    };
    let mut server = Server::<_, 1>::new(
        &mut domain,
        crate::server::CadetStorage::new(&mut cadet_domain, &mut ports, &mut channels),
        &mut pils_domain,
        core::Limits {
            rooms: 1,
            sources_per_room: 4,
            ..core::Limits::default()
        },
        limits,
        Ports {
            options: ServiceOptions::default(),
            unix: UnixAccess::default(),
            clock: clock.clone(),
            cadet: EndpointSource::unix_with_clock(path, clock.clone()),
            pils: EndpointSource::unix_with_clock(directory.0.join("unused-pils"), clock),
        },
        FixtureEntropy,
    )?;
    let cadet::Step::Connected(epoch) = server.cadet.drive(None).await? else {
        return Err("MQ not attached".into());
    };
    let (peer, _) = listener.accept().await?;
    let room = server.core.room([7; 64], None)?;
    let delivery = Delivery::Notification {
        original: retained_peer(&mut server.core, room)?,
        recent: false,
    };
    server.drain_events();
    let until = Instant::now() + limits.operation_lifetime;
    let opening = server
        .start_room_channel(room, [77; 32], ChannelAdmission::Entry(until))?
        .ok_or(Fault::NotReady)?;
    server.refresh_cadet_pending(until);
    check(
        server
            .cadet_pending
            .is_some_and(|(_, expiry)| expiry == until),
    )?;
    server.expire_cadet_output(&mut |_| {})?;
    check(
        server.cadet.epoch() == Some(epoch)
            && server.cadet.pending_transmit().is_none()
            && server.cadet_admission.is_none()
            && server.cadet.channel_info(opening).is_err()
            && server.tunnels.iter().all(Option::is_none)
            && matches!(peer.try_read(&mut [0]), Err(error) if error.kind() == io::ErrorKind::WouldBlock),
    )?;
    for row in 0..4 {
        let remote = [u8::try_from(row + 1)?; 32];
        let channel = server.cadet.open(remote, [9; 64])?;
        let transmit = server.cadet.pending_transmit().ok_or(Fault::NotReady)?;
        let writing = async {
            loop {
                match server.cadet.drive(None).await? {
                    cadet::Step::Written(written) if written.transmit == transmit => break,
                    cadet::Step::Activity { .. } => {}
                    _ => return Err("CREATE not written".into()),
                }
            }
            Ok::<_, Failure>(())
        };
        let mut frame = [0; 108];
        let (written, captured) = tokio::join!(writing, read_exact(&peer, &mut frame));
        written?;
        captured?;
        check(
            matches!(CadetRequest::decode(&frame)?, CadetRequest::ChannelCreate {
            channel: wire, ..
        } if wire == server.cadet.channel_info(channel)?.wire_id),
        )?;
        if row != 0 {
            grant_credit(&mut server.cadet, &peer, channel).await?;
        }
        let source = server.core.attach_source(
            room,
            SourceRole::Peer(remote),
            padding::Decode::Required,
            None,
        )?;
        // All Messenger handshakes are ready; channel zero starts with no
        // CADET credit to exercise the scheduler independently of that gate.
        let mut handshake = PeerHandshake::default();
        handshake.observe_credit();
        handshake.observe_info();
        server.tunnels[row] = Some(Tunnel {
            room,
            source,
            channel,
            peer: remote,
            handshake,
            info_queued: true,
            closing: false,
            remote_closed: false,
            bootstrap: None,
            history_reply: None,
            until: Instant::now() + limits.operation_lifetime,
        });
    }
    let first = server.tunnels[0].as_ref().ok_or(Fault::NotFound)?.channel;
    let second = server.tunnels[1].as_ref().ok_or(Fault::NotFound)?.channel;
    credit_starvation(&mut server, &peer, first, second, delivery, until).await?;
    for (sequence, expired, row) in [(11, false, 0), (12, true, 1)] {
        let channel = server.tunnels[row].as_ref().ok_or(Fault::NotFound)?.channel;
        let transmit = server.cadet.send(channel, 0, &[0, 4, 0, 0])?;
        let until = if expired {
            Instant::now() - Duration::from_millis(1)
        } else {
            Instant::now() + limits.operation_lifetime
        };
        let task = framed_task(&mut server, channel, delivery, sequence, until)?;
        server.peer_output = Some(PeerOutput {
            transmit,
            target: PeerTarget::Channel(channel),
            sequence,
            task: Some(task),
            until,
        });
        server.cadet_pending = Some((transmit, until));
        if !expired {
            server.tunnels[row].as_mut().ok_or(Fault::NotFound)?.closing = true;
        }
        let mut cancelled = None;
        let mut observe = |event| {
            if let Event::OutputLost { sequence, exposed } = event {
                cancelled = Some((sequence, exposed));
            }
        };
        if expired {
            server.expire_cadet_output(&mut observe)?;
        } else {
            check(server.reconcile_peer_output(&mut observe)?)?;
        }
        check(
            cancelled == Some((sequence, Some(false)))
                && server.peer_output.is_none()
                && server.cadet_pending.is_none()
                && server.tasks.is_empty()
                && server.cadet.channel_info(first)?.send_credit == 1
                && server.cadet.channel_info(second)?.send_credit == 1
                && server.cadet.epoch() == Some(epoch)
                && server.report.unknown == 0,
        )?;
        check(
            matches!(peer.try_read(&mut [0]),Err(error) if error.kind()==io::ErrorKind::WouldBlock),
        )?;
    }
    #[cfg(unix)]
    {
        let third = server.tunnels[2].as_ref().ok_or(Fault::NotFound)?.channel;
        closed_prefix(&mut server, &peer, third, delivery).await?;
    }
    let fourth = server.tunnels[3].as_ref().ok_or(Fault::NotFound)?.channel;
    expired_prefix(&mut server, &peer, fourth).await?;
    server.close_all(&mut |_| {});
    if let Some(error) = server.take_cleanup_error() {
        return Err(error.into());
    }
    Ok(())
}

async fn expired_prefix<'c>(
    server: &mut Server<'c, '_, '_, FixtureEntropy, 1>,
    peer: &Stream,
    channel: cadet::Channel<'c>,
) -> Result<(), Failure> {
    let source = server
        .tunnels
        .iter()
        .flatten()
        .find(|t| t.channel == channel)
        .ok_or(Fault::NotFound)?
        .source;
    let transmit = server.cadet.send(channel, 0, &[0, 4, 0, 0])?;
    let until = Instant::now() + Duration::from_millis(50);
    server.peer_output = Some(PeerOutput {
        transmit,
        target: PeerTarget::Channel(channel),
        sequence: 14,
        task: None,
        until,
    });
    server.cadet_pending = Some((transmit, until));
    check(matches!(
        server.cadet.drive(None).await?,
        cadet::Step::Activity {
            written_bytes: 1,
            ..
        }
    ))?;
    read_exact(peer, &mut [0]).await?;
    tokio::time::sleep_until(until).await;
    let mut lost = false;
    let mut written = false;
    let mut actual = None;
    poll_fn(|cx| {
        server.cadet_poll(cx, &mut |event| match event {
            Event::OutputLost {
                sequence: 14,
                exposed: Some(true),
            } => lost = true,
            Event::Written { sequence: 14, .. } => written = true,
            Event::CadetLost { pending, .. } => actual = pending,
            _ => {}
        })
    })
    .await?;
    check(
        lost && !written
            && actual == Some((transmit.value(), true))
            && server.peer_output.is_none()
            && server.cadet_pending.is_none()
            && server.cadet.epoch().is_none()
            && server.core.source_room(source).is_err()
            && server.tunnels.iter().all(Option::is_none)
            && server.report.unknown == 1,
    )?;
    // The first original byte was observed above; the expired suffix never ran.
    peer.readable().await?;
    check(peer.try_read(&mut [0])? == 0)
}

/// Unix stream backpressure lets the real Destroyed response arrive while a
/// one-byte-quantum DATA still has an unwritten suffix. This is native cursor
/// evidence only; the opaque inner frame is not a signed Messenger message.
#[cfg(unix)]
async fn closed_prefix<'c>(
    server: &mut Server<'c, '_, '_, FixtureEntropy, 1>,
    peer: &Stream,
    channel: cadet::Channel<'c>,
    delivery: Delivery<'c>,
) -> Result<(), Failure> {
    let tunnel = server
        .tunnels
        .iter()
        .flatten()
        .find(|t| t.channel == channel)
        .ok_or(Fault::NotFound)?;
    let (source, room) = (tunnel.source, tunnel.room);
    let epoch = server.cadet.epoch();
    let wire = server.cadet.channel_info(channel)?.wire_id;
    let mut payload = vec![0x42; 60_000];
    payload[..2].copy_from_slice(&60_000u16.to_be_bytes());
    payload[2..4].copy_from_slice(&[0, 0]);
    let transmit = server.cadet.send(channel, 0, &payload)?;
    let until = Instant::now() + server.limits.operation_lifetime;
    let task = framed_task(server, channel, delivery, 13, until)?;
    server.peer_output = Some(PeerOutput {
        transmit,
        target: PeerTarget::Channel(channel),
        sequence: 13,
        task: Some(task),
        until,
    });
    server.cadet_pending = Some((transmit, until));
    check(matches!(
        server.cadet.drive(None).await?,
        cadet::Step::Activity {
            written_bytes: 1,
            ..
        }
    ))?;
    let mut captured = vec![0; payload.len() + 12];
    read_exact(peer, &mut captured[..1]).await?;
    response(peer, CadetResponse::ChannelDestroy { channel: wire }).await?;
    loop {
        poll_fn(|cx| server.cadet_poll(cx, &mut |_| {})).await?;
        if server
            .tunnels
            .iter()
            .flatten()
            .any(|t| t.channel == channel && t.remote_closed)
        {
            break;
        }
        check(server.peer_output.is_some())?;
    }
    check(
        !server.retire_remote_tunnel()?
            && server.core.source_room(source)? == room
            && server
                .peer_output
                .as_ref()
                .is_some_and(|out| out.transmit == transmit && out.until == until)
            && !server.tasks.is_empty(),
    )?;
    let writing = async {
        let mut written = false;
        while server.peer_output.is_some() {
            poll_fn(|cx| {
                server.cadet_poll(cx, &mut |event| {
                    if let Event::Written {
                        sequence: 13,
                        peer: true,
                    } = event
                    {
                        written = true;
                    }
                })
            })
            .await?;
        }
        check(written)
    };
    let (written, captured_result) = tokio::join!(writing, read_exact(peer, &mut captured[1..]));
    written?;
    captured_result?;
    check(
        matches!(CadetRequest::decode(&captured)?,CadetRequest::Data {channel:actual,messages,..}
        if actual == wire && messages == payload),
    )?;
    check(
        server.tasks.is_empty()
            && server.retire_remote_tunnel()?
            && server.core.source_room(source).is_err()
            && server.cadet.epoch() == epoch
            && server.report.unknown == 0,
    )?;
    Ok(())
}
