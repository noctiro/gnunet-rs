//! Signed history selection through the native relay and its CADET queue.

use super::{Failure, FixtureEntropy, check, grant_credit, read_exact};
use crate::{
    EndpointSource, cadet, carrier,
    core::{self, OriginalLayout, ReceiveMeta, wire},
    server::{
        Destination, Lane, Limits, LiveRoute, PeerHandshake, Ports, Server, ServiceOptions,
        SourceRole, Tunnel, UnixAccess, fixtures::Member, relay::LiveStep,
    },
    test_support::Directory,
};
use gnunet_pils::client as pc;
use gnunet_service_runtime::{
    clock::{RuntimeClock, SystemClock},
    local::Listener,
};
use gnunet_types::Error as Fault;
use gnunet_wire::official::{AbsoluteTime, Frame, RelativeTime, cadet::Request};
use std::{future::poll_fn, sync::Arc, time::Duration};
use tokio::time::{Instant, timeout};
use wire::{body::Body, padding};

#[tokio::test]
async fn signed_request_returns_the_original_predecessor_of_a_deleted_message()
-> Result<(), Failure> {
    timeout(Duration::from_secs(5), run()).await?
}

async fn run() -> Result<(), Failure> {
    let directory = Directory::new()?;
    let path = directory.0.join("c");
    let listener = Listener::bind(&path)?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let mut domain = core::Instance::new();
    let mut cadet_domain = cadet::Instance::new();
    let mut pils_domain = pc::Instance::new();
    let mut ports = [cadet::PortSlot::new()];
    let mut channels = [cadet::ChannelSlot::new()];
    let limits = Limits {
        clients: 1,
        rooms: 1,
        client_rooms: 1,
        tunnels: 1,
        deliveries: 2,
        signatures: 1,
        min_routers: 0,
        ..Limits::default()
    };
    let mut server = Server::<_, 1>::new(
        &mut domain,
        crate::server::CadetStorage::new(&mut cadet_domain, &mut ports, &mut channels),
        &mut pils_domain,
        core::Limits::default(),
        limits,
        Ports {
            options: ServiceOptions::default(),
            unix: UnixAccess::default(),
            clock: clock.clone(),
            cadet: EndpointSource::unix_with_clock(path, clock.clone()),
            pils: EndpointSource::unix_with_clock(directory.0.join("p"), clock),
        },
        FixtureEntropy,
    )?;
    check(matches!(
        server.cadet.drive(None).await?,
        cadet::Step::Connected(_)
    ))?;
    let (peer, _) = listener.accept().await?;
    let remote = [3; 32];
    let channel = server.cadet.open(remote, [9; 64])?;
    let tx = server.cadet.pending_transmit().ok_or(Fault::NotReady)?;
    loop {
        match server.cadet.drive(None).await? {
            cadet::Step::Written(written) if written.transmit == tx => break,
            cadet::Step::Activity { .. } => {}
            _ => return Err("ChannelCreate did not write".into()),
        }
    }
    let mut create = [0; 108];
    read_exact(&peer, &mut create).await?;
    let wire_channel = server.cadet.channel_info(channel)?.wire_id;
    check(matches!(
        Request::decode(&create)?,
        Request::ChannelCreate { channel, .. } if channel == wire_channel
    ))?;

    let room = server.core.room([7; 64], None)?;
    let author = Member::attach(&mut server.core, room, 12)?;
    let now = AbsoluteTime::from_micros(10);
    let join = author.submit(
        &mut server,
        room,
        &[0; 64],
        Body::Join {
            epoch: &[0; 64],
            public_key: wire::PublicKey::new(&author.public)?,
            hpke_key: wire::keys::HpkePublicKey::new(&[0; 36])?,
        },
        now,
    )?;
    let mut previous = join;
    for label in [b"predecessor".as_slice(), b"deleted".as_slice()] {
        previous = author.submit(
            &mut server,
            room,
            &previous,
            Body::Text {
                text: wire::body::Text::new(label)?,
            },
            now,
        )?;
    }
    let deleted = previous;
    let predecessor = server.core.message(room, &deleted)?.parents()[0];
    let deletion = author.submit(
        &mut server,
        room,
        &deleted,
        Body::Deletion {
            hash: &deleted,
            delay: RelativeTime::from_micros(0),
        },
        now,
    )?;
    server.core.advance(room, 11)?;
    check(server.core.message(room, &deleted)?.phase() == core::MessagePhase::Deleted)?;

    let source = server.core.attach_source(
        room,
        SourceRole::Peer(remote),
        padding::Decode::Absent,
        None,
    )?;
    let mut handshake = PeerHandshake::default();
    handshake.observe_info();
    handshake.observe_credit();
    server.tunnels[0] = Some(Tunnel {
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
    let mut raw = [0; 512];
    let timestamp = AbsoluteTime::from_micros(12);
    let length = author.encode(
        &deletion,
        Body::Request { hash: &deleted },
        timestamp,
        limits.profile,
        &mut raw,
    )?;
    let hash = server.core.receive_borrowed(
        source,
        ReceiveMeta {
            epoch: server.core.service_state(room)?.epoch,
            flags: 4,
            requested: false,
            sender_hash: None,
            context: None,
        },
        OriginalLayout::same(limits.profile),
        &raw[..length],
    )?;
    let original = server
        .core
        .retained_id(room, &hash)?
        .ok_or(Fault::NotFound)?;
    server.core.advance(room, timestamp.as_micros())?;
    server
        .live_messages
        .reserve(
            None,
            LiveRoute {
                exclude: Some(channel),
                recent: true,
            },
        )?
        .ok_or(Fault::Capacity)?
        .commit(original);

    check(matches!(server.deliver_messages()?, LiveStep::Progress))?;
    check(server.advance_peer_reply()?)?;
    let (_, task) = server
        .tasks
        .lane(Lane::Peer(0))
        .next()
        .ok_or(Fault::NotFound)?;
    check(task.destination == Destination::Peer { row: 0, channel })?;
    check(!server.peer_task(&mut |_| {})?)?;
    grant_credit(&mut server.cadet, &peer, channel).await?;
    check(server.peer_task(&mut |_| {})?)?;
    while server.peer_output.is_some() {
        poll_fn(|cx| server.cadet_poll(cx, &mut |_| {})).await?;
    }
    let mut sent = [0; 1024];
    read_exact(&peer, &mut sent[..2]).await?;
    let bytes = usize::from(u16::from_be_bytes([sent[0], sent[1]]));
    read_exact(&peer, sent.get_mut(2..bytes).ok_or(Fault::Malformed)?).await?;
    let Request::Data {
        channel: actual,
        messages,
        ..
    } = Request::decode(&sent[..bytes])?
    else {
        return Err("expected the original in a CADET DATA frame".into());
    };
    check(actual == wire_channel)?;
    let (frame, _) = Frame::decode_prefix(messages)?;
    let decoded = wire::message::Message::decode(
        carrier::decode(frame)?.expose(),
        limits.peer_profile,
        padding::Decode::Required,
    )?;
    check(core::crypto::signature::message_hash(decoded) == predecessor)
}
