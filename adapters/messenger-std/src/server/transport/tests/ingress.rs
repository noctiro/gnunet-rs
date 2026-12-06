//! Admit a signed original from the normal CADET DATA path and return its credit.

use super::{
    CadetRequest, Directory, Failure, FixtureEntropy, Listener, Stream, read_exact, write_all,
};
use crate::{
    EndpointSource, cadet, carrier, core,
    layout::Selector,
    server::{
        CadetStorage, Error, Event, Limits, PeerHandshake, Ports, Server, ServiceOptions,
        SourceRole, Tunnel, UnixAccess, fixtures::Member,
    },
};
use core::{BodyLayout, OriginalSigner, wire};
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_pils::client as pc;
use gnunet_service_runtime::clock::{RuntimeClock, SystemClock};
use gnunet_types::Error as Fault;
use gnunet_wire::official::{
    AbsoluteTime, HEADER_LEN,
    cadet::{CHANNEL_CREATE_LEN, CHANNEL_LEN, DATA_PREFIX, encode_data_in_place},
};
use std::{future::poll_fn, sync::Arc, time::Duration};
use tokio::time::{Instant, timeout};
use wire::{
    body::{Body, Text},
    envelope::Kind,
    message::Message,
    padding,
    profile::Profile,
};

#[tokio::test]
async fn carrier_uses_the_signed_file_layout_and_acks_only_accepted_data() -> Result<(), Failure> {
    timeout(Duration::from_secs(5), run()).await?
}

async fn send_original(
    stream: &Stream,
    channel: u32,
    original: Message<'_>,
    relay: Profile,
) -> Result<(), Failure> {
    let prepared = core::carrier::Prepared::new(original, relay, core::carrier::MAX_FRAME_BYTES)?;
    let mut data = [0; DATA_PREFIX + HEADER_LEN + 512];
    let size = prepared.encode_into(&mut data[DATA_PREFIX..], &mut FixtureEntropy)?;
    let frame = &mut data[..DATA_PREFIX + size];
    encode_data_in_place(channel, 0, frame)?;
    write_all(stream, frame).await
}

async fn admission(server: &mut Server<'_, '_, '_, FixtureEntropy, 1>) -> Result<bool, Error> {
    loop {
        let mut result = None;
        poll_fn(|cx| {
            server.cadet_poll(cx, &mut |event| match event {
                Event::Received {
                    peer: true,
                    authenticated,
                } => result = Some(Ok(authenticated)),
                Event::PeerRefused { reason } => result = Some(Err(reason)),
                _ => {}
            })
        })
        .await?;
        if let Some(result) = result {
            return result;
        }
    }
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
        profile: Profile::LITTLE_255,
        peer_profile: Profile::LITTLE_255,
        ..Limits::default()
    };
    let mut server = Server::<_, 1>::new(
        &mut domain,
        CadetStorage::new(&mut cadet_domain, &mut ports, &mut channels),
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
    if !matches!(server.cadet.drive(None).await?, cadet::Step::Connected(_)) {
        return Err("CADET connection did not attach".into());
    }
    let (peer, _) = listener.accept().await?;
    let key = EddsaPrivateKey::from_seed([3; 32]);
    let remote = *key.public_key().as_bytes();
    let room_key = [7; 64];
    let relay_profile = Profile::BIG_255;
    server.layouts.insert_relay(remote, relay_profile)?;
    let channel = server
        .cadet
        .open(remote, carrier::port(&room_key, relay_profile))?;
    let transmit = server.cadet.pending_transmit().ok_or(Fault::NotReady)?;
    loop {
        match server.cadet.drive(None).await? {
            cadet::Step::Written(written) if written.transmit == transmit => break,
            cadet::Step::Activity { .. } => {}
            _ => return Err("CADET channel creation did not write".into()),
        }
    }
    let wire_channel = server.cadet.channel_info(channel)?.wire_id;
    let mut create = [0; CHANNEL_CREATE_LEN];
    read_exact(&peer, &mut create).await?;
    if !matches!(CadetRequest::decode(&create)?, CadetRequest::ChannelCreate { channel, .. } if channel == wire_channel)
    {
        return Err("mock CADET did not observe the original channel".into());
    }

    let room = server.core.room(room_key, None)?;
    let author = Member::attach(&mut server.core, room, 12)?;
    let join = author.submit(
        &mut server,
        room,
        &[0; 64],
        Body::Join {
            epoch: &[0; 64],
            public_key: wire::PublicKey::new(&author.public)?,
            hpke_key: wire::keys::HpkePublicKey::new(&[0; 36])?,
        },
        AbsoluteTime::from_micros(10),
    )?;
    let source = server.core.attach_source(
        room,
        SourceRole::Peer(remote),
        padding::Decode::Required,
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

    let name = [b'f'; 64];
    let file_profile = Profile {
        file_name_bytes: name.len(),
        ..limits.profile
    };
    let uri = b"gnunet://fs/chk/example";
    let at = AbsoluteTime::from_micros(11);
    let mut signed = [0; 512];
    let length = author.encode(
        &join,
        Body::File {
            hash: &[13; 64],
            name: wire::SensitiveBytes::new(&name),
            uri: Text::new(uri)?,
        },
        at,
        file_profile,
        &mut signed,
    )?;
    let original = Message::decode(&signed[..length], file_profile, padding::Decode::Absent)?;
    let hash = core::crypto::signature::message_hash(original);
    let signer = OriginalSigner::Member(author.public);
    server.layouts.insert(
        Selector::Message {
            room: room_key,
            hash,
            signer,
        },
        BodyLayout::Explicit(file_profile),
    )?;
    send_original(&peer, wire_channel, original, relay_profile).await?;

    if !admission(&mut server).await? || server.peer_output.is_some() {
        return Err("FILE was not authenticated before the receive credit was returned".into());
    }
    server.core.advance(room, at.as_micros())?;
    let accepted = server.core.message(room, &hash)?;
    if accepted.original_signer() != Some(signer)
        || accepted.layout().body != BodyLayout::Explicit(file_profile)
        || accepted.layout().padding != relay_profile
        || !matches!(accepted.body()?, Body::File { name: actual, uri: text, .. }
            if actual.expose() == name && text.encoded().expose() == uri)
    {
        return Err("retained FILE did not use its signed body and relay padding layouts".into());
    }
    while server.received.iter().any(Option::is_some) || server.peer_output.is_some() {
        poll_fn(|cx| server.cadet_poll(cx, &mut |_| {})).await?;
    }
    let mut reply = [0; CHANNEL_LEN];
    read_exact(&peer, &mut reply).await?;
    if !matches!(CadetRequest::decode(&reply)?, CadetRequest::Ack { channel } if channel == wire_channel)
    {
        return Err("accepted DATA did not acknowledge its original channel".into());
    }

    let length = core::crypto::signature::encode_signed_peer(
        &key,
        core::crypto::signature::SigningHeader {
            timestamp: at,
            sender_id: &remote,
            previous: &hash,
        },
        Kind::INFO,
        wire::SensitiveBytes::new(&(carrier::VERSION + 1).to_be_bytes()),
        limits.profile,
        padding::Encode::Absent,
        &mut signed,
    )?;
    let info = Message::decode(&signed[..length], limits.profile, padding::Decode::Absent)?;
    let rejected = core::crypto::signature::message_hash(info);
    send_original(&peer, wire_channel, info, relay_profile).await?;
    if !matches!(
        admission(&mut server).await,
        Err(Error::Protocol(Fault::Unsupported)
            | Error::Core(core::Error::Protocol(Fault::Unsupported)))
    ) || server.core.message(room, &rejected).is_ok()
    {
        return Err("unsupported INFO was not refused before history admission".into());
    }
    while server.tunnels[0].is_some() {
        poll_fn(|cx| server.cadet_poll(cx, &mut |_| {})).await?;
    }
    read_exact(&peer, &mut reply).await?;
    if !matches!(CadetRequest::decode(&reply)?, CadetRequest::ChannelDestroy { channel } if channel == wire_channel)
    {
        return Err("refused INFO did not retire its channel without returning credit".into());
    }
    Ok(())
}
