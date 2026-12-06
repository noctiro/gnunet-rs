use super::*;
use crate::core::ReceiveMeta;
use crate::server::fixtures::Member;
use crate::test_support::Directory;
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_messenger_core::crypto::signature::{SigningHeader, encode_signed_peer};
use gnunet_service_runtime::{
    clock::SystemClock,
    local::{Listener as LocalListener, Stream},
};
use gnunet_types::{AbsoluteTime, RelativeTime};
use tokio::io::AsyncWriteExt;

type Failure = Box<dyn std::error::Error>;

struct NoEntropy;

impl Entropy for NoEntropy {
    fn fill(&mut self, _: &mut [u8]) -> Result<(), Fault> {
        Err(Fault::Entropy)
    }
}

#[tokio::test]
async fn idle_server_waits_for_io_or_an_original_deadline() -> Result<(), Failure> {
    let directory = Directory::new()?;
    let cadet_path = directory.0.join("cadet");
    let pils_path = directory.0.join("pils");
    let app_path = directory.0.join("app");
    let cadet_listener = LocalListener::bind(&cadet_path)?;
    let pils_listener = LocalListener::bind(&pils_path)?;
    let app_listener = LocalListener::bind(&app_path)?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let mut core_instance = core::Instance::new();
    let mut cadet_instance = cadet::Instance::new();
    let mut pils_instance = pc::Instance::new();
    let mut ports = [cadet::PortSlot::new()];
    let mut channels = [cadet::ChannelSlot::new()];
    let mut server = Server::<_, 1>::new(
        &mut core_instance,
        crate::server::CadetStorage::new(&mut cadet_instance, &mut ports, &mut channels),
        &mut pils_instance,
        core::Limits {
            rooms: 1,
            ..core::Limits::default()
        },
        Limits {
            clients: 1,
            rooms: 1,
            client_rooms: 1,
            tunnels: 1,
            signatures: 1,
            min_routers: 0,
            ..Limits::default()
        },
        Ports {
            options: ServiceOptions::default(),
            unix: UnixAccess::default(),
            clock: clock.clone(),
            cadet: EndpointSource::unix_with_clock(cadet_path, clock.clone()),
            pils: EndpointSource::unix_with_clock(pils_path, clock),
        },
        NoEntropy,
    )?;
    let listeners = [Listener::Unix(&app_listener)];
    let mut observe = |_| {};
    let connect_by = Some(Instant::now() + Duration::from_secs(5));
    while server.cadet.epoch().is_none() || server.pils.epoch().is_none() {
        if !matches!(
            server.drive(&listeners, connect_by, &mut observe).await?,
            Progress::Activity
        ) {
            return Err("native dependencies did not attach".into());
        }
    }
    let (_cadet_peer, _) = cadet_listener.accept().await?;
    let (mut pils_peer, _) = pils_listener.accept().await?;
    poll_until_waiting(&mut server, &listeners)?;
    if server.timer.is_some() {
        return Err("idle server armed an internal timer".into());
    }
    let _app = Stream::connect(&app_path).await?;
    let wait = Some(Instant::now() + Duration::from_secs(5));
    if !matches!(
        server.drive(&listeners, wait, &mut observe).await?,
        Progress::Activity
    ) {
        return Err("listener readiness did not wake the idle server".into());
    }
    let deadline = Instant::now() + Duration::from_millis(40);
    server.apps[0].as_mut().ok_or(Fault::NotReady)?.until = deadline;
    let mut expired = false;
    server
        .drive(&listeners, wait, &mut |event| {
            expired |= matches!(
                event,
                Event::Closed {
                    cause: CloseCause::Deadline,
                    ..
                }
            );
        })
        .await?;
    if !expired || Instant::now() < deadline {
        return Err("original client deadline did not wake and retire the idle MQ".into());
    }
    let until = Instant::now() + Duration::from_millis(10);
    if !matches!(
        server.drive(&listeners, Some(until), &mut observe).await?,
        Progress::WaitDeadline
    ) {
        return Err("caller's wait deadline did not wake the idle server".into());
    }

    let now = SystemClock.sample()?.now.as_micros();
    let provider = gnunet_pils::Service::<4096>::new(
        gnunet_pils::MasterKey::from_seed([17; 32]),
        server.limits.pils_profile,
        now,
        gnunet_pils::HelloLimits {
            maximum_input_bytes: 4096,
            maximum_address_bytes: 2048,
            maximum_addresses: 16,
        },
    )?;
    pils_peer.write_all(provider.announcement()).await?;
    let _member = Stream::connect(&app_path).await?;
    while server.local_peer().is_none() || server.apps[0].is_none() {
        if !matches!(
            server.drive(&listeners, wait, &mut observe).await?,
            Progress::Activity
        ) {
            return Err("verified identity and app did not attach".into());
        }
    }
    room_waits_for_signed_deletion(&mut server, &listeners).await
}

fn poll_until_waiting(
    server: &mut Server<'_, '_, '_, NoEntropy, 1>,
    listeners: &[Listener<'_>],
) -> Result<(), Failure> {
    let mut cx = Context::from_waker(std::task::Waker::noop());
    for _ in 0..16 {
        if server.yield_due {
            let _yielded = server.poll(&mut cx, listeners, None, &mut |_| {});
        }
        match server.poll(&mut cx, listeners, None, &mut |_| {}) {
            Poll::Pending => return Ok(()),
            Poll::Ready(Ok(Progress::Activity)) => {}
            Poll::Ready(result) => {
                result?;
                break;
            }
        }
    }
    Err("server did not settle into an I/O wait".into())
}

async fn room_waits_for_signed_deletion(
    server: &mut Server<'_, '_, '_, NoEntropy, 1>,
    listeners: &[Listener<'_>],
) -> Result<(), Failure> {
    let key = [21; 64];
    let index = server.ensure_room(key)?;
    let entry = server.rooms[index].as_mut().ok_or(Fault::NotReady)?;
    let room = entry.room;
    // Start with an already advertised room; the fixture has no peer tunnels.
    entry.connections = Some(0);
    let signer = EddsaPrivateKey::from_seed([31; 32]);
    let mut public = [0; 36];
    public[..4].copy_from_slice(&wire::KeyType::Eddsa.value().to_be_bytes());
    public[4..].copy_from_slice(signer.public_key().as_bytes());
    let sender = [41; 32];
    let source = server.core.attach_source(
        room,
        SourceRole::Client,
        padding::Decode::Absent,
        Some(public),
    )?;
    server.core.bind_service_client(source, public, sender)?;
    let app = server.apps[0].as_mut().ok_or(Fault::NotReady)?;
    app.has_request = true;
    app.public = Some(public);
    app.rooms.push(Lease {
        room,
        source,
        phase: LeasePhase::Active,
        pending_entry: None,
        pending_open: None,
        counted: false,
        bootstrap: None,
        proposed_id: None,
        proposal_until: None,
        sync_until: None,
    });
    poll_until_waiting(server, listeners)?;
    if server.timer.is_some() {
        return Err("a settled active room kept the server timer armed".into());
    }

    let now = server.ports.clock.sample()?.now;
    let profile = server.limits.profile;
    let mut submit = |body: Body<'_>, previous: &Hash| -> Result<Hash, Failure> {
        let mut bytes = [0; 256];
        let len = body.encode(profile, &mut bytes)?;
        let mut frame = [0; 512];
        let len = encode_signed_peer(
            &signer,
            SigningHeader {
                timestamp: now,
                sender_id: &sender,
                previous,
            },
            body.kind(),
            wire::SensitiveBytes::new(&bytes[..len]),
            profile,
            padding::Encode::Absent,
            &mut frame,
        )?;
        let hash = server.core.receive_borrowed(
            source,
            ReceiveMeta {
                epoch: *previous,
                flags: 8,
                requested: false,
                sender_hash: None,
                context: None,
            },
            core::OriginalLayout::same(profile),
            &frame[..len],
        )?;
        server.core.advance(room, now.as_micros())?;
        server.drain_events();
        Ok(hash)
    };
    let join = submit(
        Body::Join {
            epoch: &[0; 64],
            public_key: wire::PublicKey::new(&public)?,
            hpke_key: wire::keys::HpkePublicKey::new(&[0; 36])?,
        },
        &[0; 64],
    )?;
    let text = submit(
        Body::Text {
            text: wire::body::Text::new(b"expires")?,
        },
        &join,
    )?;
    let delay = 250_000;
    submit(
        Body::Deletion {
            hash: &text,
            delay: RelativeTime::from_micros(delay),
        },
        &text,
    )?;
    let due = now.as_micros() + delay;
    if server.core.next_semantic_deadline(room)? != Some(due) {
        return Err("signed deletion did not create its original room deadline".into());
    }
    poll_until_waiting(server, listeners)?;
    if server.timer.is_none() {
        return Err("no alarm for the room's scheduled deletion".into());
    }
    let until = Some(Instant::now() + Duration::from_secs(5));
    while server.core.message(room, &text)?.phase() != core::MessagePhase::Deleted {
        if !matches!(
            server.drive(listeners, until, &mut |_| {}).await?,
            Progress::Activity
        ) {
            return Err("room timer did not wake the service without new input".into());
        }
    }
    if server.last_now < due {
        return Err("native alarm erased a message before its logical deadline".into());
    }
    Ok(())
}

#[tokio::test]
async fn blocked_offline_room_does_not_hide_another_rooms_timer() -> Result<(), Failure> {
    let directory = Directory::new()?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let mut core_instance = core::Instance::new();
    let mut cadet_instance = cadet::Instance::new();
    let mut pils_instance = pc::Instance::new();
    let mut ports = [cadet::PortSlot::new()];
    let mut channels = [cadet::ChannelSlot::new()];
    let mut server = Server::<_, 1>::new(
        &mut core_instance,
        crate::server::CadetStorage::new(&mut cadet_instance, &mut ports, &mut channels),
        &mut pils_instance,
        core::Limits {
            rooms: 2,
            sessions_per_room: 1,
            ..core::Limits::default()
        },
        Limits {
            rooms: 1,
            client_rooms: 1,
            tunnels: 1,
            signatures: 1,
            min_routers: 0,
            ..Limits::default()
        },
        Ports {
            options: ServiceOptions::default(),
            unix: UnixAccess::default(),
            clock: clock.clone(),
            cadet: EndpointSource::unix_with_clock(directory.0.join("cadet"), clock.clone()),
            pils: EndpointSource::unix_with_clock(directory.0.join("pils"), clock),
        },
        NoEntropy,
    )?;
    let now = AbsoluteTime::from_micros(100);
    let blocked = server.core.room([11; 64], None)?;
    let expiring = server.core.room([12; 64], None)?;
    let first = Member::attach(&mut server.core, blocked, 31)?;
    let second = Member::attach(&mut server.core, expiring, 32)?;
    let mut anchors = [[0; 64]; 2];
    for ((room, member), anchor) in [(blocked, &first), (expiring, &second)]
        .into_iter()
        .zip(&mut anchors)
    {
        *anchor = member.submit(
            &mut server,
            room,
            &[0; 64],
            Body::Join {
                epoch: &[0; 64],
                public_key: wire::PublicKey::new(&member.public)?,
                hpke_key: wire::keys::HpkePublicKey::new(&[0; 36])?,
            },
            now,
        )?;
    }
    let [first_join, second_join] = anchors;
    let text = second.submit(
        &mut server,
        expiring,
        &second_join,
        Body::Text {
            text: wire::body::Text::new(b"scheduled")?,
        },
        now,
    )?;
    second.submit(
        &mut server,
        expiring,
        &text,
        Body::Deletion {
            hash: &text,
            delay: RelativeTime::from_micros(5),
        },
        now,
    )?;

    let profile = server.limits.profile;
    let mut frame = [0; 512];
    let len = first.encode(
        &first_join,
        Body::Id { id: &[33; 32] },
        now,
        profile,
        &mut frame,
    )?;
    let change = server.core.receive_borrowed(
        first.source,
        ReceiveMeta {
            epoch: first_join,
            flags: 0,
            requested: false,
            sender_hash: None,
            context: None,
        },
        core::OriginalLayout::same(profile),
        &frame[..len],
    )?;
    server.last_now = 105;
    if !server.core_step()?
        || server.core.message(expiring, &text)?.phase() != core::MessagePhase::Deleted
        || server.core.message(blocked, &change)?.semantic_applied()
    {
        return Err("a blocked room prevented an independent due erasure".into());
    }
    let mut recorded = Vec::new();
    for _ in 0..2 {
        if server.core_step()? {
            return Err("a blocked room continued to claim runnable work".into());
        }
        server.room_schedule.report_blocked(&mut |event| {
            if let Event::RoomBlocked { room, reason } = event {
                recorded.push((room, reason));
            }
        });
    }
    if recorded != [(blocked.observation(), Fault::Capacity.into())] {
        return Err("the host did not report one original capacity wait".into());
    }
    Ok(())
}
