use super::*;
use crate::server::{
    fixtures::{Failure, Member, NoEntropy},
    relay::LiveStep,
};
use gnunet_service_runtime::clock::SystemClock;
use std::net::Ipv4Addr;
use tokio::net::{TcpListener, TcpStream};

fn track<'c>(
    server: &mut Server<'c, '_, '_, NoEntropy, 1>,
    room: Room<'c>,
    hash: &Hash,
) -> Result<(), Failure> {
    let original = server
        .core
        .retained_id(room, hash)?
        .ok_or(Fault::NotFound)?;
    let route = LiveRoute {
        exclude: None,
        recent: true,
    };
    server
        .live_messages
        .reserve(Some(original), route)?
        .ok_or(Fault::Conflict)?
        .commit(original);
    Ok(())
}

#[tokio::test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Assert bounded handoff and notification identities using real signed history"
)]
async fn retained_room_reopens_and_replays_through_live_backpressure() -> Result<(), Failure> {
    let directory = crate::test_support::Directory::new()?;
    let clock: Arc<dyn RuntimeClock> = Arc::new(SystemClock);
    let now = clock.sample()?.now;
    let mut core_instance = core::Instance::new();
    let mut cadet_instance = cadet::Instance::new();
    let mut pils_instance = pc::Instance::new();
    let mut observer_instance = pc::Instance::new();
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
        &mut core_instance,
        &mut cadet_instance,
        &mut pils_instance,
        &mut ports,
        &mut channels,
        core::Limits::default(),
        limits,
        Ports {
            options: ServiceOptions::default(),
            unix: UnixAccess::default(),
            clock: clock.clone(),
            cadet: EndpointSource::unix_with_clock(directory.0.join("unused-cadet"), clock.clone()),
            pils: EndpointSource::unix_with_clock(directory.0.join("unused-pils"), clock),
        },
        NoEntropy,
    )?;
    server.last_now = now.as_micros();
    let hello = gnunet_pils::HelloLimits {
        maximum_input_bytes: 4096,
        maximum_address_bytes: 2048,
        maximum_addresses: 16,
    };
    let producer = gnunet_pils::Service::<4096>::new(
        gnunet_pils::MasterKey::from_seed([9; 32]),
        limits.pils_profile,
        now.as_micros(),
        hello,
    )?;
    let mut observer = pc::Client::<1>::new(&mut observer_instance, limits.pils_profile, hello)?;
    let epoch = observer.begin_connection(now)?;
    let mut hello_frame = producer.announcement().to_vec();
    let pc::Inbound::Identity { identity, .. } =
        observer.receive(epoch, &mut hello_frame, &mut [0; 2048], now)?
    else {
        return Err("missing verified PILS identity".into());
    };
    server.observe_identity(identity)?;
    assert!(server.identity_step()?);

    // An inactive room has actual graph history but no runtime room entry.
    let key = [1; 64];
    let room = server.core.room(key, None)?;
    let mut member = Member::attach(&mut server.core, room, 21)?;
    let join = member.submit(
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
    let name = Body::Name {
        name: wire::body::Text::new(b"member")?,
    };
    let mut previous = join;
    let mut history = vec![join];
    for _ in 0..(limits.deliveries + 2) {
        previous = member.submit(&mut server, room, &previous, name, now)?;
        history.push(previous);
    }
    let text = member.submit(
        &mut server,
        room,
        &previous,
        Body::Text {
            text: wire::body::Text::new(b"no chat replay")?,
        },
        now,
    )?;
    let delegate = member.submit(&mut server, room, &text, name, now)?;
    let late = member.submit(&mut server, room, &delegate, name, now)?;
    track(&mut server, room, &delegate)?;
    track(&mut server, room, &late)?;
    server.core.release_service_client(member.source)?;

    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let app = TcpStream::connect(listener.local_addr()?).await?;
    let accepted = poll_fn(|cx| Listener::Tcp(&listener).poll_canonical_connection(cx)).await?;
    server
        .admit(accepted, &mut |_| {})?
        .ok_or(Fault::PermissionDenied)?;
    server.bind_app(
        0,
        AdmissionInput::Entry {
            key,
            target: EntryTarget::resolve([0; 32], *identity.peer().as_bytes()),
            until: Instant::now() + Duration::from_secs(5),
        },
        Some(&member.public),
    )?;
    assert_eq!(server.rooms[0].as_ref().ok_or(Fault::NotFound)?.room, room);
    assert!(server.leases(&mut |_| {})?);
    assert!(server.leases(&mut |_| {})?);
    let source = server.apps[0].as_ref().ok_or(Fault::NotFound)?.rooms[0].source;
    member.source = source;
    assert!(server.core.service_member(source)?.is_some());

    // First live work delegates to an unread replay slot; later live work
    // remains pending until replay passes its slot.
    assert!(matches!(server.deliver_messages()?, LiveStep::Progress));
    assert!(server.tasks.is_empty());
    let newest = member.submit(&mut server, room, &late, name, now)?;
    track(&mut server, room, &newest)?;
    history.push(delegate);
    for _ in 0..limits.deliveries {
        assert!(server.bootstrap()?);
    }
    assert!(!server.bootstrap()?);
    let mut replayed = Vec::new();
    loop {
        let pending: Vec<_> = server
            .tasks
            .lane(Lane::App(0))
            .map(|(id, task)| {
                assert!(!task.delivery.is_recent());
                Ok::<_, core::Error>((
                    id,
                    *server
                        .core
                        .read_retained(task.delivery.original().resident().ok_or(Fault::Conflict)?)?
                        .ok_or(Fault::NotFound)?
                        .hash(),
                ))
            })
            .collect::<Result<_, _>>()?;
        for (id, hash) in pending {
            replayed.push(hash);
            server.tasks.discard(id);
        }
        if !server.bootstrap()? {
            break;
        }
    }
    assert_eq!(replayed, history);

    // The scanned pending original and the post-cut original must arrive
    // live, once each. Continual fanout can reuse the pool for the same room.
    let mut expected = vec![late, newest];
    previous = newest;
    for _ in 0..(limits.deliveries + 3) {
        assert!(matches!(server.deliver_messages()?, LiveStep::Progress));
        let (id, task) = server
            .tasks
            .lane(Lane::App(0))
            .next()
            .ok_or(Fault::NotFound)?;
        assert!(task.delivery.is_recent());
        assert_eq!(
            *server
                .core
                .read_retained(task.delivery.original().resident().ok_or(Fault::Conflict)?)?
                .ok_or(Fault::NotFound)?
                .hash(),
            expected.remove(0)
        );
        server.tasks.discard(id);
        previous = member.submit(&mut server, room, &previous, name, now)?;
        track(&mut server, room, &previous)?;
        expected.push(previous);
    }
    for hash in expected {
        assert!(matches!(server.deliver_messages()?, LiveStep::Progress));
        let (id, task) = server
            .tasks
            .lane(Lane::App(0))
            .next()
            .ok_or(Fault::NotFound)?;
        assert!(task.delivery.is_recent());
        assert_eq!(
            *server
                .core
                .read_retained(task.delivery.original().resident().ok_or(Fault::Conflict)?)?
                .ok_or(Fault::NotFound)?
                .hash(),
            hash
        );
        server.tasks.discard(id);
    }
    assert!(matches!(server.deliver_messages()?, LiveStep::Idle));
    assert!(!server.bootstrap()?);
    drop(app);
    Ok(())
}
