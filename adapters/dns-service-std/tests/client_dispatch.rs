//! Original DNS callbacks over accepted private TCP connections.
#![expect(
    clippy::panic_in_result_fn,
    reason = "Assert exact output bytes and retirement of the original connection"
)]
use gnunet_dns_service_host::{
    Error, Event, Limits, Progress, Server,
    core::{
        Client, Destination, Effect, Engine, Instance, Limits as CoreLimits, OutputPhase, Query,
        Request, Work, wire,
    },
};
use gnunet_service_runtime::{
    clock::{RuntimeClock, SystemClock},
    credentials::UnixAccess,
    service::{Listener, ServiceOptions},
};
use std::{
    future::poll_fn,
    io,
    net::Ipv4Addr,
    sync::Arc,
    task::{Context, Poll, Waker},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::Instant,
};

type TestError = Box<dyn std::error::Error>;

async fn observe<'id>(
    server: &mut Server<'id>,
    mut check: impl FnMut(Event<'id>) -> bool,
) -> Result<(), TestError> {
    let until = Instant::now() + Duration::from_secs(2);
    loop {
        let mut matched = false;
        let result =
            poll_fn(|cx| server.poll(cx, &[], Some(until), &mut |event| matched |= check(event)))
                .await?;
        if matched {
            return Ok(());
        }
        if result != Progress::Activity {
            return Err("original event was not observed".into());
        }
    }
}

async fn connect<'id>(
    server: &mut Server<'id>,
    listener: &TcpListener,
) -> Result<(Client<'id>, TcpStream), TestError> {
    let peer = TcpStream::connect(listener.local_addr()?).await?;
    let accepted = poll_fn(|cx| Listener::Tcp(listener).poll_canonical_connection(cx)).await?;
    let client = server
        .admit(accepted, &mut |_| {})?
        .ok_or("refused client")?;
    Ok((client, peer))
}

async fn monitor<'id>(
    server: &mut Server<'id>,
    listener: &TcpListener,
) -> Result<(Client<'id>, TcpStream), TestError> {
    let (client, mut peer) = connect(server, listener).await?;
    let mut bytes = [0; 8];
    let len = wire::Request::Init {
        flags: wire::REQUEST_MONITOR,
    }
    .encode(&mut bytes)?;
    peer.write_all(&bytes[..len]).await?;
    observe(
        server,
        |event| matches!(event, Event::Input(owner) if owner == client),
    )
    .await?;
    Ok((client, peer))
}

fn park(server: &mut Server<'_>) {
    let mut cx = Context::from_waker(Waker::noop());
    assert!(server.poll(&mut cx, &[], None, &mut |_| {}).is_pending());
}

async fn read_callback<'id>(
    server: &mut Server<'id>,
    peer: &mut TcpStream,
    request: Request<'id>,
    dns: &[u8; 12],
) -> Result<[u8; 8], TestError> {
    observe(server, |event| {
        matches!(event, Event::Written { effect, complete: true, .. }
            if effect.request() == request)
    })
    .await?;
    let mut frame = [0; 28];
    peer.read_exact(&mut frame).await?;
    let callback = wire::Response::decode(&frame)?;
    assert_eq!(callback.dns, dns);
    Ok(callback.id)
}

async fn send_decision<'id>(
    server: &mut Server<'id>,
    peer: &mut TcpStream,
    client: Client<'id>,
    id: [u8; 8],
    decision: wire::Decision<'_>,
) -> Result<(), TestError> {
    let mut frame = [0; 16];
    let used = wire::Request::Reply { id, decision }.encode(&mut frame)?;
    peer.write_all(&frame[..used]).await?;
    observe(
        server,
        |event| matches!(event, Event::Input(owner) if owner == client),
    )
    .await
}

#[test]
fn same_connection_dispatches_and_settles_independent_callbacks() -> Result<(), TestError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let clock = Arc::new(SystemClock);
                let domain = Instance::new();
                let mut engine = Engine::new(
                    &domain,
                    CoreLimits {
                        clients: 1,
                        requests: 2,
                        bytes: 64,
                        payload_bytes: 32,
                    },
                )?;
                let source = engine.attach_source()?;
                let mut server = Server::new(
                    engine,
                    clock.clone(),
                    Limits {
                        clients: 1,
                        io_slice_bytes: 7,
                        ..Limits::default()
                    },
                    ServiceOptions::default(),
                    UnixAccess::default(),
                )?;
                let (client, mut peer) = monitor(&mut server, &listener).await?;
                let dns = [18, 52, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                let query = Query::decode(&dns)?;
                let now = clock.sample()?.now.as_micros();
                let due = now + 15_000_000;
                let first = server.engine_mut().intercept(source, query, now, due)?;
                let second = server.engine_mut().intercept(source, query, now, due)?;
                let first_id = read_callback(&mut server, &mut peer, first, &dns).await?;
                let second_id = read_callback(&mut server, &mut peer, second, &dns).await?;
                assert_ne!(first_id, second_id);

                send_decision(
                    &mut server,
                    &mut peer,
                    client,
                    second_id,
                    wire::Decision::Drop,
                )
                .await?;
                assert_eq!(server.engine_mut().next_work(second)?, Work::Retire(second));
                assert!(matches!(
                    server.engine_mut().next_work(first),
                    Err(gnunet_types::Error::WouldBlock)
                ));
                server.engine_mut().retire(second)?;
                let third = server.engine_mut().intercept(source, query, now, due)?;
                assert_eq!(second.slot_index(), third.slot_index());
                let third_id = read_callback(&mut server, &mut peer, third, &dns).await?;

                send_decision(
                    &mut server,
                    &mut peer,
                    client,
                    second_id,
                    wire::Decision::Drop,
                )
                .await?;
                assert_eq!(server.report().client_responses_discarded, 1);
                send_decision(
                    &mut server,
                    &mut peer,
                    client,
                    first_id,
                    wire::Decision::Forward,
                )
                .await?;
                assert_eq!(server.engine_mut().next_work(first)?, Work::Resolve(first));
                send_decision(
                    &mut server,
                    &mut peer,
                    client,
                    third_id,
                    wire::Decision::Forward,
                )
                .await?;
                assert_eq!(server.engine_mut().next_work(third)?, Work::Resolve(third));
                assert!(!server.engine().pending_client(client)?);
                Ok::<(), TestError>(())
            })
            .await
            .map_err(io::Error::other)?
        })
}

#[test]
fn expired_written_callback_closes_only_its_owner_and_releases_later_work() -> Result<(), TestError>
{
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(5), async {
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let clock = Arc::new(SystemClock);
                let domain = Instance::new();
                let mut engine = Engine::new(
                    &domain,
                    CoreLimits {
                        clients: 2,
                        requests: 64,
                        bytes: 4096,
                        payload_bytes: 64,
                    },
                )?;
                let source = engine.attach_source()?;
                let mut server = Server::new(
                    engine,
                    clock.clone(),
                    Limits {
                        clients: 2,
                        io_slice_bytes: 7,
                        ..Limits::default()
                    },
                    ServiceOptions::default(),
                    UnixAccess::default(),
                )?;
                let (older, mut older_peer) = monitor(&mut server, &listener).await?;
                let (newer, mut newer_peer) = monitor(&mut server, &listener).await?;
                park(&mut server);
                let first = [18, 52, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                let mut second = first;
                second[1] = 53;
                let now = clock.sample()?.now.as_micros();
                let due = now + 15_000_000;
                let expired =
                    server
                        .engine_mut()
                        .intercept(source, Query::decode(&first)?, now, due)?;
                let next =
                    server
                        .engine_mut()
                        .intercept(source, Query::decode(&second)?, now, due + 1)?;
                let mut frame = [0; 28];
                observe(&mut server, |event| {
                    matches!(event, Event::Written { effect, complete: true, .. }
                    if effect.request() == expired)
                })
                .await?;
                newer_peer.read_exact(&mut frame).await?;
                assert_eq!(wire::Response::decode(&frame)?.dns, first);
                let pending = server.engine().client_outputs(newer)?.collect::<Vec<_>>();
                assert_eq!(pending.len(), 1);
                assert_eq!(pending[0].0.request(), expired);
                assert_eq!(pending[0].1, OutputPhase::Written);
                assert!(!server.engine().pending_client(older)?);

                server.engine_mut().expire(due);
                let mut lost = false;
                observe(&mut server, |event| match event {
                    Event::CallbackLost { effect, state } if effect == pending[0].0 => {
                        lost = state == OutputPhase::Written;
                        false
                    }
                    Event::Closed {
                        client,
                        reason: Error::Protocol(gnunet_types::Error::Deadline),
                        ..
                    } if client == newer => true,
                    _ => false,
                })
                .await?;
                assert!(lost);
                assert_eq!(newer_peer.read(&mut frame).await?, 0);
                server.engine_mut().retire(expired)?;

                observe(&mut server, |event| {
                    matches!(event, Event::Written { effect, complete: true, .. }
                    if effect.request() == next)
                })
                .await?;
                older_peer.read_exact(&mut frame).await?;
                assert_eq!(wire::Response::decode(&frame)?.dns, second);
                assert!(server.engine().pending_client(older)?);

                let (replacement, mut replacement_peer) = monitor(&mut server, &listener).await?;
                assert_eq!(replacement.slot_index(), newer.slot_index());
                assert_ne!(replacement, newer);
                assert!(matches!(
                    server.close_client(newer, gnunet_types::Error::Closed.into(), &mut |_| {}),
                    Err(Error::Protocol(gnunet_types::Error::StaleGeneration))
                ));
                park(&mut server);

                for bytes in [first, second] {
                    let request =
                        server
                            .engine_mut()
                            .intercept(source, Query::decode(&bytes)?, now, due)?;
                    read_callback(&mut server, &mut replacement_peer, request, &bytes).await?;
                }
                let mut expected = server
                    .engine()
                    .client_outputs(replacement)?
                    .collect::<Vec<_>>();
                assert_eq!(expected.len(), 2);
                assert!(
                    expected
                        .iter()
                        .all(|(_, phase)| *phase == OutputPhase::Written)
                );

                let next =
                    server
                        .engine_mut()
                        .intercept(source, Query::decode(&first)?, now, due)?;
                let mut prefix = None;
                observe(&mut server, |event| match event {
                    Event::Written {
                        effect,
                        bytes,
                        complete: false,
                    } if effect.request() == next => {
                        prefix = Some((effect, bytes));
                        true
                    }
                    _ => false,
                })
                .await?;
                let (effect, written) = prefix.ok_or("expected a partial write")?;
                assert_eq!(effect.destination(), Destination::Client(replacement));
                expected.push((effect, OutputPhase::Exposed));
                let mut queued = None;
                let mut lost = Vec::new();
                assert!(
                    server
                        .close_all(&mut |event| match event {
                            Event::CallbackLost {
                                effect: retired,
                                state,
                            } if retired.destination() == Destination::Client(replacement) => {
                                lost.push((retired, state));
                            }
                            Event::Closed {
                                client,
                                queued: original,
                                ..
                            } if client == replacement => {
                                queued = original;
                            }
                            _ => {}
                        })
                        .is_none()
                );
                let by_slot =
                    |(effect, _): &(Effect<'_>, OutputPhase)| effect.request().slot_index();
                lost.sort_unstable_by_key(by_slot);
                expected.sort_unstable_by_key(by_slot);
                assert_eq!(lost, expected);
                assert_eq!(queued, Some((effect, written, frame.len())));
                assert_eq!(
                    replacement_peer.read_to_end(&mut Vec::new()).await?,
                    written
                );
                Ok::<(), TestError>(())
            })
            .await
            .map_err(io::Error::other)?
        })
}

#[test]
fn native_init_partial_input_and_callback_deadlines_close_their_owner() -> Result<(), TestError> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(20), async {
                let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
                let clock = Arc::new(SystemClock);
                let domain = Instance::new();
                let mut engine = Engine::new(
                    &domain,
                    CoreLimits {
                        clients: 2,
                        ..CoreLimits::default()
                    },
                )?;
                let source = engine.attach_source()?;
                let callback_lifetime = Duration::from_secs(10);
                let mut server = Server::new(
                    engine,
                    clock.clone(),
                    Limits {
                        clients: 2,
                        input_lifetime: Duration::from_millis(250),
                        callback_lifetime,
                        maintenance: Duration::from_secs(10),
                        ..Limits::default()
                    },
                    ServiceOptions::default(),
                    UnixAccess::default(),
                )?;
                let (uninitialized, mut idle) = connect(&mut server, &listener).await?;
                let (partial, mut peer) = monitor(&mut server, &listener).await?;
                let closed = |event, original| {
                    matches!(event, Event::Closed {
                    client,
                    reason: Error::Protocol(gnunet_types::Error::Deadline),
                    ..
                } if client == original)
                };
                observe(&mut server, |event| closed(event, uninitialized)).await?;
                assert_eq!(idle.read(&mut [0]).await?, 0);
                assert_eq!(server.report().closed, 1);

                peer.write_all(&[0]).await?;
                assert_eq!(
                    poll_fn(|cx| server.poll(cx, &[], None, &mut |_| {})).await?,
                    Progress::Activity
                );
                observe(&mut server, |event| closed(event, partial)).await?;
                assert_eq!(peer.read(&mut [0]).await?, 0);

                let (monitor, mut peer) = monitor(&mut server, &listener).await?;
                let now = clock.sample()?.now.as_micros();
                let bytes = [18, 52, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0];
                let query = Query::decode(&bytes)?;
                let due = now + 60_000_000;
                let older = server.engine_mut().intercept(source, query, now, due)?;
                read_callback(&mut server, &mut peer, older, &bytes).await?;
                let original_deadline_at_latest = Instant::now() + callback_lifetime;

                // Separate the admissions without delaying the test or simulating socket readiness.
                tokio::time::pause();
                tokio::time::advance(Duration::from_secs(1)).await;
                tokio::time::resume();

                let newer = server.engine_mut().intercept(source, query, now, due)?;
                let id = read_callback(&mut server, &mut peer, newer, &bytes).await?;
                send_decision(&mut server, &mut peer, monitor, id, wire::Decision::Forward).await?;
                assert_eq!(server.engine_mut().next_work(newer)?, Work::Resolve(newer));
                assert!(server.engine().pending_client(monitor)?);

                tokio::time::pause();
                tokio::time::advance(
                    original_deadline_at_latest.saturating_duration_since(Instant::now()),
                )
                .await;
                let mut expired = false;
                let mut cx = Context::from_waker(Waker::noop());
                let result = server.poll(&mut cx, &[], None, &mut |event| {
                    expired |= closed(event, monitor)
                });
                tokio::time::resume();
                assert!(matches!(result, Poll::Ready(Ok(Progress::Activity))));
                assert!(expired);
                assert_eq!(peer.read(&mut [0]).await?, 0);
                assert_eq!(server.engine_mut().next_work(older)?, Work::Resolve(older));
                Ok::<(), TestError>(())
            })
            .await
            .map_err(io::Error::other)?
        })
}
