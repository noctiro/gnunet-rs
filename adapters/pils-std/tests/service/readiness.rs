use super::{Failure, Scratch, checked_update, frame, send};
use gnunet_config::Configuration;
use gnunet_pils::HELLO_LIFETIME;
use gnunet_pils_host::{
    service::{ClientId, CloseCause, Handled, Host, Limits, Progress},
    startup,
};
use gnunet_service_runtime::{
    clock::{AbsoluteTime, ClockSample, ClockSubscription, RuntimeClock, SystemClock},
    framing::Budget,
    service::Listener,
};
use gnunet_types::Error as ProtocolError;
use gnunet_wire::official::{
    HEADER_LEN, MessageHeader, SignaturePurpose, message_type as mt,
    pils::{PeerUpdate, Request, Response},
};
use std::{
    future::{Future, poll_fn},
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{Instant, timeout_at},
};
use zeroize::Zeroizing;

fn prepared(scratch: &Scratch, limits: Limits) -> Result<Host, Failure> {
    prepare_with_clock(scratch, limits, Arc::new(SystemClock))
}

fn prepare_with_clock(
    scratch: &Scratch,
    limits: Limits,
    clock: Arc<dyn RuntimeClock>,
) -> Result<Host, Failure> {
    let mut config = Configuration::default();
    let key = scratch.0.join("readiness.key");
    config.set_value(
        b"PEER",
        b"PRIVATE_KEY",
        Some(&gnunet_native::os_bytes::encode(key.as_os_str())),
    )?;
    Ok(startup::prepare(&config, clock, limits)?.into_host())
}

async fn subscribe(
    host: &mut Host,
    tcp: &TcpListener,
    deadline: Instant,
) -> Result<(ClientId, TcpStream, Zeroizing<Vec<u8>>), Failure> {
    let mut stream = TcpStream::connect(tcp.local_addr()?).await?;
    let listeners = [Listener::Tcp(tcp)];
    let mut observe = |_| {};
    let event = host.drive(&listeners, &mut observe, Some(deadline)).await?;
    let Progress::Admitted { id, .. } = event else {
        return Err(format!("expected admission, got {event:?}").into());
    };
    loop {
        match host.drive(&listeners, &mut observe, Some(deadline)).await? {
            Progress::Written {
                id: source,
                complete,
                ..
            } if id == source => {
                if complete {
                    break;
                }
            }
            event => return Err(format!("expected initial HELLO write, got {event:?}").into()),
        }
    }
    let hello = timeout_at(deadline, frame(&mut stream)).await??;
    Ok((id, stream, hello))
}

async fn close_idle(host: &mut Host, stream: TcpStream, id: ClientId) -> Result<(), Failure> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut observe = |_| {};
    let mut drive = pin!(host.drive(&[], &mut observe, Some(deadline)));
    let mut stream = Some(stream);
    let event = poll_fn(|cx| {
        if let Some(stream) = stream.take() {
            // Let the cooperative yield pass, then park on idle native streams
            // before the peer closes and the reactor delivers readable EOF.
            assert!(drive.as_mut().poll(cx).is_pending());
            assert!(drive.as_mut().poll(cx).is_pending());
            drop(stream);
            return Poll::Pending;
        }
        drive.as_mut().poll(cx)
    })
    .await?;
    assert!(
        matches!(event, Progress::ClientClosed { id: closed, cause: CloseCause::Eof, .. } if closed == id),
        "wanted clean EOF from {id:?}, got {event:?}"
    );
    Ok(())
}

struct TestClock {
    now: AtomicU64,
    subscribed: Arc<AtomicBool>,
}

struct TestSubscription(Arc<AtomicBool>);

impl ClockSubscription for TestSubscription {
    fn poll_changed(
        &mut self,
        _: &mut Context<'_>,
        _: u64,
    ) -> Poll<Result<ClockSample, gnunet_types::Error>> {
        // This test advances absolute time before the next owner poll.
        Poll::Pending
    }
}

impl Drop for TestSubscription {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Relaxed);
    }
}

impl RuntimeClock for TestClock {
    fn sample(&self) -> Result<ClockSample, gnunet_types::Error> {
        Ok(ClockSample {
            now: AbsoluteTime::from_micros(self.now.load(Ordering::Relaxed)),
            revision: 0,
        })
    }

    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, gnunet_types::Error> {
        if self.subscribed.swap(true, Ordering::Relaxed) {
            return Err(gnunet_types::Error::Capacity);
        }
        Ok(Box::new(TestSubscription(self.subscribed.clone())))
    }
}

#[test]
fn fresh_and_existing_clients_receive_renewed_hello() -> Result<(), Failure> {
    let scratch = Scratch::new()?;
    let start = 100;
    let clock = Arc::new(TestClock {
        now: AtomicU64::new(start),
        subscribed: Arc::new(AtomicBool::new(false)),
    });
    let mut host = prepare_with_clock(&scratch, Limits::default(), clock.clone())?;
    let peer = host.identity().ok_or("missing active peer")?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let tcp = TcpListener::bind("127.0.0.1:0").await?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let late = start + HELLO_LIFETIME + 1;
            clock.now.store(late, Ordering::Relaxed);
            let (id, mut stream, initial) = subscribe(&mut host, &tcp, deadline).await?;
            assert_eq!(checked_update(&initial, clock.as_ref(), 0)?, peer);
            assert_eq!(host.report().broadcasts, 0);

            let listeners = [Listener::Tcp(&tcp)];
            let mut observe = |_| {};
            let fed_at = late + 1;
            clock.now.store(fed_at, Ordering::Relaxed);
            let mut block = PeerUpdate::decode(&initial)?.block.to_vec();
            block.extend_from_slice(b"gnunet+tcp://127.0.0.1:1234\0");
            send(&mut stream, Request::Feed { block: &block }).await?;
            loop {
                match host.drive(&listeners, &mut observe, Some(deadline)).await? {
                    Progress::Written {
                        id: source,
                        complete: true,
                        ..
                    } if source == id => break,
                    Progress::Read { .. } | Progress::Request { .. } | Progress::Written { .. } => {
                    }
                    event => return Err(format!("expected FEED output, got {event:?}").into()),
                }
            }
            let fed = timeout_at(deadline, frame(&mut stream)).await??;
            assert_eq!(checked_update(&fed, clock.as_ref(), 1)?, peer);

            clock
                .now
                .store(fed_at + HELLO_LIFETIME / 2, Ordering::Relaxed);
            let event = host.drive(&listeners, &mut observe, Some(deadline)).await?;
            assert!(matches!(event, Progress::Renewed), "{event:?}");
            loop {
                match host.drive(&listeners, &mut observe, Some(deadline)).await? {
                    Progress::Written {
                        id: source,
                        complete,
                        ..
                    } if source == id => {
                        if complete {
                            break;
                        }
                    }
                    event => {
                        return Err(format!("expected renewed HELLO write, got {event:?}").into());
                    }
                }
            }
            let renewed = timeout_at(deadline, frame(&mut stream)).await??;
            assert_ne!(&*renewed, &*fed);
            assert_eq!(checked_update(&renewed, clock.as_ref(), 1)?, peer);
            assert_eq!(host.report().broadcasts, 2);
            host.close();
            assert!(!clock.subscribed.load(Ordering::Relaxed));
            Ok(())
        })
}

#[test]
fn retired_idle_slot_can_wake_for_its_new_stream() -> Result<(), Failure> {
    let scratch = Scratch::new()?;
    let mut host = prepared(
        &scratch,
        Limits {
            clients: 3,
            ..Limits::default()
        },
    )?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let tcp = TcpListener::bind("127.0.0.1:0").await?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let (first, _first, _) = subscribe(&mut host, &tcp, deadline).await?;
            let (retired, old, _) = subscribe(&mut host, &tcp, deadline).await?;
            let (last, _last, _) = subscribe(&mut host, &tcp, deadline).await?;
            close_idle(&mut host, old, retired).await?;
            let (replacement, new, _) = subscribe(&mut host, &tcp, deadline).await?;
            assert_ne!(retired, replacement);
            close_idle(&mut host, new, replacement).await?;
            assert_eq!(host.clients(), 2);
            host.close();
            let mut closed = Vec::new();
            while let Some(event) = host.next_event() {
                match event {
                    Progress::ClientClosed {
                        id,
                        cause: CloseCause::Shutdown,
                        ..
                    } => closed.push(id.value()),
                    event => return Err(format!("unexpected shutdown event {event:?}").into()),
                }
            }
            closed.sort_unstable();
            assert_eq!(closed, [first.value(), last.value()]);
            assert_eq!(host.report().closed, 4);
            Ok(())
        })
}

#[test]
fn full_output_refuses_key_work_before_crypto() -> Result<(), Failure> {
    let scratch = Scratch::new()?;
    let default = Limits::default();
    let mut host = prepared(
        &scratch,
        Limits {
            io_slice_bytes: 4,
            output: Budget {
                frames: 1,
                ..default.output
            },
            ..default
        },
    )?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let tcp = TcpListener::bind("127.0.0.1:0").await?;
            let mut stream = TcpStream::connect(tcp.local_addr()?).await?;
            send(&mut stream, Request::Ecdh { request: 1, public: [0; 32] }).await?;
            let listeners = [Listener::Tcp(&tcp)];
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut observe = |_| {};
            let Progress::Admitted { id, .. } = host.drive(&listeners, &mut observe, Some(deadline)).await? else {
                return Err("expected admission with HELLO queued".into());
            };
            loop {
                match host.drive(&[], &mut observe, Some(deadline)).await? {
                    Progress::Read { .. } | Progress::Written { complete: false, .. } => {}
                    Progress::ClientClosed {
                        id: retired,
                        cause: CloseCause::Output { error: ProtocolError::WouldBlock, crypto_error: None },
                        ..
                    } if retired == id => break,
                    event => return Err(format!("expected full-output retirement, got {event:?}").into()),
                }
            }
            assert_eq!(host.clients(), 0);
            assert_eq!(host.report().requests, 0);
            assert_eq!(host.report().crypto_failures, 0);
            Ok(())
        })
}

#[test]
fn oversized_feed_retires_only_the_source_and_keeps_the_announcement() -> Result<(), Failure> {
    let scratch = Scratch::new()?;
    let default = Limits::default();
    let limits = Limits {
        clients: 3,
        output: Budget {
            bytes: 512,
            ..default.output
        },
        ..default
    };
    let mut host = prepared(&scratch, limits)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let tcp = TcpListener::bind("127.0.0.1:0").await?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let (source, mut sender, hello) = subscribe(&mut host, &tcp, deadline).await?;
            let (second, second_stream, _) = subscribe(&mut host, &tcp, deadline).await?;
            let (third, third_stream, _) = subscribe(&mut host, &tcp, deadline).await?;
            let mut block = PeerUpdate::decode(&hello)?.block.to_vec();
            for port in 2000..2032 {
                block.extend_from_slice(format!("gnunet+tcp://127.0.0.1:{port}\0").as_bytes());
            }
            timeout_at(deadline, send(&mut sender, Request::Feed { block: &block })).await??;
            let mut observe = |_| {};
            loop {
                match host.drive(&[], &mut observe, Some(deadline)).await? {
                    Progress::Read { id, .. } if id == source => {}
                    Progress::ClientClosed {
                        id,
                        cause: CloseCause::Protocol(ProtocolError::Capacity),
                        ..
                    } if id == source => break,
                    event => return Err(format!("expected FEED refusal, got {event:?}").into()),
                }
            }
            assert_eq!(timeout_at(deadline, sender.read(&mut [0; 1])).await??, 0);
            assert_eq!(host.clients(), 2);
            assert_eq!(host.report().requests, 0);
            assert_eq!(host.report().broadcasts, 0);

            let (new, fresh, announcement) = subscribe(&mut host, &tcp, deadline).await?;
            assert_eq!(&*announcement, &*hello);
            close_idle(&mut host, second_stream, second).await?;
            close_idle(&mut host, third_stream, third).await?;
            close_idle(&mut host, fresh, new).await?;
            Ok(())
        })
}

#[test]
fn malformed_source_closes_while_original_partial_request_completes() -> Result<(), Failure> {
    let scratch = Scratch::new()?;
    let mut host = prepared(&scratch, Limits::default())?;
    let peer = host.identity().ok_or("missing active peer")?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let tcp = TcpListener::bind("127.0.0.1:0").await?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let (signer, mut original, _) = subscribe(&mut host, &tcp, deadline).await?;
            let (invalid, mut other, _) = subscribe(&mut host, &tcp, deadline).await?;
            let mut observe = |_| {};
            let mut region = [0; 24];
            SignaturePurpose::new(35, 16)?.encode(&mut region)?;
            let mut bytes = [0; 64];
            let length = Request::Sign {
                request: 42,
                region: &region,
            }
            .encode(&mut bytes)?;
            let (prefix, rest) = bytes[..length].split_at(HEADER_LEN - 1);
            timeout_at(deadline, original.write_all(prefix)).await??;
            let mut read = 0;
            while read < prefix.len() {
                match host.drive(&[], &mut observe, Some(deadline)).await? {
                    Progress::Read { id, bytes } if id == signer => read += bytes,
                    event => {
                        return Err(format!("expected partial SIGN input, got {event:?}").into());
                    }
                }
            }

            let mut header = [0; HEADER_LEN];
            MessageHeader::from_total_size(mt::PILS_SIGN_REQUEST, header.len())?
                .encode(&mut header)?;
            timeout_at(deadline, other.write_all(&header)).await??;
            loop {
                match host.drive(&[], &mut observe, Some(deadline)).await? {
                    Progress::Read { id, .. } if id == invalid => {}
                    Progress::ClientClosed {
                        id,
                        cause: CloseCause::Protocol(ProtocolError::Truncated),
                        ..
                    } if id == invalid => break,
                    event => {
                        return Err(
                            format!("expected invalid source to close, got {event:?}").into()
                        );
                    }
                }
            }
            assert_eq!(timeout_at(deadline, other.read(&mut [0; 1])).await??, 0);
            assert_eq!(host.clients(), 1);
            assert_eq!(host.report().requests, 0);

            timeout_at(deadline, original.write_all(rest)).await??;
            loop {
                match host.drive(&[], &mut observe, Some(deadline)).await? {
                    Progress::Read { id, .. } | Progress::Request { id, .. } if id == signer => {}
                    Progress::Written { id, complete, .. } if id == signer => {
                        if complete {
                            break;
                        }
                    }
                    event => {
                        return Err(format!("expected original SIGN reply, got {event:?}").into());
                    }
                }
            }
            let reply = timeout_at(deadline, frame(&mut original)).await??;
            match Response::decode(&reply)? {
                Response::Signature {
                    request: 42,
                    peer: signer,
                    signature,
                } if signer == peer => gnunet_eddsa::EddsaPublicKey::from_bytes(signer).verify(
                    35,
                    &region,
                    &gnunet_eddsa::EddsaSignature::from_bytes(signature),
                )?,
                _ => return Err("unexpected SIGN response".into()),
            }
            assert_eq!(host.report().requests, 1);
            drop(host);
            assert_eq!(timeout_at(deadline, original.read(&mut [0; 1])).await??, 0);
            Ok(())
        })
}

#[test]
fn renewal_preserves_the_key_reply_on_a_one_slot_stream() -> Result<(), Failure> {
    let scratch = Scratch::new()?;
    let start = 100;
    let clock = Arc::new(TestClock {
        now: AtomicU64::new(start),
        subscribed: Arc::new(AtomicBool::new(false)),
    });
    let default = Limits::default();
    let limits = Limits {
        io_slice_bytes: 7,
        output: Budget {
            frames: 1,
            ..default.output
        },
        ..default
    };
    let mut host = prepare_with_clock(&scratch, limits, clock.clone())?;
    let peer = host.identity().ok_or("missing active peer")?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let tcp = TcpListener::bind("127.0.0.1:0").await?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let (id, mut stream, initial) = subscribe(&mut host, &tcp, deadline).await?;
            let [first, second] = [41, 42];
            let mut region = [0; 48];
            SignaturePurpose::new(35, 40)?.encode(&mut region)?;
            send(&mut stream, Request::Sign { request: first, region: &region }).await?;
            let mut observe = |_| {};
            loop {
                match host.drive(&[], &mut observe, Some(deadline)).await? {
                    Progress::Read { id: reader, .. } if reader == id => {}
                    Progress::Request {
                        id: source,
                        message: mt::PILS_SIGN_REQUEST,
                        handled: Handled::Reply { crypto_error: None },
                    } if source == id => break,
                    event => return Err(format!("expected queued key reply, got {event:?}").into()),
                }
            }

            // The first reply occupies the only output slot. Make renewal
            // due and pipeline another request before letting the host write.
            clock.now.store(start + HELLO_LIFETIME / 2, Ordering::Relaxed);
            send(&mut stream, Request::Sign { request: second, region: &region }).await?;
            let mut complete_writes = 0;
            while complete_writes < 3 {
                match host.drive(&[], &mut observe, Some(deadline)).await? {
                    Progress::Renewed => {}
                    Progress::Read { id: reader, .. } if reader == id => {}
                    Progress::Request {
                        id: source,
                        message: mt::PILS_SIGN_REQUEST,
                        handled: Handled::Reply { crypto_error: None },
                    } if source == id => {}
                    Progress::Written { id: writer, complete, .. } if writer == id => {
                        complete_writes += usize::from(complete);
                    }
                    event => return Err(format!("expected reply and renewal, got {event:?}").into()),
                }
            }
            let reply = timeout_at(deadline, frame(&mut stream)).await??;
            assert!(
                matches!(Response::decode(&reply)?, Response::Signature { request, peer: signer, .. }
                    if request == first && signer == peer)
            );
            let renewed = timeout_at(deadline, frame(&mut stream)).await??;
            assert_ne!(&*renewed, &*initial);
            assert_eq!(checked_update(&renewed, clock.as_ref(), 0)?, peer);
            let reply = timeout_at(deadline, frame(&mut stream)).await??;
            assert!(
                matches!(Response::decode(&reply)?, Response::Signature { request, peer: signer, .. }
                    if request == second && signer == peer)
            );
            assert_eq!(host.report().requests, 2);
            assert_eq!(host.report().broadcasts, 1);
            close_idle(&mut host, stream, id).await?;
            Ok(())
        })
}

#[test]
fn feed_preserves_a_renewal_already_being_written_to_another_subscriber() -> Result<(), Failure> {
    let scratch = Scratch::new()?;
    let start = 100;
    let clock = Arc::new(TestClock {
        now: AtomicU64::new(start),
        subscribed: Arc::new(AtomicBool::new(false)),
    });
    let default = Limits::default();
    let limits = Limits {
        io_slice_bytes: 4,
        output: Budget {
            frames: 1,
            ..default.output
        },
        ..default
    };
    let mut host = prepare_with_clock(&scratch, limits, clock.clone())?;
    let peer = host.identity().ok_or("missing active peer")?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let tcp = TcpListener::bind("127.0.0.1:0").await?;
            let deadline = Instant::now() + Duration::from_secs(5);
            let (a, mut stream_a, initial) = subscribe(&mut host, &tcp, deadline).await?;
            let (b, mut stream_b, _) = subscribe(&mut host, &tcp, deadline).await?;
            let initial_writes = host.report().written_frames;
            stream_b.set_nodelay(true)?;

            let mut block = PeerUpdate::decode(&initial)?.block.to_vec();
            block.extend_from_slice(b"gnunet+tcp://127.0.0.1:1234\0");
            let mut feed = [0; 256];
            let len = Request::Feed { block: &block }.encode(&mut feed)?;
            let (last, prefix) = feed[..len].split_last().ok_or("missing FEED bytes")?;
            stream_b.write_all(prefix).await?;
            let mut observe = |_| {};
            let mut read = 0;
            while read < prefix.len() {
                match host.drive(&[], &mut observe, Some(deadline)).await? {
                    Progress::Read { id, bytes } if id == b => read += bytes,
                    event => return Err(format!("expected partial FEED, got {event:?}").into()),
                }
            }

            let mut region = [0; 48];
            SignaturePurpose::new(35, 40)?.encode(&mut region)?;
            let request_id = 41;
            send(&mut stream_a, Request::Sign { request: request_id, region: &region }).await?;
            loop {
                match host.drive(&[], &mut observe, Some(deadline)).await? {
                    Progress::Read { id, .. } if id == a => {}
                    Progress::Request {
                        id,
                        message: mt::PILS_SIGN_REQUEST,
                        handled: Handled::Reply { crypto_error: None },
                    } if id == a => break,
                    event => return Err(format!("expected queued key reply, got {event:?}").into()),
                }
            }

            // B reads one byte to finish its FEED. A must first drain its
            // original key reply, giving B's renewal a head start.
            clock.now.store(start + HELLO_LIFETIME / 2, Ordering::Relaxed);
            let mut reply_written = false;
            let mut renewal_a = false;
            let mut renewal_b = false;
            while !renewal_a || !renewal_b {
                match host.drive(&[], &mut observe, Some(deadline)).await? {
                    Progress::Renewed => {}
                    Progress::Written { id, complete, .. } if id == a => {
                        if reply_written {
                            assert!(!complete, "A's renewal must still be in flight");
                            renewal_a = true;
                        } else {
                            reply_written = complete;
                        }
                    }
                    Progress::Written { id, .. } if id == b => renewal_b = true,
                    event => return Err(format!("expected renewal output, got {event:?}").into()),
                }
            }
            stream_b.write_all(std::slice::from_ref(last)).await?;
            tokio::task::yield_now().await;
            loop {
                match host.drive(&[], &mut observe, Some(deadline)).await? {
                    Progress::Read { id, .. } if id == b => {}
                    Progress::Written { id, complete, .. } => {
                        assert!(id != a || !complete, "FEED must dispatch during A's renewal");
                    }
                    Progress::Request {
                        id,
                        message: mt::PILS_FEED_ADDRESSES,
                        handled: Handled::Broadcast { .. },
                    } if id == b => break,
                    event => return Err(format!("expected FEED broadcast, got {event:?}").into()),
                }
            }
            while host.report().written_frames < initial_writes + 5 {
                match host.drive(&[], &mut observe, Some(deadline)).await? {
                    Progress::Written { id, .. } if id == a || id == b => {}
                    event => return Err(format!("expected both announcements, got {event:?}").into()),
                }
            }
            let reply = timeout_at(deadline, frame(&mut stream_a)).await??;
            assert!(
                matches!(Response::decode(&reply)?, Response::Signature { request, peer: signer, .. }
                    if request == request_id && signer == peer)
            );
            let renewed_a = timeout_at(deadline, frame(&mut stream_a)).await??;
            let renewed_b = timeout_at(deadline, frame(&mut stream_b)).await??;
            assert_ne!(&*renewed_a, &*initial);
            assert_eq!(&*renewed_a, &*renewed_b);
            assert_eq!(checked_update(&renewed_a, clock.as_ref(), 0)?, peer);
            let fed_a = timeout_at(deadline, frame(&mut stream_a)).await??;
            let fed_b = timeout_at(deadline, frame(&mut stream_b)).await??;
            assert_eq!(&*fed_a, &*fed_b);
            assert_eq!(checked_update(&fed_a, clock.as_ref(), 1)?, peer);
            assert_eq!(host.report().broadcasts, 2);
            close_idle(&mut host, stream_a, a).await?;
            close_idle(&mut host, stream_b, b).await?;
            Ok(())
        })
}
