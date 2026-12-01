//! Private loopback and TRANSPORT IPC, driven by provider readiness.
use super::super::*;
use crate::{
    frame_pool::FramePool,
    ipc::tests::{Directory, TestError},
    tls::Profile,
};
use gnunet_pils::{HelloLimits, MasterKey, Service};
use gnunet_service_runtime::{
    clock::SystemClock,
    local::{Listener, Stream},
    network::SocketPolicy,
};
use gnunet_wire::official::message_type as mt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::oneshot,
    task::{LocalSet, spawn_local, yield_now},
};
use zeroize::Zeroizing;

const PEER: [u8; 32] = [13; 32];
const MESSAGES: [[u8; 6]; 2] = [[0, 6, 0, 1, 10, 11], [0, 6, 0, 2, 20, 21]];
const REPLY: [u8; 4] = [0, 4, 0, 3];

async fn peer(
    target: SocketAddr,
    profile: Profile,
    expected: [u8; 32],
    limits: Limits,
    mut second: oneshot::Receiver<()>,
    complete: oneshot::Sender<()>,
) -> Result<(), TestError> {
    let start = Instant::now();
    let hard = start + limits.lifetime;
    let mut endpoint = Endpoint::bind(
        "127.0.0.1:0".parse()?,
        Tls::fresh(profile, vec!["gnunet".into()])?,
        limits.backend,
        hard,
    )
    .map_err(Fault::from)?;
    let mut connecting = endpoint
        .dial(target, || Ok(()))
        .map_err(Fault::from)?
        .connecting;
    let connection = poll_fn(|cx| {
        if endpoint.poll_drivers(cx).map_err(Fault::from)? {
            cx.waker().wake_by_ref();
        }
        Pin::new(&mut connecting)
            .poll(cx)
            .map_err(Fault::Connection)
    })
    .await?;
    let brand = gnunet_transport_quic::Instance::new();
    let mut raw = vec![0; limits.raw_body];
    let mut raw_loans = [Some(gnunet_transport_quic::frame::Slot::borrowed(&mut raw))];
    let mut bodies = vec![0; limits.h3_body * (limits.h3_polls + 2)];
    let mut slots: Vec<_> = bodies
        .chunks_exact_mut(limits.h3_body)
        .map(gnunet_transport_quic::h3::Slot::new)
        .collect();
    let mut h3_loans = [Some(gnunet_transport_quic::h3::SlotLoan::Borrowed(
        &mut slots,
    ))];
    let loans = match profile {
        Profile::Raw => Buffers::Raw(&mut raw_loans),
        Profile::Http3 => Buffers::Http3(&mut h3_loans),
    };
    let mut links = Links::new(loans, profile, limits)?;
    let slot = links.adopt(
        PackedSlot::from_offset(0).ok_or(Protocol::Capacity)?,
        &connection,
        &brand,
        MonoInstant(micros(start.elapsed())?),
        application::Options {
            local: PEER,
            role: Role::Initiator { expected },
            until: MonoInstant(micros(limits.lifetime)?),
            #[cfg(feature = "h3-profile")]
            hard,
            limits,
        },
    )?;
    let link = links.get_mut(slot).ok_or(Protocol::Stale)?;
    let mut sent = 0;
    let mut accepted = 0;
    let mut reply = false;
    let mut complete = Some(complete);
    let mut allow_second = false;
    poll_fn(|cx| {
        let mut progress = endpoint.poll_drivers(cx).map_err(Fault::from)?;
        let now = MonoInstant(micros(start.elapsed())?);
        match link.poll(cx, now)? {
            raw::Step::ProviderAccepted {
                id, complete: true, ..
            } => {
                link.take_accepted(id)?;
                accepted += 1;
                progress = true;
            }
            raw::Step::Pending | raw::Step::Frame => {}
            raw::Step::Fin => return Poll::Ready(Err("peer closed before reply".into())),
            _ => progress = true,
        }
        if !allow_second && let Poll::Ready(signal) = Pin::new(&mut second).poll(cx) {
            signal?;
            allow_second = true;
        }
        if let Some(message) = MESSAGES.get(sent)
            && (sent == 0 || allow_second)
            && link.send_capacity(now)?
        {
            link.queue(
                raw::SendId(sent as u64 + 1),
                Zeroizing::new(message.to_vec()),
                hard,
                now,
            )?;
            sent += 1;
            progress = true;
        }
        if !reply && let Some(frame) = link.frame(now)? {
            if frame.bytes != REPLY {
                return Poll::Ready(Err("unexpected reply frame".into()));
            }
            link.release_frame(frame.id)?;
            reply = true;
            progress = true;
        }
        if reply
            && accepted == MESSAGES.len()
            && let Some(complete) = complete.take()
        {
            complete
                .send(())
                .map_err(|()| "receiver stopped during bidirectional exchange")?;
        }
        if progress {
            cx.waker().wake_by_ref();
        }
        Poll::Pending
    })
    .await
}

async fn wait_for<T>(
    runtime: &mut Runtime<'_, '_, '_, '_, '_>,
    mut result: impl FnMut(Event<'_>) -> Option<T>,
) -> Result<T, TestError> {
    loop {
        let mut value = None;
        let mut rejected = None;
        runtime
            .drive(None, |event| match event {
                Event::Rejected(error) => rejected = Some(error),
                event if value.is_none() => value = result(event),
                _ => {}
            })
            .await?;
        if let Some(error) = rejected {
            return Err(error.into());
        }
        if let Some(value) = value {
            return Ok(value);
        }
        yield_now().await;
    }
}

async fn incoming(
    runtime: &mut Runtime<'_, '_, '_, '_, '_>,
    transport: &mut Stream,
    expected: [u8; 6],
) -> Result<[u8; 8], TestError> {
    let flow = wait_for(runtime, |event| match event {
        Event::IncomingWritten { flow_id, .. } => Some(flow_id),
        _ => None,
    })
    .await?;
    loop {
        let len = usize::from(transport.read_u16().await?);
        let mut bytes = vec![0; len];
        let payload = bytes.get_mut(2..).ok_or("short IPC frame")?;
        transport.read_exact(payload).await?;
        bytes[..2].copy_from_slice(&(len as u16).to_be_bytes());
        if let Request::Incoming {
            flow_id,
            peer,
            message,
            ..
        } = Request::decode(&bytes)?
        {
            if (flow_id, peer, message) != (flow, PEER, expected.as_slice()) {
                return Err("unexpected incoming flow, peer or payload".into());
            }
            return Ok(flow);
        }
    }
}

async fn acknowledge(transport: &mut Stream, flow: [u8; 8]) -> std::io::Result<()> {
    let mut ack = [0; 48];
    ack[..2].copy_from_slice(&48_u16.to_be_bytes());
    ack[2..4].copy_from_slice(&mt::TRANSPORT_INCOMING_MSG_ACK.value().to_be_bytes());
    ack[8..16].copy_from_slice(&flow);
    ack[16..].copy_from_slice(&PEER);
    transport.write_all(&ack).await
}

async fn expire_original_queue(
    runtime: &mut Runtime<'_, '_, '_, '_, '_>,
    queue: u32,
) -> Result<(), TestError> {
    let now = Instant::now();
    let obsolete = now + Duration::from_millis(10);
    let current = now + Duration::from_millis(50);
    runtime
        .rows
        .queue_mut(queue)
        .ok_or(Protocol::Stale)?
        .row
        .hard = obsolete;
    runtime
        .rows
        .queue_mut(queue)
        .ok_or(Protocol::Stale)?
        .row
        .hard = current;
    if runtime.rows.deadline() != obsolete {
        return Err("superseded deadline did not remain an early wake bound".into());
    }
    let retired_at = wait_for(runtime, |event| {
        matches!(event, Event::QueueRetired { queue: retired, .. } if retired == queue)
            .then(Instant::now)
    })
    .await?;
    if retired_at < current {
        return Err("the obsolete alarm retired a queue with a later live deadline".into());
    }
    Ok(())
}

async fn case(profile: Profile) -> Result<(), TestError> {
    let dir = Directory::new()?;
    let t = dir.socket("transport");
    let p = dir.socket("pils");
    let transport = Listener::bind(&t)?;
    let pils = Listener::bind(&p)?;
    let clock = Arc::new(SystemClock);
    let identity = Service::<2048>::new(
        MasterKey::from_seed([7; 32]),
        gnunet_pils::Profile::Reference029,
        clock.sample()?.now.as_micros(),
        HelloLimits {
            maximum_input_bytes: 2048,
            maximum_address_bytes: 1024,
            maximum_addresses: 8,
        },
    )?;
    let local = *identity.identity().public_key().as_bytes();
    let sources = spawn_local(async move {
        let (transport, _) = transport.accept().await?;
        let (mut pils, _) = pils.accept().await?;
        pils.write_all(identity.announcement()).await?;
        Ok::<_, std::io::Error>((transport, pils))
    });
    let limits = Limits {
        backend: endpoint::Limits {
            connections: 1,
            bidi: 8,
            ..Default::default()
        },
        output_frames: 4,
        h3_polls: 2,
        startup: Duration::from_secs(8),
        lifetime: Duration::from_secs(15),
        close_grace: Duration::from_millis(100),
        ..Default::default()
    };
    let pool = FramePool::new(profile, limits, 65536)?;
    pool.run(
        Sources {
            transport: EndpointSource::unix_with_clock(t, clock.clone()),
            pils: EndpointSource::unix_with_clock(p, clock),
            nat: None,
        },
        "127.0.0.1:0".parse()?,
        Tls::fresh(profile, vec!["gnunet".into()])?,
        SocketPolicy::default(),
        async move |runtime| {
            wait_for(runtime, |event| {
                matches!(event, Event::TransportRestored { .. }).then_some(())
            })
            .await?;
            let (mut transport, _pils) = sources.await??;
            let (start_second, second) = oneshot::channel();
            let (complete, mut exchanged) = oneshot::channel();
            let peer = spawn_local(peer(
                runtime.local_addr()?,
                profile,
                local,
                limits,
                second,
                complete,
            ));
            for id in 0..limits.output_frames as u32 {
                runtime
                    .ipc
                    .enqueue(Request::DeleteAddress(id), ipc::Role::Control, runtime.hard)
                    .map_err(Fault::from)?;
            }

            // Keep IPC at its exact frame cap until the real connection has
            // an announcement to publish. The actor above has its own waker.
            poll_fn(|cx| {
                let endpoint = runtime.endpoint.as_mut().ok_or(Protocol::Closed)?;
                let mut progress = endpoint.poll_drivers(cx).map_err(Fault::from)?;
                if !runtime.rows.is_full()
                    && let Poll::Ready(connection) =
                        endpoint.poll_accept(cx, || runtime.rows.reserve_slot())
                {
                    runtime.insert_connection(
                        connection.map_err(Fault::from)?,
                        Role::Acceptor,
                        None,
                    )?;
                    progress = true;
                }
                progress |= runtime.poll_connections(cx, runtime.mono()?, &mut |_| {})?;
                if runtime.rows.first_publication()?.is_some() {
                    return Poll::Ready(Ok::<_, Fault>(()));
                }
                if progress {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            })
            .await?;

            let queue = wait_for(runtime, |event| match event {
                Event::QueueWritten { queue, .. } => Some(queue),
                _ => None,
            })
            .await?;
            let first = incoming(runtime, &mut transport, MESSAGES[0]).await?;
            start_second
                .send(())
                .map_err(|()| "peer stopped before second request")?;

            // Keep the first FC outstanding while the reverse direction
            // progresses. HTTP/3 carries the reply on a separate GET stream.
            let mut send = [0; 52];
            send[..2].copy_from_slice(&52_u16.to_be_bytes());
            send[2..4].copy_from_slice(&mt::TRANSPORT_SEND_MSG.value().to_be_bytes());
            send[4..8].copy_from_slice(&queue.to_be_bytes());
            send[8..16].copy_from_slice(&[1; 8]);
            send[16..48].copy_from_slice(&PEER);
            send[48..].copy_from_slice(&REPLY);
            transport.write_all(&send).await?;
            poll_fn(|cx| {
                if let Poll::Ready(exchanged) = Pin::new(&mut exchanged).poll(cx) {
                    exchanged?;
                    return Poll::Ready(Ok::<_, TestError>(()));
                }
                let mut rejected = None;
                let mut overtook = false;
                if let Poll::Ready(progress) = runtime.poll(cx, None, |event| match event {
                    Event::Rejected(error) => rejected = Some(error),
                    Event::IncomingWritten { .. } => overtook = true,
                    _ => {}
                }) {
                    progress?;
                    cx.waker().wake_by_ref();
                }
                if let Some(error) = rejected {
                    return Poll::Ready(Err(error.into()));
                }
                if overtook {
                    return Poll::Ready(Err("second frame overtook the original FC".into()));
                }
                Poll::Pending
            })
            .await?;

            acknowledge(&mut transport, first).await?;
            let second = incoming(runtime, &mut transport, MESSAGES[1]).await?;
            if first == second {
                return Err("the second delivery reused the first callback".into());
            }
            acknowledge(&mut transport, second).await?;
            wait_for(runtime, |event| match event {
                Event::Received { flow_id, .. } if flow_id == second => Some(()),
                _ => None,
            })
            .await?;
            expire_original_queue(runtime, queue).await?;
            let closed = runtime.shutdown(|_| {}).await;
            if closed.cleanup.is_some() {
                return Err(format!("unexpected close result: {closed:?}").into());
            }
            peer.abort();
            Ok(())
        },
    )
    .await
}

#[test]
fn original_wakes_resume_publication_flow_control_and_expiry() -> Result<(), TestError> {
    crate::ipc::tests::runtime()?.block_on(LocalSet::new().run_until(async {
        tokio::time::timeout(Duration::from_secs(8), case(Profile::Raw)).await??;
        #[cfg(feature = "h3-profile")]
        tokio::time::timeout(Duration::from_secs(8), case(Profile::Http3)).await??;
        Ok(())
    }))
}
