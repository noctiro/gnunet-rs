//! Real communicator FLOW output with independent native and UTC clocks.

use super::{Directory, Failure, activated, pils, source};
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_service_runtime::{
    clock::{AbsoluteTime, ClockSample, ClockSubscription, RuntimeClock, SystemClock},
    local::{Listener as UnixListener, Stream as UnixStream},
    service::Listener,
};
use gnunet_transport::p2p::{CHALLENGE_PURPOSE, Challenge, Flow, Validation};
use gnunet_transport_peerstore_runtime::{Instances, Runtime, ServicePorts, peerstore::Journal};
use gnunet_types::Error;
use gnunet_wire::official::{
    Frame, HEADER_LEN,
    communicator::{Characteristics, IpNetwork, Queue, Request, Response},
    message_type,
};
use std::{
    future::{Future, poll_fn},
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    task::Poll,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    time,
};

struct Utc(AtomicU64);

impl RuntimeClock for Utc {
    fn sample(&self) -> Result<ClockSample, Error> {
        Ok(ClockSample {
            now: AbsoluteTime::from_micros(self.0.load(Ordering::Relaxed)),
            revision: 0,
        })
    }

    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, Error> {
        // Like a system wall-clock correction, a change here does not notify
        // listeners. The runtime observes it when the native timer wakes.
        SystemClock.subscribe()
    }
}

const QUEUE: u32 = 9;
const VALIDATION: [u8; 8] = [0x42; 8];
const WINDOW_CHANGE: [u8; 8] = [0x43; 8];

async fn send(comm: &mut UnixStream, request: Request<'_>) -> Result<(), Failure> {
    let mut bytes = [0; 256];
    let count = request.encode(&mut bytes)?;
    comm.write_all(&bytes[..count]).await?;
    Ok(())
}

async fn read(comm: &mut UnixStream) -> Result<Vec<u8>, Failure> {
    let mut header = [0; HEADER_LEN];
    comm.read_exact(&mut header).await?;
    let len = usize::from(u16::from_be_bytes([header[0], header[1]]));
    if len < HEADER_LEN {
        return Err("short communicator frame".into());
    }
    let mut bytes = vec![0; len];
    bytes[..HEADER_LEN].copy_from_slice(&header);
    comm.read_exact(&mut bytes[HEADER_LEN..]).await?;
    Ok(bytes)
}

async fn sent(
    comm: &mut UnixStream,
    queue: u32,
    message_id: [u8; 8],
    peer: [u8; 32],
) -> Result<(), Failure> {
    assert_eq!(queue, QUEUE);
    send(
        comm,
        Request::Sent {
            status: 1,
            message_id,
            queue,
            peer,
        },
    )
    .await
}

async fn open_peer(comm: &mut UnixStream, key: &EddsaPrivateKey) -> Result<[u8; 32], Failure> {
    let peer = *key.public_key().as_bytes();
    send(
        comm,
        Request::Register {
            characteristics: Characteristics::Reliable,
            can_burst: false,
            prefix: b"tcp",
        },
    )
    .await?;
    send(
        comm,
        Request::QueueSetup(
            Queue {
                id: QUEUE,
                peer,
                network: IpNetwork::Loopback.value(),
                mtu: 1024,
                length: u64::MAX,
                priority: 0,
                status: 0,
            },
            b"tcp-127.0.0.1:2086",
        ),
    )
    .await?;
    let frame = read(comm).await?;
    let Response::Send(queue, message_id, target, message) = Response::decode(&frame)? else {
        return Err("expected original validation challenge on the new queue".into());
    };
    assert_eq!(target, peer);
    let Challenge { nonce, origin } = Challenge::decode(message)?;
    sent(comm, queue, message_id, target).await?;
    let validity = 10_000_000;
    let signature = key.sign(
        CHALLENGE_PURPOSE,
        &Validation::signed_region(&nonce, validity),
    )?;
    let response = Validation {
        signature: *signature.as_bytes(),
        nonce,
        origin,
        validity,
    }
    .encode();
    send(
        comm,
        Request::Incoming {
            flow_control: true,
            flow_id: VALIDATION,
            validity,
            peer,
            neighbour: peer,
            message: &response,
        },
    )
    .await?;
    Ok(peer)
}

async fn flow(
    comm: &mut UnixStream,
    peer: [u8; 32],
    expected_window: Option<u64>,
) -> Result<Flow, Failure> {
    loop {
        let frame = read(comm).await?;
        match Response::decode(&frame)? {
            Response::Received(id, original)
                if original == peer && [VALIDATION, WINDOW_CHANGE].contains(&id) => {}
            Response::Send(queue, id, target, message) if target == peer => {
                sent(comm, queue, id, target).await?;
                match Frame::decode(message)?.header().message_type() {
                    message_type::TRANSPORT_ADDRESS_VALIDATION_CHALLENGE => {
                        Challenge::decode(message)?;
                    }
                    message_type::TRANSPORT_FLOW_CONTROL => {
                        let actual = Flow::decode(message)?;
                        if expected_window.is_none_or(|window| actual.outbound_window == window) {
                            return Ok(actual);
                        }
                    }
                    _ => return Err("unexpected peer control frame".into()),
                }
            }
            other => return Err(format!("unexpected communicator output: {other:?}").into()),
        }
    }
}

#[tokio::test(flavor = "current_thread")]
async fn native_flow_advances_with_frozen_and_regressing_utc() -> Result<(), Failure> {
    let dir = Directory::new()?;
    let pils_path = dir.0.join("pils");
    let tr_path = dir.0.join("tr");
    let journal_path = dir.0.join("journal");
    let mut service = pils(&pils_path, 17).await?;
    let tr = UnixListener::bind(&tr_path)?;
    let ps = UnixListener::bind(dir.0.join("ps"))?;
    let initial = SystemClock.sample()?.now.as_micros();
    let clock = Arc::new(Utc(AtomicU64::new(initial)));
    let mut journal = Journal::open(&journal_path)?;
    // Emulate a range already reserved before restart. A RAM-only stamp based
    // on UTC cannot pass the same lower bound after the correction.
    let (_, persisted) = journal.reserve_monotime(initial + 5_000_000, 1)?;
    let mut instances = Instances::new();
    let mut runtime = Runtime::new_service(
        &mut instances,
        ServicePorts {
            pils: source(&pils_path, clock.clone())?,
            clock: clock.clone(),
            journal,
        },
        Default::default(),
        Default::default(),
    )?;
    let local = activated(&mut runtime, &mut service, &tr, &ps).await?;
    let native_tr = [Listener::Unix(&tr)];
    let native_ps = [Listener::Unix(&ps)];
    let mut observe = |_| {};
    let drive = poll_fn(|cx| {
        service.poll(cx)?;
        if let Poll::Ready(result) =
            pin!(runtime.drive(&native_tr, &native_ps, &mut observe)).poll(cx)
        {
            let _event = result?;
            cx.waker().wake_by_ref();
        }
        Poll::<Result<(), Failure>>::Pending
    });
    let exchange = async {
        let mut comm = UnixStream::connect(&tr_path).await?;
        let key = EddsaPrivateKey::from_seed([23; 32]);
        let peer = open_peer(&mut comm, &key).await?;
        let first = flow(&mut comm, peer, None).await?;
        assert!(first.sender_time > persisted);
        assert_eq!(clock.sample()?.now.as_micros(), initial);

        clock.0.store(initial - 1_000_000, Ordering::Relaxed);
        let window = first.outbound_window + 1;
        let update = Flow {
            sequence: 1,
            inbound_window: window,
            outbound_sent: 0,
            outbound_window: first.inbound_window,
            sender_time: 1,
            rtt: 1000,
            sync_ready: false,
        }
        .encode();
        send(
            &mut comm,
            Request::Incoming {
                flow_control: true,
                flow_id: WINDOW_CHANGE,
                validity: 10_000_000,
                peer,
                neighbour: peer,
                message: &update,
            },
        )
        .await?;
        let next = flow(&mut comm, peer, Some(window)).await?;
        assert!(next.sender_time > first.sender_time);
        assert_eq!(clock.sample()?.now.as_micros(), initial - 1_000_000);
        Ok::<_, Failure>(next.sender_time)
    };
    let last = time::timeout(Duration::from_secs(5), async {
        tokio::select! {
            result = exchange => result,
            result = drive => {
                result?;
                Err("TRANSPORT stopped before FLOW was observed".into())
            }
        }
    })
    .await??;
    assert_eq!(runtime.identity(), Some(local));
    assert_eq!(runtime.report().activations, 1);
    runtime.close()?;
    drop(runtime);
    let reopened = Journal::open(journal_path)?;
    assert!(reopened.highwater() >= last);
    Ok(())
}
