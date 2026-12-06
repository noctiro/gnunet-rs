use super::*;
use crate::{Close, Operation, Shared, Value};
use gnunet_gns::{EffectKind, RecordType, ZoneKey};
use gnunet_gnsrecord::ZoneKeyType;
use gnunet_service_runtime::clock::SystemClock;
use std::{collections::VecDeque, future::poll_fn, net::Ipv4Addr, task::Waker};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    sync::oneshot,
};

struct Gated(VecDeque<oneshot::Receiver<()>>);
struct Query(oneshot::Receiver<()>);

impl Operation for Query {
    type Error = Fault;
    type Report = ();

    fn poll_native_guard(&mut self, _: &mut Context<'_>) -> Option<Fault> {
        None
    }

    fn poll(&mut self, cx: &mut Context<'_>, _: AbsoluteTime) -> Poll<Result<Value, Fault>> {
        Pin::new(&mut self.0).poll(cx).map(|result| {
            result
                .map(|()| Value::Revocation(true))
                .map_err(|_| Fault::Cancelled)
        })
    }

    fn begin_close(&mut self) -> Option<Fault> {
        self.0.close();
        None
    }

    fn poll_close(&mut self, _: &mut Context<'_>) -> Poll<Close<(), Fault>> {
        Poll::Ready(Close::Closed(()))
    }
}

impl crate::Provider for Gated {
    type Operation = Query;

    fn start(&mut self, effect: &EffectKind, _: Bounds) -> Result<Query, Fault> {
        if !matches!(effect, EffectKind::Revocation { .. }) {
            return Err(Fault::InvalidInput);
        }
        self.0.pop_front().map(Query).ok_or(Fault::Capacity)
    }

    fn poll_native_guard(&mut self, _: &mut Context<'_>) -> Option<Fault> {
        None
    }

    fn poll_shared(&mut self, _: &mut Context<'_>) -> Poll<Shared<Fault>> {
        Poll::Pending
    }

    fn begin_close(&mut self) -> Option<Fault> {
        None
    }

    fn is_closed(&self) -> bool {
        true
    }
}

impl crate::RefreshProvider for Gated {
    type RefreshOperation = Query;

    fn start_refresh(&mut self, _: crate::RefreshEffect<'_>, _: Bounds) -> Result<Query, Fault> {
        Err(Fault::Unavailable)
    }
}

async fn observe<'p, 'q>(
    server: &mut Server<'p, 'q, Gated>,
    listeners: &[Listener<'_>],
    predicate: impl Fn(&Event<'p, 'q, Gated>) -> bool,
) -> Result<Event<'p, 'q, Gated>, Error> {
    loop {
        let event = poll_fn(|cx| server.poll(cx, listeners)).await?;
        if predicate(&event) {
            return Ok(event);
        }
    }
}

async fn send_lookup(socket: &mut TcpStream, wire: WireId) -> Result<usize, Error> {
    let request = WireLookup::new(
        wire,
        gns::Parameters {
            zone: ZoneKey::new(ZoneKeyType::Edkey, [7; 32]),
            options: gns::LocalOptions::from_bits(1),
            recursion_depth: 1,
            record_type: RecordType::A,
        },
        b"host",
    )?;
    let mut bytes = [0; 128];
    let size = request.encode(&mut bytes)?;
    socket.write_all(&bytes[..size]).await.map_err(Error::Io)?;
    Ok(size)
}

#[test]
fn held_frames_resume_after_the_original_reply_releases_credit()
-> Result<(), Box<dyn std::error::Error>> {
    tokio::runtime::Builder::new_current_thread().enable_all().build()?.block_on(async {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
            let listeners = [Listener::Tcp(&listener)];
            let address = listener.local_addr()?;
            let (first_reply, first_gate) = oneshot::channel();
            let (second_reply, second_gate) = oneshot::channel();
                let (third_reply, third_gate) = oneshot::channel();
            let mut business = gnunet_gns::Instance::new();
            let mut manager = Manager::new(&mut business, Gated([first_gate, second_gate, third_gate].into()), gnunet_gns::Limits { queries: 1, ..Default::default() })?;
            let mut instance = Instance::new();
            let limits = Limits { peers: 2, calls: 1, per_peer: 1, ..Limits::default() };
            let mut server = Server::new(&mut instance, &mut manager, Arc::new(SystemClock), ServiceOptions::default(), UnixAccess::default(), limits)?;
            let mut first = TcpStream::connect(address).await?;
            let Event::Accepted { peer: left, .. } = observe(&mut server, &listeners, |e| matches!(e, Event::Accepted { .. })).await? else { return Err(Fault::NotReady.into()) };
            let mut second = TcpStream::connect(address).await?;
            let Event::Accepted { peer: right, .. } = observe(&mut server, &listeners, |e| matches!(e, Event::Accepted { .. })).await? else { return Err(Fault::NotReady.into()) };
            let first_wire = WireId([1; 4]);
            let second_wire = WireId([2; 4]);
            let third_wire = WireId([3; 4]);
            send_lookup(&mut first, first_wire).await?;
            observe(&mut server, &listeners, |e| matches!(e, Event::Lookup { peer, wire, .. } if *peer == left && *wire == first_wire)).await?;

            for (socket, peer, wire) in [(&mut second, right, second_wire), (&mut first, left, third_wire)] {
                let size = send_lookup(socket, wire).await?;
                let mut received = 0;
                while received < size {
                    let event = poll_fn(|cx| server.poll(cx, &listeners)).await?;
                    match event {
                        Event::Read { peer: id, bytes } if id == peer => received += bytes,
                        Event::Lookup { .. } => return Err(Fault::Conflict.into()),
                        _ => {}
                    }
                }
            }
            assert!(server.poll(&mut Context::from_waker(Waker::noop()), &listeners).is_pending());
            assert_eq!(server.calls(), 1);

            for (reply, socket, sent_peer, sent_wire, next_peer, next_wire) in [
                (first_reply, &mut first, left, first_wire, right, second_wire),
                (second_reply, &mut second, right, second_wire, left, third_wire),
            ] {
                reply.send(()).map_err(|()| Fault::Closed)?;
                let mut written = false;
                loop {
                    match poll_fn(|cx| server.poll(cx, &listeners)).await? {
                        Event::Written { peer, wire, complete: true, .. } if peer == sent_peer && wire == sent_wire => written = true,
                        Event::Lookup { peer, wire, .. } => {
                            assert!(written, "the prior original response must finish before admission");
                            assert_eq!((peer, wire), (next_peer, next_wire));
                            break;
                        }
                        _ => {}
                    }
                }
                let mut bytes = [0; gns::RESULT_HEADER_LEN];
                socket.read_exact(&mut bytes).await?;
                assert_eq!(gns::LookupResult::decode(&bytes, 0)?.id(), sent_wire);
            }

                server.request_stop(ShutdownMode::Soft);
                third_reply.send(()).map_err(|()| Fault::Closed)?;
            observe(&mut server, &[], |e| matches!(e, Event::Stopped)).await?;
                let mut bytes = [0; gns::RESULT_HEADER_LEN];
                first.read_exact(&mut bytes).await?;
                assert_eq!(gns::LookupResult::decode(&bytes, 0)?.id(), third_wire);
            assert_eq!(server.calls(), 0);
            assert_eq!(server.peers(), 0);
            Ok::<(), Box<dyn std::error::Error>>(())
        }).await?
    })
}
