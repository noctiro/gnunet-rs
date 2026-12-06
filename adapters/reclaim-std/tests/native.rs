//! Original application and provider socket ownership across scheduler transitions.

use gnunet_client::gns::encode_result;
use gnunet_identity::{KEY_LEN, KeyType, SecretKeyView};
use gnunet_reclaim::{
    Attribute, AttributeType, Identifier, Name, Sensitive, Ticket, Uri,
    business::{self, Exposure},
    fixed::{IDENTIFIER_LABEL_BYTES, identifier_label},
    ipc::{Iteration, Request, Response},
};
use gnunet_reclaim_host::{
    EndpointSource, SystemProviders, gns, namestore,
    server::{Client, CloseCause, Error, Event, Limits, Ports, Progress, Server},
};
use gnunet_service_runtime::{
    clock::SystemClock,
    credentials::UnixAccess,
    local::{Listener as LocalListener, Stream},
    service::{Listener, ServiceOptions, ShutdownMode},
};
use gnunet_types::{AbsoluteTime, Error as Fault};
use gnunet_wire::official::{HEADER_LEN, MessageHeader, RelativeTime, namestore as wire};
use std::{
    future::{Future, poll_fn},
    path::PathBuf,
    pin::pin,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering::Relaxed},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    runtime::{Builder, Runtime},
    time::timeout,
};
use zeroize::Zeroizing;

type Failure = Box<dyn std::error::Error + Send + Sync>;
const IO_WAIT: Duration = Duration::from_secs(5);
const RP: &[u8] = b"https://reclaim.example/";

struct Directory(PathBuf);

impl Directory {
    fn new() -> std::io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "gn-r-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Relaxed)
        ));
        std::fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for Directory {
    fn drop(&mut self) {
        drop(std::fs::remove_dir_all(&self.0));
    }
}

struct Sockets {
    app: LocalListener,
    gns: LocalListener,
    namestore: LocalListener,
    directory: Directory,
}

impl Sockets {
    fn new() -> Result<Self, Failure> {
        let directory = Directory::new()?;
        let app = LocalListener::bind(directory.0.join("app"))?;
        let gns = LocalListener::bind(directory.0.join("gns"))?;
        let namestore = LocalListener::bind(directory.0.join("store"))?;
        Ok(Self {
            app,
            gns,
            namestore,
            directory,
        })
    }

    fn server<'n, 'g>(
        &self,
        ns: &'n namestore::Instance,
        gns: &'g mut gns::Instance,
        limits: Limits,
    ) -> Result<Driver<'n, 'g>, Failure> {
        let clock = Arc::new(SystemClock);
        let ports = Ports {
            options: ServiceOptions::default(),
            unix: UnixAccess::default(),
            namestore: EndpointSource::unix_with_clock(
                self.directory.0.join("store"),
                clock.clone(),
            ),
            gns: EndpointSource::unix_with_clock(self.directory.0.join("gns"), clock.clone()),
            clock,
        };
        let core = business::Limits {
            jobs: limits.operations,
            ..business::Limits::default()
        };
        let server = Server::new(ns, gns, core, limits, ports, SystemProviders::native())?;
        Ok(Driver {
            server,
            events: Vec::new(),
        })
    }

    async fn connect(&self, owner: &mut Driver<'_, '_>) -> Result<(Client, Stream), Failure> {
        let sock = timeout(IO_WAIT, Stream::connect(self.directory.0.join("app"))).await??;
        let listener = Listener::Unix(&self.app);
        let accepted = timeout(
            IO_WAIT,
            poll_fn(|cx| listener.poll_canonical_connection(cx)),
        )
        .await??;
        let client = owner
            .server
            .admit(accepted, &mut |event| owner.events.push(event))?
            .ok_or(Fault::Authentication)?;
        Ok((client, sock))
    }
}

struct Driver<'n, 'g> {
    server: Server<'n, 'g>,
    events: Vec<Event>,
}

impl Driver<'_, '_> {
    fn step(&mut self, cx: &mut Context<'_>) -> Poll<Result<Progress, Error>> {
        self.server
            .poll(cx, &[], None, &mut |event| self.events.push(event))
    }

    fn active_step<T>(&mut self, cx: &mut Context<'_>) -> Poll<Result<T, Failure>> {
        match self.step(cx) {
            Poll::Ready(Ok(Progress::Activity)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Ok(_)) => Poll::Ready(Err("server unexpectedly stopped".into())),
            Poll::Ready(Err(error)) => Poll::Ready(Err(error.into())),
            Poll::Pending => Poll::Pending,
        }
    }

    async fn during<T, E: Into<Failure>>(
        &mut self,
        op: impl Future<Output = Result<T, E>>,
    ) -> Result<T, Failure> {
        let mut op = pin!(op);
        timeout(
            IO_WAIT,
            poll_fn(|cx| {
                if let Poll::Ready(result) = op.as_mut().poll(cx) {
                    return Poll::Ready(result.map_err(Into::into));
                }
                self.active_step(cx)
            }),
        )
        .await?
    }

    async fn until(&mut self, check: impl Fn(&Self) -> bool) -> Result<(), Failure> {
        timeout(
            IO_WAIT,
            poll_fn(|cx| {
                if check(self) {
                    return Poll::Ready(Ok(()));
                }
                self.active_step(cx)
            }),
        )
        .await?
    }

    fn close(&mut self, client: &Client) -> Result<(), Error> {
        self.server
            .close_client(client, &mut |event| self.events.push(event))
    }
}

fn runtime() -> std::io::Result<Runtime> {
    Builder::new_current_thread().enable_all().build()
}

async fn frame(socket: &mut Stream) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let mut header = [0; HEADER_LEN];
    socket.read_exact(&mut header).await?;
    let len = MessageHeader::decode(&header)?.size();
    let mut bytes = Zeroizing::new(vec![0; len]);
    bytes[..header.len()].copy_from_slice(&header);
    socket.read_exact(&mut bytes[header.len()..]).await?;
    Ok(bytes)
}

async fn send(socket: &mut Stream, request: Request<'_>) -> Result<(), Failure> {
    let mut bytes = Zeroizing::new(vec![0; request.encoded_len()?]);
    let len = request.encode(&mut bytes)?;
    socket.write_all(&bytes[..len]).await?;
    Ok(())
}

async fn consume(socket: &mut Stream, rid: u32, label: &str) -> Result<(), Failure> {
    let mut zone = [0; gnunet_gnsrecord::ZONE_TEXT_LEN];
    let zone = gns::ZoneKey::new(gns::ZoneKeyType::Edkey, [7; 32]).write_ztld(&mut zone)?;
    let name = format!("{label}.{zone}");
    send(
        socket,
        Request::ConsumeTicket {
            rid,
            ticket: Ticket::new(name.as_bytes())?,
            uri: Uri::new(RP)?,
        },
    )
    .await
}

async fn answer(socket: &mut Stream, id: gns::WireId) -> Result<(), Failure> {
    let mut bytes = [0; 256];
    let len = encode_result(
        id,
        &[gns::RecordData {
            expiration_time: u64::MAX,
            record_type: gns::RecordType::TXT,
            flags: gns::RecordFlags::from_bits_preserve(0),
            data: RP,
        }],
        &mut bytes,
    )?;
    socket.write_all(&bytes[..len]).await?;
    Ok(())
}

async fn next_lookup(
    owner: &mut Driver<'_, '_>,
    provider: &mut Stream,
    label: &[u8],
) -> Result<gns::WireId, Failure> {
    let bytes = owner.during(frame(provider)).await?;
    let lookup = gns::Lookup::decode(&bytes)?;
    assert_eq!(lookup.name(), label);
    Ok(lookup.id())
}

async fn consumed(
    owner: &mut Driver<'_, '_>,
    socket: &mut Stream,
    rid: u32,
) -> Result<(), Failure> {
    let bytes = owner.during(frame(socket)).await?;
    assert!(
        matches!(Response::decode(&bytes)?, Response::Consumed { rid: sent, result: 1, .. } if sent == rid)
    );
    Ok(())
}

#[test]
fn gns_reconnect_resumes_original_before_waiting_same_rid_and_reuses_retired_slots()
-> Result<(), Failure> {
    runtime()?.block_on(async {
        let sockets = Sockets::new()?;
        let ns = namestore::Instance::new();
        let mut gns = gns::Instance::new();
        let limits = Limits {
            clients: 2,
            operations: 2,
            per_client: 1,
            ..Limits::default()
        };
        let mut owner = sockets.server(&ns, &mut gns, limits)?;
        let (old, mut first) = sockets.connect(&mut owner).await?;
        let (_second, mut second) = sockets.connect(&mut owner).await?;
        let (mut provider, _) = owner.during(sockets.gns.accept()).await?;
        consume(&mut first, 9, "original").await?;
        let _original = next_lookup(&mut owner, &mut provider, b"original").await?;
        consume(&mut second, 9, "waiting").await?;
        owner.until(|d| d.server.report().requests == 2).await?;
        drop(provider);

        let (mut provider, _) = owner.during(sockets.gns.accept()).await?;
        let retry = next_lookup(&mut owner, &mut provider, b"original").await?;
        answer(&mut provider, retry).await?;
        consumed(&mut owner, &mut first, 9).await?;
        let waiting = next_lookup(&mut owner, &mut provider, b"waiting").await?;
        answer(&mut provider, waiting).await?;
        consumed(&mut owner, &mut second, 9).await?;

        owner.close(&old)?;
        let (new, mut replacement) = sockets.connect(&mut owner).await?;
        assert_ne!(old, new);
        assert!(matches!(
            owner.close(&old),
            Err(Error::Protocol(Fault::StaleGeneration))
        ));
        consume(&mut replacement, 9, "replacement").await?;
        let live = next_lookup(&mut owner, &mut provider, b"replacement").await?;
        answer(&mut provider, live).await?;
        consumed(&mut owner, &mut replacement, 9).await?;
        assert_eq!(owner.server.report().submitted, 3);
        assert_eq!(owner.server.report().written, 3);
        Ok(())
    })
}

#[test]
fn detached_provider_debt_drains_and_partial_output_keeps_its_original_deadline()
-> Result<(), Failure> {
    runtime()?.block_on(async {
        let sockets = Sockets::new()?;
        let ns = namestore::Instance::new();
        let mut gns = gns::Instance::new();
        let limits = Limits {
            clients: 1,
            operations: 1,
            per_client: 1,
            io_slice_bytes: 1,
            output_lifetime: Duration::from_secs(6),
            ..Limits::default()
        };
        let mut owner = sockets.server(&ns, &mut gns, limits)?;
        let (old, mut first) = sockets.connect(&mut owner).await?;
        let (mut provider, _) = owner.during(sockets.gns.accept()).await?;
        consume(&mut first, 31, "detach").await?;
        let mut header = [0; HEADER_LEN];
        owner.during(provider.read_exact(&mut header[..1])).await?;
        owner.close(&old)?;
        owner.during(provider.read_exact(&mut header[1..])).await?;
        let len = MessageHeader::decode(&header)?.size();
        let mut bytes = vec![0; len];
        bytes[..header.len()].copy_from_slice(&header);
        owner
            .during(provider.read_exact(&mut bytes[header.len()..]))
            .await?;
        let departed = gns::Lookup::decode(&bytes)?;
        assert_eq!(departed.name(), b"detach");
        owner
            .until(|d| {
                d.events.iter().any(
                    |e| matches!(e, Event::ProviderResult { status, .. } if !status.provider_debt),
                )
            })
            .await?;

        let (live, mut replacement) = sockets.connect(&mut owner).await?;
        answer(&mut provider, departed.id()).await?;
        consume(&mut replacement, 31, "live").await?;
        let query = next_lookup(&mut owner, &mut provider, b"live").await?;
        answer(&mut provider, query).await?;

        owner
            .until(|d| {
                d.events
                    .iter()
                    .any(|e| matches!(e, Event::Queued { client, rid: 31 } if *client == live))
            })
            .await?;
        // A positive write halfway through the original lifetime must not renew it.
        tokio::time::pause();
        tokio::time::advance(limits.output_lifetime / 2).await;
        assert_eq!(
            timeout(
                IO_WAIT,
                owner.server.drive(&[], None, |e| owner.events.push(e))
            )
            .await??,
            Progress::Activity,
        );
        tokio::time::advance(limits.output_lifetime / 2).await;
        owner
            .until(|d| {
                d.events.iter().any(|e| {
                    matches!(e,
            Event::Closed { client, cause: CloseCause::Deadline } if *client == live)
                })
            })
            .await?;
        assert!(owner.events.iter().any(|event| matches!(event,
            Event::OutputRetired { client, rid: 31, exposure: Exposure::Partial { bytes: 1 }, .. }
                if *client == live)));
        assert_eq!(owner.server.report().dropped_outputs, 1);
        assert_eq!(owner.server.report().written, 0);
        assert_eq!(owner.server.report().submitted, 2);
        Ok(())
    })
}

async fn send_ns(socket: &mut Stream, response: wire::Response<'_>) -> Result<(), Failure> {
    let mut bytes = Zeroizing::new(vec![0; response.encoded_len()?]);
    let len = response.encode(&mut bytes)?;
    socket.write_all(&bytes[..len]).await?;
    Ok(())
}

fn test_key() -> [u8; KEY_LEN] {
    let mut key = [19; KEY_LEN];
    key[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
    key
}

#[test]
fn large_and_cached_requests_share_one_live_receive_cursor() -> Result<(), Failure> {
    runtime()?.block_on(async {
        let sockets = Sockets::new()?;
        let ns = namestore::Instance::new();
        let mut gns = gns::Instance::new();
        let mut owner = sockets.server(&ns, &mut gns, Limits::default())?;
        let (mut store, _) = owner.during(sockets.namestore.accept()).await?;
        let (_, mut app) = sockets.connect(&mut owner).await?;
        let key = test_key();
        let large = vec![0x42; 8 * 1024];
        for (rid, value) in [(0, large.as_slice()), (1, b"small\0")] {
            let id = Identifier::new([(rid + 1) as u8; 32]);
            let request = Request::StoreAttribute {
                rid,
                expiration: RelativeTime::FOREVER,
                key: SecretKeyView::new(&key)?,
                attribute: Attribute::new(
                    id,
                    Identifier::ZERO,
                    AttributeType::STRING,
                    Name::new(b"receive")?,
                    Sensitive::new(value),
                ),
            };
            owner.during(send(&mut app, request)).await?;
            let bytes = owner.during(frame(&mut store)).await?;
            let wire::Request::Store { rid: store_rid, zone, sets, .. } =
                wire::Request::decode(&bytes)?
            else {
                return Err(Fault::Malformed.into());
            };
            assert_eq!(zone.expose_serialized(), &key);
            assert_eq!(sets.count(), 1);
            let set = sets.iter().next().ok_or(Fault::Malformed)??;
            let record = set.records.records().iter().next().ok_or(Fault::Malformed)??;
            let attribute = Attribute::decode(record.data)?;
            assert_eq!(attribute.id, id);
            assert_eq!(attribute.value.expose(), value);
            send_ns(&mut store, wire::Response::Generic { rid: store_rid, code: 0 }).await?;
            let reply = owner.during(frame(&mut app)).await?;
            assert!(matches!(Response::decode(&reply)?, Response::Success { rid: sent, result: 1 } if sent == rid));
        }
        assert_eq!(owner.server.report().requests, 2);
        Ok(())
    })
}

#[test]
fn namestore_result_releases_waiting_writer_before_the_original_client_reply() -> Result<(), Failure>
{
    runtime()?.block_on(async {
        let sockets = Sockets::new()?;
        let ns = namestore::Instance::new();
        let mut gns = gns::Instance::new();
        let limits = Limits {
            clients: 2,
            operations: 2,
            per_client: 1,
            io_slice_bytes: 1,
            ..Limits::default()
        };
        let mut owner = sockets.server(&ns, &mut gns, limits)?;
        let (mut store, _) = owner.during(sockets.namestore.accept()).await?;
        let (_, mut first) = sockets.connect(&mut owner).await?;
        let (_, mut second) = sockets.connect(&mut owner).await?;

        let key = test_key();
        let app_rid = 73;
        let request = |id| -> Result<_, Fault> {
            Ok(Request::StoreAttribute {
                rid: app_rid,
                expiration: RelativeTime::FOREVER,
                key: SecretKeyView::new(&key)?,
                attribute: Attribute::new(
                    Identifier::new([id; 32]),
                    Identifier::ZERO,
                    AttributeType::STRING,
                    Name::new(b"writer")?,
                    Sensitive::new(b"fixture\0"),
                ),
            })
        };
        send(&mut first, request(1)?).await?;
        let bytes = owner.during(frame(&mut store)).await?;
        let wire::Request::Store { rid: first_rid, .. } = wire::Request::decode(&bytes)? else {
            return Err(Fault::Malformed.into());
        };
        send(&mut second, request(2)?).await?;
        owner.until(|d| d.server.report().requests == 2).await?;
        assert_eq!(owner.server.report().submitted, 1);

        send_ns(&mut store, wire::Response::Generic { rid: first_rid, code: 0 }).await?;
        owner.until(|d| d.server.report().submitted == 2).await?;
        assert_eq!(owner.server.report().written, 0);
        let bytes = owner.during(frame(&mut store)).await?;
        let wire::Request::Store { rid: second_rid, .. } = wire::Request::decode(&bytes)? else {
            return Err(Fault::Malformed.into());
        };
        assert_ne!(first_rid, second_rid);
        send_ns(&mut store, wire::Response::Generic { rid: second_rid, code: 0 }).await?;
        for app in [&mut first, &mut second] {
            let bytes = owner.during(frame(app)).await?;
            assert!(matches!(Response::decode(&bytes)?, Response::Success { rid, result: 1 } if rid == app_rid));
        }
        Ok(())
    })
}

async fn attribute_row(
    socket: &mut Stream,
    key: SecretKeyView<'_>,
    rid: u32,
    id: Identifier,
) -> Result<(), Failure> {
    let mut label = [0; IDENTIFIER_LABEL_BYTES];
    let len = identifier_label(id, &mut label)?;
    let attribute = Attribute::new(
        id,
        Identifier::ZERO,
        AttributeType::STRING,
        Name::new(b"test")?,
        Sensitive::new(b"fixture\0"),
    );
    let mut value = [0; 128];
    let size = attribute.encode(&mut value)?;
    let mut record_bytes = [0; 256];
    let size = gnunet_gnsrecord::serialize(
        &[gns::RecordData {
            expiration_time: u64::MAX,
            record_type: gns::RecordType::RECLAIM_ATTRIBUTE,
            flags: gns::RecordFlags::PRIVATE,
            data: &value[..size],
        }],
        &mut record_bytes,
    )?;
    send_ns(
        socket,
        wire::Response::Records {
            rid,
            zone: key,
            label: wire::CString::new(&label[..len])?,
            expires: AbsoluteTime::NEVER,
            records: wire::Records::new(&record_bytes[..size], 1)?,
        },
    )
    .await
}

async fn attribute(
    owner: &mut Driver<'_, '_>,
    socket: &mut Stream,
    rid: u32,
    id: Identifier,
) -> Result<(), Failure> {
    let bytes = owner.during(frame(socket)).await?;
    assert!(matches!(Response::decode(&bytes)?,
        Response::Attribute { rid: received, attribute: Some(value), .. }
        if received == rid && value.id == id));
    Ok(())
}

#[test]
fn soft_shutdown_wakes_idle_peers_and_keeps_next_and_stop_on_original_iterator()
-> Result<(), Failure> {
    runtime()?.block_on(async {
        let sockets = Sockets::new()?;
        let ns = namestore::Instance::new();
        let mut gns = gns::Instance::new();
        let mut owner = sockets.server(&ns, &mut gns, Limits::default())?;
        let (_general, _) = owner.during(sockets.namestore.accept()).await?;
        let (idle, _idle_socket) = sockets.connect(&mut owner).await?;
        let (client, mut app) = sockets.connect(&mut owner).await?;

        let key = test_key();
        let key = SecretKeyView::new(&key)?;
        let kind = Iteration::Attributes;
        let rid = 41;
        send(&mut app, Request::IterateStart { kind, rid, key, reserved: 0 }).await?;
        let (mut scan, _) = owner.during(sockets.namestore.accept()).await?;
        let start = owner.during(frame(&mut scan)).await?;
        let wire::Request::IterateStart { rid: scan_rid, .. } = wire::Request::decode(&start)? else {
            return Err(Fault::Malformed.into());
        };
        let one = Identifier::new([1; 32]);
        let two = Identifier::new([2; 32]);
        for id in [one, two] {
            attribute_row(&mut scan, key, scan_rid, id).await?;
            let next = owner.during(frame(&mut scan)).await?;
            assert!(matches!(wire::Request::decode(&next)?, wire::Request::IterateNext {rid, limit: 1} if rid == scan_rid));
        }
        send_ns(&mut scan, wire::Response::End { rid: scan_rid }).await?;
        attribute(&mut owner, &mut app, rid, one).await?;

        owner.server.request_shutdown(ShutdownMode::Soft);
        owner.until(|d| d.events.iter().any(|e| matches!(e,
            Event::Closed { client, cause: CloseCause::Shutdown } if *client == idle))).await?;
        send(&mut app, Request::IterateNext { kind, rid }).await?;
        attribute(&mut owner, &mut app, rid, two).await?;
        send(&mut app, Request::IterateStop { kind, rid }).await?;
        assert_eq!(
            timeout(IO_WAIT, async {
                loop {
                    let step = owner.server.drive(&[], None, |e| owner.events.push(e)).await?;
                    if step == Progress::Stopped {
                        break Ok::<_, Error>(step);
                    }
                }
            }).await??,
            Progress::Stopped,
        );
        assert!(owner.events.iter().any(|e| matches!(e, Event::Closed { client: done, cause: CloseCause::Shutdown } if *done == client)));
        assert_eq!(owner.server.report().written, 2);
        Ok(())
    })
}
