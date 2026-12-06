//! Actual Rust native service + official IPC + durable Rust storage.
//! These local peers are not unmodified-C interoperability acceptance.
#![cfg(any(unix, windows))]
use gnunet_client::datastore::{self as pure, Request, Response};
use gnunet_client_host::{ConnectError, EndpointSource};
use gnunet_config::Configuration;
use gnunet_datastore::{
    Config, STATUS_BUFFER_BYTES,
    backend::{Backend, Lifecycle},
};
use gnunet_datastore_host::{
    Client, Limits as ClientLimits, Step, Taken,
    backend::{Limits as StoreLimits, Store},
    server::{Limits as ServerLimits, Progress, Server, UnixAccess},
};
use gnunet_service_runtime::{
    BoundListeners, LocalListenerAccess,
    clock::SystemClock,
    service::{Listener, ServiceOptions, ShutdownMode},
};
use gnunet_types::{Duration as Timeout, Error as ProtocolError};
use gnunet_wire::official::{
    AbsoluteTime,
    datastore::{DATA_LEN, Data, Status},
};
use std::{
    fs,
    future::{Future, poll_fn},
    io,
    path::{Path, PathBuf},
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
    time::{Instant, timeout},
};
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const WAIT: Duration = Duration::from_secs(3);

struct Directory(PathBuf);
impl Directory {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "gds-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        gnunet_native::filesystem::Directory::open(&std::env::temp_dir())?
            .create_private_directory(path.file_name().ok_or(io::ErrorKind::InvalidInput)?)?;
        Ok(Self(path))
    }
    fn config(&self) -> TestResult<Configuration> {
        let mut config = Configuration::default();
        config.set_value(
            b"datastore",
            b"UNIXPATH",
            Some(gnunet_native::os_bytes::encode(self.0.join("service.sock").as_os_str()).as_ref()),
        )?;
        config.set_number(b"datastore", b"PORT", 0)?;
        Ok(config)
    }
    fn socket(&self) -> PathBuf {
        self.0.join("service.sock")
    }
    fn store(&self) -> PathBuf {
        self.0.join("storage")
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}
fn runtime() -> io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}
async fn server<B>(store: B) -> TestResult<Server>
where
    B: Backend + Send + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    Ok(Server::new(
        store,
        Config {
            quota_bytes: 1024 * 1024,
            ..Config::default()
        },
        ServerLimits {
            clients: 4,
            reservations: 8,
            worker_queue: 2,
            io_slice_bytes: 7,
            maintenance_interval: Duration::from_secs(3600),
        },
        ServiceOptions::default(),
        UnixAccess {
            match_uid: true,
            match_gid: false,
        },
        Arc::new(SystemClock),
    )
    .await?)
}
fn client<'id, 'slots>(
    instance: &'id mut pure::Instance,
    slots: &'slots mut [pure::OwnedSlot],
    reservations: &'slots mut [pure::ReservationSlot],
    socket: &Path,
) -> TestResult<Client<'id, 'slots>> {
    let core = pure::OwnedClient::new(
        instance,
        slots,
        reservations,
        pure::Limits {
            max_pending: 1,
            max_frame_bytes: 512,
            ..pure::Limits::default()
        },
    )?;
    Ok(Client::new(
        core,
        EndpointSource::unix(socket.to_owned()),
        ClientLimits {
            frame_bytes: 512,
            reply_frames: 1,
            reply_bytes: 512,
            io_slice_bytes: 5,
        },
    )?)
}
async fn exchange<'id>(
    client: &mut Client<'id, '_>,
    server: &mut Server,
    listeners: &[Listener<'_>],
    request: Request<'_>,
    reservation: Option<pure::Reservation<'id>>,
) -> TestResult<Taken<'id>> {
    let operation = client.submit(request, reservation, Timeout(3_000_000))?;
    let until = Instant::now() + WAIT;
    loop {
        match client.take(operation) {
            Ok(answer) => return Ok(answer),
            Err(ConnectError::Protocol(ProtocolError::NotReady)) => {}
            Err(error) => return Err(error.into()),
        }
        // Both owners are polled once, even if the other is immediately ready.
        // The unfinished wait is dropped; all retained IO/jobs stay in its owner.
        let (service, native) = {
            let mut service = pin!(server.drive(listeners, Some(until), |_| {}));
            let mut native = pin!(client.drive(Some(until)));
            poll_fn(|cx| {
                let service = service.as_mut().poll(cx);
                let native = native.as_mut().poll(cx);
                if service.is_pending() && native.is_pending() {
                    return Poll::Pending;
                }
                Poll::Ready((
                    match service {
                        Poll::Ready(v) => Some(v),
                        Poll::Pending => None,
                    },
                    match native {
                        Poll::Ready(v) => Some(v),
                        Poll::Pending => None,
                    },
                ))
            })
            .await
        };
        if matches!(service, Some(Progress::Stopped | Progress::WaitDeadline)) {
            return Err(ProtocolError::Timeout.into());
        }
        if let Some(native) = native {
            match native? {
                Step::WaitDeadline => return Err(ProtocolError::Timeout.into()),
                Step::Unavailable(error) => return Err(error.into()),
                Step::ConnectRetry { error, .. } => return Err(error.into()),
                Step::Lost { .. } | Step::Closed => {
                    return Err(io::Error::other(
                        "original DATASTORE connection ended before response",
                    )
                    .into());
                }
                _ => {}
            }
        }
    }
}
fn status(answer: &Taken<'_>) -> TestResult<i32> {
    match answer.response()? {
        Some(Response::Status(status)) => Ok(status.code),
        _ => Err(io::Error::other("expected actual STATUS").into()),
    }
}
fn data<'a>(answer: &'a Taken<'_>) -> TestResult<Data<'a>> {
    match answer.response()? {
        Some(Response::Data(value)) => Ok(value),
        _ => Err(io::Error::other("expected actual DATA").into()),
    }
}
fn put<'a>(key: &'a [u8; 64], value: &'a [u8], reservation: u32) -> Data<'a> {
    Data {
        reservation,
        kind: 42,
        priority: 3,
        anonymity: 1,
        replication: 2,
        uid: 0,
        expiration: AbsoluteTime::NEVER,
        key,
        value,
    }
}
async fn stopped(server: &mut Server, dropped: bool) -> TestResult {
    server.request_shutdown(ShutdownMode::Immediate);
    let report = timeout(WAIT, server.shutdown(|_| {})).await?;
    assert!(report.worker_quiesced);
    assert_eq!(report.dropped_on_shutdown, dropped);
    if let Some(error) = report.failure {
        return Err(error.into());
    }
    Ok(())
}

#[test]
fn actual_client_roundtrip_selection_and_worker_joined_restart() -> TestResult {
    roundtrip_with(|path| Ok(Store::open(path, StoreLimits::default())?))
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_client_roundtrip_selection_and_worker_joined_restart() -> TestResult {
    use gnunet_datastore_host::backend::{RowLimits, sqlite::Sqlite};
    roundtrip_with(|path| Ok(Sqlite::open(path, RowLimits::default())?))
}

fn roundtrip_with<B>(open: impl Fn(&Path) -> TestResult<B>) -> TestResult
where
    B: Backend + Send + 'static,
    B::Error: std::error::Error + Send + Sync + 'static,
{
    let directory = Directory::new()?;
    let config = directory.config()?;
    let key = [0x97; 64]; // Arbitrary DATASTORE keys need not hash their values.
    let body = b"\0native durable value\xff";
    // A DATA frame can have exactly the length of the STATUS scratch buffer.
    let other = &[0x5a; STATUS_BUFFER_BYTES - DATA_LEN];
    runtime()?.block_on(async {
        let bound =
            BoundListeners::bind_configured(&config, b"datastore", LocalListenerAccess::Owner)
                .await?;
        let listeners = bound.listeners();
        let mut service = server(open(&directory.store())?).await?;
        let original_uid = {
            let mut instance = pure::Instance::new();
            let mut slots = [pure::OwnedSlot::new()];
            let mut reservations = [pure::ReservationSlot::default(); 1];
            let mut native = client(
                &mut instance,
                &mut slots,
                &mut reservations,
                &directory.socket(),
            )?;
            let reserve = exchange(
                &mut native,
                &mut service,
                &listeners,
                Request::Reserve {
                    amount: body.len() as u64 + 10,
                    entries: 2,
                },
                None,
            )
            .await?;
            let authority = reserve
                .completion
                .reservation
                .ok_or("positive RESERVE authority missing")?;
            assert_eq!(status(&reserve)?, i32::try_from(authority.value())?);
            assert_eq!(
                status(
                    &exchange(
                        &mut native,
                        &mut service,
                        &listeners,
                        Request::Put(put(&key, body, authority.value())),
                        Some(authority)
                    )
                    .await?
                )?,
                1
            );
            assert_eq!(
                status(
                    &exchange(
                        &mut native,
                        &mut service,
                        &listeners,
                        Request::Release {
                            reservation: authority.value()
                        },
                        Some(authority)
                    )
                    .await?
                )?,
                1
            );
            let duplicate = Data {
                kind: 999,
                anonymity: 0,
                priority: 5,
                replication: 4,
                ..put(&key, body, 0)
            };
            assert_eq!(
                status(
                    &exchange(
                        &mut native,
                        &mut service,
                        &listeners,
                        Request::Put(duplicate),
                        None
                    )
                    .await?
                )?,
                1
            );
            let answer = exchange(
                &mut native,
                &mut service,
                &listeners,
                Request::Get {
                    key: Some(&key),
                    kind: 42,
                    next_uid: 0,
                    random: false,
                },
                None,
            )
            .await?;
            let first = data(&answer)?;
            let uid = first.uid;
            assert_ne!(uid, 0);
            assert_eq!(
                (
                    first.value,
                    first.priority,
                    first.anonymity,
                    first.replication
                ),
                (body.as_slice(), 8, 1, 6)
            );
            assert!(matches!(
                exchange(
                    &mut native,
                    &mut service,
                    &listeners,
                    Request::ZeroAnonymity {
                        kind: 42,
                        next_uid: 0
                    },
                    None
                )
                .await?
                .response()?,
                Some(Response::End)
            ));
            let second = Data {
                anonymity: 0,
                replication: 0,
                ..put(&key, other, 0)
            };
            assert_eq!(
                status(
                    &exchange(
                        &mut native,
                        &mut service,
                        &listeners,
                        Request::Put(second),
                        None
                    )
                    .await?
                )?,
                1
            );
            let answer = exchange(
                &mut native,
                &mut service,
                &listeners,
                Request::ZeroAnonymity {
                    kind: 42,
                    next_uid: 0,
                },
                None,
            )
            .await?;
            assert_eq!(data(&answer)?.value, other);
            assert!(data(&answer)?.uid > uid);
            let answer = exchange(
                &mut native,
                &mut service,
                &listeners,
                Request::Replication,
                None,
            )
            .await?;
            assert_eq!((data(&answer)?.uid, data(&answer)?.replication), (uid, 6));
            assert_eq!(
                status(
                    &exchange(
                        &mut native,
                        &mut service,
                        &listeners,
                        Request::Remove {
                            key: &key,
                            value: other
                        },
                        None
                    )
                    .await?
                )?,
                1
            );
            let missing = exchange(
                &mut native,
                &mut service,
                &listeners,
                Request::Remove {
                    key: &key,
                    value: other,
                },
                None,
            )
            .await?;
            assert!(matches!(
                missing.response()?,
                Some(Response::Status(Status { code: 0, message: Some(message), .. }))
                    if message == b"Content not found\0"
            ));
            let answer = exchange(
                &mut native,
                &mut service,
                &listeners,
                Request::Get {
                    key: None,
                    kind: 0,
                    next_uid: uid,
                    random: false,
                },
                None,
            )
            .await?;
            assert_eq!(data(&answer)?.uid, uid);
            assert!(matches!(
                exchange(
                    &mut native,
                    &mut service,
                    &listeners,
                    Request::Get {
                        key: Some(&key),
                        kind: 0,
                        next_uid: uid + 1,
                        random: false
                    },
                    None
                )
                .await?
                .response()?,
                Some(Response::End)
            ));
            native.close()?;
            uid
        };
        stopped(&mut service, false).await?;
        assert_eq!(service.report().accepted, 1);
        drop(service);
        drop(listeners);
        drop(bound);

        // A fresh worker and socket reopen storage after the old worker
        // actually joined. Returned UID and replication decrement survive.
        let bound =
            BoundListeners::bind_configured(&config, b"datastore", LocalListenerAccess::Owner)
                .await?;
        let listeners = bound.listeners();
        let mut service = server(open(&directory.store())?).await?;
        let mut instance = pure::Instance::new();
        let mut slots = [pure::OwnedSlot::new()];
        let mut reservations = [];
        let mut native = client(
            &mut instance,
            &mut slots,
            &mut reservations,
            &directory.socket(),
        )?;
        let answer = exchange(
            &mut native,
            &mut service,
            &listeners,
            Request::Get {
                key: Some(&key),
                kind: 42,
                next_uid: 0,
                random: false,
            },
            None,
        )
        .await?;
        let persisted = data(&answer)?;
        assert_eq!(
            (persisted.uid, persisted.value, persisted.replication),
            (original_uid, body.as_slice(), 5)
        );
        native.close()?;
        stopped(&mut service, false).await?;
        Ok(())
    })
}

// Retain one original raw IO future while driving the actual service. This
// avoids a spawned test server that could outlive its fixture on failure.
async fn with_server<T>(
    server: &mut Server,
    listeners: &[Listener<'_>],
    io: impl Future<Output = io::Result<T>>,
) -> TestResult<T> {
    enum Step<T> {
        Io(Result<io::Result<T>, tokio::time::error::Elapsed>),
        Server(Progress),
    }
    let mut io = pin!(timeout(WAIT, io));
    loop {
        let mut service = pin!(server.drive(listeners, None, |_| {}));
        match poll_fn(|cx| {
            if let Poll::Ready(value) = io.as_mut().poll(cx) {
                return Poll::Ready(Step::Io(value));
            }
            service.as_mut().poll(cx).map(Step::Server)
        })
        .await
        {
            Step::Io(value) => return Ok(value??),
            Step::Server(Progress::Stopped | Progress::WaitDeadline) => {
                return Err(io::Error::other("service stopped during original IO").into());
            }
            Step::Server(_) => {}
        }
    }
}
fn frame(request: Request<'_>) -> Result<Vec<u8>, ProtocolError> {
    let mut frame = vec![0; request.encoded_len()?];
    request.encode(&mut frame)?;
    Ok(frame)
}
async fn read_frame(socket: &mut gnunet_service_runtime::local::Stream) -> io::Result<Vec<u8>> {
    let mut header = [0; 4];
    socket.read_exact(&mut header).await?;
    let length = usize::from(u16::from_be_bytes([header[0], header[1]]));
    if length < 4 {
        return Err(io::Error::other("invalid service frame length"));
    }
    let mut frame = vec![0; length];
    frame[..4].copy_from_slice(&header);
    socket.read_exact(&mut frame[4..]).await?;
    Ok(frame)
}

#[test]
fn soft_shutdown_retires_idle_clients_and_drains_ready_output() -> TestResult {
    use gnunet_service_runtime::local::Stream;

    let directory = Directory::new()?;
    let config = directory.config()?;
    runtime()?.block_on(async {
        let bound =
            BoundListeners::bind_configured(&config, b"datastore", LocalListenerAccess::Owner)
                .await?;
        let listeners = bound.listeners();
        let mut service = server(Store::open(directory.store(), StoreLimits::default())?).await?;
        let mut idle = Stream::connect(directory.socket()).await?;
        let input = frame(Request::Get {
            key: None,
            kind: 0,
            next_uid: 0,
            random: false,
        })?;
        let response = with_server(&mut service, &listeners, async {
            idle.write_all(&input).await?;
            read_frame(&mut idle).await
        })
        .await?;
        assert!(matches!(Response::decode(&response)?, Response::End));
        let already_written = response.len() as u64;

        let mut active = Stream::connect(directory.socket()).await?;
        active
            .write_all(&frame(Request::Reserve {
                amount: 7,
                entries: 0,
            })?)
            .await?;
        let deadline = Instant::now() + WAIT;
        while service.report().replies < 2 {
            let progress = service.drive(&listeners, Some(deadline), |_| {}).await;
            assert!(matches!(progress, Progress::Activity | Progress::Accepted));
        }
        assert_eq!(service.report().written_bytes, already_written);
        service.request_shutdown(ShutdownMode::Soft);
        let report = timeout(WAIT, service.shutdown(|_| {})).await?;
        // Shutdown completes after writing the reply, independently of when
        // the client reactor delivers readability for those buffered bytes.
        let response = timeout(WAIT, read_frame(&mut active)).await??;
        assert!(
            matches!(Response::decode(&response)?, Response::Status(status) if status.code > 0)
        );
        assert_eq!(
            report.written_bytes,
            already_written + response.len() as u64
        );
        assert!(report.worker_quiesced);
        assert!(report.failure.is_none());
        assert_eq!(report.accepted, 2);
        assert_eq!(report.closed, 2);
        assert_eq!(timeout(WAIT, idle.read(&mut [0])).await??, 0);
        assert_eq!(timeout(WAIT, active.read(&mut [0])).await??, 0);
        Ok(())
    })
}

#[test]
fn disconnected_client_settles_before_replacement_can_reserve() -> TestResult {
    use gnunet_service_runtime::local::Stream;

    async fn request(
        server: &mut Server,
        listeners: &[Listener<'_>],
        socket: &mut Stream,
        request: Request<'_>,
    ) -> TestResult<i32> {
        let input = frame(request)?;
        let bytes = with_server(server, listeners, async {
            socket.write_all(&input).await?;
            read_frame(socket).await
        })
        .await?;
        let Response::Status(status) = Response::decode(&bytes)? else {
            return Err("expected a DATASTORE status".into());
        };
        Ok(status.code)
    }

    const QUOTA: u64 = 4096;
    let directory = Directory::new()?;
    let config = directory.config()?;
    runtime()?.block_on(async {
        let bound =
            BoundListeners::bind_configured(&config, b"datastore", LocalListenerAccess::Owner)
                .await?;
        let listeners = bound.listeners();
        let mut service = Server::new(
            Store::open(directory.store(), StoreLimits::default())?,
            Config {
                quota_bytes: QUOTA,
                ..Config::default()
            },
            ServerLimits {
                clients: 1,
                reservations: 2,
                worker_queue: 1,
                maintenance_interval: Duration::from_secs(3600),
                ..ServerLimits::default()
            },
            ServiceOptions::default(),
            UnixAccess {
                match_uid: true,
                match_gid: false,
            },
            Arc::new(SystemClock),
        )
        .await?;
        let mut original = Stream::connect(directory.socket()).await?;
        let reserve_half = Request::Reserve {
            amount: QUOTA / 2,
            entries: 0,
        };
        let old_rid =
            u32::try_from(request(&mut service, &listeners, &mut original, reserve_half).await?)?;
        assert_ne!(old_rid, 0);

        original.write_all(&frame(reserve_half)?).await?;
        let until = Instant::now() + WAIT;
        while service.report().requests == 1 {
            assert_eq!(
                service.drive(&listeners, Some(until), |_| {}).await,
                Progress::Activity
            );
        }
        assert_eq!(service.report().replies, 1);
        drop(original);

        let mut replacement = Stream::connect(directory.socket()).await?;
        assert_eq!(
            request(
                &mut service,
                &listeners,
                &mut replacement,
                Request::Release {
                    reservation: old_rid
                },
            )
            .await?,
            -1
        );
        let new_rid = request(
            &mut service,
            &listeners,
            &mut replacement,
            Request::Reserve {
                amount: QUOTA,
                entries: 0,
            },
        )
        .await?;
        assert!(u32::try_from(new_rid)? > old_rid);
        assert_eq!(service.report().accepted, 2);
        assert_eq!(service.report().closed, 1);
        stopped(&mut service, false).await
    })
}

#[test]
fn same_mq_drop_has_no_ack_and_clears_only_at_actual_shutdown() -> TestResult {
    let directory = Directory::new()?;
    let config = directory.config()?;
    let key = [0x6b; 64];
    let body = b"DROP is deferred until service shutdown";
    runtime()?.block_on(async {
        let bound =
            BoundListeners::bind_configured(&config, b"datastore", LocalListenerAccess::Owner)
                .await?;
        let listeners = bound.listeners();
        let mut service = server(Store::open(directory.store(), StoreLimits::default())?).await?;
        let mut socket = with_server(
            &mut service,
            &listeners,
            gnunet_service_runtime::local::Stream::connect(directory.socket()),
        )
        .await?;
        let input = frame(Request::Put(put(&key, body, 0)))?;
        let answer = with_server(&mut service, &listeners, async {
            socket.write_all(&input).await?;
            read_frame(&mut socket).await
        })
        .await?;
        assert!(matches!(Response::decode(&answer)?, Response::Status(status) if status.code == 1));
        let mut pipeline = frame(Request::Drop)?;
        pipeline.extend_from_slice(&frame(Request::Get {
            key: Some(&key),
            kind: 42,
            next_uid: 0,
            random: false,
        })?);
        let answer = with_server(&mut service, &listeners, async {
            socket.write_all(&pipeline).await?;
            read_frame(&mut socket).await
        })
        .await?;
        // If DROP emitted an ACK this would be STATUS, and if it immediately
        // removed records this would be END. Only the subsequent GET emits DATA.
        assert!(matches!(Response::decode(&answer)?, Response::Data(value) if value.value == body));
        assert!(!service.report().dropped_on_shutdown);
        stopped(&mut service, true).await?;
        assert_eq!(service.report().requests, 3);
        assert_eq!(service.report().replies, 2);
        drop(service);
        drop(socket);
        let store = Store::open(directory.store(), StoreLimits::default())?;
        assert_eq!(store.usage().entries, 0);
        assert_eq!(store.usage().value_bytes, 0);
        Ok(())
    })
}
