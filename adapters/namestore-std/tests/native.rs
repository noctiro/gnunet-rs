//! Private local IPC, original worker and restart with public structural fixtures.
#![cfg(any(unix, windows))]
#![forbid(unsafe_code)]
use gnunet_namestore::{Code, Filter, SecretKeyView};
use gnunet_namestore_host::{
    database,
    server::{Client, CloseCause, Event, Limits, Ports, Progress, Server},
    worker::Worker,
};
use gnunet_native::filesystem::Directory;
use gnunet_service_runtime::local::{Listener as LocalListener, Stream};
use gnunet_service_runtime::{
    clock::SystemClock,
    credentials::UnixAccess,
    service::{Listener, ServiceOptions, ShutdownMode},
};
use gnunet_wire::official::{
    identity::KeyType,
    namestore::{self as wire, CString, Records, Request, Response, StoreSet},
};
#[cfg(windows)]
use socket2::{Domain, SockAddr, Socket, Type};
use std::{
    error::Error,
    future::{Future, poll_fn},
    path::{Path, PathBuf},
    sync::Arc,
    task::Poll,
    time::Duration,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;
type Failure = Box<dyn Error>;
struct Temporary(PathBuf);
impl Temporary {
    fn new() -> std::io::Result<Self> {
        let mut nonce = [0; 16];
        gnunet_native::entropy::fill(&mut nonce)?;
        let parent = std::env::temp_dir();
        let name = format!("gn-ns-{:032x}", u128::from_be_bytes(nonce));
        Directory::open(&parent)?.create_private_directory(std::ffi::OsStr::new(&name))?;
        Ok(Self(parent.join(name)))
    }
}
impl Drop for Temporary {
    fn drop(&mut self) {
        let _cleanup = std::fs::remove_dir_all(&self.0);
    }
}
fn listen(path: &Path) -> std::io::Result<LocalListener> {
    #[cfg(unix)]
    {
        LocalListener::bind(path)
    }
    #[cfg(windows)]
    {
        let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
        socket.bind(&SockAddr::unix(path)?)?;
        socket.listen(16)?;
        LocalListener::from_bound_socket(socket)
    }
}
fn options(directory: PathBuf) -> Result<database::Options, Failure> {
    let limits = gnunet_namestore::Limits {
        rows: 8,
        zones: 2,
        image_bytes: 4096,
        retained_bytes: 262144,
        records_per_set: 8,
        record_bytes: 128,
        batch: 4,
        ..gnunet_namestore::Limits::default()
    };
    Ok(database::Options::new(directory, limits, 4096)?)
}
fn ports() -> Ports {
    Ports {
        options: ServiceOptions::default(),
        unix: UnixAccess {
            match_uid: cfg!(unix),
            match_gid: false,
        },
        clock: Arc::new(SystemClock),
    }
}
async fn drive_alongside<T>(
    server: &mut Server<'_>,
    listeners: &[Listener<'_>],
    future: impl Future<Output = Result<T, Failure>>,
    mut observe: impl FnMut(Event),
) -> Result<T, Failure> {
    let mut future = std::pin::pin!(future);
    poll_fn(|cx| {
        if let Poll::Ready(done) = future.as_mut().poll(cx) {
            return Poll::Ready(done);
        }
        match server.poll(cx, listeners, None, &mut observe) {
            Poll::Ready(Err(e)) => Poll::Ready(Err(e.into())),
            Poll::Ready(Ok(Progress::Activity)) => {
                cx.waker().wake_by_ref();
                Poll::Pending
            }
            Poll::Ready(Ok(_)) => Poll::Ready(Err("unexpected service stop".into())),
            Poll::Pending => Poll::Pending,
        }
    })
    .await
}
async fn send(s: &mut Stream, r: Request<'_>) -> Result<(), Failure> {
    let mut b = Zeroizing::new(vec![0; r.encoded_len()?]);
    r.encode(&mut b)?;
    s.write_all(&b).await?;
    Ok(())
}
async fn frame(s: &mut Stream) -> Result<Zeroizing<Vec<u8>>, Failure> {
    let mut h = [0; 4];
    s.read_exact(&mut h).await?;
    let length = usize::from(u16::from_be_bytes([h[0], h[1]]));
    if !(4..=512).contains(&length) {
        return Err("unexpected bounded model frame".into());
    }
    let mut b = Zeroizing::new(vec![0; length]);
    b[..4].copy_from_slice(&h);
    s.read_exact(&mut b[4..]).await?;
    Ok(b)
}
fn code(bytes: &[u8], rid: u32, expected: u32) -> Result<(), Failure> {
    assert!(
        matches!(Response::decode(bytes)?,Response::Generic{rid:r,code:c}if r==rid&&c==expected)
    );
    Ok(())
}
fn record(bytes: &[u8], label: &[u8], last: u8) -> Result<(), Failure> {
    let Response::Records {
        label: l, records, ..
    } = Response::decode(bytes)?
    else {
        return Err("expected actual record".into());
    };
    assert_eq!(l.bytes(), label);
    assert_eq!(records.count(), 1);
    let one = records.records().iter().next().ok_or("missing record")??;
    assert_eq!(one.data, &[192, 0, 2, last]);
    Ok(())
}
async fn store(
    s: &mut Stream,
    rid: u32,
    key: SecretKeyView<'_>,
    sets: &[StoreSet<'_>],
    atomic: bool,
) -> Result<(), Failure> {
    let mut body = Zeroizing::new(vec![0; wire::encoded_sets_len(sets)?]);
    wire::encode_sets(sets, &mut body)?;
    send(
        s,
        Request::Store {
            rid,
            zone: key,
            single_tx: u16::from(atomic),
            reserved: 0,
            sets: wire::RecordSets::new(&body, u16::try_from(sets.len())?)?,
        },
    )
    .await
}
fn authority_fixture(address: u8) -> (Zeroizing<[u8; 36]>, Zeroizing<[u8; 32]>) {
    // Published structural mock. This is never generated or used for key math.
    let mut mock = Zeroizing::new([0x42; 36]);
    mock[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
    let mut raw = Zeroizing::new([0; 32]);
    raw[..8].copy_from_slice(&u64::MAX.to_be_bytes());
    raw[8..10].copy_from_slice(&4u16.to_be_bytes());
    raw[12..16].copy_from_slice(&1u32.to_be_bytes());
    raw[16..20].copy_from_slice(&[192, 0, 2, address]);
    (mock, raw)
}

async fn actor(path: PathBuf, final_hint: Option<&[u8]>) -> Result<(), Failure> {
    let (mock, raw) = authority_fixture(1);
    let key = SecretKeyView::new(&*mock)?;
    let first = Records::new(&*raw, 1)?;
    let mut raw2 = Zeroizing::new(*raw);
    raw2[19] = 2;
    let second = Records::new(&*raw2, 1)?;
    let mut monitor = Stream::connect(&path).await?;
    send(
        &mut monitor,
        Request::MonitorStart {
            zone: Some(key),
            iterate_first: 0,
            filter: 0,
        },
    )
    .await?;
    assert!(matches!(
        Response::decode(&frame(&mut monitor).await?)?,
        Response::MonitorSync
    ));
    let mut rpc = Stream::connect(&path).await?;
    let sets = [
        StoreSet {
            label: CString::new(b"alpha")?,
            records: first,
            reserved: 0,
        },
        StoreSet {
            label: CString::new(b"beta")?,
            records: first,
            reserved: 0,
        },
    ];
    store(&mut rpc, 1, key, &sets, true).await?;
    record(&frame(&mut monitor).await?, b"alpha", 1)?;
    let mut byte = [0];
    assert!(
        tokio::time::timeout(Duration::from_millis(5), rpc.read(&mut byte))
            .await
            .is_err()
    ); // Only one initial credit; no early STORE result.
    send(
        &mut monitor,
        Request::MonitorNext {
            limit: 1,
            reserved: 0,
        },
    )
    .await?;
    record(&frame(&mut monitor).await?, b"beta", 1)?;
    code(&frame(&mut rpc).await?, 1, 0)?;
    send(
        &mut rpc,
        Request::Lookup {
            rid: 2,
            zone: key,
            label: CString::new(b"alpha")?,
            filter: 0,
            unused: 0,
        },
    )
    .await?;
    assert!(matches!(
        Response::decode(&frame(&mut rpc).await?)?,
        Response::Lookup {
            rid: 2,
            found: 1,
            ..
        }
    ));
    send(
        &mut rpc,
        Request::EditBegin {
            rid: 3,
            zone: key,
            label: CString::new(b"alpha")?,
            hint: CString::new(b"editor")?,
            reserved: 0,
        },
    )
    .await?;
    assert!(matches!(
        Response::decode(&frame(&mut rpc).await?)?,
        Response::Edit {
            rid: 3,
            code: 0,
            hint: None,
            ..
        }
    ));
    send(
        &mut rpc,
        Request::EditCancel {
            rid: 4,
            zone: key,
            label: CString::new(b"alpha")?,
            hint: CString::new(b"editor")?,
            replacement: CString::new(b"")?,
        },
    )
    .await?;
    code(&frame(&mut rpc).await?, 4, 0)?;
    let invalid = [
        StoreSet {
            label: CString::new(b"alpha")?,
            records: second,
            reserved: 0,
        },
        StoreSet {
            label: CString::new(b"bad.name")?,
            records: first,
            reserved: 0,
        },
    ];
    store(&mut rpc, 5, key, &invalid, true).await?;
    code(&frame(&mut rpc).await?, 5, Code::LABEL_INVALID.value())?;
    send(
        &mut rpc,
        Request::Lookup {
            rid: 6,
            zone: key,
            label: CString::new(b"alpha")?,
            filter: 0,
            unused: 0,
        },
    )
    .await?;
    let b = frame(&mut rpc).await?;
    let Response::Lookup {
        records, found: 1, ..
    } = Response::decode(&b)?
    else {
        return Err("atomic prefix unexpectedly changed".into());
    };
    assert_eq!(
        records
            .records()
            .iter()
            .next()
            .ok_or("missing original")??
            .data,
        &[192, 0, 2, 1]
    );
    send(
        &mut monitor,
        Request::MonitorNext {
            limit: 1,
            reserved: 0,
        },
    )
    .await?;
    store(&mut rpc, 7, key, &invalid, false).await?;
    record(&frame(&mut monitor).await?, b"alpha", 2)?;
    code(&frame(&mut rpc).await?, 7, Code::LABEL_INVALID.value())?;
    let mut iterator = Stream::connect(&path).await?;
    send(
        &mut iterator,
        Request::IterateStart {
            rid: 10,
            zone: Some(key),
            filter: 0,
        },
    )
    .await?;
    record(&frame(&mut iterator).await?, b"beta", 1)?;
    send(&mut iterator, Request::IterateNext { rid: 10, limit: 2 }).await?;
    record(&frame(&mut iterator).await?, b"alpha", 2)?;
    assert!(matches!(
        Response::decode(&frame(&mut iterator).await?)?,
        Response::End { rid: 10 }
    ));
    drop(iterator);
    let mut stopped = Stream::connect(&path).await?;
    send(
        &mut stopped,
        Request::IterateStart {
            rid: 11,
            zone: Some(key),
            filter: 0,
        },
    )
    .await?;
    let _actual = frame(&mut stopped).await?;
    send(&mut stopped, Request::IterateStop { rid: 11 }).await?;
    assert!(
        tokio::time::timeout(Duration::from_millis(5), stopped.read(&mut byte))
            .await
            .is_err()
    );
    drop(stopped);
    if let Some(hint) = final_hint {
        send(
            &mut monitor,
            Request::MonitorNext {
                limit: 1,
                reserved: 0,
            },
        )
        .await?;
        send(
            &mut rpc,
            Request::EditBegin {
                rid: 12,
                zone: key,
                label: CString::new(b"alpha")?,
                hint: CString::new(hint)?,
                reserved: 0,
            },
        )
        .await?;
        assert!(matches!(
            Response::decode(&frame(&mut rpc).await?)?,
            Response::Edit {
                rid: 12,
                code: 0,
                hint: None,
                ..
            }
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(5), monitor.read(&mut byte))
                .await
                .is_err()
        );
    }
    drop(monitor);
    drop(rpc);
    Ok(())
}
#[test]
fn actual_mock_batch_monitor_editor_worker_and_restart() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let temporary = Temporary::new()?;
            let path = temporary.0.join("ipc");
            let directory = temporary.0.join("store");
            let listener = listen(&path)?;
            let listeners = [Listener::Unix(&listener)];
            let options = options(directory)?;
            let (core, store) = options.recover()?.into_parts();
            let generation = store.generation();
            let mut worker = Worker::start(store, options.body_bytes())?;
            let mut server = Server::new(
                core,
                &mut worker,
                generation,
                Limits {
                    clients: 4,
                    output_items: 4,
                    frame_bytes: 512,
                    output_frames: 1,
                    output_bytes: 512,
                    io_slice_bytes: 3,
                    iterators: 2,
                    ..Limits::default()
                },
                ports(),
            )?;
            let result = tokio::time::timeout(
                Duration::from_secs(8),
                drive_alongside(&mut server, &listeners, actor(path, None), |_| {}),
            )
            .await;
            let stopped = server.shutdown(|_| {}).await;
            result??;
            assert_eq!(stopped.report.committed, 4);
            assert_eq!(stopped.report.submitted, 4);
            assert!(stopped.failure.is_none());
            let joined = stopped.worker.ok_or("worker was not actually joined")?;
            assert_eq!(joined.completed, 4);
            assert_eq!(joined.generation, 5);
            assert!(joined.failure.is_none());
            drop(server);
            // Only production Store/recovery interpret the newly created public-mock
            // body. No helper opens, hashes, prints, or peeks its persisted bytes.
            let (core, reopened) = options.recover()?.into_parts();
            assert_eq!(reopened.generation(), 5);
            assert_eq!(core.snapshot()?.rows().len(), 2);
            let mut mock = Zeroizing::new([0x42; 36]);
            mock[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
            let q = core.lookup(SecretKeyView::new(&*mock)?, b"alpha", Filter::NONE, 0)?;
            assert!(q.found());
            assert_eq!(
                q.records()?
                    .records()
                    .iter()
                    .next()
                    .ok_or("missing recovered record")??
                    .data,
                &[192, 0, 2, 2]
            );
            drop(reopened);
            Ok(())
        })
}

#[test]
fn completed_input_disarms_deadline_and_reused_slot_times_out() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let temporary = Temporary::new()?;
            let path = temporary.0.join("ipc");
            let listener = listen(&path)?;
            let listeners = [Listener::Unix(&listener)];
            let options = options(temporary.0.join("store"))?;
            let (core, store) = options.recover()?.into_parts();
            let generation = store.generation();
            let mut worker = Worker::start(store, options.body_bytes())?;
            let first_input = Duration::from_millis(250);
            let mut server = Server::new(
                core,
                &mut worker,
                generation,
                Limits {
                    clients: 1,
                    first_input,
                    ..Limits::default()
                },
                ports(),
            )?;
            let mut accepted = None;
            tokio::time::timeout(
                Duration::from_secs(5),
                drive_alongside(
                    &mut server,
                    &listeners,
                    async {
                        let mut stream = Stream::connect(&path).await?;
                        let (mock, _) = authority_fixture(1);
                        send(
                            &mut stream,
                            Request::Lookup {
                                rid: 1,
                                zone: SecretKeyView::new(&*mock)?,
                                label: CString::new(b"missing")?,
                                filter: 0,
                                unused: 0,
                            },
                        )
                        .await?;
                        assert!(matches!(
                            Response::decode(&frame(&mut stream).await?)?,
                            Response::Lookup {
                                rid: 1,
                                found: 0,
                                ..
                            }
                        ));
                        let mut byte = [0];
                        assert!(
                            tokio::time::timeout(first_input, stream.read(&mut byte))
                                .await
                                .is_err()
                        );
                        Ok(())
                    },
                    |event| {
                        if let Event::Accepted(client) = event {
                            accepted = Some(client);
                        }
                    },
                ),
            )
            .await??;
            let old = accepted.ok_or("first peer was not admitted")?;
            server.close(&old, &mut |_| {})?;
            let mut expired = None;
            tokio::time::timeout(
                Duration::from_secs(5),
                drive_alongside(
                    &mut server,
                    &listeners,
                    async {
                        let mut stream = Stream::connect(&path).await?;
                        assert_eq!(stream.read(&mut [0]).await?, 0);
                        Ok(())
                    },
                    |event| {
                        if let Event::Closed {
                            client,
                            cause: CloseCause::Deadline,
                        } = event
                        {
                            expired = Some(client);
                        }
                    },
                ),
            )
            .await??;
            assert!(expired.is_some_and(|client| client != old));
            let stopped = server.shutdown(|_| {}).await;
            assert!(stopped.failure.is_none());
            Ok(())
        })
}

#[test]
fn expired_withdrawal_retires_without_a_client() -> Result<(), Failure> {
    use gnunet_namestore::{ChangeKind, Core, OwnedRecords, Row, SecretKey, Zone};
    use std::num::NonZeroU64;

    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let temporary = Temporary::new()?;
            let directory = temporary.0.join("store");
            let options = options(directory)?;
            let (_, mut store) = options.recover()?.into_parts();
            let (mock, _) = authority_fixture(1);
            let zone = Zone::new(SecretKey::from_serialized(&*mock)?);
            let limits = gnunet_namestore::Limits::default();
            let rows = [(1, b"expired".as_slice(), 1), (2, b"unbounded", u64::MAX)]
                .into_iter()
                .map(|(serial, label, deadline)| {
                    Row::restore(
                        zone.clone(),
                        label.to_vec(),
                        OwnedRecords::copy(Records::empty()?, limits.record_bytes)?,
                        None,
                        serial,
                        NonZeroU64::new(deadline),
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            let fixture = Core::new(limits, rows, gnunet_namestore::critical_type)?;
            store.commit(
                store.generation(),
                gnunet_namestore_storage::encode_snapshot(
                    &fixture.snapshot()?,
                    options.body_bytes(),
                )?,
            )?;
            drop(store);

            let (core, store) = options.recover()?.into_parts();
            let generation = store.generation();
            let mut worker = Worker::start(store, options.body_bytes())?;
            let mut server =
                Server::new(core, &mut worker, generation, Limits::default(), ports())?;
            let mut retired = false;
            let mut background_job = false;
            let mut user_result = false;
            tokio::time::timeout(Duration::from_secs(5), async {
                while !retired {
                    if server
                        .drive(&[], None, |event| match event {
                            Event::StorageQueued {
                                client: None,
                                kind: ChangeKind::RetireWithdrawals,
                                ..
                            } => background_job = true,
                            Event::Committed {
                                kind: ChangeKind::RetireWithdrawals,
                                ..
                            } => retired = true,
                            Event::Result { .. } => user_result = true,
                            _ => {}
                        })
                        .await?
                        != Progress::Activity
                    {
                        return Err::<(), Failure>("service stopped before retirement".into());
                    }
                }
                Ok(())
            })
            .await??;
            assert!(background_job && !user_result);
            let stopped = server.shutdown(|_| {}).await;
            assert!(stopped.failure.is_none());
            assert_eq!(stopped.report.committed, 1);
            drop(server);

            let (core, store) = options.recover()?.into_parts();
            assert_eq!(store.generation(), generation + 1);
            let snapshot = core.snapshot()?;
            assert_eq!(snapshot.rows().len(), 1);
            let preserved = snapshot
                .rows()
                .first()
                .ok_or("missing unbounded withdrawal")?;
            assert_eq!(preserved.label(), b"unbounded");
            Ok(())
        })
}

#[cfg(feature = "postgres")]
#[test]
#[ignore = "requires GNUNET_TEST_POSTGRES_DSN for a disposable PostgreSQL database"]
fn postgres_batch_monitor_writer_lease_and_restart() -> Result<(), Failure> {
    let dsn = std::env::var("GNUNET_TEST_POSTGRES_DSN").map_err(|_| {
        std::io::Error::other("set GNUNET_TEST_POSTGRES_DSN to a disposable database")
    })?;
    let mut cfg = gnunet_config::Configuration::default();
    cfg.set_value(b"namestore", b"DATABASE", Some(b"postgres"))?;
    cfg.set_value(b"namestore-postgres", b"CONFIG", Some(dsn.as_bytes()))?;
    cfg.set_value(b"namestore-postgres", b"INIT_ON_CONNECT", Some(b"NO"))?;
    sql_batch_monitor_writer_lease_and_restart(&cfg, "postgres-v1", |cause| {
        cause
            .downcast_ref::<database::postgres::Error>()
            .is_some_and(database::postgres::Error::writer_busy)
    })
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_batch_monitor_writer_lease_and_restart() -> Result<(), Failure> {
    let temporary = Temporary::new()?;
    let database = temporary.0.join("authority.db");
    let filename = database
        .to_str()
        .ok_or("non-Unicode temporary database path")?;
    let mut cfg = gnunet_config::Configuration::default();
    cfg.set_value(b"namestore", b"DATABASE", Some(b"sqlite"))?;
    cfg.set_value(b"namestore-sqlite", b"FILENAME", Some(filename.as_bytes()))?;
    cfg.set_value(b"namestore-sqlite", b"INIT_ON_CONNECT", Some(b"NO"))?;
    sql_batch_monitor_writer_lease_and_restart(&cfg, "sqlite-v1", |cause| {
        cause
            .downcast_ref::<database::sqlite::Error>()
            .is_some_and(database::sqlite::Error::writer_busy)
    })
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
fn sql_batch_monitor_writer_lease_and_restart(
    cfg: &gnunet_config::Configuration,
    format: &str,
    busy: impl FnOnce(&(dyn Error + 'static)) -> bool,
) -> Result<(), Failure> {
    let selection = || database::Selection::read(cfg, None);
    selection()?.maintain(database::Maintenance::Initialize)?;
    selection()?.maintain(database::Maintenance::Reset)?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        let temporary = Temporary::new()?;
        let path = temporary.0.join("ipc");
        let listener = listen(&path)?;
        let listeners = [Listener::Unix(&listener)];
        let mut ready = Worker::recover(selection()?).await?;
        assert_eq!(ready.worker.format(), format);
        let refused = Worker::recover(selection()?).await.err();
        assert!(refused.is_some_and(|cause| busy(cause.as_ref())));
        let generation = ready.generation;
        let mut server = Server::new(
            ready.core,
            &mut ready.worker,
            generation,
            Limits::default(),
            ports(),
        )?;
        const HINT: &[u8] = b"editor recovered";
        let exercised = async {
            tokio::time::timeout(
                Duration::from_secs(8),
                drive_alongside(
                    &mut server,
                    &listeners,
                    actor(path.clone(), Some(HINT)),
                    |_| {},
                ),
            )
            .await??;
            tokio::time::timeout(
                Duration::from_secs(8),
                disconnect_after_admission(&mut server, &listener, &path),
            )
            .await??;
            Ok::<_, Failure>(())
        }
        .await;
        let stopped = server.shutdown(|_| {}).await;
        exercised?;
        assert!(stopped.failure.is_none());
        assert_eq!(stopped.report.committed, 6);
        let joined = stopped.worker.ok_or("worker was not joined")?;
        assert!(joined.failure.is_none());
        assert_eq!(joined.generation, generation + 6);
        drop(server);

        let mut ready = Worker::recover(selection()?).await?;
        assert_eq!(ready.generation, joined.generation);
        let snapshot = ready.core.snapshot()?;
        assert_eq!(snapshot.rows().len(), 3);
        assert!(
            snapshot
                .rows()
                .iter()
                .any(|row| row.label() == b"disconnected")
        );
        let alpha = snapshot
            .rows()
            .iter()
            .find(|row| row.label() == b"alpha")
            .ok_or("missing recovered row alpha")?;
        assert_eq!(alpha.hint(), Some(HINT));
        let records = alpha.records().view()?;
        let record = records
            .records()
            .iter()
            .next()
            .ok_or("missing A record")??;
        assert_eq!(record.data, &[192, 0, 2, 2]);
        let stop = ready.worker.shutdown(|_| {}).await?;
        assert!(stop.failure.is_none());
        Ok::<_, Failure>(())
    })?;
    selection()?.maintain(database::Maintenance::Reset)
}

#[cfg(any(feature = "postgres", feature = "sqlite"))]
async fn disconnect_after_admission(
    server: &mut Server<'_>,
    listener: &LocalListener,
    path: &Path,
) -> Result<(), Failure> {
    let (mut stream, original) = connect(server, listener, path).await?;
    let (mock, raw) = authority_fixture(3);
    let record = StoreSet {
        label: CString::new(b"disconnected")?,
        records: Records::new(&*raw, 1)?,
        reserved: 0,
    };
    store(&mut stream, 1, SecretKeyView::new(&*mock)?, &[record], true).await?;
    let mut admitted = false;
    while !admitted {
        let progress = server
            .drive(&[], None, |event| {
                admitted |=
                    matches!(event, Event::StorageQueued { client: Some(client), .. } if client == original);
            })
            .await?;
        if progress != Progress::Activity {
            return Err("server did not admit the original operation".into());
        }
    }
    server.close(&original, &mut |_| {})?;
    drop(stream);
    Ok(())
}

async fn connect(
    server: &mut Server<'_>,
    listener: &LocalListener,
    path: &Path,
) -> Result<(Stream, Client), Failure> {
    let stream = Stream::connect(path).await?;
    let accepted = poll_fn(|cx| Listener::Unix(listener).poll_canonical_connection(cx)).await?;
    let client = server
        .admit(accepted, &mut |_| {})?
        .ok_or("client rejected")?;
    Ok((stream, client))
}

async fn notification_backpressure(
    server: &mut Server<'_>,
    listener: &LocalListener,
    path: &Path,
) -> Result<(), Failure> {
    let mut mock = Zeroizing::new([0x42; 36]);
    mock[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
    let key = SecretKeyView::new(&*mock)?;
    let mut raw = Zeroizing::new([0; 32]);
    raw[..8].copy_from_slice(&u64::MAX.to_be_bytes());
    raw[8..10].copy_from_slice(&4u16.to_be_bytes());
    raw[12..16].copy_from_slice(&1u32.to_be_bytes());
    raw[16..20].copy_from_slice(&[192, 0, 2, 1]);
    let mut changed = Zeroizing::new(*raw);
    changed[19] = 2;
    let (alpha, beta) = (CString::new(b"alpha")?, CString::new(b"beta")?);
    let set = |label, records| StoreSet {
        label,
        records,
        reserved: 0,
    };

    let (mut rpc, writer) = connect(server, listener, path).await?;
    let seed = Records::new(&*raw, 1)?;
    store(&mut rpc, 1, key, &[set(alpha, seed), set(beta, seed)], true).await?;
    code(
        &drive_alongside(server, &[], frame(&mut rpc), |_| {}).await?,
        1,
        0,
    )?;

    let (mut retired, retired_id) = connect(server, listener, path).await?;
    let (mut survivor, survivor_id) = connect(server, listener, path).await?;
    let start = |iterate_first| Request::MonitorStart {
        zone: Some(key),
        iterate_first,
        filter: 0,
    };
    for peer in [&mut survivor, &mut retired] {
        send(peer, start(1)).await?;
        record(
            &drive_alongside(server, &[], frame(peer), |_| {}).await?,
            b"alpha",
            1,
        )?;
    }

    // Each monitor is blocked on its second initial record. A hint commit
    // fills its sole change slot before the STORE can offer another revision.
    send(
        &mut rpc,
        Request::EditBegin {
            rid: 2,
            zone: key,
            label: alpha,
            hint: CString::new(b"editor")?,
            reserved: 0,
        },
    )
    .await?;
    let edit = drive_alongside(server, &[], frame(&mut rpc), |_| {}).await?;
    assert!(matches!(
        Response::decode(&edit)?,
        Response::Edit {
            rid: 2,
            code: 0,
            ..
        }
    ));
    assert_eq!(server.report().committed, 2);

    let updated = Records::new(&*changed, 1)?;
    store(&mut rpc, 3, key, &[set(alpha, updated)], true).await?;
    let mut events = Vec::new();
    while server.report().committed < 3 {
        assert!(matches!(
            server.drive(&[], None, |e| events.push(e)).await?,
            Progress::Activity
        ));
    }
    let store_result = |event: &Event| matches!(event, Event::Result { client, request: 3, .. } if *client == writer);
    assert!(!events.iter().any(store_result));

    let (mut waiting, waiting_id) = connect(server, listener, path).await?;
    store(&mut waiting, 6, key, &[], true).await?;
    let (mut next, _) = connect(server, listener, path).await?;
    store(&mut next, 7, key, &[], true).await?;
    let waiting_result = |event: &Event| matches!(event, Event::Result { client, request: 6, .. } if *client == waiting_id);

    server.close(&retired_id, &mut |e| events.push(e))?;
    drop(retired);
    let (mut replacement, replacement_id) = connect(server, listener, path).await?;
    assert!(matches!(
        server.close(&retired_id, &mut |_| {}),
        Err(gnunet_namestore_host::Error::Protocol(
            gnunet_types::Error::Stale
        ))
    ));
    send(&mut replacement, start(0)).await?;
    let sync = drive_alongside(server, &[], frame(&mut replacement), |e| events.push(e)).await?;
    assert!(matches!(Response::decode(&sync)?, Response::MonitorSync));

    let credit = Request::MonitorNext {
        limit: 1,
        reserved: 0,
    };
    send(&mut survivor, credit).await?;
    drive_alongside(
        server,
        &[],
        async {
            record(&frame(&mut survivor).await?, b"beta", 1)?;
            assert!(matches!(
                Response::decode(&frame(&mut survivor).await?)?,
                Response::MonitorSync
            ));
            Ok(())
        },
        |e| events.push(e),
    )
    .await?;
    assert!(!events.iter().any(store_result));
    assert!(!events.iter().any(waiting_result));

    send(&mut survivor, credit).await?;
    drive_alongside(
        server,
        &[],
        async {
            record(&frame(&mut survivor).await?, b"alpha", 2)?;
            code(&frame(&mut rpc).await?, 3, 0)?;
            code(&frame(&mut waiting).await?, 6, 0)?;
            code(&frame(&mut next).await?, 7, 0)
        },
        |e| events.push(e),
    )
    .await?;
    let queued = events
        .iter()
        .position(
            |event| matches!(event, Event::Queued { client, write: 4 } if *client == survivor_id),
        )
        .ok_or("missing survivor queue admission")?;
    let result = events
        .iter()
        .position(store_result)
        .ok_or("missing STORE result")?;
    assert!(queued < result);
    assert!(
        result
            < events
                .iter()
                .position(waiting_result)
                .ok_or("missing resumed STORE")?
    );

    // The replacement has credit for the next revision and no old records.
    send(&mut survivor, credit).await?;
    store(&mut rpc, 4, key, &[set(beta, updated)], true).await?;
    drive_alongside(
        server,
        &[],
        async {
            record(&frame(&mut survivor).await?, b"beta", 2)?;
            record(&frame(&mut replacement).await?, b"beta", 2)?;
            code(&frame(&mut rpc).await?, 4, 0)
        },
        |_| {},
    )
    .await?;

    // Reuse the closed monitor's slot for an ordinary connection. The next
    // change must reach the remaining monitor without depending on this client.
    server.close(&replacement_id, &mut |_| {})?;
    drop(replacement);
    let (_ordinary, _) = connect(server, listener, path).await?;
    send(&mut survivor, credit).await?;
    store(&mut rpc, 5, key, &[set(beta, seed)], true).await?;
    drive_alongside(
        server,
        &[],
        async {
            record(&frame(&mut survivor).await?, b"beta", 1)?;
            code(&frame(&mut rpc).await?, 5, 0)
        },
        |_| {},
    )
    .await?;

    server.request_shutdown(ShutdownMode::Soft);
    let mut closed = false;
    let mut observe = |event| {
        closed |= matches!(event, Event::Closed { client, cause: CloseCause::Shutdown } if client == waiting_id);
    };
    loop {
        match server.drive(&[], None, &mut observe).await? {
            Progress::Activity => continue,
            Progress::Stopped => break,
            Progress::WaitDeadline => return Err("unexpected shutdown deadline".into()),
        }
    }
    assert!(closed);
    assert_eq!(server.report().accepted, server.report().closed);
    Ok(())
}

#[test]
fn full_monitor_backlog_retries_only_for_the_original_sources() -> Result<(), Failure> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            let temporary = Temporary::new()?;
            let path = temporary.0.join("ipc");
            let listener = listen(&path)?;
            let options = options(temporary.0.join("store"))?;
            let body_bytes = options.body_bytes();
            let (core, store) = options.recover()?.into_parts();
            let generation = store.generation();
            let mut worker = Worker::start(store, body_bytes)?;
            let mut server = Server::new(
                core,
                &mut worker,
                generation,
                Limits {
                    clients: 5,
                    frame_bytes: 512,
                    output_bytes: 512,
                    streams: gnunet_namestore::StreamLimits {
                        changes: 1,
                        scan_rows: 16,
                    },
                    ..Limits::default()
                },
                ports(),
            )?;
            let result = tokio::time::timeout(
                Duration::from_secs(8),
                notification_backpressure(&mut server, &listener, &path),
            )
            .await;
            let stopped = server.shutdown(|_| {}).await;
            result??;
            assert!(stopped.failure.is_none());
            Ok(())
        })
}
