//! Durable storage, bounded worker, IPC credit and restart.
use gnunet_peerstore::{
    self as core, Envelope, Filter, Monitor, Record, Request, Response, Storage,
};
use gnunet_peerstore_host::{
    backend::{Limits as StorageLimits, Location, Store},
    server::{CloseCause, Event, Limits, Progress, Server},
    worker::Worker,
};
use gnunet_service_runtime::{
    clock::SystemClock,
    credentials::UnixAccess,
    service::{Listener, ServiceOptions, ShutdownMode},
};
use std::{error::Error, fs, future::poll_fn, path::PathBuf, sync::Arc, time::Duration};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::Instant,
};
type Failure = Box<dyn Error + Send + Sync>;

fn open_wal(
    directory: &std::path::Path,
    limits: StorageLimits,
) -> Result<Store, gnunet_peerstore_host::backend::Failure> {
    Store::open(&Location::Wal(directory.to_path_buf()), limits)
}
struct Directory(PathBuf);
impl Directory {
    fn new() -> Result<Self, Failure> {
        let mut id = [0; 16];
        gnunet_native::entropy::fill(&mut id[..12])?;
        let base = fs::canonicalize(std::env::temp_dir())?;
        let name = format!("peerstore-{:024x}", u128::from_le_bytes(id));
        gnunet_native::filesystem::Directory::open(&base)?
            .create_private_directory(std::ffi::OsStr::new(&name))?;
        let p = base.join(name);
        Ok(Self(p))
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}
fn record(value: &[u8], expiry: u64) -> Record<'_> {
    Record {
        peer: [4; 32],
        expiry,
        subsystem: Some(b"t"),
        key: Some(b"k"),
        value,
    }
}
async fn send(s: &mut TcpStream, r: Request<'_>) -> Result<(), Failure> {
    let mut bytes = [0; 512];
    let n = r.encode(&mut bytes)?;
    s.write_all(&bytes[..n]).await?;
    Ok(())
}
async fn frame(s: &mut TcpStream) -> Result<Vec<u8>, Failure> {
    let mut h = [0; 4];
    s.read_exact(&mut h).await?;
    let n = usize::from(u16::from_be_bytes([h[0], h[1]]));
    if n < 4 {
        return Err("short official frame".into());
    }
    let mut b = vec![0; n];
    b[..4].copy_from_slice(&h);
    s.read_exact(&mut b[4..]).await?;
    Ok(b)
}
async fn until<'id, 'slots, 'bytes, 'worker>(
    server: &mut Server<'id, 'slots, 'bytes, 'worker>,
    listeners: &[Listener<'_>],
    mut done: impl FnMut(&Server<'id, 'slots, 'bytes, 'worker>) -> bool,
) -> Result<(), Failure> {
    let end = Instant::now() + Duration::from_secs(3);
    while !done(server) {
        match server.drive(listeners, Some(end), |_| {}).await? {
            Progress::Activity => {}
            Progress::WaitDeadline => return Err("actual peerstore model deadline".into()),
            Progress::Stopped => {
                return Err("peerstore stopped before the expected activity".into());
            }
        }
    }
    Ok(())
}

#[test]
fn late_store_receipt_keeps_original_identity_across_socket_reuse() -> Result<(), Failure> {
    let directory = Directory::new()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let scenario = async {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let port = Listener::Tcp(&listener);
        let address = listener.local_addr()?;
        let mut worker = Worker::start(open_wal(&directory.0, StorageLimits::default())?, 2)?;
        let mut instance = core::Instance::new();
        let service = core::Service::new_growing(
            &mut instance,
            1,
            2,
            32,
            core::Limits {
                record_bytes: 512,
                ..core::Limits::default()
            },
        )?;
        let mut server = Server::new(
            service,
            &mut worker,
            Limits {
                clients: 1,
                ..Limits::default()
            },
            ServiceOptions::default(),
            UnixAccess::default(),
            Arc::new(SystemClock),
        )?;
        until(&mut server, &[], |s| s.report().storage_received == 1).await?;
        let mut first = TcpStream::connect(address).await?;
        let accepted = poll_fn(|cx| port.poll_canonical_connection(cx)).await?;
        let original = server
            .admit(accepted, &mut |_| {})?
            .ok_or("admission refused")?;
        let store = |value| {
            Request::Store(Envelope {
                rid: 7,
                options: 0,
                reserved: 0,
                record: record(value, u64::MAX),
            })
        };
        send(&mut first, store(b"original")).await?;
        until(&mut server, &[], |s| s.report().storage_submitted == 2).await?;
        assert_eq!(server.report().storage_received, 1);
        let lost = server.close(original, CloseCause::Requested, &mut |_| {})?;
        assert!(lost.pending_store.is_some());
        drop(first);

        let mut second = TcpStream::connect(address).await?;
        let accepted = poll_fn(|cx| port.poll_canonical_connection(cx)).await?;
        let replacement = server
            .admit(accepted, &mut |_| {})?
            .ok_or("admission refused")?;
        assert_ne!(replacement, original);
        send(&mut second, store(b"replacement")).await?;
        let mut receipts = Vec::new();
        while server.report().written_frames == 0 || receipts.len() < 2 {
            server
                .drive(&[], None, |event| {
                    if let Event::Storage {
                        job,
                        client: Some(client),
                        failure,
                    } = event
                    {
                        receipts.push((job.value(), client, failure));
                    }
                })
                .await?;
        }
        assert_eq!(receipts, [(2, original, None), (3, replacement, None)]);
        assert_eq!(
            Response::decode(&frame(&mut second).await?)?,
            Response::StoreResult { rid: 7, result: 1 }
        );
        assert_eq!(server.report().written_frames, 1);
        let stopped = server.shutdown(|_| {}).await;
        assert!(stopped.failure.is_none());
        assert_eq!(stopped.worker.ok_or("worker join missing")?.records, 2);
        Ok(())
    };
    runtime.block_on(async { tokio::time::timeout(Duration::from_secs(8), scenario).await? })
}

#[test]
fn full_catalog_refuses_new_rows_and_replaces_exact_keys_before_reopen() -> Result<(), Failure> {
    let directory = Directory::new()?;
    let limits = StorageLimits {
        records: 3,
        live_bytes: 200,
        wal_bytes: 128 * 1024,
        checkpoint_bytes: 256,
    };
    let other_subsystem = Record {
        subsystem: Some(b""),
        ..record(b"x", 25)
    };
    let namespace = |subsystem| Filter {
        peer: None,
        subsystem: Some(subsystem),
        key: Some(b"k"),
    };
    {
        let mut wal = open_wal(&directory.0, limits)?;
        assert_eq!(wal.store(record(b"a", 10), false)?, 1);
        assert_eq!(wal.store(record(b"b", 20), false)?, 2);
        assert_eq!(wal.store(other_subsystem, false)?, 3);
        assert_eq!(
            wal.next(namespace(b""), 0)?.map(|row| row.sequence),
            Some(3)
        );

        let path = directory.0.join("records.wal");
        let before = fs::read(&path)?;
        let new_key = Record {
            peer: [5; 32],
            ..record(b"z", 30)
        };
        assert_eq!(wal.store(new_key, true), Err(gnunet_types::Error::Capacity));
        assert_eq!(
            wal.store(record(&[0; 200], 30), true),
            Err(gnunet_types::Error::Capacity)
        );
        assert_eq!(wal.sequence(), 3);
        assert_eq!(fs::read(path)?, before);

        assert_eq!(wal.store(record(b"c", 30), true)?, 4);
        assert_eq!(wal.records(), 2);
        assert_eq!(
            wal.next(namespace(b"t"), 0)?.map(|row| row.sequence),
            Some(4)
        );
        assert_eq!(wal.expire(20)?, 0);
        assert_eq!(
            wal.sequence(),
            4,
            "the replaced earliest expiry did not add a WAL entry"
        );
    }

    let mut wal = open_wal(&directory.0, limits)?;
    let filter = Filter {
        peer: Some([4; 32]),
        subsystem: None,
        key: Some(b"k"),
    };
    let first = wal.next(filter, 0)?.ok_or("missing other subsystem")?;
    assert_eq!((first.sequence, first.record), (3, other_subsystem));
    let second = wal
        .next(filter, first.sequence)?
        .ok_or("missing committed replacement")?;
    assert_eq!((second.sequence, second.record), (4, record(b"c", 30)));
    assert!(wal.next(filter, second.sequence)?.is_none());

    assert_eq!(
        wal.next(namespace(b""), 0)?.map(|row| row.sequence),
        Some(3)
    );
    assert_eq!(
        wal.next(namespace(b"t"), 0)?.map(|row| row.sequence),
        Some(4)
    );
    assert!(wal.next(namespace(b"t"), 4)?.is_none());

    assert_eq!(wal.expire(25)?, 0);
    assert_eq!(wal.expire(26)?, 1);
    assert!(wal.next(namespace(b""), 0)?.is_none());
    assert_eq!(
        wal.next(namespace(b"t"), 0)?.map(|row| row.sequence),
        Some(4)
    );
    assert_eq!(wal.next(filter, 0)?.map(|row| row.sequence), Some(4));
    Ok(())
}

#[test]
fn replay_truncates_a_torn_entry_and_preserves_a_complete_bad_checksum() -> Result<(), Failure> {
    let directory = Directory::new()?;
    let path = directory.0.join("records.wal");
    let limits = StorageLimits::default();
    let permanent = record(b"older", u64::MAX);
    let committed = {
        let mut wal = open_wal(&directory.0, limits)?;
        assert_eq!(wal.store(permanent, false)?, 1);
        assert_eq!(wal.store(record(b"expires", 10), false)?, 2);
        assert_eq!(wal.expire(11)?, 1);
        let committed = fs::read(&path)?;
        assert_eq!(wal.store(record(&[0xb5; 16 * 1024], u64::MAX), false)?, 4);
        committed
    };
    let mut complete = fs::read(&path)?;
    let torn_at = complete.len() - 1;
    fs::write(&path, &complete[..torn_at])?;
    {
        let wal = open_wal(&directory.0, limits)?;
        assert_eq!(wal.recovered_tail(), (torn_at - committed.len()) as u64);
        assert_eq!(wal.sequence(), 3);
        let filter = Filter {
            peer: None,
            subsystem: Some(b"t"),
            key: None,
        };
        assert_eq!(wal.next(filter, 0)?.map(|row| row.record), Some(permanent));
        assert!(wal.next(filter, 1)?.is_none());
    }
    assert_eq!(fs::read(&path)?, committed);

    complete[torn_at] ^= 1;
    fs::write(&path, &complete)?;
    let Err(failure) = open_wal(&directory.0, limits) else {
        return Err("replay accepted a complete corrupt checksum".into());
    };
    assert_eq!(failure.stage, "wal-checksum");
    assert_eq!(fs::read(path)?, complete);
    Ok(())
}

#[test]
fn wal_worker_monitor_and_restart_preserve_store_results() -> Result<(), Failure> {
    let directory = Directory::new()?;
    check_worker_monitor_and_restart(&Location::Wal(directory.0.clone()))
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_worker_monitor_and_restart_preserve_store_results() -> Result<(), Failure> {
    let directory = Directory::new()?;
    check_worker_monitor_and_restart(&Location::Sqlite(directory.0.join("records.db")))
}

fn check_worker_monitor_and_restart(location: &Location) -> Result<(), Failure> {
    let limits = StorageLimits {
        records: 8,
        live_bytes: 4096,
        wal_bytes: 512 * 1024,
        checkpoint_bytes: 128,
    };
    let filter = Filter {
        peer: None,
        subsystem: Some(b"t"),
        key: Some(b"k"),
    };
    {
        let mut store = Store::open(location, limits)?;
        assert!(Store::open(location, limits).is_err());
        assert_eq!(store.store(record(b"a", 100), false)?, 1);
        assert_eq!(store.store(record(b"b", 100), false)?, 2);
        assert_eq!(store.store(record(b"c", 100), true)?, 3);
        assert_eq!(store.records(), 1);
        assert_eq!(store.expire(100)?, 0);
        assert_eq!(store.expire(101)?, 1);
        assert_eq!(store.sequence(), 4);
        assert_eq!(store.store(record(b"d", u64::MAX), false)?, 5);
    }
    let store = Store::open(location, limits)?;
    assert_eq!(
        store
            .next(filter, 0)?
            .ok_or("missing committed row")?
            .sequence,
        5
    );
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(8), async {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let listeners = [Listener::Tcp(&listener)];
            let mut instance = core::Instance::new();
            let mut filters = [[0; 32]; 4];
            let mut operations = filters.each_mut().map(|b| core::OperationSlot::new(b));
            let mut bodies = [[0; 512]; 2];
            let mut clients = bodies.each_mut().map(|b| core::ClientSlot::new(b));
            let service = core::Service::new(
                &mut instance,
                &mut clients,
                &mut operations,
                core::Limits {
                    record_bytes: 512,
                    ..core::Limits::default()
                },
            )?;
            let mut worker = Worker::start(store, 3)?;
            {
                let mut server = Server::new(
                    service,
                    &mut worker,
                    Limits {
                        clients: 2,
                        io_slice_bytes: 3,
                        maintenance_interval: Duration::from_secs(300),
                    },
                    ServiceOptions::default(),
                    UnixAccess::default(),
                    Arc::new(SystemClock),
                )?;
                let mut monitor = TcpStream::connect(listener.local_addr()?).await?;
                send(
                    &mut monitor,
                    Request::MonitorStart(Monitor {
                        rid: 77,
                        filter,
                        iterate_first: true,
                    }),
                )
                .await?;
                until(&mut server, &listeners, |s| s.report().written_frames >= 1).await?;
                let b = frame(&mut monitor).await?;
                let Response::Record(e) = Response::decode(&b)? else {
                    return Err("missing actual initial monitor record".into());
                };
                assert_eq!(e.rid, 0);
                assert_eq!(e.record.value, b"d");
                send(&mut monitor, Request::MonitorNext { limit: 1 }).await?;
                until(&mut server, &listeners, |s| s.report().written_frames >= 2).await?;
                assert_eq!(
                    Response::decode(&frame(&mut monitor).await?)?,
                    Response::MonitorSync
                );
                let mut writer = TcpStream::connect(listener.local_addr()?).await?;
                send(
                    &mut writer,
                    Request::Store(Envelope {
                        rid: 0x1122_3344,
                        options: 0,
                        reserved: 0,
                        record: record(b"fresh", u64::MAX),
                    }),
                )
                .await?;
                until(&mut server, &listeners, |s| s.report().written_frames >= 4).await?;
                assert_eq!(
                    Response::decode(&frame(&mut writer).await?)?,
                    Response::StoreResult {
                        rid: 0x1122_3344,
                        result: 1
                    }
                );
                let b = frame(&mut monitor).await?;
                let Response::Record(e) = Response::decode(&b)? else {
                    return Err("missing actual live monitor record".into());
                };
                assert_eq!(e.record.value, b"fresh");
                server.request_shutdown(ShutdownMode::Soft);
                until(&mut server, &[], |s| s.report().closed == 1).await?;
                assert_eq!(
                    monitor.read(&mut [0]).await?,
                    0,
                    "idle monitor closes on soft shutdown"
                );
                let stopped = server.shutdown(|_| {}).await;
                assert!(stopped.failure.is_none());
                let stopped_worker = stopped.worker.ok_or("worker join missing")?;
                assert!(stopped_worker.failure.is_none());
                assert_eq!(stopped_worker.sequence, 6);
                assert_eq!(stopped_worker.records, 2);
                assert_eq!(
                    stopped.report.storage_submitted,
                    stopped.report.storage_received
                );
                assert_eq!(stopped.report.accepted, 2);
                assert_eq!(stopped.report.closed, 2);
            }
            assert!(!worker.needs_join());
            Ok::<(), Failure>(())
        })
        .await??;
        Ok::<(), Failure>(())
    })?;
    let store = Store::open(location, limits)?;
    assert_eq!(store.sequence(), 6);
    assert_eq!(store.records(), 2);
    assert_eq!(
        store
            .next(filter, 5)?
            .ok_or("missing actual committed fresh record")?
            .record
            .value,
        b"fresh"
    );
    Ok(())
}

#[test]
fn large_store_reaches_two_monitors_and_an_iterator_with_its_original_id() -> Result<(), Failure> {
    let directory = Directory::new()?;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(8), async {
            let listener = TcpListener::bind("127.0.0.1:0").await?;
            let address = listener.local_addr()?;
            let listeners = [Listener::Tcp(&listener)];
            let mut worker = Worker::start(open_wal(&directory.0, StorageLimits::default())?, 4)?;
            let mut instance = core::Instance::new();
            let service =
                core::Service::new_growing(&mut instance, 3, 3, 32, core::Limits::default())?;
            let mut server = Server::new(
                service,
                &mut worker,
                Limits {
                    clients: 3,
                    io_slice_bytes: 1024,
                    ..Limits::default()
                },
                ServiceOptions::default(),
                UnixAccess::default(),
                Arc::new(SystemClock),
            )?;
            let filter = Filter {
                peer: None,
                subsystem: Some(b"t"),
                key: Some(b"k"),
            };
            let start = Request::MonitorStart(Monitor {
                rid: 77,
                filter,
                iterate_first: false,
            });
            let mut first = TcpStream::connect(address).await?;
            let mut second = TcpStream::connect(address).await?;
            send(&mut first, start).await?;
            send(&mut second, start).await?;
            until(&mut server, &listeners, |s| s.report().written_frames == 2).await?;
            for monitor in [&mut first, &mut second] {
                assert_eq!(
                    Response::decode(&frame(monitor).await?)?,
                    Response::MonitorSync
                );
            }

            let mut writer = TcpStream::connect(address).await?;
            let value = vec![42; 60_000];
            let record = record(&value, u64::MAX);
            let store = Request::Store(Envelope {
                rid: 19,
                options: 0,
                reserved: 0,
                record,
            });
            let mut bytes = vec![0; store.encoded_len()?];
            store.encode(&mut bytes)?;
            let sending = tokio::spawn(async move {
                writer.write_all(&bytes).await?;
                Ok::<_, std::io::Error>(writer)
            });
            let first_notice = tokio::spawn(async move { frame(&mut first).await });
            let second_notice = tokio::spawn(async move { frame(&mut second).await });
            until(&mut server, &listeners, |s| s.report().written_frames == 5).await?;
            let mut writer = sending.await??;
            assert_eq!(
                Response::decode(&frame(&mut writer).await?)?,
                Response::StoreResult { rid: 19, result: 1 }
            );
            let notification = Envelope {
                rid: 0,
                options: 0,
                reserved: 0,
                record,
            };
            for notice in [first_notice.await??, second_notice.await??] {
                assert_eq!(Response::decode(&notice)?, Response::Record(notification));
            }

            let rid = 0x1122_3344;
            send(
                &mut writer,
                Request::IterateStart(core::Iteration {
                    rid,
                    filter,
                    reserved: 0,
                }),
            )
            .await?;
            let reading = tokio::spawn(async move {
                let reply = frame(&mut writer).await?;
                Ok::<_, Failure>((writer, reply))
            });
            let deadline = Instant::now() + Duration::from_secs(3);
            let mut first_write = None;
            while first_write.is_none() {
                let progress = server
                    .drive(&listeners, Some(deadline), |event| {
                        if let Event::Write {
                            bytes, complete, ..
                        } = event
                        {
                            first_write = Some((bytes, complete));
                        }
                    })
                    .await?;
                if progress == Progress::WaitDeadline {
                    return Err("large scan produced no first write".into());
                }
            }
            assert_eq!(first_write, Some((1024, false)));
            until(&mut server, &listeners, |s| s.report().written_frames == 6).await?;
            let (mut writer, reply) = reading.await??;
            assert_eq!(
                Response::decode(&reply)?,
                Response::Record(Envelope {
                    rid,
                    ..notification
                })
            );
            send(&mut writer, Request::IterateNext { rid, limit: 1 }).await?;
            until(&mut server, &listeners, |s| s.report().written_frames == 7).await?;
            assert_eq!(
                Response::decode(&frame(&mut writer).await?)?,
                Response::IterateEnd { rid, result: 1 }
            );
            let stopped = server.shutdown(|_| {}).await;
            assert!(stopped.failure.is_none());
            assert_eq!(stopped.worker.ok_or("worker join missing")?.records, 1);
            Ok(())
        })
        .await?
    })
}
