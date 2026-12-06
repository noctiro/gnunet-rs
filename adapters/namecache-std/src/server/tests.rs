use super::{
    Backend, Client, Error, Event, Fault, Input, Limits, Listener, LocalStorage, Peer, Ports,
    Progress, Server,
};
use crate::test_support::{PKEY, PQUERY, PrivateDirectory};
use gnunet_namecache::{Block, Cache};
use gnunet_resources::PackedSlot;
use gnunet_service_runtime::{
    clock::{ClockSample, ClockSubscription, RuntimeClock, SystemClock},
    credentials::UnixAccess,
    service::{ServiceOptions, ShutdownMode},
};
use gnunet_wire::official::{
    AbsoluteTime,
    namecache::{BLOCK_PREFIX, OK, RESULT_LEN, Request, Response},
};
use std::{
    ffi::OsStr,
    future::{Future, poll_fn},
    io::Write,
    net::Ipv4Addr,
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
    net::{TcpListener, TcpStream},
};

async fn connect(
    server: &mut Server,
    listener: &TcpListener,
) -> Result<(TcpStream, Client), Error> {
    let stream = TcpStream::connect(listener.local_addr()?).await?;
    let accepted = poll_fn(|cx| Listener::Tcp(listener).poll_canonical_connection(cx))
        .await
        .map_err(std::io::Error::other)?;
    let client = server
        .admit(accepted, &mut |_| {})?
        .ok_or(Fault::NotReady)?;
    Ok((stream, client))
}

async fn send(stream: &mut TcpStream, request: Request<'_>) -> Result<(), Error> {
    let mut bytes = vec![0; request.encoded_len()?];
    request.encode(&mut bytes)?;
    stream.write_all(&bytes).await?;
    Ok(())
}

async fn reply<const SIZE: usize>(
    server: &mut Server,
    stream: &mut TcpStream,
) -> Result<[u8; SIZE], Error> {
    observed_reply(server, stream, |_| {}).await
}

async fn observed_reply<const SIZE: usize>(
    server: &mut Server,
    stream: &mut TcpStream,
    mut observe: impl FnMut(Event),
) -> Result<[u8; SIZE], Error> {
    let mut response = [0; SIZE];
    {
        let mut read = pin!(stream.read_exact(&mut response));
        poll_fn(|cx| {
            if let Poll::Ready(read) = read.as_mut().poll(cx) {
                return Poll::Ready(read.map(|_| ()).map_err(Error::Io));
            }
            match server.poll(cx, &[], None, &mut observe) {
                Poll::Ready(Ok(Progress::Activity)) => cx.waker().wake_by_ref(),
                Poll::Ready(Ok(_)) => return Poll::Ready(Err(Fault::Closed.into())),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {}
            }
            Poll::Pending
        })
        .await?;
    }
    Ok(response)
}

async fn found(server: &mut Server, stream: &mut TcpStream, rid: u32) -> Result<(), Error> {
    let bytes = reply::<{ BLOCK_PREFIX + PKEY.len() }>(server, stream).await?;
    assert!(matches!(Response::decode(&bytes)?, Response::Lookup {
        rid: actual, block, ..
    } if actual == rid && block == PKEY));
    Ok(())
}

async fn read_until(
    server: &mut Server,
    slot: PackedSlot,
    mut reached: impl FnMut(&Peer) -> bool,
) -> Result<(), Error> {
    // Read the real frames without collecting a worker receipt or writing TX.
    poll_fn(|cx| {
        let now = server.ports.clock.sample().map_err(Error::Clock)?.now;
        let result = server.read_peer(cx, slot, now, &mut |_| {});
        if server.peers.get(slot).is_some_and(&mut reached) {
            return Poll::Ready(Ok(()));
        }
        match result {
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Ready(Ok(Progress::Activity)) => cx.waker().wake_by_ref(),
            Poll::Ready(Ok(_)) => return Poll::Ready(Err(Fault::NotReady.into())),
            Poll::Pending => {}
        }
        Poll::Pending
    })
    .await
}

fn ports() -> Ports {
    Ports {
        options: ServiceOptions::default(),
        unix: UnixAccess {
            match_uid: false,
            match_gid: false,
        },
        clock: Arc::new(SystemClock),
    }
}

struct LookupClock(AtomicU64);

impl RuntimeClock for LookupClock {
    fn sample(&self) -> Result<ClockSample, Fault> {
        Ok(ClockSample {
            now: AbsoluteTime::from_micros(self.0.load(Ordering::Relaxed)),
            revision: 0,
        })
    }

    fn subscribe(&self) -> Result<Box<dyn ClockSubscription>, Fault> {
        // The test changes the clock only between requests; socket readiness wakes the owner.
        SystemClock.subscribe()
    }
}

async fn lookup_miss(
    server: &mut Server,
    stream: &mut TcpStream,
    rid: u32,
    observe: impl FnMut(Event),
) -> Result<(), Error> {
    send(stream, Request::Lookup { rid, query: PQUERY }).await?;
    let bytes = observed_reply::<BLOCK_PREFIX>(server, stream, observe).await?;
    assert!(matches!(
        Response::decode(&bytes)?,
        Response::Lookup {
            rid: actual,
            expiration: AbsoluteTime::UNIX_EPOCH,
            block: []
        } if actual == rid
    ));
    Ok(())
}

async fn expire_lookup(server: &mut Server, clock: &LookupClock, expiry: u64) -> Result<(), Error> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let (mut stream, _) = connect(server, &listener).await?;
    send(
        &mut stream,
        Request::Cache {
            rid: 1,
            expiration: AbsoluteTime::UNIX_EPOCH,
            block: PKEY,
        },
    )
    .await?;
    let cached = reply::<RESULT_LEN>(server, &mut stream).await?;
    assert!(matches!(
        Response::decode(&cached)?,
        Response::Cache { rid: 1, result: OK }
    ));

    clock.0.store(expiry, Ordering::Relaxed);
    send(
        &mut stream,
        Request::Lookup {
            rid: 2,
            query: PQUERY,
        },
    )
    .await?;
    found(server, &mut stream, 2).await?;
    assert_eq!(server.report().expired, 0);

    // One microsecond past expiry is still well before the server's periodic sweep.
    clock.0.store(expiry + 1, Ordering::Relaxed);
    let mut events = Vec::new();
    lookup_miss(server, &mut stream, 3, |event| {
        if matches!(
            event,
            Event::Expired { .. } | Event::Queued { .. } | Event::Result { .. }
        ) {
            events.push(event);
        }
    })
    .await?;
    assert!(matches!(
        events.as_slice(),
        [Event::Expired { count: 1 }, Event::Queued { rid: 3, .. }]
    ));

    clock.0.store(expiry - 1, Ordering::Relaxed);
    lookup_miss(server, &mut stream, 4, |_| {}).await?;
    assert_eq!(server.report().expired, 1);
    assert_eq!(server.cache_stats().entries, 0);
    assert_eq!(*server.metrics().values(), [3, 1, 1, 0]);
    Ok(())
}

#[test]
fn lookup_retires_only_after_expiry_and_stays_missing_after_rollback() -> Result<(), Error> {
    run(async {
        let expiry = Block::decode(PKEY)?.expiration()?;
        let clock = Arc::new(LookupClock(AtomicU64::new(expiry - 1)));
        let mut server = Server::open(
            &Backend::Memory,
            gnunet_namecache::Limits::default(),
            Limits::default(),
            Ports {
                clock: clock.clone(),
                ..ports()
            },
        )
        .await?;
        expire_lookup(&mut server, &clock, expiry).await
    })
}

#[cfg(feature = "sqlite")]
#[test]
fn lookup_retires_expired_sqlite_row_across_reopen_after_rollback() -> Result<(), Error> {
    run(async {
        let directory = PrivateDirectory::new()?;
        let backend = Backend::Local(LocalStorage::Sqlite(directory.path().join("cache.db")));
        let expiry = Block::decode(PKEY)?.expiration()?;
        let clock = Arc::new(LookupClock(AtomicU64::new(expiry - 1)));
        let ports = || Ports {
            clock: clock.clone(),
            ..ports()
        };
        let mut server = Server::open(
            &backend,
            gnunet_namecache::Limits::default(),
            Limits::default(),
            ports(),
        )
        .await?;
        expire_lookup(&mut server, &clock, expiry).await?;
        server.retire_storage(|_| {}).await?;

        // Reopen before expiry so recovery itself cannot filter out an undeleted row.
        let mut server = Server::open(
            &backend,
            gnunet_namecache::Limits::default(),
            Limits::default(),
            ports(),
        )
        .await?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let (mut stream, _) = connect(&mut server, &listener).await?;
        lookup_miss(&mut server, &mut stream, 1, |_| {}).await?;
        server.retire_storage(|_| {}).await
    })
}

#[cfg(feature = "sqlite")]
async fn storage_receipt_race() -> Result<(), Error> {
    let directory = PrivateDirectory::new()?;
    let mut server = Server::open(
        &Backend::Local(LocalStorage::Sqlite(directory.path().join("cache.db"))),
        gnunet_namecache::Limits::default(),
        Limits {
            clients: 2,
            ..Limits::default()
        },
        ports(),
    )
    .await?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let (mut original, original_id) = connect(&mut server, &listener).await?;
    let (mut survivor, survivor_id) = connect(&mut server, &listener).await?;
    send(
        &mut original,
        Request::Cache {
            rid: 17,
            expiration: AbsoluteTime::UNIX_EPOCH,
            block: PKEY,
        },
    )
    .await?;
    while server.storage.is_ready() {
        assert!(matches!(
            server.drive(&[], None, |_| {}).await?,
            Progress::Activity
        ));
    }
    send(
        &mut survivor,
        Request::Lookup {
            rid: 18,
            query: PQUERY,
        },
    )
    .await?;
    read_until(&mut server, survivor_id.slot, |peer| {
        peer.input == Input::WaitStorage
    })
    .await?;

    // Retire the sender before its real transaction result is collected. The table
    // moves the surviving connection and uses the vacant slot for a new one.
    server.close(&original_id, &mut |_| {})?;
    let (mut replacement, replacement_id) = connect(&mut server, &listener).await?;
    assert_ne!(replacement_id, original_id);
    assert!(matches!(
        server.close(&original_id, &mut |_| {}),
        Err(Error::Protocol(Fault::Stale))
    ));
    let mut old_reply = false;
    server
        .finish_storage(|event| {
            old_reply |= matches!(
                event,
                Event::Result { rid: 17, .. } | Event::Queued { rid: 17, .. }
            );
        })
        .await?;
    assert!(!old_reply);
    found(&mut server, &mut survivor, 18).await?;
    send(
        &mut replacement,
        Request::Lookup {
            rid: 19,
            query: PQUERY,
        },
    )
    .await?;
    found(&mut server, &mut replacement, 19).await?;
    server.retire_storage(|_| {}).await
}

#[cfg(feature = "sqlite")]
#[test]
fn cache_commit_resumes_waiter_without_rebinding_original_receipt() -> Result<(), Error> {
    run(storage_receipt_race())
}

const LARGE_BLOCK_BYTES: usize = 8 * 1024;

fn large_block() -> Result<Vec<u8>, Fault> {
    // NAMECACHE treats the body as opaque; expand the fixture without changing its key.
    let mut block = PKEY.to_vec();
    block.resize(LARGE_BLOCK_BYTES, 0);
    let length = u32::try_from(block.len()).map_err(|_| Fault::TooLarge)?;
    block[..4].copy_from_slice(&length.to_be_bytes());
    Ok(block)
}

#[test]
fn cache_transfers_large_receive_backing_only_after_reply_credit() -> Result<(), Error> {
    run(async {
        let mut server = Server::new(
            Cache::new(gnunet_namecache::Limits::default())?,
            Limits {
                output_frames: 1,
                ..Limits::default()
            },
            ports(),
        )?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let (mut stream, client) = connect(&mut server, &listener).await?;
        send(
            &mut stream,
            Request::Lookup {
                rid: 1,
                query: PQUERY,
            },
        )
        .await?;
        let block = large_block()?;
        send(
            &mut stream,
            Request::Cache {
                rid: 2,
                expiration: AbsoluteTime::UNIX_EPOCH,
                block: &block,
            },
        )
        .await?;
        read_until(&mut server, client.slot, |peer| {
            peer.input == Input::WaitOutput
        })
        .await?;
        assert_eq!(server.report().handled, 1);
        assert_eq!(server.cache_stats().entries, 0);
        let original = server
            .peers
            .get(client.slot)
            .and_then(|peer| peer.io.frame())
            .and_then(|frame| frame.get(BLOCK_PREFIX..))
            .ok_or(Fault::NotReady)?
            .as_ptr();
        let miss = reply::<BLOCK_PREFIX>(&mut server, &mut stream).await?;
        assert!(matches!(
            Response::decode(&miss)?,
            Response::Lookup {
                rid: 1,
                block: [],
                ..
            }
        ));
        let stored = reply::<RESULT_LEN>(&mut server, &mut stream).await?;
        assert!(matches!(
            Response::decode(&stored)?,
            Response::Cache { rid: 2, result: OK }
        ));
        assert_eq!(server.report().handled, 2);
        assert_eq!(server.cache_stats().entries, 1);
        let stored = server
            .storage
            .ready_mut()?
            .and_then(|store| store.cache.retained_bytes(PQUERY))
            .ok_or(Fault::NotFound)?;
        assert_eq!(stored.as_ptr(), original);
        assert_eq!(stored, block);
        assert_eq!(server.cache_stats().block_bytes, BLOCK_PREFIX + block.len());

        send(
            &mut stream,
            Request::Lookup {
                rid: 3,
                query: PQUERY,
            },
        )
        .await?;
        let answer =
            reply::<{ BLOCK_PREFIX + LARGE_BLOCK_BYTES }>(&mut server, &mut stream).await?;
        assert!(matches!(
            Response::decode(&answer)?,
            Response::Lookup { rid: 3, block: hit, .. } if hit == block
        ));

        server.request_shutdown(ShutdownMode::Soft);
        while server.drive(&[], None, |_| {}).await? != Progress::Stopped {}
        assert_eq!(server.report().closed, 1);
        Ok(())
    })
}

#[cfg(feature = "sqlite")]
#[test]
fn soft_shutdown_drains_commit_after_receive_backing_moved() -> Result<(), Error> {
    run(async {
        let directory = PrivateDirectory::new()?;
        let mut server = Server::open(
            &Backend::Local(LocalStorage::Sqlite(directory.path().join("cache.db"))),
            gnunet_namecache::Limits::default(),
            Limits::default(),
            ports(),
        )
        .await?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let (mut stream, client) = connect(&mut server, &listener).await?;
        let block = large_block()?;
        send(
            &mut stream,
            Request::Cache {
                rid: 1,
                expiration: AbsoluteTime::UNIX_EPOCH,
                block: &block,
            },
        )
        .await?;
        read_until(&mut server, client.slot, |peer| {
            peer.input == Input::Committing
        })
        .await?;
        let peer = server.peers.get(client.slot).ok_or(Fault::NotReady)?;
        assert!(peer.io.frame().is_none());

        server.request_shutdown(ShutdownMode::Soft);
        // Check the peer before the reactor collects the completed worker result.
        let now = server.ports.clock.sample().map_err(Error::Clock)?.now;
        let turn = server.peer(
            &mut std::task::Context::from_waker(std::task::Waker::noop()),
            client.slot,
            now,
            &mut |_| {},
        );
        assert!(turn.is_pending());
        let stored = reply::<RESULT_LEN>(&mut server, &mut stream).await?;
        assert!(matches!(
            Response::decode(&stored)?,
            Response::Cache { rid: 1, result: OK }
        ));
        while server.drive(&[], None, |_| {}).await? != Progress::Stopped {}
        assert_eq!(server.report().closed, 1);
        server.retire_storage(|_| {}).await
    })
}

#[test]
fn queued_lookups_keep_their_bytes_after_replacement_and_deletion() -> Result<(), Error> {
    run(async {
        let mut cache = Cache::new(gnunet_namecache::Limits::default())?;
        cache.insert(PKEY)?;
        let mut replacement = PKEY.to_vec();
        let expiration = Block::decode(PKEY)?.expiration()?;
        let later = AbsoluteTime::from_micros(expiration + 1);
        replacement[104..112].copy_from_slice(&later.to_be_bytes());
        let mut server = Server::new(
            cache,
            Limits {
                // Split inside the prefix and then inside the body.
                io_slice_bytes: 13,
                ..Limits::default()
            },
            ports(),
        )?;
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let (mut reader, reader_id) = connect(&mut server, &listener).await?;
        let (mut writer, writer_id) = connect(&mut server, &listener).await?;

        send(
            &mut reader,
            Request::Lookup {
                rid: 1,
                query: PQUERY,
            },
        )
        .await?;
        read_until(&mut server, reader_id.slot, |peer| {
            peer.io.queued_frames() == 1
        })
        .await?;
        send(
            &mut writer,
            Request::Cache {
                rid: 1,
                expiration: AbsoluteTime::UNIX_EPOCH,
                block: &replacement,
            },
        )
        .await?;
        read_until(&mut server, writer_id.slot, |peer| {
            peer.io.queued_frames() == 1
        })
        .await?;
        send(
            &mut reader,
            Request::Lookup {
                rid: 2,
                query: PQUERY,
            },
        )
        .await?;
        read_until(&mut server, reader_id.slot, |peer| {
            peer.io.queued_frames() == 2
        })
        .await?;
        send(
            &mut writer,
            Request::Delete {
                rid: 2,
                query: PQUERY,
            },
        )
        .await?;
        read_until(&mut server, writer_id.slot, |peer| {
            peer.io.queued_frames() == 2
        })
        .await?;
        send(
            &mut reader,
            Request::Lookup {
                rid: 3,
                query: PQUERY,
            },
        )
        .await?;
        read_until(&mut server, reader_id.slot, |peer| {
            peer.io.queued_frames() == 3
        })
        .await?;
        assert_eq!(server.cache_stats().entries, 0);
        assert_eq!(server.report().written, 0);
        assert_eq!(*server.metrics().values(), [3, 2, 1, 1]);

        found(&mut server, &mut reader, 1).await?;
        let hit = reply::<{ BLOCK_PREFIX + PKEY.len() }>(&mut server, &mut reader).await?;
        assert!(
            matches!(Response::decode(&hit)?, Response::Lookup { rid: 2, expiration, block } if expiration == later && block == replacement)
        );
        let miss = reply::<BLOCK_PREFIX>(&mut server, &mut reader).await?;
        assert!(matches!(
            Response::decode(&miss)?,
            Response::Lookup {
                rid: 3,
                expiration: AbsoluteTime::UNIX_EPOCH,
                block: []
            }
        ));
        let cached = reply::<RESULT_LEN>(&mut server, &mut writer).await?;
        assert!(matches!(
            Response::decode(&cached)?,
            Response::Cache { rid: 1, result: OK }
        ));
        let deleted = reply::<RESULT_LEN>(&mut server, &mut writer).await?;
        assert!(matches!(
            Response::decode(&deleted)?,
            Response::Delete { rid: 2, result: OK }
        ));
        Ok(())
    })
}

#[test]
fn flat_service_requires_an_exclusive_writer_and_rejects_invalid_images() -> Result<(), Error> {
    invalid_and_contended(LocalStorage::Flat)
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_service_requires_an_exclusive_writer_and_rejects_invalid_databases() -> Result<(), Error>
{
    invalid_and_contended(LocalStorage::Sqlite)
}

fn invalid_and_contended(
    local: impl FnOnce(std::path::PathBuf) -> LocalStorage,
) -> Result<(), Error> {
    run(async {
        let directory = PrivateDirectory::new()?;
        let target = directory.path().join("cache.db");
        let backend = Backend::Local(local(target.clone()));
        assert!(matches!(
            Server::open(
                &backend,
                gnunet_namecache::Limits::default(),
                Limits {
                    frame_bytes: 1024,
                    io_slice_bytes: 1024,
                    ..Limits::default()
                },
                ports(),
            )
            .await,
            Err(Error::Protocol(Fault::Capacity))
        ));
        assert!(directory.path().read_dir()?.next().is_none());
        let open = || {
            Server::open(
                &backend,
                gnunet_namecache::Limits::default(),
                Limits::default(),
                ports(),
            )
        };
        let mut first = open().await?;
        assert!(matches!(open().await, Err(Error::Io(_))));
        first.retire_storage(|_| {}).await?;
        open().await?.retire_storage(|_| {}).await?;

        let parent = gnunet_native::filesystem::Directory::open(directory.path())?;
        let name = OsStr::new("cache.db");
        parent.remove_file(name, &parent.open_file(name)?)?;
        let invalid = b"not a NAMECACHE storage file";
        parent.create_private_file(name)?.write_all(invalid)?;
        assert!(matches!(open().await, Err(Error::Io(_))));
        assert_eq!(std::fs::read(&target)?, invalid);
        Ok(())
    })
}

fn run(test: impl Future<Output = Result<(), Error>>) -> Result<(), Error> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?
        .block_on(async {
            tokio::time::timeout(Duration::from_secs(5), test)
                .await
                .map_err(|_| Fault::Deadline)?
        })
}
