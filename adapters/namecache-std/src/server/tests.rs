use super::{Client, Error, Event, Fault, Input, Limits, Listener, Peer, Ports, Progress, Server};
use crate::test_support::{PKEY, PQUERY, PrivateDirectory};
use gnunet_namecache::{Block, Cache};
use gnunet_resources::PackedSlot;
use gnunet_service_runtime::{
    clock::SystemClock,
    credentials::UnixAccess,
    service::{ServiceOptions, ShutdownMode},
};
use gnunet_wire::official::{
    AbsoluteTime,
    namecache::{BLOCK_PREFIX, OK, RESULT_LEN, Request, Response},
};
use std::{
    future::{Future, poll_fn},
    net::Ipv4Addr,
    pin::pin,
    sync::Arc,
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
    let mut response = [0; SIZE];
    {
        let mut read = pin!(stream.read_exact(&mut response));
        poll_fn(|cx| {
            if let Poll::Ready(read) = read.as_mut().poll(cx) {
                return Poll::Ready(read.map(|_| ()).map_err(Error::Io));
            }
            match server.poll(cx, &[], None, &mut |_| {}) {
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
        let result = server.read_peer(cx, slot, &mut |_| {});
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

async fn storage_receipt_race() -> Result<(), Error> {
    let directory = PrivateDirectory::new()?;
    let mut server = Server::new_persistent(
        directory.path().to_owned(),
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

    // Retire the sender before its real file result is collected. The table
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
    found(&mut server, &mut replacement, 19).await
}

#[test]
fn cache_commit_resumes_waiter_without_rebinding_original_receipt() -> Result<(), Error> {
    run(storage_receipt_race())
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert bounded native reply order and retirement"
)]
fn mutation_waits_for_reply_credit_before_changing_cache() -> Result<(), Error> {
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
        send(
            &mut stream,
            Request::Cache {
                rid: 2,
                expiration: AbsoluteTime::UNIX_EPOCH,
                block: PKEY,
            },
        )
        .await?;
        read_until(&mut server, client.slot, |peer| {
            peer.input == Input::WaitOutput
        })
        .await?;
        assert_eq!(server.report().handled, 1);
        assert_eq!(server.cache_stats().entries, 0);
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

        server.request_shutdown(ShutdownMode::Soft);
        while server.drive(&[], None, |_| {}).await? != Progress::Stopped {}
        assert_eq!(server.report().closed, 1);
        Ok(())
    })
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "assert queued snapshots across cache changes"
)]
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
