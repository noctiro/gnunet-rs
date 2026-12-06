use super::*;
#[cfg(feature = "sqlite")]
use crate::test_support::EDKEY;
use crate::{
    dispatch::{self, Mutation},
    server::{Error as HostError, Origin},
    test_support::{PKEY, PQUERY, PrivateDirectory},
};
#[cfg(feature = "sqlite")]
use gnunet_namecache::Block;
use gnunet_namecache::Limits;
#[cfg(feature = "sqlite")]
use gnunet_wire::official::namecache::{OK, Response};
#[cfg(feature = "sqlite")]
use std::future::poll_fn;

fn flat(directory: &PrivateDirectory) -> LocalStorage {
    LocalStorage::Flat(directory.path().join("cache.db"))
}

async fn recover(backend: LocalStorage, limits: Limits) -> io::Result<Storage> {
    Storage::open_local(backend, limits, AbsoluteTime::UNIX_EPOCH).await
}

fn pending(reply: dispatch::Receipt) -> Result<PendingMutation, HostError> {
    let mut sources = gnunet_resources::PackedSlots::new(1)?;
    sources.reserve_slot()?;
    let slot = sources
        .insert_reserved(())
        .map_err(|rejected| rejected.reason)?;
    Ok(PendingMutation {
        slot,
        origin: Origin {
            client: 4,
            write: 7,
            rid: 17,
        },
        reply,
    })
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_commit_holds_cache_and_reply_until_completion() -> Result<(), HostError> {
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async {
            let directory = PrivateDirectory::new()?;
            let limits = Limits::default();
            let backend = LocalStorage::Sqlite(directory.path().join("cache.db"));
            let mut storage = recover(backend.clone(), limits).await?;
            let ready = storage.ready_mut()?.ok_or(Error::NotReady)?;
            let (reply, change) =
                dispatch::mutate(&mut ready.cache, 17, Mutation::Cache(PKEY.into()), |_| {})?;
            let change = change.ok_or(Error::NotReady)?;
            let allocation = ready
                .cache
                .retained_bytes(PQUERY)
                .ok_or(Error::NotReady)?
                .as_ptr();
            let stats = storage.stats();
            let request = pending(reply)?;
            let slot = request.slot;
            assert!(storage.record(change, request)?.is_none());
            assert!(storage.ready_mut()?.is_none());
            assert_eq!(storage.stats(), stats);

            let Some(CompletedWork::Request(pending)) = poll_fn(|cx| storage.poll(cx)).await?
            else {
                return Err(Error::NotReady.into());
            };
            assert_eq!(
                (pending.slot, pending.origin.client, pending.origin.write),
                (slot, 4, 7)
            );
            assert!(matches!(
                Response::decode(pending.reply.frame.bytes())?,
                Response::Cache {
                    rid: 17,
                    result: OK
                }
            ));
            let ready = storage.ready_mut()?.ok_or(Error::NotReady)?;
            let block = ready.cache.retained_bytes(PQUERY).ok_or(Error::NotReady)?;
            assert_eq!(block.as_ptr(), allocation);
            assert_eq!(block, PKEY);
            storage.close().await?;

            let mut restarted = recover(backend, limits).await?;
            let ready = restarted.ready_mut()?.ok_or(Error::NotReady)?;
            assert_eq!(ready.cache.retained_bytes(PQUERY), Some(PKEY));
            restarted.close().await?;
            Ok(())
        })
}

#[test]
fn flat_publishes_only_at_close_and_keeps_the_latest_write() -> Result<(), HostError> {
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async {
            let directory = PrivateDirectory::new()?;
            let backend = flat(&directory);
            let limits = Limits::default();
            let mut previous = PKEY.to_vec();
            previous[104..112].copy_from_slice(&(u64::MAX - 1).to_be_bytes());
            let write = |storage: &mut Storage, block: &[u8]| -> Result<(), HostError> {
                let ready = storage.ready_mut()?.ok_or(Error::NotReady)?;
                let (reply, change) =
                    dispatch::mutate(&mut ready.cache, 17, Mutation::Cache(block.into()), |_| {})?;
                assert_eq!(ready.cache.retained_bytes(PQUERY), Some(block));
                let change = change.ok_or(Error::NotReady)?;
                assert!(storage.record(change, pending(reply)?)?.is_some());
                Ok(())
            };
            let mut initial = recover(backend.clone(), limits).await?;
            write(&mut initial, &previous)?;
            initial.close().await?;

            let mut interrupted = recover(backend.clone(), limits).await?;
            write(&mut interrupted, PKEY)?;
            drop(interrupted);

            let mut graceful = recover(backend.clone(), limits).await?;
            let ready = graceful.ready_mut()?.ok_or(Error::NotReady)?;
            assert_eq!(
                ready.cache.retained_bytes(PQUERY),
                Some(previous.as_slice())
            );
            write(&mut graceful, PKEY)?;
            graceful.close().await?;

            let mut restarted = recover(backend, limits).await?;
            let ready = restarted.ready_mut()?.ok_or(Error::NotReady)?;
            assert_eq!(ready.cache.retained_bytes(PQUERY), Some(PKEY));
            restarted.close().await?;
            Ok(())
        })
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_expiry_uses_the_submitted_cutoff_and_removes_the_persistent_record()
-> Result<(), HostError> {
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async {
            let directory = PrivateDirectory::new()?;
            let path = directory.path().join("cache.db");
            let backend = LocalStorage::Sqlite(path.clone());
            let limits = Limits::default();
            let (mut db, mut cache) =
                sqlite::Sqlite::open(&path, limits, AbsoluteTime::UNIX_EPOCH)?;
            let cutoff = AbsoluteTime::from_micros(Block::decode(PKEY)?.expiration()? + 1);
            let mut equal = EDKEY.to_vec();
            equal[104..112].copy_from_slice(&cutoff.to_be_bytes());
            let equal_key = Block::decode(&equal)?.query()?;
            for (key, bytes) in [(PQUERY, PKEY), (&equal_key, equal.as_slice())] {
                cache.insert(bytes)?;
                db.commit(&cache, Change::Upsert(*key))?;
            }

            let mut storage = Storage::ready(
                cache,
                Backend::Transactional(Transactional::Sqlite(Box::new(db))),
            );
            assert!(storage.expire(cutoff)?.is_none());
            assert!(matches!(
                poll_fn(|cx| storage.poll(cx)).await?,
                Some(CompletedWork::Expiry { cutoff: sampled, removed: 1 }) if sampled == cutoff
            ));
            let ready = storage.ready_mut()?.ok_or(Error::NotReady)?;
            assert!(ready.cache.retained_bytes(PQUERY).is_none());
            assert_eq!(
                ready.cache.retained_bytes(&equal_key),
                Some(equal.as_slice())
            );
            storage.close().await?;

            // Recover at an earlier time so recovery itself cannot hide a
            // record the expiry commit failed to delete.
            let mut restarted = recover(backend, limits).await?;
            let ready = restarted.ready_mut()?.ok_or(Error::NotReady)?;
            assert!(ready.cache.retained_bytes(PQUERY).is_none());
            assert_eq!(
                ready.cache.retained_bytes(&equal_key),
                Some(equal.as_slice())
            );
            restarted.close().await?;
            Ok(())
        })
}

#[cfg(feature = "sqlite")]
#[test]
fn sqlite_recovery_checks_expired_rows_before_retiring_them() -> Result<(), HostError> {
    let directory = PrivateDirectory::new()?;
    let path = directory.path().join("cache.db");
    let limits = Limits::default();
    let (mut db, mut cache) = sqlite::Sqlite::open(&path, limits, AbsoluteTime::UNIX_EPOCH)?;
    let expired = Block::decode(PKEY)?.expiration()?;
    let cutoff = AbsoluteTime::from_micros(expired + 1);
    let mut live = EDKEY.to_vec();
    live[104..112].copy_from_slice(&cutoff.as_micros().to_be_bytes());
    let live_key = Block::decode(&live)?.query()?;
    for (key, bytes) in [(PQUERY, PKEY), (&live_key, live.as_slice())] {
        cache.insert(bytes)?;
        db.commit(&cache, Change::Upsert(*key))?;
    }
    db.close()?;

    let update_expiry = |expiration: u64| -> io::Result<()> {
        let raw = rusqlite::Connection::open(&path).map_err(io::Error::other)?;
        let changed = raw
            .execute(
                "UPDATE blocks SET expiration = ?1 WHERE query = ?2",
                [expiration.to_be_bytes().as_slice(), PQUERY.as_slice()],
            )
            .map_err(io::Error::other)?;
        assert_eq!(changed, 1);
        Ok(())
    };
    update_expiry(expired - 1)?;
    assert!(sqlite::Sqlite::open(&path, limits, cutoff).is_err());
    update_expiry(expired)?;

    let (db, cache) = sqlite::Sqlite::open(&path, limits, cutoff)?;
    assert!(cache.retained_bytes(PQUERY).is_none());
    assert_eq!(cache.retained_bytes(&live_key), Some(live.as_slice()));
    db.close()?;

    let (db, cache) = sqlite::Sqlite::open(&path, limits, AbsoluteTime::UNIX_EPOCH)?;
    assert!(cache.retained_bytes(PQUERY).is_none());
    assert_eq!(cache.retained_bytes(&live_key), Some(live.as_slice()));
    db.close()?;
    Ok(())
}
