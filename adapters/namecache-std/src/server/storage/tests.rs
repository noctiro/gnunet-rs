use super::*;
use crate::{
    dispatch,
    server::{Error as HostError, Origin},
    test_support::{EDKEY, PKEY, PQUERY, PrivateDirectory},
};
use gnunet_namecache::{Block, Limits};
use gnunet_wire::official::{
    AbsoluteTime,
    namecache::{OK, Request, Response},
};
use std::future::poll_fn;

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Verify the single storage owner, original reply and retained allocation"
)]
fn file_commit_holds_cache_and_reply_until_completion() -> Result<(), HostError> {
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async {
            let directory = PrivateDirectory::new()?;
            let limits = Limits::default();
            let (files, mut cache) =
                Files::open(directory.path(), limits, AbsoluteTime::UNIX_EPOCH)?;
            let request = Request::Cache {
                rid: 17,
                expiration: AbsoluteTime::UNIX_EPOCH,
                block: PKEY,
            };
            let (reply, change) = dispatch::mutate(&mut cache, request, |_| {})?;
            let change = change.ok_or(Error::NotReady)?;
            let allocation = cache
                .retained_bytes(PQUERY)
                .ok_or(Error::NotReady)?
                .as_ptr();
            let stats = cache.stats();
            let mut storage = Storage::new(cache, Some(files));
            let mut sources = gnunet_resources::PackedSlots::new(1)?;
            sources.reserve_slot()?;
            let slot = sources
                .insert_reserved(())
                .map_err(|rejected| rejected.reason)?;
            storage.submit(Work::Request {
                change,
                pending: PendingMutation {
                    slot,
                    origin: Origin {
                        client: 4,
                        write: 7,
                        rid: 17,
                    },
                    reply,
                },
            })?;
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
            drop(storage);

            let (_, recovered) = Files::open(directory.path(), limits, AbsoluteTime::UNIX_EPOCH)?;
            assert_eq!(recovered.retained_bytes(PQUERY), Some(PKEY));
            Ok(())
        })
}

#[test]
#[expect(
    clippy::panic_in_result_fn,
    reason = "Check actual expiry results in memory and on restart"
)]
fn expiry_uses_the_submitted_cutoff_and_removes_the_persistent_record() -> Result<(), HostError> {
    tokio::runtime::Builder::new_current_thread()
        .build()?
        .block_on(async {
            let directory = PrivateDirectory::new()?;
            let limits = Limits::default();
            let (files, mut cache) =
                Files::open(directory.path(), limits, AbsoluteTime::UNIX_EPOCH)?;
            let cutoff = AbsoluteTime::from_micros(Block::decode(PKEY)?.expiration()? + 1);
            let mut equal = EDKEY.to_vec();
            equal[104..112].copy_from_slice(&cutoff.to_be_bytes());
            let equal_key = Block::decode(&equal)?.query()?;
            for (key, bytes) in [(PQUERY, PKEY), (&equal_key, equal.as_slice())] {
                cache.insert(bytes)?;
                files.commit(&cache, Change::Upsert(*key))?;
            }

            let mut storage = Storage::new(cache, Some(files));
            storage.submit(Work::Expiry { cutoff })?;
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
            drop(storage);

            // Recover at an earlier time so recovery itself cannot hide a
            // record the expiry commit failed to delete.
            let (_, recovered) = Files::open(directory.path(), limits, AbsoluteTime::UNIX_EPOCH)?;
            assert!(recovered.retained_bytes(PQUERY).is_none());
            assert_eq!(recovered.retained_bytes(&equal_key), Some(equal.as_slice()));
            Ok(())
        })
}
