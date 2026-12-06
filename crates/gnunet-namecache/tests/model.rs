//! One focused pure model with preexisting published ciphertext/query fixtures.
//! No private fixture, entropy, key generation, decryption, native I/O or socket.
#![cfg(feature = "alloc")]
use gnunet_namecache::{Block, Cache, InsertOutcome, Limits, OwnedBlock, verify_lookup};
use gnunet_types::Error;
use gnunet_wire::official::{
    AbsoluteTime,
    namecache::{NO, OK, QUERY_LEN, Request, Response, SYSERR},
};
const PKEY: &[u8] = include_bytes!("../../gnunet-gnscrypto/tests/fixtures/pkey_ascii-block.bin");
const PQUERY: &[u8; 64] =
    include_bytes!("../../gnunet-gnscrypto/tests/fixtures/pkey_ascii-query.bin");
const EDKEY: &[u8] = include_bytes!("../../gnunet-gnscrypto/tests/fixtures/edkey_ascii-block.bin");
const EQUERY: &[u8; 64] =
    include_bytes!("../../gnunet-gnscrypto/tests/fixtures/edkey_ascii-query.bin");

#[cfg(feature = "shared-frame")]
#[test]
fn lookup_retains_the_authenticated_receive_allocation() -> Result<(), Error> {
    use gnunet_namecache::verify_lookup_input;
    use gnunet_wire::official::{FrameBuffer, namecache::BLOCK_PREFIX};

    let capacity = BLOCK_PREFIX + EDKEY.len();
    let mut receive = FrameBuffer::zeroed(capacity, 0)?;
    receive[BLOCK_PREFIX..].copy_from_slice(EDKEY);
    let mut input = receive.input();
    input.skip_prefix(BLOCK_PREFIX)?;
    let original = input.bytes().as_ptr();
    let expiration = AbsoluteTime::from_micros(Block::decode(EDKEY)?.expiration()?);

    assert!(matches!(
        verify_lookup_input(PQUERY, expiration, &mut input, capacity),
        Err(Error::Authentication)
    ));
    assert_eq!(input.bytes().as_ptr(), original);

    let signed =
        verify_lookup_input(EQUERY, expiration, &mut input, capacity)?.ok_or(Error::NotFound)?;
    assert!(input.bytes().is_empty());
    assert_eq!(signed.bytes().as_ptr(), original);
    assert_eq!(signed.expiration(), expiration.as_micros());
    assert_eq!(signed.bytes(), EDKEY);
    Ok(())
}

#[cfg(feature = "shared-frame")]
#[test]
fn cache_compacts_receive_backing_when_only_ciphertext_fits() -> Result<(), Error> {
    use gnunet_namecache::Change;
    use gnunet_wire::official::{FrameBuffer, namecache::BLOCK_PREFIX};

    let exact = core::mem::size_of::<OwnedBlock>() + PKEY.len();
    for (bytes, result) in [(exact, OK), (exact - 1, SYSERR)] {
        let mut cache = Cache::new(Limits {
            bytes,
            ..Limits::default()
        })?;
        let mut receive = FrameBuffer::copy_with_prefix(PKEY, BLOCK_PREFIX, 0)?;
        let mut input = receive.input();
        input.skip_prefix(BLOCK_PREFIX)?;
        let (response, change) = cache.apply_cache_frame(7, input)?;
        assert!(matches!(response, Response::Cache { rid: 7, result: actual } if actual == result));
        assert_eq!(&receive[BLOCK_PREFIX..], PKEY);
        if result == OK {
            assert_eq!(change, Some(Change::Upsert(*PQUERY)));
            assert_eq!(cache.retained_bytes(PQUERY), Some(PKEY));
            assert_eq!(cache.stats().accounted_bytes(), exact);
        } else {
            assert_eq!(change, None);
            assert_eq!(cache.stats().accounted_bytes(), 0);
        }
    }
    Ok(())
}

fn opaque_block(tag: u32, expiration: AbsoluteTime) -> Vec<u8> {
    // Storage checks structure only. Changing the carried key and expiration
    // creates distinct cache rows without introducing private signing fixtures.
    let mut bytes = PKEY.to_vec();
    bytes[8..12].copy_from_slice(&tag.to_be_bytes());
    bytes[104..112].copy_from_slice(&expiration.to_be_bytes());
    bytes
}

#[test]
fn metadata_capacity_is_shared_with_ciphertext_and_reclaimed() -> Result<(), Error> {
    let row_bytes = core::mem::size_of::<OwnedBlock>();
    let limits = Limits {
        bytes: 8 * row_bytes + 5 * PKEY.len(),
        ..Limits::default()
    };
    let mut cache = Cache::new(limits)?;
    assert_eq!(cache.stats().accounted_bytes(), 0);
    let mut keys = [[0; QUERY_LEN]; 5];
    let early = AbsoluteTime::from_micros(1);
    for (tag, key) in (0_u32..).zip(&mut keys) {
        let block = OwnedBlock::decode(opaque_block(tag, early))?;
        *key = *block.query();
        assert_eq!(cache.insert_owned(block)?, InsertOutcome::Inserted);
    }
    let before = cache.stats();
    assert!(before.metadata_bytes > keys.len() * row_bytes);
    assert!(before.accounted_bytes() <= limits.bytes);
    let survivor = cache.retained_bytes(&keys[1]).ok_or(Error::NotFound)?;
    let survivor_address = survivor.as_ptr();

    let available = limits.bytes - before.block_bytes - keys.len() * row_bytes;
    let replacement = opaque_block(0, AbsoluteTime::NEVER);
    let mut buffer = Vec::with_capacity(replacement.len() + available);
    buffer.extend_from_slice(&replacement);
    assert_eq!(
        cache.insert_owned(OwnedBlock::decode(buffer)?)?,
        InsertOutcome::Replaced
    );
    let full = cache.stats();
    assert_eq!(full.accounted_bytes(), limits.bytes);
    assert!(full.metadata_bytes < before.metadata_bytes);
    assert_eq!(cache.insert(&opaque_block(5, early)), Err(Error::Capacity));
    assert_eq!(cache.stats(), full);
    assert_eq!(cache.retained_bytes(&keys[0]), Some(replacement.as_slice()));

    for key in [&keys[0], &keys[2], &keys[3], &keys[4]] {
        assert!(cache.delete(key));
    }
    assert!(cache.stats().metadata_bytes < full.metadata_bytes);
    assert_eq!(
        cache
            .retained_bytes(&keys[1])
            .ok_or(Error::NotFound)?
            .as_ptr(),
        survivor_address
    );
    assert!(cache.delete(&keys[1]));
    assert_eq!(cache.stats().accounted_bytes(), 0);
    Ok(())
}

#[test]
fn expiry_batch_commits_before_removing_only_the_selected_keys() -> Result<(), Error> {
    let cutoff = AbsoluteTime::from_micros(3);
    let mut cache = Cache::new(Limits::default())?;
    let mut expired = [[0; QUERY_LEN]; 2];
    for (tag, key) in (1_u32..).zip(&mut expired) {
        let bytes = opaque_block(tag, AbsoluteTime::from_micros(u64::from(tag)));
        let block = OwnedBlock::decode(bytes)?;
        *key = *block.query();
        cache.insert_owned(block)?;
    }
    expired.sort_unstable();
    let equal = opaque_block(3, cutoff);
    let live = opaque_block(4, AbsoluteTime::NEVER);
    let equal_key = Block::decode(&equal)?.query()?;
    let live_key = Block::decode(&live)?.query()?;
    cache.insert(&equal)?;
    cache.insert(&live)?;
    let before = cache.stats();
    let mut scratch = [[0; QUERY_LEN]; 1];

    assert_eq!(
        cache.expire_batch(cutoff, &mut scratch, |keys| {
            assert_eq!(keys, &expired[..1]);
            Err(Error::Storage)
        }),
        Err(Error::Storage)
    );
    assert_eq!(cache.stats(), before);
    assert!(
        expired
            .iter()
            .all(|key| cache.retained_bytes(key).is_some())
    );
    assert_eq!(
        cache.expire_batch(cutoff, &mut [], |_| Err(Error::Storage)),
        Ok(0)
    );

    for (i, key) in expired.iter().enumerate() {
        assert_eq!(
            cache.expire_batch(cutoff, &mut scratch, |keys| {
                assert_eq!(keys, core::slice::from_ref(key));
                Ok::<_, Error>(())
            })?,
            1
        );
        assert!(cache.retained_bytes(key).is_none());
        for pending in &expired[i + 1..] {
            assert!(cache.retained_bytes(pending).is_some());
        }
    }
    assert_eq!(
        cache.expire_batch(cutoff, &mut scratch, |_| Err(Error::Storage)),
        Ok(0)
    );
    assert_eq!(cache.retained_bytes(&equal_key), Some(equal.as_slice()));
    assert_eq!(cache.retained_bytes(&live_key), Some(live.as_slice()));
    Ok(())
}

#[test]
fn owned_block_keeps_its_allocation_and_charges_its_capacity() -> Result<(), Error> {
    let limits = Limits {
        entries: 1,
        bytes: 512,
        block_bytes: 512,
    };
    let mut cache = Cache::new(limits)?;
    let mut ciphertext = Vec::with_capacity(PKEY.len() + 16);
    ciphertext.extend_from_slice(PKEY);
    let (allocation, capacity) = (ciphertext.as_ptr(), ciphertext.capacity());
    let owned = OwnedBlock::decode(ciphertext)?;
    assert_eq!(owned.query(), PQUERY);
    assert_eq!(cache.insert_owned(owned)?, InsertOutcome::Inserted);
    assert_eq!(cache.stats().block_bytes, capacity);
    let retained = cache.retained_block(PQUERY).ok_or(Error::NotFound)?;
    let initial_expiration = Block::decode(PKEY)?.expiration()?;
    assert_eq!(retained.as_bytes().as_ptr(), allocation);
    assert_eq!(retained.expiration().as_micros(), initial_expiration);

    let mut replacement = Vec::with_capacity(limits.bytes);
    replacement.extend_from_slice(PKEY);
    let expiration = initial_expiration + 1;
    replacement[104..112].copy_from_slice(&expiration.to_be_bytes());
    assert_eq!(
        cache.insert_owned(OwnedBlock::decode(replacement)?),
        Err(Error::Capacity)
    );
    let retained = cache.retained_block(PQUERY).ok_or(Error::NotFound)?;
    assert_eq!(retained.as_bytes(), PKEY);
    assert_eq!(retained.expiration().as_micros(), initial_expiration);
    assert_eq!(cache.stats().block_bytes, capacity);
    Ok(())
}

#[cfg(feature = "shared-frame")]
#[test]
fn released_lookup_allows_reuse_without_sharing_spare_capacity() -> Result<(), Error> {
    let mut cache = Cache::new(Limits::default())?;
    cache.insert(PKEY)?;
    let (_, mut view) = cache.lookup_frame(PQUERY).ok_or(Error::NotFound)?;
    let held = view.try_share_within(PKEY.len())?.ok_or(Error::Capacity)?;
    assert_eq!(held.bytes().as_ptr(), view.bytes().as_ptr());
    let address = held.bytes().as_ptr();
    drop(held);

    let mut shorter = PKEY[..PKEY.len() - 1].to_vec();
    let len = shorter.len();
    shorter[..4].copy_from_slice(
        &u32::try_from(len)
            .map_err(|_| Error::TooLarge)?
            .to_be_bytes(),
    );
    assert_eq!(cache.insert(&shorter)?, InsertOutcome::Replaced);
    assert_eq!(cache.stats().block_bytes, PKEY.len());
    let (_, mut view) = cache.lookup_frame(PQUERY).ok_or(Error::NotFound)?;
    assert_eq!(view.bytes().as_ptr(), address);
    assert_eq!(view.bytes(), shorter);
    assert!(view.try_share_within(len)?.is_none());
    assert_eq!(cache.insert(PKEY)?, InsertOutcome::Replaced);
    assert_eq!(
        cache
            .retained_bytes(PQUERY)
            .ok_or(Error::NotFound)?
            .as_ptr(),
        address
    );
    Ok(())
}

#[test]
fn official_namecache_block_model() -> Result<(), Error> {
    let original = Block::decode(PKEY)?;
    let expiry = AbsoluteTime::from_micros(original.expiration()?);
    // Both official key constructions need public-only cache-client verification.
    for (query, bytes) in [(PQUERY, PKEY), (EQUERY, EDKEY)] {
        let block = Block::decode(bytes)?;
        block.verify_signature()?;
        assert_eq!(block.query()?, *query);
        assert!(
            verify_lookup(query, AbsoluteTime::from_micros(block.expiration()?), bytes)?.is_some()
        );
    }
    assert!(verify_lookup(PQUERY, AbsoluteTime::UNIX_EPOCH, b"ignored-tail")?.is_none());
    assert!(matches!(
        verify_lookup(EQUERY, expiry, PKEY),
        Err(Error::Authentication)
    ));
    assert!(matches!(
        verify_lookup(
            PQUERY,
            AbsoluteTime::from_micros(expiry.as_micros() + 1),
            PKEY
        ),
        Err(Error::Malformed)
    ));
    let mut frame = [0x55; 512];
    let n = Request::Cache {
        rid: 0x01020304,
        expiration: AbsoluteTime::UNIX_EPOCH,
        block: PKEY,
    }
    .encode(&mut frame)?;
    assert_eq!(n, 192);
    assert_eq!(
        &frame[..16],
        &[0, 192, 1, 177, 1, 2, 3, 4, 0, 0, 0, 0, 0, 0, 0, 0]
    );
    assert!(matches!(
        Request::decode(&frame[..n])?,
        Request::Cache {
            rid: 0x01020304,
            ..
        }
    ));
    let n = Request::Lookup {
        rid: 5,
        query: PQUERY,
    }
    .encode(&mut frame)?;
    assert_eq!(n, 72);
    assert_eq!(&frame[..8], &[0, 72, 1, 175, 0, 0, 0, 5]);
    assert!(matches!(
        Request::decode(&frame[..n])?,
        Request::Lookup { rid: 5, .. }
    ));
    let n = Response::Delete { rid: 7, result: -7 }.encode(&mut frame)?;
    assert_eq!(n, 12);
    assert_eq!(
        &frame[..12],
        &[0, 12, 7, 59, 0, 0, 0, 7, 255, 255, 255, 249]
    );
    assert!(matches!(
        Response::decode(&frame[..n])?,
        Response::Delete { rid: 7, result: -7 }
    ));
    let n = Response::Lookup {
        rid: 8,
        expiration: AbsoluteTime::UNIX_EPOCH,
        block: b"ignored",
    }
    .encode(&mut frame)?;
    assert!(matches!(
        Response::decode(&frame[..n])?,
        Response::Lookup {
            rid: 8,
            block: b"ignored",
            ..
        }
    ));

    let mut cache = Cache::new(Limits {
        entries: 1,
        bytes: 1024,
        block_bytes: 512,
    })?;
    assert_eq!(cache.insert(PKEY)?, InsertOutcome::Inserted);
    assert_eq!(cache.insert(PKEY)?, InsertOutcome::AlreadyPresent);
    let mut older = PKEY.to_vec();
    older[104..112].copy_from_slice(&(expiry.as_micros() - 1).to_be_bytes());
    assert_eq!(cache.insert(&older)?, InsertOutcome::RetainedNewer);
    assert_eq!(
        cache.lookup(PQUERY)?.ok_or(Error::NotFound)?.as_bytes(),
        PKEY
    );
    assert!(matches!(
        cache.handle(Request::Cache {
            rid: 9,
            expiration: AbsoluteTime::NEVER,
            block: EDKEY
        })?,
        Response::Cache {
            rid: 9,
            result: SYSERR
        }
    ));
    assert_eq!(cache.stats().entries, 1);
    let mut newer = PKEY.to_vec();
    newer[104..112].copy_from_slice(&(expiry.as_micros() + 2).to_be_bytes());
    // Mutated unsigned ciphertext is only the opaque backend model, not a
    // cryptographic acceptance vector. A client still rejects invalid signatures.
    assert_eq!(cache.insert(&newer)?, InsertOutcome::Replaced);
    assert_eq!(
        cache.expire_before(AbsoluteTime::from_micros(expiry.as_micros() + 2)),
        0
    );
    assert_eq!(
        cache.expire_before(AbsoluteTime::from_micros(expiry.as_micros() + 3)),
        1
    );
    assert!(matches!(
        cache.handle(Request::Lookup {
            rid: 10,
            query: PQUERY
        })?,
        Response::Lookup {
            rid: 10,
            expiration: AbsoluteTime::UNIX_EPOCH,
            block: b""
        }
    ));
    assert!(matches!(
        cache.handle(Request::Delete {
            rid: 11,
            query: PQUERY
        })?,
        Response::Delete {
            rid: 11,
            result: NO
        }
    ));
    assert!(matches!(
        cache.handle(Request::Cache {
            rid: 12,
            expiration: AbsoluteTime::NEVER,
            block: PKEY
        })?,
        Response::Cache {
            rid: 12,
            result: OK
        }
    ));
    assert_eq!(
        cache.lookup(PQUERY)?.ok_or(Error::NotFound)?.expiration()?,
        expiry.as_micros()
    );
    assert!(matches!(
        cache.handle(Request::Delete {
            rid: 13,
            query: PQUERY
        })?,
        Response::Delete {
            rid: 13,
            result: OK
        }
    ));
    Ok(())
}
