//! One pure local model with openly fabricated opaque data/path metadata.
//! No key generation/import/hash, signature, native I/O or runtime actor.
#![cfg(feature = "alloc")]
use core::ops::ControlFlow;
use gnunet_datacache::{
    ANY, AbsoluteTime as Time, Block, Cache, Evicted, EvictionReason, Key, Limits, Memory,
    PathElement, PutKind, PutOutcome, Stats, Storage,
};
use gnunet_types::Error;
fn key(byte: u8) -> Key {
    [byte; 64]
}
fn block<'a>(byte: u8, data: &'a [u8], expiry: u64, path: &'a [PathElement]) -> Block<'a> {
    Block {
        key: key(byte),
        expiration: Time::from_micros(expiry),
        truncation_peer: [0; 32],
        put_path: path,
        data,
        block_type: 5,
        route_options: 0,
    }
}
struct Failing;
impl Storage for Failing {
    type Matches<'a> = core::iter::Empty<Result<Block<'a>, Error>>;
    fn put(&mut self, _: u32, _: Block<'_>, _: Time) -> Result<PutOutcome, Error> {
        Err(Error::Storage)
    }
    fn get(&self, _: Key, _: u32, _: Time) -> Result<Self::Matches<'_>, Error> {
        Err(Error::Io)
    }
    fn get_closest(&self, _: Key, _: u32, _: usize, _: Time) -> Result<Self::Matches<'_>, Error> {
        Err(Error::Io)
    }
    fn expire_before(&mut self, _: Time) -> Result<usize, Error> {
        Err(Error::Storage)
    }
    fn evict_one(&mut self, _: Time) -> Result<Option<Evicted>, Error> {
        Err(Error::Storage)
    }
    fn clear(&mut self) -> Result<usize, Error> {
        Err(Error::Storage)
    }
    fn stats(&self) -> Stats {
        Stats::default()
    }
}
#[test]
fn public_local_cache_contract() -> Result<(), Error> {
    let now = Time::from_micros(50);
    let mut cache = Cache::memory(Limits {
        entries: 8,
        bytes: 16384,
        value_bytes: 256,
        path_elements: 4,
    })?;
    cache.put(9, block(10, b"old", 100, &[]), now)?;
    cache.put(9, block(10, b"fresh", 200, &[]), now)?;
    assert_eq!(cache.count(key(10), ANY, now)?, 2);
    let first = cache
        .get(key(10), 5, now)?
        .next()
        .ok_or(Error::NotFound)??;
    assert_eq!(first.data, b"fresh");
    assert_eq!(
        cache.visit(key(10), ANY, now, |_| ControlFlow::Break(()))?,
        1
    );
    let path = [PathElement {
        signature: [0; 64],
        predecessor: [0; 32],
    }];
    let mut duplicate = block(10, b"old", 80, &path);
    duplicate.truncation_peer = [7; 32];
    duplicate.route_options = 0x80000004;
    assert_eq!(cache.put(3, duplicate, now)?.kind, PutKind::Duplicate);
    let rows: Vec<_> = cache.get(key(10), ANY, now)?.collect::<Result<_, _>>()?;
    assert_eq!(rows[1].expiration, Time::from_micros(100));
    assert!(rows[1].put_path.is_empty());
    assert_eq!(rows[1].truncation_peer, [0; 32]);
    assert_eq!(rows[1].route_options, 0);
    drop(rows);
    assert_eq!(cache.count(key(10), ANY, Time::from_micros(100))?, 2);
    assert_eq!(cache.count(key(10), ANY, Time::from_micros(101))?, 1);
    assert_eq!(cache.expire_before(Time::from_micros(101))?, 1);
    cache.put(9, block(20, b"next", 200, &[]), now)?;
    cache.put(9, block(30, b"last", 200, &[]), now)?;
    let closest: Vec<_> = cache
        .get_closest(key(15), ANY, 3, now)?
        .map(|v| v.map(|b| b.key))
        .collect::<Result<_, _>>()?;
    assert_eq!(closest, vec![key(20), key(30), key(10)]);
    assert_eq!(cache.get_closest(key(20), ANY, 0, now)?.count(), 0);
    let before = cache.stats();
    assert_eq!(
        cache.put(0, block(1, b"expired", 49, &[]), now),
        Err(Error::Timeout)
    );
    assert_eq!(cache.stats(), before);
    let large = [0; 257];
    assert_eq!(
        cache.put(0, block(1, &large, 300, &[]), now),
        Err(Error::TooLarge)
    );
    assert_eq!(cache.stats(), before);

    let policy = Limits {
        entries: 2,
        bytes: 8192,
        value_bytes: 256,
        path_elements: 0,
    };
    let fixed = Memory::new(policy)?.stats().metadata_bytes;
    let mut bounded = Cache::memory(Limits {
        bytes: fixed + 2,
        ..policy
    })?;
    bounded.put(7, block(1, b"a", 100, &[]), now)?;
    bounded.put(2, block(2, b"b", 200, &[]), now)?;
    let admitted = bounded.put(9, block(3, b"c", 200, &[]), now)?;
    assert_eq!(admitted.evicted, 1);
    assert_eq!(bounded.count(key(2), ANY, now)?, 0);
    assert_eq!(bounded.count(key(1), ANY, now)?, 1);
    bounded.put(1, block(4, b"d", 200, &[]), Time::from_micros(101))?;
    assert_eq!(bounded.count(key(1), ANY, now)?, 0);
    assert_eq!(bounded.stats().expired, 1);
    assert!(bounded.stats().accounted_bytes() <= fixed + 2);
    assert_eq!(bounded.clear()?, 2);
    assert_eq!(bounded.stats().data_bytes, 0);
    assert_eq!(bounded.stats().entries, 0);
    // A replaceable backend failure cannot become a fabricated cache miss.
    let failure = Cache::new(Failing);
    assert_eq!(failure.count(key(0), ANY, now), Err(Error::Io));
    Ok(())
}

#[test]
fn duplicate_selects_one_complete_expiry_and_path_context() -> Result<(), Error> {
    let now = Time::from_micros(50);
    let mut cache = Cache::memory(Limits {
        entries: 2,
        bytes: 8192,
        value_bytes: 64,
        path_elements: 4,
    })?;
    // Public opaque tags only; these are not cryptographic signatures or keys.
    let original_path = [PathElement {
        signature: [11; 64],
        predecessor: [12; 32],
    }];
    let replacement_path = [PathElement {
        signature: [21; 64],
        predecessor: [22; 32],
    }; 2];
    let mut original = block(31, b"same", 100, &original_path);
    original.truncation_peer = [13; 32];
    original.route_options = 0x80000004;
    cache.put(1, original, now)?;
    let before = cache.stats();
    let mut incoming = block(31, b"same", 80, &replacement_path);
    incoming.truncation_peer = [23; 32];
    incoming.route_options = 0x40000004;
    let outcome = cache.put(2, incoming, now)?;
    assert_eq!(outcome.kind, PutKind::Duplicate);
    assert_eq!(outcome.evicted, 0);
    let retained = cache
        .get(key(31), ANY, now)?
        .next()
        .ok_or(Error::NotFound)??;
    assert_eq!(retained.expiration, Time::from_micros(100));
    assert_eq!(retained.put_path, &original_path);
    assert_eq!(retained.truncation_peer, [13; 32]);
    assert_eq!(retained.route_options, 0x80000004);
    assert_eq!(cache.stats().path_bytes, before.path_bytes);
    assert_eq!(cache.stats().data_bytes, before.data_bytes);
    assert_eq!(cache.stats().entries, 1);
    incoming.expiration = Time::from_micros(100);
    assert_eq!(cache.put(2, incoming, now)?.kind, PutKind::Duplicate);
    let equal = cache
        .get(key(31), ANY, now)?
        .next()
        .ok_or(Error::NotFound)??;
    assert_eq!(equal.expiration, Time::from_micros(100));
    assert_eq!(equal.put_path, &replacement_path);
    assert_eq!(equal.truncation_peer, [23; 32]);
    assert_eq!(equal.route_options, 0x40000004);
    original.expiration = Time::from_micros(120);
    assert_eq!(cache.put(3, original, now)?.kind, PutKind::Duplicate);
    let newer = cache
        .get(key(31), ANY, now)?
        .next()
        .ok_or(Error::NotFound)??;
    assert_eq!(newer.expiration, Time::from_micros(120));
    assert_eq!(newer.put_path, &original_path);
    assert_eq!(newer.truncation_peer, [13; 32]);
    assert_eq!(newer.route_options, 0x80000004);
    assert_eq!(cache.stats().duplicates, 3);
    Ok(())
}

#[test]
fn eviction_uses_current_time_and_original_serial_after_reuse() -> Result<(), Error> {
    let mut cache = Cache::memory(Limits {
        entries: 5,
        ..Limits::default()
    })?;
    let now = Time::from_micros(20);
    for (byte, distance, expiration) in [
        (40, 9, 20),
        (20, 9, 20),
        (30, 1, 90),
        (10, 1, 90),
        (50, 9, 40),
    ] {
        cache.put(distance, block(byte, b"old", expiration, &[]), now)?;
    }
    let first = cache
        .evict_one(Time::from_micros(21))?
        .ok_or(Error::NotFound)?;
    assert_eq!(
        (first.key, first.reason),
        (key(40), EvictionReason::Expired)
    );
    let second = cache.evict_one(now)?.ok_or(Error::NotFound)?;
    assert_eq!(
        (second.key, second.reason),
        (key(30), EvictionReason::Quota)
    );
    cache.put(9, block(20, b"new", 80, &[]), now)?;
    cache.put(9, block(20, b"fresh", 100, &[]), now)?;
    cache.put(0, block(20, b"old", 80, &[]), now)?;
    let rows = cache
        .get(key(20), ANY, now)?
        .map(|item| item.map(|row| row.data))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(rows, [b"fresh".as_slice(), b"old", b"new"]);
    assert_eq!(cache.expire_before(Time::from_micros(41))?, 1);
    assert_eq!(cache.evict_one(now)?.ok_or(Error::NotFound)?.key, key(10));
    assert_eq!(cache.clear()?, 3);
    assert_eq!(cache.evict_one(now)?, None);
    for byte in 1..=5 {
        cache.put(1, block(byte, b"again", 60, &[]), now)?;
    }
    assert_eq!(cache.put(0, block(6, b"again", 60, &[]), now)?.evicted, 1);
    assert_eq!(cache.count(key(1), ANY, now)?, 0);
    assert_eq!(cache.evict_one(now)?.ok_or(Error::NotFound)?.key, key(6));
    Ok(())
}

#[test]
fn growing_path_protects_duplicate_across_expired_and_quota_victims() -> Result<(), Error> {
    let policy = Limits {
        entries: 6,
        ..Limits::default()
    };
    let fixed = Memory::new(policy)?.stats().metadata_bytes;
    let bytes = fixed + 98;
    let mut cache = Cache::memory(Limits { bytes, ..policy })?;
    let start = Time::UNIX_EPOCH;
    cache.put(0, block(45, b"a", 20, &[]), start)?;
    cache.put(9, block(1, &[1; 32], 10, &[]), start)?;
    cache.put(9, block(99, &[2; 32], 10, &[]), start)?;
    cache.put(1, block(40, &[3; 32], 30, &[]), start)?;
    cache.put(2, block(45, b"b", 80, &[]), start)?;
    let before = cache.stats();
    let path = [PathElement {
        signature: [7; 64],
        predecessor: [8; 32],
    }; 2];
    let now = Time::from_micros(21);
    assert_eq!(
        cache.put(9, block(45, b"a", 80, &path), now),
        Err(Error::TooLarge)
    );
    assert_eq!(cache.stats(), before);
    let outcome = cache.put(9, block(45, b"a", 80, &path[..1]), now)?;
    assert_eq!(
        outcome,
        PutOutcome {
            kind: PutKind::Duplicate,
            evicted: 3
        }
    );
    assert_eq!(cache.stats().accounted_bytes(), bytes);
    assert_eq!((cache.stats().expired, cache.stats().evicted), (2, 1));
    let rows = cache
        .get_closest(key(80), ANY, 6, now)?
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0].data, b"a");
    assert_eq!(rows[0].put_path, &path[..1]);
    assert_eq!(rows[1].data, b"b");
    assert_eq!(
        cache.evict_one(now)?.ok_or(Error::NotFound)?.released_bytes,
        97
    );
    assert_eq!(cache.stats().path_bytes, 0);
    assert_eq!(
        cache
            .get(key(45), ANY, now)?
            .next()
            .ok_or(Error::NotFound)??
            .data,
        b"b"
    );
    Ok(())
}

#[test]
fn zero_slots_reject_even_empty_values_without_effects() -> Result<(), Error> {
    let mut cache = Cache::memory(Limits {
        entries: 0,
        bytes: 0,
        ..Limits::default()
    })?;
    let now = Time::UNIX_EPOCH;
    assert_eq!(
        cache.put(0, block(0, b"", 0, &[]), now),
        Err(Error::Capacity)
    );
    assert_eq!(cache.stats(), Stats::default());
    assert_eq!(cache.get_closest(key(0), ANY, 1, now)?.count(), 0);
    Ok(())
}

#[test]
fn refresh_can_change_the_global_minimum_without_changing_its_local_winner() -> Result<(), Error> {
    let mut cache = Cache::memory(Limits {
        entries: 4,
        ..Limits::default()
    })?;
    let now = Time::UNIX_EPOCH;
    for (byte, expiration) in [(1, 10), (2, 100), (3, 30), (4, 80)] {
        cache.put(7, block(byte, b"value", expiration, &[]), now)?;
    }
    cache.put(0, block(1, b"value", 40, &[]), now)?;
    assert_eq!(cache.evict_one(now)?.ok_or(Error::NotFound)?.key, key(3));
    cache.put(2, block(3, b"again", 20, &[]), now)?;
    cache.put(9, block(3, b"again", 50, &[]), now)?;
    assert_eq!(cache.expire_before(Time::from_micros(41))?, 1);
    assert_eq!(cache.count(key(1), ANY, now)?, 0);
    assert_eq!(cache.evict_one(now)?.ok_or(Error::NotFound)?.key, key(3));
    Ok(())
}

#[test]
fn sparse_slots_survive_reuse_expiry_and_refill_to_the_limit() -> Result<(), Error> {
    let now = Time::UNIX_EPOCH;
    for entries in [1, 2, 7, 16, 31, 65] {
        let mut cache = Cache::memory(Limits {
            entries,
            ..Limits::default()
        })?;
        let fixed = cache.stats().metadata_bytes;
        for count in [1, entries.div_ceil(2), entries] {
            for index in 0..count {
                let byte = u8::try_from(index).map_err(|_| Error::Overflow)?;
                let outcome = cache.put(1, block(byte, &[byte], 20, &[]), now)?;
                assert_eq!(outcome.evicted, 0);
            }
            assert_eq!(cache.stats().accounted_bytes(), fixed + count);
            assert_eq!(cache.expire_before(Time::from_micros(20))?, 0);
            assert_eq!(cache.evict_one(now)?.ok_or(Error::NotFound)?.key, key(0));
            cache.put(0, block(91, b"x", 30, &[]), now)?;
            assert_eq!(cache.expire_before(Time::from_micros(21))?, count - 1);
            assert_eq!(cache.count(key(91), ANY, now)?, 1);
            assert_eq!(cache.clear()?, 1);
            assert_eq!(cache.evict_one(now)?, None);
            assert_eq!(cache.stats().accounted_bytes(), fixed);
        }
    }
    Ok(())
}

#[test]
fn batch_cutoff_follows_priority_until_the_required_bytes_are_released() -> Result<(), Error> {
    let policy = Limits {
        entries: 257,
        ..Limits::default()
    };
    let fixed = Memory::new(policy)?.stats().metadata_bytes;
    let start = Time::UNIX_EPOCH;
    let now = Time::from_micros(10);
    let mut rows = Vec::new();
    for byte in 0_u8..97 {
        let expiration = 7 + u64::from(byte % 11);
        let distance = u32::from(byte % 5);
        let bytes = usize::from(byte % 13);
        rows.push((byte, distance, expiration, bytes));
    }
    let payload: usize = rows.iter().map(|row| row.3).sum();
    let mut ranked = rows.clone();
    ranked.sort_by_key(|&(_, distance, expiration, _)| {
        if expiration < 10 {
            (false, 0, expiration)
        } else {
            (true, distance, expiration)
        }
    });
    for required in [1, 2, 11, 96, 211, payload - 1, payload] {
        let mut cache = Cache::memory(Limits {
            bytes: fixed + payload,
            ..policy
        })?;
        for &(byte, distance, expiration, bytes) in &rows {
            cache.put(
                distance,
                block(byte, &[1; 12][..bytes], expiration, &[]),
                start,
            )?;
        }
        let outcome = cache.put(9, block(255, &vec![2; required], 99, &[]), now)?;
        let mut released = 0;
        let mut victims = 0;
        for &(byte, _, _, bytes) in &ranked {
            let keep = released >= required;
            assert_eq!(cache.count(key(byte), ANY, start)?, usize::from(keep));
            if !keep {
                released += bytes;
                victims += 1;
            }
        }
        assert_eq!(outcome.evicted, victims);
        assert_eq!(cache.stats().data_bytes, payload + required - released);
        for &(byte, _, _, _) in &ranked[victims..] {
            assert_eq!(cache.evict_one(now)?.ok_or(Error::NotFound)?.key, key(byte));
        }
        assert_eq!(cache.evict_one(now)?.ok_or(Error::NotFound)?.key, key(255));
        assert_eq!(cache.evict_one(now)?, None);
    }
    Ok(())
}
