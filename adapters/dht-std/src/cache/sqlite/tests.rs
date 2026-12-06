use super::*;
use gnunet_wire::official::{
    MAX_MESSAGE_SIZE,
    dht::{PATH_ELEMENT_LEN, RESULT_FIXED_LEN},
};

fn limits() -> CacheLimits {
    CacheLimits {
        records: 8,
        payload_bytes: 32,
        path_bytes: 2 * PATH_ELEMENT_LEN,
        block_bytes: 8,
        approximate_keys: 2,
        reply_bytes: 2 * MAX_MESSAGE_SIZE,
    }
}

fn key(suffix: u8) -> [u8; 64] {
    let mut key = [0; 64];
    key[63] = suffix;
    key
}

fn row(key: [u8; 64], marker: u8, len: usize, expiration: u64) -> CacheRow {
    CacheRow {
        key,
        kind: u32::MAX - 1,
        options: 0,
        expiration,
        hash: [marker; 64],
        payload: vec![marker; len],
        put_path: Vec::new(),
        truncated_peer: None,
        routing_identity: None,
    }
}

fn lookup(key: [u8; 64], now: u64) -> CacheLookup {
    CacheLookup {
        key,
        kind: 0,
        approximate: false,
        now,
    }
}

#[test]
fn both_locations_are_volatile_and_preserve_route_metadata() -> Result<()> {
    for location in [Location::Memory, Location::Temporary] {
        let stopping = Arc::new(AtomicBool::new(false));
        let mut cache = Sqlite::open(location, limits(), Arc::clone(&stopping))?;
        let identity = [9; 32];
        let mut offer = row(key(0x81), 1, 1, u64::MAX - 1);
        assert!(cache.store(&offer, 10, identity)?);
        offer.expiration = u64::MAX;
        offer.options = u32::MAX;
        offer.put_path = vec![0x42; PATH_ELEMENT_LEN];
        offer.truncated_peer = Some([7; 32]);
        offer.routing_identity = Some(identity);
        assert!(cache.store(&offer, 10, identity)?);
        assert!(cache.store(&row(key(0x81), 2, 1, 20), 10, identity)?);
        assert!(cache.store(&row(key(0xfe), 3, 1, 20), 10, identity)?);
        assert!(cache.store(&row(key(0x7f), 4, 1, 20), 10, identity)?);
        assert!(cache.store(&row(key(0x00), 5, 1, 20), 10, identity)?);

        let exact = cache.lookup(CacheLookup {
            kind: offer.kind,
            ..lookup(offer.key, u64::MAX)
        })?;
        let [actual] = exact.as_slice() else {
            return Err(Error::QueryReturnedNoRows);
        };
        assert_eq!(actual.expiration, offer.expiration);
        assert_eq!(actual.options, offer.options);
        assert_eq!(actual.put_path, offer.put_path);
        assert_eq!(actual.truncated_peer, offer.truncated_peer);
        assert_eq!(actual.routing_identity, offer.routing_identity);
        assert_eq!(actual.payload, offer.payload);

        let approximate = cache.lookup(CacheLookup {
            approximate: true,
            ..lookup(key(0x80), 20)
        })?;
        let keys: Vec<_> = approximate.iter().map(|row| row.key).collect();
        assert_eq!(keys, [key(0x81), key(0x81), key(0xfe)]);
        assert!(
            cache
                .lookup(CacheLookup {
                    kind: 99,
                    ..lookup(offer.key, 20)
                })?
                .is_empty()
        );
        cache.close()?;

        let reopened = Sqlite::open(location, limits(), stopping)?;
        assert!(reopened.lookup(lookup(offer.key, 20))?.is_empty());
        reopened.close()?;
    }
    Ok(())
}

#[test]
fn refused_eviction_rolls_back_and_expired_rows_are_reclaimed() -> Result<()> {
    let mut cache = Sqlite::open(
        Location::Memory,
        CacheLimits {
            records: 3,
            payload_bytes: 4,
            ..limits()
        },
        Arc::new(AtomicBool::new(false)),
    )?;
    let identity = [8; 32];
    let anchor = peer_key(&identity);
    let mut weak = anchor;
    weak[0] ^= 0x80;
    let mut middle = anchor;
    middle[0] ^= 0x40;
    assert!(cache.store(&row(weak, 1, 2, 30), 10, identity)?);
    assert!(cache.store(&row(anchor, 2, 2, 40), 10, identity)?);
    // A weaker eligible victim alone cannot make space for this offer.
    assert!(!cache.store(&row(middle, 3, 3, 50), 10, identity)?);
    assert_eq!(cache.lookup(lookup(weak, 10))?.len(), 1);
    assert_eq!(cache.lookup(lookup(anchor, 10))?.len(), 1);
    assert!(cache.lookup(lookup(middle, 10))?.is_empty());
    assert!(cache.store(&row(middle, 3, 3, 50), 41, identity)?);
    assert!(cache.lookup(lookup(weak, 10))?.is_empty());
    assert!(cache.lookup(lookup(anchor, 10))?.is_empty());
    assert_eq!(cache.lookup(lookup(middle, 41))?.len(), 1);
    cache.close()
}

#[test]
fn reply_budget_bypasses_large_rows_and_stop_interrupts_sql() -> Result<()> {
    let stopping = Arc::new(AtomicBool::new(false));
    let mut cache = Sqlite::open(
        Location::Memory,
        CacheLimits {
            reply_bytes: RESULT_FIXED_LEN + 1,
            ..limits()
        },
        Arc::clone(&stopping),
    )?;
    let identity = [7; 32];
    let target = key(0x01);
    assert!(cache.store(&row(target, 1, 8, 50), 10, identity)?);
    let mut too_large = row(target, 2, 1, 45);
    too_large.truncated_peer = Some([3; 32]);
    assert!(cache.store(&too_large, 10, identity)?);
    assert!(cache.store(&row(target, 3, 1, 40), 10, identity)?);
    let found = cache.lookup(lookup(target, 10))?;
    let [found] = found.as_slice() else {
        return Err(Error::QueryReturnedNoRows);
    };
    assert_eq!(found.payload, [3]);

    stopping.store(true, Ordering::Relaxed);
    let native = cache.db.query_row(
        "WITH RECURSIVE steps(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM steps WHERE n<1000000)
         SELECT sum(n) FROM steps",
        [],
        |row| row.get::<_, i64>(0),
    );
    assert!(
        matches!(native, Err(Error::SqliteFailure(error, _)) if error.code == ffi::ErrorCode::OperationInterrupted)
    );
    cache.close()
}
