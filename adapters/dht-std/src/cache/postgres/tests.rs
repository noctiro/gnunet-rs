use super::*;
use gnunet_config::Configuration;
use gnunet_dht::service::CacheLookup;
use gnunet_wire::official::dht::{PATH_ELEMENT_LEN, RESULT_FIXED_LEN, TRUNCATED_PEER_LEN};
use std::{error::Error as StdError, future, io};

async fn open(settings: &Settings, limits: CacheLimits) -> Result<Postgres, OperationError> {
    Postgres::open(settings, limits, future::pending())
        .await?
        .ok_or_else(|| failure("test setup unexpectedly stopped", Error::Closed))
}

fn limits() -> CacheLimits {
    CacheLimits {
        records: 8,
        payload_bytes: 32,
        path_bytes: 2 * PATH_ELEMENT_LEN,
        block_bytes: 8,
        approximate_keys: 2,
        reply_bytes: 8 * 1024,
    }
}

fn key(suffix: u8) -> [u8; 64] {
    let mut result = [0; 64];
    result[63] = suffix;
    result
}

fn row(key: [u8; 64], marker: u8, bytes: usize, expiration: u64) -> CacheRow {
    CacheRow {
        key,
        kind: u32::MAX - 1,
        options: 0,
        expiration,
        hash: [marker; 64],
        payload: vec![marker; bytes],
        put_path: Vec::new(),
        truncated_peer: None,
        routing_identity: None,
    }
}

fn query(key: [u8; 64], now: u64) -> CacheLookup {
    CacheLookup {
        key,
        kind: 0,
        approximate: false,
        now,
    }
}

async fn refresh_and_lookup(settings: &Settings) -> Result<(), OperationError> {
    let identity = [7; 32];
    let mut cache = open(settings, limits()).await?;
    let mut first = row(key(1), 1, 2, i64::MAX as u64);
    assert!(cache.store(&first, 10, identity).await?);
    assert!(cache.store(&row(key(1), 2, 1, 10), 10, identity).await?);
    assert!(cache.store(&row(key(2), 3, 1, 10), 10, identity).await?);
    assert!(cache.store(&row(key(3), 4, 1, 10), 10, identity).await?);

    first.expiration = u64::MAX;
    first.options = u32::MAX;
    first.put_path = vec![5; PATH_ELEMENT_LEN];
    first.truncated_peer = Some([6; 32]);
    first.routing_identity = Some(identity);
    assert!(cache.store(&first, 10, identity).await?);
    assert!(
        cache
            .store(&row(key(1), 1, 2, i64::MAX as u64), 10, identity)
            .await?
    );

    let exact = cache
        .lookup(CacheLookup {
            kind: first.kind,
            ..query(first.key, u64::MAX)
        })
        .await?;
    let [actual] = exact.as_slice() else {
        return Err(failure(
            "test expected one exact result",
            Error::InvalidInput,
        ));
    };
    assert_eq!(actual.expiration, first.expiration);
    assert_eq!(actual.options, first.options);
    assert_eq!(actual.payload, first.payload);
    assert_eq!(actual.put_path, first.put_path);
    assert_eq!(actual.truncated_peer, first.truncated_peer);
    assert_eq!(actual.routing_identity, first.routing_identity);
    assert_eq!(cache.lookup(query(first.key, 10)).await?.len(), 2);
    assert_eq!(cache.lookup(query(first.key, 11)).await?.len(), 1);

    // XOR distances from 3: the exact key (0), key 2 (1), then key 1 (2).
    let approximate = cache
        .lookup(CacheLookup {
            approximate: true,
            ..query(key(3), 10)
        })
        .await?;
    assert_eq!(
        approximate.iter().map(|row| row.key).collect::<Vec<_>>(),
        [key(3), key(2)]
    );
    let approximate = cache
        .lookup(CacheLookup {
            approximate: true,
            ..query(key(0), 10)
        })
        .await?;
    assert_eq!(
        approximate.iter().map(|row| row.key).collect::<Vec<_>>(),
        [key(1), key(1), key(2)]
    );

    let mut other = open(settings, limits()).await?;
    assert!(other.lookup(query(first.key, 10)).await?.is_empty());
    drop(cache);
    assert!(other.lookup(query(first.key, 10)).await?.is_empty());
    Ok(())
}

async fn quota_and_rotation(settings: &Settings) -> Result<(), OperationError> {
    let identity = [8; 32];
    let anchor = peer_key(&identity);
    let mut weak = anchor;
    weak[0] ^= 0x80;
    let mut middle = anchor;
    middle[0] ^= 0x40;
    let mut cache = open(
        settings,
        CacheLimits {
            payload_bytes: 6,
            ..limits()
        },
    )
    .await?;
    assert!(cache.store(&row(weak, 1, 2, 15), 10, identity).await?);
    assert!(cache.store(&row(anchor, 2, 4, 70), 10, identity).await?);
    // Removing the weak row is necessary but insufficient. The refusal must
    // roll that deletion back while retaining accurate capacity counters.
    assert!(!cache.store(&row(middle, 3, 3, 20), 10, identity).await?);
    assert_eq!(cache.lookup(query(weak, 10)).await?.len(), 1);
    assert_eq!(cache.lookup(query(anchor, 10)).await?.len(), 1);
    assert!(cache.lookup(query(middle, 10)).await?.is_empty());
    assert!(cache.store(&row(middle, 3, 2, 20), 10, identity).await?);
    assert!(cache.lookup(query(weak, 10)).await?.is_empty());

    let replacement = (0..=u8::MAX)
        .map(|byte| [byte; 32])
        .find(|peer| peer_key(peer)[0] ^ anchor[0] >= 0x80)
        .ok_or_else(|| failure("test identity fixture", Error::InvalidInput))?;
    let mut cache = open(
        settings,
        CacheLimits {
            records: 1,
            ..limits()
        },
    )
    .await?;
    assert!(cache.store(&row(anchor, 1, 1, 80), 10, identity).await?);
    let next = peer_key(&replacement);
    let mut refused = anchor;
    refused[63] ^= 1;
    let refused = row(refused, 3, 1, 10);
    // The new ranking is independent of the offered row. A store refusal
    // must not cause the same cache to be rewritten on the next offer.
    assert!(!cache.store(&refused, 10, replacement).await?);
    assert_eq!(cache.churn_rows, 1);
    assert!(!cache.store(&refused, 10, replacement).await?);
    assert_eq!(cache.churn_rows, 1);
    assert_eq!(cache.lookup(query(anchor, 10)).await?.len(), 1);
    assert!(cache.store(&row(next, 2, 1, 20), 10, replacement).await?);
    assert!(cache.lookup(query(anchor, 10)).await?.is_empty());
    assert_eq!(cache.lookup(query(next, 10)).await?.len(), 1);
    Ok(())
}

async fn reply_capacity(settings: &Settings) -> Result<(), OperationError> {
    let mut cache = open(
        settings,
        CacheLimits {
            reply_bytes: RESULT_FIXED_LEN + 1,
            approximate_keys: 1,
            ..limits()
        },
    )
    .await?;
    let identity = [7; 32];
    assert!(cache.store(&row(key(1), 1, 2, 20), 10, identity).await?);
    let mut too_large = row(key(1), 4, 1, 30);
    too_large.truncated_peer = Some([3; TRUNCATED_PEER_LEN]);
    assert!(cache.store(&too_large, 10, identity).await?);
    too_large.key = key(0);
    assert!(cache.store(&too_large, 10, identity).await?);
    assert!(cache.store(&row(key(1), 2, 1, 10), 10, identity).await?);
    assert!(cache.store(&row(key(2), 3, 1, 20), 10, identity).await?);
    let exact = cache.lookup(query(key(1), 10)).await?;
    assert_eq!(exact.len(), 1);
    assert_eq!(exact[0].payload, [2]);
    let approximate = cache
        .lookup(CacheLookup {
            approximate: true,
            ..query(key(0), 10)
        })
        .await?;
    assert_eq!(approximate.len(), 1);
    assert_eq!(approximate[0].payload, [2]);
    cache.close().await?;
    Ok(())
}

async fn reply_packing(settings: &Settings) -> Result<(), OperationError> {
    let mut cache = open(
        settings,
        CacheLimits {
            reply_bytes: 2 * RESULT_FIXED_LEN + 6,
            ..limits()
        },
    )
    .await?;
    let identity = [7; 32];
    for (key, marker, bytes, expires) in [
        (key(1), 1, 5, 30),
        (key(1), 2, 4, 20),
        (key(1), 3, 1, 10),
        (key(2), 4, 5, 30),
        (key(2), 5, 4, 20),
    ] {
        assert!(
            cache
                .store(&row(key, marker, bytes, expires), 10, identity)
                .await?
        );
    }
    let exact = cache.lookup(query(key(1), 10)).await?;
    assert_eq!(
        exact.iter().map(|row| row.hash[0]).collect::<Vec<_>>(),
        [1, 3]
    );
    let approximate = cache
        .lookup(CacheLookup {
            approximate: true,
            ..query(key(2), 10)
        })
        .await?;
    assert_eq!(
        approximate
            .iter()
            .map(|row| row.hash[0])
            .collect::<Vec<_>>(),
        [4, 3]
    );
    cache.close().await
}

#[tokio::test]
#[ignore = "requires GNUNET_TEST_POSTGRES_DSN for a disposable PostgreSQL database"]
async fn temporary_cache_queries_and_settlement() -> Result<(), Box<dyn StdError>> {
    let dsn = std::env::var("GNUNET_TEST_POSTGRES_DSN")
        .map_err(|_| io::Error::other("set GNUNET_TEST_POSTGRES_DSN to a disposable database"))?;
    let mut config = Configuration::default();
    config.set_value(b"datacache-postgres", b"CONFIG", Some(dsn.as_bytes()))?;
    let settings = Settings::read(&config, b"datacache-postgres")?;
    refresh_and_lookup(&settings).await?;
    quota_and_rotation(&settings).await?;
    reply_capacity(&settings).await?;
    reply_packing(&settings).await?;
    Ok(())
}
