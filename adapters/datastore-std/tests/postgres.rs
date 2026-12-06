//! Opt-in DATASTORE integration against a newly created PostgreSQL database.
#![cfg(feature = "postgres")]

use gnunet_config::Configuration;
use gnunet_datastore::backend::{
    Backend, BackendError, Failure, Lifecycle, Meta, Put, PutPolicy, SelectedValue, Selection,
    Usage,
};
use gnunet_datastore_host::backend::{
    RowLimits,
    postgres::{Error, Postgres},
};
use gnunet_postgres_host::Settings;
use gnunet_types::Error as Fault;
use gnunet_wire::official::AbsoluteTime;
use std::io;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn locked(error: &Error) -> bool {
    error.certainty() == Failure::BeforeCommit && error.writer_busy()
}

fn get(store: &mut Postgres, key: &[u8; 64], cursor: u64) -> TestResult<Option<(Meta, Vec<u8>)>> {
    let Some(row) = store.select(
        Selection::Get {
            key: Some(key),
            kind: 0,
            next_uid: cursor,
            random: false,
        },
        0,
    )?
    else {
        return Ok(None);
    };
    let meta = row.metadata();
    let mut value = vec![0; row.value_bytes()];
    row.read(&mut value)?;
    Ok(Some((meta, value)))
}

#[test]
#[ignore = "requires GNUNET_TEST_POSTGRES_DSN for a newly created disposable PostgreSQL database"]
fn postgres_round_trip() -> TestResult {
    const SECTION: &[u8] = b"datastore-postgres";
    let dsn = std::env::var("GNUNET_TEST_POSTGRES_DSN")
        .map_err(|_| io::Error::other("set GNUNET_TEST_POSTGRES_DSN to a disposable database"))?;
    let dsn = dsn.trim_ascii();
    let connection = dsn
        .parse::<tokio_postgres::Config>()
        .map_err(|_| io::Error::other("invalid GNUNET_TEST_POSTGRES_DSN"))?;
    if connection.get_dbname().is_none_or(str::is_empty) {
        return Err(
            io::Error::other("GNUNET_TEST_POSTGRES_DSN must name the test database").into(),
        );
    }
    let mut config = Configuration::default();
    config.set_value(SECTION, b"CONFIG", Some(dsn.as_bytes()))?;
    let settings = Settings::read(&config, SECTION)?;
    let limits = RowLimits {
        max_records: 4,
        max_transaction_ops: 4,
    };
    let mut store = Postgres::open(&settings, limits)?;
    assert_eq!(
        store.usage(),
        Usage::default(),
        "test database must be empty"
    );
    assert!(matches!(Postgres::open(&settings, limits), Err(error) if locked(&error)));

    let key = [7; 64];
    let first = Put {
        key: &key,
        kind: 42,
        priority: u32::MAX - 2,
        anonymity: 0,
        replication: 1,
        expiration: AbsoluteTime::from_micros(2),
        value: b"a\0row",
    };
    let policy = PutPolicy {
        ceiling_bytes: 4096,
        target_bytes: 4096,
        now: AbsoluteTime::from_micros(1),
        max_evictions: 2,
        random: 0,
    };
    assert!(store.put(first, policy)?.inserted);
    let merged = store.put(
        Put {
            kind: 99,
            anonymity: 3,
            priority: 8,
            replication: 2,
            expiration: AbsoluteTime::NEVER,
            ..first
        },
        policy,
    )?;
    assert!(!merged.inserted);
    let other = Put {
        value: b"b\0row",
        ..first
    };
    assert!(store.put(other, policy)?.inserted);

    let (meta, body) = get(&mut store, &key, 0)?.ok_or("first DATASTORE row is missing")?;
    assert_eq!(body.as_slice(), first.value);
    assert_eq!(
        (
            meta.kind,
            meta.anonymity,
            meta.priority,
            meta.replication,
            meta.expiration
        ),
        (
            first.kind,
            first.anonymity,
            u32::MAX,
            3,
            AbsoluteTime::NEVER
        ),
    );
    let second_cursor = meta.uid.checked_add(1).ok_or(Fault::Overflow)?;
    let second = get(&mut store, &key, second_cursor)?.ok_or("second DATASTORE row is missing")?;
    assert_eq!(second.1.as_slice(), other.value);
    let usage = Usage {
        entries: 2,
        value_bytes: (first.value.len() + other.value.len()) as u64,
    };
    assert_eq!(store.usage(), usage);
    store.close()?;

    let mut store = Postgres::open(&settings, limits)?;
    assert_eq!(store.usage(), usage);
    assert_eq!(get(&mut store, &key, 0)?, Some((meta, body)));
    assert_eq!(get(&mut store, &key, second_cursor)?, Some(second));
    store.drop_all()?;
    store.close()?;

    let mut store = Postgres::open(&settings, limits)?;
    assert_eq!(store.usage(), Usage::default());
    assert_eq!(get(&mut store, &key, 0)?, None);
    Ok(())
}
