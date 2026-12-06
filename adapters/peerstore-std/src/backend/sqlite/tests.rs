//! Focused persistence and schema ownership checks.

use crate::backend::{Durable, Limits, Location, Store};
use gnunet_peerstore::{Filter, Record, Storage};
use gnunet_types::Error as Fault;
use std::{error::Error, ffi::OsStr, fs, path::PathBuf};

type Result<T> = std::result::Result<T, Box<dyn Error>>;

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Result<Self> {
        let mut id = [0; 16];
        gnunet_native::entropy::fill(&mut id)?;
        let parent = std::env::temp_dir();
        let name = format!("gnunet-peerstore-sqlite-{:032x}", u128::from_be_bytes(id));
        gnunet_native::filesystem::Directory::open(&parent)?
            .create_private_directory(OsStr::new(&name))?;
        Ok(Self(parent.join(name)))
    }

    fn location(&self) -> Location {
        Location::Sqlite(self.0.join("records.db"))
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}

fn record<'a>(key: &'a [u8], value: &'a [u8], expiry: u64) -> Record<'a> {
    Record {
        peer: [42; 32],
        expiry,
        subsystem: Some(b"fixture"),
        key: Some(key),
        value,
    }
}

const ALL: Filter<'static> = Filter {
    peer: None,
    subsystem: None,
    key: None,
};

#[test]
fn replacement_and_unsigned_expiry_survive_recovery() -> Result<()> {
    let scratch = Scratch::new()?;
    let location = scratch.location();
    let limits = Limits {
        records: 2,
        ..Limits::default()
    };
    let mut store = Store::open(&location, limits)?;
    assert!(Store::open(&location, limits).is_err());
    assert_eq!(
        store.store(record(b"same", b"first", u64::MAX - 1), false)?,
        1
    );
    assert_eq!(
        store.store(record(b"same", b"second", u64::MAX - 1), false)?,
        2
    );
    assert_eq!(
        store.store(record(b"same", b"over limit", u64::MAX), false),
        Err(Fault::Capacity)
    );
    assert_eq!(store.store(record(b"same", b"last", u64::MAX), true)?, 3);
    assert_eq!(
        store.store(record(b"old", b"expired", u64::MAX - 1), false)?,
        4
    );
    assert_eq!(store.expire(u64::MAX - 1)?, 0);
    assert_eq!(store.expire(u64::MAX)?, 1);
    assert_eq!(store.sequence(), 5);
    // Advance the durable fence without touching the catalog. REPLACE must
    // roll back its SQL deletion and insertion when the fence is stale.
    let Durable::Sqlite(owner) = &mut store.durable else {
        return Err("expected SQLite owner".into());
    };
    owner.db.write(|tx| super::schema::advance(tx, 5, 6))?;
    assert_eq!(
        store.store(record(b"same", b"refused", u64::MAX), true),
        Err(Fault::Stale)
    );
    assert_eq!(store.sequence(), 5);
    store.close()?;

    let mut recovered = Store::open(&location, limits)?;
    let row = recovered.next(ALL, 0)?.ok_or("missing live row")?;
    assert_eq!(
        (row.sequence, row.record.value, row.record.expiry),
        (3, b"last".as_slice(), u64::MAX)
    );
    assert!(recovered.next(ALL, row.sequence)?.is_none());
    assert_eq!(recovered.sequence(), 6);
    assert_eq!(
        recovered.store(record(b"new", b"new value", u64::MAX), false)?,
        7
    );
    recovered.close()?;
    Ok(())
}

#[test]
fn refuses_foreign_database_without_replacing_it() -> Result<()> {
    let scratch = Scratch::new()?;
    let location = scratch.location();
    let foreign = rusqlite::Connection::open(location.path())?;
    foreign.execute_batch(
        "CREATE TABLE peerstoredata(uid INTEGER PRIMARY KEY); INSERT INTO peerstoredata VALUES (42)",
    )?;
    drop(foreign);
    let original = fs::read(location.path())?;
    assert!(Store::open(&location, Limits::default()).is_err());
    assert_eq!(fs::read(location.path())?, original);
    Ok(())
}
