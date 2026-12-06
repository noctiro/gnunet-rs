use super::*;
use gnunet_wire::official::AbsoluteTime;
use std::{ffi::OsStr, path::PathBuf};

type Test = Result<(), Box<dyn std::error::Error>>;

struct Temporary(PathBuf);

impl Temporary {
    fn new() -> std::io::Result<Self> {
        use gnunet_native::filesystem::Directory;
        let mut entropy = [0; 16];
        gnunet_native::entropy::fill(&mut entropy)?;
        let parent = std::env::temp_dir();
        let name = format!("gn-datastore-{:032x}", u128::from_be_bytes(entropy));
        Directory::open(&parent)?.create_private_directory(OsStr::new(&name))?;
        Ok(Self(parent.join(name)))
    }
}

impl Drop for Temporary {
    fn drop(&mut self) {
        let _removed = std::fs::remove_dir_all(&self.0);
    }
}

const KEY: [u8; 64] = [42; 64];

fn put(body: &[u8]) -> Put<'_> {
    Put {
        key: &KEY,
        kind: 1,
        priority: 4,
        anonymity: 0,
        replication: 5,
        expiration: AbsoluteTime::NEVER,
        value: body,
    }
}

fn policy() -> PutPolicy {
    PutPolicy {
        ceiling_bytes: 1024 * 1024,
        target_bytes: 1024 * 1024,
        now: AbsoluteTime::from_micros(12),
        max_evictions: 16,
        random: 0,
    }
}

fn by_uid(next_uid: u64) -> Selection<'static> {
    Selection::Get {
        key: Some(&KEY),
        kind: 0,
        next_uid,
        random: false,
    }
}

#[test]
fn merged_identity_and_replication_survive_restart_and_drop_keeps_uid_highwater() -> Test {
    let temporary = Temporary::new()?;
    let path = temporary.0.join("datastore.db");
    let limits = RowLimits::default();
    let body = vec![0xa5; MAX_VALUE_BYTES];
    let mut store = Sqlite::open(&path, limits)?;
    let busy = Sqlite::open(&path, limits)
        .err()
        .ok_or("second writer admitted")?;
    assert!(busy.writer_busy());
    assert!(store.put(put(&body), policy())?.inserted);
    let mut duplicate = put(&body);
    duplicate.kind = 3;
    duplicate.anonymity = 1;
    duplicate.priority = u32::MAX;
    duplicate.expiration = AbsoluteTime::from_micros(99);
    assert!(!store.put(duplicate, policy())?.inserted);

    let original = store.select(by_uid(0), 0)?.ok_or("missing row")?.metadata();
    assert_eq!(original.uid, 1);
    assert_eq!(original.kind, 1);
    assert_eq!(original.priority, u32::MAX);
    assert_eq!(original.anonymity, 0);
    assert_eq!(original.expiration, AbsoluteTime::NEVER);
    assert_eq!(original.replication, 10);
    let wrong_size = store
        .select(Selection::Replication, 0)?
        .ok_or("no replica")?
        .read(&mut []);
    assert!(wrong_size.is_err());
    let selected = store
        .select(Selection::Replication, 0)?
        .ok_or("no replica")?;
    assert_eq!(selected.metadata().replication, original.replication);
    let mut output = vec![0; selected.value_bytes()];
    selected.read(&mut output)?;
    assert_eq!(output, body);
    store.close()?;

    let mut store = Sqlite::open(&path, limits)?;
    assert_eq!(
        store
            .select(by_uid(0), 0)?
            .ok_or("recovered row missing")?
            .metadata(),
        Meta {
            replication: 9,
            ..original
        }
    );
    store.drop_all()?;
    store.close()?;

    let mut store = Sqlite::open(&path, limits)?;
    assert!(store.select(by_uid(0), 0)?.is_none());
    store.put(put(b""), policy())?;
    let selected = store.select(by_uid(0), 0)?.ok_or("no row after DROP")?;
    assert_eq!(selected.metadata().uid, original.uid + 1);
    selected.read(&mut [])?;
    store.close()?;
    Ok(())
}

#[test]
fn bounded_put_and_expiry_are_atomic_and_foreign_schema_is_refused() -> Test {
    let temporary = Temporary::new()?;
    let path = temporary.0.join("datastore.db");
    let limits = RowLimits {
        max_records: 1,
        max_transaction_ops: 1,
    };
    let mut store = Sqlite::open(&path, limits)?;
    let mut expired = put(b"original body");
    expired.expiration = AbsoluteTime::from_micros(20);
    store.put(expired, policy())?;
    let before = store.usage();
    let refused = store
        .put(put(b"candidate"), policy())
        .err()
        .ok_or("capacity ignored")?;
    assert_eq!(refused.certainty(), Failure::BeforeCommit);
    assert_eq!(store.usage(), before);
    store.close()?;

    let mut store = Sqlite::open(&path, limits)?;
    let mut output = [0; 13];
    store
        .select(by_uid(0), 0)?
        .ok_or("no recovered row")?
        .read(&mut output)?;
    assert_eq!(&output, b"original body");
    let report = store.maintain(MaintenancePolicy {
        now: expired.expiration,
        ceiling_bytes: before.charged()?,
        target_bytes: 0,
        max_evictions: 1,
    })?;
    assert_eq!(report.removed_entries, 1);
    assert_eq!(report.removed_bytes, before.charged()?);
    assert_eq!(report.min_expiration, Some(expired.expiration));
    store.close()?;
    let mut store = Sqlite::open(&path, limits)?;
    assert!(store.select(by_uid(0), 0)?.is_none());
    store.close()?;

    let foreign = temporary.0.join("foreign.db");
    let conn = rusqlite::Connection::open(&foreign)?;
    conn.execute_batch("CREATE TABLE other (value INTEGER); INSERT INTO other VALUES (42)")?;
    drop(conn);
    assert!(Sqlite::open(&foreign, limits).is_err());
    let conn = rusqlite::Connection::open(&foreign)?;
    assert_eq!(
        conn.query_row("SELECT value FROM other", [], |row| row.get::<_, i64>(0))?,
        42
    );
    Ok(())
}
