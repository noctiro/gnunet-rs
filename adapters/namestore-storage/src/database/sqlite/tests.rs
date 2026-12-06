//! Exercise an original database, writer contention and restart.

use super::*;
use gnunet_namestore::{Decision, OwnedRecords, RecordData, RecordFlags, RecordType, SecretKey};
use gnunet_native::filesystem::Directory;
use gnunet_wire::official::{
    identity::KeyType,
    namestore::{CString, RecordSets, Records, StoreSet, encode_sets},
};
use rusqlite::{Connection, config::DbConfig};
use std::{ffi::OsStr, fs, io};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        let root = std::env::temp_dir();
        let mut nonce = [0; 16];
        gnunet_native::entropy::fill(&mut nonce)?;
        let name = format!(
            "gnunet-namestore-sqlite-{:032x}",
            u128::from_be_bytes(nonce)
        );
        Directory::open(&root)?.create_private_directory(OsStr::new(&name))?;
        Ok(Self(root.join(name)))
    }

    fn options(&self, initialize: bool) -> Result<Options, Error> {
        Options::new(self.0.join("namestore.db"), Limits::default(), initialize)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn initialization_policy_and_exclusive_writer() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let options = scratch.options(false)?;
    assert!(matches!(
        options.recover(),
        Err(error) if error.stage() == "initialization-disabled"
    ));
    assert!(!scratch.0.join("namestore.db").exists());

    scratch.options(false)?.maintain(Maintenance::Open)?;
    assert!(scratch.0.join("namestore.db").exists());
    assert!(matches!(
        scratch.options(false)?.recover(),
        Err(error) if error.stage() == "initialization-disabled"
    ));

    scratch.options(false)?.maintain(Maintenance::Initialize)?;
    let (inventory, owner) = scratch.options(false)?.recover()?;
    assert_eq!(owner.generation(), schema::INITIAL_GENERATION);
    assert!(inventory.into_core()?.snapshot()?.rows().is_empty());
    assert!(matches!(
        scratch.options(false)?.recover(),
        Err(error) if error.writer_busy()
    ));
    assert!(matches!(
        scratch.options(false)?.maintain(Maintenance::Reset),
        Err(error) if error.writer_busy()
    ));
    owner.close()?;
    scratch.options(false)?.recover()?.1.close()?;
    Ok(())
}

fn prepare_store(core: &mut Core, key: &SecretKey, data: &[u8]) -> Result<Decision, Fault> {
    let records = OwnedRecords::serialize(
        &[RecordData {
            expiration_time: u64::MAX,
            record_type: RecordType::TXT,
            flags: RecordFlags::NONE,
            data,
        }],
        Limits::default().record_bytes,
    )?;
    prepare_set(core, key, records.view()?)
}

fn prepare_set(core: &mut Core, key: &SecretKey, records: Records<'_>) -> Result<Decision, Fault> {
    let mut encoded = [0; 1024];
    let size = encode_sets(
        &[StoreSet {
            label: CString::new(b"label")?,
            records,
            reserved: 0,
        }],
        &mut encoded,
    )?;
    core.store(
        key.view()?,
        RecordSets::new(&encoded[..size], 1)?,
        true,
        100,
    )
}

fn persist(
    owner: &mut Owner,
    core: &mut Core,
    plan: Decision,
) -> Result<(), Box<dyn std::error::Error>> {
    let Decision::Prepared(transaction) = plan else {
        return Err("expected a prepared mutation".into());
    };
    let mutation = core.staged().ok_or(Fault::NotReady)?.persistence();
    core.queued(&transaction)?;
    owner.commit(owner.generation(), mutation)?;
    let _committed = core.commit(&transaction)?;
    Ok(())
}

#[test]
fn withdrawal_survives_until_its_retirement_is_committed() -> Result<(), Box<dyn std::error::Error>>
{
    let scratch = Scratch::new()?;
    let (inventory, mut owner) = scratch.options(true)?.recover()?;
    let mut core = inventory.into_core()?;
    let mut bytes = [42; 36];
    bytes[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
    let key = SecretKey::new(bytes)?;
    let expiration_time = 200;
    let records = OwnedRecords::serialize(
        &[RecordData {
            expiration_time,
            record_type: RecordType::TXT,
            flags: RecordFlags::PRIVATE,
            data: b"private",
        }],
        Limits::default().record_bytes,
    )?;
    let insert = prepare_set(&mut core, &key, records.view()?)?;
    persist(&mut owner, &mut core, insert)?;
    let delete = prepare_set(&mut core, &key, Records::empty()?)?;
    persist(&mut owner, &mut core, delete)?;
    owner.close()?;

    let (inventory, mut owner) = scratch.options(false)?.recover()?;
    let mut core = inventory.into_core()?;
    let snapshot = core.snapshot()?;
    let row = snapshot.rows().first().ok_or(Fault::NotReady)?;
    assert_eq!(row.label(), b"label");
    assert_eq!(row.records().count(), 0);
    assert_eq!(
        row.withdrawal().map(std::num::NonZeroU64::get),
        Some(expiration_time)
    );
    let due = core.next_withdrawal_retirement().ok_or(Fault::NotReady)?;
    let transaction = core.retire_withdrawals(due.get())?.ok_or(Fault::NotReady)?;
    let previous = owner.generation();
    persist(&mut owner, &mut core, Decision::Prepared(transaction))?;
    owner.close()?;

    let (inventory, owner) = scratch.options(false)?.recover()?;
    assert_eq!(owner.generation(), previous + 1);
    assert!(inventory.into_core()?.snapshot()?.rows().is_empty());
    owner.close()?;
    Ok(())
}

#[test]
fn mutations_recover_and_reset_without_exposing_a_failed_generation()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let (inventory, mut owner) = scratch.options(true)?.recover()?;
    let mut core = inventory.into_core()?;
    let mut bytes = [42; 36];
    bytes[..4].copy_from_slice(&KeyType::Eddsa.value().to_be_bytes());
    let key = SecretKey::new(bytes)?;
    let plan = prepare_store(&mut core, &key, b"original")?;
    persist(&mut owner, &mut core, plan)?;
    let plan = core.edit_begin(key.view()?, b"label", b"editor", 100)?;
    persist(&mut owner, &mut core, plan)?;
    let baseline = core.snapshot()?;
    let original = baseline.rows().first().ok_or(Fault::NotReady)?;

    let previous = owner.generation();
    let current = previous.checked_add(1).ok_or(Fault::Overflow)?;
    // Simulate a stale caller against the original connection before its next transaction.
    owner.db.write(|tx| {
        let _updated = tx
            .execute(
                "UPDATE version SET generation = ?1 WHERE singleton = 1",
                [current.to_be_bytes().as_slice()],
            )
            .map_err(|error| Error::sqlite("test-generation", error))?;
        Ok(())
    })?;
    let _plan = prepare_store(&mut core, &key, b"refused")?;
    let edits = core.staged().ok_or(Fault::NotReady)?.persistence();
    assert!(matches!(
        owner.commit(previous, edits),
        Err(error) if error.stage() == "generation-conflict" && !error.commit_unknown()
    ));
    assert_eq!(owner.generation(), previous);
    owner.close()?;

    let (inventory, owner) = scratch.options(false)?.recover()?;
    assert_eq!(owner.generation(), current);
    let core = inventory.into_core()?;
    let observed = core.snapshot()?;
    let row = observed.rows().first().ok_or(Fault::NotReady)?;
    assert_eq!(row.label(), b"label");
    assert_eq!(row.hint(), Some(b"editor".as_slice()));
    assert_eq!(row.records().serialized(), original.records().serialized());
    assert_eq!(row.serial(), original.serial());
    owner.close()?;

    scratch.options(false)?.maintain(Maintenance::Reset)?;
    let (empty, owner) = scratch.options(false)?.recover()?;
    assert_eq!(owner.generation(), current + 1);
    assert!(empty.into_core()?.snapshot()?.rows().is_empty());
    owner.close()?;
    Ok(())
}

#[test]
fn reset_refuses_foreign_schema() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let options = scratch.options(true)?;
    let db = Connection::open(&options.filename)?;
    db.execute_batch(
        "CREATE TABLE foreign_data(value TEXT); INSERT INTO foreign_data VALUES ('keep')",
    )?;
    db.close().map_err(|(_, error)| error)?;
    let expected = fs::read(&options.filename)?;
    assert!(matches!(
        scratch.options(true)?.maintain(Maintenance::Reset),
        Err(error) if error.stage() == "schema-ownership"
    ));
    assert_eq!(fs::read(&options.filename)?, expected);
    Ok(())
}

#[test]
fn reset_preserves_foreign_wal() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let options = scratch.options(true)?;
    let db = Connection::open(&options.filename)?;
    let mode: String = db.pragma_update_and_check(None, "journal_mode", "WAL", |row| row.get(0))?;
    assert_eq!(mode, "wal");
    db.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)?;
    db.execute_batch(
        "CREATE TABLE foreign_data(value TEXT); INSERT INTO foreign_data VALUES ('keep')",
    )?;
    db.close().map_err(|(_, error)| error)?;

    let wal = scratch.0.join("namestore.db-wal");
    let original = fs::read(&options.filename)?;
    let pending = fs::read(&wal)?;
    assert!(matches!(
        options.maintain(Maintenance::Reset),
        Err(error) if error.stage() == "journal-mode"
    ));
    assert_eq!(fs::read(scratch.0.join("namestore.db"))?, original);
    assert_eq!(fs::read(wal)?, pending);
    Ok(())
}
