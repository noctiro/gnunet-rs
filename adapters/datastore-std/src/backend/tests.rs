use super::*;
use gnunet_wire::official::AbsoluteTime;
use sha2::{Digest, Sha256};
use std::{
    ffi::OsStr,
    fs,
    io::{Seek, Write},
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};
type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
struct Directory(PathBuf);
impl Directory {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(1);
        let path = std::env::temp_dir().join(format!(
            "gnunet-datastore-disk-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        gnunet_native::filesystem::Directory::open(&std::env::temp_dir())?
            .create_private_directory(path.file_name().ok_or(io::ErrorKind::InvalidInput)?)?;
        Ok(Self(path))
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}
fn policy() -> PutPolicy {
    PutPolicy {
        ceiling_bytes: 1024 * 1024,
        target_bytes: 1024 * 1024,
        now: AbsoluteTime::UNIX_EPOCH,
        max_evictions: 128,
        random: 7,
    }
}
fn input<'a>(
    key: &'a [u8; 64],
    value: &'a [u8],
    kind: u32,
    anonymity: u32,
    priority: u32,
    replication: u32,
    expiration: u64,
) -> Put<'a> {
    Put {
        key,
        value,
        kind,
        anonymity,
        priority,
        replication,
        expiration: AbsoluteTime::from_micros(expiration),
    }
}
fn get(key: &[u8; 64], kind: u32, uid: u64) -> Selection<'_> {
    Selection::Get {
        key: Some(key),
        kind,
        next_uid: uid,
        random: false,
    }
}

#[test]
fn full_size_value_round_trips_and_a_corrupt_read_clears_the_destination() -> TestResult {
    use gnunet_wire::official::datastore::MAX_VALUE_BYTES;

    let directory = Directory::new()?;
    let key = [3; 64];
    let value = vec![0xa7; MAX_VALUE_BYTES];
    let mut output = vec![0; value.len()];
    let mut store = Store::open(&directory.0, Limits::default())?;
    store.put(input(&key, &value, 1, 0, 0, 2, 100), policy())?;
    store
        .select(get(&key, 1, 0), 0)?
        .ok_or(ProtocolError::NotFound)?
        .read(&mut output)?;
    assert_eq!(output, value);

    let path = fs::read_dir(directory.0.join("values"))?
        .next()
        .transpose()?
        .ok_or(ProtocolError::NotFound)?
        .path();
    {
        let mut file = fs::OpenOptions::new().write(true).open(path)?;
        file.seek(io::SeekFrom::End(-1))?;
        file.write_all(&[0])?;
    }
    let got = store
        .select(Selection::Replication, 0)?
        .ok_or(ProtocolError::NotFound)?
        .read(&mut output);
    assert!(matches!(
        got,
        Err(Error {
            stage: "value-checksum",
            ..
        })
    ));
    assert!(output.iter().all(|&byte| byte == 0));
    let row = store
        .select(get(&key, 1, 0), 0)?
        .ok_or(ProtocolError::NotFound)?;
    assert_eq!(row.metadata().replication, 2);
    Ok(())
}

#[test]
fn interrupted_value_publication_does_not_poison_uid_reuse_or_collection() -> TestResult {
    let directory = Directory::new()?;
    let limits = Limits {
        garbage_entries: 1,
        ..Limits::default()
    };
    let mut store = Store::open(&directory.0, limits)?;
    store.put(input(&[1; 64], b"live", 1, 0, 0, 0, 100), policy())?;
    drop(store);

    let values_path = directory.0.join("values");
    let values = gnunet_native::filesystem::Directory::open(&values_path)?;
    // Persist the real names left before linking, after linking and after
    // retiring the stage but before appending to the WAL.
    for (uid, linked) in [(2, true), (3, true), (4, false)] {
        let name = format!("{uid:016x}");
        let staging = format!(".put-{name}");
        let mut file = values.create_private_file(OsStr::new(&staging))?;
        file.write_all(b"uncommitted")?;
        file.sync_all()?;
        if linked {
            values.link_file_from(&values, OsStr::new(&staging), &file, OsStr::new(&name))?;
        }
    }
    values
        .create_private_file(OsStr::new("0000000000000005"))?
        .sync_all()?;
    let _barrier = values.sync()?;
    drop(values);

    let mut store = Store::open(&directory.0, limits)?;
    let key = [2; 64];
    store.put(input(&key, b"new", 1, 0, 0, 0, 100), policy())?;
    assert!(
        !values_path.join(".put-0000000000000002").exists(),
        "the reused UID must not keep an alias"
    );
    let mut removed = 0;
    for _ in 0..16 {
        let (count, more) = store.collect_garbage()?;
        removed += count;
        if !more {
            break;
        }
    }
    assert_eq!(removed, 4);
    assert_eq!(fs::read_dir(&values_path)?.count(), 2);
    drop(store);

    let mut store = Store::open(&directory.0, limits)?;
    assert!(store.select(get(&[1; 64], 1, 0), 0)?.is_some());
    let record = store
        .select(get(&key, 1, 0), 0)?
        .ok_or(ProtocolError::NotFound)?;
    assert_eq!(record.metadata().uid, 2);
    let mut body = [0; 3];
    record.read(&mut body)?;
    assert_eq!(&body, b"new");
    Ok(())
}

#[test]
fn staged_value_recovery_refuses_an_unowned_third_link() -> TestResult {
    let directory = Directory::new()?;
    let mut store = Store::open(&directory.0, Limits::default())?;
    let values = gnunet_native::filesystem::Directory::open(&directory.0.join("values"))?;
    let staging = OsStr::new(".put-0000000000000001");
    let file = values.create_private_file(staging)?;
    for name in ["0000000000000001", "outside-publication"] {
        values.link_file_from(&values, staging, &file, OsStr::new(name))?;
    }
    let error = store
        .put(input(&[1; 64], b"new", 1, 0, 0, 0, 100), policy())
        .err()
        .ok_or(ProtocolError::Conflict)?;
    assert_eq!(error.stage, "staged-value-authority");
    assert_eq!(store.usage(), Usage::default());
    assert!(values.same_file(staging, &file)?);
    assert!(values.same_file(OsStr::new("0000000000000001"), &file)?);
    assert!(values.same_file(OsStr::new("outside-publication"), &file)?);
    Ok(())
}

#[test]
fn arbitrary_values_merge_original_identity_and_stable_uid_restart() -> TestResult {
    let directory = Directory::new()?;
    let key = [0x71; 64]; // Deliberately unrelated to the value's content digest.
    let value = b"\0arbitrary native value\xff";
    let mut store = Store::open(&directory.0, Limits::default())?;
    assert!(
        store
            .put(input(&key, value, 123, 7, 4, 3, 100), policy())?
            .inserted
    );
    let first = store
        .select(get(&key, 0, 0), 0)?
        .ok_or(ProtocolError::NotFound)?
        .metadata();
    assert_eq!(first.uid, 1);
    assert!(
        !store
            .put(
                input(&key, value, u32::MAX, 0, u32::MAX, u32::MAX, 200),
                policy()
            )?
            .inserted
    );
    let record = store
        .select(get(&key, 123, 0), 0)?
        .ok_or(ProtocolError::NotFound)?;
    let meta = record.metadata();
    let mut body = vec![0; record.value_bytes()];
    record.read(&mut body)?;
    assert_eq!(body, value);
    assert_eq!(meta.uid, first.uid);
    assert_eq!(meta.kind, 123);
    assert_eq!(meta.anonymity, 7);
    assert_eq!(meta.priority, u32::MAX);
    assert_eq!(meta.replication, u32::MAX);
    assert_eq!(meta.expiration, AbsoluteTime::from_micros(200));
    let refused = store
        .select(Selection::Replication, 3)?
        .ok_or(ProtocolError::NotFound)?
        .read(&mut []);
    assert_eq!(
        refused.err().ok_or(ProtocolError::Conflict)?.certainty(),
        Failure::BeforeCommit
    );
    let selected = store
        .select(Selection::Replication, 3)?
        .ok_or(ProtocolError::NotFound)?;
    assert_eq!(selected.metadata().replication, u32::MAX);
    selected.read(&mut body)?;
    assert_eq!(body, value);
    drop(store);
    let mut store = Store::open(&directory.0, Limits::default())?;
    let meta = store
        .select(get(&key, 123, 1), 0)?
        .ok_or(ProtocolError::NotFound)?
        .metadata();
    assert_eq!(meta.uid, first.uid);
    assert_eq!(meta.replication, u32::MAX - 1);
    assert!(store.select(get(&key, 0, first.uid + 1), 0)?.is_none());
    assert!(
        store
            .select(
                Selection::ZeroAnonymity {
                    kind: 123,
                    next_uid: 0
                },
                0
            )?
            .is_none()
    );
    let second_value = b"same key, different bytes";
    store.put(input(&key, second_value, u32::MAX, 0, 1, 0, 300), policy())?;
    let second = store
        .select(
            Selection::ZeroAnonymity {
                kind: u32::MAX,
                next_uid: 0,
            },
            0,
        )?
        .ok_or(ProtocolError::NotFound)?
        .metadata();
    assert!(second.uid > first.uid);
    assert!(
        store
            .select(
                Selection::Get {
                    key: Some(&key),
                    kind: 0,
                    next_uid: u64::MAX,
                    random: true
                },
                u64::MAX
            )?
            .is_some()
    );
    assert!(store.remove(&key, value)?);
    store.put(input(&key, b"third", 42, 0, 0, 0, 400), policy())?;
    let third = store
        .select(get(&key, 42, 0), 0)?
        .ok_or(ProtocolError::NotFound)?
        .metadata();
    assert!(third.uid > second.uid);
    assert_eq!(store.usage().entries, 2);
    Ok(())
}

#[test]
fn quota_is_atomic_expiry_and_low_priority_reclaim_and_writer_fence() -> TestResult {
    let directory = Directory::new()?;
    let mut store = Store::open(&directory.0, Limits::default())?;
    assert!(Store::open(&directory.0, Limits::default()).is_err());
    for (key, priority, expiry) in [(1_u8, 0, 10), (2, 100, 1000), (3, 1, 1000)] {
        store.put(
            input(&[key; 64], &[key; 8], 9, 0, priority, 0, expiry),
            policy(),
        )?;
    }
    let before = store.usage();
    let one = 8 + gnunet_datastore::backend::ENTRY_OVERHEAD;
    let refused = store.maintain(MaintenancePolicy {
        now: AbsoluteTime::from_micros(20),
        ceiling_bytes: 2 * one,
        target_bytes: 0,
        max_evictions: 0,
    });
    assert_eq!(
        refused
            .err()
            .ok_or(ProtocolError::InvalidInput)?
            .certainty(),
        Failure::BeforeCommit
    );
    assert_eq!(store.usage(), before);
    assert!(store.select(get(&[1; 64], 0, 0), 0)?.is_some()); // Ordinary GET includes expired records.
    let expired = store.maintain(MaintenancePolicy {
        now: AbsoluteTime::from_micros(20),
        ceiling_bytes: 1024 * 1024,
        target_bytes: 2 * one,
        max_evictions: 128,
    })?;
    assert_eq!(expired.removed_entries, 1);
    assert_eq!(expired.min_expiration, Some(AbsoluteTime::from_micros(20)));
    let low = store.maintain(MaintenancePolicy {
        now: AbsoluteTime::from_micros(20),
        ceiling_bytes: one,
        target_bytes: one,
        max_evictions: 128,
    })?;
    assert_eq!(low.removed_entries, 1);
    assert_eq!(low.min_expiration, Some(AbsoluteTime::NEVER));
    assert!(store.select(get(&[2; 64], 9, 0), 0)?.is_some());
    assert!(store.select(get(&[3; 64], 9, 0), 0)?.is_none());
    let before = store.usage();
    let tight = PutPolicy {
        ceiling_bytes: one,
        target_bytes: one,
        max_evictions: 0,
        ..policy()
    };
    assert!(
        store
            .put(input(&[4; 64], &[4; 512], 7, 0, 0, 0, 1000), tight)
            .is_err()
    );
    assert_eq!(store.usage(), before);
    store.checkpoint()?;
    drop(store);
    let mut store = Store::open(&directory.0, Limits::default())?;
    assert_eq!(store.usage(), before);
    assert!(store.select(get(&[2; 64], 9, 0), 0)?.is_some());
    // Start a bounded directory pass, then create a new value. DROP must not
    // reuse an iterator that could miss the later directory entry.
    store.limits.garbage_entries = 1;
    assert!(store.collect_garbage()?.1);
    store.put(input(&[5; 64], b"newvalue", 9, 0, 0, 0, 1000), policy())?;
    store.drop_all()?;
    assert_eq!(store.usage(), Usage::default());
    assert!(fs::read_dir(directory.0.join("values"))?.next().is_none());
    Ok(())
}

#[test]
fn full_expiry_keeps_the_original_wal_boundary_and_uid_highwater() -> TestResult {
    let directory = Directory::new()?;
    let mut store = Store::open(&directory.0, Limits::default())?;
    for key in 1..=4 {
        store.put(input(&[key; 64], &[key], 9, 0, 1, 0, 10), policy())?;
    }
    store.remove(&[2; 64], &[2])?;
    let expiration = MaintenancePolicy {
        now: AbsoluteTime::from_micros(10),
        ceiling_bytes: 4096,
        target_bytes: 0,
        max_evictions: 3,
    };
    let before = store.usage();
    store.test_fault = Some(TestFault::BeforeWal);
    let refused = store
        .maintain(expiration)
        .err()
        .ok_or(ProtocolError::Conflict)?;
    assert_eq!(refused.certainty(), Failure::BeforeCommit);
    assert_eq!(store.usage(), before);
    for key in [1, 3, 4] {
        assert!(store.select(get(&[key; 64], 9, 0), 0)?.is_some());
    }
    let report = store.maintain(expiration)?;
    assert_eq!(report.removed_entries, 3);
    assert_eq!(report.removed_bytes, before.charged()?);
    assert_eq!(report.min_expiration, Some(expiration.now));
    assert!(!report.more);
    assert_eq!(store.usage(), Usage::default());
    assert!(fs::read_dir(directory.0.join("values"))?.next().is_none());
    drop(store);
    let mut reopened = Store::open(&directory.0, Limits::default())?;
    assert_eq!(reopened.usage(), Usage::default());
    reopened.put(input(&[1; 64], b"again", 9, 0, 1, 0, 20), policy())?;
    let selected = reopened
        .select(get(&[1; 64], 9, 0), 0)?
        .ok_or(ProtocolError::NotFound)?;
    assert_eq!(selected.metadata().uid, 5);
    Ok(())
}

#[test]
fn sparse_heap_reclaims_maps_and_preserves_duplicate_key_members() -> TestResult {
    let mut heap = Heap::new(RowLimits::default())?;
    for key in 1..=128 {
        heap.put(input(&[key; 64], &[key], 9, 0, 1, 0, 10), policy())?;
    }
    let surviving_key = [42; 64];
    for value in [201, 202] {
        heap.put(input(&surviving_key, &[value], 9, 0, 1, 0, 20), policy())?;
    }
    let report = heap.maintain(MaintenancePolicy {
        now: AbsoluteTime::from_micros(10),
        ceiling_bytes: 65536,
        target_bytes: 65536,
        max_evictions: 128,
    })?;
    assert_eq!(report.removed_entries, 128);
    assert!(!report.more);
    for (uid, expected) in [(129, 201), (130, 202)] {
        let selected = heap
            .select(get(&surviving_key, 9, uid), 0)?
            .ok_or(ProtocolError::NotFound)?;
        assert_eq!(selected.metadata().uid, uid);
        let mut output = [0];
        selected.read(&mut output)?;
        assert_eq!(output, [expected]);
    }
    assert!(!heap.remove(&surviving_key, &[42])?);
    assert!(heap.remove(&surviving_key, &[201])?);
    assert!(heap.remove(&surviving_key, &[202])?);
    assert_eq!(heap.usage(), Usage::default());
    Ok(())
}

#[test]
fn reclamation_uses_only_committed_orders_and_counts_each_record_once() -> TestResult {
    let directory = Directory::new()?;
    let mut store = Store::open(&directory.0, Limits::default())?;
    let first = [1; 64];
    let due = [2; 64];
    let valuable = [3; 64];
    store.put(input(&first, b"a", 9, 0, 0, 0, 10), policy())?;
    store.put(input(&due, b"b", 9, 0, 0, 0, 20), policy())?;
    store.put(input(&valuable, b"c", 9, 0, 5, 0, 70), policy())?;
    store.put(input(&first, b"a", 9, 0, 0, 0, 50), policy())?;

    store.test_fault = Some(TestFault::BeforeWal);
    let refused = store
        .put(input(&due, b"b", 9, 0, 9, 0, 100), policy())
        .err()
        .ok_or(ProtocolError::Conflict)?;
    assert_eq!(refused.certainty(), Failure::BeforeCommit);

    let one = 1 + gnunet_datastore::backend::ENTRY_OVERHEAD;
    let now = AbsoluteTime::from_micros(30);
    let expired = store.maintain(MaintenancePolicy {
        now,
        ceiling_bytes: 2 * one,
        target_bytes: 2 * one,
        max_evictions: 1,
    })?;
    assert_eq!(expired.removed_entries, 1);
    assert_eq!(expired.min_expiration, Some(now));
    assert!(store.select(get(&due, 9, 0), 0)?.is_none());
    assert_eq!(
        store
            .select(get(&first, 9, 0), 0)?
            .ok_or(ProtocolError::NotFound)?
            .metadata()
            .expiration,
        AbsoluteTime::from_micros(50)
    );

    let later_due = [4; 64];
    store.put(input(&later_due, b"d", 9, 0, 0, 0, 40), policy())?;
    let mixed = store.maintain(MaintenancePolicy {
        now: AbsoluteTime::from_micros(45),
        ceiling_bytes: one,
        target_bytes: one,
        max_evictions: 2,
    })?;
    assert_eq!(mixed.removed_entries, 2);
    assert_eq!(mixed.min_expiration, Some(AbsoluteTime::from_micros(50)));
    assert!(!mixed.more);
    assert!(store.select(get(&first, 9, 0), 0)?.is_none());
    assert!(store.select(get(&later_due, 9, 0), 0)?.is_none());
    assert!(store.select(get(&valuable, 9, 0), 0)?.is_some());
    Ok(())
}

#[test]
fn uncertain_wal_is_fenced_until_explicit_recovery_and_complete_corruption_is_not_torn()
-> TestResult {
    let directory = Directory::new()?;
    let limits = Limits {
        checkpoint_bytes: 80,
        ..Limits::default()
    };
    let mut store = Store::open(&directory.0, limits)?;
    store.put(input(&[1; 64], b"base", 77, 0, 0, 0, 100), policy())?;
    let before = store.usage();
    store.test_fault = Some(TestFault::BeforeWal);
    assert_eq!(
        store
            .put(
                input(&[2; 64], b"not committed", 88, 0, 0, 0, 100),
                policy()
            )
            .err()
            .ok_or(ProtocolError::InvalidInput)?
            .certainty(),
        Failure::BeforeCommit
    );
    assert_eq!(store.usage(), before);
    store.test_fault = Some(TestFault::AfterWal);
    let original = store
        .put(input(&[3; 64], b"candidate", 99, 0, 0, 0, 100), policy())
        .err()
        .ok_or(ProtocolError::InvalidInput)?;
    assert_eq!(original.certainty(), Failure::Unknown);
    assert_eq!(store.usage(), before); // Last known usage is not a readiness claim.
    assert_eq!(
        store
            .select(get(&[1; 64], 0, 0), 0)
            .err()
            .ok_or(ProtocolError::InvalidInput)?
            .certainty(),
        Failure::Unknown
    );
    assert!(store.checkpoint().is_err());
    assert!(store.drop_all().is_err());
    let recovered = store.recover()?;
    assert_eq!(recovered.candidate_committed, Some(true));
    assert_eq!(
        store
            .last_uncertainty()
            .ok_or(ProtocolError::NotFound)?
            .stage,
        original.stage
    );
    assert!(store.select(get(&[2; 64], 0, 0), 0)?.is_none());
    let candidate = store
        .select(get(&[3; 64], 99, 0), 0)?
        .ok_or(ProtocolError::NotFound)?;
    assert_eq!(candidate.metadata().uid, 2);
    let mut body = [0; b"candidate".len()];
    candidate.read(&mut body)?;
    assert_eq!(&body, b"candidate");
    // A swapped temporary name must never be published and followed by WAL
    // truncation. The original owned inode and replacement are kept distinct.
    let before_wal = fs::metadata(directory.0.join(files::WAL))?.len();
    let mut temporary = store.files.temporary_snapshot()?;
    codec::write_snapshot(
        &mut temporary.file,
        store.index.rows().iter(),
        store.index.sequence,
        store.index.highwater,
    )?;
    temporary.file.sync_all()?;
    let mut temporary_path = None;
    for entry in fs::read_dir(&directory.0)? {
        let entry = entry?;
        if entry.file_name().as_encoded_bytes().starts_with(b".tmp-") {
            temporary_path = Some(entry.path());
            break;
        }
    }
    let temporary_path = temporary_path.ok_or(ProtocolError::NotFound)?;
    let held = directory.0.join("retained-candidate-sentinel");
    fs::rename(&temporary_path, &held)?;
    let sentinel = fs::read(&held)?;
    fs::write(&temporary_path, b"replacement must not become snapshot")?;
    assert!(store.files.install_snapshot(&mut temporary).is_err());
    assert_eq!(
        fs::metadata(directory.0.join(files::WAL))?.len(),
        before_wal
    );
    assert_eq!(fs::read(&held)?, sentinel);
    assert_eq!(
        fs::read(&temporary_path)?,
        b"replacement must not become snapshot"
    );
    fs::remove_file(&temporary_path)?;
    fs::remove_file(&held)?;
    drop(temporary);
    store.checkpoint()?; // Snapshot can be larger than its WAL checkpoint trigger.
    drop(store);
    // An incomplete final header is an uncommitted tail, distinct from the
    // complete corrupt footer checked below.
    let mut partial = fs::OpenOptions::new()
        .append(true)
        .open(directory.0.join(files::WAL))?;
    partial.write_all(b"GDWAL00")?;
    partial.sync_all()?;
    drop(partial);
    let mut store = Store::open(&directory.0, limits)?;
    assert_eq!(fs::metadata(directory.0.join(files::WAL))?.len(), 0);
    assert!(store.select(get(&[3; 64], 99, 0), 0)?.is_some());
    store.put(input(&[4; 64], b"tail", 100, 0, 0, 0, 100), policy())?;
    drop(store);
    let wal = directory.0.join(files::WAL);
    let mut file = fs::OpenOptions::new().write(true).open(&wal)?;
    file.seek(SeekFrom::End(-1))?;
    file.write_all(b"!")?;
    file.sync_all()?;
    assert!(Store::open(&directory.0, limits).is_err()); // Complete bad footer is corruption.
    Ok(())
}

#[test]
fn replay_checks_operation_shape_only_for_sealed_transactions_after_the_checkpoint() -> TestResult {
    let directory = Directory::new()?;
    let limits = Limits::default();
    let wal = directory.0.join(files::WAL);
    let mut store = Store::open(&directory.0, limits)?;
    store.put(input(&[1; 64], b"one", 1, 0, 0, 0, 100), policy())?;
    store.put(input(&[2; 64], b"two", 1, 0, 0, 0, 100), policy())?;
    store.checkpoint()?;
    drop(store);

    // Encode two individually valid slots that cannot form one transaction.
    let malformed_transaction = |sequence| -> Result<Vec<u8>, codec::CodecError> {
        let mut clear = Vec::new();
        let mut batch = Vec::new();
        codec::write_tx(&mut clear, sequence, 2, Mutation::Clear)?;
        codec::write_tx(&mut batch, sequence, 2, Mutation::delete(&[1, 2]))?;
        let slot = codec::HEADER_BYTES..clear.len() - codec::TRAILER_BYTES;
        batch[slot.clone()].copy_from_slice(&clear[slot]);
        let seal = batch.len() - codec::TRAILER_BYTES;
        let digest = Sha256::digest(&batch[..seal]);
        batch[seal..seal + digest.len()].copy_from_slice(&digest);
        Ok(batch)
    };
    let covered = malformed_transaction(2)?;
    let active = malformed_transaction(3)?;
    let mut contents = covered.clone();
    contents.extend_from_slice(&active[..active.len() - 1]);
    fs::write(&wal, contents)?;

    let recovered = Store::open(&directory.0, limits)?;
    assert_eq!(recovered.usage().entries, 2);
    assert_eq!(fs::read(&wal)?, covered);
    drop(recovered);

    let mut contents = covered;
    contents.extend_from_slice(&active);
    fs::write(&wal, &contents)?;
    let error = Store::open(&directory.0, limits)
        .err()
        .ok_or(ProtocolError::InvalidInput)?;
    assert_eq!(error.stage, "wal-operation-shape");
    assert_eq!(fs::read(&wal)?, contents);
    Ok(())
}
