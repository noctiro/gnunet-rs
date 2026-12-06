//! Real temp-directory component cases, without IPC service or Node execution.
use super::*;
use gnunet_eddsa::EddsaPrivateKey;
use gnunet_transport_ipc_host::discovery::{AddressSource, DiscoveryCursor, VisitControl};
use gnunet_wire::official::peerstore::{TRANSPORT_URL_KEY, TRANSPORT_URL_SUBSYSTEM};
use std::{fs, num::NonZeroUsize};
struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _cleanup = fs::remove_dir_all(&self.0);
    }
}
fn directory() -> Result<Cleanup, Error> {
    let mut random = [0; 16];
    gnunet_native::entropy::fill(&mut random).map_err(|_| Error::Entropy)?;
    let path = std::env::temp_dir().join(format!(
        "gnunet-own-journal-{:032x}",
        u128::from_be_bytes(random)
    ));
    fs::create_dir(&path).map_err(|_| Error::Storage)?;
    Ok(Cleanup(path))
}
fn record(peer: PeerId, value: &[u8]) -> Record {
    Record {
        peer,
        subsystem: own_wire::SUBSYSTEM.to_vec(),
        key: own_wire::KEY.to_vec(),
        value: value.to_vec(),
        expiry: 999,
    }
}
fn address(key: &EddsaPrivateKey, generated: u64) -> Result<Vec<u8>, Error> {
    let native = b"tcp-127.0.0.1:2086";
    let region = own_wire::signed_region(native, generated)?;
    let row = own_wire::AddressRecord {
        signature: key.sign(29, &region)?,
        generated,
        network: 1,
        native,
    };
    let mut value = vec![0; row.encoded_len()?];
    row.encode(&mut value)?;
    Ok(value)
}
fn hello(key: &EddsaPrivateKey, empty: bool) -> Result<Vec<u8>, Error> {
    hello_with_profile(key, empty, gnunet_hello::SignatureProfile::Gnunet029)
}
fn hello_with_profile(
    key: &EddsaPrivateKey,
    empty: bool,
    profile: gnunet_hello::SignatureProfile,
) -> Result<Vec<u8>, Error> {
    let mut storage = [0; 1024];
    let mut builder = gnunet_hello::HelloBuilder::new(
        &mut storage,
        gnunet_hello::Limits {
            maximum_input_bytes: 65535,
            maximum_address_bytes: 1024,
            maximum_addresses: 8,
        },
    );
    if !empty {
        builder.add_address(b"tcp://127.0.0.1:2086")?;
    }
    let hello = builder.sign(key, gnunet_hello::AbsoluteTime::from_micros(999), profile)?;
    let mut value = vec![0; hello.message_len()?];
    hello.encode_message(&mut value)?;
    Ok(value)
}
#[test]
fn public_import_is_durable_and_survives_managed_replacement() -> Result<(), Error> {
    let directory = directory()?;
    let remote_key = EddsaPrivateKey::from_seed([81; 32]);
    let remote = PeerId(*remote_key.public_key().as_bytes());
    let local_key = EddsaPrivateKey::from_seed([83; 32]);
    let local = PeerId(*local_key.public_key().as_bytes());
    let message = hello(&remote_key, false)?;
    let record = WireRecord {
        peer: remote.0,
        subsystem: Some(HELLO_SUBSYSTEM),
        key: Some(HELLO_KEY),
        value: &message,
        expiry: 999,
    };
    let path = directory.0.join("journal");
    {
        let mut journal = Journal::open(&path)?;
        journal.reserve_managed(ManagedQuota {
            records: 1,
            bytes: 8192,
        })?;
        // Identical managed bytes are not an existing public bootstrap record.
        let mut initial = journal.prepare_managed(remote, &[], Some(&message), 100)?;
        assert_eq!(journal.sequence(), 0);
        assert!(journal.committed_after(0).next().is_none());
        assert_eq!(journal.commit(&mut initial), CommitOutcome::Committed);
        assert_eq!(
            journal
                .committed_after(0)
                .next()
                .ok_or(Error::NotReady)?
                .record,
            record
        );
        let prior = journal.commits();
        assert!(journal.store_public_if_absent(record)?);
        assert_eq!(
            journal.commits(),
            prior + 1,
            "one original URL must cause one actual store"
        );
        let mut replacement = journal.prepare_managed(local, &[], None, 100)?;
        assert_eq!(journal.commit(&mut replacement), CommitOutcome::Committed);
        assert_eq!(
            journal.records().count(),
            1,
            "managed replacement removed a public bootstrap record"
        );
        assert_eq!(
            journal.records().next().ok_or(Error::NotReady)?.value,
            message
        );
    }
    let mut journal = Journal::open(&path)?;
    let prior = journal.commits();
    assert!(!journal.store_public_if_absent(record)?);
    assert_eq!(journal.records().count(), 1);
    assert_eq!(
        journal.commits(),
        prior,
        "restart import committed an exact duplicate"
    );
    let mut addresses = Vec::new();
    let visit = journal.visit(
        remote,
        100,
        DiscoveryCursor::START,
        NonZeroUsize::MIN,
        &mut |address| {
            addresses.push(address.to_vec());
            Ok(VisitControl::Continue)
        },
    )?;
    assert!(visit.finished);
    assert_eq!(addresses, vec![b"tcp-127.0.0.1:2086".to_vec()]);
    Ok(())
}

#[test]
fn address_search_can_reach_its_peer_at_the_end_of_a_full_journal() -> Result<(), Error> {
    let d = directory()?;
    let mut journal = Journal::open(d.0.join("journal"))?;
    let peer = PeerId([1; 32]);
    let other = PeerId([2; 32]);
    let unrelated = record(other, b"unrelated");
    let target = WireRecord {
        peer: peer.0,
        subsystem: Some(TRANSPORT_URL_SUBSYSTEM),
        key: Some(TRANSPORT_URL_KEY),
        value: b"tcp-candidate\0",
        expiry: 999,
    };
    let mut rows = Vec::with_capacity(MAX_RECORDS);
    for _ in 1..MAX_RECORDS {
        rows.push(NewRow::new(Origin::Public, unrelated.as_wire())?);
    }
    rows.push(NewRow::new(Origin::Public, target)?);
    let snapshot = journal.snapshot.rewrite(|_| true, &rows, None)?;
    let mut transaction = journal.prepare(Candidate::Rows(snapshot))?;
    assert_eq!(journal.commit(&mut transaction), CommitOutcome::Committed);
    assert_eq!(journal.records().count(), MAX_RECORDS);
    assert_eq!(
        journal.store(record(peer, b"overflow\0"), false),
        Err(Error::Capacity),
    );
    let mut seen = Vec::new();
    let result = journal.visit(
        peer,
        100,
        DiscoveryCursor::START,
        NonZeroUsize::MIN,
        &mut |address| {
            seen.push(address.to_vec());
            Ok(VisitControl::Continue)
        },
    )?;
    assert!(result.finished);
    assert_eq!(seen, [b"tcp-candidate".to_vec()]);
    Ok(())
}

#[test]
fn scan_cursor_survives_replacement_expiry_and_reopen() -> Result<(), Error> {
    let d = directory()?;
    let path = d.0.join("db");
    let filter = Filter {
        peer: None,
        subsystem: Some(b"cache"),
        key: None,
    };
    let record = WireRecord {
        peer: [7; 32],
        subsystem: Some(b"cache"),
        key: Some(b"key"),
        value: b"old",
        expiry: 10,
    };
    let other = WireRecord {
        key: Some(b"other"),
        value: b"other",
        expiry: 20,
        ..record
    };
    let replacement = WireRecord {
        value: b"replacement",
        expiry: 21,
        ..record
    };
    let mut journal = Journal::open(&path)?;
    let first = Storage::store(&mut journal, record, false)?;
    let second = Storage::store(&mut journal, other, false)?;
    assert_eq!(
        journal.next(filter, 0)?.ok_or(Error::NotReady)?.sequence,
        first
    );
    let third = Storage::store(&mut journal, replacement, true)?;
    assert_eq!(
        journal.next(filter, first)?.ok_or(Error::NotReady)?.record,
        other
    );
    assert_eq!(
        journal.next(filter, second)?.ok_or(Error::NotReady)?.record,
        replacement
    );
    let commits = journal.commits();
    assert_eq!(journal.expire(20)?, 0);
    assert_eq!(journal.commits(), commits);
    assert_eq!(journal.expire(21)?, 1);
    assert_eq!(
        journal
            .next(filter, first)?
            .ok_or(Error::NotReady)?
            .sequence,
        third
    );
    assert_eq!(journal.expire(22)?, 1);
    drop(journal);
    let mut journal = Journal::open(&path)?;
    assert!(journal.next(filter, 0)?.is_none());
    assert_eq!(journal.sequence(), third);
    assert!(Storage::store(&mut journal, record, false)? > third);
    assert_eq!(
        journal.next(filter, third)?.ok_or(Error::NotReady)?.record,
        record
    );
    Ok(())
}

#[test]
fn replay_floor_does_not_expire_after_replacement_attempt() -> Result<(), Error> {
    let d = directory()?;
    let path = d.0.join("db");
    let mut journal = Journal::open(&path)?;
    let value = 5u64.to_be_bytes();
    let record = WireRecord {
        peer: [7; 32],
        subsystem: Some(TCP_REPLAY_SUBSYSTEM),
        key: Some(b"last-monotime"),
        value: &value,
        expiry: u64::MAX,
    };
    let first = Storage::store(&mut journal, record, true)?;
    let finite = WireRecord {
        expiry: 100,
        ..record
    };
    assert_eq!(
        Storage::store(&mut journal, finite, true),
        Err(Error::InvalidInput)
    );
    assert_eq!(journal.expire(u64::MAX)?, 0);
    drop(journal);
    let mut journal = Journal::open(&path)?;
    let older = WireRecord {
        value: &4u64.to_be_bytes(),
        ..record
    };
    assert_eq!(
        Storage::store(&mut journal, older, true),
        Err(Error::Replay)
    );
    assert_eq!(journal.sequence(), first);
    Ok(())
}
#[test]
fn profile_managed_reopen_and_public_remote_discovery_have_independent_authority()
-> Result<(), Error> {
    use core::num::NonZeroUsize;
    use gnunet_hello::SignatureProfile::{DeterministicPidDerivation, Gnunet029};
    let d = directory()?;
    let path = d.0.join("profile-db");
    let profiles = HelloProfiles {
        managed: DeterministicPidDerivation,
        discovery: Gnunet029,
    };
    let local_key = EddsaPrivateKey::from_seed([17; 32]);
    let local = PeerId(*local_key.public_key().as_bytes());
    let local_hello = hello_with_profile(&local_key, false, profiles.managed)?;
    let remote_key = EddsaPrivateKey::from_seed([19; 32]);
    let remote = PeerId(*remote_key.public_key().as_bytes());
    let remote_hello = hello_with_profile(&remote_key, false, profiles.discovery)?;
    let mut j = Journal::open_with_profiles(&path, profiles)?;
    j.reserve_managed(ManagedQuota {
        records: 1,
        bytes: 8192,
    })?;
    // Public values are not admitted as trusted managed HELLOs, even when their
    // bytes are not parseable under any HELLO profile.
    j.store(
        Record {
            peer: remote,
            subsystem: b"peerstore".to_vec(),
            key: b"peerstore-peer-hello-uri".to_vec(),
            value: vec![0, 255],
            expiry: 999,
        },
        false,
    )?;
    j.store(
        Record {
            peer: remote,
            subsystem: b"peerstore".to_vec(),
            key: b"peerstore-peer-hello-uri".to_vec(),
            value: remote_hello.clone(),
            expiry: 999,
        },
        false,
    )?;
    let mut tx = j.prepare_managed(local, &[], Some(&local_hello), 101)?;
    assert_eq!(j.commit(&mut tx), CommitOutcome::Committed);
    drop(tx);
    drop(j);
    assert!(matches!(Journal::open(&path), Err(Error::Authentication)));
    let mut j = Journal::open_with_profiles(&path, profiles)?;
    assert_eq!(j.records().filter(|r| r.peer == remote.0).count(), 2);
    assert!(
        j.records()
            .any(|r| r.peer == local.0 && r.value == local_hello)
    );
    let mut seen = Vec::new();
    let visit = j.visit(
        remote,
        101,
        DiscoveryCursor::START,
        NonZeroUsize::new(8).ok_or(Error::InvalidInput)?,
        &mut |address| {
            seen.push(address.to_vec());
            Ok(VisitControl::Continue)
        },
    )?;
    assert!(visit.finished);
    assert_eq!(seen, [b"tcp-127.0.0.1:2086".to_vec()]);
    drop(j);
    let mut j = Journal::open_with_profiles(
        &path,
        HelloProfiles {
            managed: profiles.managed,
            discovery: DeterministicPidDerivation,
        },
    )?;
    let mut count = 0;
    let visit = j.visit(
        remote,
        101,
        DiscoveryCursor::START,
        NonZeroUsize::new(8).ok_or(Error::InvalidInput)?,
        &mut |_| {
            count += 1;
            Ok(VisitControl::Continue)
        },
    )?;
    assert!(visit.finished);
    assert_eq!(count, 0);
    assert!(
        j.records()
            .any(|r| r.peer == remote.0 && r.value == remote_hello)
    );
    Ok(())
}
fn refuse_rename(journal: &Journal, step: TestStep) -> io::Result<()> {
    if step == TestStep::BeforeRename {
        fs::create_dir(&journal.path)?;
    }
    Ok(())
}
#[cfg(unix)]
fn obstruct_readback(journal: &Journal, step: TestStep) -> io::Result<()> {
    if step == TestStep::AfterRename {
        fs::rename(
            &journal.path,
            journal.authority.parent.join("saved-candidate"),
        )?;
        std::os::unix::fs::symlink(journal.authority.parent.join("absent"), &journal.path)?;
    }
    Ok(())
}
fn replace_fence(journal: &Journal, step: TestStep) -> io::Result<()> {
    if step == TestStep::AfterRename {
        fs::rename(
            journal.authority.parent.join(OWNER_FILE),
            journal.authority.parent.join("saved-fence"),
        )?;
        fs::write(journal.authority.parent.join(OWNER_FILE), b"new inode")?;
    }
    Ok(())
}
#[test]
fn durable_ranges_reopen_and_original_transaction_retains_the_real_fence() -> Result<(), Error> {
    let d = directory()?;
    let path = d.0.join("db");
    let mut j = Journal::open(&path)?;
    let (mut tx, first, last) = j.prepare_monotime(100, 10)?;
    assert_eq!((first, last), (100, 109));
    assert_eq!(j.highwater(), 0);
    assert_eq!(tx.outcome(), None);
    assert_eq!(j.commit(&mut tx), CommitOutcome::Committed);
    assert_eq!(j.highwater(), 109);
    assert_eq!(j.commits(), 1);
    let raw = fs::read(&path).map_err(|_| Error::Storage)?;
    assert_eq!(&raw[..4], b"GPS4");
    drop(j);
    assert!(matches!(Journal::open(&path), Err(Error::Conflict)));
    drop(tx);
    let mut j = Journal::open(&path)?;
    assert_eq!(j.highwater(), 109);
    assert_eq!(j.reserve_monotime(1, 1)?, (110, 110));
    assert_eq!(j.reserve_monotime(u64::MAX, 1), Err(Error::Overflow));
    assert_eq!(j.reserve_monotime(u64::MAX, 2), Err(Error::Overflow));
    assert_eq!(j.highwater(), 110);
    assert!(!j.transaction_pending());
    Ok(())
}
#[test]
fn managed_projection_preserves_foreign_values_and_empty_intent_withdraws_only_managed()
-> Result<(), Error> {
    let d = directory()?;
    let path = d.0.join("db");
    let mut j = Journal::open(&path)?;
    j.reserve_managed(ManagedQuota {
        records: 3,
        bytes: 8192,
    })?;
    let key = EddsaPrivateKey::from_seed([17; 32]);
    let peer = PeerId(*key.public_key().as_bytes());
    j.store(record(peer, b"foreign\0"), false)?;
    j.reserve_monotime(100, 10)?;
    let value = address(&key, 100)?;
    let hello = hello(&key, false)?;
    let mut tx = j.prepare_managed(
        peer,
        &[ManagedAddress {
            value: &value,
            expiry: 0,
        }],
        Some(&hello),
        101,
    )?;
    assert_eq!(j.commit(&mut tx), CommitOutcome::Committed);
    assert_eq!(j.snapshot.len(), 3);
    assert_eq!(
        j.snapshot
            .after(0)
            .next()
            .ok_or(Error::NotReady)?
            .record()
            .value,
        b"foreign\0"
    );
    assert_eq!(
        j.snapshot
            .after(0)
            .nth(1)
            .ok_or(Error::NotReady)?
            .record()
            .expiry,
        0
    );
    assert_eq!(
        j.snapshot
            .after(0)
            .nth(2)
            .ok_or(Error::NotReady)?
            .record()
            .expiry,
        999
    );
    drop(tx);
    drop(j);
    let mut j = Journal::open(&path)?;
    j.reserve_managed(ManagedQuota {
        records: 3,
        bytes: 8192,
    })?;
    assert_eq!(j.snapshot.len(), 3);
    let mut tx = j.prepare_managed(peer, &[], None, 102)?;
    assert_eq!(j.commit(&mut tx), CommitOutcome::Committed);
    assert_eq!(j.snapshot.len(), 1);
    assert_eq!(
        j.snapshot
            .after(0)
            .next()
            .ok_or(Error::NotReady)?
            .record()
            .value,
        b"foreign\0"
    );
    assert_eq!(j.highwater(), 109);
    Ok(())
}
#[test]
fn reserved_partition_and_invalid_signatures_refuse_before_publication() -> Result<(), Error> {
    let d = directory()?;
    let mut j = Journal::open(d.0.join("db"))?;
    let peer = PeerId([1; 32]);
    let stored = record(peer, b"public\0");
    let size = input_record_bytes(stored.value.len(), stored.subsystem.len(), stored.key.len())?;
    j.reserve_managed(ManagedQuota {
        records: MAX_RECORDS - 1,
        bytes: MAX_BYTES - HEADER - size,
    })?;
    j.store(stored, false)?;
    let raw = fs::read(&j.path).map_err(|_| Error::Storage)?;
    assert_eq!(
        j.store(record(peer, b"second\0"), false),
        Err(Error::Capacity)
    );
    assert_eq!(fs::read(&j.path).map_err(|_| Error::Storage)?, raw);
    assert!(!j.transaction_pending());
    let key = EddsaPrivateKey::from_seed([17; 32]);
    let value = address(&key, 100)?;
    assert!(matches!(
        j.prepare_managed(
            peer,
            &[ManagedAddress {
                value: &value,
                expiry: 999
            }],
            None,
            101
        ),
        Err(Error::Authentication)
    ));
    let own = PeerId(*key.public_key().as_bytes());
    assert!(matches!(
        j.prepare_managed(
            own,
            &[ManagedAddress {
                value: &value,
                expiry: 999
            }],
            None,
            101
        ),
        Err(Error::Replay)
    ));
    let empty = hello(&key, true)?;
    assert_eq!(gnunet_hello::message_expiration(&empty)?.as_micros(), 0);
    assert!(matches!(
        j.prepare_managed(own, &[], Some(&empty), 101),
        Err(Error::Authentication)
    ));
    assert_eq!(fs::read(&j.path).map_err(|_| Error::Storage)?, raw);
    assert!(!j.transaction_pending());
    Ok(())
}
#[test]
fn prepared_abort_retires_only_the_original_without_io_or_issuing_its_range() -> Result<(), Error> {
    let d = directory()?;
    let mut j = Journal::open(d.0.join("db"))?;
    let (mut original, _, _) = j.prepare_monotime(100, 10)?;
    assert_eq!(
        j.abort_prepared(&mut original)?,
        CommitOutcome::NotCommitted(Error::Cancelled)
    );
    assert_eq!(
        original.outcome(),
        Some(CommitOutcome::NotCommitted(Error::Cancelled))
    );
    assert_eq!(
        original.failure().ok_or(Error::NotReady)?.stage,
        "prepared-abort"
    );
    assert!(!j.path.exists());
    assert!(!j.transaction_pending());
    assert_eq!(j.highwater(), 0);
    assert_eq!(j.commits(), 0);
    assert_eq!(j.abort_prepared(&mut original), Err(Error::Stale));
    assert_eq!(
        j.commit(&mut original),
        CommitOutcome::NotCommitted(Error::Stale)
    );
    assert_eq!(
        original.outcome(),
        Some(CommitOutcome::NotCommitted(Error::Cancelled))
    );
    assert_eq!(j.reserve_monotime(100, 10)?, (100, 109));
    Ok(())
}
#[test]
fn all_input_bounds_precede_hash_parse_copy_and_any_transaction_admission() -> Result<(), Error> {
    let d = directory()?;
    let mut j = Journal::open(d.0.join("db"))?;
    j.reserve_managed(ManagedQuota {
        records: 4,
        bytes: 300,
    })?;
    j.reserve_monotime(100, 1)?;
    let raw = fs::read(&j.path).map_err(|_| Error::Storage)?;
    let peer = PeerId([1; 32]);
    let too_large = vec![1; 65536];
    assert!(matches!(
        j.prepare_managed(
            peer,
            &[ManagedAddress {
                value: &too_large,
                expiry: 999
            }],
            None,
            101
        ),
        Err(Error::TooLarge)
    ));
    assert!(matches!(
        j.prepare_managed(peer, &[], Some(&too_large), 101),
        Err(Error::TooLarge)
    ));
    assert_eq!(
        validate_hello(
            peer,
            &too_large,
            101,
            gnunet_hello::SignatureProfile::Gnunet029
        ),
        Err(Error::TooLarge)
    );
    let malformed = [1; 120];
    // Each individual frame fits; the total exceeds the reserved partition.
    // Capacity must precede the first malformed-value parse or signature hash.
    assert!(matches!(
        j.prepare_managed(
            peer,
            &[
                ManagedAddress {
                    value: &malformed,
                    expiry: 999
                },
                ManagedAddress {
                    value: &malformed,
                    expiry: 999
                }
            ],
            None,
            101
        ),
        Err(Error::Capacity)
    ));
    let hello_frame_overflow = vec![1; 65441];
    assert!(matches!(
        j.prepare_managed(peer, &[], Some(&hello_frame_overflow), 101),
        Err(Error::TooLarge)
    ));
    assert_eq!(fs::read(&j.path).map_err(|_| Error::Storage)?, raw);
    assert_eq!(j.highwater(), 100);
    assert_eq!(j.commits(), 1);
    assert!(!j.transaction_pending());
    Ok(())
}
#[test]
fn rename_error_retains_original_io_and_recovery_proves_unchanged_predecessor() -> Result<(), Error>
{
    let d = directory()?;
    let mut j = Journal::open(d.0.join("db"))?;
    j.test_hook = Some(refuse_rename);
    assert_eq!(j.reserve_monotime(100, 1), Err(Error::OutcomeUnknown));
    assert_eq!(j.highwater(), 0);
    assert_eq!(j.reserve_monotime(200, 1), Err(Error::WouldBlock));
    let mut tx = j.take_deferred().ok_or(Error::NotReady)?;
    assert_eq!(tx.number(), 1);
    assert!(j.take_deferred().is_none());
    let failure = tx.failure().ok_or(Error::NotReady)?;
    assert_eq!(failure.stage, "rename");
    let cause = failure.io.as_ref().ok_or(Error::NotReady)?;
    #[cfg(unix)]
    assert!(cause.raw_os_error().is_some());
    #[cfg(windows)]
    assert!(
        cause.raw_os_error().is_some()
            || cause
                .get_ref()
                .is_some_and(|source| source.is::<gnunet_native::paths::StatusError>())
    );
    fs::remove_dir(&j.path).map_err(|_| Error::Storage)?;
    j.test_hook = None;
    assert!(matches!(j.recover(&mut tx), CommitOutcome::NotCommitted(_)));
    assert_eq!(j.commits(), 0);
    assert_eq!(j.highwater(), 0);
    assert!(!j.transaction_pending());
    assert_eq!(tx.failure().ok_or(Error::NotReady)?.stage, "rename");
    assert!(j.io_quiescent(&tx));
    assert_eq!(j.reserve_monotime(100, 1)?, (100, 100));
    Ok(())
}
#[cfg(unix)]
#[test]
fn after_rename_read_error_stays_unknown_until_exact_same_inode_candidate_is_recovered()
-> Result<(), Error> {
    let d = directory()?;
    let mut j = Journal::open(d.0.join("db"))?;
    let value = vec![0x5a; 16 * 1024 + 7];
    j.store(record(PeerId([1; 32]), &value), false)?;
    let predecessor = j.generation();
    j.test_hook = Some(obstruct_readback);
    let (mut tx, _, _) = j.prepare_monotime(100, 1)?;
    assert!(matches!(j.commit(&mut tx), CommitOutcome::Unknown(_)));
    assert_eq!(tx.failure().ok_or(Error::NotReady)?.stage, "readback-open");
    assert_eq!(j.abort_prepared(&mut tx), Err(Error::OutcomeUnknown));
    assert!(
        tx.failure()
            .and_then(|f| f.io.as_ref())
            .and_then(io::Error::raw_os_error)
            .is_some()
    );
    assert!(matches!(j.recover(&mut tx), CommitOutcome::Unknown(_)));
    assert!(tx.recovery_failure().is_some());
    assert_eq!(j.highwater(), 0);
    assert_eq!(j.generation(), predecessor);
    fs::remove_file(&j.path).map_err(|_| Error::Storage)?;
    let saved = d.0.join("saved-candidate");
    let original = fs::read(&saved).map_err(|_| Error::Storage)?;
    fs::copy(&saved, &j.path).map_err(|_| Error::Storage)?;
    assert!(matches!(j.recover(&mut tx), CommitOutcome::Unknown(_)));
    assert_eq!(
        tx.recovery_failure().ok_or(Error::NotReady)?.stage,
        "unresolved-bytes"
    );
    assert_eq!(j.highwater(), 0, "identical bytes on a replacement inode");
    fs::remove_file(&j.path).map_err(|_| Error::Storage)?;
    fs::rename(saved, &j.path).map_err(|_| Error::Storage)?;
    let mut altered = original.clone();
    *altered.last_mut().ok_or(Error::Malformed)? ^= 1;
    let mut extended = original.clone();
    extended.push(0);
    for changed in [&altered[..], &extended[..], &original[..original.len() - 1]] {
        fs::write(&j.path, changed).map_err(|_| Error::Storage)?;
        assert!(matches!(j.recover(&mut tx), CommitOutcome::Unknown(_)));
        assert_eq!(
            tx.recovery_failure().ok_or(Error::NotReady)?.stage,
            "unresolved-bytes"
        );
        assert_eq!(j.highwater(), 0, "different bytes on the original inode");
    }
    fs::write(&j.path, original).map_err(|_| Error::Storage)?;
    assert_eq!(j.recover(&mut tx), CommitOutcome::Committed);
    assert_eq!(j.highwater(), 100);
    assert_eq!(j.generation(), predecessor + 1);
    assert_eq!(j.commits(), 2);
    assert_eq!(j.records().next().ok_or(Error::NotReady)?.value, value);
    assert_eq!(tx.failure().ok_or(Error::NotReady)?.stage, "readback-open");
    assert!(matches!(
        j.recover(&mut tx),
        CommitOutcome::NotCommitted(Error::Stale)
    ));
    assert_eq!(j.commits(), 2);
    // Recovery resolved the original interval but did not produce an issuance
    // receipt. The next successful reservation cannot return its scalar.
    j.test_hook = None;
    assert_eq!(j.reserve_monotime(100, 1)?, (101, 101));
    Ok(())
}

#[test]
fn timestamp_reservation_shares_the_original_row_image_through_commit_and_reopen()
-> Result<(), Error> {
    let d = directory()?;
    let path = d.0.join("db");
    let mut j = Journal::open(&path)?;
    let value = b"retained across timestamp changes\0";
    j.store(record(PeerId([1; 32]), value), false)?;
    let retained = j.records().next().ok_or(Error::NotReady)?.value.as_ptr();
    let (mut tx, first, end) = j.prepare_monotime(100, 5)?;
    assert_eq!((first, end), (100, 104));
    let pending = j.pending.as_ref().ok_or(Error::NotReady)?;
    let [_, body] = pending.candidate.parts(&j.snapshot);
    assert_eq!(body.as_ptr(), j.snapshot.bytes()[HEADER..].as_ptr());
    assert_eq!(j.commit(&mut tx), CommitOutcome::Committed);
    assert_eq!(
        j.records().next().ok_or(Error::NotReady)?.value.as_ptr(),
        retained
    );
    let body = j.snapshot.bytes()[HEADER..].to_vec();
    drop(tx);
    drop(j);

    let j = Journal::open(path)?;
    assert_eq!((j.highwater(), j.sequence()), (104, 1));
    assert_eq!(&j.snapshot.bytes()[HEADER..], body);
    let row = j.records().next().ok_or(Error::NotReady)?;
    assert_eq!(row.value, value);
    let bytes = j.snapshot.bytes();
    assert_eq!(
        row.value.as_ptr(),
        bytes[bytes.len() - value.len()..].as_ptr()
    );
    Ok(())
}
#[test]
fn lost_physical_fence_is_sticky_and_never_adopts_a_replacement() -> Result<(), Error> {
    let d = directory()?;
    let mut j = Journal::open(d.0.join("db"))?;
    j.test_hook = Some(replace_fence);
    let (mut tx, _, _) = j.prepare_monotime(100, 1)?;
    assert!(matches!(
        j.commit(&mut tx),
        CommitOutcome::Unknown(Error::Conflict)
    ));
    assert!(j.authority_lost());
    fs::remove_file(d.0.join(OWNER_FILE)).map_err(|_| Error::Storage)?;
    fs::rename(d.0.join("saved-fence"), d.0.join(OWNER_FILE)).map_err(|_| Error::Storage)?;
    assert!(matches!(
        j.recover(&mut tx),
        CommitOutcome::Unknown(Error::Conflict)
    ));
    assert_eq!(j.highwater(), 0);
    assert_eq!(j.commits(), 0);
    assert!(j.authority_lost());
    assert_eq!(j.reserve_monotime(200, 1), Err(Error::WouldBlock));
    Ok(())
}
#[test]
fn changed_predecessor_and_foreign_original_handle_cannot_publish() -> Result<(), Error> {
    let d = directory()?;
    let other = directory()?;
    let mut j = Journal::open(d.0.join("db"))?;
    let mut k = Journal::open(other.0.join("db"))?;
    let (mut tx, _, _) = j.prepare_monotime(100, 1)?;
    let (mut foreign, _, _) = k.prepare_monotime(200, 1)?;
    assert_eq!(
        j.commit(&mut foreign),
        CommitOutcome::NotCommitted(Error::Stale)
    );
    assert_eq!(foreign.outcome(), None);
    assert!(k.transaction_pending());
    assert!(j.transaction_pending());
    fs::write(&j.path, b"foreign bytes").map_err(|_| Error::Storage)?;
    assert_eq!(
        j.commit(&mut tx),
        CommitOutcome::NotCommitted(Error::Conflict)
    );
    assert_eq!(
        fs::read(&j.path).map_err(|_| Error::Storage)?,
        b"foreign bytes"
    );
    assert_eq!(j.highwater(), 0);
    assert_eq!(k.commit(&mut foreign), CommitOutcome::Committed);
    Ok(())
}
#[test]
fn foreign_formats_and_nonregular_database_paths_are_rejected_without_overwrite()
-> Result<(), Error> {
    let d = directory()?;
    let path = d.0.join("db");
    let old = b"GPS3unsupported";
    fs::write(&path, old).map_err(|_| Error::Storage)?;
    assert!(matches!(Journal::open(&path), Err(Error::Storage)));
    assert_eq!(fs::read(&path).map_err(|_| Error::Storage)?, old);
    fs::remove_file(&path).map_err(|_| Error::Storage)?;
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(d.0.join("elsewhere"), &path).map_err(|_| Error::Storage)?;
        assert!(matches!(Journal::open(&path), Err(Error::Storage)));
        assert!(
            fs::symlink_metadata(&path)
                .map_err(|_| Error::Storage)?
                .file_type()
                .is_symlink()
        );
    }
    #[cfg(windows)]
    {
        fs::create_dir(&path).map_err(|_| Error::Storage)?;
        assert!(Journal::open(&path).is_err());
        assert!(path.is_dir());
    }
    Ok(())
}

#[test]
fn exact_managed_address_frame_and_reserved_byte_limits_are_atomic() -> Result<(), Error> {
    let d = directory()?;
    let mut j = Journal::open(d.0.join("db"))?;
    let generated = u64::MAX - 1;
    j.reserve_monotime(generated, 1)?;
    let key = EddsaPrivateKey::from_seed([17; 32]);
    let peer = PeerId(*key.public_key().as_bytes());
    let mut values = Vec::new();
    for native_bytes in [65322, 65323] {
        let mut native = vec![b'x'; native_bytes];
        native[..4].copy_from_slice(b"tcp-");
        let region = own_wire::signed_region(&native, generated)?;
        let record = own_wire::AddressRecord {
            signature: key.sign(29, &region)?,
            generated,
            network: u32::MAX,
            native: &native,
        };
        let mut value = vec![0; record.encoded_len()?];
        record.encode(&mut value)?;
        values.push(value);
    }
    assert_eq!((values[0].len(), values[1].len()), (65444, 65445));
    let exact = input_record_bytes(
        values[0].len(),
        own_wire::SUBSYSTEM.len(),
        own_wire::KEY.len(),
    )?;
    let wire_bytes = exact - ROW_METADATA_BYTES;
    assert_eq!(wire_bytes, 65535);
    j.reserve_managed(ManagedQuota::for_wire_bytes(1, wire_bytes - 1)?)?;
    let before = fs::read(&j.path).map_err(|_| Error::Storage)?;
    assert!(matches!(
        j.prepare_managed(
            peer,
            &[ManagedAddress {
                value: &values[0],
                expiry: u64::MAX
            }],
            None,
            100
        ),
        Err(Error::Capacity)
    ));
    assert_eq!(fs::read(&j.path).map_err(|_| Error::Storage)?, before);
    assert!(!j.transaction_pending());
    j.reserve_managed(ManagedQuota::for_wire_bytes(1, wire_bytes)?)?;
    let mut tx = j.prepare_managed(
        peer,
        &[ManagedAddress {
            value: &values[0],
            expiry: u64::MAX,
        }],
        None,
        100,
    )?;
    assert_eq!(j.commit(&mut tx), CommitOutcome::Committed);
    assert_eq!(j.snapshot.bytes().len(), HEADER + exact);
    assert_eq!(
        j.snapshot
            .after(0)
            .next()
            .ok_or(Error::NotReady)?
            .record()
            .value,
        values[0]
    );
    drop(tx);
    let before = fs::read(&j.path).map_err(|_| Error::Storage)?;
    assert!(matches!(
        j.prepare_managed(
            peer,
            &[ManagedAddress {
                value: &values[1],
                expiry: u64::MAX
            }],
            None,
            100
        ),
        Err(Error::TooLarge)
    ));
    assert_eq!(fs::read(&j.path).map_err(|_| Error::Storage)?, before);
    assert!(!j.transaction_pending());
    assert_eq!(j.highwater(), generated);
    assert_eq!(j.commits(), 2);
    drop(j);
    let j = Journal::open(d.0.join("db"))?;
    assert_eq!(j.highwater(), generated);
    assert_eq!(
        j.snapshot
            .after(0)
            .next()
            .ok_or(Error::NotReady)?
            .record()
            .value,
        values[0]
    );
    Ok(())
}

#[test]
fn joint_valid_address_and_hello_exact_reserved_bytes_and_records_are_enforced() -> Result<(), Error>
{
    let d = directory()?;
    let mut j = Journal::open(d.0.join("db"))?;
    j.reserve_monotime(100, 1)?;
    let key = EddsaPrivateKey::from_seed([17; 32]);
    let peer = PeerId(*key.public_key().as_bytes());
    let value = address(&key, 100)?;
    let hello = hello(&key, false)?;
    let exact = input_record_bytes(value.len(), own_wire::SUBSYSTEM.len(), own_wire::KEY.len())?
        + input_record_bytes(hello.len(), HELLO_SUBSYSTEM.len(), HELLO_KEY.len())?;
    let wire_bytes = exact - 2 * ROW_METADATA_BYTES;
    let before = fs::read(&j.path).map_err(|_| Error::Storage)?;
    j.reserve_managed(ManagedQuota {
        records: 1,
        bytes: exact,
    })?;
    assert!(matches!(
        j.prepare_managed(
            peer,
            &[ManagedAddress {
                value: &value,
                expiry: 999
            }],
            Some(&hello),
            101
        ),
        Err(Error::Capacity)
    ));
    j.reserve_managed(ManagedQuota::for_wire_bytes(2, wire_bytes - 1)?)?;
    assert!(matches!(
        j.prepare_managed(
            peer,
            &[ManagedAddress {
                value: &value,
                expiry: 999
            }],
            Some(&hello),
            101
        ),
        Err(Error::Capacity)
    ));
    assert_eq!(fs::read(&j.path).map_err(|_| Error::Storage)?, before);
    assert!(!j.transaction_pending());
    j.reserve_managed(ManagedQuota::for_wire_bytes(2, wire_bytes)?)?;
    let mut tx = j.prepare_managed(
        peer,
        &[ManagedAddress {
            value: &value,
            expiry: 999,
        }],
        Some(&hello),
        101,
    )?;
    assert_eq!(j.commit(&mut tx), CommitOutcome::Committed);
    assert_eq!(j.snapshot.len(), 2);
    assert_eq!(j.snapshot.bytes().len(), HEADER + exact);
    assert_eq!(
        j.snapshot
            .after(0)
            .next()
            .ok_or(Error::NotReady)?
            .record()
            .value,
        value
    );
    assert_eq!(
        j.snapshot
            .after(0)
            .nth(1)
            .ok_or(Error::NotReady)?
            .record()
            .value,
        hello
    );
    Ok(())
}

#[test]
fn public_replace_matches_official_keys_across_origins_and_later_withdrawal_preserves_it()
-> Result<(), Error> {
    let d = directory()?;
    let mut j = Journal::open(d.0.join("db"))?;
    j.reserve_managed(ManagedQuota {
        records: 3,
        bytes: 8192,
    })?;
    let key = EddsaPrivateKey::from_seed([17; 32]);
    let peer = PeerId(*key.public_key().as_bytes());
    j.reserve_monotime(100, 1)?;
    j.store(record(peer, b"foreign\0"), false)?;
    let value = address(&key, 100)?;
    let hello = hello(&key, false)?;
    let mut tx = j.prepare_managed(
        peer,
        &[ManagedAddress {
            value: &value,
            expiry: 999,
        }],
        Some(&hello),
        101,
    )?;
    assert_eq!(j.commit(&mut tx), CommitOutcome::Committed);
    drop(tx);
    assert_eq!(j.snapshot.len(), 3);
    j.store(record(peer, b"replacement\0"), true)?;
    assert_eq!(j.snapshot.len(), 2);
    assert!(
        j.snapshot
            .after(0)
            .all(|row| row.origin() != Origin::Address)
    );
    assert!(
        j.snapshot
            .after(0)
            .any(|row| row.origin() == Origin::Hello && row.record().value == hello)
    );
    assert!(
        j.snapshot
            .after(0)
            .any(|row| row.origin() == Origin::Public && row.record().value == b"replacement\0")
    );
    let mut tx = j.prepare_managed(peer, &[], None, 102)?;
    assert_eq!(j.commit(&mut tx), CommitOutcome::Committed);
    drop(tx);
    assert_eq!(j.snapshot.len(), 1);
    assert!(j.snapshot.after(0).next().ok_or(Error::NotReady)?.origin() == Origin::Public);
    assert_eq!(
        j.snapshot
            .after(0)
            .next()
            .ok_or(Error::NotReady)?
            .record()
            .value,
        b"replacement\0"
    );
    drop(j);
    let j = Journal::open(d.0.join("db"))?;
    assert_eq!(j.snapshot.len(), 1);
    assert_eq!(
        j.snapshot
            .after(0)
            .next()
            .ok_or(Error::NotReady)?
            .record()
            .value,
        b"replacement\0"
    );
    Ok(())
}
