//! Durable Journal replacement cursors, replay floors, and writer exclusion.

use gnunet_peerstore::{Filter, Record, Storage};
use gnunet_transport_peerstore_runtime::peerstore::Journal;
use gnunet_types::Error;
use std::{
    path::PathBuf,
    sync::atomic::{AtomicU64, Ordering},
};

static NEXT: AtomicU64 = AtomicU64::new(0);
type Test = Result<(), Box<dyn std::error::Error>>;
struct Directory(PathBuf);
impl Directory {
    fn new() -> Result<Self, std::io::Error> {
        let p = std::env::temp_dir().join(format!(
            "gnunet-rust-ps-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&p)?;
        Ok(Self(p))
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _cleanup = std::fs::remove_dir_all(&self.0);
    }
}
#[test]
fn replacement_advances_durable_cursor_and_preserves_replay_floor() -> Test {
    let directory = Directory::new()?;
    let path = directory.0.join("history");
    let mut journal = Journal::open(&path)?;
    assert!(matches!(Journal::open(&path), Err(Error::Conflict)));
    let (_, reserved) = journal.reserve_monotime(9000, 1000)?;

    // These are the official TCP communicator's replay-record key and value.
    let original = 1000u64.to_be_bytes();
    let replacement = 2000u64.to_be_bytes();
    let record = Record {
        peer: [6; 32],
        subsystem: Some(b"transport_tcp_communicator"),
        key: Some(b"transport-tcp-communicator-handshake"),
        value: &original,
        expiry: u64::MAX,
    };
    let filter = Filter {
        peer: Some(record.peer),
        subsystem: record.subsystem,
        key: record.key,
    };
    let previous = journal.store(record, true)?;
    assert_eq!(
        journal.next(filter, 0)?.ok_or(Error::Stale)?.sequence,
        previous
    );

    let replaced = journal.store(
        Record {
            value: &replacement,
            ..record
        },
        true,
    )?;
    assert!(replaced > previous);
    let row = journal.next(filter, previous)?.ok_or(Error::Stale)?;
    assert_eq!(row.sequence, replaced);
    assert_eq!(row.record.value, replacement);
    assert!(journal.next(filter, replaced)?.is_none());
    assert_eq!(journal.store(record, true), Err(Error::Replay));

    drop(journal);
    let mut reopened = Journal::open(&path)?;
    let (first, _) = reopened.reserve_monotime(1, 1)?;
    assert!(first > reserved);
    let row = reopened.next(filter, 0)?.ok_or(Error::Stale)?;
    assert_eq!(row.sequence, replaced);
    assert_eq!(row.record.value, replacement);
    assert!(reopened.next(filter, replaced)?.is_none());
    Ok(())
}

#[test]
fn accepted_filename_extensions_never_replace_the_directory_writer_fence()
-> Result<(), Box<dyn std::error::Error>> {
    for name in ["ledger.new", "ledger.lock"] {
        let directory = Directory::new()?;
        let path = directory.0.join(name);
        let mut journal = Journal::open(&path)?;
        let fence = directory.0.join(".gnunet-peerstore-owner.lock");
        let before = gnunet_native::filesystem::FileIdentity::of(&std::fs::File::open(&fence)?)?;
        let (_, last) = journal.reserve_monotime(10, 100)?;
        let after = gnunet_native::filesystem::FileIdentity::of(&std::fs::File::open(&fence)?)?;
        assert_eq!(before, after);
        assert!(matches!(
            Journal::open(directory.0.join("sibling")),
            Err(Error::Conflict)
        ));
        assert!(matches!(Journal::open(&fence), Err(Error::InvalidInput)));
        assert!(matches!(
            Journal::open(directory.0.join(".GNUNET-PEERSTORE-OWNER.LOCK")),
            Err(Error::InvalidInput)
        ));
        drop(journal);
        let mut journal = Journal::open(&path)?;
        let (first, end) = journal.reserve_monotime(1, 1)?;
        assert!(first > last);
        // Snapshot layout belongs to the codec tests. A real second reopen
        // must accept the entire committed file and retain its actual highwater.
        drop(journal);
        let journal = Journal::open(&path)?;
        assert_eq!(journal.highwater(), end);
        let mut files: Vec<_> = std::fs::read_dir(&directory.0)?
            .collect::<Result<Vec<_>, _>>()?
            .into_iter()
            .map(|entry| entry.file_name())
            .collect();
        files.sort();
        assert_eq!(files.len(), 2); // committed data and stable owner fence only
    }
    Ok(())
}
