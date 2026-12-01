//! Bounded PEERSTORE with a live catalog and one fenced journal owner.
mod catalog;
mod files;
mod journal;

use catalog::{Catalog, Input, Mode};
use gnunet_peerstore::{Filter, Record, Row, ScanRow, Storage, StoreFrame};
use gnunet_types::Error;
use journal::Journal;
use std::{io, path::Path};

/// Explicit live and durable-log limits; no silent quota eviction.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum active rows.
    pub records: usize,
    /// Maximum active complete record bytes.
    pub live_bytes: usize,
    /// Maximum physical WAL bytes, including metadata.
    pub wal_bytes: u64,
    /// Durable compaction threshold, capped by wal_bytes.
    pub checkpoint_bytes: u64,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            records: 4096,
            live_bytes: 8 * 1024 * 1024,
            wal_bytes: 16 * 1024 * 1024,
            checkpoint_bytes: 12 * 1024 * 1024,
        }
    }
}
/// Original retained native failure, without replacing uncertain I/O by success.
#[derive(Debug)]
pub struct Failure {
    /// Actual storage stage.
    pub stage: &'static str,
    /// Protocol-level known/unknown classification.
    pub classification: Error,
    /// Original OS failure when present.
    pub io: Option<io::Error>,
    /// Independent failure removing only the captured staging entry.
    pub cleanup: Option<io::Error>,
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PEERSTORE {}: {}", self.stage, self.classification)?;
        if let Some(e) = &self.io {
            write!(f, ": {e}")?
        }
        if let Some(error) = &self.cleanup {
            write!(f, "; independent staging cleanup: {error}")?;
        }
        Ok(())
    }
}
impl std::error::Error for Failure {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        self.io.as_ref().map(|e| e as _)
    }
}
fn native(stage: &'static str, error: io::Error) -> Failure {
    Failure {
        stage,
        classification: Error::Storage,
        io: Some(error),
        cleanup: None,
    }
}
fn protocol(stage: &'static str, error: Error) -> Failure {
    Failure {
        stage,
        classification: error,
        io: None,
        cleanup: None,
    }
}

/// The live records and their original fenced WAL. Native operations are
/// synchronous; callers may place the owner behind an explicit bounded worker.
pub struct Wal {
    catalog: Catalog,
    journal: Journal,
}

impl Wal {
    /// Open and recover the private WAL. Complete corrupt artifacts are
    /// preserved and refused; only a torn final transaction can be retired.
    pub fn open(directory: impl AsRef<Path>, limits: Limits) -> Result<Self, Failure> {
        let (journal, catalog) = Journal::open(directory.as_ref(), limits)?;
        Ok(Self { catalog, journal })
    }

    /// Actual directory-barrier availability observed at open/checkpoint. A
    /// completed file sync does not manufacture an unavailable naming barrier.
    pub fn directory_sync(&self) -> gnunet_native::DirectorySync {
        self.journal.directory_sync()
    }

    /// Last known committed live rows; a retained failure remains unresolved.
    #[must_use]
    pub fn records(&self) -> usize {
        self.catalog.rows().len()
    }

    /// Last known committed monotonic sequence, including expiration transactions.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        self.journal.sequence()
    }

    /// Incomplete trailing bytes actually retired during this open.
    #[must_use]
    pub const fn recovered_tail(&self) -> u64 {
        self.journal.recovered_tail()
    }

    /// Original unresolved I/O cause, independently from MQ loss.
    #[must_use]
    pub fn failure(&self) -> Option<&Failure> {
        self.journal.failure()
    }

    /// Transfer the original retained uncertainty cause to the explicit worker's
    /// terminal report without cloning or replacing its native error.
    pub fn take_failure(&mut self) -> Option<Failure> {
        self.journal.take_failure()
    }

    /// Whether fresh storage operations are forbidden by original uncertainty.
    #[must_use]
    pub const fn poisoned(&self) -> bool {
        self.journal.poisoned()
    }

    /// Ingest one checked included HELLO without repeating a committed exact
    /// public record on startup. Peer, subsystem, key, value and expiry must all
    /// match. This does not change ordinary IPC MULTIPLE's append semantics.
    /// Unknown storage still refuses work; equality never resolves uncertainty.
    pub fn import_hello(
        &mut self,
        included: &crate::bootstrap::Included,
    ) -> Result<crate::bootstrap::StoreOutcome, Error> {
        use crate::bootstrap::StoreOutcome;
        self.journal.ready()?;
        let record = included.record();
        if self.catalog.contains(record) {
            self.journal.verify_bootstrap()?;
            return Ok(StoreOutcome::AlreadyPresent);
        }
        self.store(record, false)?;
        Ok(StoreOutcome::Stored)
    }
    pub(crate) fn store_frame(&mut self, frame: &StoreFrame) -> Result<u64, Error> {
        self.commit(Input::Frame(frame))
    }

    pub(crate) fn scan(
        &mut self,
        filter: Filter<'_>,
        after: u64,
    ) -> Result<Option<ScanRow>, Error> {
        self.journal.ready()?;
        self.catalog.scan(filter, after)
    }

    fn commit(&mut self, input: Input<'_>) -> Result<u64, Error> {
        self.journal.ready()?;
        let sequence = self.journal.next_sequence()?;
        self.catalog
            .prepare(sequence, input)?
            .commit(|rows, row| self.journal.store(rows, row))?;
        Ok(sequence)
    }
}

impl Storage for Wal {
    fn store(&mut self, record: Record<'_>, replace: bool) -> Result<u64, Error> {
        self.commit(Input::Record(record, Mode::from_replace(replace)))
    }

    fn next(&self, filter: Filter<'_>, after: u64) -> Result<Option<Row<'_>>, Error> {
        self.journal.ready()?;
        Ok(self.catalog.next(filter, after))
    }

    fn expire(&mut self, now: u64) -> Result<u64, Error> {
        self.journal.ready()?;
        if !self.catalog.has_expired(now) {
            return Ok(0);
        }
        let sequence = self.journal.next_sequence()?;
        self.journal.expire(self.catalog.rows(), sequence, now)?;
        Ok(self.catalog.expire(now) as u64)
    }
}
