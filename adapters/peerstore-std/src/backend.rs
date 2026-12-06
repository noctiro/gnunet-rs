//! Bounded PEERSTORE catalog with one original durable writer.
mod catalog;
mod files;
mod journal;
#[cfg(feature = "sqlite")]
mod sqlite;

use catalog::{Catalog, Input, Mode};
use gnunet_peerstore::{Filter, Record, Row, ScanRow, Storage, StoreFrame};
use gnunet_types::Error;
use journal::Journal;
use std::{
    io,
    path::{Path, PathBuf},
};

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
    /// Independent failure during cleanup of an original storage resource.
    pub cleanup: Option<io::Error>,
}
impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "PEERSTORE {}: {}", self.stage, self.classification)?;
        if let Some(e) = &self.io {
            write!(f, ": {e}")?
        }
        if let Some(error) = &self.cleanup {
            write!(f, "; independent storage cleanup: {error}")?;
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

/// The selected durable storage location.
#[derive(Debug)]
pub enum Location {
    /// Private directory containing the native WAL.
    Wal(PathBuf),
    /// Private SQLite database filename.
    #[cfg(feature = "sqlite")]
    Sqlite(PathBuf),
}

impl Location {
    /// Configured WAL directory or SQLite filename.
    #[must_use]
    pub fn path(&self) -> &Path {
        match self {
            Self::Wal(path) => path,
            #[cfg(feature = "sqlite")]
            Self::Sqlite(path) => path,
        }
    }

    /// Backend label used in startup diagnostics.
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Wal(_) => "rust-wal",
            #[cfg(feature = "sqlite")]
            Self::Sqlite(_) => "sqlite",
        }
    }

    /// Persistence implementation used in startup diagnostics.
    #[must_use]
    pub const fn persistence(&self) -> &'static str {
        match self {
            Self::Wal(_) => "fsync",
            #[cfg(feature = "sqlite")]
            Self::Sqlite(_) => "sqlite",
        }
    }
}

enum Durable {
    Wal(Journal),
    #[cfg(feature = "sqlite")]
    Sqlite(sqlite::Sqlite),
}

/// The live records and their original fenced writer. A caller may transfer
/// this synchronous owner to a bounded blocking worker.
pub struct Store {
    catalog: Catalog,
    durable: Durable,
}

impl Store {
    /// Recover the original database before admitting authoritative operations.
    ///
    /// # Errors
    /// Refuses invalid limits or contents and unavailable exclusive ownership.
    pub fn open(location: &Location, limits: Limits) -> Result<Self, Failure> {
        let (durable, catalog) = match location {
            Location::Wal(directory) => {
                gnunet_native::filesystem::private_parents(directory)
                    .map_err(|error| native("wal-directory", error))?;
                let (journal, catalog) = Journal::open(directory, limits)?;
                (Durable::Wal(journal), catalog)
            }
            #[cfg(feature = "sqlite")]
            Location::Sqlite(filename) => {
                let (sqlite, catalog) = sqlite::Sqlite::open(filename, limits)?;
                (Durable::Sqlite(sqlite), catalog)
            }
        };
        Ok(Self { catalog, durable })
    }

    /// Native WAL naming barrier receipt. SQLite owns its own file barriers.
    #[must_use]
    pub fn directory_sync(&self) -> Option<gnunet_native::DirectorySync> {
        match &self.durable {
            Durable::Wal(journal) => Some(journal.directory_sync()),
            #[cfg(feature = "sqlite")]
            Durable::Sqlite(_) => None,
        }
    }

    /// Last known committed live rows; a retained failure remains unresolved.
    #[must_use]
    pub fn records(&self) -> usize {
        self.catalog.rows().len()
    }

    /// Last known committed monotonic sequence, including expiration transactions.
    #[must_use]
    pub const fn sequence(&self) -> u64 {
        match &self.durable {
            Durable::Wal(journal) => journal.sequence(),
            #[cfg(feature = "sqlite")]
            Durable::Sqlite(sqlite) => sqlite.sequence(),
        }
    }

    /// Incomplete trailing WAL bytes actually retired during this open.
    #[must_use]
    pub const fn recovered_tail(&self) -> u64 {
        match &self.durable {
            Durable::Wal(journal) => journal.recovered_tail(),
            #[cfg(feature = "sqlite")]
            Durable::Sqlite(_) => 0,
        }
    }

    /// Original unresolved I/O cause, independently from MQ loss.
    #[must_use]
    pub fn failure(&self) -> Option<&Failure> {
        match &self.durable {
            Durable::Wal(journal) => journal.failure(),
            #[cfg(feature = "sqlite")]
            Durable::Sqlite(sqlite) => sqlite.failure(),
        }
    }

    /// Transfer the original retained uncertainty cause to the explicit worker's
    /// terminal report without cloning or replacing its native error.
    pub fn take_failure(&mut self) -> Option<Failure> {
        match &mut self.durable {
            Durable::Wal(journal) => journal.take_failure(),
            #[cfg(feature = "sqlite")]
            Durable::Sqlite(sqlite) => sqlite.take_failure(),
        }
    }

    /// Whether fresh storage operations are forbidden by original uncertainty.
    #[must_use]
    pub const fn poisoned(&self) -> bool {
        match &self.durable {
            Durable::Wal(journal) => journal.poisoned(),
            #[cfg(feature = "sqlite")]
            Durable::Sqlite(sqlite) => sqlite.poisoned(),
        }
    }

    fn ready(&self) -> Result<(), Error> {
        if self.poisoned() {
            Err(Error::OutcomeUnknown)
        } else {
            Ok(())
        }
    }

    pub(crate) fn close(self) -> Result<(), Failure> {
        match self.durable {
            Durable::Wal(_) => Ok(()),
            #[cfg(feature = "sqlite")]
            Durable::Sqlite(sqlite) => sqlite.close(),
        }
    }

    /// Ingest one checked included HELLO without repeating a committed exact
    /// public record on startup. Peer, subsystem, key, value and expiry must all
    /// match. This does not change ordinary IPC MULTIPLE's append semantics.
    /// Unknown storage still refuses work; equality never resolves uncertainty.
    #[cfg(feature = "bootstrap")]
    pub fn import_hello(
        &mut self,
        included: &crate::bootstrap::Included,
    ) -> Result<crate::bootstrap::StoreOutcome, Error> {
        use crate::bootstrap::StoreOutcome;
        self.ready()?;
        let record = included.record();
        if self.catalog.contains(record) {
            match &mut self.durable {
                Durable::Wal(journal) => journal.verify_bootstrap()?,
                #[cfg(feature = "sqlite")]
                Durable::Sqlite(_) => {}
            }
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
        self.ready()?;
        self.catalog.scan(filter, after)
    }

    fn commit(&mut self, input: Input<'_>) -> Result<u64, Error> {
        self.ready()?;
        let sequence = self.sequence().checked_add(1).ok_or(Error::Overflow)?;
        self.catalog
            .prepare(sequence, input)?
            .commit(|rows, row, _replaced| match &mut self.durable {
                Durable::Wal(journal) => journal.store(rows, row),
                #[cfg(feature = "sqlite")]
                Durable::Sqlite(sqlite) => sqlite.store(row, _replaced),
            })?;
        Ok(sequence)
    }
}

impl Storage for Store {
    fn store(&mut self, record: Record<'_>, replace: bool) -> Result<u64, Error> {
        self.commit(Input::Record(record, Mode::from_replace(replace)))
    }

    fn next(&self, filter: Filter<'_>, after: u64) -> Result<Option<Row<'_>>, Error> {
        self.ready()?;
        Ok(self.catalog.next(filter, after))
    }

    fn expire(&mut self, now: u64) -> Result<u64, Error> {
        self.ready()?;
        if !self.catalog.has_expired(now) {
            return Ok(0);
        }
        let sequence = self.sequence().checked_add(1).ok_or(Error::Overflow)?;
        match &mut self.durable {
            Durable::Wal(journal) => journal.expire(self.catalog.rows(), sequence, now)?,
            #[cfg(feature = "sqlite")]
            Durable::Sqlite(sqlite) => sqlite.expire(self.catalog.rows(), sequence, now)?,
        }
        Ok(self.catalog.expire(now) as u64)
    }
}
