//! Native single-writer DATASTORE with append WAL and immutable UID objects.
//!
//! On-disk framing is internal Rust storage, never a GNUnet wire extension.
//! Values are not required to hash to their lookup keys. Only metadata indexes
//! remain resident. Selected values go directly into caller-provided storage.
mod codec;
mod files;
mod index;
mod policy;
mod recovery;
mod rows;
use files::Files;
pub use files::RecoveryRecord;
use gnunet_crypto::hash256;
use gnunet_datastore::backend::{
    Backend, BackendError, Failure, Lifecycle, Maintenance, MaintenancePolicy, Meta, Put,
    PutPolicy, PutReport, SelectedValue, Selection, Usage,
};
pub use gnunet_native::DirectorySync;
use gnunet_types::Error as ProtocolError;
use gnunet_wire::official::datastore::MAX_VALUE_BYTES;
use index::Index;
use std::{
    fmt,
    io::{self, Seek, SeekFrom},
    sync::Arc,
};

/// Finite native metadata/log/maintenance bounds, independent of service quota.
#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// Maximum live entries; their values remain on disk.
    pub max_records: usize,
    /// Maximum complete WAL bytes before mandatory checkpoint.
    pub max_wal_bytes: u64,
    /// Maximum operations in one atomic WAL transaction.
    pub max_transaction_ops: usize,
    /// Checkpoint before the next mutation after reaching this WAL byte count.
    pub checkpoint_bytes: u64,
    /// Maximum directory entries examined in one explicit orphan cleanup slice.
    pub garbage_entries: usize,
}
impl Default for Limits {
    fn default() -> Self {
        Self {
            max_records: 65_536,
            max_wal_bytes: 64 * 1024 * 1024,
            max_transaction_ops: 4096,
            checkpoint_bytes: 8 * 1024 * 1024,
            garbage_entries: 1024,
        }
    }
}
/// Original native or pure refusal. Arc preserves the actual io::Error across
/// the returned error and a fenced instance's retained original failure.
#[derive(Clone, Debug)]
pub enum Cause {
    /// Original OS error, including raw errno and message.
    Io(Arc<io::Error>),
    /// Exact resource, format, integrity or writer authority classification.
    Protocol(ProtocolError),
}
/// Backend failure with its original stage and actual logical certainty.
#[derive(Clone, Debug)]
pub struct Error {
    /// Native stage that produced the original refusal.
    pub stage: &'static str,
    /// Original cause; no reconstructed generic I/O error replaces it.
    pub cause: Cause,
    certainty: Failure,
}
impl Error {
    fn protocol(stage: &'static str, error: ProtocolError) -> Self {
        Self {
            stage,
            cause: Cause::Protocol(error),
            certainty: Failure::BeforeCommit,
        }
    }
    fn io(stage: &'static str, error: io::Error) -> Self {
        Self {
            stage,
            cause: Cause::Io(Arc::new(error)),
            certainty: Failure::BeforeCommit,
        }
    }
    fn unknown(mut self) -> Self {
        self.certainty = Failure::Unknown;
        self
    }
    fn codec(stage: &'static str, error: codec::CodecError) -> Self {
        match error {
            codec::CodecError::Io(error) => Self::io(stage, error),
            codec::CodecError::Corrupt => Self::protocol(stage, ProtocolError::Malformed),
            codec::CodecError::InvalidInput => Self::protocol(stage, ProtocolError::InvalidInput),
            codec::CodecError::Limit => Self::protocol(stage, ProtocolError::Capacity),
            codec::CodecError::Overflow => Self::protocol(stage, ProtocolError::Overflow),
        }
    }
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.cause {
            Cause::Io(error) => write!(
                f,
                "DATASTORE {} ({:?}): {error}",
                self.stage, self.certainty
            ),
            Cause::Protocol(error) => write!(
                f,
                "DATASTORE {} ({:?}): {error}",
                self.stage, self.certainty
            ),
        }
    }
}
impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.cause {
            Cause::Io(error) => Some(error.as_ref()),
            Cause::Protocol(error) => Some(error),
        }
    }
}
impl BackendError for Error {
    fn certainty(&self) -> Failure {
        self.certainty
    }
}
/// A best-effort physical cleanup failure after a known durable logical commit.
/// This does not turn the operation's successful result into a failure/Unknown.
#[derive(Clone, Debug)]
pub struct CleanupFailure {
    /// Original filesystem cleanup stage and cause, independent of commit outcome.
    pub source: Error,
}
/// Explicit settlement after WAL recovery and durability of the selected prefix.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Recovery {
    /// Actual selected durable metadata sequence.
    pub sequence: u64,
    /// Whether the original uncertain WAL candidate was selected. None denotes
    /// a checkpoint/fence uncertainty rather than a new logical mutation.
    pub candidate_committed: Option<bool>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Stored {
    meta: Meta,
    len: u64,
    digest: [u8; 32],
}
impl Stored {
    fn valid_for(&self, highwater: u64) -> bool {
        self.meta.uid != 0 && self.meta.uid <= highwater && self.len <= MAX_VALUE_BYTES as u64
    }

    fn value_bytes(&self) -> Result<usize, Error> {
        usize::try_from(self.len)
            .map_err(|_| Error::protocol("value-length", ProtocolError::Overflow))
    }
}
#[derive(Clone, Copy, Debug)]
enum Mutation<'data> {
    Clear,
    Batch {
        upsert: Option<&'data Stored>,
        deletes: &'data [u64],
    },
}

impl<'data> Mutation<'data> {
    const fn delete(deletes: &'data [u64]) -> Self {
        Self::Batch {
            upsert: None,
            deletes,
        }
    }

    const fn upsert(row: &'data Stored) -> Self {
        Self::Batch {
            upsert: Some(row),
            deletes: &[],
        }
    }

    fn operation_count(self) -> usize {
        match self {
            Self::Clear => 1,
            Self::Batch { upsert, deletes } => deletes.len() + usize::from(upsert.is_some()),
        }
    }

    fn deletes(self) -> &'data [u64] {
        match self {
            Self::Clear => &[],
            Self::Batch { deletes, .. } => deletes,
        }
    }
}
/// One actual fenced disk backend. Use on a serialized blocking service worker.
/// Append/log-sync success is required before logical results become visible.
/// Unknown refuses selects/mutations/checkpoints until explicit recovery/reopen.
pub struct Store {
    files: Files,
    limits: Limits,
    index: Index,
    reclamation: policy::Reclamation,
    wal_bytes: u64,
    unknown: Option<Error>,
    pending_sequence: Option<u64>,
    last_unknown: Option<Error>,
    cleanup: Option<CleanupFailure>,
    #[cfg(test)]
    test_fault: Option<TestFault>,
}
impl Store {
    /// Last successful observation covering the values, root and parent names.
    /// This is independent of file-data synchronization and logical WAL commit.
    /// A pending naming operation or fenced owner has no current observation.
    /// This method performs no I/O.
    #[must_use]
    pub fn directory_sync(&self) -> Option<DirectorySync> {
        if self.unknown.is_some() {
            None
        } else {
            self.files.directory_sync()
        }
    }
    /// Original active uncertainty; ordinary backend results remain fenced.
    #[must_use]
    pub fn failure(&self) -> Option<&Error> {
        self.unknown.as_ref()
    }
    /// Original last uncertainty, retained even after explicit successful recovery.
    #[must_use]
    pub fn last_uncertainty(&self) -> Option<&Error> {
        self.last_unknown.as_ref()
    }
    /// Separate physical cleanup issue after a known logical commit.
    #[must_use]
    pub fn cleanup_failure(&self) -> Option<&CleanupFailure> {
        self.cleanup.as_ref()
    }
    /// Current metadata/WAL sequence; diagnostic only, never a wire identifier.
    #[must_use]
    pub fn sequence(&self) -> u64 {
        self.index.sequence
    }
    fn fence(&mut self, error: Error, candidate: Option<u64>) -> Error {
        let error = error.unknown();
        self.pending_sequence = candidate;
        self.unknown = Some(error.clone());
        self.last_unknown = Some(error.clone());
        error
    }
    /// Verify the original store authority without selecting a record.
    ///
    /// # Errors
    /// Returns the original failure if the store is fenced. An uncertain
    /// directory or WAL authority check fences new work until recovery.
    pub fn check_ready(&mut self) -> Result<(), Error> {
        if let Some(error) = &self.unknown {
            return Err(error.clone());
        }
        match Self::files_ready(&self.files, self.wal_bytes) {
            Err(error) if error.certainty == Failure::Unknown => Err(self.fence(error, None)),
            result => result,
        }
    }
    fn files_ready(files: &Files, wal_bytes: u64) -> Result<(), Error> {
        files.verify().map_err(Error::unknown)?;
        Self::wal_ready(files, wal_bytes)
    }
    fn wal_ready(files: &Files, wal_bytes: u64) -> Result<(), Error> {
        let actual = files
            .wal
            .metadata()
            .map_err(|e| Error::io("wal-authority-size", e))?
            .len();
        if actual != wal_bytes {
            return Err(Error::protocol("wal-authority-size", ProtocolError::Conflict).unknown());
        }
        Ok(())
    }
    /// Stream one metadata checkpoint, then sync/truncate the obsolete WAL.
    /// Values are never copied. Ordinary PUTs do not rewrite this snapshot.
    pub fn checkpoint(&mut self) -> Result<(), Error> {
        self.check_ready()?;
        self.files.reset_garbage();
        let mut temporary = self.files.temporary_snapshot()?;
        codec::write_snapshot(
            &mut temporary.file,
            self.index.rows().iter(),
            self.index.sequence,
            self.index.highwater,
        )
        .map_err(|e| Error::codec("snapshot-write", e))?;
        temporary
            .file
            .sync_all()
            .map_err(|e| Error::io("snapshot-sync", e))?;
        if let Err(error) = self.files.install_snapshot(&mut temporary) {
            return Err(self.fence(error, None));
        }
        if let Err(error) = self.files.verify() {
            return Err(self.fence(error, None));
        }
        if let Err(error) = self.files.wal.set_len(0) {
            return Err(self.fence(Error::io("checkpoint-wal-truncate", error), None));
        }
        if let Err(error) = self.files.wal.sync_all() {
            return Err(self.fence(Error::io("checkpoint-wal-sync", error), None));
        }
        self.wal_bytes = 0;
        self.files
            .wal
            .seek(SeekFrom::Start(0))
            .map_err(|e| Error::io("checkpoint-wal-seek", e))?;
        Ok(())
    }
    /// A bounded physical orphan cleanup slice. It removes no live value and
    /// reports errors independently of previous known committed mutations.
    pub fn collect_garbage(&mut self) -> Result<(usize, bool), Error> {
        self.check_ready()?;
        let rows = self.index.rows();
        let result = self
            .files
            .collect_orphans(|uid| rows.get(uid).is_some(), self.limits.garbage_entries)?;
        if !result.1 {
            self.cleanup = None;
        }
        Ok(result)
    }
    fn cleanup_values(&mut self, deletes: &[u64]) {
        if deletes.is_empty() {
            return;
        }
        for &uid in deletes {
            if let Err(error) = self.files.remove_object(uid)
                && self.cleanup.is_none()
            {
                self.cleanup = Some(CleanupFailure { source: error });
            }
        }
        if let Err(error) = self.files.sync_names()
            && self.cleanup.is_none()
        {
            self.cleanup = Some(CleanupFailure { source: error });
        }
    }
    fn commit(
        &mut self,
        mutation: Mutation<'_>,
        highwater: u64,
        new_value: Option<&[u8]>,
    ) -> Result<(), Error> {
        // Fresh PUTs verify the retained files immediately before the WAL
        // append, after publishing the value in the original directory.
        if new_value.is_none() {
            self.check_ready()?;
        } else if let Some(error) = &self.unknown {
            return Err(error.clone());
        }
        if mutation.operation_count() == 0 && new_value.is_none() {
            return Ok(());
        }
        let change = self.index.validate(mutation, highwater, self.limits)?;
        let new_object = match (change.new_row(), new_value) {
            (Some(row), Some(value)) if row.len == value.len() as u64 => {
                Some((row.meta.uid, value))
            }
            (None, None) => None,
            _ => {
                return Err(Error::protocol(
                    "transaction-object",
                    ProtocolError::InvalidInput,
                ));
            }
        };
        let sequence = self
            .index
            .sequence
            .checked_add(1)
            .ok_or_else(|| Error::protocol("sequence-exhausted", ProtocolError::Overflow))?;
        let bytes = codec::transaction_size(mutation.operation_count())
            .map_err(|error| Error::codec("transaction-length", error))?;
        if bytes > self.limits.max_wal_bytes {
            return Err(Error::protocol(
                "transaction-length",
                ProtocolError::Capacity,
            ));
        }
        if self.wal_bytes >= self.limits.checkpoint_bytes
            || self
                .wal_bytes
                .checked_add(bytes)
                .is_none_or(|n| n > self.limits.max_wal_bytes)
        {
            self.checkpoint()?;
        }
        let mut orders = self
            .reclamation
            .prepare(self.index.rows(), change.upsert())?;
        let mut pending = None;
        // The index holds the original insertion slot across object and WAL
        // publication. No candidate rows become live on any error here.
        let append = self.index.transact(
            change,
            sequence,
            self.limits,
            |event| orders.publish(event),
            || {
                if let Some((uid, value)) = new_object {
                    self.files.reset_garbage();
                    self.files.put_object(uid, value)?;
                    Self::files_ready(&self.files, self.wal_bytes)?;
                }
                self.files
                    .wal
                    .seek(SeekFrom::Start(self.wal_bytes))
                    .map_err(|error| Error::io("wal-append-position", error))?;
                #[cfg(test)]
                if self.test_fault == Some(TestFault::BeforeWal) {
                    self.test_fault = None;
                    return Err(Error::io("test-before-wal", io::Error::other("injected")));
                }
                pending = Some(sequence);
                codec::write_tx(&mut self.files.wal, sequence, highwater, mutation)
                    .map_err(|error| Error::codec("wal-append", error).unknown())?;
                #[cfg(test)]
                if self.test_fault == Some(TestFault::AfterWal) {
                    self.test_fault = None;
                    return Err(Error::io("test-after-wal", io::Error::other("injected")).unknown());
                }
                self.files
                    .wal
                    .sync_all()
                    .map_err(|error| Error::io("wal-commit-sync", error).unknown())?;
                self.files.verify().map_err(Error::unknown)
            },
        );
        if let Err(error) = append {
            return Err(if error.certainty == Failure::Unknown {
                self.fence(error, pending)
            } else {
                error
            });
        }
        self.wal_bytes += bytes;
        let deletes = mutation.deletes();
        if matches!(mutation, Mutation::Clear) || !deletes.is_empty() {
            self.files.reset_garbage();
        }
        self.cleanup_values(deletes);
        Ok(())
    }
    fn duplicate(
        &self,
        key: &[u8; 64],
        value: &[u8],
        digest: &[u8; 32],
    ) -> Result<Option<Stored>, Error> {
        for row in self.index.key_rows(key) {
            if row.len == value.len() as u64
                && row.digest == *digest
                && self.files.equals_object(row.meta.uid, value, &row.digest)?
            {
                return Ok(Some(*row));
            }
        }
        Ok(None)
    }
}

impl Lifecycle for Store {
    type Error = Error;
    fn usage(&self) -> Usage {
        self.index.usage
    }
    fn maintain(&mut self, policy: MaintenancePolicy) -> Result<Maintenance, Error> {
        self.check_ready()?;
        let mut policy = policy;
        policy.max_evictions = policy.max_evictions.min(self.limits.max_transaction_ops);
        let (mut deleted, maintenance) =
            self.reclamation
                .plan(&self.index, None, self.limits.max_records, policy)?;
        deleted.sort_unstable();
        self.commit(Mutation::delete(&deleted), self.index.highwater, None)?;
        // Reclaim crash leftovers in the same bounded maintenance cadence. A
        // cleanup refusal cannot reverse an already durable logical mutation.
        if let Err(error) = self.collect_garbage() {
            self.cleanup = Some(CleanupFailure { source: error });
        }
        Ok(maintenance)
    }
    fn drop_all(&mut self) -> Result<(), Error> {
        self.check_ready()?;
        self.commit(Mutation::Clear, self.index.highwater, None)?;
        // DROP's complete logical clear is already durable. Physical objects are
        // now orphans; cleanup failures remain separate from that known result.
        let mut removed_in_pass = 0_usize;
        loop {
            match self.collect_garbage() {
                Ok((removed, more)) => {
                    removed_in_pass = removed_in_pass.saturating_add(removed);
                    if !more {
                        // Directory mutation may affect a live readdir cursor.
                        // A fresh zero-removal pass proves quiescent cleanup.
                        if removed_in_pass == 0 {
                            break;
                        }
                        removed_in_pass = 0;
                        self.files.reset_garbage();
                    }
                }
                Err(error) => {
                    self.cleanup = Some(CleanupFailure { source: error });
                    break;
                }
            }
        }
        Ok(())
    }
}

/// A selected disk record, with the store borrowed until the read settles.
pub struct Selected<'store> {
    store: &'store mut Store,
    row: Stored,
    value_bytes: usize,
    decrement: bool,
}

impl SelectedValue for Selected<'_> {
    type Error = Error;

    fn metadata(&self) -> Meta {
        self.row.meta
    }

    fn value_bytes(&self) -> usize {
        self.value_bytes
    }

    fn read(self, output: &mut [u8]) -> Result<(), Error> {
        let Self {
            store,
            row,
            decrement,
            ..
        } = self;
        // Authentication and exact output sizing precede the score update.
        store
            .files
            .read_object(row.meta.uid, row.len, &row.digest, output)?;
        if decrement {
            let mut updated = row;
            updated.meta.replication -= 1;
            store.commit(Mutation::upsert(&updated), store.index.highwater, None)?;
        }
        Ok(())
    }
}

impl Backend for Store {
    type Selected<'a> = Selected<'a>;

    fn put(&mut self, value: Put<'_>, policy: PutPolicy) -> Result<PutReport, Error> {
        self.check_ready()?;
        if value.value.len() > MAX_VALUE_BYTES || policy.target_bytes > policy.ceiling_bytes {
            return Err(Error::protocol("put-policy", ProtocolError::InvalidInput));
        }
        let digest = hash256(value.value);
        let old = self.duplicate(value.key, value.value, &digest)?;
        let inserted = old.is_none();
        let highwater = if inserted {
            self.index
                .highwater
                .checked_add(1)
                .ok_or_else(|| Error::protocol("uid-exhausted", ProtocolError::Overflow))?
        } else {
            self.index.highwater
        };
        let row = if let Some(mut old) = old {
            old.meta.priority = old.meta.priority.saturating_add(value.priority);
            old.meta.replication = old.meta.replication.saturating_add(value.replication);
            old.meta.expiration = old.meta.expiration.max(value.expiration);
            old
        } else {
            Stored {
                meta: Meta {
                    uid: highwater,
                    key: *value.key,
                    kind: value.kind,
                    priority: value.priority,
                    anonymity: value.anonymity,
                    replication: value.replication,
                    expiration: value.expiration,
                },
                len: value.value.len() as u64,
                digest,
            }
        };
        let max = policy
            .max_evictions
            .min(self.limits.max_transaction_ops.saturating_sub(1));
        let (mut deleted, maintenance) = self.reclamation.plan(
            &self.index,
            Some(&row),
            self.limits.max_records,
            MaintenancePolicy {
                now: policy.now,
                ceiling_bytes: policy.ceiling_bytes,
                target_bytes: policy.target_bytes,
                max_evictions: max,
            },
        )?;
        deleted.sort_unstable();
        self.commit(
            Mutation::Batch {
                upsert: Some(&row),
                deletes: &deleted,
            },
            highwater,
            inserted.then_some(value.value),
        )?;
        Ok(PutReport {
            inserted,
            maintenance,
        })
    }
    fn select(
        &mut self,
        selection: Selection<'_>,
        random: u64,
    ) -> Result<Option<Self::Selected<'_>>, Error> {
        self.check_ready()?;
        let Some(row) = self.index.select(selection, random)? else {
            return Ok(None);
        };
        let value_bytes = row.value_bytes()?;
        Ok(Some(Selected {
            store: self,
            row,
            value_bytes,
            decrement: matches!(selection, Selection::Replication) && row.meta.replication > 0,
        }))
    }
    fn remove(&mut self, key: &[u8; 64], value: &[u8]) -> Result<bool, Error> {
        self.check_ready()?;
        let Some(row) = self.duplicate(key, value, &hash256(value))? else {
            return Ok(false);
        };
        self.commit(
            Mutation::delete(&[row.meta.uid]),
            self.index.highwater,
            None,
        )?;
        Ok(true)
    }
}
#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum TestFault {
    BeforeWal,
    AfterWal,
}
#[cfg(test)]
mod tests;
