//! Serialized PostgreSQL DATASTORE over a Rust-owned schema.

mod rows;

use super::RowLimits;
use gnunet_datastore::backend::{
    Backend, BackendError, Failure, Lifecycle, Maintenance, MaintenancePolicy, Meta, Put,
    PutPolicy, PutReport, SelectedValue, Selection, Usage,
};
use gnunet_postgres_host::{BlockingSession, OperationError, Outcome, Settings};
use gnunet_types::Error as Fault;
use gnunet_wire::official::datastore::MAX_VALUE_BYTES;
use std::fmt;

const WRITER_LOCK: i64 = i64::from_be_bytes(*b"GNUNETDS");

/// The execution stage and original cause of a PostgreSQL DATASTORE failure.
#[derive(Clone, Debug)]
pub struct Error(OperationError);

impl Error {
    /// Whether another session already owns the DATASTORE writer lease.
    pub const fn writer_busy(&self) -> bool {
        self.0.writer_busy()
    }
}

impl From<OperationError> for Error {
    fn from(error: OperationError) -> Self {
        Self(error)
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "DATASTORE {}", self.0)
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.0)
    }
}

impl BackendError for Error {
    fn certainty(&self) -> Failure {
        if self.0.commit_unknown() {
            Failure::Unknown
        } else {
            Failure::BeforeCommit
        }
    }
}

/// One DATASTORE connection, held by the serialized storage worker.
pub struct Postgres {
    session: BlockingSession,
    limits: RowLimits,
    usage: Usage,
}

impl Postgres {
    /// Connect, acquire exclusive writer ownership and read committed usage.
    /// Call once inside the dedicated blocking storage worker.
    ///
    /// # Errors
    /// Returns the original configuration, connection, schema or bounds failure.
    pub fn open(settings: &Settings, limits: RowLimits) -> Result<Self, Error> {
        if limits.max_records == 0 || limits.max_transaction_ops == 0 {
            return Err(OperationError::new("limits", Fault::InvalidInput).into());
        }
        let (session, usage) = BlockingSession::open(settings, WRITER_LOCK, async |db| {
            let (usage, created) = rows::initialize(db).await?;
            if usage.entries > limits.max_records as u64 {
                return Err(OperationError::new("record-limit", Fault::Capacity));
            }
            Ok(if created {
                Outcome::Changed(usage)
            } else {
                Outcome::Unchanged(usage)
            })
        })?;
        Ok(Self {
            session,
            limits,
            usage,
        })
    }
}

impl Lifecycle for Postgres {
    type Error = Error;

    fn usage(&self) -> Usage {
        self.usage
    }

    fn maintain(&mut self, policy: MaintenancePolicy) -> Result<Maintenance, Error> {
        let initial = self.usage;
        let limits = self.limits;
        let (maintenance, usage) = self.session.write(async |db| {
            let result = rows::reclaim(db, initial, limits, policy).await?;
            Ok(if result.0.removed_entries == 0 {
                Outcome::Unchanged(result)
            } else {
                Outcome::Changed(result)
            })
        })?;
        self.usage = usage;
        Ok(maintenance)
    }

    fn drop_all(&mut self) -> Result<(), Error> {
        self.session
            .write(async |db| rows::clear(db).await.map(Outcome::Changed))?;
        self.usage = Usage::default();
        Ok(())
    }
}

/// The selected row and original connection loan until reply storage is ready.
pub struct Selected<'store> {
    session: &'store mut BlockingSession,
    row: rows::Selected,
    decrement: bool,
}

impl SelectedValue for Selected<'_> {
    type Error = Error;

    fn metadata(&self) -> Meta {
        self.row.meta
    }

    fn value_bytes(&self) -> usize {
        self.row.len
    }

    fn read(self, output: &mut [u8]) -> Result<(), Error> {
        if output.len() != self.row.len {
            return Err(OperationError::new("read-length", Fault::InvalidInput).into());
        }
        if self.decrement {
            self.session.write(async |db| {
                rows::read(db, &self.row, output).await?;
                rows::decrement(db, &self.row).await.map(Outcome::Changed)
            })
        } else {
            self.session
                .read(async |db| rows::read(db, &self.row, output).await)
        }
        .map_err(Into::into)
    }
}

impl Backend for Postgres {
    type Selected<'store> = Selected<'store>;

    fn close(self) -> Result<(), Error> {
        self.session.close().map_err(Into::into)
    }

    fn put(&mut self, value: Put<'_>, policy: PutPolicy) -> Result<PutReport, Error> {
        if value.value.len() > MAX_VALUE_BYTES || policy.target_bytes > policy.ceiling_bytes {
            return Err(OperationError::new("put-policy", Fault::InvalidInput).into());
        }
        let initial = self.usage;
        let limits = self.limits;
        let (report, usage) = self.session.write(async |db| {
            rows::put(db, value, initial, limits, policy)
                .await
                .map(Outcome::Changed)
        })?;
        self.usage = usage;
        Ok(report)
    }

    fn select(
        &mut self,
        selection: Selection<'_>,
        random: u64,
    ) -> Result<Option<Self::Selected<'_>>, Error> {
        let row = self
            .session
            .read(async |db| rows::select(db, selection, random).await)?;
        // The live session owns the advisory lock for this schema, and the
        // selection exclusively borrows that session until it is consumed.
        Ok(row.map(|row| Selected {
            session: &mut self.session,
            decrement: matches!(selection, Selection::Replication) && row.meta.replication > 0,
            row,
        }))
    }

    fn remove(&mut self, key: &[u8; 64], value: &[u8]) -> Result<bool, Error> {
        if value.len() > MAX_VALUE_BYTES {
            return Err(OperationError::new("remove-length", Fault::InvalidInput).into());
        }
        let initial = self.usage;
        let (removed, usage) = self.session.write(async |db| {
            let result = rows::remove(db, key, value, initial).await?;
            Ok(if result.0 {
                Outcome::Changed(result)
            } else {
                Outcome::Unchanged(result)
            })
        })?;
        self.usage = usage;
        Ok(removed)
    }
}
