//! Durable SQLite storage using the native DATASTORE indexes and mutation plans.

mod rows;
mod schema;
#[cfg(test)]
mod tests;

use super::{Index, Mutation, RowLimits, Stored, policy::Reclamation};
use gnunet_datastore::backend::{
    Backend, BackendError, Failure, Lifecycle, Maintenance, MaintenancePolicy, Meta, Put,
    PutPolicy, PutReport, SelectedValue, Selection, Usage,
};
use gnunet_sqlite_host::{Error as SqliteError, Exclusive, OpenMode};
use gnunet_types::Error as Fault;
use gnunet_wire::official::datastore::MAX_VALUE_BYTES;
use std::{fmt, path::Path};

// The SQLite row-length limit includes the key, digest, metadata and row header.
const ROW_FRAMING_BYTES: usize = 256;

/// Original database or DATASTORE domain failure.
#[derive(Clone, Debug)]
pub struct Error(Cause);

#[derive(Clone, Debug)]
enum Cause {
    Domain(super::Error),
    Sqlite(SqliteError),
}

impl Error {
    /// Whether another process already held the SQLite writer lease.
    #[must_use]
    pub fn writer_busy(&self) -> bool {
        matches!(&self.0, Cause::Sqlite(cause) if cause.writer_busy())
    }
}

impl From<super::Error> for Error {
    fn from(cause: super::Error) -> Self {
        Self(Cause::Domain(cause))
    }
}

impl From<SqliteError> for Error {
    fn from(cause: SqliteError) -> Self {
        Self(Cause::Sqlite(cause))
    }
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Cause::Domain(cause) => cause.fmt(out),
            Cause::Sqlite(cause) => write!(out, "DATASTORE {cause}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match &self.0 {
            Cause::Domain(cause) => Some(cause),
            Cause::Sqlite(cause) => Some(cause),
        }
    }
}

impl BackendError for Error {
    fn certainty(&self) -> Failure {
        match &self.0 {
            Cause::Domain(cause) => cause.certainty(),
            Cause::Sqlite(cause) if cause.commit_unknown() => Failure::Unknown,
            Cause::Sqlite(_) => Failure::BeforeCommit,
        }
    }
}

/// One exclusively leased SQLite database on the serialized storage worker.
pub struct Sqlite {
    db: Exclusive,
    limits: RowLimits,
    index: Index,
    reclamation: Reclamation,
}

impl Sqlite {
    /// Open or create the Rust DATASTORE schema and recover its bounded indexes.
    ///
    /// # Errors
    /// Refuses invalid limits, unowned schemas, writer conflicts and failed recovery.
    pub fn open(filename: &Path, limits: RowLimits) -> Result<Self, Error> {
        if limits.max_records == 0 || limits.max_transaction_ops == 0 {
            return Err(SqliteError::fault("limits", Fault::InvalidInput).into());
        }
        let mut db = Exclusive::open(
            filename,
            OpenMode::Create,
            MAX_VALUE_BYTES + ROW_FRAMING_BYTES,
        )?;
        let (highwater, rows, usage) = db.write(|tx| {
            let highwater = schema::initialize(tx)?;
            let (rows, usage) = rows::load(tx, highwater, limits.max_records)?;
            Ok((highwater, rows, usage))
        })?;
        let index = Index::from_rows(0, highwater, rows, usage)?;
        let reclamation = Reclamation::new(index.rows())?;
        Ok(Self {
            db,
            limits,
            index,
            reclamation,
        })
    }

    fn matches(&self, row: &Stored, value: &[u8]) -> Result<bool, Error> {
        Ok(rows::with_body(&self.db, row, |body| body == value)?)
    }

    fn commit(
        &mut self,
        mutation: Mutation<'_>,
        highwater: u64,
        value: Option<&[u8]>,
    ) -> Result<(), Error> {
        if mutation.operation_count() == 0 {
            return Ok(());
        }
        let previous = self.index.highwater;
        let change = self
            .index
            .validate(mutation, highwater, self.limits.max_transaction_ops)?;
        let write = rows::Write::prepare(mutation, change.new_row(), value)?;
        let limits = self.limits;
        let db = &mut self.db;
        let mut orders = self
            .reclamation
            .prepare(self.index.rows(), change.upsert())?;
        self.index.transact_with(
            change,
            0,
            limits.max_records,
            |event| orders.publish(event),
            || {
                db.write(|tx| {
                    write.apply(tx)?;
                    if highwater != previous {
                        schema::advance(tx, previous, highwater)?;
                    }
                    Ok(())
                })?;
                Ok(())
            },
        )
    }

    fn check_ready(&self) -> Result<(), Error> {
        Ok(self.db.check_ready()?)
    }
}

impl Lifecycle for Sqlite {
    type Error = Error;

    fn usage(&self) -> Usage {
        self.index.usage
    }

    fn maintain(&mut self, policy: MaintenancePolicy) -> Result<Maintenance, Error> {
        self.check_ready()?;
        let (deletes, report) = self.reclamation.maintenance(
            &self.index,
            self.limits.max_records,
            self.limits.max_transaction_ops,
            policy,
        )?;
        self.commit(Mutation::delete(&deletes), self.index.highwater, None)?;
        Ok(report)
    }

    fn drop_all(&mut self) -> Result<(), Error> {
        self.commit(Mutation::Clear, self.index.highwater, None)
    }
}

/// One selected value borrowing the writer until the chosen row is read.
pub struct Selected<'store> {
    store: &'store mut Sqlite,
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
        if output.len() != self.value_bytes {
            return Err(SqliteError::fault("read-length", Fault::InvalidInput).into());
        }
        rows::with_body(&self.store.db, &self.row, |body| {
            output.copy_from_slice(body)
        })?;
        if self.decrement {
            let mut row = self.row;
            row.meta.replication -= 1;
            self.store
                .commit(Mutation::upsert(&row), self.store.index.highwater, None)?;
        }
        Ok(())
    }
}

impl Backend for Sqlite {
    type Selected<'store> = Selected<'store>;

    fn close(self) -> Result<(), Error> {
        self.db.close().map_err(Into::into)
    }

    fn put(&mut self, value: Put<'_>, policy: PutPolicy) -> Result<PutReport, Error> {
        self.check_ready()?;
        let plan = self.reclamation.put(
            &self.index,
            self.limits.max_records,
            self.limits.max_transaction_ops,
            value,
            policy,
            |row| self.matches(row, value.value),
        )?;
        self.commit(
            plan.mutation(),
            plan.highwater,
            plan.report.inserted.then_some(value.value),
        )?;
        Ok(plan.report)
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
        Ok(Some(Selected {
            value_bytes: row.value_bytes()?,
            decrement: matches!(selection, Selection::Replication) && row.meta.replication > 0,
            store: self,
            row,
        }))
    }

    fn remove(&mut self, key: &[u8; 64], value: &[u8]) -> Result<bool, Error> {
        self.check_ready()?;
        let Some(row) = self
            .index
            .duplicate(key, value, |row| self.matches(row, value))?
        else {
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
