//! Exclusive, durable SQLite connections for native GNUnet services.

mod error;
mod pages;
mod path;
mod schema;

pub use error::Error;
pub use gnunet_types::Error as Fault;
pub use pages::limit_pages;
use rusqlite::{
    Connection, Params, Row, Transaction, TransactionBehavior, config::DbConfig, limits::Limit,
};
pub use schema::{Schema, SchemaPolicy, SchemaState};
use std::{path::Path, time::Duration};

/// Whether opening may create the database and its private parent.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OpenMode {
    /// Require an existing database file.
    Existing,
    /// Open the existing file or create a new empty database.
    Create,
}

/// The database connection with its original exclusive SQLite writer lease.
///
/// One service worker owns the connection from recovery to shutdown. The
/// service retains responsibility for validating and initializing its schema.
pub struct Exclusive {
    db: Connection,
    uncertain: Option<Error>,
}

impl Exclusive {
    /// Open a private database and acquire its exclusive rollback journal lease.
    ///
    /// `max_row_bytes` bounds the size of a complete SQLite row, including
    /// serialization overhead and the service's schema entries.
    ///
    /// # Errors
    /// Returns the original path, driver, contention or durability failure.
    pub fn open(filename: &Path, mode: OpenMode, max_row_bytes: usize) -> Result<Self, Error> {
        let length = i32::try_from(max_row_bytes)
            .ok()
            .filter(|&length| length > 0)
            .ok_or_else(|| Error::fault("row-size", Fault::Capacity))?;
        let db = path::open(filename, mode)?;
        let configure = |error| Error::sqlite("configure", error);
        db.busy_timeout(Duration::ZERO).map_err(configure)?;
        if db.is_readonly("main").map_err(configure)? {
            return Err(Error::fault("write-access", Fault::PermissionDenied));
        }
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_DEFENSIVE, true)
            .map_err(configure)?;
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_TRUSTED_SCHEMA, false)
            .map_err(configure)?;
        // Refusing a foreign WAL database must not checkpoint it on close.
        db.set_db_config(DbConfig::SQLITE_DBCONFIG_NO_CKPT_ON_CLOSE, true)
            .map_err(configure)?;
        db.set_limit(Limit::SQLITE_LIMIT_LENGTH, length)
            .map_err(|error| Error::sqlite("row-size", error))?;
        if db.limit(Limit::SQLITE_LIMIT_LENGTH).map_err(configure)? != length {
            return Err(Error::fault("row-size", Fault::Capacity));
        }
        let locking: String = db
            .pragma_update_and_check(None, "locking_mode", "EXCLUSIVE", |row| row.get(0))
            .map_err(configure)?;
        if locking != "exclusive" {
            return Err(Error::fault("locking-mode", Fault::Storage));
        }
        db.pragma_update(None, "synchronous", "EXTRA")
            .map_err(configure)?;
        db.pragma_update(None, "fullfsync", true)
            .map_err(configure)?;
        let mut session = Self {
            db,
            uncertain: None,
        };
        session.write(|tx| {
            let mode: String = tx
                .pragma_query_value(None, "journal_mode", |row| row.get(0))
                .map_err(|error| Error::sqlite("journal-mode", error))?;
            if mode != "delete" {
                return Err(Error::fault("journal-mode", Fault::Storage));
            }
            Ok(())
        })?;
        Ok(session)
    }

    /// Decode the first matching row of a cached read-only statement.
    /// # Errors
    /// Refuses a write statement or returns the original lookup or fencing error.
    pub fn query_row<T>(
        &self,
        sql: &str,
        parameters: impl Params,
        decode: impl FnOnce(&Row<'_>) -> Result<T, Error>,
    ) -> Result<Option<T>, Error> {
        self.check_ready()?;
        let failure = |error| Error::sqlite("query", error);
        let mut statement = self.db.prepare_cached(sql).map_err(failure)?;
        if !statement.readonly() {
            return Err(Error::fault("query", Fault::InvalidInput));
        }
        let mut rows = statement.query(parameters).map_err(failure)?;
        rows.next().map_err(failure)?.map(decode).transpose()
    }

    /// Whether a previous uncertain write prevents further storage access.
    #[must_use]
    pub const fn is_fenced(&self) -> bool {
        self.uncertain.is_some()
    }

    /// Check that the service may use data protected by this lease.
    /// # Errors
    /// Returns the original uncertainty if further access is fenced.
    pub fn check_ready(&self) -> Result<(), Error> {
        self.uncertain
            .as_ref()
            .map_or(Ok(()), |error| Err(error.clone()))
    }

    /// Run and settle an atomic mutation under the original exclusive lease.
    ///
    /// The operation must leave transaction control to this owner.
    ///
    /// # Errors
    /// An unsuccessful operation is rolled back. If commit or rollback
    /// cannot be resolved, the original error fences subsequent access.
    pub fn write<T>(
        &mut self,
        operation: impl FnOnce(&Transaction<'_>) -> Result<T, Error>,
    ) -> Result<T, Error> {
        self.check_ready()?;
        let result = transact(&mut self.db, operation);
        if let Err(error) = &result
            && error.commit_unknown()
        {
            self.uncertain = Some(error.clone());
        }
        result
    }

    /// Release the original connection and writer lease.
    ///
    /// # Errors
    /// Returns the original driver close error.
    pub fn close(self) -> Result<(), Error> {
        self.db
            .close()
            .map_err(|(_, error)| Error::sqlite("close", error))
    }
}

fn transact<T>(
    db: &mut Connection,
    operation: impl FnOnce(&Transaction<'_>) -> Result<T, Error>,
) -> Result<T, Error> {
    let tx = db
        .transaction_with_behavior(TransactionBehavior::Exclusive)
        .map_err(|error| Error::sqlite("writer-lock", error))?;
    let output = match operation(&tx) {
        Ok(output) => output,
        Err(error) => return Err(rollback(tx, error)),
    };
    // A failed COMMIT can already have ended the transaction. Retain the
    // original handle until a still-live transaction is explicitly rolled back.
    match tx.execute_batch("COMMIT") {
        Ok(()) => Ok(output),
        Err(cause) => {
            let error = Error::sqlite("commit", cause);
            if tx.is_autocommit() {
                Err(error.uncertain())
            } else {
                Err(rollback(tx, error))
            }
        }
    }
}

fn rollback(tx: Transaction<'_>, error: Error) -> Error {
    // SQLite can discard a pager rollback error after a filesystem failure.
    // In that case a successful SQL rollback does not authorize reuse.
    let error = if error.storage_io_failed() {
        error.uncertain()
    } else {
        error
    };
    if tx.is_autocommit() {
        return error;
    }
    match tx.rollback() {
        Ok(()) => error,
        Err(cause) => error.rollback_failed(cause),
    }
}
