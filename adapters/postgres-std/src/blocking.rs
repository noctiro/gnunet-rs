use crate::{OperationError, Outcome, Session, Settings};
use tokio::runtime;
use tokio_postgres::{Client, Transaction};

/// One async session and private current-thread runtime in a blocking owner.
/// Use this from an existing storage thread, outside a Tokio runtime.
pub struct BlockingSession {
    // Retire the connection before dropping the runtime that services it.
    session: Session,
    runtime: runtime::Runtime,
}

impl BlockingSession {
    /// Establish and initialize the original session before returning ownership.
    /// # Errors
    /// Returns a runtime, connection, lease or initialization failure.
    pub fn open<T>(
        settings: &Settings,
        writer_lock: i64,
        init: impl AsyncFnOnce(&Transaction<'_>) -> Result<Outcome<T>, OperationError>,
    ) -> Result<(Self, T), OperationError> {
        let runtime = runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|source| OperationError::new("runtime", source))?;
        match runtime.block_on(Session::open(settings, writer_lock, init)) {
            Ok((session, result)) => Ok((Self { session, runtime }, result)),
            Err(error) => {
                // For example, system name resolution may still own a blocking task.
                runtime.shutdown_background();
                Err(error)
            }
        }
    }

    /// Run nonmutating SQL and return its known outcome.
    /// # Errors
    /// Returns the query, deadline or original retirement failure.
    pub fn read<T>(
        &mut self,
        work: impl AsyncFnOnce(&Client) -> Result<T, OperationError>,
    ) -> Result<T, OperationError> {
        self.runtime.block_on(self.session.read(work))
    }

    /// Run a transaction and return its known outcome or commit uncertainty.
    /// # Errors
    /// Returns the transaction, deadline or original retirement failure.
    pub fn write<T>(
        &mut self,
        work: impl AsyncFnOnce(&Transaction<'_>) -> Result<Outcome<T>, OperationError>,
    ) -> Result<T, OperationError> {
        self.runtime.block_on(self.session.write(work))
    }

    /// Retire the connection after acknowledging its writer lease release.
    /// # Errors
    /// Returns the original session or lease release failure.
    pub fn close(self) -> Result<(), OperationError> {
        self.runtime.block_on(self.session.close())
    }
}
