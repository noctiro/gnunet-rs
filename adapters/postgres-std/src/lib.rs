//! Checked GNUnet PostgreSQL settings and one owned Rust PostgreSQL session.

pub mod bigint;
mod blocking;
mod operation;
mod settings;
mod startup;

pub use blocking::BlockingSession;
pub use operation::{OperationError, Outcome};
pub use settings::Settings;
use std::{fmt, io, mem, time::Duration};
use tokio::{
    task::{AbortHandle, JoinHandle},
    time,
};
use tokio_postgres::{Client, Transaction, error::SqlState};

/// PostgreSQL configuration or connection failure without connection-string data.
#[derive(Debug)]
#[non_exhaustive]
pub enum Error {
    /// CONFIG is malformed or names an unsupported connection option.
    ConnectionString,
    /// The number or combination of endpoints is invalid.
    Endpoints,
    /// OPERATION_TIMEOUT is malformed or outside the supported range.
    TimeoutSetting,
    /// TLS settings contradict the endpoint or trust configuration.
    TlsPolicy,
    /// PostgreSQL trust roots could not be located, opened or decoded.
    TrustRoots,
    /// The TLS client configuration could not be initialized.
    Tls(rustls::Error),
    /// The connection did not finish within the operation timeout.
    ConnectTimeout,
    /// The driver refused the connection.
    Connect {
        /// Server SQLSTATE when there was a PostgreSQL error response.
        state: Option<SqlState>,
        /// Operating system classification when the driver offers one.
        io: Option<io::ErrorKind>,
    },
    /// Connection setup failed, and joining its original driver also failed.
    StartupCleanup {
        /// The redacted connection setup failure.
        startup: Box<Self>,
        /// The independent driver join failure.
        cleanup: OperationError,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConnectionString => f.write_str("invalid or unsupported PostgreSQL CONFIG"),
            Self::Endpoints => f.write_str("invalid PostgreSQL endpoint configuration"),
            Self::TimeoutSetting => f.write_str("OPERATION_TIMEOUT must be between 1 ms and 5 min"),
            Self::TlsPolicy => f.write_str("incompatible PostgreSQL TLS settings"),
            Self::TrustRoots => f.write_str("cannot load PostgreSQL trust roots"),
            Self::Tls(error) => write!(f, "cannot configure PostgreSQL TLS: {error}"),
            Self::ConnectTimeout => f.write_str("PostgreSQL startup timed out"),
            Self::Connect {
                state: Some(state), ..
            } => {
                write!(
                    f,
                    "PostgreSQL connection failed (SQLSTATE {})",
                    state.code()
                )
            }
            Self::Connect { io: Some(kind), .. } => {
                write!(f, "PostgreSQL connection failed ({kind})")
            }
            Self::Connect { .. } => f.write_str("PostgreSQL connection or authentication failed"),
            Self::StartupCleanup { startup, cleanup } => write!(f, "{startup}; cleanup: {cleanup}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::StartupCleanup { startup, .. } => Some(startup.as_ref()),
            _ => None,
        }
    }
}

/// One client and its original connection driver on the current Tokio runtime.
pub struct Session {
    live: Result<Live, OperationError>,
    driver: JoinHandle<()>,
    timeout: Duration,
    writer_lock: Option<i64>,
}

struct Live {
    client: Client,
    abort: AbortHandle,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field(
                "closed",
                &self
                    .live
                    .as_ref()
                    .map_or(true, |live| live.client.is_closed()),
            )
            .finish_non_exhaustive()
    }
}

impl Session {
    /// Open a session, acquire an exclusive writer lease, and initialize storage.
    ///
    /// Connection and initialization have separate deadlines. A failed
    /// initializer retires the session and its original writer lease.
    /// # Errors
    /// Returns a connection, lease or initialization failure.
    pub async fn open<T>(
        settings: &Settings,
        writer_lock: i64,
        init: impl AsyncFnOnce(&Transaction<'_>) -> Result<Outcome<T>, OperationError>,
    ) -> Result<(Self, T), OperationError> {
        let mut session = Self::connect(settings)
            .await
            .map_err(|source| OperationError::new("connect", source))?;
        let result = async {
            let before = operation::deadline(session.timeout)?;
            session
                .read_until(before, async |db| {
                    let row = db
                        .query_one(
                            "SELECT CASE WHEN current_setting('transaction_read_only') = 'off' \
                         THEN pg_try_advisory_lock($1) END",
                            &[&writer_lock],
                        )
                        .await
                        .map_err(|source| OperationError::database("writer-lock", source))?;
                    let locked = row
                        .try_get::<_, Option<bool>>(0)
                        .map_err(|source| OperationError::database("writer-lock", source))?;
                    match locked {
                        Some(true) => Ok(()),
                        Some(false) => Err(OperationError::busy()),
                        None => Err(OperationError::read_only()),
                    }
                })
                .await?;
            session.writer_lock = Some(writer_lock);
            session.write_until(before, init).await
        }
        .await;
        match result {
            Ok(result) => Ok((session, result)),
            Err(error) => Err(session.close_after_failure(error).await),
        }
    }

    /// Acknowledge any writer lease release and join the original socket driver.
    ///
    /// # Errors
    /// Returns the original session failure, failed lease release or failed join.
    pub async fn close(mut self) -> Result<(), OperationError> {
        let settled = self.release_writer().await;
        self.finish_close(settled).await
    }

    /// Close after deliberately dropping an unfinished operation on this session.
    ///
    /// A cancellation before COMMIT is expected: disconnect rolls back the
    /// unfinished transaction and releases any connection-owned lease.
    ///
    /// # Errors
    /// Preserves an unknown COMMIT outcome, other session failures and failed joins.
    pub async fn close_after_cancellation(mut self) -> Result<(), OperationError> {
        let settled = match &self.live {
            Err(error) if error.is_cancellation_before_commit() => Ok(()),
            _ => self.release_writer().await,
        };
        self.finish_close(settled).await
    }

    /// Retire this session after an operation has returned an error.
    ///
    /// Pass the error returned by the operation on this session. It remains the
    /// primary failure even if releasing the lease or joining the driver fails.
    pub async fn close_after_failure(mut self, error: OperationError) -> OperationError {
        let settled = if self.live.is_ok() {
            self.release_writer().await
        } else {
            // The operation already returned the retirement error and aborted
            // the driver. There is no live connection on which to unlock.
            Ok(())
        };
        match self.finish_close(settled).await {
            Ok(()) => error,
            Err(cleanup) => error.with_cleanup(cleanup),
        }
    }

    async fn finish_close(self, settled: Result<(), OperationError>) -> Result<(), OperationError> {
        let joined = self.join().await;
        match (settled, joined) {
            (Err(error), Err(cleanup)) => Err(error.with_cleanup(cleanup)),
            (settled, joined) => settled.and(joined),
        }
    }

    async fn join(self) -> Result<(), OperationError> {
        drop(self.live);
        match self.driver.await {
            Ok(()) => Ok(()),
            Err(cause) if cause.is_cancelled() => Ok(()),
            // A panic payload can contain driver connection data.
            Err(_) => Err(OperationError::new(
                "join driver",
                io::Error::other("connection driver panicked"),
            )),
        }
    }

    async fn release_writer(&mut self) -> Result<(), OperationError> {
        self.live.as_ref().map_err(Clone::clone)?;
        if let Some(writer_lock) = self.writer_lock {
            self.read(async |db| {
                let released = db
                    .query_one("SELECT pg_advisory_unlock($1)", &[&writer_lock])
                    .await
                    .and_then(|row| row.try_get::<_, bool>(0))
                    .map_err(|source| OperationError::database("writer-unlock", source))?;
                if !released {
                    return Err(OperationError::new(
                        "writer-unlock",
                        io::Error::other("session no longer owns its writer lease"),
                    ));
                }
                Ok(())
            })
            .await?;
        }
        Ok(())
    }

    /// Run nonmutating SQL within one deadline. Dropping the future after
    /// admission retires the original session and any outstanding request.
    /// # Errors
    /// Returns the query, deadline, or original retirement failure.
    pub async fn read<T>(
        &mut self,
        work: impl AsyncFnOnce(&Client) -> Result<T, OperationError>,
    ) -> Result<T, OperationError> {
        self.read_until(operation::deadline(self.timeout)?, work)
            .await
    }

    /// Run a transaction and expose success only after known settlement.
    /// Dropping the future after admission retires the original session.
    /// # Errors
    /// Returns the transaction, deadline, or original retirement failure.
    pub async fn write<T>(
        &mut self,
        work: impl AsyncFnOnce(&Transaction<'_>) -> Result<Outcome<T>, OperationError>,
    ) -> Result<T, OperationError> {
        self.write_until(operation::deadline(self.timeout)?, work)
            .await
    }

    async fn read_until<T>(
        &mut self,
        before: time::Instant,
        work: impl AsyncFnOnce(&Client) -> Result<T, OperationError>,
    ) -> Result<T, OperationError> {
        let live = self.take_live("read")?;
        let result = match time::timeout_at(before, work(&live.client)).await {
            Ok(result) => result,
            Err(_) => Err(OperationError::timeout("read")),
        };
        self.settle(live, result)
    }

    async fn write_until<T>(
        &mut self,
        before: time::Instant,
        work: impl AsyncFnOnce(&Transaction<'_>) -> Result<Outcome<T>, OperationError>,
    ) -> Result<T, OperationError> {
        let mut live = self.take_live("transaction")?;
        let result = operation::transaction(&mut live.client, before, work, || {
            self.live = Err(OperationError::cancelled("commit", true));
        })
        .await;
        self.settle(live, result)
    }

    fn take_live(&mut self, stage: &'static str) -> Result<Live, OperationError> {
        if let Err(error) = &self.live {
            return Err(error.clone());
        }
        // The future owns the connection's abort authority during the turn.
        // If dropped, it aborts the driver; the session still owns its join.
        mem::replace(&mut self.live, Err(OperationError::cancelled(stage, false)))
    }

    fn settle<T>(
        &mut self,
        live: Live,
        result: Result<T, OperationError>,
    ) -> Result<T, OperationError> {
        self.live = match &result {
            Err(error) if error.retire => Err(error.clone()),
            _ => Ok(live),
        };
        result
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

#[cfg(test)]
mod tests;
