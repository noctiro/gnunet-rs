use std::{error::Error as StdError, fmt, sync::Arc, time::Duration};
use tokio::time::{self, Instant};
use tokio_postgres::{Client, Transaction, error::SqlState};

/// The result of work inside a database transaction.
pub enum Outcome<T> {
    /// Publish the returned value only after COMMIT succeeds.
    Changed(T),
    /// No mutation is needed; roll back before returning the value.
    Unchanged(T),
}

#[derive(Clone, Debug)]
enum Cause {
    Service(Arc<dyn StdError + Send + Sync>),
    Database(Option<SqlState>),
    WriterBusy,
    ReadOnly,
    Timeout,
    Cancelled,
}

/// The failing phase, redacted database diagnostics, and commit certainty.
#[derive(Clone, Debug)]
pub struct OperationError {
    stage: &'static str,
    cause: Cause,
    pub(crate) retire: bool,
    commit_unknown: bool,
    cleanup: Option<Arc<Self>>,
}

impl OperationError {
    /// Preserve a service validation or local runtime error.
    pub fn new(stage: &'static str, source: impl StdError + Send + Sync + 'static) -> Self {
        Self::with_cause(stage, Cause::Service(Arc::new(source)))
    }

    /// Retain the server SQLSTATE without storing server text or SQL parameters.
    pub fn database(stage: &'static str, source: tokio_postgres::Error) -> Self {
        let state = source.code().cloned();
        let retire = state.as_ref().is_none_or(|state| {
            let code = state.code();
            code.starts_with("08") || matches!(code, "40003" | "57P01" | "57P02")
        });
        let mut failure = Self::with_cause(stage, Cause::Database(state));
        failure.retire = retire;
        failure
    }

    /// Whether COMMIT was exposed without a known outcome. Do not retry it.
    pub const fn commit_unknown(&self) -> bool {
        self.commit_unknown
    }

    /// Whether another session owns the service's writer lease.
    pub const fn writer_busy(&self) -> bool {
        matches!(self.cause, Cause::WriterBusy)
    }

    fn with_cause(stage: &'static str, cause: Cause) -> Self {
        Self {
            stage,
            cause,
            retire: false,
            commit_unknown: false,
            cleanup: None,
        }
    }

    pub(crate) fn busy() -> Self {
        Self::with_cause("writer-lock", Cause::WriterBusy)
    }

    pub(crate) fn read_only() -> Self {
        Self::with_cause("writer-lock", Cause::ReadOnly)
    }

    pub(crate) fn timeout(stage: &'static str) -> Self {
        Self::with_cause(stage, Cause::Timeout).retire()
    }

    pub(crate) fn cancelled(stage: &'static str, commit_unknown: bool) -> Self {
        let mut failure = Self::with_cause(stage, Cause::Cancelled).retire();
        failure.commit_unknown = commit_unknown;
        failure
    }

    pub(crate) const fn is_cancellation_before_commit(&self) -> bool {
        matches!(self.cause, Cause::Cancelled) && !self.commit_unknown
    }

    /// Fence the original session when the service detects an invalid invariant.
    #[must_use]
    pub fn retire(mut self) -> Self {
        self.retire = true;
        self
    }

    fn failed_commit(mut self, definite_rollback: bool) -> Self {
        self.commit_unknown = !definite_rollback;
        self.retire()
    }

    pub(crate) fn with_cleanup(mut self, cleanup: Self) -> Self {
        let mut tail = &mut self.cleanup;
        while let Some(previous) = tail {
            tail = &mut Arc::make_mut(previous).cleanup;
        }
        *tail = Some(Arc::new(cleanup));
        self
    }
}

impl fmt::Display for OperationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "PostgreSQL {}: ", self.stage)?;
        match &self.cause {
            Cause::Service(source) => write!(f, "{source}"),
            Cause::Database(Some(state)) => write!(f, "SQLSTATE {}", state.code()),
            Cause::Database(None) => f.write_str("driver or connection error"),
            Cause::WriterBusy => f.write_str("another session owns the writer lease"),
            Cause::ReadOnly => f.write_str("session is read-only"),
            Cause::Timeout => f.write_str("deadline expired"),
            Cause::Cancelled => f.write_str("database operation was cancelled"),
        }?;
        if self.commit_unknown {
            f.write_str("; commit outcome unknown")?;
        }
        if let Some(cleanup) = &self.cleanup {
            write!(f, "; cleanup: {cleanup}")?;
        }
        Ok(())
    }
}

impl StdError for OperationError {
    fn source(&self) -> Option<&(dyn StdError + 'static)> {
        match &self.cause {
            Cause::Service(source) => Some(source.as_ref()),
            _ => None,
        }
    }
}

pub(crate) fn deadline(timeout: Duration) -> Result<Instant, OperationError> {
    Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| OperationError::timeout("deadline"))
}

pub(crate) async fn sql<T>(
    before: Instant,
    stage: &'static str,
    command: impl Future<Output = Result<T, tokio_postgres::Error>>,
) -> Result<T, OperationError> {
    match time::timeout_at(before, command).await {
        Ok(result) => result.map_err(|source| OperationError::database(stage, source)),
        Err(_) => Err(OperationError::timeout(stage)),
    }
}

pub(crate) async fn transaction<T>(
    client: &mut Client,
    before: Instant,
    work: impl AsyncFnOnce(&Transaction<'_>) -> Result<Outcome<T>, OperationError>,
    expose_commit: impl FnOnce(),
) -> Result<T, OperationError> {
    let tx = sql(before, "begin", client.transaction()).await?;
    let value = match time::timeout_at(before, work(&tx)).await {
        Ok(Ok(Outcome::Changed(value))) => value,
        Ok(Ok(Outcome::Unchanged(value))) => {
            sql(before, "rollback", tx.rollback())
                .await
                .map_err(OperationError::retire)?;
            return Ok(value);
        }
        Ok(Err(error)) if !error.retire => {
            // Preserve the original refusal even if rollback independently fails.
            if let Err(cleanup) = sql(before, "rollback", tx.rollback()).await {
                return Err(error.with_cleanup(cleanup).retire());
            }
            return Err(error);
        }
        Ok(Err(error)) => return Err(error),
        Err(_) => return Err(OperationError::timeout("transaction")),
    };
    if Instant::now() >= before {
        return Err(OperationError::timeout("commit-before-submit"));
    }
    expose_commit();
    match time::timeout_at(before, tx.commit()).await {
        Ok(Ok(())) => Ok(value),
        Ok(Err(source)) => {
            let definite = source.code().is_some_and(|state| {
                let code = state.code();
                code.starts_with("23") || matches!(code, "40001" | "40P01")
            });
            Err(OperationError::database("commit", source).failed_commit(definite))
        }
        Err(_) => Err(OperationError::timeout("commit").failed_commit(false)),
    }
}
