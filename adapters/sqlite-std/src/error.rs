use crate::Fault;
use std::{fmt, io};

/// A SQLite operation failure with storage contents omitted from diagnostics.
#[derive(Clone, Debug)]
pub struct Error {
    stage: &'static str,
    cause: Cause,
    uncertain: bool,
    rollback: Option<Cause>,
}

#[derive(Clone, Debug)]
enum Cause {
    Fault(Fault),
    Io(io::ErrorKind),
    Sqlite(rusqlite::ffi::Error),
    UnexpectedSqlite,
}

impl Error {
    /// Attach a stage to a checked service failure.
    pub const fn fault(stage: &'static str, fault: Fault) -> Self {
        Self {
            stage,
            cause: Cause::Fault(fault),
            uncertain: matches!(fault, Fault::OutcomeUnknown),
            rollback: None,
        }
    }

    pub(crate) fn io(stage: &'static str, error: &io::Error) -> Self {
        Self {
            stage,
            cause: Cause::Io(error.kind()),
            uncertain: false,
            rollback: None,
        }
    }

    /// Preserve the SQLite failure code without text that may contain data.
    pub fn sqlite(stage: &'static str, error: rusqlite::Error) -> Self {
        Self {
            stage,
            cause: Cause::from_sqlite(error),
            uncertain: false,
            rollback: None,
        }
    }

    pub(crate) const fn uncertain(mut self) -> Self {
        self.uncertain = true;
        self
    }

    pub(crate) fn rollback_failed(mut self, error: rusqlite::Error) -> Self {
        self.rollback = Some(Cause::from_sqlite(error));
        self.uncertain()
    }

    pub(crate) fn storage_io_failed(&self) -> bool {
        matches!(self.cause, Cause::Sqlite(error) if error.code == rusqlite::ErrorCode::SystemIoFailure)
    }

    /// The operation that produced this failure.
    #[must_use]
    pub const fn stage(&self) -> &'static str {
        self.stage
    }

    /// Whether SQLite reported contention with another connection.
    #[must_use]
    pub fn writer_busy(&self) -> bool {
        use rusqlite::ErrorCode;
        matches!(
            self.cause,
            Cause::Sqlite(error) if matches!(error.code, ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
        )
    }

    /// Classify a failure for a service's storage and publication contract.
    #[must_use]
    pub fn classification(&self) -> Fault {
        if self.uncertain {
            Fault::OutcomeUnknown
        } else if self.writer_busy() {
            Fault::Conflict
        } else {
            match self.cause {
                Cause::Fault(fault) => fault,
                Cause::Io(io::ErrorKind::PermissionDenied) => Fault::PermissionDenied,
                Cause::Sqlite(error) if error.code == rusqlite::ErrorCode::DiskFull => {
                    Fault::Capacity
                }
                _ => Fault::Storage,
            }
        }
    }

    /// Whether the original mutation could not be proved refused.
    #[must_use]
    pub const fn commit_unknown(&self) -> bool {
        self.uncertain
    }
}

impl fmt::Display for Error {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(out, "SQLite {}: ", self.stage)?;
        self.cause.fmt(out)?;
        if let Some(rollback) = &self.rollback {
            write!(out, "; rollback: {rollback}")?;
        }
        if self.uncertain {
            out.write_str("; commit outcome unknown")?;
        }
        Ok(())
    }
}

impl std::error::Error for Error {}

impl Cause {
    fn from_sqlite(error: rusqlite::Error) -> Self {
        match error {
            rusqlite::Error::SqliteFailure(code, _) => Self::Sqlite(code),
            _ => Self::UnexpectedSqlite,
        }
    }
}

impl fmt::Display for Cause {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fault(fault) => write!(out, "{fault:?}"),
            Self::Io(kind) => write!(out, "{kind}"),
            Self::Sqlite(error) => write!(out, "extended result {}", error.extended_code),
            Self::UnexpectedSqlite => out.write_str("invalid database value or driver operation"),
        }
    }
}
