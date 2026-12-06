use crate::backend;
use gnunet_types::Error as Fault;
use std::{fmt, io, sync::Arc};

/// A NAMESTORE snapshot validation, native I/O or persistence failure.
#[derive(Debug)]
pub enum Error {
    /// The inventory or its storage bounds could not be validated.
    Protocol(Fault),
    /// Native filesystem operation failed before opening the snapshot.
    Io(io::Error),
    /// The snapshot store refused recovery or returned a publication failure.
    Storage(Arc<backend::Failure>),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(error) => write!(f, "NAMESTORE snapshot: {error}"),
            Self::Io(error) => error.fmt(f),
            Self::Storage(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Protocol(error) => Some(error),
            Self::Io(error) => Some(error),
            Self::Storage(error) => Some(error.as_ref()),
        }
    }
}

impl From<Fault> for Error {
    fn from(error: Fault) -> Self {
        Self::Protocol(error)
    }
}

impl From<backend::Failure> for Error {
    fn from(error: backend::Failure) -> Self {
        Self::Storage(Arc::new(error))
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}
