use crate::backend;
use gnunet_types::Error as Fault;
use std::{fmt, io, sync::Arc};

/// Failure of the IDENTITY inventory, private store or service host.
#[derive(Debug)]
pub enum Error {
    /// Inventory, protocol or resource failure.
    Protocol(Fault),
    /// Original socket or reactor failure.
    Io(io::Error),
    /// Original clock read or subscription failure.
    Clock(Fault),
    /// Original storage failure, including any independent cleanup error.
    Storage(Arc<backend::Failure>),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Protocol(error) => write!(f, "IDENTITY protocol: {error}"),
            Self::Io(error) => error.fmt(f),
            Self::Clock(error) => write!(f, "IDENTITY clock: {error}"),
            Self::Storage(error) => error.fmt(f),
        }
    }
}

impl std::error::Error for Error {}

impl From<Fault> for Error {
    fn from(error: Fault) -> Self {
        Self::Protocol(error)
    }
}

impl From<io::Error> for Error {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<backend::Failure> for Error {
    fn from(error: backend::Failure) -> Self {
        Self::Storage(Arc::new(error))
    }
}
