//! Exclusive NAMESTORE storage shared by the service and offline maintenance.
#![cfg(any(unix, windows))]
#![forbid(unsafe_code)]

pub mod database;
mod error;
mod snapshot;

pub use error::Error;
pub use snapshot::{DEFAULT_BODY_BYTES, MAX_BODY_BYTES, MIN_BODY_BYTES, encode_snapshot};

use gnunet_namestore::critical_type;
use gnunet_snapshot_host::backend;
