//! Private RSTOID02 body. Live login sessions and reservations are not stored.

mod read;
mod write;

pub(super) use read::read;
pub(super) use write::prepare;

const MAGIC: &[u8; 8] = b"RSTOID02";
