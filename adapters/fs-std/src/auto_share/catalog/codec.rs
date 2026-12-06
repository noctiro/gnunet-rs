//! Stream the bounded automatic-sharing catalog without duplicating its rows.

mod read;
#[cfg(test)]
mod tests;
mod write;

use super::Version;
pub(super) use read::decode;

const CHECKSUM_BYTES: usize = 64;

pub(super) struct Recovered {
    pub(super) generation: u64,
    pub(super) next: u64,
    pub(super) versions: Vec<Version>,
}

pub(super) struct Snapshot<'a> {
    pub(super) task_id: &'a [u8; 32],
    pub(super) generation: u64,
    pub(super) next: u64,
    pub(super) versions: &'a [Version],
}

pub(super) struct Encoded<'a> {
    snapshot: Snapshot<'a>,
    bytes: usize,
}
