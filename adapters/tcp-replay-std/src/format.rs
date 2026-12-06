//! Canonical catalog bytes and a single pending change to the committed image.
#[cfg(test)]
mod tests;

use super::{LedgerId, Record};
use gnunet_eddsa::EddsaPublicKey;
use gnunet_snapshot_host::{
    backend::Body,
    fixed_rows::{self, RowEdit},
};
use gnunet_tcp_communicator_core::session::ReplayKind;
use gnunet_types::Error;
use std::ops::Range;
use zeroize::Zeroizing;

const HEADER: usize = 80;
const ROW: usize = 48;
const KEY: usize = 33;
const MAGIC: &[u8; 8] = b"GNTCPL02";
const COUNT: Range<usize> = 72..76;
const BOUND: usize = 76;
type Rows = fixed_rows::Image<HEADER, ROW>;

pub(crate) fn maximum(records: usize) -> Result<usize, Error> {
    if records == 0 || records > usize::from(u16::MAX) {
        return Err(Error::Capacity);
    }
    Rows::encoded_len(records).ok_or(Error::Overflow)
}

fn key(peer: EddsaPublicKey, kind: ReplayKind) -> [u8; KEY] {
    let mut key = [0; KEY];
    key[..32].copy_from_slice(peer.as_bytes());
    key[32] = match kind {
        ReplayKind::Handshake => 1,
        ReplayKind::Acknowledgement => 2,
        ReplayKind::Rekey => 3,
    };
    key
}

fn encode_row(record: Record) -> [u8; ROW] {
    let mut row = [0; ROW];
    row[..KEY].copy_from_slice(&key(record.peer, record.kind));
    row[40..].copy_from_slice(&record.stamp.to_be_bytes());
    row
}

#[derive(Clone, Copy)]
enum Location {
    Present(usize),
    Vacant(usize),
}

#[derive(Clone, Copy)]
pub(crate) enum Change {
    Initialize,
    Bind,
    Store(Advance),
}

#[derive(Clone, Copy)]
pub(crate) struct Advance {
    record: Record,
    location: Location,
}

impl Advance {
    pub(crate) const fn record(self) -> Record {
        self.record
    }
}

pub(crate) struct Update {
    change: Change,
    rows: fixed_rows::Update<HEADER, ROW>,
}

/// The catalog and worker share the committed bytes while one change is pending.
/// The worker drops its immutable view before publishing the completion.
pub(crate) struct Image(Rows);

impl Image {
    pub(crate) fn empty(id: LedgerId, local: EddsaPublicKey, limit: usize) -> Result<Self, Error> {
        let mut header = [0; HEADER];
        header[..8].copy_from_slice(MAGIC);
        header[8..40].copy_from_slice(&id.0);
        header[40..72].copy_from_slice(local.as_bytes());
        Ok(Self(Rows::empty(header, limit)?))
    }

    pub(crate) fn load(
        bytes: Zeroizing<Vec<u8>>,
        generation: u64,
        local: EddsaPublicKey,
        limit: usize,
    ) -> Result<(LedgerId, Self, bool), Error> {
        let header = bytes.first_chunk::<HEADER>().ok_or(Error::Malformed)?;
        if generation == 0 || &header[..8] != MAGIC || header[BOUND] > 1 || header[77..] != [0; 3] {
            return Err(Error::Malformed);
        }
        let id = LedgerId(header[8..40].try_into().map_err(|_| Error::Malformed)?);
        if id.0 == [0; 32] || header[40..72] != local.as_bytes()[..] {
            return Err(Error::Authentication);
        }
        let count =
            u32::from_be_bytes(header[COUNT].try_into().map_err(|_| Error::Malformed)?) as usize;
        if bytes.len() > limit || bytes.len() != Rows::encoded_len(count).ok_or(Error::Overflow)? {
            return Err(Error::Capacity);
        }
        let bound = header[BOUND] == 1;
        if (bound && generation < 2) || (!bound && (generation != 1 || count != 0)) {
            return Err(Error::Malformed);
        }
        let mut previous = None;
        for row in bytes[HEADER..].as_chunks::<ROW>().0 {
            let key = &row[..KEY];
            if !matches!(row[32], 1..=3)
                || row[KEY..40] != [0; 7]
                || previous.is_some_and(|before| before >= key)
            {
                return Err(Error::Malformed);
            }
            previous = Some(key);
        }
        Ok((id, Self(Rows::from_bytes(bytes, limit)?), bound))
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.rows().is_empty()
    }

    fn find(&self, peer: EddsaPublicKey, kind: ReplayKind) -> Location {
        let key = key(peer, kind);
        match self.0.rows().binary_search_by(|row| row[..KEY].cmp(&key)) {
            Ok(index) => Location::Present(index),
            Err(index) => Location::Vacant(index),
        }
    }

    fn stamp(&self, location: Location) -> Option<u64> {
        let Location::Present(index) = location else {
            return None;
        };
        Some(u64::from_be_bytes(*self.0.rows().get(index)?.last_chunk()?))
    }

    pub(crate) fn floor(&self, peer: EddsaPublicKey, kind: ReplayKind) -> Option<u64> {
        self.stamp(self.find(peer, kind))
    }

    pub(crate) fn advance(&self, record: Record) -> Result<Option<Advance>, Error> {
        let location = self.find(record.peer, record.kind);
        if let Some(prior) = self.stamp(location) {
            if prior > record.stamp {
                return Err(Error::Stale);
            }
            if prior == record.stamp {
                return Ok(None);
            }
        } else if !self.0.can_insert() {
            return Err(Error::Capacity);
        }
        Ok(Some(Advance { record, location }))
    }

    pub(crate) fn prepare(&mut self, change: Change) -> Result<(Body, Update), Error> {
        let (body, rows) = self.0.prepare(|header, row_count| {
            Ok(match change {
                Change::Initialize => None,
                Change::Bind => {
                    header[BOUND] = 1;
                    None
                }
                Change::Store(Advance { record, location }) => {
                    let row = encode_row(record);
                    Some(match location {
                        Location::Present(index) => RowEdit::Replace { index, row },
                        Location::Vacant(index) => {
                            let count =
                                u32::try_from(row_count + 1).map_err(|_| Error::Capacity)?;
                            header[COUNT].copy_from_slice(&count.to_be_bytes());
                            RowEdit::Insert { index, row }
                        }
                    })
                }
            })
        })?;
        Ok((body, Update { change, rows }))
    }

    pub(crate) fn install(&mut self, update: Update) -> Result<Change, Error> {
        self.0.install(update.rows)?;
        Ok(update.change)
    }
}
