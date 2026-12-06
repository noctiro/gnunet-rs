//! Canonical public DV watermark image and its kind/peer ordering.

use super::{Error, Kind, PeerId, Protocol, Record, fault};
use gnunet_snapshot_host::{
    backend::Body,
    fixed_rows::{self, RowEdit},
};
use std::ops::Range;
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"GNDVM001";
const HEADER: usize = 16;
const ROW: usize = 48;
const COUNT: Range<usize> = 8..12;
const PEER: Range<usize> = 8..40;
type Rows = fixed_rows::Image<HEADER, ROW>;
pub(super) type Update = fixed_rows::Update<HEADER, ROW>;

pub(super) fn limit(records: usize) -> Result<usize, Error> {
    if records == 0 || u32::try_from(records).is_err() {
        return Err(fault("record-limits", Protocol::Capacity));
    }
    Rows::encoded_len(records)
        .filter(|n| *n <= 64 * 1024 * 1024)
        .ok_or_else(|| fault("record-limits", Protocol::Capacity))
}

pub(super) enum Location {
    Present { index: usize, stamp: u64 },
    Vacant(usize),
}

impl Location {
    pub(super) const fn stamp(&self) -> Option<u64> {
        match *self {
            Self::Present { stamp, .. } => Some(stamp),
            Self::Vacant(_) => None,
        }
    }
}

pub(super) struct Image(Rows);

impl Image {
    pub(super) fn empty(limit: usize) -> Result<Self, Error> {
        let mut header = [0; HEADER];
        header[..8].copy_from_slice(MAGIC);
        Rows::empty(header, limit)
            .map(Self)
            .map_err(|reason| fault("genesis-allocation", reason))
    }

    pub(super) fn load(bytes: Zeroizing<Vec<u8>>, limit: usize) -> Result<Self, Error> {
        let header = bytes
            .first_chunk::<HEADER>()
            .filter(|header| &header[..8] == MAGIC && header[12..] == [0; 4])
            .ok_or_else(|| fault("dv-image-profile", Protocol::Malformed))?;
        let count = u32::from_be_bytes(
            header[COUNT]
                .try_into()
                .map_err(|_| fault("image-count", Protocol::Truncated))?,
        ) as usize;
        if bytes.len() > limit || Some(bytes.len()) != Rows::encoded_len(count) {
            return Err(fault("image-size", Protocol::Capacity));
        }
        let mut previous = None;
        for row in bytes[HEADER..].as_chunks::<ROW>().0 {
            if !matches!(row[0], 1 | 2) {
                return Err(fault("image-kind", Protocol::Malformed));
            }
            if row[1..PEER.start] != [0; 7] {
                return Err(fault("image-reserved", Protocol::Malformed));
            }
            let key = &row[..PEER.end];
            if previous.is_some_and(|before| before >= key) {
                return Err(fault("image-duplicate-order", Protocol::Malformed));
            }
            previous = Some(key);
        }
        Rows::from_bytes(bytes, limit)
            .map(Self)
            .map_err(|reason| fault("image-size", reason))
    }

    pub(super) fn can_insert(&self) -> bool {
        self.0.can_insert()
    }

    pub(super) fn locate(&self, kind: Kind, peer: PeerId) -> Location {
        let rows = self.0.rows();
        match rows.binary_search_by(|row| {
            row[0]
                .cmp(&(kind as u8))
                .then_with(|| row[PEER].cmp(&peer.0))
        }) {
            Ok(index) => Location::Present {
                index,
                stamp: u64::from_be_bytes(std::array::from_fn(|offset| {
                    rows[index][PEER.end + offset]
                })),
            },
            Err(index) => Location::Vacant(index),
        }
    }

    pub(super) fn initial_body(&mut self) -> Result<Body, Error> {
        let (body, _unchanged) = self
            .0
            .prepare(|_, _| Ok(None))
            .map_err(|reason| fault("genesis-body", reason))?;
        Ok(body)
    }

    pub(super) fn prepare(
        &mut self,
        record: Record,
        location: Location,
    ) -> Result<(Body, Update), Error> {
        let mut row = [0; ROW];
        row[0] = record.kind as u8;
        row[PEER].copy_from_slice(&record.peer.0);
        row[PEER.end..].copy_from_slice(&record.stamp.to_be_bytes());
        let (edit, count) = match location {
            Location::Present { index, .. } => (RowEdit::Replace { index, row }, None),
            Location::Vacant(index) => {
                let count = u32::try_from(self.0.rows().len() + 1)
                    .map_err(|_| fault("image-count", Protocol::Capacity))?;
                (RowEdit::Insert { index, row }, Some(count))
            }
        };
        self.0
            .prepare(|header, _| {
                if let Some(count) = count {
                    header[COUNT].copy_from_slice(&count.to_be_bytes());
                }
                Ok(Some(edit))
            })
            .map_err(|reason| fault("prepare-image", reason))
    }

    pub(super) fn install(&mut self, update: Update) -> Result<(), Protocol> {
        self.0.install(update)
    }
}
