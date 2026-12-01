//! UID order and live-byte limits, with growth reserved before publication.

use super::{RecordKey, Stored, reserve_rows};
use gnunet_resources::reclaim_sparse;
use gnunet_types::Error;

pub(super) struct Rows {
    pub(super) ordered: Vec<Stored>,
    pub(super) limit: usize,
    live_bytes: usize,
    byte_limit: usize,
    expiry: Expiry,
}

// A replacement may retire the earliest row. Defer tightening the bound
// until a maintenance cutoff actually reaches it, instead of walking live
// records again on the write path. MAX also represents no finite expiry.
enum Expiry {
    Exact(u64),
    LowerBound(u64),
}

impl Expiry {
    const fn bound(&self) -> u64 {
        match self {
            Self::Exact(at) | Self::LowerBound(at) => *at,
        }
    }

    fn retain(&mut self, at: u64) {
        if at <= self.bound() {
            *self = Self::Exact(at);
        }
    }

    fn retire(&mut self, at: u64) {
        if at != u64::MAX && at == self.bound() {
            *self = Self::LowerBound(at);
        }
    }
}

#[derive(Default)]
enum Replacement {
    #[default]
    None,
    One(usize),
    Many,
}

#[derive(Default)]
pub(super) struct Removal {
    replacement: Replacement,
    count: usize,
    bytes: usize,
}

pub(super) struct Admission {
    replacement: Replacement,
    live_bytes: usize,
    pub(super) records: usize,
}

impl Rows {
    pub(super) const fn new(limit: usize, byte_limit: usize) -> Self {
        Self {
            ordered: Vec::new(),
            limit,
            live_bytes: 0,
            byte_limit,
            expiry: Expiry::Exact(u64::MAX),
        }
    }

    pub(super) fn matching(
        &self,
        key: RecordKey<'_>,
        candidates: impl IntoIterator<Item = usize>,
    ) -> Removal {
        let mut removal = Removal::default();
        for index in candidates {
            let row = &self.ordered[index];
            if key.matches(row) {
                removal.replacement = if removal.count == 0 {
                    Replacement::One(index)
                } else {
                    Replacement::Many
                };
                removal.count += 1;
                removal.bytes += row.len();
            }
        }
        removal
    }

    pub(super) fn admit(&mut self, length: usize, removal: Removal) -> Result<Admission, Error> {
        let live_rows = self.ordered.len() - removal.count;
        if live_rows >= self.limit {
            return Err(Error::Capacity);
        }
        let live_bytes = (self.live_bytes - removal.bytes)
            .checked_add(length)
            .filter(|bytes| *bytes <= self.byte_limit)
            .ok_or(Error::Capacity)?;
        let records = live_rows + 1;
        reserve_rows(&mut self.ordered, records, self.limit)?;
        Ok(Admission {
            replacement: removal.replacement,
            live_bytes,
            records,
        })
    }

    pub(super) fn install(
        &mut self,
        row: Stored,
        admission: Admission,
        mut retired: impl FnMut(&Stored),
    ) {
        match admission.replacement {
            Replacement::None => {}
            Replacement::One(index) => {
                let prior = self.ordered.remove(index);
                self.expiry.retire(prior.expiry());
                retired(&prior);
            }
            Replacement::Many => {
                let key = row.identity();
                self.remove_where(|prior| {
                    if key.matches(prior) {
                        retired(prior);
                        true
                    } else {
                        false
                    }
                });
            }
        }
        self.expiry.retain(row.expiry());
        self.ordered.push(row);
        self.live_bytes = admission.live_bytes;
    }

    pub(super) fn has_expired(&mut self, now: u64) -> bool {
        if self.expiry.bound() >= now {
            return false;
        }
        if matches!(self.expiry, Expiry::LowerBound(_)) {
            self.expiry = Expiry::Exact(
                self.ordered
                    .iter()
                    .map(Stored::expiry)
                    .min()
                    .unwrap_or(u64::MAX),
            );
        }
        self.expiry.bound() < now
    }

    pub(super) fn expire(&mut self, now: u64, mut retired: impl FnMut(&Stored)) -> usize {
        if self.expiry.bound() >= now {
            return 0;
        }
        let mut next = u64::MAX;
        let count = self.remove_where(|row| {
            let at = row.expiry();
            if at < now {
                retired(row);
                true
            } else {
                next = next.min(at);
                false
            }
        });
        self.expiry = Expiry::Exact(next);
        count
    }

    pub(super) fn reclaim_capacity(&mut self) {
        reclaim_sparse(&mut self.ordered);
    }

    fn remove_where(&mut self, mut removed: impl FnMut(&Stored) -> bool) -> usize {
        let before = self.ordered.len();
        self.ordered.retain(|row| {
            if removed(row) {
                self.live_bytes -= row.len();
                self.expiry.retire(row.expiry());
                false
            } else {
                true
            }
        });
        before - self.ordered.len()
    }
}
