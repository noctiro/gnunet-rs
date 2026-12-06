//! Time-dependent selection from authenticated record plaintext.

use core::fmt;
use gnunet_gnsrecord::{RecordData, RecordFlags, RecordIter, RecordSet, RecordType};
use gnunet_types::Error;

#[cfg(feature = "alloc")]
mod scratch;
#[cfg(feature = "alloc")]
pub use scratch::SelectionScratch;

/// Fully framed decrypted records. Resolution filters expired and relative
/// records and suppresses shadows while a primary of the same type is active.
pub struct OpenedRecords<'a> {
    records: RecordSet<'a>,
    now: u64,
    expired_through: Option<u64>,
}

impl fmt::Debug for OpenedRecords<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OpenedRecords")
            .field("count", &self.records.len())
            .finish_non_exhaustive()
    }
}

impl<'a> OpenedRecords<'a> {
    pub(super) const fn new(
        records: RecordSet<'a>,
        now: u64,
        expired_through: Option<u64>,
    ) -> Self {
        Self {
            records,
            now,
            expired_through,
        }
    }

    /// Iterate in wire order without allocating. Unknown types and flags are
    /// preserved; the SHADOW flag is cleared on selected fallback records.
    #[must_use]
    pub fn iter(&self) -> ApplicableRecords<'a> {
        ApplicableRecords {
            remaining: self.records.iter(),
            lookup: PrimaryLookup {
                records: self.records,
                now: self.now,
                #[cfg(feature = "alloc")]
                exact: None,
            },
            shadows: ShadowChecks::Unseen,
        }
    }

    /// Visit the selection in wire order, reusing scratch for an exact index
    /// when the compact primary-type lookup cannot decide whether to suppress a shadow.
    /// The iterator reports a capacity error if that index cannot be reserved.
    #[cfg(feature = "alloc")]
    pub fn with_selection<T>(
        &self,
        scratch: &mut SelectionScratch,
        visit: impl FnOnce(ApplicableRecords<'_>) -> T,
    ) -> T {
        scratch.with(|scratch| {
            let mut selection = self.iter();
            selection.lookup.exact = Some(scratch);
            visit(selection)
        })
    }

    /// Latest absolute expiration already passed when this block was opened.
    /// Relative records are inapplicable but do not establish an expiry.
    #[must_use]
    pub const fn expired_through(&self) -> Option<u64> {
        self.expired_through
    }

    /// Raise the time used for record and shadow selection without changing
    /// the expiration evidence gathered at the original opening time.
    #[must_use]
    pub fn with_minimum_time(mut self, now: u64) -> Self {
        self.now = self.now.max(now);
        self
    }
}

/// Bounded filtering iterator over an authenticated decrypted record set.
pub struct ApplicableRecords<'a> {
    remaining: RecordIter<'a>,
    lookup: PrimaryLookup<'a>,
    shadows: ShadowChecks,
}

impl fmt::Debug for ApplicableRecords<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ApplicableRecords")
            .field("remaining", &self.remaining.len())
            .finish_non_exhaustive()
    }
}

impl<'a> Iterator for ApplicableRecords<'a> {
    type Item = Result<RecordData<'a>, Error>;

    fn next(&mut self) -> Option<Self::Item> {
        loop {
            let mut record = match self.remaining.next()? {
                Ok(record) => record,
                Err(error) => return Some(Err(error)),
            };
            if !current(record, self.lookup.now) {
                continue;
            }
            if record.flags.contains(RecordFlags::SHADOW) {
                match self
                    .shadows
                    .suppresses(&mut self.lookup, record.record_type)
                {
                    Ok(true) => continue,
                    Ok(false) => record.flags = record.flags.without(RecordFlags::SHADOW),
                    Err(error) => return Some(Err(error)),
                }
            }
            return Some(Ok(record));
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (0, Some(self.remaining.len()))
    }
}

fn current(record: RecordData<'_>, now: u64) -> bool {
    record.expiration_time >= now && !record.has_relative_expiration()
}

fn primary(record: RecordData<'_>, now: u64) -> bool {
    current(record, now) && !record.flags.contains(RecordFlags::SHADOW)
}

#[derive(Clone, Copy)]
struct ShadowDecision {
    kind: RecordType,
    suppressed: bool,
}

enum ShadowChecks {
    Unseen,
    Single(ShadowDecision),
    Indexed {
        recent: ShadowDecision,
        types: PrimaryTypes,
    },
}

impl ShadowChecks {
    fn suppresses(
        &mut self,
        lookup: &mut PrimaryLookup<'_>,
        kind: RecordType,
    ) -> Result<bool, Error> {
        match self {
            Self::Unseen => {
                let suppressed = lookup.scan_one(kind)?;
                *self = Self::Single(ShadowDecision { kind, suppressed });
                Ok(suppressed)
            }
            Self::Single(recent) | Self::Indexed { recent, .. } if recent.kind == kind => {
                Ok(recent.suppressed)
            }
            Self::Single(_) => {
                // One shadow type needs only one search, even across many records.
                let types = PrimaryTypes::scan(lookup.records, lookup.now)?;
                let suppressed = lookup.resolve(&types, kind)?;
                *self = Self::Indexed {
                    recent: ShadowDecision { kind, suppressed },
                    types,
                };
                Ok(suppressed)
            }
            Self::Indexed { recent, types } => {
                let suppressed = lookup.resolve(types, kind)?;
                *recent = ShadowDecision { kind, suppressed };
                Ok(suppressed)
            }
        }
    }
}

struct PrimaryLookup<'a> {
    records: RecordSet<'a>,
    now: u64,
    #[cfg(feature = "alloc")]
    exact: Option<&'a mut SelectionScratch>,
}

impl PrimaryLookup<'_> {
    fn scan_one(&self, kind: RecordType) -> Result<bool, Error> {
        for record in self.records.iter() {
            let record = record?;
            if record.record_type == kind && primary(record, self.now) {
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn resolve(&mut self, types: &PrimaryTypes, kind: RecordType) -> Result<bool, Error> {
        if let Some(present) = types.contains(kind) {
            return Ok(present);
        }
        #[cfg(feature = "alloc")]
        if let Some(exact) = &mut self.exact {
            return exact.contains(self.records, self.now, kind);
        }
        self.scan_one(kind)
    }
}

/// Keep one exact type per bucket. Only a collision between distinct primary
/// types can yield an uncertain result, which the lookup resolves exactly.
struct PrimaryTypes {
    keys: [RecordType; Self::BUCKETS],
    present: u16,
    collisions: u16,
}

impl PrimaryTypes {
    const BUCKETS: usize = u16::BITS as usize;

    fn scan(records: RecordSet<'_>, now: u64) -> Result<Self, Error> {
        let mut result = Self {
            keys: [RecordType::ANY; Self::BUCKETS],
            present: 0,
            collisions: 0,
        };
        for record in records.iter() {
            let record = record?;
            if primary(record, now) {
                let slot = Self::slot(record.record_type);
                let mask = 1 << slot;
                if result.present & mask == 0 {
                    result.keys[slot] = record.record_type;
                    result.present |= mask;
                } else if result.keys[slot] != record.record_type {
                    result.collisions |= mask;
                }
            }
        }
        Ok(result)
    }

    fn contains(&self, kind: RecordType) -> Option<bool> {
        let slot = Self::slot(kind);
        let mask = 1 << slot;
        if self.present & mask != 0 && self.keys[slot] == kind {
            Some(true)
        } else if self.collisions & mask == 0 {
            Some(false)
        } else {
            None
        }
    }

    fn slot(kind: RecordType) -> usize {
        // Use the high bits of a multiplicative hash so sequential types spread.
        let shift = u32::BITS - Self::BUCKETS.ilog2();
        (kind.value().wrapping_mul(0x9e37_79b9) >> shift) as usize
    }
}

#[cfg(test)]
mod tests {
    use super::{OpenedRecords, PrimaryTypes};
    use crate::MAX_RECORDS;
    use gnunet_gnsrecord::{RecordData, RecordFlags, RecordSet, RecordType, serialize};
    use gnunet_types::Error;

    #[test]
    fn colliding_types_keep_their_own_shadow_and_expiration_decisions() -> Result<(), Error> {
        let anchor = RecordType::TXT;
        let mut colliding = (65_536..=66_048)
            .map(RecordType::new)
            .filter(|kind| PrimaryTypes::slot(*kind) == PrimaryTypes::slot(anchor));
        let active = colliding.next().ok_or(Error::NotFound)?;
        let absent = colliding.next().ok_or(Error::NotFound)?;
        let rec = |record_type, expiration_time, flags, data| RecordData {
            expiration_time,
            record_type,
            flags,
            data,
        };
        let shadow = RecordFlags::SHADOW;
        let normal = RecordFlags::NONE;
        let supplemental = RecordFlags::SUPPLEMENTAL;
        let records = [
            rec(anchor, 20, shadow, b"unused"),
            rec(active, 20, shadow, b"hidden"),
            rec(absent, 20, shadow.union(supplemental), b"used-a"),
            rec(anchor, 10, normal, b"anchor"),
            rec(absent, 9, normal, b"stale!"),
            rec(active, 11, normal, b"active"),
            rec(absent, 20, RecordFlags::RELATIVE_EXPIRATION, b"offset"),
            rec(absent, 30, shadow, b"used-b"),
        ];
        let mut wire = [0; 256];
        let size = serialize(&records, &mut wire)?;
        let framed = RecordSet::parse_padded(&wire[..size], MAX_RECORDS)?;
        let expected = [
            rec(absent, 20, supplemental, b"used-a"),
            records[3],
            records[5],
            rec(absent, 30, normal, b"used-b"),
        ];
        let mut selection = OpenedRecords::new(framed, 10, None).iter();
        for expected in expected {
            assert_eq!(selection.next(), Some(Ok(expected)));
        }
        assert!(selection.next().is_none());
        let mut later = OpenedRecords::new(framed, 11, None).iter();
        assert_eq!(later.next(), Some(Ok(rec(anchor, 20, normal, b"unused"))));
        assert_eq!(
            later.next(),
            Some(Ok(rec(absent, 20, supplemental, b"used-a")))
        );
        #[cfg(feature = "alloc")]
        {
            let mut scratch = super::SelectionScratch::default();
            // Several results for one shadow type need neither an index nor an allocation.
            let fallback = [records[2], records[7]];
            let mut single_wire = [0; 64];
            let size = serialize(&fallback, &mut single_wire)?;
            let single = RecordSet::parse_padded(&single_wire[..size], MAX_RECORDS)?;
            assert_eq!(
                OpenedRecords::new(single, 10, None)
                    .with_selection(&mut scratch, |records| records.count()),
                fallback.len()
            );
            assert_eq!(scratch.capacity(), 0);

            let opened = OpenedRecords::new(framed, 10, None);
            opened.with_selection(&mut scratch, |mut indexed| {
                for expected in expected {
                    assert_eq!(indexed.next(), Some(Ok(expected)));
                }
                assert!(indexed.next().is_none());
            });
            let capacity = scratch.capacity();
            assert!(capacity > 0);

            let later = opened.with_minimum_time(11);
            later.with_selection(&mut scratch, |indexed| assert!(indexed.eq(later.iter())));
            assert_eq!(scratch.capacity(), capacity);
        }
        Ok(())
    }
}
