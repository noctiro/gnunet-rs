//! An operation's original membership, remaining candidates, and unreported results.

mod encoding;

use crate::{ResultMode, payload::Payload};
use core::ops::Range;
use encoding::{Encoding, Masks, ROWS_PER_GROUP};
use gnunet_types::Error;

#[derive(Clone, Copy, Default)]
struct IndexSpan {
    start: u32,
    end: u32,
}

impl IndexSpan {
    fn include(&mut self, index: usize) {
        // Both element rows and encoded groups are bounded by the element table.
        debug_assert!(index < u32::MAX as usize);
        let index = index as u32;
        if self.start == self.end {
            self.start = index;
            self.end = index + 1;
        } else {
            self.start = self.start.min(index);
            self.end = self.end.max(index + 1);
        }
    }

    const fn range(self) -> Range<usize> {
        self.start as usize..self.end as usize
    }
}

/// Shape of an original snapshot, observed in increasing row order.
#[derive(Default)]
pub(crate) struct Selection {
    rows: IndexSpan,
    used_groups: usize,
}

impl Selection {
    pub(crate) fn contiguous(rows: Range<usize>) -> Self {
        debug_assert!(rows.end <= u32::MAX as usize);
        Self {
            used_groups: if rows.is_empty() {
                0
            } else {
                rows.end.div_ceil(ROWS_PER_GROUP) - rows.start / ROWS_PER_GROUP
            },
            rows: IndexSpan {
                start: rows.start as u32,
                end: rows.end as u32,
            },
        }
    }

    pub(crate) fn include(&mut self, row: usize) {
        let end = self.rows.end as usize;
        debug_assert!(row >= end);
        if end == 0 || row / ROWS_PER_GROUP != (end - 1) / ROWS_PER_GROUP {
            self.used_groups += 1;
        }
        self.rows.include(row);
    }

    pub(crate) const fn range(&self) -> Range<usize> {
        self.rows.range()
    }
}

/// Original result address inside an operation's unchanged membership layout.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct ReportIndex(u32);

impl ReportIndex {
    fn first(group: usize, reports: u8) -> Self {
        debug_assert_ne!(reports, 0);
        Self(group as u32 * u8::BITS + reports.trailing_zeros())
    }

    const fn group(self) -> usize {
        (self.0 / u8::BITS) as usize
    }

    const fn offset(self) -> usize {
        (self.0 % u8::BITS) as usize
    }
}

pub(crate) struct Membership<'a> {
    bytes: Payload<'a>,
    encoding: Encoding,
    mode: ResultMode,
    // The first group has results; the end bounds the remaining search.
    ready: IndexSpan,
}

impl<'a> Membership<'a> {
    pub(crate) const fn borrowed(bytes: &'a mut [u8]) -> Self {
        Self::new(Payload::borrowed(bytes))
    }

    #[cfg(feature = "alloc")]
    pub(crate) const fn owned() -> Self {
        // Each representation is bounded by the dense buffer for the element table.
        Self::new(Payload::limited(usize::MAX))
    }

    const fn new(bytes: Payload<'a>) -> Self {
        Self {
            bytes,
            encoding: Encoding::EMPTY,
            mode: ResultMode::Removed,
            ready: IndexSpan { start: 0, end: 0 },
        }
    }

    pub(crate) const fn storage_bytes(rows: usize) -> usize {
        Encoding::dense_bytes(rows)
    }

    pub(crate) fn supports(&self, rows: usize) -> bool {
        self.bytes.limit() >= Self::storage_bytes(rows)
    }

    pub(crate) fn capture(
        &mut self,
        selection: Selection,
        mode: ResultMode,
        rows: impl Iterator<Item = usize>,
    ) -> Result<(), Error> {
        let (encoding, length) = Encoding::for_selection(selection.range(), selection.used_groups);
        // Storage admission must succeed before consuming the selected rows.
        let bytes = self.bytes.initialize_zeroed(length)?;
        encoding.select(bytes, rows, mode == ResultMode::Intersection);
        self.encoding = encoding;
        self.mode = mode;
        self.ready = match mode {
            ResultMode::Intersection => IndexSpan {
                start: 0,
                end: encoding.group_count(bytes) as u32,
            },
            ResultMode::Removed => IndexSpan::default(),
        };
        Ok(())
    }

    pub(crate) fn clear(&mut self) {
        self.bytes.clear();
        self.encoding = Encoding::EMPTY;
        self.ready = IndexSpan::default();
        self.mode = ResultMode::Removed;
    }

    pub(crate) const fn mode(&self) -> ResultMode {
        self.mode
    }

    pub(crate) fn members(&self) -> impl Iterator<Item = usize> {
        self.indices(|[members, _, _]| *members)
    }

    pub(crate) fn active(&self) -> impl Iterator<Item = usize> {
        self.indices(|[_, active, _]| *active)
    }

    fn indices(&self, word_bits: impl Fn(&Masks) -> u8) -> impl Iterator<Item = usize> {
        let bytes = self.bytes.as_slice();
        self.encoding.groups(bytes).flat_map(move |(row, bits)| {
            set_offsets(word_bits(bits)).map(move |offset| row + offset)
        })
    }

    pub(crate) fn clear_active(&mut self) {
        self.remove_active(|_, active| active);
    }

    pub(crate) fn retain_active(
        &mut self,
        mut keep: impl FnMut(usize) -> Result<bool, Error>,
    ) -> Result<(), Error> {
        let mut failure = None;
        self.remove_active(|row, active| {
            let mut removed = 0;
            if failure.is_none() {
                for offset in set_offsets(active) {
                    match keep(row + offset) {
                        Ok(false) => removed |= 1 << offset,
                        Ok(true) => {}
                        Err(error) => {
                            failure = Some(error);
                            break;
                        }
                    }
                }
            }
            removed
        });
        failure.map_or(Ok(()), Err)
    }

    fn remove_active(&mut self, mut remove: impl FnMut(usize, u8) -> u8) {
        let mode = self.mode;
        let mut ready = IndexSpan::default();
        self.encoding.visit_groups_mut(
            self.bytes.as_mut_slice(),
            |group, row, [_, active, reports]| {
                let removed = *active & remove(row, *active);
                *active &= !removed;
                match mode {
                    ResultMode::Intersection => *reports &= !removed,
                    ResultMode::Removed => *reports |= removed,
                }
                if *reports != 0 {
                    ready.include(group);
                }
            },
        );
        self.ready = ready;
    }

    pub(crate) fn next_result(&self) -> Option<ReportIndex> {
        if self.ready.start == self.ready.end {
            return None;
        }
        let group = self.ready.start as usize;
        let [_, _, reports] = *self.encoding.masks(self.bytes.as_slice(), group);
        Some(ReportIndex::first(group, reports))
    }

    pub(crate) fn row_for_report(&self, report: ReportIndex) -> usize {
        self.encoding
            .first_row(self.bytes.as_slice(), report.group())
            + report.offset()
    }

    pub(crate) fn mark_reported(&mut self, report: ReportIndex) {
        let group = report.group();
        let [_, _, reports] = self.encoding.masks_mut(self.bytes.as_mut_slice(), group);
        let bit = 1 << report.offset();
        debug_assert_ne!(*reports & bit, 0);
        *reports &= !bit;
        // A later reduction may make an earlier result ready while this frame writes.
        if *reports == 0 && group == self.ready.start as usize {
            let start = group + 1;
            let end = self.ready.end as usize;
            self.ready.start = self
                .encoding
                .next_report_group(self.bytes.as_slice(), start..end)
                .map_or(self.ready.end, |next| next as u32);
        }
    }
}

fn set_offsets(mut bits: u8) -> impl Iterator<Item = usize> {
    core::iter::from_fn(move || {
        if bits == 0 {
            return None;
        }
        let offset = bits.trailing_zeros();
        bits &= bits - 1;
        Some(offset as usize)
    })
}
