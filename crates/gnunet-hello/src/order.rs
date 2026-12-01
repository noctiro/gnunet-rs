//! Bounded batch sorting for address records that can be written into packed storage.
use crate::{BlockHeader, Hello, Limits, WorkspaceError, address::Record};
use alloc::{collections::TryReserveError, vec::Vec};
use core::cmp::Ordering;
use gnunet_types::Error;

pub(super) struct Ordered<R> {
    records: Records<R>,
    bytes: usize,
}

impl<R: Record> Ordered<R> {
    pub(super) fn collect(
        records: impl Iterator<Item = Result<R, Error>>,
        limits: Limits,
    ) -> Result<Self, WorkspaceError> {
        let mut ordered = Self {
            records: Records::Empty,
            bytes: 0,
        };
        for record in records {
            let record = record?;
            let bytes = ordered
                .bytes
                .checked_add(record.packed_len())
                .ok_or(Error::Overflow)?;
            if bytes > limits.maximum_address_bytes
                || ordered.records.as_slice().len() == limits.maximum_addresses
            {
                return Err(Error::Capacity.into());
            }
            ordered
                .records
                .push(record, limits.maximum_addresses)
                .map_err(|_| WorkspaceError::Allocation)?;
            ordered.bytes = bytes;
        }

        sort_records(ordered.records.as_mut_slice())?;
        Ok(ordered)
    }

    pub(super) const fn packed_len(&self) -> usize {
        self.bytes
    }

    pub(super) fn write<'out>(
        &self,
        header: BlockHeader,
        storage: &'out mut [u8],
    ) -> Result<Hello<'out>, Error> {
        let addresses = storage.get_mut(..self.bytes).ok_or(Error::Capacity)?;
        let records = self.records.as_slice();
        let mut tail = &mut *addresses;
        for record in records {
            let (output, rest) = tail.split_at_mut(record.packed_len());
            record.write(output);
            tail = rest;
        }
        Ok(crate::AddressSet::new(addresses, records.len()).with_header(header))
    }
}

fn sort_records<R: Record>(records: &mut [R]) -> Result<(), Error> {
    let [first, second, ..] = records else {
        return Ok(());
    };
    let direction = first.compare(*second);
    if direction == Ordering::Equal {
        return Err(Error::Malformed);
    }
    for pair in records[1..].windows(2) {
        let order = pair[0].compare(pair[1]);
        if order == Ordering::Equal {
            return Err(Error::Malformed);
        }
        if order != direction {
            records.sort_unstable_by(|a, b| b.compare(*a));
            if records
                .windows(2)
                .any(|pair| pair[0].compare(pair[1]) == Ordering::Equal)
            {
                return Err(Error::Malformed);
            }
            return Ok(());
        }
    }
    if direction == Ordering::Less {
        records.reverse();
    }
    Ok(())
}

// Small batches do not need a second heap allocation beside the packed output.
const INLINE_RECORDS: usize = 8;

enum Records<R> {
    Empty,
    Inline {
        entries: [R; INLINE_RECORDS],
        len: usize,
    },
    Heap(Vec<R>),
}

impl<R: Copy> Records<R> {
    fn as_slice(&self) -> &[R] {
        match self {
            Self::Empty => &[],
            Self::Inline { entries, len } => &entries[..*len],
            Self::Heap(entries) => entries,
        }
    }

    fn as_mut_slice(&mut self) -> &mut [R] {
        match self {
            Self::Empty => &mut [],
            Self::Inline { entries, len } => &mut entries[..*len],
            Self::Heap(entries) => entries,
        }
    }

    fn push(&mut self, record: R, limit: usize) -> Result<(), TryReserveError> {
        match self {
            Self::Empty => {
                *self = Self::Inline {
                    entries: [record; INLINE_RECORDS],
                    len: 1,
                };
            }
            Self::Inline { entries, len } => {
                if let Some(entry) = entries.get_mut(*len) {
                    *entry = record;
                    *len += 1;
                } else {
                    let mut heap = Vec::new();
                    heap.try_reserve_exact((2 * INLINE_RECORDS).min(limit))?;
                    heap.extend_from_slice(entries);
                    heap.push(record);
                    *self = Self::Heap(heap);
                }
            }
            Self::Heap(entries) => {
                let len = entries.len();
                if len == entries.capacity() {
                    entries.try_reserve_exact(len.min(limit - len))?;
                }
                entries.push(record);
            }
        }
        Ok(())
    }
}
