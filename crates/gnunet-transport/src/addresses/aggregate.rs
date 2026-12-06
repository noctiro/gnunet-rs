//! Shared native address bytes and the canonical aggregate held by live ADDs.
use crate::slots::{self, Arena};
use alloc::vec::Vec;
use core::cmp::Ordering;
use gnunet_hello::{Address, address_to_prefix};
use gnunet_types::Error;

const URI_SEPARATOR: &[u8] = b"://";
const OWNED_URI_OVERHEAD: usize = URI_SEPARATOR.len() - 1;
// A one-byte scheme followed by '-' is the shortest valid native address.
const MIN_NATIVE_BYTES: usize = 2;
const MIN_ADDRESS_CHARGE: usize = 2 * MIN_NATIVE_BYTES + OWNED_URI_OVERHEAD;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct AddressBudget {
    records: usize,
    owned_bytes: usize,
}

impl AddressBudget {
    pub(crate) fn new(records: usize, owned_bytes: usize) -> Self {
        Self {
            records: records.min(owned_bytes / MIN_ADDRESS_CHARGE),
            owned_bytes,
        }
    }

    pub(crate) const fn records(self) -> usize {
        self.records
    }

    pub(crate) fn maximum_native_bytes(self) -> Option<usize> {
        (self.records != 0).then(|| (self.owned_bytes - OWNED_URI_OVERHEAD) / 2)
    }

    pub(crate) const fn total_native_bytes(self) -> usize {
        if self.records == 0 {
            0
        } else {
            self.owned_bytes / 2
        }
    }

    /// An admitted address charges its native bytes and URI bytes. The packed
    /// URI also includes a NUL; deduplication can only reduce the total.
    pub(crate) fn maximum_serialized_bytes(self) -> Result<usize, Error> {
        const EXTRA_PACKED_BYTES: usize = URI_SEPARATOR.len() - OWNED_URI_OVERHEAD / 2;
        self.total_native_bytes()
            .checked_add(
                self.records
                    .checked_mul(EXTRA_PACKED_BYTES)
                    .ok_or(Error::Capacity)?,
            )
            .ok_or(Error::Capacity)
    }
}

#[derive(Clone, Copy)]
pub(super) struct NativeUri<'a> {
    native: &'a [u8],
    prefix: &'a [u8],
}

impl<'a> NativeUri<'a> {
    pub(super) fn decode(native: &'a [u8]) -> Result<Self, Error> {
        if native.contains(&0) {
            return Err(Error::Malformed);
        }
        let prefix = address_to_prefix(native).ok_or(Error::Malformed)?;
        Address::validate_scheme(prefix)?;
        Ok(Self { native, prefix })
    }

    pub(super) fn charge(self) -> Result<usize, Error> {
        self.native
            .len()
            .checked_mul(2)
            .and_then(|length| length.checked_add(OWNED_URI_OVERHEAD))
            .ok_or(Error::Overflow)
    }

    fn body(self) -> &'a [u8] {
        &self.native[self.prefix.len() + 1..]
    }

    fn uri_bytes(self) -> impl Iterator<Item = &'a u8> {
        self.prefix.iter().chain(URI_SEPARATOR).chain(self.body())
    }

    fn packed_len(self) -> usize {
        self.native.len() + URI_SEPARATOR.len()
    }

    fn write(self, output: &mut [u8]) {
        let (prefix, tail) = output.split_at_mut(self.prefix.len());
        let (separator, tail) = tail.split_at_mut(URI_SEPARATOR.len());
        let body_len = self.body().len();
        prefix.copy_from_slice(self.prefix);
        separator.copy_from_slice(URI_SEPARATOR);
        tail[..body_len].copy_from_slice(self.body());
        tail[body_len] = 0;
    }
}

struct Value {
    native: Vec<u8>,
    start: usize,
    owners: usize,
}

impl Value {
    fn packed_len(&self) -> usize {
        self.native.len() + URI_SEPARATOR.len()
    }

    fn uri<'a>(&self, packed: &'a [u8]) -> &'a [u8] {
        &packed[self.start..self.start + self.packed_len() - 1]
    }
}

pub(super) enum Location {
    Shared(usize),
    Insert(usize),
}

pub(super) struct Aggregate {
    values: Arena<Value>,
    order: Vec<usize>,
    packed: Vec<u8>,
    maximum_records: usize,
    maximum_bytes: usize,
}

impl Aggregate {
    pub(super) fn new(maximum_records: usize, maximum_bytes: usize) -> Result<Self, Error> {
        slots::check_limit::<usize>(maximum_records)?;
        slots::check_limit::<u8>(maximum_bytes)?;
        Ok(Self {
            values: Arena::new(maximum_records)?,
            order: Vec::new(),
            packed: Vec::new(),
            maximum_records,
            maximum_bytes,
        })
    }

    pub(super) fn packed(&self) -> &[u8] {
        &self.packed
    }

    pub(super) fn uris(&self) -> impl Iterator<Item = &[u8]> {
        self.order
            .iter()
            .filter_map(|&slot| self.values.get(slot))
            .map(|value| value.uri(&self.packed))
    }

    pub(super) fn views(&self, slot: usize) -> Option<(&[u8], &[u8])> {
        let value = self.values.get(slot)?;
        Some((&value.native, value.uri(&self.packed)))
    }

    pub(super) fn locate(&self, address: NativeUri<'_>) -> Result<Location, Error> {
        let (mut lo, mut hi) = (0, self.order.len());
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let slot = self.order[mid];
            let value = self.values.get(slot).ok_or(Error::Malformed)?;
            match value.uri(&self.packed).iter().cmp(address.uri_bytes()) {
                Ordering::Greater => lo = mid + 1,
                Ordering::Less => hi = mid,
                Ordering::Equal => return Ok(Location::Shared(slot)),
            }
        }
        Ok(Location::Insert(lo))
    }

    pub(super) fn acquire(
        &mut self,
        address: NativeUri<'_>,
        location: Location,
    ) -> Result<usize, Error> {
        let position = match location {
            Location::Shared(slot) => {
                let value = self.values.get_mut(slot).ok_or(Error::Malformed)?;
                value.owners = value.owners.checked_add(1).ok_or(Error::Capacity)?;
                return Ok(slot);
            }
            Location::Insert(position) => position,
        };
        let old_end = self.packed.len();
        let start = match self.order.get(position) {
            Some(&slot) => self.values.get(slot).ok_or(Error::Malformed)?.start,
            None => old_end,
        };
        let len = address.packed_len();
        self.values.reserve(self.maximum_records)?;
        slots::reserve_vec(&mut self.order, self.maximum_records)?;
        slots::reserve_vec_many(&mut self.packed, self.maximum_bytes, len)?;
        let mut native = Vec::new();
        native
            .try_reserve_exact(address.native.len())
            .map_err(|_| Error::Capacity)?;
        native.extend_from_slice(address.native);
        self.packed.resize(old_end + len, 0);
        if start != old_end {
            self.packed.copy_within(start..old_end, start + len);
            for value in self.values.iter_mut() {
                if value.start >= start {
                    value.start += len;
                }
            }
        }
        address.write(&mut self.packed[start..start + len]);
        let slot = self.values.insert(Value {
            native,
            start,
            owners: 1,
        });
        self.order.insert(position, slot);
        Ok(slot)
    }

    /// Drop one original reference. A final reference leaves storage for the next sweep.
    pub(super) fn release(&mut self, slot: usize) -> Option<(usize, bool)> {
        let value = self.values.get_mut(slot)?;
        value.owners -= 1;
        let charge = 2 * value.native.len() + OWNED_URI_OVERHEAD;
        Some((charge, value.owners == 0))
    }

    /// Drop all unowned values and compact the remaining canonical bytes in one pass.
    pub(super) fn sweep(&mut self) {
        let mut used = 0;
        self.order.retain(|&slot| {
            let Some(value) = self.values.get_mut(slot) else {
                return false;
            };
            if value.owners == 0 {
                drop(self.values.remove(slot));
                return false;
            }
            let len = value.packed_len();
            if used != value.start {
                self.packed
                    .copy_within(value.start..value.start + len, used);
                value.start = used;
            }
            used += len;
            true
        });
        self.packed.truncate(used);
        if self.order.is_empty() {
            self.values.release_idle_storage(0);
            slots::release_empty(&mut self.order);
            slots::release_empty(&mut self.packed);
        }
    }
}
