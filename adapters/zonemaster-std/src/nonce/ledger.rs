//! The nonce ledger's private, sorted fixed-row image.
use super::{ExpirationRequest, Expirations, Failure, Fault};
use gnunet_snapshot_host::backend::Limits;
use std::{mem::size_of, num::NonZeroU32};
use zeroize::Zeroizing;

const MAGIC: &[u8; 8] = b"GNSNON01";
const HEADER_BYTES: usize = MAGIC.len() + size_of::<u32>();
const KEY_BYTES: usize = 64;
const VALUE_BYTES: usize = size_of::<u64>();
const ROW_BYTES: usize = KEY_BYTES + VALUE_BYTES;

#[derive(Clone, Copy, Debug)]
pub(super) struct Capacity(NonZeroU32);

impl Capacity {
    pub(super) fn new(keys: usize) -> Result<Self, Fault> {
        let bytes = keys
            .checked_mul(ROW_BYTES)
            .and_then(|width| width.checked_add(HEADER_BYTES))
            .ok_or(Fault::Overflow)?;
        if bytes > Limits::MAX_BODY_BYTES {
            return Err(Fault::InvalidInput);
        }
        let keys = u32::try_from(keys).map_err(|_| Fault::InvalidInput)?;
        Ok(Self(NonZeroU32::new(keys).ok_or(Fault::InvalidInput)?))
    }

    pub(super) const fn store_limits(self) -> Limits {
        Limits {
            body_bytes: HEADER_BYTES + self.0.get() as usize * ROW_BYTES,
        }
    }
}

pub(super) struct Prepared {
    pub(super) body: Zeroizing<Vec<u8>>,
    pub(super) expirations: Expirations,
}

impl Prepared {
    pub(super) fn initial(request: &ExpirationRequest) -> Result<Self, Failure> {
        let expirations = request
            .after(None)
            .map_err(|error| Failure::state("assignment", error))?;
        let mut body = Zeroizing::new(Vec::new());
        body.try_reserve_exact(HEADER_BYTES + ROW_BYTES)
            .map_err(|_| Failure::state("first-body-allocation", Fault::Capacity))?;
        body.extend_from_slice(MAGIC);
        body.extend_from_slice(&1u32.to_be_bytes());
        body.extend_from_slice(request.storage_key());
        body.extend_from_slice(&expirations.maximum().to_be_bytes());
        Ok(Self { body, expirations })
    }
}

pub(super) struct Image {
    body: Zeroizing<Vec<u8>>,
    capacity: Capacity,
}

impl Image {
    pub(super) fn recover(body: Zeroizing<Vec<u8>>, capacity: Capacity) -> Result<Self, Fault> {
        let (header, records) = body
            .split_first_chunk::<HEADER_BYTES>()
            .ok_or(Fault::Storage)?;
        let (rows, tail) = records.as_chunks::<ROW_BYTES>();
        let raw_count = header[MAGIC.len()..]
            .try_into()
            .map_err(|_| Fault::Storage)?;
        let count = u32::from_be_bytes(raw_count);
        if &header[..MAGIC.len()] != MAGIC
            || count == 0
            || count > capacity.0.get()
            || count as usize != rows.len()
            || !tail.is_empty()
            || !rows.is_sorted_by(|left, right| left[..KEY_BYTES] < right[..KEY_BYTES])
        {
            return Err(Fault::Storage);
        }
        Ok(Self { body, capacity })
    }

    pub(super) fn assign(mut self, request: &ExpirationRequest) -> Result<Prepared, Failure> {
        let key = request.storage_key();
        let (rows, _) = self.body[HEADER_BYTES..].as_chunks::<ROW_BYTES>();
        let count = rows.len();
        let (index, previous) = match rows.binary_search_by(|row| row[..KEY_BYTES].cmp(key)) {
            Ok(index) => {
                let mut value = [0; VALUE_BYTES];
                value.copy_from_slice(&rows[index][KEY_BYTES..]);
                (index, Some(u64::from_be_bytes(value)))
            }
            Err(index) => (index, None),
        };
        let expirations = request
            .after(previous)
            .map_err(|error| Failure::state("assignment-exhausted", error))?;
        let offset = HEADER_BYTES + index * ROW_BYTES;
        if previous.is_none() {
            if count == self.capacity.0.get() as usize {
                return Err(Failure::state("lifetime-key-history-full", Fault::Capacity));
            }
            let next = u32::try_from(count + 1)
                .map_err(|_| Failure::state("body-count", Fault::Capacity))?;
            self.body
                .try_reserve_exact(ROW_BYTES)
                .map_err(|_| Failure::state("body-growth", Fault::Capacity))?;
            let old = self.body.len();
            self.body.resize(old + ROW_BYTES, 0);
            self.body.copy_within(offset..old, offset + ROW_BYTES);
            self.body[offset..offset + KEY_BYTES].copy_from_slice(key);
            self.body[MAGIC.len()..HEADER_BYTES].copy_from_slice(&next.to_be_bytes());
        }
        self.body[offset + KEY_BYTES..offset + ROW_BYTES]
            .copy_from_slice(&expirations.maximum().to_be_bytes());
        Ok(Prepared {
            body: self.body,
            expirations,
        })
    }
}
