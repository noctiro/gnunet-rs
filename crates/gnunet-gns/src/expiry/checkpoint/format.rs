//! Private checkpoint ordered by bucket and exact content key.

use super::{Error, Witness};
use crate::expiry::table::{BUCKET_WIDTH, Layout};
use alloc::vec::Vec;
use core::num::{NonZeroU64, NonZeroUsize};

const MAGIC: &[u8; 8] = b"GNSX0002";
const HEADER: usize = 16;
const ROW: usize = 80;

pub(super) fn byte_limit(capacity: usize) -> Result<usize, Error> {
    capacity
        .checked_mul(ROW)
        .and_then(|len| len.checked_add(HEADER))
        .ok_or(Error::Overflow)
}

pub(super) fn encode(slots: &[Option<Witness>]) -> Result<Vec<u8>, Error> {
    let capacity = NonZeroUsize::new(slots.len()).ok_or(Error::InvalidInput)?;
    let encoded_capacity = u64::try_from(capacity.get()).map_err(|_| Error::Overflow)?;
    let count = slots.iter().flatten().count();
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(byte_limit(count)?)
        .map_err(|_| Error::Capacity)?;
    bytes.extend_from_slice(MAGIC);
    bytes.extend_from_slice(&encoded_capacity.to_be_bytes());
    for bucket in Layout::new(capacity).ranges() {
        let bucket = &slots[bucket];
        let mut rows: [Option<&Witness>; BUCKET_WIDTH] =
            core::array::from_fn(|index| bucket.get(index).and_then(Option::as_ref));
        rows.sort_unstable_by(|a, b| a.map(Witness::key).cmp(&b.map(Witness::key)));
        for row in rows.into_iter().flatten() {
            bytes.extend_from_slice(&row.hint.to_be_bytes());
            bytes.extend_from_slice(&row.digest);
            bytes.extend_from_slice(&row.first_expired.get().to_be_bytes());
        }
    }
    Ok(bytes)
}

pub(super) fn decode(slots: &mut [Option<Witness>], body: &[u8]) -> Result<(), Error> {
    let (header, rows) = body.split_at_checked(HEADER).ok_or(Error::Malformed)?;
    let (magic, encoded_capacity) = header.split_first_chunk::<8>().ok_or(Error::Malformed)?;
    let (rows, tail) = rows.as_chunks::<ROW>();
    if magic != MAGIC || !tail.is_empty() {
        return Err(Error::Malformed);
    }
    let capacity = NonZeroUsize::new(slots.len()).ok_or(Error::InvalidInput)?;
    if usize::try_from(number(encoded_capacity)?).ok() != Some(capacity.get()) {
        return Err(Error::Conflict);
    }
    if rows.len() > capacity.get() {
        return Err(Error::Capacity);
    }
    let layout = Layout::new(capacity);
    let mut previous: Option<(usize, usize)> = None;
    for row in rows {
        let (hint, body) = row.split_first_chunk::<8>().ok_or(Error::Malformed)?;
        let (digest, first_expired) = body.split_first_chunk::<64>().ok_or(Error::Malformed)?;
        let witness = Witness {
            hint: u64::from_be_bytes(*hint),
            digest: *digest,
            first_expired: NonZeroU64::new(number(first_expired)?).ok_or(Error::Malformed)?,
        };
        let bucket = layout.bucket(witness.hint)?;
        let index = match previous {
            Some((start, _)) if start > bucket.start => return Err(Error::Malformed),
            Some((start, last)) if start == bucket.start => {
                if last + 1 >= bucket.end
                    || slots[last]
                        .as_ref()
                        .is_none_or(|prev| prev.key() >= witness.key())
                {
                    return Err(Error::Malformed);
                }
                last + 1
            }
            _ => bucket.start,
        };
        slots[index] = Some(witness);
        previous = Some((bucket.start, index));
    }
    Ok(())
}

fn number(bytes: &[u8]) -> Result<u64, Error> {
    Ok(u64::from_be_bytes(
        bytes.try_into().map_err(|_| Error::Malformed)?,
    ))
}
