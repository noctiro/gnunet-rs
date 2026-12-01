//! Publication and deletion policy over a checked serialized record set.

use super::{absolute_expiry, contributes_public_expiry, tombstone_floor, visible};
use gnunet_gnsrecord::{RECORD_HEADER_LEN, RecordData, RecordSet, RecordType};
use gnunet_types::Error;

pub(crate) fn has_non_tombstone(records: RecordSet<'_>) -> Result<bool, Error> {
    for item in records.iter() {
        if item?.record_type != RecordType::TOMBSTONE {
            return Ok(true);
        }
    }
    Ok(false)
}

pub(crate) fn public_expiry(
    label: &[u8],
    records: RecordSet<'_>,
    now: u64,
    offsets: &mut [usize],
) -> Result<u64, Error> {
    // A stored authority has already passed consistency checks. Only its
    // lifetime is needed; sort offsets without materializing a reply.
    let bytes = records.record_bytes();
    let mut tail = bytes;
    let mut used = 0;
    let mut floor = 0;
    while !tail.is_empty() {
        let offset = bytes.len() - tail.len();
        let (record, remaining) = RecordData::decode_prefix(tail)?;
        tail = remaining;
        if !visible(record, now) {
            continue;
        }
        floor = tombstone_floor(record, now, floor);
        if contributes_public_expiry(label, record) {
            *offsets.get_mut(used).ok_or(Error::Capacity)? = offset;
            used += 1;
        }
    }
    Ok(expiration_at_offsets(bytes, &mut offsets[..used], now)?.max(floor))
}

pub(crate) fn expiration_at_offsets(
    bytes: &[u8],
    offsets: &mut [usize],
    now: u64,
) -> Result<u64, Error> {
    if offsets.is_empty() {
        return Ok(0);
    }
    offsets.sort_unstable_by(|&left, &right| {
        record_type_key(bytes, left).cmp(record_type_key(bytes, right))
    });
    let mut smallest = u64::MAX;
    let mut current = None;
    let mut greatest = 0;
    for &offset in offsets.iter() {
        let (record, _) = RecordData::decode_prefix(&bytes[offset..])?;
        if let Some(kind) = current
            && kind != record.record_type
        {
            smallest = smallest.min(greatest);
            greatest = 0;
        }
        current = Some(record.record_type);
        greatest = greatest.max(absolute_expiry(record, now));
    }
    Ok(smallest.min(greatest))
}

fn record_type_key(bytes: &[u8], offset: usize) -> &[u8] {
    let header_end = offset + RECORD_HEADER_LEN;
    // The original network-order 32-bit record type terminates the header.
    &bytes[header_end - size_of::<u32>()..header_end]
}
