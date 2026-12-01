//! Versioned metadata-only checkpoint and atomic WAL transaction encoding.
//!
//! These are private disk records, never GNUnet IPC frames. Values live outside
//! these records. SHA-256 covers the exact header and every fixed-width row/op;
//! a digest and distinct final footer seal each record. Only an incomplete last
//! WAL record is recoverable as Torn. A complete bad record is corruption.
use super::{Limits, Stored, rows::Rows};
use gnunet_crypto::Hash256State;
use gnunet_datastore::backend::{Meta, Usage};
use gnunet_wire::official::AbsoluteTime;
use std::{
    fmt,
    io::{self, Read, Write},
};

#[cfg(test)]
mod tests;
mod wal;

pub(super) use wal::{
    MIN_TRANSACTION_BYTES, Scratch as WalScratch, TxRead, read_tx, transaction_size, write_tx,
};

/// Fixed metadata row width. No value bytes or host-layout padding are stored.
pub const STORED_BYTES: usize = 136;
/// Header width common to checkpoints and WAL transactions.
pub const HEADER_BYTES: usize = 40;
/// Digest plus final record footer width.
pub const TRAILER_BYTES: usize = 40;

const SNAP_MAGIC: [u8; 8] = *b"GDSNP001";
const SNAP_FOOTER: [u8; 8] = *b"GDSNEND1";
const IO_BLOCK_BYTES: usize = 8 * 1024;
const SNAPSHOT_BATCH_ROWS: usize = IO_BLOCK_BYTES / STORED_BYTES;

/// Disk codec failure, kept separate from the host's commit/recovery policy.
#[derive(Debug)]
pub(super) enum CodecError {
    /// Actual filesystem or reader/writer error. A write may already be partial.
    Io(io::Error),
    /// Complete invalid disk framing, metadata, checksum or footer.
    Corrupt,
    /// Caller-supplied metadata or high-water mark is inconsistent.
    InvalidInput,
    /// The explicit record/operation/byte limit or allocation capacity was hit.
    Limit,
    /// Caller-supplied count, length or usage cannot be represented.
    Overflow,
}
impl fmt::Display for CodecError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => error.fmt(f),
            Self::Corrupt => f.write_str("corrupt datastore disk record"),
            Self::InvalidInput => f.write_str("invalid datastore disk metadata"),
            Self::Limit => f.write_str("datastore disk record limit exceeded"),
            Self::Overflow => f.write_str("datastore disk record size overflow"),
        }
    }
}
impl std::error::Error for CodecError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io(error) => Some(error),
            _ => None,
        }
    }
}
impl From<io::Error> for CodecError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// One exact, sealed checkpoint. The rows are ordered by unique, nonzero UID;
/// usage is checked against the complete image before ownership can transfer.
pub(super) struct Snapshot {
    sequence: u64,
    highwater: u64,
    rows: Rows,
    usage: Usage,
}
impl Snapshot {
    pub(super) fn into_parts(self) -> (u64, u64, Rows, Usage) {
        (self.sequence, self.highwater, self.rows, self.usage)
    }
}

/// Write one complete checkpoint in bounded groups of encoded rows.
/// All metadata and arithmetic are validated before the first output byte.
/// The caller owns atomic rename, synchronization and uncertain-I/O handling.
pub(super) fn write_snapshot<'rows, W: Write>(
    mut writer: W,
    rows: impl IntoIterator<Item = &'rows Stored> + Clone,
    seq: u64,
    hwm: u64,
) -> Result<u64, CodecError> {
    let mut count = 0_u64;
    let mut value_bytes = 0_u64;
    let mut last_uid = 0;
    for row in rows.clone() {
        if !row.valid_for(hwm) || row.meta.uid <= last_uid {
            return Err(CodecError::InvalidInput);
        }
        last_uid = row.meta.uid;
        count = count.checked_add(1).ok_or(CodecError::Overflow)?;
        value_bytes = value_bytes
            .checked_add(row.len)
            .ok_or(CodecError::Overflow)?;
    }
    let bytes = total(count, STORED_BYTES).ok_or(CodecError::Overflow)?;
    let mut header = [0; HEADER_BYTES];
    header[..8].copy_from_slice(&SNAP_MAGIC);
    put64(&mut header, 8, seq);
    put64(&mut header, 16, hwm);
    put64(&mut header, 24, count);
    put64(&mut header, 32, value_bytes);
    let mut hash = Hash256State::new();
    hashed_write(&mut writer, &mut hash, &header)?;
    let mut raw = [[0; STORED_BYTES]; SNAPSHOT_BATCH_ROWS];
    let mut filled = 0;
    for row in rows {
        raw[filled] = encode_stored(row);
        filled += 1;
        if filled == raw.len() {
            hashed_write(&mut writer, &mut hash, raw.as_flattened())?;
            filled = 0;
        }
    }
    if filled != 0 {
        hashed_write(&mut writer, &mut hash, raw[..filled].as_flattened())?;
    }
    writer.write_all(&hash.finish())?;
    writer.write_all(&SNAP_FOOTER)?;
    Ok(bytes)
}

/// Read one exact checkpoint. Count and checked width bound the metadata
/// allocation. A partial image or any trailing byte is corruption. Cross-file
/// sequence monotonicity belongs to recovery.
pub(super) fn read_snapshot<R: Read>(
    mut reader: R,
    limits: Limits,
) -> Result<Snapshot, CodecError> {
    let mut consumed = 0_u64;
    let mut header = [0; HEADER_BYTES];
    if !read_full(&mut reader, &mut header, &mut consumed)? {
        return Err(CodecError::Corrupt);
    }
    if header[..8] != SNAP_MAGIC {
        return Err(CodecError::Corrupt);
    }
    let sequence = get64(&header, 8);
    let highwater = get64(&header, 16);
    let entries = get64(&header, 24);
    let expected_values = get64(&header, 32);
    let bytes = total(entries, STORED_BYTES).ok_or(CodecError::Corrupt)?;
    let count = usize::try_from(entries).map_err(|_| CodecError::Limit)?;
    if count > limits.max_records {
        return Err(CodecError::Limit);
    }
    let mut rows = Rows::default();
    let mut hash = Hash256State::new();
    hash.update(&header);
    let mut value_bytes = 0_u64;
    let mut last_uid = 0;
    let mut raw = [[0; STORED_BYTES]; SNAPSHOT_BATCH_ROWS];
    while rows.len() < count {
        let group = &mut raw[..(count - rows.len()).min(SNAPSHOT_BATCH_ROWS)];
        let encoded = group.as_flattened_mut();
        if !read_full(&mut reader, encoded, &mut consumed)? {
            return Err(CodecError::Corrupt);
        }
        hash.update(encoded);
        for slot in group {
            let row = decode_stored(slot, highwater)?;
            if row.meta.uid <= last_uid {
                return Err(CodecError::Corrupt);
            }
            last_uid = row.meta.uid;
            value_bytes = value_bytes
                .checked_add(row.len)
                .ok_or(CodecError::Corrupt)?;
            rows.prepare_append(row)
                .map_err(|_| CodecError::Limit)?
                .publish();
        }
    }
    let mut digest = [0; 32];
    let mut footer = [0; 8];
    if !read_full(&mut reader, &mut digest, &mut consumed)?
        || !read_full(&mut reader, &mut footer, &mut consumed)?
    {
        return Err(CodecError::Corrupt);
    }
    if digest != hash.finish()
        || footer != SNAP_FOOTER
        || value_bytes != expected_values
        || consumed != bytes
    {
        return Err(CodecError::Corrupt);
    }
    let mut trailing = [0; 1];
    if read_full(&mut reader, &mut trailing, &mut consumed)? {
        return Err(CodecError::Corrupt);
    }
    Ok(Snapshot {
        sequence,
        highwater,
        rows,
        usage: Usage {
            entries,
            value_bytes,
        },
    })
}

fn encode_stored(row: &Stored) -> [u8; STORED_BYTES] {
    let mut raw = [0; STORED_BYTES];
    put64(&mut raw, 0, row.meta.uid);
    raw[8..72].copy_from_slice(&row.meta.key);
    put32(&mut raw, 72, row.meta.kind);
    put32(&mut raw, 76, row.meta.priority);
    put32(&mut raw, 80, row.meta.anonymity);
    put32(&mut raw, 84, row.meta.replication);
    put64(&mut raw, 88, row.meta.expiration.as_micros());
    put64(&mut raw, 96, row.len);
    raw[104..136].copy_from_slice(&row.digest);
    raw
}
fn decode_stored(raw: &[u8; STORED_BYTES], hwm: u64) -> Result<Stored, CodecError> {
    let mut key = [0; 64];
    let mut digest = [0; 32];
    key.copy_from_slice(&raw[8..72]);
    digest.copy_from_slice(&raw[104..136]);
    let row = Stored {
        meta: Meta {
            uid: get64(raw, 0),
            key,
            kind: get32(raw, 72),
            priority: get32(raw, 76),
            anonymity: get32(raw, 80),
            replication: get32(raw, 84),
            expiration: AbsoluteTime::from_micros(get64(raw, 88)),
        },
        len: get64(raw, 96),
        digest,
    };
    if !row.valid_for(hwm) {
        return Err(CodecError::Corrupt);
    }
    Ok(row)
}
fn total(count: u64, row_bytes: usize) -> Option<u64> {
    count
        .checked_mul(row_bytes as u64)?
        .checked_add((HEADER_BYTES + TRAILER_BYTES) as u64)
}
fn put32(raw: &mut [u8], offset: usize, value: u32) {
    raw[offset..offset + 4].copy_from_slice(&value.to_be_bytes());
}
fn put64(raw: &mut [u8], offset: usize, value: u64) {
    raw[offset..offset + 8].copy_from_slice(&value.to_be_bytes());
}
fn get32(raw: &[u8], offset: usize) -> u32 {
    u32::from_be_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
    ])
}
fn get64(raw: &[u8], offset: usize) -> u64 {
    u64::from_be_bytes([
        raw[offset],
        raw[offset + 1],
        raw[offset + 2],
        raw[offset + 3],
        raw[offset + 4],
        raw[offset + 5],
        raw[offset + 6],
        raw[offset + 7],
    ])
}
fn hashed_write<W: Write>(
    writer: &mut W,
    hash: &mut Hash256State,
    raw: &[u8],
) -> Result<(), CodecError> {
    writer.write_all(raw)?;
    hash.update(raw);
    Ok(())
}
/// Read a fixed region, recording every consumed byte. False means actual EOF;
/// non-EOF reader errors remain Io instead of being treated as crash truncation.
fn read_full<R: Read>(
    reader: &mut R,
    raw: &mut [u8],
    consumed: &mut u64,
) -> Result<bool, CodecError> {
    let mut offset = 0;
    while offset < raw.len() {
        match reader.read(&mut raw[offset..]) {
            Ok(0) => return Ok(false),
            Ok(n) => {
                if n > raw.len() - offset {
                    return Err(CodecError::Corrupt);
                }
                offset += n;
                *consumed = consumed.checked_add(n as u64).ok_or(CodecError::Overflow)?;
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(error) => return Err(CodecError::Io(error)),
        }
    }
    Ok(true)
}
