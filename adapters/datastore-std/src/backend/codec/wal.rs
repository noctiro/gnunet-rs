//! Sealed WAL records with compact in-memory transaction data.

use super::{
    CodecError, HEADER_BYTES, IO_BLOCK_BYTES, STORED_BYTES, TRAILER_BYTES, decode_stored,
    encode_stored, get32, get64, hashed_write, put64, read_full, total,
};
use crate::backend::{Limits, Mutation, Stored};
use gnunet_crypto::Hash256State;
use std::io::{Read, Write};

const WAL_MAGIC: [u8; 8] = *b"GDWAL001";
const WAL_FOOTER: [u8; 8] = *b"GDWLEND1";
const TAG_CLEAR: u64 = 0;
const TAG_UPSERT: u64 = 1;
const TAG_DELETE: u64 = 2;
const OP_BYTES: usize = 8 + STORED_BYTES;
const BLOCK_OPS: usize = IO_BLOCK_BYTES / OP_BYTES;
const DIGEST_BYTES: usize = TRAILER_BYTES - WAL_FOOTER.len();
const SMALL_OPS: usize = 2;
const SMALL_BYTES: usize = HEADER_BYTES + SMALL_OPS * OP_BYTES + TRAILER_BYTES;

pub(in crate::backend) const MIN_TRANSACTION_BYTES: u64 =
    (HEADER_BYTES + OP_BYTES + TRAILER_BYTES) as u64;

/// One I/O block and compact operation storage reused throughout replay.
pub(in crate::backend) struct Scratch {
    slots: [[u8; OP_BYTES]; BLOCK_OPS],
    upsert: Option<Stored>,
    deletes: Vec<u64>,
}

impl Default for Scratch {
    fn default() -> Self {
        Self {
            slots: [[0; OP_BYTES]; BLOCK_OPS],
            upsert: None,
            deletes: Vec::new(),
        }
    }
}

pub(in crate::backend) enum TxRead<'scratch> {
    End,
    Torn {
        bytes_read: u64,
    },
    Complete {
        seq: u64,
        hwm: u64,
        /// A clear mixed with another operation or a misplaced upsert cannot
        /// be applied. Recovery checks this only if the record is needed.
        mutation: Option<Mutation<'scratch>>,
        bytes: u64,
    },
}

pub(in crate::backend) fn transaction_size(ops: usize) -> Result<u64, CodecError> {
    let count = u32::try_from(ops).map_err(|_| CodecError::Overflow)?;
    total(u64::from(count), OP_BYTES).ok_or(CodecError::Overflow)
}

/// Seal the original WAL format in bounded blocks. A small transaction fits
/// in a single write. All input validation precedes the first write.
pub(in crate::backend) fn write_tx<W: Write>(
    writer: W,
    seq: u64,
    hwm: u64,
    mutation: Mutation<'_>,
) -> Result<u64, CodecError> {
    let count = mutation.operation_count();
    let bytes = transaction_size(count)?;
    if let Mutation::Batch { upsert, deletes } = mutation {
        if upsert.is_some_and(|row| !row.valid_for(hwm)) {
            return Err(CodecError::InvalidInput);
        }
        let mut last = 0;
        for &uid in deletes {
            if uid <= last || uid > hwm {
                return Err(CodecError::InvalidInput);
            }
            last = uid;
        }
    }

    let mut header = [0; HEADER_BYTES];
    header[..8].copy_from_slice(&WAL_MAGIC);
    put64(&mut header, 8, bytes);
    put64(&mut header, 16, seq);
    put64(&mut header, 24, hwm);
    header[32..36].copy_from_slice(&(count as u32).to_be_bytes());
    if count <= SMALL_OPS {
        write_blocked(writer, &header, mutation, &mut [0; SMALL_BYTES])?;
    } else {
        write_blocked(writer, &header, mutation, &mut [0; IO_BLOCK_BYTES])?;
    }
    Ok(bytes)
}

fn write_blocked<W: Write>(
    writer: W,
    header: &[u8; HEADER_BYTES],
    mutation: Mutation<'_>,
    raw: &mut [u8],
) -> Result<(), CodecError> {
    let mut output = BlockWriter::new(writer, header, raw);
    match mutation {
        Mutation::Clear => output.operation(|slot| put64(slot, 0, TAG_CLEAR))?,
        Mutation::Batch { upsert, deletes } => {
            if let Some(row) = upsert {
                output.operation(|slot| {
                    put64(slot, 0, TAG_UPSERT);
                    slot[8..].copy_from_slice(&encode_stored(row));
                })?;
            }
            for &uid in deletes {
                output.operation(|slot| {
                    put64(slot, 0, TAG_DELETE);
                    put64(slot, 8, uid);
                })?;
            }
        }
    }
    output.finish()
}

struct BlockWriter<'a, W> {
    target: W,
    hash: Hash256State,
    raw: &'a mut [u8],
    used: usize,
}

impl<'a, W: Write> BlockWriter<'a, W> {
    fn new(target: W, header: &[u8; HEADER_BYTES], raw: &'a mut [u8]) -> Self {
        raw[..HEADER_BYTES].copy_from_slice(header);
        Self {
            target,
            hash: Hash256State::new(),
            raw,
            used: HEADER_BYTES,
        }
    }

    fn operation(&mut self, encode: impl FnOnce(&mut [u8])) -> Result<(), CodecError> {
        if self.used + OP_BYTES + TRAILER_BYTES > self.raw.len() {
            hashed_write(&mut self.target, &mut self.hash, &self.raw[..self.used])?;
            self.used = 0;
        }
        let end = self.used + OP_BYTES;
        let slot = &mut self.raw[self.used..end];
        slot.fill(0);
        encode(slot);
        self.used = end;
        Ok(())
    }

    fn finish(mut self) -> Result<(), CodecError> {
        self.hash.update(&self.raw[..self.used]);
        let seal = &mut self.raw[self.used..self.used + TRAILER_BYTES];
        seal[..DIGEST_BYTES].copy_from_slice(&self.hash.finish());
        seal[DIGEST_BYTES..].copy_from_slice(&WAL_FOOTER);
        self.target
            .write_all(&self.raw[..self.used + TRAILER_BYTES])?;
        Ok(())
    }
}

/// Read exactly one WAL record without consuming the next. A short block
/// still validates its complete operation slots before reporting an EOF tail.
pub(in crate::backend) fn read_tx<'scratch, R: Read>(
    mut reader: R,
    limits: Limits,
    scratch: &'scratch mut Scratch,
) -> Result<TxRead<'scratch>, CodecError> {
    let mut consumed = 0_u64;
    let mut header = [0; HEADER_BYTES];
    if !read_full(&mut reader, &mut header, &mut consumed)? {
        return Ok(if consumed == 0 {
            TxRead::End
        } else {
            TxRead::Torn {
                bytes_read: consumed,
            }
        });
    }
    if header[..8] != WAL_MAGIC || get32(&header, 36) != 0 {
        return Err(CodecError::Corrupt);
    }
    let bytes = get64(&header, 8);
    let seq = get64(&header, 16);
    let hwm = get64(&header, 24);
    let count = get32(&header, 32);
    if total(u64::from(count), OP_BYTES) != Some(bytes) {
        return Err(CodecError::Corrupt);
    }
    let count = usize::try_from(count).map_err(|_| CodecError::Limit)?;
    if count > limits.max_transaction_ops || bytes > limits.max_wal_bytes {
        return Err(CodecError::Limit);
    }

    scratch.upsert = None;
    scratch.deletes.clear();
    let mut hash = Hash256State::new();
    hash.update(&header);
    let mut position = 0;
    let mut clear = false;
    let mut fits_mutation = true;
    while position < count {
        let group = &mut scratch.slots[..(count - position).min(BLOCK_OPS)];
        let before = consumed;
        let full = read_full(&mut reader, group.as_flattened_mut(), &mut consumed)?;
        let filled = usize::try_from(consumed - before).map_err(|_| CodecError::Overflow)?;
        for slot in &group[..filled / OP_BYTES] {
            match get64(slot, 0) {
                TAG_CLEAR if slot[8..].iter().all(|byte| *byte == 0) => {
                    clear = true;
                    fits_mutation &= count == 1;
                }
                TAG_UPSERT => {
                    let body = slot[8..].try_into().map_err(|_| CodecError::Corrupt)?;
                    let row = decode_stored(body, hwm)?;
                    if position == 0 {
                        scratch.upsert = Some(row);
                    } else {
                        fits_mutation = false;
                    }
                }
                TAG_DELETE => {
                    let uid = decode_delete(slot, hwm)?;
                    if fits_mutation {
                        scratch
                            .deletes
                            .try_reserve(1)
                            .map_err(|_| CodecError::Limit)?;
                        scratch.deletes.push(uid);
                    }
                }
                _ => return Err(CodecError::Corrupt),
            }
            position += 1;
        }
        if !full {
            return Ok(TxRead::Torn {
                bytes_read: consumed,
            });
        }
        hash.update(group.as_flattened());
    }
    let mut seal = [0; TRAILER_BYTES];
    if !read_full(&mut reader, &mut seal, &mut consumed)? {
        return Ok(TxRead::Torn {
            bytes_read: consumed,
        });
    }
    if seal[..DIGEST_BYTES] != hash.finish()
        || seal[DIGEST_BYTES..] != WAL_FOOTER
        || consumed != bytes
    {
        return Err(CodecError::Corrupt);
    }
    let mutation = fits_mutation.then(|| {
        if clear {
            Mutation::Clear
        } else {
            Mutation::Batch {
                upsert: scratch.upsert.as_ref(),
                deletes: &scratch.deletes,
            }
        }
    });
    Ok(TxRead::Complete {
        seq,
        hwm,
        mutation,
        bytes,
    })
}

fn decode_delete(slot: &[u8; OP_BYTES], hwm: u64) -> Result<u64, CodecError> {
    let uid = get64(slot, 8);
    if uid == 0 || uid > hwm || slot[16..].iter().any(|byte| *byte != 0) {
        return Err(CodecError::Corrupt);
    }
    Ok(uid)
}

#[cfg(test)]
mod tests;
