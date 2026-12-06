//! A private sequence of complete, query-ordered official ciphertext blocks.

use gnunet_namecache::{Cache, InsertOutcome, Limits, OwnedBlock};
use gnunet_types::Error as Fault;
use gnunet_wire::official::AbsoluteTime;
use std::io::{self, Read, Write};

const MAGIC: [u8; 8] = *b"GNCF\x01\0\0\0";
const HEADER_BYTES: usize = MAGIC.len() + size_of::<u32>();

pub(super) fn read(
    source: &mut impl Read,
    bytes: u64,
    limits: Limits,
    now: AbsoluteTime,
) -> io::Result<(Cache, bool)> {
    let mut cache = super::empty(limits)?;
    let max = limits.bytes.saturating_add(
        HEADER_BYTES.saturating_add(limits.entries.saturating_mul(size_of::<u32>())),
    );
    if bytes > max as u64 {
        return Err(io::Error::other(Fault::Capacity));
    }
    let mut magic = [0; MAGIC.len()];
    source.read_exact(&mut magic)?;
    if magic != MAGIC {
        return Err(io::Error::other(Fault::Malformed));
    }
    let count = read_length(source)?;
    if count > limits.entries {
        return Err(io::Error::other(Fault::Capacity));
    }
    let mut retired = false;
    let mut previous = None;
    let mut block_bytes = 0_usize;
    for _ in 0..count {
        let length = read_length(source)?;
        if length > limits.block_bytes {
            return Err(io::Error::other(Fault::TooLarge));
        }
        block_bytes = block_bytes
            .checked_add(length)
            .filter(|&bytes| bytes <= limits.bytes)
            .ok_or_else(|| io::Error::other(Fault::Capacity))?;
        let mut block = Vec::new();
        block.try_reserve_exact(length).map_err(io::Error::other)?;
        block.resize(length, 0);
        source.read_exact(&mut block)?;
        let block = OwnedBlock::decode(block).map_err(io::Error::other)?;
        if previous.is_some_and(|prior| prior >= *block.query()) {
            return Err(io::Error::other(Fault::Malformed));
        }
        previous = Some(*block.query());
        if block.expiration() < now {
            retired = true;
        } else if cache.insert_owned(block).map_err(io::Error::other)? != InsertOutcome::Inserted {
            return Err(io::Error::other(Fault::Conflict));
        }
    }
    if source.read(&mut [0])? != 0 {
        return Err(io::Error::other(Fault::Malformed));
    }
    Ok((cache, retired))
}

pub(super) fn write(output: &mut impl Write, cache: &Cache) -> io::Result<u64> {
    let blocks = cache.retained_blocks();
    output.write_all(&MAGIC)?;
    output.write_all(&length_bytes(blocks.len())?)?;
    let mut bytes = HEADER_BYTES as u64;
    for block in blocks {
        let length = length_bytes(block.len())?;
        output.write_all(&length)?;
        output.write_all(block)?;
        bytes = bytes
            .checked_add((length.len() + block.len()) as u64)
            .ok_or_else(|| io::Error::other(Fault::Overflow))?;
    }
    output.flush()?;
    Ok(bytes)
}

fn read_length(input: &mut impl Read) -> io::Result<usize> {
    let mut length = [0; size_of::<u32>()];
    input.read_exact(&mut length)?;
    usize::try_from(u32::from_be_bytes(length)).map_err(io::Error::other)
}

fn length_bytes(length: usize) -> io::Result<[u8; 4]> {
    u32::try_from(length)
        .map(u32::to_be_bytes)
        .map_err(io::Error::other)
}
