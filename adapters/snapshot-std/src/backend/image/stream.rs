//! Bounded zeroizing buffers for encoders emitting many small slices.

use super::{Body, CHUNK_BYTES, ReadbackDigest};
use gnunet_crypto::Hash512State;
use std::{
    fs::File,
    io::{self, Read, Write},
};
use zeroize::Zeroizing;

const WRITE_BATCH_BYTES: usize = 64 * 1024;

pub(super) fn encode(file: &mut File, prefix: &[u8], body: &Body) -> io::Result<[u8; 64]> {
    if body.len() >= 2 * WRITE_BATCH_BYTES {
        encode_buffered::<WRITE_BATCH_BYTES>(file, prefix, body)
    } else {
        encode_buffered::<CHUNK_BYTES>(file, prefix, body)
    }
}

// Keep the larger scratch frame out of small commits and contiguous writes.
#[inline(never)]
fn encode_buffered<const N: usize>(
    file: &mut File,
    prefix: &[u8],
    body: &Body,
) -> io::Result<[u8; 64]> {
    let mut buffer = Zeroizing::new([0; N]);
    let mut checksum = Hash512State::new();
    checksum.update(prefix);
    let mut encoder = Encode {
        file,
        checksum,
        buffer: &mut buffer[..],
        used: 0,
        remaining: body.len(),
    };
    body.write(&mut encoder)?;
    encoder.finish()
}

struct Encode<'a> {
    file: &'a mut File,
    checksum: Hash512State,
    buffer: &'a mut [u8],
    used: usize,
    remaining: usize,
}

impl Encode<'_> {
    fn finish(mut self) -> io::Result<[u8; 64]> {
        if self.remaining != 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "encoder produced less than the declared snapshot length",
            ));
        }
        self.flush()?;
        Ok(self.checksum.finish())
    }

    fn flush_buffer(&mut self) -> io::Result<()> {
        if self.used != 0 {
            write_hashed(self.file, &mut self.checksum, &self.buffer[..self.used])?;
            self.used = 0;
        }
        Ok(())
    }
}

fn write_hashed(file: &mut File, checksum: &mut Hash512State, bytes: &[u8]) -> io::Result<()> {
    file.write_all(bytes)?;
    checksum.update(bytes);
    Ok(())
}

impl Write for Encode<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let remaining = self.remaining.checked_sub(bytes.len()).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "encoder exceeded the declared snapshot length",
            )
        })?;
        let mut tail = bytes;
        if self.used != 0 {
            let n = (self.buffer.len() - self.used).min(tail.len());
            let end = self.used + n;
            self.buffer[self.used..end].copy_from_slice(&tail[..n]);
            self.used = end;
            tail = &tail[n..];
            if self.used == self.buffer.len() {
                self.flush_buffer()?;
            }
        }
        if tail.len() >= self.buffer.len() {
            write_hashed(self.file, &mut self.checksum, tail)?;
        } else if !tail.is_empty() {
            self.buffer[..tail.len()].copy_from_slice(tail);
            self.used = tail.len();
        }
        self.remaining = remaining;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_buffer()?;
        self.file.flush()
    }
}

pub(super) struct Readback<'a> {
    file: &'a mut File,
    digest: &'a mut ReadbackDigest,
    buffer: Zeroizing<[u8; CHUNK_BYTES]>,
    next: usize,
    filled: usize,
    remaining: usize,
    mismatch: bool,
}

impl<'a> Readback<'a> {
    pub(super) fn new(file: &'a mut File, len: usize, digest: &'a mut ReadbackDigest) -> Self {
        Self {
            file,
            digest,
            buffer: Zeroizing::new([0; CHUNK_BYTES]),
            next: 0,
            filled: 0,
            remaining: len,
            mismatch: false,
        }
    }

    pub(super) const fn mismatch(&self) -> bool {
        self.mismatch
    }

    pub(super) fn complete(mut self) -> io::Result<bool> {
        Ok(self.remaining == 0 && self.file.read(&mut self.buffer[..1])? == 0)
    }

    fn refuse(&mut self) -> io::Error {
        self.mismatch = true;
        io::Error::new(io::ErrorKind::InvalidData, "snapshot readback mismatch")
    }
}

impl Write for Readback<'_> {
    fn write(&mut self, mut bytes: &[u8]) -> io::Result<usize> {
        let len = bytes.len();
        if len > self.remaining {
            return Err(self.refuse());
        }
        while !bytes.is_empty() {
            if self.next == self.filled {
                self.filled = self.remaining.min(self.buffer.len());
                self.file.read_exact(&mut self.buffer[..self.filled])?;
                self.digest.update(&self.buffer[..self.filled]);
                self.next = 0;
            }
            let n = (self.filled - self.next).min(bytes.len());
            if self.buffer[self.next..self.next + n] != bytes[..n] {
                return Err(self.refuse());
            }
            self.next += n;
            self.remaining -= n;
            bytes = &bytes[n..];
        }
        Ok(len)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
