//! Bounded recovery into the decoder's final buffers.

use super::{CHUNK_BYTES, Failure, ReadbackDigest, failure, os, require_end};
use gnunet_types::Error;
use sha2::{Digest, Sha512};
use std::{
    fmt,
    fs::File,
    io::{self, Read, Take},
    num::NonZeroU64,
};
use zeroize::Zeroizing;

/// Provisional bytes of the original snapshot body during readback.
pub struct RecoveryBody<'file> {
    file: Take<&'file mut File>,
    generation: NonZeroU64,
    checksum: Sha512,
    digest: &'file mut ReadbackDigest,
    buffer: Zeroizing<[u8; CHUNK_BYTES]>,
    next: usize,
    filled: usize,
}

impl<'file> RecoveryBody<'file> {
    pub(super) fn new(
        file: &'file mut File,
        prefix: &[u8],
        len: usize,
        generation: NonZeroU64,
        digest: &'file mut ReadbackDigest,
    ) -> Self {
        let mut checksum = Sha512::new();
        checksum.update(prefix);
        Self {
            file: file.take(len as u64),
            generation,
            checksum,
            digest,
            buffer: Zeroizing::new([0; CHUNK_BYTES]),
            next: 0,
            filled: 0,
        }
    }

    /// Provisional generation read from the original snapshot header.
    #[must_use]
    pub const fn generation(&self) -> NonZeroU64 {
        self.generation
    }

    /// Declared body bytes still available to the decoder.
    #[must_use]
    pub fn remaining(&self) -> usize {
        self.file.limit() as usize + (self.filled - self.next)
    }

    /// Read exactly one field or payload without crossing the body boundary.
    ///
    /// # Errors
    /// Returns a snapshot failure on an oversized request or an I/O error.
    pub fn read_exact(&mut self, mut out: &mut [u8]) -> Result<(), Failure> {
        if out.len() > self.remaining() {
            return Err(failure("decode-length", Error::Storage, None));
        }
        while !out.is_empty() {
            if self.next == self.filled {
                if out.len() >= self.buffer.len() {
                    read_hashed(&mut self.file, &mut self.checksum, self.digest, out)?;
                    break;
                }
                self.fill()?;
            }
            let n = out.len().min(self.filled - self.next);
            out[..n].copy_from_slice(&self.buffer[self.next..self.next + n]);
            self.next += n;
            out = &mut out[n..];
        }
        Ok(())
    }

    pub(super) fn finish(mut self) -> Result<[u8; 64], Failure> {
        while self.file.limit() != 0 {
            self.fill()?;
        }
        require_end(self.file.get_mut())?;
        Ok(self.checksum.finalize().into())
    }

    fn fill(&mut self) -> Result<(), Failure> {
        let n = self.buffer.len().min(self.file.limit() as usize);
        let bytes = &mut self.buffer[..n];
        read_hashed(&mut self.file, &mut self.checksum, self.digest, bytes)?;
        self.next = 0;
        self.filled = n;
        Ok(())
    }
}

fn read_hashed(
    reader: &mut impl Read,
    checksum: &mut Sha512,
    digest: &mut ReadbackDigest,
    mut out: &mut [u8],
) -> Result<(), Failure> {
    while !out.is_empty() {
        match reader.read(out) {
            Ok(0) => return Err(os("readback-body", io::ErrorKind::UnexpectedEof.into())),
            Ok(n) => {
                checksum.update(&out[..n]);
                digest.update(&out[..n]);
                out = &mut out[n..];
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(os("readback-body", error)),
        }
    }
    Ok(())
}

impl fmt::Debug for RecoveryBody<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RecoveryBody")
            .field("generation", &self.generation())
            .field("remaining", &self.remaining())
            .finish_non_exhaustive()
    }
}
