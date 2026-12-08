//! Capture a private snapshot during a sequential read or write.

use super::{FileInfo, PrivateFileSnapshot};
use std::io::{self, Read, Write};

/// Records bytes already read or written for a private file snapshot.
/// Tracks the extent on all hosts. FreeBSD hashes the same buffers in place.
pub struct SnapshotStream<Io> {
    io: Io,
    bytes: u64,
    #[cfg(target_os = "freebsd")]
    digest: sha2::Sha256,
}

impl<Io> SnapshotStream<Io> {
    /// Wrap a sequential reader or writer at the beginning of the file.
    pub fn new(io: Io) -> Self {
        Self {
            io,
            bytes: 0,
            #[cfg(target_os = "freebsd")]
            digest: sha2::Sha256::default(),
        }
    }

    /// Release the I/O object once the complete read or flushed write succeeds.
    pub fn finish(self) -> SnapshotContents {
        SnapshotContents {
            bytes: self.bytes,
            #[cfg(target_os = "freebsd")]
            sha256: sha2::Digest::finalize(self.digest).into(),
        }
    }
}

/// The extent and native readback state of a finished stream.
pub struct SnapshotContents {
    bytes: u64,
    #[cfg(target_os = "freebsd")]
    sha256: [u8; 32],
}

impl SnapshotContents {
    /// Total bytes transferred.
    #[must_use]
    pub const fn bytes(&self) -> u64 {
        self.bytes
    }

    /// Bind the digest of a complete file to its original private-file observation.
    pub fn private_snapshot(self, info: FileInfo) -> io::Result<PrivateFileSnapshot> {
        if self.bytes != info.bytes {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "private file snapshot extent differs from the transferred bytes",
            ));
        }
        #[cfg(target_os = "freebsd")]
        let digest = Some(self.sha256);
        #[cfg(not(target_os = "freebsd"))]
        let digest = None;
        Ok(PrivateFileSnapshot {
            snapshot: super::Snapshot::new(info, digest),
        })
    }
}

impl<Io: Read> Read for SnapshotStream<Io> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let count = self.io.read(bytes)?;
        self.bytes = self
            .bytes
            .checked_add(count as u64)
            .ok_or(io::ErrorKind::FileTooLarge)?;
        #[cfg(target_os = "freebsd")]
        sha2::Digest::update(&mut self.digest, &bytes[..count]);
        Ok(count)
    }
}

impl<Io: Write> Write for SnapshotStream<Io> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let count = self.io.write(bytes)?;
        self.bytes = self
            .bytes
            .checked_add(count as u64)
            .ok_or(io::ErrorKind::FileTooLarge)?;
        #[cfg(target_os = "freebsd")]
        sha2::Digest::update(&mut self.digest, &bytes[..count]);
        Ok(count)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.io.flush()
    }
}
