//! Checksummed WAL transactions under the original native writer fence.
use super::{
    Failure, Limits,
    catalog::{Catalog, Recovery, Stored},
    files::Files,
    native, protocol,
};
use gnunet_types::Error;
use gnunet_wire::official::peerstore::RECORD_PREFIX;
use sha2::{Digest, Sha512};
use std::{
    io::{self, IoSlice, Seek, SeekFrom, Write},
    path::Path,
};

mod replay;
#[cfg(test)]
mod tests;

const HEADER: usize = 80;
const ENTRY: usize = 16;
const DIGEST: usize = 64;
const MAGIC: &[u8; 8] = b"GPSW1\0\0\0";
const MAX_BODY: usize = u16::MAX as usize;

#[derive(Clone, Copy, Eq, PartialEq)]
#[repr(u8)]
enum Kind {
    Store = 1,
    Expire = 2,
    Snapshot = 3,
}

impl Kind {
    fn decode(byte: u8) -> Option<Self> {
        match byte {
            1 => Some(Self::Store),
            2 => Some(Self::Expire),
            3 => Some(Self::Snapshot),
            _ => None,
        }
    }
}

pub(super) struct Journal {
    files: Files,
    last: u64,
    bytes: u64,
    maximum: u64,
    checkpoint_bytes: u64,
    poisoned: bool,
    failure: Option<Failure>,
    recovered_tail: u64,
}

fn write(file: &mut std::fs::File, bytes: &[u8]) -> io::Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        let count = file.write(&bytes[offset..])?;
        if count == 0 {
            return Err(io::ErrorKind::WriteZero.into());
        }
        offset += count;
    }
    Ok(())
}

fn header(last: u64) -> [u8; HEADER] {
    let mut b = [0; HEADER];
    b[..8].copy_from_slice(MAGIC);
    b[8..16].copy_from_slice(&last.to_be_bytes());
    let sum = Sha512::digest(&b[..16]);
    b[16..].copy_from_slice(&sum);
    b
}

fn entry(kind: Kind, sequence: u64, len: usize) -> Result<[u8; ENTRY], Error> {
    let mut b = [0; ENTRY];
    b[..4].copy_from_slice(
        &u32::try_from(len)
            .map_err(|_| Error::TooLarge)?
            .to_be_bytes(),
    );
    b[4..12].copy_from_slice(&sequence.to_be_bytes());
    b[12] = kind as u8;
    Ok(b)
}

fn checksum<const N: usize>(pieces: [&[u8]; N]) -> [u8; DIGEST] {
    let mut h = Sha512::new();
    for piece in pieces {
        h.update(piece);
    }
    h.finalize().into()
}

/// The on-disk transaction, with no staging buffer for a segmented record.
struct Transaction<'a> {
    prefix: [u8; ENTRY],
    body: [&'a [u8]; 2],
    sequence: u64,
    bytes: u64,
}

impl<'a> Transaction<'a> {
    fn new(kind: Kind, sequence: u64, body: [&'a [u8]; 2]) -> Result<Self, Error> {
        let length = body[0]
            .len()
            .checked_add(body[1].len())
            .filter(|&length| length <= MAX_BODY)
            .ok_or(Error::TooLarge)?;
        Ok(Self {
            prefix: entry(kind, sequence, length)?,
            body,
            sequence,
            bytes: (ENTRY + DIGEST + length) as u64,
        })
    }

    fn write(&self, writer: &mut impl Write) -> io::Result<()> {
        let [first, second] = self.body;
        let sum = checksum([&self.prefix, first, second]);
        let mut slices = [
            IoSlice::new(&self.prefix),
            IoSlice::new(first),
            IoSlice::new(second),
            IoSlice::new(&sum),
        ];
        let mut remaining = &mut slices[..];
        while !remaining.is_empty() {
            let written = writer.write_vectored(remaining)?;
            if written == 0 {
                return Err(io::ErrorKind::WriteZero.into());
            }
            IoSlice::advance_slices(&mut remaining, written);
        }
        Ok(())
    }
}

impl Journal {
    pub(super) fn open(directory: &Path, limits: Limits) -> Result<(Self, Catalog), Failure> {
        if limits.records == 0
            || limits.live_bytes < RECORD_PREFIX
            || limits.checkpoint_bytes == 0
            || limits.checkpoint_bytes > limits.wal_bytes
        {
            return Err(protocol("limits", Error::InvalidInput));
        }
        let minimum = (limits.live_bytes as u64)
            .checked_add(
                (limits.records as u64)
                    .checked_mul((ENTRY + DIGEST) as u64)
                    .ok_or_else(|| protocol("limits", Error::Overflow))?,
            )
            .and_then(|n| n.checked_add((HEADER + MAX_BODY + ENTRY + DIGEST) as u64))
            .ok_or_else(|| protocol("limits", Error::Overflow))?;
        if minimum > limits.wal_bytes {
            return Err(protocol("wal-capacity", Error::InvalidInput));
        }
        let mut files = Files::open(directory)?;
        let length = files
            .file
            .metadata()
            .map_err(|e| native("wal-size", e))?
            .len();
        if length > limits.wal_bytes {
            return Err(protocol("wal-bound", Error::Capacity));
        }
        if length == 0 {
            write(&mut files.file, &header(0))
                .and_then(|()| files.file.sync_all())
                .and_then(|()| files.sync_directory())
                .map_err(|e| native("initialize-sync", e))?;
        }
        let mut journal = Self {
            files,
            last: 0,
            bytes: 0,
            maximum: limits.wal_bytes,
            checkpoint_bytes: limits.checkpoint_bytes,
            poisoned: false,
            failure: None,
            recovered_tail: 0,
        };
        journal
            .files
            .verify()
            .map_err(|e| native("open-authority", e))?;
        let catalog = journal.replay(limits)?;
        Ok((journal, catalog))
    }

    pub(super) fn directory_sync(&self) -> gnunet_native::DirectorySync {
        self.files.directory_sync
    }

    pub(super) const fn sequence(&self) -> u64 {
        self.last
    }

    pub(super) fn next_sequence(&self) -> Result<u64, Error> {
        self.last.checked_add(1).ok_or(Error::Overflow)
    }

    pub(super) const fn recovered_tail(&self) -> u64 {
        self.recovered_tail
    }

    pub(super) fn failure(&self) -> Option<&Failure> {
        self.failure.as_ref()
    }

    pub(super) fn take_failure(&mut self) -> Option<Failure> {
        self.failure.take()
    }

    pub(super) const fn poisoned(&self) -> bool {
        self.poisoned
    }

    pub(super) fn ready(&self) -> Result<(), Error> {
        if self.poisoned {
            Err(Error::OutcomeUnknown)
        } else {
            Ok(())
        }
    }

    fn fail(&mut self, stage: &'static str, error: io::Error) -> Error {
        self.poisoned = true;
        if self.failure.is_none() {
            self.failure = Some(Failure {
                stage,
                classification: Error::OutcomeUnknown,
                io: Some(error),
                cleanup: None,
            });
        }
        Error::OutcomeUnknown
    }

    pub(super) fn verify_bootstrap(&mut self) -> Result<(), Error> {
        self.files
            .verify()
            .map_err(|error| self.fail("bootstrap-authority", error))
    }

    fn replay(&mut self, limits: Limits) -> Result<Catalog, Failure> {
        self.files
            .file
            .seek(SeekFrom::Start(0))
            .map_err(|e| native("replay-seek", e))?;
        let size = self
            .files
            .file
            .metadata()
            .map_err(|e| native("replay-size", e))?
            .len();
        let mut recovery = Recovery::new(limits.records, limits.live_bytes);
        let replay = replay::read(&mut self.files.file, &mut recovery, size)?;
        let catalog = recovery
            .finish()
            .map_err(|e| protocol("replay-selector-index", e))?;
        let offset = replay.end;
        if offset < size {
            self.files
                .file
                .set_len(offset)
                .and_then(|()| self.files.file.sync_all())
                .map_err(|e| native("torn-tail-retire", e))?;
            self.recovered_tail = size - offset;
        }
        self.last = replay.sequence;
        self.bytes = offset;
        self.files
            .file
            .seek(SeekFrom::End(0))
            .map_err(|e| native("replay-end", e))?;
        self.files
            .verify()
            .map_err(|e| native("replay-authority", e))?;
        Ok(catalog)
    }

    fn checkpoint(&mut self, rows: &[Stored]) -> Result<(), Error> {
        self.ready()?;
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).map_err(|_| Error::Entropy)?;
        let (name, mut tmp) = self
            .files
            .staging(nonce)
            .map_err(|error| self.fail("checkpoint-open", error))?;
        let outcome = (|| -> io::Result<u64> {
            write(&mut tmp, &header(self.last))?;
            let mut bytes = HEADER as u64;
            for row in rows {
                let body = row.journal_record().map_err(io::Error::other)?;
                let transaction = Transaction::new(Kind::Snapshot, row.sequence(), body.parts())
                    .map_err(io::Error::other)?;
                transaction.write(&mut tmp)?;
                bytes += transaction.bytes;
            }
            tmp.sync_all()?;
            self.files.verify()?;
            self.files.publish(&name, &tmp)?;
            Ok(bytes)
        })();
        match outcome {
            Ok(bytes) => {
                self.files
                    .install(tmp)
                    .map_err(|error| self.fail("checkpoint-install", error))?;
                self.bytes = bytes;
                self.files
                    .verify()
                    .map_err(|e| self.fail("checkpoint-authority", e))?;
                self.files
                    .file
                    .seek(SeekFrom::End(0))
                    .map_err(|e| self.fail("checkpoint-seek", e))?;
                Ok(())
            }
            Err(e) => {
                let cleanup = self.files.discard(&name, &tmp).err();
                let failure = self.fail("checkpoint-publish", e);
                if let Some(original) = &mut self.failure {
                    original.cleanup = cleanup;
                }
                Err(failure)
            }
        }
    }

    pub(super) fn store(&mut self, rows: &[Stored], row: &Stored) -> Result<(), Error> {
        let body = row.journal_record()?;
        let transaction = Transaction::new(Kind::Store, row.sequence(), body.parts())?;
        self.append(rows, transaction)
    }

    pub(super) fn expire(&mut self, rows: &[Stored], sequence: u64, now: u64) -> Result<(), Error> {
        let cutoff = now.to_be_bytes();
        let transaction = Transaction::new(Kind::Expire, sequence, [&cutoff, &[]])?;
        self.append(rows, transaction)
    }

    fn append(&mut self, rows: &[Stored], transaction: Transaction<'_>) -> Result<(), Error> {
        self.ready()?;
        if self.next_sequence()? != transaction.sequence {
            return Err(Error::Stale);
        }
        self.files
            .verify()
            .map_err(|e| self.fail("append-authority", e))?;
        if self
            .files
            .file
            .metadata()
            .map_err(|e| self.fail("append-size", e))?
            .len()
            != self.bytes
        {
            return Err(self.fail(
                "append-size-changed",
                io::Error::other("original WAL length changed"),
            ));
        }
        let total = transaction.bytes;
        if self.bytes >= self.checkpoint_bytes
            || self
                .bytes
                .checked_add(total)
                .is_none_or(|n| n > self.maximum)
        {
            self.checkpoint(rows)?;
        }
        if self
            .bytes
            .checked_add(total)
            .is_none_or(|n| n > self.maximum)
        {
            return Err(Error::Capacity);
        }
        transaction
            .write(&mut self.files.file)
            .and_then(|()| self.files.file.sync_all())
            .map_err(|e| self.fail("append-sync", e))?;
        self.files
            .verify()
            .map_err(|e| self.fail("append-post-authority", e))?;
        self.bytes += total;
        self.last = transaction.sequence;
        Ok(())
    }
}
