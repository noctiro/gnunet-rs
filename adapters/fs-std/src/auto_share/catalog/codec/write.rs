use super::{CHECKSUM_BYTES, Encoded, Snapshot};
use crate::auto_share::catalog::{EntryKind, Error, MAGIC, MAX_IMAGE, Phase};
use gnunet_crypto::Hash512State;
use std::io::{self, BufWriter, Write};

const WRITE_BYTES: usize = 64 * 1024;

impl<'a> Snapshot<'a> {
    pub(in crate::auto_share::catalog) fn prepare(self) -> Result<Encoded<'a>, Error> {
        let mut size = Size(CHECKSUM_BYTES);
        self.write_fields(&mut size)
            .map_err(|_| Error::Binding("auto-share catalog image bound"))?;
        Ok(Encoded {
            snapshot: self,
            bytes: size.0,
        })
    }

    fn write_fields(&self, out: &mut impl Write) -> io::Result<()> {
        out.write_all(MAGIC)?;
        out.write_all(self.task_id)?;
        number(out, self.generation)?;
        number(out, self.next)?;
        number(out, self.versions.len() as u64)?;
        for version in self.versions {
            number(out, version.id)?;
            blob(out, &version.name)?;
            out.write_all(&version.fingerprint)?;
            out.write_all(&[
                match version.kind {
                    EntryKind::File => 1,
                    EntryKind::Directory => 2,
                },
                match version.phase {
                    Phase::Preparing => 1,
                    Phase::Ready => 2,
                    Phase::Blocked => 3,
                    Phase::Complete => 4,
                    Phase::Superseded => 5,
                },
            ])?;
            number(out, version.charged)?;
            blob(out, &version.uri)?;
            number(out, version.tasks.len() as u64)?;
            for task in &version.tasks {
                blob(out, &task.name)?;
                out.write_all(&task.manifest.task_id)?;
                out.write_all(&task.manifest.digest)?;
                number(out, task.wal_capacity.get())?;
            }
            number(out, version.metadata.len() as u64)?;
            for metadata in &version.metadata {
                blob(out, &metadata.name)?;
                blob(out, &metadata.relative)?;
                blob(out, &metadata.target)?;
                out.write_all(&metadata.hash)?;
                number(out, metadata.bytes as u64)?;
            }
            number(out, version.replies.len() as u64)?;
            for reply in &version.replies {
                number(out, reply.task as u64)?;
                out.write_all(&[u8::from(reply.index)])?;
                number(out, reply.attempt as u64)?;
                out.write_all(&reply.request)?;
                blob(out, &reply.bytes)?;
            }
        }
        Ok(())
    }
}

impl Encoded<'_> {
    pub(in crate::auto_share::catalog) const fn len(&self) -> usize {
        self.bytes
    }

    pub(in crate::auto_share::catalog) fn write(&self, file: &mut dyn Write) -> io::Result<()> {
        let mut output = BufWriter::with_capacity(
            (self.bytes - CHECKSUM_BYTES).min(WRITE_BYTES),
            Hashed {
                file,
                checksum: Hash512State::new(),
            },
        );
        let result = self
            .snapshot
            .write_fields(&mut output)
            .and_then(|()| output.flush());
        // Recover the sink without retrying a failed buffered write during Drop.
        let (Hashed { file, checksum }, _buffer) = output.into_parts();
        result?;
        file.write_all(&checksum.finish())
    }
}

fn number(out: &mut impl Write, n: u64) -> io::Result<()> {
    out.write_all(&n.to_be_bytes())
}

fn blob(out: &mut impl Write, bytes: &[u8]) -> io::Result<()> {
    number(out, bytes.len() as u64)?;
    out.write_all(bytes)
}

struct Size(usize);

impl Write for Size {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0 = self
            .0
            .checked_add(bytes.len())
            .filter(|&len| len <= MAX_IMAGE)
            .ok_or(io::ErrorKind::InvalidInput)?;
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

struct Hashed<'a> {
    file: &'a mut dyn Write,
    checksum: Hash512State,
}

impl Write for Hashed<'_> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        let n = self.file.write(bytes)?;
        self.checksum.update(&bytes[..n]);
        Ok(n)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.file.flush()
    }
}
