use super::{CHECKSUM_BYTES, Recovered};
use crate::auto_share::catalog::{
    EntryKind, Error, Limits, MAGIC, MetadataRef, Phase, Reply, TaskRef, Version,
    check_wal_reservation, component, metadata_relative,
};
use crate::durable::store::ManifestBinding;
use gnunet_crypto::Hash512State;
use std::{
    collections::HashSet,
    io::{self, BufReader, Read},
    num::NonZeroU64,
};

const READ_BYTES: usize = 8 * 1024;
const NUMBER_BYTES: usize = size_of::<u64>();
const VERSION_MIN: usize = 7 * NUMBER_BYTES + 64 + 2;
const TASK_MIN: usize = 2 * NUMBER_BYTES + 32 + 64;
const METADATA_MIN: usize = 4 * NUMBER_BYTES + 64;
const REPLY_MIN: usize = 3 * NUMBER_BYTES + 64 + 1;

pub(in crate::auto_share::catalog) fn decode(
    input: &mut dyn Read,
    bytes: usize,
    task_id: &[u8; 32],
    limits: Limits,
) -> Result<Recovered, Error> {
    let body_bytes = bytes
        .checked_sub(CHECKSUM_BYTES)
        .ok_or(Error::Binding("short auto-share image"))?;
    let mut reader = BufReader::with_capacity(
        body_bytes.min(READ_BYTES),
        Hashed {
            reader: input.take(body_bytes as u64),
            checksum: Hash512State::new(),
        },
    );
    let decoded = read_rows(
        &mut Fields {
            reader: &mut reader,
            remaining: body_bytes,
        },
        task_id,
        limits,
    );
    // Finish the checksum even when parsing stops at the first malformed field.
    io::copy(&mut reader, &mut io::sink())?;
    let Hashed { reader, checksum } = reader.into_inner();
    if reader.limit() != 0 {
        return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
    }
    let mut expected = [0; CHECKSUM_BYTES];
    reader.into_inner().read_exact(&mut expected)?;
    if checksum.finish() != expected {
        return Err(Error::Binding("auto-share image checksum"));
    }
    decoded
}

fn read_rows(
    fields: &mut Fields<'_, impl Read>,
    task_id: &[u8; 32],
    limits: Limits,
) -> Result<Recovered, Error> {
    if &fields.fixed::<8>()? != MAGIC || &fields.fixed::<32>()? != task_id {
        return Err(Error::Binding("foreign auto-share image"));
    }
    let generation = fields.number()?;
    let next = fields.number()?;
    if generation == 0 || next == 0 {
        return Err(Error::Binding("auto-share generation/count"));
    }
    let mut previous = 0;
    let mut charged = 0u64;
    let versions = fields.rows(
        limits.versions,
        VERSION_MIN,
        "auto-share generation/count",
        |fields| {
            let id = fields.number()?;
            let name = fields.blob(limits.scan.name_bytes)?;
            component(&name)?;
            if id <= previous || id >= next {
                return Err(Error::Binding("reused auto-share version"));
            }
            previous = id;
            let fingerprint = fields.fixed()?;
            let [kind, phase] = fields.fixed()?;
            let kind = match kind {
                1 => EntryKind::File,
                2 => EntryKind::Directory,
                _ => return Err(Error::Binding("catalog entry type")),
            };
            let phase = match phase {
                1 => Phase::Preparing,
                2 => Phase::Ready,
                3 => Phase::Blocked,
                4 => Phase::Complete,
                5 => Phase::Superseded,
                _ => return Err(Error::Binding("catalog phase")),
            };
            let bytes = fields.number()?;
            charged = charged
                .checked_add(bytes)
                .filter(|n| *n <= limits.retained_bytes)
                .ok_or(Error::Binding("catalog retained quota"))?;
            let uri = fields.blob(65535)?;
            let tasks = read_tasks(fields)?;
            if matches!(phase, Phase::Ready | Phase::Complete) && tasks.is_empty() {
                return Err(Error::Binding("ready version without original tasks"));
            }
            if phase == Phase::Ready {
                check_wal_reservation(&tasks, bytes)?;
            }
            let metadata = read_metadata(fields, limits)?;
            let replies = read_replies(fields, tasks.len())?;
            Ok(Version {
                id,
                name,
                fingerprint,
                kind,
                phase,
                tasks,
                metadata,
                uri,
                charged: bytes,
                replies,
            })
        },
    )?;
    if fields.remaining != 0 {
        return Err(Error::Binding("trailing auto-share image"));
    }
    let mut names = HashSet::new();
    names
        .try_reserve(versions.len().min(limits.entries))
        .map_err(|_| Error::Binding("catalog name allocation"))?;
    for name in versions.iter().map(|version| version.name.as_slice()) {
        if names.len() == limits.entries && !names.contains(name) {
            return Err(Error::Binding("catalog entry count"));
        }
        names.insert(name);
    }
    Ok(Recovered {
        generation,
        next,
        versions,
    })
}

fn read_tasks(fields: &mut Fields<'_, impl Read>) -> Result<Vec<TaskRef>, Error> {
    let mut root = true;
    let tasks = fields.rows(4097, TASK_MIN, "task count bound", |fields| {
        let name = fields.blob(255)?;
        component(&name)?;
        if root != (name == b"content") {
            return Err(Error::Binding("catalog task order"));
        }
        root = false;
        let manifest = ManifestBinding {
            task_id: fields.fixed()?,
            digest: fields.fixed()?,
        };
        let wal_capacity =
            NonZeroU64::new(fields.number()?).ok_or(Error::Binding("zero task WAL capacity"))?;
        Ok(TaskRef {
            name,
            manifest,
            wal_capacity,
        })
    })?;
    unique(
        tasks.iter().map(|task| task.name.as_slice()),
        "duplicate task name",
    )?;
    Ok(tasks)
}

fn read_metadata(
    fields: &mut Fields<'_, impl Read>,
    limits: Limits,
) -> Result<Vec<MetadataRef>, Error> {
    let maximum = usize::try_from(limits.scan.objects).unwrap_or(usize::MAX);
    let metadata = fields.rows(maximum, METADATA_MIN, "metadata count bound", |fields| {
        let name = fields.blob(255)?;
        component(&name)?;
        let relative = fields.blob(limits.scan.names_bytes)?;
        metadata_relative(&relative)?;
        let target = fields.blob(65535)?;
        let hash = fields.fixed()?;
        let bytes = fields.usize("metadata bytes")?;
        if bytes > limits.preparation.metadata.max_metadata_bytes {
            return Err(Error::Binding("metadata size bound"));
        }
        Ok(MetadataRef {
            name,
            relative,
            target,
            hash,
            bytes,
        })
    })?;
    unique(
        metadata.iter().map(|item| item.name.as_slice()),
        "duplicate metadata name",
    )?;
    unique(
        metadata.iter().map(|item| item.relative.as_slice()),
        "duplicate metadata coordinate",
    )?;
    Ok(metadata)
}

fn read_replies(
    fields: &mut Fields<'_, impl Read>,
    task_count: usize,
) -> Result<Vec<Reply>, Error> {
    fields.rows(2, REPLY_MIN, "reply count bound", |fields| {
        let task = fields.usize("reply task")?;
        let index = match fields.fixed::<1>()?[0] {
            0 => false,
            1 => true,
            _ => return Err(Error::Binding("reply type")),
        };
        let attempt = fields.usize("reply attempt")?;
        let request = fields.fixed()?;
        let bytes = fields.blob(65535)?;
        if task >= task_count {
            return Err(Error::Binding("reply task binding"));
        }
        Ok(Reply {
            task,
            index,
            attempt,
            request,
            bytes,
        })
    })
}

fn unique<'a>(
    mut keys: impl ExactSizeIterator<Item = &'a [u8]>,
    conflict: &'static str,
) -> Result<(), Error> {
    if keys.len() < 2 {
        return Ok(());
    }
    let mut seen = HashSet::new();
    seen.try_reserve(keys.len())
        .map_err(|_| Error::Binding("catalog key allocation"))?;
    if !keys.all(|key| seen.insert(key)) {
        return Err(Error::Binding(conflict));
    }
    Ok(())
}

struct Fields<'a, R> {
    reader: &'a mut R,
    remaining: usize,
}

impl<R: Read> Fields<'_, R> {
    fn fill(&mut self, bytes: &mut [u8]) -> Result<(), Error> {
        let remaining = self
            .remaining
            .checked_sub(bytes.len())
            .ok_or(Error::Binding("short catalog image"))?;
        self.reader.read_exact(bytes)?;
        self.remaining = remaining;
        Ok(())
    }

    fn fixed<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut bytes = [0; N];
        self.fill(&mut bytes)?;
        Ok(bytes)
    }

    fn number(&mut self) -> Result<u64, Error> {
        Ok(u64::from_be_bytes(self.fixed()?))
    }

    fn usize(&mut self, error: &'static str) -> Result<usize, Error> {
        usize::try_from(self.number()?).map_err(|_| Error::Binding(error))
    }

    fn blob(&mut self, limit: usize) -> Result<Vec<u8>, Error> {
        let bytes = self.usize("catalog length")?;
        if bytes > limit {
            return Err(Error::Binding("catalog field bound"));
        }
        if bytes > self.remaining {
            return Err(Error::Binding("short catalog image"));
        }
        let mut value = Vec::new();
        value
            .try_reserve_exact(bytes)
            .map_err(|_| Error::Binding("catalog allocation"))?;
        value.resize(bytes, 0);
        self.fill(&mut value)?;
        Ok(value)
    }

    fn rows<T>(
        &mut self,
        maximum: usize,
        minimum_bytes: usize,
        bound_error: &'static str,
        mut decode: impl FnMut(&mut Self) -> Result<T, Error>,
    ) -> Result<Vec<T>, Error> {
        let count = self.usize(bound_error)?;
        if count > maximum || count > self.remaining / minimum_bytes {
            return Err(Error::Binding(bound_error));
        }
        let mut rows = Vec::new();
        rows.try_reserve_exact(count)
            .map_err(|_| Error::Binding("catalog table allocation"))?;
        for _ in 0..count {
            rows.push(decode(self)?);
        }
        Ok(rows)
    }
}

struct Hashed<R> {
    reader: R,
    checksum: Hash512State,
}

impl<R: Read> Read for Hashed<R> {
    fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        let n = self.reader.read(bytes)?;
        self.checksum.update(&bytes[..n]);
        Ok(n)
    }
}
