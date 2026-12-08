//! Atomically published, bounded single-file cache images.

mod image;

use gnunet_namecache::{Cache, Limits, Retention};
use gnunet_native::filesystem::{
    BoundDirectory, Directory, FileInfo, PrivateFileSnapshot, SnapshotStream, WriterNamespace,
    private_data_file_info, private_parents, publication,
};
use gnunet_wire::official::AbsoluteTime;
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, BufReader, BufWriter, Read},
    path::Path,
};

const LOCK_SUFFIX: &str = ".gnunet-namecache-lock";
const STAGE_SUFFIX: &str = ".gnunet-namecache-new";

pub(super) struct Flat {
    owner: WriterNamespace,
    target: OsString,
    stage: OsString,
    original: Option<Original>,
    dirty: bool,
}

struct Original {
    file: File,
    snapshot: PrivateFileSnapshot,
}

impl Flat {
    pub(super) fn open(
        path: &Path,
        limits: Limits,
        now: AbsoluteTime,
    ) -> io::Result<(Self, Cache)> {
        let (Some(parent), Some(target)) = (path.parent(), path.file_name()) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        if !path.is_absolute() || reserved(target) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        private_parents(path)?;
        let directory = BoundDirectory::open(parent)?;
        directory.directory().validate_private()?;
        let owner = directory.lock_writer(companion(target, LOCK_SUFFIX))?;
        let stage = companion(target, STAGE_SUFFIX);
        let target = target.to_os_string();
        let (original, cache, dirty) = match open_original(&owner, &target)? {
            Some((file, info)) => {
                let mut input =
                    SnapshotStream::new(BufReader::new(&file).take(info.bytes.saturating_add(1)));
                let (cache, dirty) = image::read(&mut input, info.bytes, limits, now)?;
                let snapshot = input.finish().private_snapshot(info)?;
                (Some(Original { file, snapshot }), cache, dirty)
            }
            None => (None, empty(limits)?, true),
        };
        let storage = Self {
            owner,
            target,
            stage,
            original,
            dirty,
        };
        // A staged but unpublished replacement never authorizes new rows.
        let directory = storage.verify()?;
        if let Some((staged, _)) = open_original(&storage.owner, &storage.stage)? {
            directory.remove_file(&storage.stage, &staged)?;
            directory.sync()?;
        }
        Ok((storage, cache))
    }

    pub(super) fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    pub(super) fn close(self, cache: &Cache) -> io::Result<()> {
        if self.dirty {
            self.publish(cache)
        } else {
            self.verify().map(drop)
        }
    }

    fn verified_directory(&self) -> io::Result<&Directory> {
        self.owner.verify()?;
        let directory = self.owner.directory();
        directory.validate_private()?;
        Ok(directory)
    }

    fn verify(&self) -> io::Result<&Directory> {
        let directory = self.verified_directory()?;
        if let Some(original) = &self.original {
            original
                .snapshot
                .verify(directory, &self.target, &original.file)?;
            return Ok(directory);
        }
        match directory.entry_info(&self.target) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(directory),
            Err(error) => Err(error),
            Ok(_) => Err(io::Error::other(
                "NAMECACHE flat file appeared after selection",
            )),
        }
    }

    fn publish(&self, cache: &Cache) -> io::Result<()> {
        let directory = self.verify()?;
        let mut writer = directory.create_private_file(&self.stage)?;
        let mut output = SnapshotStream::new(BufWriter::new(&mut writer));
        let contents = match image::write(&mut output, cache) {
            Ok(()) => output.finish(),
            Err(cause) => {
                drop(output);
                if let Err(cleanup) = directory.remove_file(&self.stage, &writer) {
                    return Err(io::Error::other(format!(
                        "{cause}; remove flat-file stage: {cleanup}"
                    )));
                }
                return Err(cause);
            }
        };
        let staged = publication::seal(directory, &self.stage, writer, contents.bytes())
            .map_err(io::Error::other)?;
        if let Err(cause) = self.verify() {
            if let Err(cleanup) = staged.discard() {
                return Err(io::Error::other(format!(
                    "{cause}; remove flat-file stage: {cleanup}"
                )));
            }
            return Err(cause);
        }
        let (file, replaced) = staged.replace(&self.target).map_err(io::Error::other)?;
        replaced?;
        publication::synchronize_published(directory, &self.target, &file)
            .map_err(io::Error::other)?;
        let directory = self.verified_directory()?;
        contents
            .private_snapshot(private_data_file_info(&file)?)?
            .verify(directory, &self.target, &file)
    }
}

fn empty(limits: Limits) -> io::Result<Cache> {
    Cache::with_retention(limits, Retention::LatestWrite).map_err(io::Error::other)
}

fn open_original(owner: &WriterNamespace, name: &OsStr) -> io::Result<Option<(File, FileInfo)>> {
    let file = match owner.directory().open_file(name) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let info = private_data_file_info(&file)?;
    Ok(Some((file, info)))
}

fn companion(name: &OsStr, suffix: &str) -> OsString {
    let mut sidecar = name.to_os_string();
    sidecar.push(suffix);
    sidecar
}

fn reserved(name: &OsStr) -> bool {
    let raw = name.as_encoded_bytes();
    [LOCK_SUFFIX, STAGE_SUFFIX].iter().any(|suffix| {
        raw.get(raw.len().saturating_sub(suffix.len())..)
            .is_some_and(|end| end.eq_ignore_ascii_case(suffix.as_bytes()))
    })
}
