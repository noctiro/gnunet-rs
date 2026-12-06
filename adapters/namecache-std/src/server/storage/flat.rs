//! Atomically published, bounded single-file cache images.

mod image;

use gnunet_namecache::{Cache, Limits, Retention};
use gnunet_native::filesystem::{
    BoundDirectory, EntryInfo, FileInfo, WriterNamespace, private_data_file_info, private_parents,
    publication,
};
use gnunet_wire::official::AbsoluteTime;
use std::{
    ffi::{OsStr, OsString},
    fs::File,
    io::{self, BufReader, BufWriter},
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
    info: FileInfo,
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
        let original = open_original(&owner, &target)?;
        let (cache, dirty) = match &original {
            Some(body) => image::read(
                &mut BufReader::new(&body.file),
                body.info.bytes,
                limits,
                now,
            )?,
            None => (empty(limits)?, true),
        };
        let storage = Self {
            owner,
            target,
            stage,
            original,
            dirty,
        };
        storage.verify()?;

        // A staged but unpublished replacement never authorizes new rows.
        let directory = storage.owner.directory();
        if let Some(staged) = open_original(&storage.owner, &storage.stage)? {
            directory.remove_file(&storage.stage, &staged.file)?;
            directory.sync()?;
        }
        Ok((storage, cache))
    }

    pub(super) fn mark_dirty(&mut self) {
        self.dirty = true;
    }

    pub(super) fn close(mut self, cache: &Cache) -> io::Result<()> {
        if self.dirty {
            self.publish(cache)
        } else {
            self.verify()
        }
    }

    fn verify(&self) -> io::Result<()> {
        self.owner.verify()?;
        let directory = self.owner.directory();
        directory.validate_private()?;
        match (&self.original, directory.entry_info(&self.target)) {
            (Some(original), Ok(EntryInfo::File(info)))
                if info == original.info && private_data_file_info(&original.file)? == info =>
            {
                Ok(())
            }
            (None, Err(error)) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            (_, Err(error)) => Err(error),
            _ => Err(io::Error::other("original NAMECACHE flat file changed")),
        }
    }

    fn publish(&mut self, cache: &Cache) -> io::Result<()> {
        self.verify()?;
        let directory = self.owner.directory();
        let mut writer = directory.create_private_file(&self.stage)?;
        let written = image::write(&mut BufWriter::new(&mut writer), cache);
        let length = match written {
            Ok(length) => length,
            Err(cause) => {
                if let Err(cleanup) = directory.remove_file(&self.stage, &writer) {
                    return Err(io::Error::other(format!(
                        "{cause}; remove flat-file stage: {cleanup}"
                    )));
                }
                return Err(cause);
            }
        };
        let staged =
            publication::seal(directory, &self.stage, writer, length).map_err(io::Error::other)?;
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
        self.original = Some(Original {
            info: private_data_file_info(&file)?,
            file,
        });
        self.verify()
    }
}

fn empty(limits: Limits) -> io::Result<Cache> {
    Cache::with_retention(limits, Retention::LatestWrite).map_err(io::Error::other)
}

fn open_original(owner: &WriterNamespace, name: &OsStr) -> io::Result<Option<Original>> {
    let file = match owner.directory().open_file(name) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let info = private_data_file_info(&file)?;
    Ok(Some(Original { file, info }))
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
